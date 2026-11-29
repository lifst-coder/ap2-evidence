"""Batch verification: many bundle files or directories in one ``verify`` run.

The summary has a fixed JSON form (``schemas/batch-summary.schema.json``, documented in
``docs/bundle-format.md``). The exit code is the worst over all bundles: 2 if any file
could not be read, else 1 if any is FAILED, else 3 if any is INCOMPLETE, else 0.
"""

from __future__ import annotations

import csv
import difflib
import fnmatch
import hashlib
import io
import json
import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import ledger
from ._version import __version__
from .bundle import BUNDLE_VERSION, InputError, parse_bundle_text, require_bundle_object
from .fileio import decode_text, long_path, make_dir, os_error_reason, read_bytes, write_text
from .report import Report

MAX_BATCH_FILES = 10_000
"""Refuse a batch run over more files than this."""

MAX_DIR_DEPTH = 32
"""Maximum folder depth followed with ``--recursive``."""

MAX_JOBS = 61
"""Upper bound of ``--jobs`` (the limit of a process pool on Windows)."""

SUMMARY_VERSION = "1"

ERROR = "ERROR"
VERDICT_ORDER = ("VERIFIED", "INCOMPLETE", "FAILED", ERROR)
_EXIT = {"VERIFIED": 0, "FAILED": 1, "INCOMPLETE": 3, ERROR: 2}
_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩]")
_NAME_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


NOT_A_BUNDLE = "not an evidence bundle (no bundle_version member and no mandate or receipt)"
"""Reason of a skipped JSON object that is plainly something else (a keys file, a report, a
summary or an assessment written by an earlier run)."""
NOT_A_BUNDLE_JSON = "not an evidence bundle (the file holds JSON that is not an object)"
"""Reason of a skipped JSON file whose value is an array, a string or a number."""
EXCLUDED = "left out with --exclude"
"""Start of the reason of a file left out on purpose (followed by the pattern)."""

_LOOKS_LIKE = ("checkout_mandate", "payment_mandate", "checkout_receipt", "payment_receipt")


def looks_like_bundle(value: dict[str, Any]) -> str | None:
    """Why a JSON object without ``bundle_version`` looks like an evidence bundle, or None.

    It does when it has one of the four artifact members, or a member whose name is close
    to ``bundle_version`` (``bundleVersion``, ``bundle-version``, ``Bundle_Version`` ...).
    Such a file in a folder is not skipped: it is a row that could not be read, so that a
    bundle whose ``bundle_version`` was lost cannot drop out of a run unnoticed.
    """
    present = [m for m in _LOOKS_LIKE if m in value]
    if present:
        return f"it has {', '.join(present)}"
    for key in value:
        norm = re.sub(r"[^a-z]", "", str(key).lower())
        if (
            norm == "bundleversion"
            or difflib.SequenceMatcher(None, norm, "bundleversion").ratio() >= 0.85
        ):
            return f"it has a member {_clean(str(key), 40)!r} instead of bundle_version"
    return None


def _plainly_not_a_bundle(exc: InputError) -> bool:
    """True if the file is valid JSON whose value is not an object (array, string, number)."""
    return str(exc).startswith("not an evidence bundle: the file holds a JSON ")


def _clean(text: str, limit: int = 300) -> str:
    out = _UNSAFE.sub("?", text)
    if len(out) <= limit:
        return out
    # keep the end, where a path has its file name
    return out[:100] + "..." + out[-(limit - 103) :]


@dataclass
class Item:
    """One file to verify."""

    path: str
    display: str
    rel: str
    from_dir: bool
    excluded: str | None = None
    """The ``--exclude`` pattern that leaves this file out, if any (it is then not read)."""


@dataclass
class Row:
    """Summary of one bundle's verification."""

    file: str
    verdict: str
    key_trust: str | None = None
    outcome: str | None = None
    counts: dict[str, int] = field(default_factory=dict)
    failing: list[str] = field(default_factory=list)
    unverified: list[str] = field(default_factory=list)
    report: str | None = None
    """Path of the report file written for this bundle (``--out-dir``), if any."""
    error: str | None = None
    link: dict[str, Any] | None = None
    """With --link-payments: open mandate id, checks across bundles, related files."""
    verification: Report | None = field(default=None, repr=False, compare=False)
    """The bundle's verification report (with the checks across bundles when linked); None for
    a row that could not be read (verdict ERROR). Not part of the JSON or CSV summary."""

    @property
    def exit_code(self) -> int:
        """Exit code this bundle alone would have (2 also when its report could not be written)."""
        return 2 if self.error is not None else _EXIT[self.verdict]

    def to_dict(self) -> dict[str, Any]:
        """JSON form (see the batch summary schema)."""
        out = self._to_dict()
        if self.link is not None:
            out["link"] = self.link
        return out

    def _to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "verdict": self.verdict,
            "outcome": self.outcome,
            "exit_code": self.exit_code,
            "key_trust": self.key_trust,
            "pass": self.counts.get("pass", 0),
            "fail": self.counts.get("fail", 0),
            "warn": self.counts.get("warn", 0),
            "skip": self.counts.get("skip", 0),
            "failing_checks": self.failing,
            "unverified_checks": self.unverified,
            "report": self.report,
            "error": self.error,
        }


@dataclass
class Batch:
    """Result of a batch run."""

    rows: list[Row]
    skipped: list[dict[str, str]]
    linking: dict[str, Any] | None = None
    """With --link-payments the run-level findings; without it, set only when bundles share
    an open mandate (``{"enabled": false, "bundles_sharing_an_open_mandate": N}``)."""
    ignored_paths: list[str] = field(default_factory=list)
    """Paths of the files of a folder that were not read as bundles on purpose: left out with
    --exclude, or plainly not a bundle (:data:`NOT_A_BUNDLE`). An output file may replace one of
    these (for example the summary of an earlier run); every other file of the run is an input
    that no output may replace."""

    def protected(self, items: list[Item]) -> list[Item]:
        """The items of the run that no output file may replace (see :attr:`ignored_paths`)."""
        ignored = set(self.ignored_paths)
        return [i for i in items if i.path not in ignored]

    @property
    def exit_code(self) -> int:
        """Worst exit code: 2 unreadable > 1 FAILED > 3 INCOMPLETE > 0 VERIFIED."""
        codes = {r.exit_code for r in self.rows}
        for code in (2, 1, 3):
            if code in codes:
                return code
        return 0

    @property
    def write_errors(self) -> int:
        """Rows whose bundle was verified but whose report could not be written."""
        return sum(1 for r in self.rows if r.verdict != ERROR and r.error is not None)

    @property
    def worst(self) -> str:
        """Verdict matching :attr:`exit_code`."""
        return {2: ERROR, 1: "FAILED", 3: "INCOMPLETE", 0: "VERIFIED"}[self.exit_code]

    @property
    def verified_rows(self) -> int:
        """Rows of bundles that could be read and verified (not ERROR)."""
        return sum(1 for r in self.rows if r.verdict != ERROR)

    def counts(self) -> dict[str, int]:
        """Number of bundles per verdict."""
        return {v: sum(1 for r in self.rows if r.verdict == v) for v in VERDICT_ORDER}

    def reports(self) -> list[Report | None]:
        """One entry per row: the bundle's :class:`Report`, or None for an ERROR row."""
        return [r.verification for r in self.rows]

    @property
    def linked(self) -> bool:
        """True if the run linked the payments across bundles (``--link-payments``)."""
        return bool(self.linking and self.linking.get("enabled"))


def _walk(root: Path, recursive: bool, exclude: Path | None, out: list[tuple[Path, str]]) -> None:
    seen: set[tuple[int, int]] = set()
    stack: list[tuple[Path, str, int]] = [(root, "", 0)]
    while stack:
        folder, prefix, depth = stack.pop()
        try:
            st = Path(long_path(str(folder))).stat()
            ident = (st.st_dev, st.st_ino)
            if ident in seen and ident != (0, 0):
                continue
            seen.add(ident)
            with os.scandir(long_path(str(folder))) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            reason, hint = os_error_reason(exc)
            raise InputError(f"cannot list folder {folder}: {reason}; {hint}") from None
        subdirs: list[tuple[Path, str, int]] = []
        for e in entries:
            rel = f"{prefix}{e.name}"
            try:
                if e.is_dir():
                    if _is_link(e):
                        continue  # symlinked folders and junctions are never followed
                    if recursive and not (exclude and _same(Path(e.path), exclude)):
                        if depth + 1 > MAX_DIR_DEPTH:
                            raise InputError(
                                f"{e.path} is nested deeper than {MAX_DIR_DEPTH} folders; give a "
                                "folder closer to the bundles"
                            )
                        subdirs.append((Path(e.path), rel + "/", depth + 1))
                    continue
                if e.name.lower().endswith(".json") and e.is_file():
                    out.append((Path(e.path), rel))
            except OSError:
                continue
            if len(out) > MAX_BATCH_FILES:
                raise InputError(
                    f"more than {MAX_BATCH_FILES} .json files under {root}; split the run into "
                    "smaller folders"
                )
        stack.extend(reversed(subdirs))


def _is_link(e: os.DirEntry[str]) -> bool:
    """True for a symbolic link or a Windows junction / other reparse point."""
    try:
        if e.is_symlink():
            return True
        attrs = getattr(e.stat(follow_symlinks=False), "st_file_attributes", 0)
    except OSError:
        return True
    return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _same(a: Path, b: Path) -> bool:
    try:
        return a.resolve() == b.resolve()
    except OSError:
        return False


def excluded_by(rel: str, patterns: list[str] | None) -> str | None:
    """The first ``--exclude`` pattern that matches a file's name or its path in the folder.

    Matching is case-insensitive on every system; forward and backward slashes are the same.
    """
    name = rel.replace("\\", "/")
    for pat in patterns or []:
        want = pat.replace("\\", "/").lower()
        if fnmatch.fnmatchcase(name.lower(), want) or fnmatch.fnmatchcase(
            name.rsplit("/", 1)[-1].lower(), want
        ):
            return pat
    return None


def collect(
    paths: list[str],
    recursive: bool,
    exclude: str | None = None,
    patterns: list[str] | None = None,
) -> list[Item]:
    """Expand files and folders into the list of files to verify (in a stable order).

    ``exclude`` is a folder that is never entered (the ``--out-dir``); a file found in a
    folder that matches one of ``patterns`` (``--exclude``) is kept as an item marked
    :attr:`Item.excluded`, so that the output can list it, but it is not read.

    Raises:
        InputError: If a folder cannot be listed, or there are too many files.
    """
    items: list[Item] = []
    excl = Path(exclude) if exclude else None
    for arg in paths:
        p = Path(arg)
        if arg != "-" and p.is_dir():
            found: list[tuple[Path, str]] = []
            _walk(p, recursive, excl, found)
            items += [
                Item(str(fp), str(p / rel), rel, True, excluded_by(rel, patterns))
                for fp, rel in found
            ]
        else:
            items.append(Item(arg, arg, Path(arg).name, False))
        if len(items) > MAX_BATCH_FILES:
            raise InputError(f"more than {MAX_BATCH_FILES} files in one run; split it up")
    return items


_MAX_PARENTS = 4
"""How many parent folders a report name may borrow to tell same-named bundles apart."""


def _base_name(item: Item, parents: int) -> str:
    """Filesystem-safe report base name for ``item``.

    The path inside the folder argument, plus ``parents`` folder names above it
    (``K1_amount_over_cap__bundle``).
    """
    rel = item.rel.replace("\\", "/")
    stem = rel[:-5] if rel.lower().endswith(".json") else rel
    parts = [p for p in stem.split("/") if p]
    if parents:
        try:
            full = Path(os.path.abspath(item.path)).parts
        except (OSError, ValueError):
            full = ()
        above = list(full[1 : max(len(full) - len(parts), 1)])  # without the drive / root
        parts = above[-parents:] + parts
    base = _NAME_UNSAFE.sub("_", "__".join(parts)).strip("._") or "bundle"
    if len(base) > 150:  # keep both ends: the start of the name and the file name at the end
        base = base[:70] + "_" + base[-79:]
    return base


def _identity(item: Item) -> str:
    try:
        return os.path.normcase(os.path.abspath(item.path))
    except (OSError, ValueError):
        return item.path


def report_names(items: list[Item], ext: str) -> list[str]:
    """The ``--out-dir`` file name of each item's report (stable, collision-free).

    A name is the bundle's path inside its folder argument (``sub__x.report.txt``). When
    several bundles would get the same name (for example ``K1/bundle.json`` and
    ``K2/bundle.json`` given one by one), the names of their parent folders are added
    (``K1__bundle.report.txt``), up to :data:`_MAX_PARENTS` levels; a ``-2``, ``-3``
    suffix is the last resort (for example the same file given twice).
    """
    depth = [0] * len(items)
    bases = [_base_name(it, 0) for it in items]
    for _ in range(_MAX_PARENTS):
        groups: dict[str, list[int]] = {}
        for i, b in enumerate(bases):
            groups.setdefault(b.lower(), []).append(i)
        clashing = [ix for ix in groups.values() if len(ix) > 1]
        if not clashing:
            break
        changed = False
        for ix in clashing:
            if len({_identity(items[i]) for i in ix}) == 1:
                continue  # the same file given twice: only the -2 suffix tells them apart
            for i in ix:
                new = _base_name(items[i], depth[i] + 1)
                if new.lower() != bases[i].lower():
                    depth[i] += 1
                    bases[i] = new
                    changed = True
        if not changed:
            break
    used: set[str] = set()
    names: list[str] = []
    for base in bases:
        name = f"{base}.report.{ext}"
        n = 2
        while name.lower() in used:
            name = f"{base}-{n}.report.{ext}"
            n += 1
        used.add(name.lower())
        names.append(name)
    return names


def existing_reports(items: list[Item], out_dir: Path, ext: str) -> list[Path]:
    """Report files of this run that already exist in ``out_dir``."""
    return [out_dir / n for n in report_names(items, ext) if (out_dir / n).exists()]


def run(
    items: list[Item],
    verify: Callable[[Any], Report],
    render: Callable[[Report], str] | None = None,
    out_dir: Path | None = None,
    ext: str = "txt",
    reverify: Callable[[Any, dict[str, Any]], Report] | None = None,
    jobs: int = 1,
    worker: tuple[Callable[[Any], Worker], Any] | None = None,
) -> Batch:
    """Verify every item. Unreadable files become ERROR rows; nothing raises per file.

    With ``reverify`` (``reverify(bundle, history)`` verifies again with ``history=``), the
    payments are linked across bundles first (:mod:`ap2_evidence.ledger`, ``--link-payments``).

    With ``jobs`` > 1 and ``worker`` = ``(setup, arg)``, bundles are verified and reports
    rendered in that many processes; ``setup(arg)`` (a module-level function and a picklable
    argument) returns the :class:`Worker` each process uses. Results are taken in input order,
    so the output is the same as with one process. Linking runs in this process.
    """
    if jobs > 1 and worker is not None and len(items) > 1:
        from concurrent.futures import ProcessPoolExecutor

        with ProcessPoolExecutor(
            min(jobs, len(items)), initializer=_init_worker, initargs=worker
        ) as pool:
            return _run(items, verify, render, out_dir, ext, reverify, pool, jobs)
    return _run(items, verify, render, out_dir, ext, reverify, None, 1)


@dataclass
class Worker:
    """What a worker process of a ``--jobs`` run verifies and renders with."""

    verify: Callable[[Any], Report]
    render: Callable[[Report], str] | None


_WORKER: Worker | None = None


def _init_worker(setup: Callable[[Any], Worker], arg: Any) -> None:
    global _WORKER
    _WORKER = setup(arg)


def _verify_in_worker(bundle: Any) -> tuple[Report | None, str | None]:
    assert _WORKER is not None
    try:
        return _WORKER.verify(bundle), None
    except InputError as exc:
        return None, str(exc)


def _render_in_worker(report: Report) -> tuple[str | None, str | None]:
    assert _WORKER is not None and _WORKER.render is not None
    try:
        return _WORKER.render(report), None
    except InputError as exc:
        return None, str(exc)


def _run(
    items: list[Item],
    verify: Callable[[Any], Report],
    render: Callable[[Report], str] | None,
    out_dir: Path | None,
    ext: str,
    reverify: Callable[[Any, dict[str, Any]], Report] | None,
    pool: Any,
    jobs: int,
) -> Batch:
    rows: list[Row | None] = []
    skipped: list[dict[str, str]] = []
    names = report_names(items, ext)
    parsed: list[tuple[int, int, bytes, Any]] = []  # (item index, row index, data, bundle)
    ignored: list[str] = []
    for idx, item in enumerate(items):
        if item.excluded is not None:
            ignored.append(item.path)
            skipped.append(
                {
                    "file": _clean(item.display),
                    "reason": f"{EXCLUDED} {_clean(item.excluded, 100)}",
                }
            )
            continue
        try:
            data = read_bytes(item.path, "bundle")
            where = f"bundle {item.display}"
            bundle = parse_bundle_text(decode_text(data, where), where)
        except InputError as exc:
            if item.from_dir and _plainly_not_a_bundle(exc):
                ignored.append(item.path)
                skipped.append({"file": _clean(item.display), "reason": NOT_A_BUNDLE_JSON})
                continue
            rows.append(Row(_clean(item.display), ERROR, error=_clean(str(exc), 500)))
            continue
        if "bundle_version" not in bundle:
            looks = looks_like_bundle(bundle)
            if item.from_dir and looks is None:
                ignored.append(item.path)
                skipped.append({"file": _clean(item.display), "reason": NOT_A_BUNDLE})
            elif item.from_dir:
                rows.append(
                    Row(
                        _clean(item.display),
                        ERROR,
                        error=_clean(
                            f"bundle {item.display} could not be verified: it has no "
                            f"bundle_version member, but {looks}, so it looks like an evidence "
                            f'bundle; add "bundle_version": "{BUNDLE_VERSION}" if it is one '
                            "(or build it with 'ap2-evidence pack'), or leave it out with "
                            "--exclude",
                            500,
                        ),
                    )
                )
            else:
                try:
                    require_bundle_object(bundle, item.display)
                except InputError as exc:
                    rows.append(Row(_clean(item.display), ERROR, error=_clean(str(exc), 500)))
            continue
        parsed.append((idx, len(rows), data, bundle))
        rows.append(None)
    results: list[tuple[Report | None, str | None]]
    if pool is not None:
        chunk = max(1, len(parsed) // (jobs * 4))
        results = list(pool.map(_verify_in_worker, [p[3] for p in parsed], chunksize=chunk))
    else:
        results = []
        for p in parsed:
            try:
                results.append((verify(p[3]), None))
            except InputError as exc:
                results.append((None, str(exc)))
    done: list[tuple[int, int, Any, Report]] = []  # (item index, row index, bundle, report)
    for (idx, n, data, bundle), (got, err) in zip(parsed, results, strict=True):
        if got is None:
            rows[n] = Row(_clean(items[idx].display), ERROR, error=_clean(str(err), 500))
            continue
        got.source_sha256 = hashlib.sha256(data).hexdigest()
        done.append((idx, n, bundle, got))
    linking: dict[str, Any] | None = None
    if reverify is not None:
        entries = [
            ledger.Entry(_clean(items[i].display), r.source_sha256 or "", b, r)
            for i, _n, b, r in done
        ]
        linking = ledger.link(entries, lambda e, h: reverify(e.bundle, h)).to_dict()
    else:
        shared = ledger.count_shared([b for _i, _n, b, _r in done])
        if shared:
            linking = {"enabled": False, "bundles_sharing_an_open_mandate": shared}
    texts: list[tuple[str | None, str | None]] = []
    if out_dir is not None and render is not None:
        if pool is not None:
            chunk = max(1, len(done) // (jobs * 4))
            texts = list(pool.map(_render_in_worker, [d[3] for d in done], chunksize=chunk))
        else:
            for d in done:
                try:
                    texts.append((render(d[3]), None))
                except InputError as exc:
                    texts.append((None, str(exc)))
    for k, (idx, n, _bundle, report) in enumerate(done):
        item = items[idx]
        row = Row(
            _clean(item.display),
            report.verdict,
            key_trust=report.key_trust,
            outcome=report.outcome,
            counts=report.summary(linked=True),
            failing=[c.id for c in report.checks + report.link_checks if c.status == "FAIL"],
            unverified=[c.id for c in report.checks if c.status == "SKIP" and c.required],
            verification=report,
        )
        if report.linked is not None:
            row.link = {
                "verdict_alone": report.linked["verdict_alone"],
                "open_mandate": report.linked["open_mandate"],
                "checks": [
                    {"id": c.id, "status": c.status, "reason": c.reason} for c in report.link_checks
                ],
                "related_files": [x["file"] for x in report.linked["related"]],
                "payment_group": report.linked.get("payment_group"),
            }
        if out_dir is not None and render is not None:
            target = out_dir / names[idx]
            try:
                text, err = texts[k]
                if text is None:
                    raise InputError(str(err))
                make_dir(str(out_dir))  # created only once there is a report to write
                write_text(str(target), text)
                row.report = str(target)
            except InputError as exc:
                # The verdict stands; the row records why its report is missing, the run goes
                # on, and the batch exits with 2 at the end.
                row.error = _clean(f"report not written: {exc}", 500)
        rows[n] = row
    return Batch([r for r in rows if r is not None], skipped, linking, ignored)


def _ids(ids: list[str], n: int = 5) -> str:
    if not ids:
        return ""
    return ", ".join(ids[:n]) + (f" (+{len(ids) - n})" if len(ids) > n else "")


def render_text(batch: Batch) -> str:
    """Plain-text summary table (terminal-safe)."""
    with_reports = any(r.report or (r.error and r.verdict != ERROR) for r in batch.rows)
    report_col = "  (REPORT)" if with_reports else ""
    lines = [
        f"{'VERDICT':<10}  {'OUTCOME':<11}  {'KEYS':<6}  {'FAIL':>4}  {'SKIP':>4}  "
        f"FILE{report_col}  [CHECKS]"
    ]
    for r in batch.rows:
        notes: list[str] = []
        if r.verdict == ERROR:
            notes.append(f"unreadable: {r.error}")
        elif r.failing:
            notes.append("failed: " + _ids(r.failing))
        elif r.unverified:
            notes.append("not verified: " + _ids(r.unverified))
        if r.verdict != ERROR and r.error:
            notes.append(r.error)
        fail = str(r.counts.get("fail", 0)) if r.counts else "-"
        skip = str(r.counts.get("skip", 0)) if r.counts else "-"
        # the receipts' claim means nothing unless the evidence as a whole is VERIFIED
        outcome = r.outcome if r.verdict == "VERIFIED" and r.outcome else "-"
        line = (
            f"{r.verdict:<10}  {outcome:<11}  {r.key_trust or '-':<6}  {fail:>4}  "
            f"{skip:>4}  {r.file}"
        )
        if r.report:
            line += f"  ({_clean(os.path.basename(r.report))})"
        elif with_reports and r.verdict != ERROR:
            line += "  (no report written)"
        lines.append(f"{line}  [{'; '.join(notes)}]" if notes else line)
    c = batch.counts()
    lines.append("")
    unwritten = (
        f"; {batch.write_errors} report(s) could not be written" if batch.write_errors else ""
    )
    lines.append(
        f"{len(batch.rows)} bundle(s): {c['VERIFIED']} VERIFIED, {c['FAILED']} FAILED, "
        f"{c['INCOMPLETE']} INCOMPLETE, {c[ERROR]} unreadable{unwritten}. Worst: {batch.worst} "
        f"(exit code {batch.exit_code})"
    )
    verified = [r for r in batch.rows if r.verdict == "VERIFIED"]
    declined = sum(1 for r in verified if r.outcome == "declined")
    if declined:
        lines.append(
            f"{declined} VERIFIED bundle(s) with outcome declined: payment declined (per the "
            "payment receipt); the evidence is sound, but the payment did not go through"
        )
    conflicting = sum(1 for r in verified if r.outcome == "conflicting")
    if conflicting:
        lines.append(
            f"{conflicting} VERIFIED bundle(s) with outcome conflicting: the receipts disagree "
            "(both are authentic, one reports success and the other an error); ask the merchant "
            "and the payment processor what happened"
        )
    plain = [s for s in batch.skipped if not s["reason"].startswith(EXCLUDED)]
    if plain:
        shown = ", ".join(s["file"] for s in plain[:3])
        more = f" and {len(plain) - 3} more" if len(plain) > 3 else ""
        lines.append(
            f"skipped {len(plain)} .json file(s) that are not evidence bundles (no "
            f"bundle_version member, and no mandate or receipt): {shown}{more}"
        )
    left_out = [s for s in batch.skipped if s["reason"].startswith(EXCLUDED)]
    if left_out:
        shown = ", ".join(s["file"] for s in left_out[:3])
        more = f" and {len(left_out) - 3} more" if len(left_out) > 3 else ""
        lines.append(f"left out with --exclude: {len(left_out)} file(s): {shown}{more}")
    lines += _link_lines(batch.linking)
    return "\n".join(lines) + "\n"


def _link_lines(linking: dict[str, Any] | None) -> list[str]:
    if not linking:
        return []
    if not linking.get("enabled"):
        n = linking["bundles_sharing_an_open_mandate"]
        return [
            f"{n} bundles share an open mandate; add --link-payments to check reuse and "
            "cumulative limits across them"
        ]
    groups = linking["open_mandates"]
    out = [
        f"linked payments (--link-payments): {len(groups)} open mandate(s) shared by "
        f"{sum(len(g['files']) for g in groups)} bundle(s); {len(linking['findings'])} finding(s) "
        "across bundles"
    ]
    if "payments" in linking:
        lo, hi = linking["payments"], linking.get("payments_max", linking["payments"])
        if hi > lo:
            span = f"{lo} or {hi}" if hi == lo + 1 else f"{lo} to {hi}"
            reasons = "; ".join(
                ledger.UNCERTAIN_REASONS.get(r, r) for r in linking.get("uncertain") or []
            )
            out.append(
                f"  {linking['files']} bundle file(s) hold {span} distinct payment(s): {reasons} "
                f"(counted as {lo} in the checks across bundles, a lower bound; exit code 0 "
                "means not shown to be paid twice, not shown to be paid once); copies are "
                "counted once, and the verdict counts above are per file"
            )
        else:
            out.append(
                f"  {linking['files']} bundle file(s) hold {lo} distinct payment(s): copies and "
                "other files of one payment are counted once, and the verdict counts above are "
                "per file"
            )
    if linking.get("unidentified"):
        out.append(
            "  could not be identified, so compared with identical files only (LK01 "
            f"identity_unreadable): {_clean(', '.join(linking['unidentified']), 600)}"
        )
    for d in linking["duplicate_files"]:
        out.append(f"  identical files, counted as one payment: {_clean(', '.join(d), 600)}")
    for f in linking["findings"]:
        out.append(
            f"  {f['check']} {f['status']} {f['reason']}: {_clean(', '.join(f['files']), 600)}"
        )
    if linking.get("cumulative_checked"):
        out.append(
            f"  {linking['cumulative_checked']} bundle(s) had a budget or use limit checked "
            "against the earlier payments in the run (LK04): that can show a limit exceeded, "
            "never that it was respected, because payments not in the run are not counted"
        )
    return out


def to_dict(batch: Batch) -> dict[str, Any]:
    """JSON summary (fixed by ``schemas/batch-summary.schema.json``)."""
    out = {
        "summary_version": SUMMARY_VERSION,
        "tool": {"name": "ap2-evidence", "version": __version__},
        "worst_verdict": batch.worst,
        "exit_code": batch.exit_code,
        "counts": batch.counts(),
        "bundles": [r.to_dict() for r in batch.rows],
        "skipped": batch.skipped,
    }
    if batch.linking is not None:
        out["linking"] = batch.linking
    return out


def render_json(batch: Batch) -> str:
    """JSON summary text (ASCII only)."""
    return json.dumps(to_dict(batch), indent=2, ensure_ascii=True) + "\n"


CSV_COLUMNS = (
    "file",
    "verdict",
    "outcome",
    "exit_code",
    "key_trust",
    "pass",
    "fail",
    "warn",
    "skip",
    "failing_checks",
    "unverified_checks",
    "report",
    "error",
)


def _csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        value = " ".join(value)
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def render_csv(batch: Batch) -> str:
    """CSV summary, one row per bundle (spreadsheet formula prefixes neutralised)."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    linked = bool(batch.linking and batch.linking.get("enabled"))
    w.writerow(CSV_COLUMNS + (CSV_LINK_COLUMNS if linked else ()))
    for r in batch.rows:
        d = r.to_dict()
        cells = [_csv_cell(d[c]) for c in CSV_COLUMNS]
        if linked:
            link = r.link or {}
            cells += [
                _csv_cell(link.get("verdict_alone")),
                _csv_cell(link.get("open_mandate")),
                _csv_cell(
                    [
                        f"{c['id']}:{c['status']}" + (f":{c['reason']}" if c["reason"] else "")
                        for c in link.get("checks", [])
                    ]
                ),
                _csv_cell("; ".join(link.get("related_files", []))),
            ]
        w.writerow(cells)
    return buf.getvalue()


CSV_LINK_COLUMNS = ("verdict_alone", "open_mandate", "link_checks", "related_files")
"""Columns added after :data:`CSV_COLUMNS` with --link-payments."""
