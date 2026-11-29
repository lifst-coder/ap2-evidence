"""Command-line interface: ``ap2-evidence COMMAND``.

The commands are ``demo``, ``verify``, ``assess``, ``record``, ``pack``, ``inspect`` and
``explain`` (:data:`DESCRIPTION`). ``assess`` is :mod:`ap2_evidence.assess` and ``record``
is :mod:`ap2_evidence.record`; the options they share with ``verify`` are defined once, in
:mod:`ap2_evidence.cliopts`.

Exit codes (:data:`EXIT_CODES`): 0 VERIFIED, 1 FAILED, 3 INCOMPLETE, 2 usage error or
unreadable input; in a batch run or an assessment the worst over all bundles (2 > 1 > 3 > 0);
``record check`` also uses 4 (signature not valid, or another signer). Bad input never
produces a traceback: it ends as FAIL checks in the report or as a one-line error on stderr
(``ap2-evidence: error: ...``) with exit code 2, the same in every subcommand.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from . import assess as assessmod
from . import batch as batchmod
from . import cliopts, strictjson
from . import explain as explainmod
from . import record as recordmod
from ._version import __version__
from .bundle import (
    ARTIFACTS,
    BUNDLE_VERSION,
    CHECK_FILE,
    MAX_BUNDLE_BYTES,
    ROLES,
    InputError,
    KeyStore,
    load_trusted_keys,
    loose_bundle,
)
from .demo import (
    SAMPLE_EVIDENCE,
    SAMPLE_FILES,
    SAMPLE_KEYS,
    SAMPLE_README,
    TAMPER_MODES,
    build_demo_bundle,
    build_sample_folder,
    sample_readme,
    shell_arg,
)
from .fileio import (
    check_distinct,
    check_output_target,
    read_bytes,
    real_key,
    safe_stream_setup,
    write_text,
)
from .fileio import decode_text as _decode_text
from .importer import SampleImport, import_sample_db
from .inspector import inspect_input, render_text
from .jose import JoseError, parse_compact
from .keys import ROLE_FLAGS, RoleKeys, collect_role_keys
from .report import Report
from .sdjwt import SdJwtError, parse_chain
from .verify import verify_bundle

EXIT_USAGE = cliopts.EXIT_USAGE
MAX_JOBS = batchmod.MAX_JOBS
"""Upper bound of --jobs (the limit of a process pool on Windows)."""
FORMATS = ("text", "md", "json", "issue", "html")
REPORT_EXT = {"text": "txt", "md": "md", "json": "json", "issue": "md", "html": "html"}
_SHELL_SAFE = re.compile(r"[A-Za-z0-9_./:\\=+-]+")

_LOOSE = cliopts.LOOSE_MEMBERS
_ROLE_DEST = cliopts.ROLE_DEST

EXIT_CODES = """\
exit codes of demo, verify, assess and record make:
  0  VERIFIED (a batch or an assessment: every bundle)
  1  FAILED (a batch or an assessment: at least one bundle)
  3  INCOMPLETE (a batch or an assessment: at least one bundle, none FAILED)
  2  usage error or unreadable input (a batch or an assessment: at least one
     file could not be read; this outranks 1 and 3)
exit codes of record check:
  0  the record is valid and the re-run reproduced it
  1  the record is valid, but the bundle, the keys, the archive or the re-run differ
  3  the record is valid, but it was not re-run (bundle or keys not given)
  4  the signature is not valid, or it was made by another key than --signer-key
  2  usage error or unreadable input
pack, inspect, explain and record new-key exit with 0, or 2 for a usage error or
unreadable input."""
"""The exit-code table printed by ``ap2-evidence --help`` (the README has the same table)."""

_VERDICT_EXITS = "Exit codes: 0 VERIFIED, 1 FAILED, 3 INCOMPLETE"
_TOOL_EXITS = "Exit codes: 0 done, 2 usage error or unreadable input."


def _setup_streams() -> None:
    """Never fail on characters the console code page (e.g. cp949) cannot show."""
    safe_stream_setup()


def _read_bytes(path: str, what: str) -> bytes:
    return read_bytes(path, what, MAX_BUNDLE_BYTES)


def decode_text(data: bytes, what: str) -> str:
    """Decode a text file: UTF-8 (BOM optional), or UTF-16 with a BOM (PowerShell 5.1 ``>``).

    Raises:
        InputError: If the bytes are neither.
    """
    return _decode_text(data, what)


def _read_text(path: str, what: str) -> str:
    return decode_text(_read_bytes(path, what), f"{what} {path}")


def _emit(text: str, out: str | None, verdict: str | None = None) -> None:
    if out is None:
        sys.stdout.write(text)
        sys.stdout.flush()
        return
    write_text(out, text)
    print(f"wrote {out}" + (f" (VERDICT: {verdict})" if verdict else ""), file=sys.stderr)


def _render(report: Report, fmt: str, command: str) -> str:
    if fmt == "json":
        return report.to_json()
    if fmt == "md":
        return report.to_markdown()
    if fmt == "issue":
        return report.to_issue(command)
    if fmt == "html":
        _require_html()
        html: str = report.to_html()  # type: ignore[attr-defined,unused-ignore]
        return html
    return report.to_text()


def _require_html() -> None:
    if not hasattr(Report, "to_html"):
        raise InputError(
            "--format html is not available in this installation (Report.to_html is "
            "missing); use --format md or text"
        )


def _parse_at(value: str | None) -> int | None:
    return cliopts.parse_at(value)


def _trusted(args: argparse.Namespace) -> KeyStore | None:
    return cliopts.read_trusted(args)[0]


def _expected(args: argparse.Namespace) -> dict[str, dict[str, str]]:
    return cliopts.expected_values(args)


def _command_summary(args: argparse.Namespace) -> str:
    parts = [args.command]
    if args.command == "demo" and args.tamper:
        parts += ["--tamper", args.tamper]
    if args.command == "verify":
        parts.append("BUNDLE" if args.bundle else "(loose files)")
        for name in ("checkout_mandate", "payment_mandate", "checkout_receipt", "payment_receipt"):
            if getattr(args, name, None):
                parts.append(f"--{name.replace('_', '-')} FILE")
        if args.trusted_keys:
            parts.append("--trusted-keys FILE")
        for role, dest in _ROLE_DEST.items():
            if getattr(args, dest, None):
                parts.append(f"{ROLE_FLAGS[role]} FILE")
        if args.skew != cliopts.DEFAULT_SKEW:
            parts += ["--skew", str(args.skew)]
        if args.at:
            parts += ["--at", args.at]
        for kind in ("checkout", "payment"):
            for claim in ("aud", "nonce"):
                if getattr(args, f"expect_{kind}_{claim}", None) is not None:
                    parts.append(f"--expect-{kind}-{claim} VALUE")
        if getattr(args, "require_pinned", False):
            parts.append("--require-pinned")
        for name, shown in (
            ("expect_agent_key", "--expect-agent-key FILE"),
            ("expect_checkout_id", "--expect-checkout-id ID"),
            ("expect_merchant_id", "--expect-merchant-id ID"),
            ("expect_total", "--expect-total AMOUNT"),
            ("prior_total", "--prior-total AMOUNT"),
        ):
            if getattr(args, name, None):
                parts.append(shown)
        if getattr(args, "prior_uses", None) is not None:
            parts += ["--prior-uses", str(args.prior_uses)]
        for ctype in getattr(args, "require_constraint", None) or []:
            parts += ["--require-constraint", ctype]
        if getattr(args, "link_payments", False):
            parts.append("--link-payments")
    parts += ["--format", args.format]
    return " ".join(parts)


def cmd_sample_folder(args: argparse.Namespace) -> int:
    """Run ``demo --sample-folder DIR``: write the sample evidence folder and its keys file."""
    for flag, value in (
        ("--tamper", args.tamper),
        ("--out", args.out),
        ("--save-bundle", args.save_bundle),
    ):
        if value:
            raise InputError(f"--sample-folder writes files only; it cannot be used with {flag}")
    if args.format != "text":
        raise InputError("--sample-folder writes files only; it cannot be used with --format")
    root = Path(args.sample_folder)
    if root.exists() and not root.is_dir():
        raise InputError(f"--sample-folder {args.sample_folder}: exists and is not a folder")
    evidence = root / SAMPLE_EVIDENCE
    targets = [evidence / name for name, _what in SAMPLE_FILES]
    targets += [root / SAMPLE_KEYS, root / SAMPLE_README]
    existing = [t for t in targets if t.exists()]
    if existing and not args.force:
        shown = ", ".join(str(t) for t in existing[:3])
        more = f" and {len(existing) - 3} more" if len(existing) > 3 else ""
        raise InputError(
            f"--sample-folder {args.sample_folder}: {len(existing)} of the files it writes "
            f"exist already ({shown}{more}); nothing was written. Choose a new folder, or add "
            "--force to replace them"
        )
    if any(t.is_dir() for t in existing):
        raise InputError(f"--sample-folder {args.sample_folder}: a file it writes is a folder")
    bundles, trusted = build_sample_folder()
    try:
        evidence.mkdir(parents=True, exist_ok=True)
        for name, _what in SAMPLE_FILES:
            write_text(
                str(evidence / name), json.dumps(bundles[name], indent=2, ensure_ascii=True) + "\n"
            )
        write_text(str(root / SAMPLE_KEYS), json.dumps(trusted, indent=2) + "\n")
        write_text(str(root / SAMPLE_README), sample_readme(str(evidence), str(root / SAMPLE_KEYS)))
        ev, keys = shell_arg(str(evidence)), shell_arg(str(root / SAMPLE_KEYS))
    except OSError as exc:
        raise InputError(f"--sample-folder {args.sample_folder}: cannot write: {exc}") from None
    others = sorted(
        p.name for p in evidence.iterdir() if p.is_file() and p.name not in dict(SAMPLE_FILES)
    )
    lines = [
        f"ap2-evidence demo: wrote a sample evidence folder: {len(SAMPLE_FILES)} bundles in "
        f"{evidence}, their keys in {root / SAMPLE_KEYS} (throwaway keys made for this folder; "
        "not real transactions).",
        "",
        "What each file shows:",
        *(f"  {name}: {what}" for name, what in SAMPLE_FILES),
        "",
        "Try:",
        f"  ap2-evidence assess {ev} --trusted-keys {keys}",
        f"  ap2-evidence verify {ev} --link-payments --trusted-keys {keys}",
    ]
    if others:
        lines += [
            "",
            f"note: {evidence} also holds {len(others)} other file(s) ({', '.join(others[:3])}"
            f"{' ...' if len(others) > 3 else ''}); runs over the folder read them too.",
        ]
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    """Run the ``demo`` command."""
    if args.sample_folder:
        return cmd_sample_folder(args)
    if args.force:
        raise InputError("--force is used only with --sample-folder")
    check_distinct([("--out", args.out), ("--save-bundle", args.save_bundle)], [])
    check_output_target("--save-bundle", args.save_bundle)
    check_output_target("--out", args.out)
    bundle = build_demo_bundle(args.tamper)
    scenario = TAMPER_MODES[args.tamper] if args.tamper else "a valid transaction"
    print(f"ap2-evidence demo: {scenario}", file=sys.stderr)
    if args.save_bundle:
        _emit(json.dumps(bundle, indent=2, ensure_ascii=True) + "\n", args.save_bundle)
    report = verify_bundle(bundle)
    _emit(_render(report, args.format, _command_summary(args)), args.out, report.verdict)
    return report.exit_code


def read_loose_files(args: argparse.Namespace) -> dict[str, tuple[str, str]]:
    """Read the ``--checkout-mandate`` ... ``--payment-receipt`` files given on the command line.

    Shared by ``verify`` and ``pack``. Returns ``{member: (path, text)}`` with the text as
    decoded (UTF-8 or UTF-16 with BOM), not yet stripped.
    """
    out: dict[str, tuple[str, str]] = {}
    for name in _LOOSE:
        path = getattr(args, name, None)
        if path is not None:
            out[name] = (path, _read_text(path, name.replace("_", " ")))
    return out


def _input_files(args: argparse.Namespace) -> list[tuple[str, str]]:
    return cliopts.input_files(args)


def _is_batch(args: argparse.Namespace) -> bool:
    paths: list[str] = args.bundle
    if len(paths) > 1 or args.out_dir or args.summary_csv:
        return True
    return bool(paths) and paths[0] != "-" and Path(paths[0]).is_dir()


def cmd_verify(args: argparse.Namespace) -> int:
    """Run the ``verify`` command (one bundle, loose token files, or a batch)."""
    loose_given = [n for n in _LOOSE if getattr(args, n) is not None]
    if args.bundle and loose_given:
        raise InputError(
            "give either a bundle file or --checkout-mandate/--payment-mandate files, not both"
        )
    if not args.bundle and not loose_given:
        raise InputError(
            "nothing to verify: give a bundle file (or '-' for stdin), a folder of bundles, or "
            "loose token files; 'ap2-evidence pack' builds a bundle from loose files"
        )
    cliopts.check_skew(args)
    if args.recursive and not args.bundle:
        raise InputError("--recursive needs a folder of bundles")
    check_distinct([("--out", args.out), ("--summary-csv", args.summary_csv)], _input_files(args))
    at = _parse_at(args.at)
    if args.bundle and _is_batch(args):
        return _verify_batch(args, at)
    batch_only = getattr(args, "link_payments", False) or getattr(args, "jobs", 1) != 1
    if batch_only and args.bundle and args.bundle[0] != "-" and not Path(args.bundle[0]).exists():
        raise InputError(
            f"nothing to verify: {args.bundle[0]} not found; check the path and the current "
            "directory"
        )
    if args.recursive:
        raise InputError("--recursive needs a folder of bundles, not a single file")
    for flag, given, why in (
        (
            "--link-payments",
            getattr(args, "link_payments", False),
            "linking reads several bundles together and needs more than one bundle",
        ),
        ("--jobs", getattr(args, "jobs", 1) != 1, "it verifies several bundles in parallel"),
    ):
        if given:
            shown = "one bundle file" if args.bundle else "loose token files"
            raise InputError(
                f"{flag} needs a batch run: {why}, and this run has {shown}; give a folder or "
                "several bundle files"
            )
    opts = cliopts.verifier_options(args)
    trusted = _trusted(args)
    if args.bundle:
        path = args.bundle[0]
        report = cliopts.verify_bundle_bytes(
            cliopts.read_bundle_file(path),
            cliopts.bundle_where(path),
            trusted_keys=trusted,
            skew=args.skew,
            at=at,
            **opts,
        )
    else:
        loose = read_loose_files(args)
        bundle = loose_bundle({n: text for n, (_p, text) in loose.items()})
        report = verify_bundle(bundle, trusted_keys=trusted, skew=args.skew, at=at, **opts)
    _emit(_render(report, args.format, _command_summary(args)), args.out, report.verdict)
    return report.exit_code


def _report_renderer(args: argparse.Namespace) -> Any:
    """The per-bundle report renderer of a batch run (module level, so a worker can use it)."""
    command = _command_summary(args)

    def render(r: Report) -> str:
        return _render(r, args.format, command)

    return render


def _check_report_targets(
    items: list[batchmod.Item], out_dir: Path, ext: str, args: argparse.Namespace
) -> None:
    """Refuse a run whose ``--out-dir`` reports would replace an input file or ``--out``.

    Raises:
        InputError: Naming the report file and the input.
    """
    inputs = [(i.display, i.path) for i in items] + [
        (flag, p) for flag, p in cliopts.input_files(args)
    ]
    inputs += [(f, p) for f, p in (("--out", args.out), ("--summary-csv", args.summary_csv)) if p]
    keys = {real_key(p): flag for flag, p in inputs}
    for name in batchmod.report_names(items, ext):
        target = str(out_dir / name)
        flag = keys.get(real_key(target))
        if flag is not None:
            raise InputError(
                f"--out-dir {out_dir} would write the report {name} over {flag}; writing it "
                "would destroy that file, so choose another output folder"
            )


def _verify_batch(args: argparse.Namespace, at: int | None) -> int:
    if "-" in args.bundle:
        raise InputError("'-' (stdin) can only be used for a single bundle, not in a batch")
    cliopts.check_batch_options(args, "a batch run")
    if args.format == "html":
        _require_html()
    trusted = _trusted(args)
    cliopts.check_paths_exist(args.bundle, "verify")
    if args.out_dir and Path(args.out_dir).exists() and not Path(args.out_dir).is_dir():
        raise InputError(f"cannot use {args.out_dir} as output folder: it is a file")
    out_dir = Path(args.out_dir) if args.out_dir else None
    items = batchmod.collect(args.bundle, args.recursive, args.out_dir, args.exclude)
    if not items:
        raise InputError(
            f"no .json files found in {', '.join(args.bundle)}"
            + ("" if args.recursive else "; add --recursive to look into subfolders")
        )
    outputs = [("--out", args.out), ("--summary-csv", args.summary_csv)]
    cliopts.check_outputs(outputs, args)
    if out_dir is not None:
        _check_report_targets(items, out_dir, REPORT_EXT[args.format], args)
    if out_dir is not None and not args.force:
        clash = batchmod.existing_reports(items, out_dir, REPORT_EXT[args.format])
        if clash:
            more = f" and {len(clash) - 1} more" if len(clash) > 1 else ""
            raise InputError(
                f"--out-dir {args.out_dir} already holds {clash[0].name}{more}; use an empty "
                "folder, or add --force to replace existing reports"
            )
    result = cliopts.run_batch(
        args,
        items,
        trusted,
        link=args.link_payments,
        out_dir=out_dir,
        ext=REPORT_EXT[args.format],
        render_factory=_report_renderer,
    )
    # the files the run read as bundles (or could not read) are inputs no output may replace;
    # a file that is plainly not a bundle, such as the summary of an earlier run, may be
    cliopts.check_outputs(outputs, args, result.protected(items))
    if not result.rows:
        raise InputError(
            "no evidence bundles found (every .json file lacked bundle_version): "
            + "; ".join(s["file"] for s in result.skipped[:5])
        )
    if not result.verified_rows:
        first = result.rows[0].error or ""
        more = f" (and {len(result.rows) - 1} more unreadable)" if len(result.rows) > 1 else ""
        raise InputError(f"no evidence bundle could be read: {first}{more}")
    summary = (
        batchmod.render_json(result) if args.format == "json" else batchmod.render_text(result)
    )
    if args.summary_csv:
        write_text(args.summary_csv, batchmod.render_csv(result))
        print(f"wrote {args.summary_csv}", file=sys.stderr)
    if out_dir is not None:
        print(
            f"wrote {sum(1 for r in result.rows if r.report)} report(s) to {out_dir}"
            + (
                f"; {result.write_errors} could not be written (see the summary)"
                if result.write_errors
                else ""
            ),
            file=sys.stderr,
        )
    _emit(summary, args.out, result.worst)
    return result.exit_code


# ---------------------------------------------------------------------------------------- pack


def _shell_arg(value: str) -> str:
    if _SHELL_SAFE.fullmatch(value):
        return value
    return '"' + value.replace('"', '\\"') + '"'


UNPARSED = "unparsed"
"""Marker ``pack``'s summary shows for an input that does not parse as the token it should be."""


def _check_mandate(name: str, path: str, text: str) -> tuple[str, list[str]]:
    """Return a description of a mandate chain and warnings (it is packed unchanged)."""
    if text.startswith("{"):
        raise InputError(
            f"{name.replace('_', ' ')} file {path} holds JSON, not an SD-JWT mandate chain; if "
            "it is an evidence bundle, run 'ap2-evidence verify' on it directly"
        )
    try:
        segs = parse_chain(text)
    except SdJwtError as exc:
        return UNPARSED, [
            f"{name} file {path} does not look like an SD-JWT mandate chain ({exc.where}: {exc}); "
            "it was packed as it is, and 'ap2-evidence verify' will report it"
        ]
    return f"{len(segs)} segment(s)", []


def _check_receipt(name: str, path: str, text: str) -> tuple[Any, str, list[str]]:
    """Return what to store for a receipt (the token text, or an unsigned receipt's object)."""
    kind = "checkout" if name.startswith("checkout") else "payment"
    signer = "merchant" if kind == "checkout" else "payment processor"
    value: Any = None
    if text.startswith(("{", '"')):
        try:
            value = strictjson.loads(text, max_bytes=MAX_BUNDLE_BYTES)
            if isinstance(value, str) and value.lstrip().startswith("{"):
                value = strictjson.loads(value, max_bytes=MAX_BUNDLE_BYTES)
        except strictjson.StrictJsonError:
            pass
    if isinstance(value, dict):
        unsigned = (
            f"this flow produced no signed {kind} receipt: {path} holds a plain JSON object, "
            f"not a JWT signed by the {signer}. It was stored as an object so the report can "
            f"show it, but an unsigned receipt proves nothing: the {kind} receipt checks will "
            "be SKIP (unsigned_receipt) and the verdict INCOMPLETE"
        )
        return value, "unsigned JSON object, proves nothing", [unsigned]
    if text.startswith('"'):
        raise InputError(
            f"{name.replace('_', ' ')} file {path} holds a JSON-quoted string; save the bare "
            "token (header.payload.signature) without the quotes"
        )
    if "~" in text:
        swapped = (
            f"{name} file {path} contains '~' like an SD-JWT; receipts are plain JWTs, so "
            "check that the files are not swapped. It was packed as it is, and "
            "'ap2-evidence verify' will report it"
        )
        return text, UNPARSED, [swapped]
    try:
        parse_compact(text)
    except JoseError as exc:
        return (
            text,
            UNPARSED,
            [
                f"{name} file {path} does not look like a signed receipt, which is a JWS "
                f"({exc}); it was packed as it is, and 'ap2-evidence verify' will report it"
            ],
        )
    return text, "JWT", []


def _pack_keys(args: argparse.Namespace, imp: SampleImport | None) -> RoleKeys:
    keys = collect_role_keys(cliopts.role_files(args))
    if args.trusted_keys is not None:
        text = _read_text(args.trusted_keys, "trusted keys file")
        # validates and refuses private keys
        load_trusted_keys(text, f"trusted keys file {args.trusted_keys}")
        value = strictjson.loads(text, max_bytes=MAX_BUNDLE_BYTES)
        keys.add_role_map(value, f"--trusted-keys {Path(args.trusted_keys).name}")
    if imp is not None:
        for role, items in imp.keys.keys.items():
            keys.add(role, items)
    return keys


def cmd_pack(args: argparse.Namespace) -> int:
    """Run the ``pack`` command: assemble a bundle file from loose pieces."""
    slots: dict[str, Any] = {}
    described: dict[str, str] = {}
    warnings: list[str] = []  # about the inputs: printed once each on stderr
    notes: list[str] = []
    imp: SampleImport | None = None
    check_distinct([("--out", args.out), ("--keys-out", args.keys_out)], _input_files(args))
    if args.from_ap2_sample_db:
        if args.checkout_mandate or args.payment_mandate:
            raise InputError(
                "--from-ap2-sample-db takes the mandate chains from the sample directory; do not "
                "also give --checkout-mandate/--payment-mandate (use --checkout/--payment ID to "
                "choose chains there)"
            )
        imp = import_sample_db(args.from_ap2_sample_db, args.checkout, args.payment)
        for chain, member in ((imp.checkout, "checkout_mandate"), (imp.payment, "payment_mandate")):
            if chain is not None:
                slots[member] = chain.text
                _desc, warn = _check_mandate(member, chain.path.name, chain.text)
                described[member] = f"{chain.path.name} ({_desc})"
                warnings += warn
        warnings += imp.warnings
        notes += imp.notes
    elif args.checkout or args.payment:
        raise InputError("--checkout/--payment choose chains inside --from-ap2-sample-db DIR")
    for name, (path, raw) in read_loose_files(args).items():
        text = raw.strip()
        if not text:
            shown = "on stdin" if path == "-" else f"file {path}"
            raise InputError(f"{name.replace('_', ' ')} {shown} is empty; {CHECK_FILE}")
        stored: Any = text
        if name.endswith("_mandate"):
            desc, warn = _check_mandate(name, path, text)
        else:
            stored, desc, warn = _check_receipt(name, path, text)
        warnings += warn
        slots[name] = stored
        described[name] = f"{path} ({desc})" if desc else path
    if not slots:
        raise InputError(
            "nothing to pack: give --checkout-mandate/--payment-mandate (and receipt) files, or "
            "--from-ap2-sample-db DIR"
        )
    keys = _pack_keys(args, imp)
    notes += keys.notes()
    if keys.count() and not (args.keys_out or args.embed_keys):
        raise InputError(
            f"{keys.count()} public key(s) were given or found but would be dropped: add "
            "--keys-out FILE to write them to a trusted-keys file (recommended), or "
            "--embed-keys to put them into the bundle as self-asserted keys"
        )

    expected: dict[str, dict[str, str]] = {}
    sources: list[str] = []
    if imp is not None:
        expected = {k: dict(v) for k, v in imp.expected.items()}
        sources += imp.expected_sources
    for kind, vals in _expected(args).items():
        for claim, value in vals.items():
            expected.setdefault(kind, {})[claim] = value
            sources.append(f"expected.{kind}.{claim}: from --expect-{kind}-{claim}")
    bundle: dict[str, Any] = {"bundle_version": BUNDLE_VERSION}
    for member in ARTIFACTS:
        if member in slots:
            bundle[member] = slots[member]
    if args.embed_keys and keys.count():
        bundle["keys"] = keys.role_map()
    if expected:
        bundle["expected"] = expected
    note = args.note
    if imp is not None:
        auto = (
            f"imported by ap2-evidence pack from an AP2 sample temp-db "
            f"({imp.checkout.id if imp.checkout else 'no checkout'}, "
            f"{imp.payment.id if imp.payment else 'no payment'}); expected values come from the "
            "sample itself"
        )
        note = f"{note} | {auto}" if note else auto
    if note is not None:
        bundle["note"] = note
    write_text(
        args.out, json.dumps(bundle, indent=2, ensure_ascii=True) + "\n", overwrite=args.force
    )
    if args.keys_out and keys.count():
        write_text(
            args.keys_out,
            json.dumps(keys.role_map(), indent=2, ensure_ascii=True) + "\n",
            overwrite=args.force,
        )
    for w in warnings:
        print(f"ap2-evidence: warning: {w}", file=sys.stderr)
    if args.embed_keys and keys.count():
        print(
            f"ap2-evidence: warning: --embed-keys put {keys.count()} public key(s) into the "
            "bundle. Keys inside a bundle are self-asserted: whoever passes the bundle on can "
            "replace them, so a verifier should pin keys from a source they trust with "
            "--trusted-keys.",
            file=sys.stderr,
        )
    sys.stdout.write(_pack_summary(args, described, keys, expected, sources, notes))
    return 0


def _pack_summary(
    args: argparse.Namespace,
    described: dict[str, str],
    keys: RoleKeys,
    expected: dict[str, dict[str, str]],
    sources: list[str],
    notes: list[str],
) -> str:
    lines = [f"wrote {args.out} (bundle_version {BUNDLE_VERSION})"]
    lines.append("included:")
    for member in ARTIFACTS:
        if member in described:
            lines.append(f"  {member:<17} {described[member]}")
    missing = [m for m in ARTIFACTS if m not in described]
    if missing:
        lines.append("missing (the verdict will be INCOMPLETE until they are added):")
        lines += [f"  {m}" for m in missing]
    if not keys.count():
        where = "none given"
    elif args.embed_keys:
        where = "embedded in the bundle (self-asserted)"
        if args.keys_out:
            where += f" and written to {args.keys_out}"
    else:
        where = f"written to {args.keys_out}, not copied into the bundle; pin them at verify time"
    lines.append(f"public keys ({where}):")
    for role in ROLES:
        count = len(keys.keys[role])
        lines.append(f"  {role:<17} {count or 'none: signature checks for this role will be SKIP'}")
    if expected:
        lines.append("expected values (stored in the bundle, so self-asserted):")
        for kind, vals in expected.items():
            for claim, value in vals.items():
                lines.append(f"  {kind + '.' + claim:<17} {value}")
        lines += [f"  source: {s}" for s in sources]
    else:
        lines.append("expected values: none (aud/nonce checks will be SKIP and not required)")
    for n in notes:
        lines.append(f"note: {n}")
    cmd = ["ap2-evidence", "verify", _shell_arg(args.out)]
    if args.keys_out and keys.count():
        cmd += ["--trusted-keys", _shell_arg(args.keys_out)]
    lines.append("next:")
    lines.append("  " + " ".join(cmd))
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------------------- inspect, explain


def cmd_inspect(args: argparse.Namespace) -> int:
    """Run the ``inspect`` command."""
    check_distinct([("--out", args.out)], [("input", args.input)])
    text = _read_text(args.input, "input")
    if not text.strip():
        where = "input on stdin" if args.input == "-" else f"input {args.input}"
        raise InputError(f"{where} is empty; {CHECK_FILE}")
    info = inspect_input(text)
    if info.get("kind") == "unreadable":
        raise InputError(f"cannot decode input: {info.get('error')}")
    if args.format == "json":
        out = json.dumps(info, indent=2, ensure_ascii=True) + "\n"
    else:
        out = render_text(info)
    _emit(out, args.out)
    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    """Run the ``explain`` command."""
    if args.list:
        if args.check_id:
            raise InputError("give either a check ID or --list, not both")
        sys.stdout.write(explainmod.render_list())
        return 0
    if not args.check_id:
        raise InputError("give a check ID such as PM32, or --list to see all checks")
    sys.stdout.write(explainmod.render(explainmod.find(args.check_id)))
    return 0


# ---------------------------------------------------------------------------------------- parser


_Parser = cliopts.Parser

_LOOSE_HELP = (
    "text file holding the {} (UTF-8 or UTF-16 with BOM; surrounding whitespace is ignored)"
)


def _add_loose(p: argparse.ArgumentParser, suffix: str) -> None:
    for flag, what in (
        ("--checkout-mandate", "checkout mandate chain (open~~closed SD-JWT)"),
        ("--payment-mandate", "payment mandate chain (open~~closed SD-JWT)"),
        ("--checkout-receipt", "checkout receipt JWT signed by the merchant"),
        ("--payment-receipt", "payment receipt JWT signed by the payment processor"),
    ):
        p.add_argument(
            flag,
            dest=flag[2:].replace("-", "_"),
            metavar="FILE",
            help=_LOOSE_HELP.format(what) + suffix,
        )


DESCRIPTION = """\
Offline verifier for AP2 v0.2 payment evidence (mandates and receipts).
'ap2-evidence COMMAND --help' describes each command."""


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = _Parser(
        prog="ap2-evidence",
        description=DESCRIPTION,
        epilog=EXIT_CODES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"ap2-evidence {__version__}")
    sub = parser.add_subparsers(
        dest="command", parser_class=_Parser, title="commands", metavar="COMMAND"
    )

    fmt_help = (
        "output format (default: text); 'issue' is a short Markdown block to paste into a "
        "GitHub issue; 'html' is a standalone page"
    )
    demo = sub.add_parser(
        "demo",
        help="build a demo transaction with fresh keys and verify it",
        description="Build a complete AP2 v0.2 demo transaction (checkout and payment mandates "
        "and\n"
        "both receipts, in the upstream wire format) with freshly generated keys, and verify it.\n"
        "With --tamper, one dispute scenario is applied first, so you can see how the report\n"
        "names the broken link.",
        epilog="--tamper scenarios:\n"
        "  amount      the agent validly signs USD 250.00 when the user allowed at most USD "
        "200.00 and\n"
        "              the checkout total is USD 199.00; every signature is valid\n"
        "  receipt     a validly signed receipt that belongs to a different mandate\n"
        "  disclosure  an allowed-merchant entry is swapped after the mandate was issued\n"
        "  key         the closed payment mandate is signed by a key other than the one the "
        "user bound\n\n"
        f"{_VERDICT_EXITS}, 2 usage error.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    demo.add_argument(
        "--tamper",
        choices=sorted(TAMPER_MODES),
        help="apply a dispute scenario (see below)",
    )
    demo.add_argument("--format", choices=FORMATS, default="text", help=fmt_help)
    demo.add_argument(
        "--out", metavar="FILE", help="write the report to FILE (UTF-8; replaced if it exists)"
    )
    demo.add_argument(
        "--save-bundle",
        metavar="FILE",
        help="also write the demo bundle to FILE (replaced if it exists)",
    )
    demo.add_argument(
        "--sample-folder",
        metavar="DIR",
        help=f"instead, write a sample evidence folder: {len(SAMPLE_FILES)} bundles signed with "
        f"one set of throwaway keys in DIR/{SAMPLE_EVIDENCE} (good payments, copies, a checkout "
        "paid twice, a payment over its limit, a missing receipt, a tampered file, a declined "
        f"payment, a budget exceeded) and their keys in DIR/{SAMPLE_KEYS}, to try assess and "
        "verify --link-payments on; nothing is verified",
    )
    demo.add_argument(
        "--force",
        action="store_true",
        help="with --sample-folder: replace files of an earlier sample folder (without it, "
        "nothing is written if any of the files exists)",
    )
    demo.set_defaults(func=cmd_demo)

    ver = sub.add_parser(
        "verify",
        help="check one payment's evidence (a bundle or token files), or a folder",
        description="Verify one evidence bundle, loose token files, or a batch of bundles. "
        "Several BUNDLE paths or a folder start a batch run: one summary line per bundle and "
        "the worst exit code over all of them (2 unreadable > 1 FAILED > 3 INCOMPLETE > 0).",
        epilog=f"{_VERDICT_EXITS}, 2 usage error or unreadable input.",
        formatter_class=cliopts.HelpFormatter,
    )
    ver.add_argument(
        "bundle",
        nargs="*",
        metavar="BUNDLE",
        help="bundle JSON file, '-' for stdin, or a folder (all *.json bundles in it)",
    )
    _add_loose(ver, "; use instead of a bundle")
    cliopts.add_keys(ver)
    cliopts.add_expect(ver, "takes precedence over expected in the bundle")
    cliopts.add_time(ver)
    ver.add_argument("--format", choices=FORMATS, default="text", help=fmt_help)
    ver.add_argument(
        "--out",
        metavar="FILE",
        help="write the report (in a batch: the summary) to FILE (UTF-8; replaced if it exists)",
    )
    cliopts.add_arguments(ver)
    batch = ver.add_argument_group("batch runs")
    batch.add_argument(
        "--recursive", action="store_true", help="also look into subfolders of a folder"
    )
    cliopts.add_exclude(batch)
    batch.add_argument(
        "--out-dir",
        metavar="DIR",
        help="write one report per bundle into DIR, in --format (text, md, json, issue, html); "
        "created when there is a report to write; existing reports are not replaced unless "
        "--force is given",
    )
    batch.add_argument(
        "--summary-csv",
        metavar="FILE",
        help="also write the summary table as CSV to FILE (replaced if it exists)",
    )
    batch.add_argument("--force", action="store_true", help="replace existing reports in --out-dir")
    cliopts.add_linking(batch, default=False)
    ver.set_defaults(func=cmd_verify)

    assessmod.add_parser(sub)
    recordmod.add_parser(sub)

    pack = sub.add_parser(
        "pack",
        help="assemble a bundle from token files, key files or an AP2 sample",
        description="Assemble an evidence bundle from loose pieces, so you never write bundle "
        "JSON by hand. Tokens are copied byte for byte (only surrounding whitespace is removed). "
        "Public keys are NOT put into the bundle unless you ask: they go to a separate "
        "trusted-keys file (--keys-out) that you pin at verify time.",
        epilog="Example: ap2-evidence pack --checkout-mandate chk.txt --payment-mandate pay.txt "
        "--issuer-key issuer.pem --merchant-key merchant.pem --keys-out keys.json --out "
        f"bundle.json. {_TOOL_EXITS}",
    )
    pack.add_argument(
        "--out",
        required=True,
        metavar="FILE",
        help="bundle file to write (an existing file is not replaced unless --force is given)",
    )
    pack.add_argument(
        "--force", action="store_true", help="replace --out / --keys-out if they exist"
    )
    _add_loose(pack, "")
    src = pack.add_argument_group("AP2 sample import")
    src.add_argument(
        "--from-ap2-sample-db",
        metavar="DIR",
        help="take the mandate chains, public keys and payment nonce from the directory the "
        "official AP2 Python samples write (TEMP_DB_DIR, default .temp-db); receipts are not "
        "stored there, give them with the receipt flags",
    )
    src.add_argument(
        "--checkout", metavar="ID", help="with --from-ap2-sample-db: the chk_... chain to use"
    )
    src.add_argument(
        "--payment", metavar="ID", help="with --from-ap2-sample-db: the pay_... chain to use"
    )
    keys = pack.add_argument_group("keys")
    cliopts.add_keys(keys, "copied to --keys-out (or embedded with --embed-keys)")
    keys.add_argument(
        "--keys-out",
        metavar="FILE",
        help="write the public keys to FILE as a trusted-keys file for verify --trusted-keys "
        "(an existing file is not replaced unless --force is given)",
    )
    keys.add_argument(
        "--embed-keys",
        action="store_true",
        help="also put the public keys into the bundle (they are then self-asserted: whoever "
        "holds the bundle can replace them)",
    )
    cliopts.add_expect(pack, "stored in the bundle's expected member")
    pack.add_argument("--note", metavar="TEXT", help="free text stored in the bundle")
    pack.set_defaults(func=cmd_pack)

    ins = sub.add_parser(
        "inspect",
        help="decode a token, chain, receipt or bundle without judging it",
        description="Decode a token, a mandate chain, a receipt or a bundle and show what it "
        "holds, without verifying anything.",
        epilog=_TOOL_EXITS,
    )
    ins.add_argument("input", metavar="TOKEN_OR_BUNDLE_FILE", help="file, or '-' for stdin")
    ins.add_argument("--format", choices=("text", "json"), default="text", help="output format")
    ins.add_argument("--out", metavar="FILE", help="write the output to FILE (UTF-8)")
    ins.set_defaults(func=cmd_inspect)

    exp = sub.add_parser(
        "explain",
        help="explain what a check ID (such as PM32 or LK02) verifies",
        description="Explain one check: what it verifies, why it matters, whether it is "
        "required, the worst status it can produce, and the upstream spec reference. The "
        "checks across bundles (LK01-LK04) are listed separately.",
        epilog=_TOOL_EXITS,
    )
    exp.add_argument(
        "check_id", nargs="?", metavar="CHECK_ID", help="for example PM32, cr04 or LK02"
    )
    exp.add_argument("--list", action="store_true", help="list all checks")
    exp.set_defaults(func=cmd_explain)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point of the ``ap2-evidence`` command; returns the exit code."""
    _setup_streams()
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
    if not getattr(args, "func", None):
        parser.print_help(sys.stderr)
        return EXIT_USAGE
    try:
        code: int = args.func(args)
    except InputError as exc:
        print(f"ap2-evidence: error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:  # pragma: no cover
        return 130
    except MemoryError:  # pragma: no cover
        print("ap2-evidence: error: out of memory; the input is too large", file=sys.stderr)
        return EXIT_USAGE
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
