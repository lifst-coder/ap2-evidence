"""Signed verification records and re-verification archives: ``ap2-evidence record``.

A verification record is a compact JWS (ES256) over a JSON *statement* that names exactly
which bytes were verified (SHA-256 of the bundle file), with which pinned keys (RFC 7638
thumbprints), with which options, by which tool version, and what the result was (verdict,
outcome, key trust, every check's status and reason code, and the SHA-256 of the canonical
JSON report). The signer's public key travels in the JWS header. See
``docs/verification-record.md`` and ``schemas/record.schema.json``.

What a record does not do: the time in it is the signer's own clock, not an independent
timestamp; it shows what the tool found for these bytes with these keys, not that the keys
belong to the parties named; and a record signed by a party to a dispute is that party's
statement.

Sub-verbs: ``record make`` (verify and sign, optionally write a zip archive holding
everything needed to re-verify), ``record check`` (check the signature, the bundle bytes,
the keys, and re-run the verification with the recorded options) and ``record new-key``.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import io
import json
import os
import re
import stat
import struct
import sys
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from . import cliopts, strictjson
from ._version import __version__
from .bundle import (
    MAX_BUNDLE_BYTES,
    ROLES,
    TRUSTED,
    InputError,
    KeyStore,
    load_trusted_keys,
    parse_bundle_text,
)
from .checks import UPSTREAM_COMMIT, UPSTREAM_REPO
from .fileio import (
    check_distinct,
    decode_text,
    long_path,
    os_error_reason,
    read_bytes,
    safe_stream_setup,
    write_text,
)
from .jose import (
    MAX_TOKEN_CHARS,
    CompactJws,
    JoseError,
    b64url_decode,
    jwk_thumbprint,
    load_public_jwk,
    parse_compact,
    payload_bytes,
    sign_es256_bytes,
    verify_es256,
)
from .jose import public_jwk as _public_jwk
from .keys import (
    MAX_KEY_FILE_BYTES,
    generate_signing_key,
    load_key_file,
    load_signing_key,
    signing_key_pem,
)
from .report import Report, clean
from .verify import verify_bundle

RECORD_VERSION = "ap2-evidence-record/2"
"""Value of the statement's ``record_version``; the only one this release reads."""

DEFAULT_OPTIONS: dict[str, Any] = {
    "skew_seconds": cliopts.DEFAULT_SKEW,
    "at": None,
    "require_pinned": False,
    "expected": {},
    "history": {},
}
"""The statement ``options`` of a plain ``verify BUNDLE --trusted-keys KEYS`` run."""

JWK_MEMBERS = frozenset({"crv", "kty", "x", "y"})
"""The only members of the record header's ``jwk``."""

RECORD_TYP = "ap2-evidence-record+jws"
"""Value of the JWS header ``typ``."""

CANONICALISATION = "ap2-evidence-c14n/1"
"""Name of the canonical JSON form defined by :func:`canonical_json`."""

REPORT_OMITTED = ("generated_at",)
"""Report members removed before the report is hashed (they change from run to run)."""

HEADER_MEMBERS = frozenset({"alg", "typ", "kid", "jwk"})
"""The only JWS header members a record may have."""

TIME_SOURCE = "signer_clock"
"""Value of ``time_source``: ``verified_at`` is the signing computer's own clock."""

SCOPE = (
    "This statement says what ap2-evidence found when it verified the bundle whose SHA-256 is "
    "given here, with the pinned keys and options listed. verified_at is the signer's own "
    "clock, not an independent timestamp. The statement does not show that the keys belong "
    "to the parties named, and a statement signed by a party to a dispute is that party's "
    "statement."
)
"""Fixed sentence stored in every statement, so a reader of the raw JSON sees the limits."""

LIMITS = (
    "The time in the record is the signer's own clock, not an independent timestamp.",
    "A record shows what the tool found for these bytes with these keys; it does not show "
    "that the keys belong to the parties named.",
    "A record signed by a party to the dispute is that party's statement.",
)
"""The limits printed by ``record make`` and ``record check``."""

EXIT_REPRODUCED = 0
EXIT_DIFFERENT = 1
EXIT_USAGE = 2
EXIT_NOT_RERUN = 3
EXIT_SIGNATURE = 4

MAX_RECORD_BYTES = MAX_TOKEN_CHARS + 2
"""Size cap for a record file (one compact JWS, plus a line break)."""

MAX_ARCHIVE_BYTES = 8 * MAX_BUNDLE_BYTES
"""Size cap for an archive file (64 MiB)."""

MAX_MEMBER_BYTES = 2 * MAX_BUNDLE_BYTES
"""Size cap for one uncompressed archive member (16 MiB); ``bundle.json`` is capped at the
bundle limit and key files at the key file limit."""

MAX_MEMBERS = 16
"""Most members an archive may have."""

MAX_RATIO = 200
"""Largest accepted compression ratio for a member larger than :data:`RATIO_FLOOR`."""

RATIO_FLOOR = 1024 * 1024

ZIP_TIME = (1980, 1, 1, 0, 0, 0)
"""Fixed modification time of every archive member (the earliest a zip can hold)."""

M_MANIFEST = "MANIFEST.txt"
M_RECORD = "record.jws"
M_BUNDLE = "bundle.json"
M_TRUSTED = "trusted-keys.json"
M_PINNED = "pinned-keys.json"
M_REPORT_JSON = "report.json"
M_REPORT_HTML = "report.html"
ARCHIVE_MEMBERS = (
    M_MANIFEST,
    M_RECORD,
    M_BUNDLE,
    M_TRUSTED,
    M_PINNED,
    M_REPORT_JSON,
    M_REPORT_HTML,
)
"""Archive member names, in the order they are written. No other name is ever read."""

_MEMBER_LIMITS = {M_BUNDLE: MAX_BUNDLE_BYTES, M_TRUSTED: MAX_BUNDLE_BYTES}

# --------------------------------------------------------------------------- canonical JSON


def canonical_json(value: Any) -> bytes:
    """The canonical JSON bytes of ``value`` (``ap2-evidence-c14n/1``).

    Rule: UTF-8 bytes of ``json.dumps(value, sort_keys=True, separators=(",", ":"),
    ensure_ascii=True, allow_nan=False)``. So: no whitespace outside strings; object members
    sorted by key, comparing keys as sequences of Unicode code points; in strings, quotation
    mark, backslash, backspace, form feed, line feed, carriage return and tab as their
    two-character backslash escapes, and every other character outside U+0020..U+007E as a
    backslash-u escape with four lowercase hex digits (a UTF-16 surrogate pair above
    U+FFFF); integers in decimal without leading zeros; ``true``,
    ``false``, ``null``. The output is pure ASCII. The documents hashed by this tool contain
    no floating-point numbers; if one did, it would be written as Python's ``repr``.

    Raises:
        ValueError: For NaN or infinity, or a value JSON cannot represent.
    """
    text = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return text.encode("ascii")


def sha256_hex(data: bytes) -> str:
    """Lowercase hex SHA-256."""
    return hashlib.sha256(data).hexdigest()


def report_digest(report_dict: dict[str, Any]) -> str:
    """SHA-256 (hex) of the canonical JSON of a report dict without :data:`REPORT_OMITTED`."""
    trimmed = {k: v for k, v in report_dict.items() if k not in REPORT_OMITTED}
    return sha256_hex(canonical_json(trimmed))


def _utc_now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


_clock: Callable[[], _dt.datetime] = _utc_now
"""Source of ``verified_at``; tests replace it to get fixed statements."""


def _rfc3339(when: _dt.datetime) -> str:
    if when.tzinfo is None:
        raise ValueError("verification time must be timezone-aware")
    utc = when.astimezone(_dt.timezone.utc).replace(microsecond=0)
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- statement


def pinned_entries(store: KeyStore | None) -> list[tuple[str, dict[str, Any]]]:
    """``(role, JWK)`` of every pinned key in ``store``, in the store's order."""
    if store is None:
        return []
    return [(e.role, dict(e.key.jwk)) for e in store.entries if e.provenance == TRUSTED]


def key_list(store: KeyStore | None) -> list[dict[str, Any]]:
    """The statement's ``trusted_keys.keys``: role, kid and thumbprint, sorted, no duplicates."""
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []
    for role, jwk in pinned_entries(store):
        thumb = jwk_thumbprint(jwk)
        if (role, thumb) in seen:
            continue
        seen.add((role, thumb))
        kid = jwk.get("kid")
        out.append(
            {"role": role, "kid": kid if isinstance(kid, str) else None, "thumbprint": thumb}
        )
    return sorted(out, key=lambda k: (ROLES.index(k["role"]), k["thumbprint"]))


def pinned_keys_file(store: KeyStore | None) -> bytes | None:
    """A trusted-keys file (``{"role": [JWK, ...]}``) holding every pinned key, or None."""
    entries = pinned_entries(store)
    if not entries:
        return None
    by_role: dict[str, list[dict[str, Any]]] = {}
    for role, jwk in entries:
        by_role.setdefault(role, []).append(jwk)
    return (json.dumps(by_role, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def normalise_options(skew: int, at: int | None, opts: dict[str, Any]) -> dict[str, Any]:
    """The statement's ``options``: exactly the keyword arguments given to ``verify_bundle``.

    ``opts`` is what :func:`ap2_evidence.cliopts.verifier_options` returned (already
    parsed: amounts as ``{"amount", "currency"}`` with an upper-case code, ``--at`` as Unix
    seconds, constraint types de-duplicated in the order given).
    """
    return {
        "skew_seconds": skew,
        "at": at,
        "require_pinned": bool(opts.get("require_pinned", False)),
        "expected": dict(opts.get("expected") or {}),
        "history": dict(opts.get("history") or {}),
    }


def verify_kwargs(store: KeyStore | None, options: dict[str, Any]) -> dict[str, Any]:
    """The keyword arguments of ``verify_bundle`` for a statement's ``options``."""
    return {
        "trusted_keys": store,
        "skew": options["skew_seconds"],
        "at": options["at"],
        "expected": options["expected"] or None,
        "history": options["history"] or None,
        "require_pinned": options["require_pinned"],
    }


def run_verification(bundle: Any, store: KeyStore | None, options: dict[str, Any]) -> Report:
    """Run :func:`ap2_evidence.verify.verify_bundle` with a statement's ``options``.

    The bundle is verified alone: a record never holds results across bundles.

    Raises:
        InputError: If the options are not accepted by the verifier.
    """
    return verify_bundle(bundle, **verify_kwargs(store, options))


def result_of(report: Report) -> dict[str, Any]:
    """The statement's ``result`` member for a report."""
    return {
        "verdict": report.verdict,
        "outcome": report.outcome,
        "key_trust": report.key_trust,
        "exit_code": report.exit_code,
        "summary": report.summary(),
        "checks": [{"id": c.id, "status": c.status, "reason": c.reason} for c in report.checks],
    }


def report_files(report: Report, pinned_file: bytes | None) -> dict[str, bytes]:
    """The files ``record make`` writes into an archive next to the record and the inputs.

    Their hashes are part of the signed statement (``files``), so a reader who opens one
    of them from an archive can check that it is the one the signer wrote.
    """
    out = {M_REPORT_JSON: report.to_json().encode("ascii")}
    out[M_REPORT_HTML] = report.to_html().encode("utf-8")
    if pinned_file is not None:
        out[M_PINNED] = pinned_file
    return out


def file_list(files: dict[str, bytes]) -> list[dict[str, Any]]:
    """The statement's ``files``: name, SHA-256 and size of each, in archive order."""
    return [
        {"name": n, "sha256": sha256_hex(files[n]), "size": len(files[n])}
        for n in ARCHIVE_MEMBERS
        if n in files
    ]


# --------------------------------------------------------------------------- options in words


def _at_text(at: Any) -> str:
    try:
        when = _dt.datetime.fromtimestamp(at, _dt.timezone.utc)
    except (OverflowError, OSError, ValueError, TypeError):
        return f"Unix time {at}"
    return f"{when.strftime('%Y-%m-%dT%H:%M:%SZ')} (Unix time {at})"


def _amount_text(value: Any) -> str:
    if (
        isinstance(value, dict)
        and isinstance(value.get("amount"), int)
        and isinstance(value.get("currency"), str)
    ):
        return f"{value['amount']} minor units of {clean(value['currency'], 8)}"
    return clean(json.dumps(value, sort_keys=True), 80)


_EXPECTED_WORDS = {
    "checkout_id": "checkout id (--expect-checkout-id)",
    "merchant_id": "merchant id (--expect-merchant-id)",
    "total": "checkout total (--expect-total)",
    "require_constraints": "required constraint types (--require-constraint)",
    "agent_key": "agent key (--expect-agent-key)",
}


def option_rows(options: dict[str, Any]) -> list[tuple[bool, str, str]]:
    """Every option of a statement in plain words: ``(differs from default, line, short)``.

    ``short`` is the phrase used when the options that differ are summed up on one line.
    Values come from the record, so they are shown cleaned and shortened.
    """
    d = DEFAULT_OPTIONS
    rows: list[tuple[bool, str, str]] = []
    skew = options["skew_seconds"]
    rows.append(
        (
            skew != d["skew_seconds"],
            f"time tolerance (--skew): {skew} seconds"
            + (
                " (the default)" if skew == d["skew_seconds"] else f" (default {d['skew_seconds']})"
            ),
            f"time tolerance {skew} seconds (default {d['skew_seconds']})",
        )
    )
    at = options["at"]
    if at is None:
        rows.append(
            (
                False,
                "time of verification (--at): not given, so whether the mandates were valid at "
                "a given time was not checked (the default)",
                "",
            )
        )
    else:
        rows.append(
            (
                True,
                f"time of verification (--at): {_at_text(at)} (default: not given)",
                f"verification time set to {_at_text(at)} (default: not given)",
            )
        )
    rp = options["require_pinned"]
    rows.append(
        (
            rp != d["require_pinned"],
            "only pinned keys accepted (--require-pinned): "
            + ("yes (default: no)" if rp else "no (the default)"),
            "only pinned keys accepted (default: no)",
        )
    )
    expected = options["expected"]
    if not expected:
        rows.append(
            (
                False,
                "expectations of the person who ran it (--expect-..., --require-constraint): "
                "none (the default)",
                "",
            )
        )
    for name in sorted(expected):
        value = expected[name]
        if name in ("checkout", "payment") and isinstance(value, dict):
            for claim in sorted(value):
                label = f"expected {name} mandate {clean(claim, 10)} (--expect-{name}-{claim})"
                text = clean(value[claim], 80) if isinstance(value[claim], str) else "?"
                rows.append((True, f"{label}: {text!r} (default: none)", f"{label} {text!r}"))
            continue
        label = _EXPECTED_WORDS.get(name, clean(name, 40))
        if name == "total":
            text = _amount_text(value)
        elif name == "agent_key" and isinstance(value, dict):
            try:
                text = "key thumbprint " + jwk_thumbprint(value)
            except (TypeError, ValueError):
                text = "a key"
        elif isinstance(value, list):
            text = ", ".join(clean(x, 40) for x in value if isinstance(x, str))
        else:
            text = repr(clean(value, 80)) if isinstance(value, str) else "?"
        rows.append((True, f"{label}: {text} (default: none)", f"{label} {text}"))
    history = options["history"]
    if "prior_total" not in history and "prior_uses" not in history:
        rows.append(
            (
                False,
                "earlier spend under the mandate (--prior-total, --prior-uses): not given (the "
                "default), so a budget or use limit stays not verified",
                "",
            )
        )
    if "prior_total" in history:
        text = _amount_text(history["prior_total"])
        rows.append(
            (
                True,
                f"earlier spend under the mandate (--prior-total): {text}, as asserted by the "
                "person who ran it (default: not given)",
                f"earlier spend asserted as {text} (default: not given)",
            )
        )
    if "prior_uses" in history:
        n = history["prior_uses"]
        rows.append(
            (
                True,
                f"earlier payments under the mandate (--prior-uses): {n}, as asserted by the "
                "person who ran it (default: not given)",
                f"earlier payments asserted as {n} (default: not given)",
            )
        )
    return rows


def option_lines(options: dict[str, Any], whose: str) -> list[str]:
    """The "Options" block of ``record make`` and ``record check``."""
    rows = option_rows(options)
    changed = sum(1 for r in rows if r[0])
    head = (
        f"Options ({whose}; * marks an option that differs from what 'verify' uses by default; "
        + (f"{changed} differ):" if changed else "all are the defaults):")
    )
    return [head] + [f"  {'*' if differs else ' '} {line}" for differs, line, _ in rows]


def non_default(options: dict[str, Any]) -> list[str]:
    """Short phrases for the options that differ from the defaults (empty when none)."""
    return [short for differs, _line, short in option_rows(options) if differs]


def _trust_words(key_trust: str, pinned: int) -> str:
    """The key-trust statement of a RESULT line, from validated structured fields."""
    words = {
        "pinned": "keys pinned",
        "bundle": "keys supplied in the bundle, not pinned",
        "mixed": "keys pinned for some parties and supplied in the bundle for others",
        "none": "no party's key was used",
    }[key_trust]
    if pinned == 0:
        words += "; no key was pinned"
    return words


def party_key_roles(
    signer: str, pinned: list[dict[str, Any]], report: Report | None, bundle: Any
) -> list[str]:
    """The roles of the evidence keys whose thumbprint is the signer's (empty: none).

    Looked at: the pinned keys of the record, the keys the report used (including the
    agent key named in the mandates) and the keys carried in the bundle.
    """
    roles: list[str] = []

    def add(role: str) -> None:
        if role not in roles:
            roles.append(role)

    for k in pinned:
        if k.get("thumbprint") == signer:
            add(f"{str(k.get('role', '')).replace('_', ' ')} key pinned in the record")
    if report is not None:
        for k in report.evidence.get("keys") or []:
            if isinstance(k, dict) and k.get("thumbprint") == signer:
                add(f"{k.get('role')} key used by the verification")
    keys = bundle.get("keys") if isinstance(bundle, dict) else None
    if isinstance(keys, dict):
        for role, items in keys.items():
            for jwk in items if isinstance(items, list) else []:
                try:
                    if isinstance(jwk, dict) and jwk_thumbprint(jwk) == signer:
                        add(f"{clean(role, 40).replace('_', ' ')} key carried in the bundle")
                except (TypeError, ValueError):
                    continue
    return roles


def party_note(roles: list[str]) -> str:
    """The note printed when the record's signer is also a party to the payment."""
    return (
        "Note: the record's signing key is also an evidence key ("
        + "; ".join(roles)
        + "). A record signed by a party to the payment is that party's statement about its "
        "own evidence, not an independent one."
    )


def build_statement(
    *,
    bundle_bytes: bytes,
    store: KeyStore | None,
    trusted_file_bytes: bytes | None,
    options: dict[str, Any],
    report: Report,
    signer_jwk: dict[str, Any],
    verified_at: str,
    files: dict[str, bytes] | None = None,
) -> dict[str, Any]:
    """Assemble the statement that is signed (see ``schemas/record.schema.json``).

    Nothing read from inside the evidence (merchant names, amounts, notes, token text) is
    copied in: the bundle appears only as its hash and size, the report and the files of
    an archive (``files``, by default :func:`report_files`) only as their hashes.
    """
    if files is None:
        files = report_files(report, pinned_keys_file(store))
    return {
        "record_version": RECORD_VERSION,
        "tool": {"name": "ap2-evidence", "version": __version__},
        "ap2": {
            "version": "0.2",
            "upstream_repository": UPSTREAM_REPO,
            "upstream_commit": UPSTREAM_COMMIT,
        },
        "verified_at": verified_at,
        "time_source": TIME_SOURCE,
        "bundle": {"sha256": sha256_hex(bundle_bytes), "size": len(bundle_bytes)},
        "trusted_keys": {
            "file_sha256": sha256_hex(trusted_file_bytes)
            if trusted_file_bytes is not None
            else None,
            "keys": key_list(store),
        },
        "options": options,
        "result": result_of(report),
        "report": {
            "sha256": report_digest(report.to_dict()),
            "canonicalisation": CANONICALISATION,
            "omitted_members": list(REPORT_OMITTED),
            "schema_version": report.to_dict()["schema_version"],
        },
        "files": file_list(files),
        "signer": {"thumbprint": jwk_thumbprint(signer_jwk)},
        "scope": SCOPE,
    }


def record_header(signer_jwk: dict[str, Any]) -> dict[str, Any]:
    """The JWS protected header of a record."""
    return {"alg": "ES256", "typ": RECORD_TYP, "kid": jwk_thumbprint(signer_jwk), "jwk": signer_jwk}


def sign_statement(statement: dict[str, Any], key: ec.EllipticCurvePrivateKey) -> str:
    """Sign the canonical bytes of ``statement``; header and payload are both canonical JSON."""
    jwk = _public_jwk(key)
    return sign_es256_bytes(canonical_json(record_header(jwk)), canonical_json(statement), key)


@dataclass
class MadeRecord:
    """The result of :func:`make_record`."""

    statement: dict[str, Any]
    statement_bytes: bytes
    token: str
    report: Report
    pinned_file: bytes | None
    files: dict[str, bytes] = field(default_factory=dict)
    """The archive files whose hashes the statement holds (:func:`report_files`)."""


def make_record(
    bundle_bytes: bytes,
    *,
    signing_key: ec.EllipticCurvePrivateKey,
    store: KeyStore | None = None,
    trusted_file_bytes: bytes | None = None,
    skew: int = 300,
    at: int | None = None,
    opts: dict[str, Any] | None = None,
    where: str = "bundle",
    now: _dt.datetime | None = None,
) -> MadeRecord:
    """Verify bundle bytes as ``verify`` does and sign a record of the result.

    Raises:
        InputError: If the bundle cannot be read as a bundle (nothing is signed then), or an
            option is invalid (including a ``skew`` above :data:`~ap2_evidence.cliopts.MAX_SKEW`).
    """
    cliopts.check_skew_value(skew)
    options = normalise_options(skew, at, opts or {})
    report = cliopts.verify_bundle_bytes(bundle_bytes, where, **verify_kwargs(store, options))
    verified_at = _rfc3339(now if now is not None else _clock())
    report.generated_at = verified_at
    signer_jwk = _public_jwk(signing_key)
    pinned = pinned_keys_file(store)
    files = report_files(report, pinned)
    statement = build_statement(
        bundle_bytes=bundle_bytes,
        store=store,
        trusted_file_bytes=trusted_file_bytes,
        options=options,
        report=report,
        signer_jwk=signer_jwk,
        verified_at=verified_at,
        files=files,
    )
    validate_statement(statement)
    return MadeRecord(
        statement,
        canonical_json(statement),
        sign_statement(statement, signing_key),
        report,
        pinned,
        files,
    )


# --------------------------------------------------------------------------- statement shape

_HEX64 = re.compile(r"[0-9a-f]{64}")
_THUMB = re.compile(r"[A-Za-z0-9_-]{43}")
_CHECK_ID = re.compile(r"[A-Z]{1,4}[0-9]{2}")
_REASON = re.compile(r"[a-z0-9_]{1,64}")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_VERSION = re.compile(r"[0-9A-Za-z.+_-]{1,40}")
_COMMIT = re.compile(r"[0-9a-f]{40}")

_Check = Callable[[Any, str], None]


def _bad(path: str, what: str) -> InputError:
    return InputError(f"the record's statement is not valid: {path} {what}")


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _str(pattern: re.Pattern[str] | None = None, max_len: int = 400) -> _Check:
    def check(v: Any, path: str) -> None:
        if not isinstance(v, str) or len(v) > max_len:
            raise _bad(path, f"must be a string of at most {max_len} characters")
        if pattern is not None and not pattern.fullmatch(v):
            raise _bad(path, "has an unexpected form")

    return check


def _const(value: Any) -> _Check:
    def check(v: Any, path: str) -> None:
        if v != value or type(v) is not type(value):
            raise _bad(path, f"must be {json.dumps(value)}")

    return check


def _enum(*values: str) -> _Check:
    def check(v: Any, path: str) -> None:
        if v not in values:
            raise _bad(path, "must be one of " + ", ".join(values))

    return check


def _int(minimum: int = 0) -> _Check:
    def check(v: Any, path: str) -> None:
        if not _is_int(v) or v < minimum:
            raise _bad(path, f"must be an integer of at least {minimum}")

    return check


def _int_in(*values: int) -> _Check:
    def check(v: Any, path: str) -> None:
        if not _is_int(v) or v not in values:
            raise _bad(path, "must be one of " + ", ".join(str(x) for x in values))

    return check


def _nullable(inner: _Check) -> _Check:
    def check(v: Any, path: str) -> None:
        if v is not None:
            inner(v, path)

    return check


def _bool(v: Any, path: str) -> None:
    if not isinstance(v, bool):
        raise _bad(path, "must be true or false")


def _object_any(v: Any, path: str) -> None:
    if not isinstance(v, dict):
        raise _bad(path, "must be an object")


def _obj(members: dict[str, _Check], optional: frozenset[str] = frozenset()) -> _Check:
    def check(v: Any, path: str) -> None:
        if not isinstance(v, dict):
            raise _bad(path, "must be an object")
        extra = sorted(set(v) - set(members))
        if extra:
            raise _bad(path, f"has unknown members: {', '.join(clean(x, 40) for x in extra[:5])}")
        for name, inner in members.items():
            if name not in v:
                if name in optional:
                    continue
                raise _bad(path, f"lacks the member {name!r}")
            inner(v[name], f"{path}.{name}")

    return check


def _array(inner: _Check, max_items: int = 1000) -> _Check:
    def check(v: Any, path: str) -> None:
        if not isinstance(v, list) or len(v) > max_items:
            raise _bad(path, f"must be an array of at most {max_items} items")
        for i, item in enumerate(v):
            inner(item, f"{path}[{i}]")

    return check


_STATUS = _enum("PASS", "FAIL", "WARN", "SKIP")

_EXPECTED = _obj(
    {
        "checkout": _object_any,
        "payment": _object_any,
        "agent_key": _object_any,
        "checkout_id": _str(max_len=4096),
        "merchant_id": _str(max_len=4096),
        "total": _object_any,
        "require_constraints": _array(_str(max_len=64), 64),
    },
    optional=frozenset(
        {
            "checkout",
            "payment",
            "agent_key",
            "checkout_id",
            "merchant_id",
            "total",
            "require_constraints",
        }
    ),
)

_STATEMENT = _obj(
    {
        "record_version": _const(RECORD_VERSION),
        "tool": _obj({"name": _const("ap2-evidence"), "version": _str(_VERSION)}),
        "ap2": _obj(
            {
                "version": _str(_VERSION),
                "upstream_repository": _str(max_len=200),
                "upstream_commit": _str(_COMMIT),
            }
        ),
        "verified_at": _str(_TIME),
        "time_source": _const(TIME_SOURCE),
        "bundle": _obj({"sha256": _str(_HEX64), "size": _int(0)}),
        "trusted_keys": _obj(
            {
                "file_sha256": _nullable(_str(_HEX64)),
                "keys": _array(
                    _obj(
                        {
                            "role": _enum(*ROLES),
                            "kid": _nullable(_str(max_len=4096)),
                            "thumbprint": _str(_THUMB),
                        }
                    ),
                    3 * 64,
                ),
            }
        ),
        "options": _obj(
            {
                "skew_seconds": _int(0),
                "at": _nullable(_int(-(2**62))),
                "require_pinned": _bool,
                "expected": _EXPECTED,
                "history": _obj(
                    {"prior_total": _object_any, "prior_uses": _int(0)},
                    optional=frozenset({"prior_total", "prior_uses"}),
                ),
            }
        ),
        "result": _obj(
            {
                "verdict": _enum("VERIFIED", "FAILED", "INCOMPLETE"),
                "outcome": _enum("success", "declined", "conflicting", "unknown"),
                "key_trust": _enum("pinned", "bundle", "mixed", "none"),
                "exit_code": _int_in(0, 1, 3),
                "summary": _obj(
                    {"pass": _int(0), "fail": _int(0), "warn": _int(0), "skip": _int(0)}
                ),
                "checks": _array(
                    _obj(
                        {
                            "id": _str(_CHECK_ID),
                            "status": _STATUS,
                            "reason": _nullable(_str(_REASON)),
                        }
                    )
                ),
            }
        ),
        "report": _obj(
            {
                "sha256": _str(_HEX64),
                "canonicalisation": _const(CANONICALISATION),
                "omitted_members": _array(_str(max_len=64), 8),
                "schema_version": _str(_VERSION),
            }
        ),
        "files": _array(
            _obj(
                {
                    "name": _enum(M_REPORT_JSON, M_REPORT_HTML, M_PINNED),
                    "sha256": _str(_HEX64),
                    "size": _int(0),
                }
            ),
            3,
        ),
        "signer": _obj({"thumbprint": _str(_THUMB)}),
        "scope": _str(max_len=2000),
    }
)

_EXIT = {"VERIFIED": 0, "FAILED": 1, "INCOMPLETE": 3}


def _consistent(statement: dict[str, Any]) -> None:
    """The rules between members that a schema cannot state.

    A record whose verdict, exit code and counts disagree with its own list of checks is
    refused: nothing in a statement is shown that its structured fields do not support.
    """
    res = statement["result"]
    statuses = [c["status"] for c in res["checks"]]
    counts = {s.lower(): statuses.count(s) for s in ("PASS", "FAIL", "WARN", "SKIP")}
    if res["summary"] != counts:
        raise _bad("statement.result.summary", "does not count the statuses in result.checks")
    if res["exit_code"] != _EXIT[res["verdict"]]:
        raise _bad("statement.result.exit_code", "is not the exit code of result.verdict")
    has_fail = "FAIL" in statuses
    if (res["verdict"] == "FAILED") != has_fail:
        raise _bad("statement.result.verdict", "disagrees with result.checks (FAILED iff a FAIL)")
    if res["verdict"] == "INCOMPLETE" and "SKIP" not in statuses:
        raise _bad("statement.result.verdict", "is INCOMPLETE but no check was skipped")
    if res["key_trust"] in ("pinned", "mixed") and not statement["trusted_keys"]["keys"]:
        raise _bad("statement.result.key_trust", "says keys were pinned, but no key is listed")
    ids = [c["id"] for c in res["checks"]]
    if len(set(ids)) != len(ids):
        raise _bad("statement.result.checks", "lists a check twice")
    names = [f["name"] for f in statement["files"]]
    if len(set(names)) != len(names):
        raise _bad("statement.files", "lists a file twice")


def validate_statement(statement: Any) -> None:
    """Check the shape of a statement and that its verdict, exit code and counts agree.

    The shape rules are those of ``schemas/record.schema.json``; the verdict, exit code and
    counts must agree with the statement's own list of checks.

    Raises:
        InputError: Naming the first member that is wrong.
    """
    if isinstance(statement, dict) and "record_version" in statement:
        rv = statement["record_version"]
        if rv != RECORD_VERSION:
            shown = clean(rv, 40) if isinstance(rv, str) else type(rv).__name__
            raise InputError(
                f"the record has record_version {shown!r}; this version of ap2-evidence reads "
                f"only {RECORD_VERSION!r}"
            )
    _STATEMENT(statement, "statement")
    _consistent(statement)


# --------------------------------------------------------------------------- archive


def _zip_info(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3  # the same on every platform
    info.external_attr = (stat.S_IFREG | 0o644) << 16
    return info


def manifest_text(members: list[tuple[str, bytes]], statement: dict[str, Any]) -> bytes:
    """The archive's ``MANIFEST.txt``: every other member with its SHA-256 and size."""
    lines = [
        f"ap2-evidence verification archive ({RECORD_VERSION})",
        f"Made by ap2-evidence {statement['tool']['version']}; verified_at "
        f"{statement['verified_at']} (the signer's own clock, not an independent timestamp).",
        f"Verdict in the record: {statement['result']['verdict']}.",
        "",
        "Members (SHA-256, size in bytes, name):",
    ]
    lines += [f"{sha256_hex(data)}  {len(data)}  {name}" for name, data in members]
    lines += [
        "",
        f"{M_RECORD} is the signed record. It names the SHA-256 of {M_BUNDLE} (the evidence "
        f"bundle exactly as received), of {M_TRUSTED}, {M_PINNED}, {M_REPORT_JSON} and "
        f"{M_REPORT_HTML}, and the thumbprints of the pinned keys; 'record check' compares "
        "every member with it. This manifest itself is not signed: it is a convenience for "
        "reading the archive without ap2-evidence, and it decides nothing.",
        f"{M_TRUSTED} is the --trusted-keys file as given (only if one was given); "
        f"{M_PINNED} holds every pinned key, also those given with --issuer-key, "
        "--merchant-key or --processor-key.",
        "",
        "To check it again (ap2-evidence must be installed):",
        "  ap2-evidence record check --archive THIS_FILE.zip --signer-key SIGNER_PUBLIC_KEY",
        "Get the signer's public key from the signer by a channel you trust. Without "
        "--signer-key the check shows only that the record was not altered after signing, not "
        "who signed it.",
        "",
        "Limits: " + " ".join(LIMITS),
    ]
    return ("\n".join(lines) + "\n").encode("ascii", "replace")


def build_archive(made: MadeRecord, bundle_bytes: bytes, trusted_file_bytes: bytes | None) -> bytes:
    """The bytes of a deterministic zip holding everything needed to re-verify.

    Member names are fixed (never taken from the evidence or from input paths), members are
    written in :data:`ARCHIVE_MEMBERS` order with a fixed time and fixed attributes.
    """
    files = made.files or report_files(made.report, made.pinned_file)
    members: list[tuple[str, bytes]] = [(M_RECORD, (made.token + "\n").encode("ascii"))]
    members.append((M_BUNDLE, bundle_bytes))
    if trusted_file_bytes is not None:
        members.append((M_TRUSTED, trusted_file_bytes))
    members += [(n, files[n]) for n in ARCHIVE_MEMBERS if n in files]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(_zip_info(M_MANIFEST), manifest_text(members, made.statement), compresslevel=9)
        for name, data in members:
            zf.writestr(_zip_info(name), data, compresslevel=9)
    return buf.getvalue()


_BAD_NAME = re.compile(r"[\x00-\x1f\x7f\\:]")


@dataclass
class Archive:
    """The members of an archive that this tool reads, and the names it ignored."""

    members: dict[str, bytes]
    ignored: list[str] = field(default_factory=list)


def read_archive(data: bytes, where: str = "archive") -> Archive:
    """Read an archive from memory, refusing anything unsafe. Nothing is written to disk.

    Refused (the whole archive): not a zip; more than :data:`MAX_MEMBERS` members; a member
    name that is absolute, contains ``..``, a backslash, a colon or a control character, or
    is a folder; two members with the same name (also differing only in case); encrypted
    members; compression other than stored or deflate; symbolic links; a member larger than
    its limit (:data:`MAX_MEMBER_BYTES`, the bundle and key limits for those members) or
    compressed more than :data:`MAX_RATIO` to 1 (members above 1 MiB); a total above
    :data:`MAX_ARCHIVE_BYTES`. Members with other (safe) names are ignored and listed.

    Raises:
        InputError: Naming the problem.
    """
    try:
        return _read_archive(data, where)
    except InputError:
        raise
    except _ZIP_ERRORS as exc:
        # anything zipfile or zlib raises on damaged data is one clear line, never a traceback
        raise InputError(
            f"{where} is damaged and cannot be read ({type(exc).__name__}); check that the "
            "right file was given, or get the archive again"
        ) from None


_ZIP_ERRORS: tuple[type[BaseException], ...] = (
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
    zlib.error,
    ValueError,
    OSError,
    EOFError,
    NotImplementedError,
    RuntimeError,
    KeyError,
    IndexError,
    struct.error,
    UnicodeDecodeError,
    OverflowError,
)
"""What reading a damaged or hostile zip can raise: bad central directory or local header,
damaged deflate data (``zlib.error``), CRC mismatch, truncation, an unsupported compression
method or an encrypted member (``NotImplementedError`` / ``RuntimeError``)."""


def _read_archive(data: bytes, where: str) -> Archive:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except _ZIP_ERRORS:
        raise InputError(
            f"{where} is not a readable zip file; check that the right file was given"
        ) from None
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_MEMBERS:
            raise InputError(
                f"{where} has {len(infos)} members; an archive has at most {MAX_MEMBERS}"
            )
        seen: set[str] = set()
        total = 0
        wanted: list[zipfile.ZipInfo] = []
        ignored: list[str] = []
        for info in infos:
            raw = info.orig_filename
            name = info.filename
            shown = clean(raw, 80)
            if (
                raw.startswith(("/", "\\"))
                or re.match(r"[A-Za-z]:", raw)
                or _BAD_NAME.search(raw)
                or name != raw
            ):
                raise InputError(
                    f"{where} holds a member with an absolute path or a disallowed character "
                    f"({shown!r}); refused"
                )
            if ".." in raw.split("/"):
                raise InputError(
                    f"{where} holds a member whose path goes up a folder ({shown!r}); refused"
                )
            if info.is_dir() or raw.endswith("/"):
                raise InputError(f"{where} holds a folder entry ({shown!r}); an archive has none")
            key = raw.casefold()
            if key in seen:
                raise InputError(f"{where} holds two members named {shown!r}; refused")
            seen.add(key)
            if info.flag_bits & 0x1:
                raise InputError(f"{where}: member {shown!r} is encrypted; refused")
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise InputError(
                    f"{where}: member {shown!r} uses an unsupported compression method"
                )
            if stat.S_ISLNK(info.external_attr >> 16):
                raise InputError(f"{where}: member {shown!r} is a symbolic link; refused")
            limit = _MEMBER_LIMITS.get(
                raw, MAX_KEY_FILE_BYTES if raw == M_PINNED else MAX_MEMBER_BYTES
            )
            if info.file_size > limit:
                raise InputError(f"{where}: member {shown!r} is larger than {limit} bytes; refused")
            if info.file_size > RATIO_FLOOR and info.file_size > MAX_RATIO * max(
                info.compress_size, 1
            ):
                raise InputError(
                    f"{where}: member {shown!r} is compressed more than {MAX_RATIO} to 1; refused"
                )
            total += info.file_size
            if total > MAX_ARCHIVE_BYTES:
                raise InputError(f"{where}: members larger than {MAX_ARCHIVE_BYTES} bytes in total")
            if "/" in raw or raw not in ARCHIVE_MEMBERS:
                ignored.append(shown)
                continue
            wanted.append(info)
        members: dict[str, bytes] = {}
        for info in wanted:
            limit = _MEMBER_LIMITS.get(
                info.filename, MAX_KEY_FILE_BYTES if info.filename == M_PINNED else MAX_MEMBER_BYTES
            )
            try:
                with zf.open(info) as fh:
                    content = fh.read(limit + 1)
            except _ZIP_ERRORS:
                raise InputError(
                    f"{where}: member {info.filename!r} is damaged and cannot be read; check "
                    "that the right file was given, or get the archive again"
                ) from None
            if len(content) > limit:
                raise InputError(
                    f"{where}: member {info.filename!r} is larger than {limit} bytes; refused"
                )
            members[info.filename] = content
    return Archive(members, ignored)


def _same_signed_record(stored: str, token: str) -> bool:
    """True if ``stored`` signs exactly what ``token`` signs, and its own signature verifies.

    Both carry the same header and payload bytes (the signing input), so they are one record;
    only the signature differs (for example the other ECDSA form ``(r, n - s)``).
    """
    a, b = stored.split("."), token.split(".")
    if len(a) != 3 or len(b) != 3 or a[:2] != b[:2]:
        return False
    try:
        failure, _jws, _thumb = verify_signature(stored)
    except InputError:
        return False
    return failure is None


def archive_coverage(
    archive: Archive, statement: dict[str, Any], token: str, bundle_from_archive: bool
) -> tuple[list[str], list[str]]:
    """Each archive member against the signed statement: ``(lines, differences)``.

    Every member a reader might open is either covered by the signature (its SHA-256 is in
    the statement, and it matches or is a difference) or named as not covered. ``MANIFEST.txt``
    is never covered and decides nothing.
    """
    signed: dict[str, tuple[str, int | None]] = {
        M_BUNDLE: (statement["bundle"]["sha256"], statement["bundle"]["size"])
    }
    if statement["trusted_keys"]["file_sha256"] is not None:
        signed[M_TRUSTED] = (statement["trusted_keys"]["file_sha256"], None)
    for f in statement["files"]:
        signed[f["name"]] = (f["sha256"], f["size"])
    lines = ["Archive members:"]
    diffs: list[str] = []
    for name in ARCHIVE_MEMBERS:
        data = archive.members.get(name)
        if name == M_RECORD:
            stored = data.decode("ascii", "replace").strip() if data is not None else None
            if stored is None:
                lines.append(f"  {name}: not in the archive (the record was given separately)")
            elif stored == token:
                lines.append(f"  {name}: the record checked here")
            elif _same_signed_record(stored, token):
                lines.append(
                    f"  {name}: the record checked here, with another valid signature over the "
                    "same signed header and statement (an ECDSA signature has two valid forms)"
                )
            else:
                diffs.append(f"the archive's {name} is not the record that was checked")
                lines.append(f"  {name}: NOT the record that was checked")
            continue
        if name == M_MANIFEST:
            if data is not None:
                lines.append(
                    f"  {name}: not covered by the signature; a convenience listing for reading "
                    "the archive without this tool, it decided nothing here"
                )
            continue
        want = signed.get(name)
        if data is None:
            if want is not None:
                diffs.append(f"the record names {name}, which is not in the archive")
            continue
        if want is None:
            lines.append(
                f"  {name}: NOT covered by the signature (the record names no SHA-256 for it); "
                "do not rely on it"
            )
            continue
        digest, size = want
        if sha256_hex(data) == digest and (size is None or size == len(data)):
            lines.append(f"  {name}: covered by the signature; its SHA-256 matches the record")
            continue
        lines.append(f"  {name}: covered by the signature, but it DIFFERS from the record")
        if not (name == M_BUNDLE and bundle_from_archive):  # that one is reported below
            diffs.append(
                f"the archive's {name} is not the file the record names: SHA-256 "
                f"{sha256_hex(data)} ({len(data)} bytes), the record names {digest}"
                + (f" ({size} bytes)" if size is not None else "")
            )
    for shown in archive.ignored:
        lines.append(f"  {shown}: NOT covered by the signature; not read")
    return lines, diffs


# --------------------------------------------------------------------------- checking


@dataclass
class RecordCheck:
    """The result of :func:`check_record`."""

    exit_code: int
    lines: list[str]
    differences: list[str] = field(default_factory=list)
    statement: dict[str, Any] | None = None
    signer_thumbprint: str | None = None
    signer_matches: bool | None = None
    rerun: bool = False


def _signature_failure(lines: list[str], text: str) -> RecordCheck:
    lines.append(f"Signature: NOT VALID: {text}")
    lines.append("RESULT: SIGNATURE NOT VALID (exit 4): do not rely on this record.")
    return RecordCheck(EXIT_SIGNATURE, lines)


def parse_record(token: str) -> tuple[Any, dict[str, Any], Any]:
    """Parse a record token: ``(CompactJws, header, payload)``.

    Raises:
        InputError: If it is not a compact JWS at all (a JSON file, such as an evidence
            bundle given in place of the record, is named as such).
    """
    if token.lstrip().startswith(("{", "[")):
        try:
            value = strictjson.loads(token.encode("utf-8", "replace"), max_bytes=MAX_RECORD_BYTES)
        except strictjson.StrictJsonError:
            value = None
        if isinstance(value, dict) and "bundle_version" in value:
            raise InputError(
                "this looks like an evidence bundle, not a record: a record is the one-line file "
                "that 'record make --out' wrote. Give the record first and the bundle with "
                "--bundle FILE"
            )
        if isinstance(value, dict) and "record_version" in value:
            raise InputError(
                "this is a record's statement as plain JSON, not the signed record; give the "
                "file that 'record make --out' wrote (one line: header.payload.signature)"
            )
        raise InputError(
            "this is a JSON file, not a record: a record is the one-line file that 'record "
            "make --out' wrote (header.payload.signature)"
        )
    try:
        jws = parse_compact(token)
    except JoseError as exc:
        raise InputError(
            f"the record is not a compact JWS (header.payload.signature): {exc}"
        ) from None
    return jws, jws.header, jws.payload


def verify_signature(token: str) -> tuple[RecordCheck | None, Any, str | None]:
    """Check the header and signature of a record.

    Returns:
        ``(failure, jws, signer thumbprint)``: ``failure`` is a finished :class:`RecordCheck`
        (exit 4) when the signature is not acceptable, else None.

    Raises:
        InputError: If the token is not a compact JWS at all.
    """
    unreadable: InputError | None = None
    try:
        jws, header, _payload = parse_record(token)
    except InputError as exc:
        # The signature is checked over the signing input before the payload is interpreted:
        # a record whose bytes changed after signing is a signature failure (exit 4) whenever
        # its header can be read; only input that is not a JWS at all stays a usage error.
        signed = _signed_parts(token)
        if signed is None:
            raise
        jws, header, unreadable = signed, signed.header, exc
    lines: list[str] = []
    alg = header.get("alg")
    if alg != "ES256":
        if isinstance(alg, str) and alg.lower() == "none":
            why = "the header says alg 'none' (unsigned); records must be signed with ES256"
        elif isinstance(alg, str) and alg.upper().startswith("HS"):
            why = (
                f"the header says alg {clean(alg, 20)!r}, a shared-secret (HMAC) algorithm; "
                "records are signed only with ES256, so anyone could have made this one"
            )
        else:
            shown = clean(alg, 20) if isinstance(alg, str) else type(alg).__name__
            why = f"the header says alg {shown!r}; records are signed only with ES256"
        return _signature_failure(lines, why), jws, None
    extra = sorted(set(header) - HEADER_MEMBERS)
    if extra:
        return (
            _signature_failure(
                lines,
                "the header has members a record never has: "
                + ", ".join(clean(x, 30) for x in extra[:5]),
            ),
            jws,
            None,
        )
    if header.get("typ") != RECORD_TYP:
        return _signature_failure(lines, f"the header typ is not {RECORD_TYP!r}"), jws, None
    hjwk = header.get("jwk")
    if isinstance(hjwk, dict) and set(hjwk) != JWK_MEMBERS:
        odd = sorted(set(hjwk) - JWK_MEMBERS)
        why = (
            "the header's jwk has members a record's key never has: "
            + ", ".join(clean(x, 30) for x in odd[:5])
            if odd
            else "the header's jwk lacks one of crv, kty, x, y"
        )
        return _signature_failure(lines, why + " (only crv, kty, x and y)"), jws, None
    try:
        key = load_public_jwk(header.get("jwk"))
    except JoseError as exc:
        return (
            _signature_failure(lines, f"the header's jwk is not a usable P-256 public key ({exc})"),
            jws,
            None,
        )
    thumb = key.thumbprint
    if header.get("kid") != thumb:
        return (
            _signature_failure(lines, "the header kid is not the thumbprint of the header jwk"),
            jws,
            None,
        )
    if not verify_es256(jws, key):
        return (
            _signature_failure(
                lines,
                f"the ES256 signature does not verify under the key in the record (thumbprint "
                f"{thumb}): the record was altered after signing, or signed by another key",
            ),
            jws,
            thumb,
        )
    if unreadable is not None:
        raise unreadable  # signed as it is, but not a record's statement
    return None, jws, thumb


def _signed_parts(token: str) -> CompactJws | None:
    """The token as header.payload.signature with a readable header, payload not interpreted.

    None if the token is not three dot-separated parts with a header that is a JSON object.
    A signature that is not base64url, or a token that is not ASCII, gives a CompactJws whose
    signature cannot verify.
    """
    parts = token.split(".")
    if len(parts) != 3 or not parts[0].isascii():
        return None
    h64, p64, s64 = parts
    try:
        header = strictjson.loads(b64url_decode(h64))
    except (JoseError, strictjson.StrictJsonError):
        return None
    if not isinstance(header, dict):
        return None
    signature = b""  # verifies under no key
    if p64.isascii() and s64.isascii():
        try:
            signature = b64url_decode(s64)
        except JoseError:
            signature = b""
    return CompactJws(h64, p64, s64, header, None, signature)


def _key_set(store: KeyStore | None) -> set[tuple[str, str]]:
    return {(k["role"], k["thumbprint"]) for k in key_list(store)}


def _check_lines(statement: dict[str, Any]) -> dict[str, tuple[str, str | None]]:
    return {c["id"]: (c["status"], c["reason"]) for c in statement["result"]["checks"]}


def _fmt(status: str, reason: str | None) -> str:
    return f"{status} ({reason})" if reason else status


def _counts(s: dict[str, int]) -> str:
    return f"{s['pass']} pass, {s['fail']} fail, {s['warn']} warn, {s['skip']} skip"


def compare_results(statement: dict[str, Any], report: Report) -> list[str]:
    """Differences between the recorded result and a new report, one line each."""
    rec = statement["result"]
    now = result_of(report)
    out: list[str] = []
    for name in ("verdict", "outcome", "key_trust", "exit_code"):
        if rec[name] != now[name]:
            out.append(f"{name}: recorded {rec[name]}, now {now[name]}")
    if rec["summary"] != now["summary"]:
        out.append(f"summary: recorded {_counts(rec['summary'])}, now {_counts(now['summary'])}")
    old = _check_lines(statement)
    new = {c["id"]: (c["status"], c["reason"]) for c in now["checks"]}
    for cid in sorted(set(old) | set(new)):
        if cid not in new:
            out.append(f"{cid}: recorded {_fmt(*old[cid])}, not run by this tool version")
        elif cid not in old:
            out.append(f"{cid}: not in the record, now {_fmt(*new[cid])}")
        elif old[cid] != new[cid]:
            out.append(f"{cid}: recorded {_fmt(*old[cid])}, now {_fmt(*new[cid])}")
    return out


def check_record(
    token: str,
    *,
    bundle_bytes: bytes | None = None,
    bundle_source: str = "--bundle",
    trusted_bytes: bytes | None = None,
    trusted_source: str = "--trusted-keys",
    signer_jwk: dict[str, Any] | None = None,
    archive: Archive | None = None,
    defaults: bool = False,
) -> RecordCheck:
    """Check a record: signature, signer, bundle bytes, keys, and a re-run of the verification.

    Exit codes in the result: 0 valid and reproduced, 1 valid but a hash or the re-run
    differs (with ``defaults``, also when verify's default options give another verdict than
    the record), 3 valid but not re-run (bundle or keys not given), 4 signature not valid or
    made by a different key than ``signer_jwk``. Exit 0 says that the record is genuine and
    reproducible, not that the evidence is good: the recorded verdict is on the RESULT line.

    Nothing the record says is shown as a fact: the verdict, outcome and key trust are shown
    as what the record says (from its validated structured fields), and the re-run is what
    this tool finds now.

    Raises:
        InputError: If the record, the bundle or the keys cannot be read (exit 2).
    """
    failure, jws, thumb = verify_signature(token)
    if failure is not None:
        return failure
    assert thumb is not None
    statement = jws.payload
    if payload_bytes(jws) != canonical_json(statement):
        raise InputError(
            "the record's statement is not in canonical JSON form, so it was not made by "
            "ap2-evidence record make; it is not read further"
        )
    validate_statement(statement)
    lines: list[str] = ["Signature: valid (ES256)."]
    result = RecordCheck(EXIT_REPRODUCED, lines, statement=statement, signer_thumbprint=thumb)
    if statement["signer"]["thumbprint"] != thumb:
        lines.pop()
        return _signature_failure(
            lines, "the statement names a different signer key than the key that signed it"
        )
    if signer_jwk is not None:
        want = jwk_thumbprint(signer_jwk)
        if want != thumb:
            lines[0] = (
                "Signature: valid signature by a different key than the one you supplied. "
                f"Key in the record: {thumb}; your --signer-key: {want}."
            )
            lines.append(
                "RESULT: SIGNED BY A DIFFERENT KEY THAN THE ONE YOU SUPPLIED (exit 4): this "
                "record was not signed by the holder of your key."
            )
            return RecordCheck(
                EXIT_SIGNATURE,
                lines,
                statement=statement,
                signer_thumbprint=thumb,
                signer_matches=False,
            )
        result.signer_matches = True
        lines.append(
            f"Signer: key thumbprint {thumb}; the signer key matches the one you supplied."
        )
    else:
        lines.append(
            f"Signer: signed by the key carried in the record (thumbprint {thumb}); this shows "
            "the record was not altered after signing, not who signed it. To check who signed, "
            "get the signer's public key from them by a channel you trust and give it with "
            "--signer-key."
        )
    rec_res = statement["result"]
    pinned_list = statement["trusted_keys"]["keys"]
    recorded = (
        f"the recorded verdict is {rec_res['verdict']}, "
        f"{_trust_words(rec_res['key_trust'], len(pinned_list))}"
    )
    lines.append(
        f"Record (the signer's statement, checked below): made with ap2-evidence "
        f"{statement['tool']['version']} at {statement['verified_at']} (the signer's clock); it "
        f"says verdict {rec_res['verdict']}, outcome {rec_res['outcome']}, "
        f"{_trust_words(rec_res['key_trust'], len(pinned_list))}."
    )
    options = statement["options"]
    lines += option_lines(options, "chosen by the signer and used for the re-run")
    changed = non_default(options)
    diffs = result.differences
    from_archive = archive is not None and bundle_source.startswith("archive")
    # bundle bytes
    bundle_ok = False
    rb = statement["bundle"]
    if bundle_bytes is None:
        lines.append(
            "Bundle: not given, so its bytes were not compared with the record and the "
            "verification was not re-run; give it with --bundle FILE or --archive FILE.zip."
        )
    elif sha256_hex(bundle_bytes) == rb["sha256"] and len(bundle_bytes) == rb["size"]:
        bundle_ok = True
        lines.append(
            f"Bundle ({bundle_source}): SHA-256 {rb['sha256']} ({rb['size']} bytes) matches "
            "the record."
        )
    else:
        diffs.append(
            f"bundle ({bundle_source}): SHA-256 {sha256_hex(bundle_bytes)} ({len(bundle_bytes)} "
            f"bytes), but the record names {rb['sha256']} ({rb['size']} bytes): these are not "
            "the bytes that were verified"
        )
    # pinned keys
    rec_keys = {(k["role"], k["thumbprint"]) for k in pinned_list}
    store: KeyStore | None = None
    keys_ok = not rec_keys
    if trusted_bytes is not None:
        where = f"trusted keys file ({trusted_source})"
        given = load_trusted_keys(decode_text(trusted_bytes, where), where)
        if not rec_keys:
            lines.append(
                "Pinned keys: the record was made without pinned keys (no key was pinned); the "
                "keys you gave were not used for the re-run."
            )
        elif _key_set(given) == rec_keys:
            keys_ok = True
            store = given
            same = sha256_hex(trusted_bytes) == statement["trusted_keys"]["file_sha256"]
            lines.append(
                f"Pinned keys ({trusted_source}): the same {len(rec_keys)} key(s) as in the record"
                + (" (the same file as at signing time)." if same else ".")
            )
        else:
            got = _key_set(given)
            for role, t in sorted(rec_keys - got):
                diffs.append(
                    f"pinned keys: the record lists {role} key {t}, which you did not give"
                )
            for role, t in sorted(got - rec_keys):
                diffs.append(
                    f"pinned keys: you gave {role} key {t}, which the record does not list"
                )
    elif rec_keys:
        lines.append(
            f"Pinned keys: the record lists {len(rec_keys)} pinned key(s) but none were given, so "
            "the verification was not re-run; give them with --trusted-keys FILE (the "
            f"{M_PINNED} member of an archive holds all of them)."
        )
    else:
        lines.append(
            "Pinned keys: none in the record. No key was pinned: every signature was checked "
            "only with keys carried in the bundle, which whoever assembled it could have chosen."
        )
    if archive is not None:
        a_lines, a_diffs = archive_coverage(archive, statement, token, from_archive)
        lines += a_lines
        diffs += a_diffs
    # re-run
    report: Report | None = None
    bundle_obj: Any = None
    default_verdict: str | None = None
    if bundle_bytes is not None and keys_ok:
        try:
            bundle_obj = parse_bundle_text(decode_text(bundle_bytes, "bundle"), "bundle")
        except InputError:
            bundle_obj = None
    if bundle_ok and keys_ok:
        bundle = parse_bundle_text(decode_text(bundle_bytes or b"", "bundle"), "bundle")
        report = run_verification(bundle, store, options)
        result.rerun = True
        rdiffs = compare_results(statement, report)
        s = report.summary()
        lines.append(
            f"Re-run: ap2-evidence {__version__} with the signer's options gives verdict "
            f"{report.verdict}, outcome {report.outcome}, {report.key_trust_text()}; "
            f"{_counts(s)}."
        )
        if rdiffs:
            diffs += rdiffs
        else:
            lines.append(
                f"All {len(report.checks)} checks, the verdict, the outcome, the key trust, the "
                "exit code and the counts are the same as recorded."
            )
        if report_digest(report.to_dict()) == statement["report"]["sha256"]:
            lines.append("Report hash: the same as recorded.")
        else:
            lines.append(
                "Report hash: differs from the recorded one. That is expected when the keys "
                "were given in another form than at signing time (the report names where each "
                "key came from) or when the tool version differs; the verdict, outcome and "
                "checks above are what is compared."
            )
        if changed:
            plain = run_verification(bundle, store, DEFAULT_OPTIONS)
            default_verdict = plain.verdict
            lines.append(
                f"With the default options (what 'verify BUNDLE --trusted-keys KEYS' gives you "
                f"with these keys): verdict {plain.verdict}, outcome {plain.outcome}, "
                f"{plain.key_trust_text()}."
            )
            if defaults and plain.verdict != rec_res["verdict"]:
                diffs.append(
                    f"with the default options the verdict is {plain.verdict}, but the record "
                    f"says {rec_res['verdict']} (--defaults)"
                )
        else:
            lines.append(
                "The signer used the options 'verify' uses by default, so this re-run is what "
                "you get with 'verify BUNDLE --trusted-keys KEYS' yourself."
            )
    elif bundle_obj is not None and not bundle_ok and isinstance(bundle_obj, dict):
        try:
            other = run_verification(bundle_obj, store, options)
        except InputError:
            other = None
        if other is not None:
            lines.append(
                f"For information only: the bytes you gave (not the ones the record is about) "
                f"verify now with the signer's options as {other.verdict}. The record says "
                "nothing about these bytes; verify them yourself to rely on them."
            )
    roles = party_key_roles(thumb, pinned_list, report, bundle_obj)
    if roles:
        lines.append(party_note(roles))
    if statement["tool"]["version"] != __version__:
        lines.append(
            f"Tool version: the record was made with ap2-evidence {statement['tool']['version']}, "
            f"this is {__version__}. A newer version can legitimately differ (new or changed "
            "checks); to reproduce exactly, use the version named in the record."
        )
    opts_note = ""
    if changed:
        opts_note = (
            " Reproduced with the signer's options, which differ from the defaults: "
            + "; ".join(changed)
            + "."
            + (
                f" With the default options the verdict is {default_verdict}."
                if default_verdict is not None
                else ""
            )
        )
    if diffs:
        lines.append(f"Differences ({len(diffs)}):")
        lines += [f"  - {d}" for d in diffs]
        lines.append(
            f"RESULT: RECORD VALID BUT NOT REPRODUCED: {len(diffs)} difference(s) (exit 1); "
            f"{recorded}."
        )
        result.exit_code = EXIT_DIFFERENT
    elif not result.rerun:
        lines.append(
            "RESULT: RECORD VALID, NOT RE-RUN (exit 3): the signature was checked"
            + (" and the bundle matches" if bundle_ok else "")
            + f", but the verification was not repeated; {recorded} (the signer's statement, "
            "not checked again)."
            + (
                " The signer's options differ from the defaults: " + "; ".join(changed) + "."
                if changed
                else ""
            )
        )
        result.exit_code = EXIT_NOT_RERUN
    else:
        lines.append(
            f"RESULT: RECORD VALID AND REPRODUCED (exit 0); {recorded}. Exit 0 means the record "
            "is genuine and gives the same result again, not that the evidence is good." + opts_note
        )
    return result


# --------------------------------------------------------------------------- command line


def _refuse_existing(paths: list[tuple[str, str | None]], force: bool) -> None:
    if force:
        return
    for flag, path in paths:
        if path and Path(long_path(path)).exists():
            raise InputError(
                f"cannot write {flag} {path}: the file already exists; choose another name or "
                "add --force to replace it"
            )


def _write_bytes(path: str, data: bytes) -> None:
    p = Path(long_path(path))
    try:
        if p.is_dir():
            raise InputError(f"cannot write {path}: it is a directory; give a file name")
        p.write_bytes(data)
    except OSError as exc:
        reason, hint = os_error_reason(exc)
        raise InputError(f"cannot write {path}: {reason}; {hint}") from None


def _bundle_or_none(data: bytes) -> Any:
    try:
        return parse_bundle_text(decode_text(data, "bundle"), "bundle")
    except InputError:
        return None


def _limit_lines() -> list[str]:
    return ["Limits:"] + [f"  - {t}" for t in LIMITS]


def cmd_make(args: argparse.Namespace) -> int:
    """Run ``record make``: verify a bundle as ``verify`` does and sign a record of the result."""
    check_distinct([("--out", args.out), ("--archive", args.archive)], cliopts.input_files(args))
    _refuse_existing([("--out", args.out), ("--archive", args.archive)], args.force)
    cliopts.check_skew(args)
    at = cliopts.parse_at(args.at)
    opts = cliopts.verifier_options(args)
    store, trusted_bytes = cliopts.read_trusted(args)
    signing_key = load_signing_key(args.signing_key)
    data = cliopts.read_bundle_file(args.bundle)
    where = cliopts.bundle_where(args.bundle)
    made = make_record(
        data,
        signing_key=signing_key,
        store=store,
        trusted_file_bytes=trusted_bytes,
        skew=args.skew,
        at=at,
        opts=opts,
        where=where,
    )
    archive = build_archive(made, data, trusted_bytes) if args.archive else None
    write_text(args.out, made.token + "\n")
    if archive is not None:
        _write_bytes(args.archive, archive)
    st = made.statement
    res = st["result"]
    keys = st["trusted_keys"]["keys"]
    by_role = ", ".join(f"{r} {sum(1 for k in keys if k['role'] == r)}" for r in ROLES)
    lines = [f"wrote {args.out} (VERDICT: {made.report.verdict_label})"]
    if args.archive:
        with zipfile.ZipFile(io.BytesIO(archive or b"")) as zf:
            count = len(zf.infolist())
        lines.append(f"wrote {args.archive} ({count} members, listed in {M_MANIFEST})")
    lines += [
        f"record: {RECORD_VERSION}, ES256, signed by key thumbprint {st['signer']['thumbprint']}",
        f"bundle: SHA-256 {st['bundle']['sha256']} ({st['bundle']['size']} bytes)",
        f"pinned keys: {len(keys)} ({by_role})"
        if keys
        else "pinned keys: none. No key was pinned: every signature was checked only with keys "
        "carried in the bundle, which whoever assembled it could have chosen.",
        f"result: {res['verdict']}, outcome {res['outcome']}, {made.report.key_trust_text()}; "
        f"{_counts(res['summary'])}",
        f"verified at: {st['verified_at']} (this computer's clock, not an independent timestamp)",
    ]
    lines += option_lines(st["options"], "recorded and used again by 'record check'")
    changed = non_default(st["options"])
    if changed:
        lines.append(
            "note: these options differ from what 'verify' uses by default: "
            + "; ".join(changed)
            + ". 'record check' shows them and the verdict with the default options."
        )
    roles = party_key_roles(st["signer"]["thumbprint"], keys, made.report, _bundle_or_none(data))
    if roles:
        lines.append(party_note(roles))
    lines.append(
        "check it with: ap2-evidence record check "
        + (f"--archive {args.archive}" if args.archive else f"{args.out} --bundle BUNDLE")
        + (" --trusted-keys KEYS" if keys and not args.archive else "")
        + " --signer-key YOUR_PUBLIC_KEY"
    )
    if res["verdict"] != "VERIFIED":
        lines.append(
            f"note: the record says the evidence is {res['verdict']}; a signed record of "
            "defective evidence is as checkable as one of a pass."
        )
    lines += _limit_lines()
    sys.stdout.write("\n".join(lines) + "\n")
    return made.report.exit_code


def cmd_check(args: argparse.Namespace) -> int:
    """Run ``record check``."""
    archive: Archive | None = None
    if args.archive:
        archive = read_archive(
            read_bytes(args.archive, "archive", MAX_ARCHIVE_BYTES), f"archive {args.archive}"
        )
    if args.record:
        token = decode_text(
            read_bytes(args.record, "record", MAX_RECORD_BYTES), f"record {args.record}"
        ).strip()
    elif archive is not None and M_RECORD in archive.members:
        token = decode_text(archive.members[M_RECORD], f"archive member {M_RECORD}").strip()
    else:
        raise InputError(
            "nothing to check: give a record file, or --archive FILE.zip that holds one"
        )
    if not token:
        raise InputError("the record is empty; check that the right file was given")
    signer_jwk: dict[str, Any] | None = None
    if args.signer_key:
        items = load_key_file(args.signer_key, "--signer-key")
        if len(items) != 1:
            raise InputError(
                f"--signer-key {args.signer_key}: the file holds {len(items)} keys; give the "
                "signer's one public key"
            )
        signer_jwk = dict(items[0].jwk)
    bundle_bytes: bytes | None = None
    bundle_source = "--bundle"
    if args.bundle:
        bundle_bytes = read_bytes(args.bundle, "bundle", MAX_BUNDLE_BYTES)
    elif archive is not None and M_BUNDLE in archive.members:
        bundle_bytes, bundle_source = archive.members[M_BUNDLE], f"archive {M_BUNDLE}"
    trusted_bytes: bytes | None = None
    trusted_source = "--trusted-keys"
    if args.trusted_keys:
        trusted_bytes = read_bytes(args.trusted_keys, "trusted keys file", MAX_BUNDLE_BYTES)
    elif archive is not None:
        for name in (M_PINNED, M_TRUSTED):
            if name in archive.members:
                trusted_bytes, trusted_source = archive.members[name], f"archive {name}"
                break
    outcome = check_record(
        token,
        bundle_bytes=bundle_bytes,
        bundle_source=bundle_source,
        trusted_bytes=trusted_bytes,
        trusted_source=trusted_source,
        signer_jwk=signer_jwk,
        archive=archive,
        defaults=bool(getattr(args, "defaults", False)),
    )
    sys.stdout.write("\n".join(outcome.lines + _limit_lines()) + "\n")
    return outcome.exit_code


def _write_private_key(path: str, data: bytes) -> None:
    """Create ``path`` exclusively with owner-only permissions where the platform has them."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    target = long_path(path)
    try:
        fd = os.open(target, flags, 0o600)
    except FileExistsError:
        raise InputError(
            f"cannot write {path}: the file already exists; a key file is never replaced"
        ) from None
    except OSError as exc:
        reason, hint = os_error_reason(exc)
        raise InputError(f"cannot write {path}: {reason}; {hint}") from None
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        if os.name != "nt":
            os.chmod(target, 0o600)
    except OSError as exc:
        reason, hint = os_error_reason(exc)
        raise InputError(f"cannot write {path}: {reason}; {hint}") from None


def cmd_new_key(args: argparse.Namespace) -> int:
    """Run ``record new-key``: write a new P-256 private key (PKCS#8 PEM), never replacing one."""
    outs = [("--out", args.out), ("--public-out", args.public_out)]
    check_distinct(outs, [])
    for flag, path in outs:
        if path and Path(long_path(path)).exists():
            raise InputError(
                f"cannot write {flag} {path}: the file already exists; a key file is never "
                "replaced, so choose another name"
            )
    key = generate_signing_key()
    jwk = _public_jwk(key)
    thumb = jwk_thumbprint(jwk)
    _write_private_key(args.out, signing_key_pem(key))
    lines = [f"wrote {args.out} (EC P-256 private key, PKCS#8 PEM, not encrypted)"]
    if args.public_out:
        write_text(
            args.public_out, json.dumps(dict(jwk, kid=thumb), indent=2) + "\n", overwrite=False
        )
        lines.append(f"wrote {args.public_out} (public JWK)")
    lines.append(f"public key thumbprint (RFC 7638): {thumb}")
    if os.name == "nt":
        lines.append(
            "note: on Windows the file has the permissions of its folder; keep it in a folder "
            "only you can read."
        )
    lines.append(
        f"Keep {args.out} private: anyone who has it can sign records as you; give others only "
        "the public key or its thumbprint."
    )
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def _add_verify_options(p: argparse.ArgumentParser) -> None:
    """The verification options of ``verify`` (keys, expectations, time, assertions)."""
    cliopts.add_keys(p)
    cliopts.add_expect(p, "takes precedence over expected in the bundle")
    cliopts.add_time(p)
    cliopts.add_arguments(p)


_MAKE_EPILOG = (
    "Exit codes: 0 VERIFIED, 1 FAILED, 3 INCOMPLETE (a record is written for all three), "
    "2 unreadable input or a refused option, such as --skew above "
    f"{cliopts.MAX_SKEW} as in verify (nothing is signed)."
)
_CHECK_EPILOG = (
    "Exit codes: 0 record valid and reproduced (the record is genuine and gives the same "
    "result again; it does not mean the evidence is good: the recorded verdict is on the "
    "RESULT line); 1 record valid but the bundle, the keys, the archive or the re-run differ "
    "(with --defaults also: the default options give another verdict); 3 record valid but "
    "not re-run (bundle or keys not given); 4 signature not valid, or made by a different key "
    "than --signer-key; 2 unreadable input. To require both a genuine record and good "
    "evidence: record check RECORD --bundle B --trusted-keys K --signer-key S --defaults && "
    "verify B --trusted-keys K --require-pinned"
)


def add_parser(subparsers: Any) -> argparse.ArgumentParser:
    """Register the ``record`` subcommand (``make``, ``check``, ``new-key``) on ``subparsers``."""
    rec: argparse.ArgumentParser = subparsers.add_parser(
        "record",
        help="keep a signed, re-runnable record of one bundle's verification",
        description="Signed verification records: 'make' verifies a bundle as 'verify' does and "
        "signs a record of exactly which bytes, keys, options and tool version gave which "
        "result; 'check' verifies such a record and re-runs the verification; 'new-key' makes "
        "a signing key. A record is about one bundle verified alone: it never holds results "
        "across bundles (--link-payments). The time in a record is the signer's clock, and a "
        "record shows what the tool found, not that the keys belong to the parties named.",
        epilog="Exit codes: 'make' as 'verify' (0 VERIFIED, 1 FAILED, 3 INCOMPLETE); 'check' 0 "
        "valid and reproduced (genuine and reproducible, not a statement that the evidence is "
        "good), 1 valid but different, 3 valid but not re-run, 4 signature not valid or another "
        "signer; 2 usage error or unreadable input in all three.",
    )
    rec.set_defaults(func=run)
    sub = rec.add_subparsers(dest="record_command", parser_class=type(rec))

    make = sub.add_parser(
        "make",
        help="verify a bundle and write a signed record (and optionally a zip archive)",
        description="Verify one bundle with the same options as 'verify' and write a signed "
        "verification record. A record is written for FAILED and INCOMPLETE too. The bundle is "
        "verified alone, as 'verify BUNDLE' does: a record says nothing about other bundles "
        "that use the same mandate.",
        epilog=_MAKE_EPILOG,
    )
    make.add_argument("bundle", metavar="BUNDLE", help="bundle JSON file, or '-' for stdin")
    _add_verify_options(make)
    out = make.add_argument_group("record output")
    out.add_argument(
        "--signing-key",
        required=True,
        metavar="KEY.pem",
        help="EC P-256 private key in PEM (PKCS#8 or SEC1, not encrypted), e.g. from "
        "'ap2-evidence record new-key'",
    )
    out.add_argument(
        "--out", required=True, metavar="FILE", help="record file to write (compact JWS)"
    )
    out.add_argument(
        "--archive",
        metavar="FILE.zip",
        help="also write a zip with the bundle bytes, the keys, the JSON and HTML reports, the "
        "record and a manifest",
    )
    out.add_argument("--force", action="store_true", help="replace --out / --archive if they exist")

    chk = sub.add_parser(
        "check",
        help="check a record's signature and re-run the verification it records",
        description="Check a verification record: its signature, who signed it (only as a key "
        "thumbprint), the bundle bytes against the recorded hash, the pinned keys, and a "
        "re-run of the verification with the recorded options.",
        epilog=_CHECK_EPILOG,
    )
    chk.add_argument(
        "record", nargs="?", metavar="RECORD", help="record file (taken from --archive if left out)"
    )
    chk.add_argument("--bundle", metavar="FILE", help="the bundle the record is about")
    chk.add_argument(
        "--trusted-keys", metavar="FILE", help="the pinned keys, as a trusted-keys file"
    )
    chk.add_argument(
        "--archive", metavar="FILE.zip", help="an archive written by 'record make --archive'"
    )
    chk.add_argument(
        "--signer-key",
        metavar="PUB",
        help="the signer's public key (JWK, JWKS with one key or PEM), obtained from the signer "
        "by a channel you trust",
    )
    chk.add_argument(
        "--defaults",
        action="store_true",
        help="also require that 'verify' with its default options (time tolerance "
        f"{cliopts.DEFAULT_SKEW} seconds, no --at, no expectations, no earlier spend, keys not "
        "required to be pinned) gives the recorded verdict; exit 1 if it does not. That verdict "
        "is printed whenever the signer's options differ from the defaults.",
    )

    nk = sub.add_parser(
        "new-key",
        help="write a new EC P-256 signing key (PKCS#8 PEM)",
        description="Write a new EC P-256 private key for signing records. An existing file is "
        "never replaced. There is no passphrase: the tool never prompts.",
        epilog="Exit codes: 0 written, 2 not written (the file exists or cannot be created) or a "
        "usage error.",
    )
    nk.add_argument("--out", required=True, metavar="KEY.pem", help="private key file to create")
    nk.add_argument("--public-out", metavar="PUB.jwk", help="also write the public key as a JWK")
    return rec


def run(args: argparse.Namespace) -> int:
    """Run ``ap2-evidence record ...``; returns the exit code.

    Raises:
        InputError: For a usage error or unreadable input (the caller prints it, exit 2).
    """
    safe_stream_setup()
    commands: dict[str, Callable[[argparse.Namespace], int]] = {
        "make": cmd_make,
        "check": cmd_check,
        "new-key": cmd_new_key,
    }
    name = getattr(args, "record_command", None)
    if name not in commands:
        raise InputError("give one of: record make, record check, record new-key (see --help)")
    return commands[name](args)
