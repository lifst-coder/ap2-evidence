"""Command-line options shared by ``verify``, ``assess``, ``record make`` and ``pack``.

Two kinds of options live here, so that each one means the same in every subcommand:

* the verification inputs: pinned keys (``--trusted-keys``, ``--issuer-key``,
  ``--merchant-key``, ``--processor-key``), the expected ``aud`` / ``nonce`` values,
  ``--skew`` and ``--at`` (:func:`add_keys`, :func:`add_expect`, :func:`add_time`), with
  :func:`read_trusted` and :func:`verify_bundle_bytes` to use them;
* what the person running the verifier asserts (:func:`add_arguments`): ``--require-pinned``,
  ``--prior-total`` / ``--prior-uses`` (history under the open payment mandate) and the
  relying-party expectations ``--expect-agent-key``, ``--expect-checkout-id``,
  ``--expect-merchant-id``, ``--expect-total`` and ``--require-constraint``. The verifier does
  not read these from a bundle, so they are command-line only (``pack`` does not store them).

It also holds :class:`Parser`, the argument parser whose usage errors are one line on stderr
with exit code 2, and :func:`input_files`, the list of input files that an output file must
not overwrite.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import batch as batchmod
from . import currency
from .bundle import (
    DOCS_URL,
    MAX_BUNDLE_BYTES,
    InputError,
    KeyStore,
    load_trusted_keys,
    parse_bundle_text,
    require_bundle_object,
)
from .constraints import CHECKOUT_TYPES, PAYMENT_TYPES, parse_instant
from .fileio import check_distinct, decode_text, read_bytes
from .keys import ROLE_FLAGS, collect_role_keys, load_key_file
from .report import DEFAULT_SKEW as REPORT_DEFAULT_SKEW
from .report import Report

EXIT_USAGE = 2
"""Exit code of a usage error or unreadable input, in every subcommand."""

ROLE_DEST: dict[str, str] = {
    "mandate_issuer": "issuer_key",
    "merchant": "merchant_key",
    "payment_processor": "processor_key",
}
"""Key role -> the ``argparse`` destination of its role-key option (``--issuer-key`` ...)."""

LOOSE_MEMBERS = ("checkout_mandate", "payment_mandate", "checkout_receipt", "payment_receipt")
"""Bundle members that ``verify`` and ``pack`` also take as loose files (``--checkout-mandate``)."""

DEFAULT_SKEW = REPORT_DEFAULT_SKEW
"""Default of ``--skew`` (seconds)."""

MAX_SKEW = 86_400
"""Upper bound of ``--skew`` (seconds): one day. Servers of the parties are normally seconds
apart; a day still covers a time-zone mistake (at most 14 hours) with room to spare. A larger
tolerance would let the order-of-events checks (CM16, PM16, CR06, PR06, ...) pass almost any
order, which is how a FAILED bundle could be turned into VERIFIED."""

CONSTRAINT_TYPES: tuple[str, ...] = CHECKOUT_TYPES + PAYMENT_TYPES
"""Constraint types ``--require-constraint`` accepts."""

AT_FORMS = (
    "Unix seconds (e.g. 1777343400), an RFC 3339 date-time with a time zone "
    "(e.g. 2026-04-28T02:30:00Z or 2026-04-28T11:30:00+09:00), or a date 2026-04-28 "
    "(midnight UTC)"
)

_MINOR = re.compile(r"-?[0-9]{1,18}")
BATCH_ONLY_ONE = ("expect_checkout_id", "expect_total", "prior_total", "prior_uses")
"""Options that describe one transaction and are therefore refused in a batch run."""


def parse_at(value: str | None) -> int | None:
    """``--at`` through :func:`constraints.parse_instant`.

    Raises:
        InputError: Listing the accepted forms.
    """
    if value is None:
        return None
    ts = parse_instant(value)
    if ts is None:
        shown = value if len(value) <= 40 else value[:40] + "..."
        raise InputError(f"--at {shown!r} is not a valid time; give {AT_FORMS}")
    return ts


def parse_amount(pair: list[str], flag: str, *, allow_negative: bool = False) -> dict[str, Any]:
    """Parse ``MINOR_UNITS CURRENCY`` (``12500 USD`` is USD 125.00) into an AP2 Amount.

    Raises:
        InputError: For decimals, non-integers, negative amounts or unknown currency codes.
    """
    raw_amount, raw_cur = pair[0].strip(), pair[1].strip()
    cur = raw_cur.upper()
    if not currency.is_currency_code(cur):
        raise InputError(
            f"{flag}: {raw_cur[:20]!r} is not an ISO 4217 currency code; give it as "
            f"{flag} MINOR_UNITS CURRENCY, e.g. {flag} 12500 USD for USD 125.00"
        )
    if not _MINOR.fullmatch(raw_amount):
        hint = ""
        if re.fullmatch(r"-?[0-9]+[.,][0-9]+", raw_amount):
            exp, _known = currency.exponent(cur)
            whole, _, frac = raw_amount.replace(",", ".").partition(".")
            if len(frac) <= exp:
                minor = int(whole + frac.ljust(exp, "0")) if exp else int(whole)
                hint = f" ({cur} {raw_amount} is {minor})"
        raise InputError(
            f"{flag}: {raw_amount[:20]!r} is not a whole number of minor units{hint}; give "
            f"{flag} MINOR_UNITS CURRENCY, e.g. {flag} 12500 USD for USD 125.00"
        )
    amount = int(raw_amount)
    if amount < 0 and not allow_negative:
        raise InputError(f"{flag}: the amount must not be negative")
    return {"amount": amount, "currency": cur}


def parse_constraint_types(values: list[str] | None) -> list[str]:
    """Validate ``--require-constraint`` values, suggesting the closest known type.

    Raises:
        InputError: For an unknown constraint type.
    """
    out: list[str] = []
    for v in values or []:
        t = v.strip()
        if t not in CONSTRAINT_TYPES:
            close = difflib.get_close_matches(t.lower(), CONSTRAINT_TYPES, n=1, cutoff=0.6)
            hint = f"; did you mean {close[0]!r}?" if close else ""
            shown = t if len(t) <= 60 else t[:60] + "..."
            raise InputError(
                f"--require-constraint {shown!r} is not a known constraint type{hint} Known: "
                + ", ".join(CONSTRAINT_TYPES)
            )
        if t not in out:
            out.append(t)
    return out


def load_agent_key(path: str) -> dict[str, Any]:
    """Read the one public key given with ``--expect-agent-key`` (JWK, JWKS or PEM).

    Raises:
        InputError: For private keys, unsupported keys, or a file with several keys.
    """
    items = load_key_file(path, "--expect-agent-key")
    if len(items) != 1:
        raise InputError(
            f"--expect-agent-key {path}: the file holds {len(items)} keys; give exactly the "
            "agent's one public key"
        )
    return dict(items[0].jwk)


def verifier_options(args: argparse.Namespace) -> dict[str, Any]:
    """Collect ``expected`` (aud/nonce and relying-party members), ``history``, ``require_pinned``.

    Returns:
        Keyword arguments for :func:`~ap2_evidence.verify.verify_bundle` (only those given).

    Raises:
        InputError: If any value is invalid.
    """
    expected: dict[str, Any] = {}
    for kind in ("checkout", "payment"):
        for claim in ("aud", "nonce"):
            value = getattr(args, f"expect_{kind}_{claim}", None)
            if value is not None:
                expected.setdefault(kind, {})[claim] = value
    if getattr(args, "expect_agent_key", None):
        expected["agent_key"] = load_agent_key(args.expect_agent_key)
    for name in ("checkout_id", "merchant_id"):
        value = getattr(args, f"expect_{name}", None)
        if value is not None:
            if not value.strip():
                raise InputError(f"--expect-{name.replace('_', '-')} must not be empty")
            expected[name] = value
    if getattr(args, "expect_total", None):
        expected["total"] = parse_amount(args.expect_total, "--expect-total")
    req = parse_constraint_types(getattr(args, "require_constraint", None))
    if req:
        expected["require_constraints"] = req
    history: dict[str, Any] = {}
    if getattr(args, "prior_total", None):
        history["prior_total"] = parse_amount(args.prior_total, "--prior-total")
    if getattr(args, "prior_uses", None) is not None:
        if args.prior_uses < 0:
            raise InputError("--prior-uses must not be negative")
        history["prior_uses"] = args.prior_uses
    out: dict[str, Any] = {}
    if expected:
        out["expected"] = expected
    if history:
        out["history"] = history
    if getattr(args, "require_pinned", False):
        out["require_pinned"] = True
    return out


# --------------------------------------------------------------------------- shared parser


class Parser(argparse.ArgumentParser):
    """An argument parser whose usage errors are one line on stderr, with exit code 2."""

    def error(self, message: str) -> Any:  # one line, exit 2
        """Print ``ap2-evidence: error: MESSAGE (see --help)`` and exit with code 2."""
        self.exit(EXIT_USAGE, f"ap2-evidence: error: {message} (see --help)\n")


class HelpFormatter(argparse.HelpFormatter):
    """Help text wrapped without breaking a word at a hyphen, so that URLs stay whole."""

    def _split_lines(self, text: str, width: int) -> list[str]:
        import textwrap

        text = self._whitespace_matcher.sub(" ", text).strip()
        return textwrap.wrap(text, width, break_on_hyphens=False, break_long_words=False)

    def _fill_text(self, text: str, width: int, indent: str) -> str:
        import textwrap

        text = self._whitespace_matcher.sub(" ", text).strip()
        return textwrap.fill(
            text,
            width,
            initial_indent=indent,
            subsequent_indent=indent,
            break_on_hyphens=False,
            break_long_words=False,
        )


def note(text: str) -> None:
    """Print a note about the input on stderr (``ap2-evidence: note: ...``)."""
    print(f"ap2-evidence: note: {text}", file=sys.stderr)


# --------------------------------------------------------------------------- shared options

_Target = argparse.ArgumentParser | argparse._ArgumentGroup


def add_keys(p: _Target, effect: str = "they take precedence over keys in the bundle") -> None:
    """Add ``--trusted-keys`` and the role-key options ``--issuer-key`` ... ``--processor-key``."""
    p.add_argument(
        "--trusted-keys",
        metavar="FILE",
        help='keys you trust, as {"mandate_issuer": [JWK...], "merchant": [...], '
        f'"payment_processor": [...]}}; {effect}',
    )
    for role, flag in ROLE_FLAGS.items():
        p.add_argument(
            flag,
            dest=ROLE_DEST[role],
            action="append",
            metavar="FILE",
            help=f"public key of the {role.replace('_', ' ')} (repeatable): a JWK, a JWKS, a PEM "
            "public key or a PEM X.509 certificate (its chain is not validated); EC P-256 only",
        )


def add_expect(p: _Target, where: str, *, nonce: bool = True) -> None:
    """Add ``--expect-checkout-aud`` / ``--expect-payment-aud`` (and the nonce options).

    Args:
        p: The parser or argument group.
        where: How the value relates to the bundle's own ``expected`` member (shown in help).
        nonce: False for a run over many bundles: a nonce belongs to one transaction, so only
            the ``aud`` options are added.
    """
    for kind in ("checkout", "payment"):
        for claim in ("aud", "nonce") if nonce else ("aud",):
            p.add_argument(
                f"--expect-{kind}-{claim}",
                dest=f"expect_{kind}_{claim}",
                metavar="VALUE",
                help=f"the {claim} the closed {kind} mandate must carry ({where})",
            )


def add_time(p: _Target) -> None:
    """Add ``--skew`` and ``--at``."""
    p.add_argument(
        "--skew",
        type=int,
        default=DEFAULT_SKEW,
        metavar="SECONDS",
        help="clock skew allowed when the order of events is checked (default "
        f"{DEFAULT_SKEW}, at most {MAX_SKEW}: one day); a report states it when it is not the "
        "default",
    )
    p.add_argument(
        "--at",
        metavar="UNIX_TS|ISO8601",
        help="also check that the mandates were valid at this time: Unix seconds, an RFC 3339 "
        "date-time with time zone (2026-04-28T02:30:00Z) or a date (2026-04-28, midnight UTC)",
    )


def add_linking(p: _Target, *, default: bool) -> None:
    """Add ``--link-payments`` / ``--no-link-payments`` and ``--jobs``.

    Args:
        p: The parser or argument group.
        default: Whether the bundles are linked when neither option is given (off for
            ``verify``, on for ``assess``).
    """
    both = p.add_mutually_exclusive_group()
    both.add_argument(
        "--link-payments",
        dest="link_payments",
        action="store_true",
        default=default,
        help="read the bundles of the run together: find a payment mandate or checkout used "
        "for more than one payment, and check budget and use limits against the earlier "
        "payments in the run (a lower bound: payments not given are not counted); see "
        f"{DOCS_URL}/linking-payments.md" + (" (the default here)" if default else ""),
    )
    both.add_argument(
        "--no-link-payments",
        dest="link_payments",
        action="store_false",
        help="verify every bundle on its own, as if each were the only one"
        + ("" if default else " (the default here)"),
    )
    p.add_argument(
        "--jobs",
        type=int,
        default=1,
        metavar="N",
        help="verify in N processes (default 1); the output is the same, in the same order; "
        "worth it from a few hundred bundles on",
    )


def add_exclude(p: _Target) -> None:
    """Add ``--exclude PATTERN`` (files of a folder the run leaves out on purpose)."""
    p.add_argument(
        "--exclude",
        action="append",
        metavar="PATTERN",
        help="leave out the files of a folder whose name, or path inside the folder, matches "
        "PATTERN (* and ? wildcards; repeatable), e.g. --exclude 'keys*.json'; the files left "
        "out are listed in the output",
    )


def check_skew(args: argparse.Namespace) -> None:
    """Refuse a negative ``--skew`` or one above :data:`MAX_SKEW`.

    Raises:
        InputError: If it is out of range.
    """
    check_skew_value(args.skew)


def check_skew_value(skew: int) -> None:
    """Refuse a ``--skew`` value outside 0 to :data:`MAX_SKEW` seconds.

    Raises:
        InputError: If it is out of range.
    """
    if skew < 0:
        raise InputError("--skew must not be negative")
    if skew > MAX_SKEW:
        raise InputError(
            f"--skew {skew} is more than {MAX_SKEW} seconds (one day); the clock skew allows for "
            "clocks that are not quite in step, and with a larger value the order-of-events "
            "checks no longer show anything. Correct the clocks or the times instead"
        )


def role_files(args: argparse.Namespace) -> dict[str, list[str]]:
    """Role -> the key files given with that role's option."""
    return {role: list(getattr(args, dest, None) or []) for role, dest in ROLE_DEST.items()}


def read_trusted(args: argparse.Namespace) -> tuple[KeyStore | None, bytes | None]:
    """Load the pinned keys: ``--trusted-keys`` and the role-key options.

    The trusted-keys file is read once; the bytes returned are the bytes the keys were loaded
    from (``record make`` hashes them). Notes about the key files are printed on stderr.

    Returns:
        ``(store, trusted-keys file bytes or None)``.

    Raises:
        InputError: If a key file cannot be read or holds no usable key.
    """
    store: KeyStore | None = None
    data: bytes | None = None
    if getattr(args, "trusted_keys", None) is not None:
        where = f"trusted keys file {args.trusted_keys}"
        data = read_bytes(args.trusted_keys, "trusted keys file", MAX_BUNDLE_BYTES)
        store = load_trusted_keys(decode_text(data, where), where)
    role_keys = collect_role_keys(role_files(args))
    for n in role_keys.notes():
        note(n)
    return role_keys.to_keystore(store), data


def expected_values(args: argparse.Namespace) -> dict[str, dict[str, str]]:
    """The ``--expect-{checkout,payment}-{aud,nonce}`` values given, by kind and claim."""
    out: dict[str, dict[str, str]] = {}
    for kind in ("checkout", "payment"):
        for claim in ("aud", "nonce"):
            value = getattr(args, f"expect_{kind}_{claim}", None)
            if value is not None:
                out.setdefault(kind, {})[claim] = value
    return out


def input_files(args: argparse.Namespace) -> list[tuple[str, str]]:
    """Every input file named on the command line, with its flag (for overwrite checks)."""
    out: list[tuple[str, str]] = []
    for name in LOOSE_MEMBERS:
        if getattr(args, name, None):
            out.append((f"--{name.replace('_', '-')}", getattr(args, name)))
    if getattr(args, "trusted_keys", None):
        out.append(("--trusted-keys", args.trusted_keys))
    for role, dest in ROLE_DEST.items():
        out += [(ROLE_FLAGS[role], f) for f in getattr(args, dest, None) or []]
    if getattr(args, "expect_agent_key", None):
        out.append(("--expect-agent-key", args.expect_agent_key))
    if getattr(args, "signing_key", None):
        out.append(("--signing-key", args.signing_key))
    bundles = getattr(args, "bundle", None) or []
    for b in [bundles] if isinstance(bundles, str) else bundles:
        if b != "-" and not Path(b).is_dir():
            out.append(("BUNDLE", b))
    return out


def check_outputs(
    outputs: list[tuple[str, str | None]],
    args: argparse.Namespace,
    items: list[batchmod.Item] | None = None,
) -> None:
    """Refuse an output file that is another output or any input file of the run.

    The inputs are the files named on the command line (:func:`input_files`) and, for a run
    over folders, every file found in them (``items``), compared by real path and, on Windows,
    case-insensitively (:func:`~ap2_evidence.fileio.same_path`).

    Raises:
        InputError: Naming the output option and the input.
    """
    inputs = input_files(args)
    for it in items or []:
        if it.from_dir:
            inputs.append((f"bundle file {it.display} (found in the folder)", it.path))
    check_distinct(outputs, inputs)


# --------------------------------------------------------------------------- one bundle


def bundle_where(path: str) -> str:
    """How a bundle file is named in messages (``bundle FILE`` or ``bundle on stdin``)."""
    return "bundle on stdin" if path == "-" else f"bundle {path}"


def read_bundle_file(path: str) -> bytes:
    """The bytes of a bundle file, or of stdin for ``-`` (at most the bundle size limit).

    Raises:
        InputError: If it cannot be read.
    """
    return read_bytes(path, "bundle", MAX_BUNDLE_BYTES)


def verify_bundle_bytes(data: bytes, where: str = "bundle", **verify_options: Any) -> Report:
    """Parse one bundle file's bytes and verify it; the one path ``verify`` and ``record`` use.

    Args:
        data: The bytes of the file.
        where: How the file is named in messages, e.g. ``bundle purchase.json``.
        **verify_options: Keyword arguments of :func:`~ap2_evidence.verify.verify_bundle`
            (``trusted_keys``, ``skew``, ``at``, ``expected``, ``history``,
            ``require_pinned``).

    Returns:
        The report, with :attr:`~ap2_evidence.report.Report.source_sha256` set to the SHA-256
        of ``data``.

    Raises:
        InputError: If the bytes are not a readable bundle object (nothing is verified then),
            or an option is invalid.
    """
    from .verify import verify_bundle  # imported here: verify is large and imports report

    bundle = parse_bundle_text(decode_text(data, where), where)
    shown = "stdin" if where == "bundle on stdin" else where.removeprefix("bundle ")
    require_bundle_object(bundle, shown)
    report = verify_bundle(bundle, **verify_options)
    report.source_sha256 = hashlib.sha256(data).hexdigest()
    return report


# --------------------------------------------------------------------------- many bundles

RenderFactory = Callable[[argparse.Namespace], Callable[[Report], str]]
"""A module-level function that returns the report renderer for a parsed command line."""


def verify_kwargs(args: argparse.Namespace, trusted: KeyStore | None) -> dict[str, Any]:
    """Keyword arguments of ``verify_bundle`` for a parsed command line and its pinned keys.

    Raises:
        InputError: If an option is invalid.
    """
    return {
        "trusted_keys": trusted,
        "skew": args.skew,
        "at": parse_at(args.at),
        **verifier_options(args),
    }


def batch_worker(spec: tuple[argparse.Namespace, RenderFactory | None]) -> batchmod.Worker:
    """Set up one worker process of a ``--jobs`` run from the parsed command line."""
    import contextlib
    import io

    args, factory = spec
    with contextlib.redirect_stderr(io.StringIO()):  # the main process printed the notes
        trusted = read_trusted(args)[0]
    kwargs = verify_kwargs(args, trusted)

    def run_one(bundle: Any) -> Report:
        from .verify import verify_bundle

        return verify_bundle(bundle, **kwargs)

    return batchmod.Worker(run_one, factory(args) if factory is not None else None)


def check_jobs(args: argparse.Namespace) -> None:
    """Refuse a ``--jobs`` value outside 1 to :data:`~ap2_evidence.batch.MAX_JOBS`.

    Raises:
        InputError: If it is out of range.
    """
    if not 1 <= args.jobs <= batchmod.MAX_JOBS:
        raise InputError(f"--jobs must be between 1 and {batchmod.MAX_JOBS}")


def check_batch_options(args: argparse.Namespace, run: str) -> None:
    """Refuse the options that describe one transaction in a run over many bundles.

    Also checks ``--jobs`` and parses every verifier option, so that a bad value stops the run
    before any file is read.

    Args:
        args: The parsed command line.
        run: How the run is named in the message, e.g. ``a batch run``.

    Raises:
        InputError: For such an option or an invalid value.
    """
    check_jobs(args)
    if any("nonce" in v for v in expected_values(args).values()):
        raise InputError(
            f"--expect-checkout-nonce/--expect-payment-nonce cannot be used in {run}: a "
            "nonce belongs to one transaction; put it into each bundle's expected member"
        )
    for name in BATCH_ONLY_ONE:
        if getattr(args, name, None) is not None:
            raise InputError(
                f"--{name.replace('_', '-')} describes one transaction and cannot be used in "
                f"{run}; verify that bundle on its own"
            )
    verifier_options(args)
    parse_at(args.at)


def check_paths_exist(paths: list[str], verb: str) -> None:
    """Stop with one message when none of the given files and folders exists.

    Raises:
        InputError: If none exists.
    """
    missing = [b for b in paths if not Path(b).exists()]
    if missing and len(missing) == len(paths):
        shown = ", ".join(missing[:5]) + (
            f" and {len(missing) - 5} more" if len(missing) > 5 else ""
        )
        raise InputError(
            f"nothing to {verb}: {shown} not found; check the path and the current directory"
        )


def run_batch(
    args: argparse.Namespace,
    items: list[batchmod.Item],
    trusted: KeyStore | None,
    *,
    link: bool,
    out_dir: Path | None = None,
    ext: str = "txt",
    render_factory: RenderFactory | None = None,
) -> batchmod.Batch:
    """Verify ``items`` as ``verify FOLDER`` does (``assess`` uses the same path).

    With ``link``, the payments are linked across bundles (``--link-payments``); with
    ``args.jobs`` > 1 the bundles are verified (and reports rendered) in that many processes.

    Raises:
        InputError: If an option is invalid.
    """
    from .verify import verify_bundle

    kwargs = verify_kwargs(args, trusted)

    def run_one(bundle: Any) -> Report:
        return verify_bundle(bundle, **kwargs)

    def run_with_history(bundle: Any, history: dict[str, Any]) -> Report:
        return verify_bundle(bundle, **{**kwargs, "history": history})

    render = render_factory(args) if render_factory is not None else None
    return batchmod.run(
        items,
        run_one,
        render,
        out_dir,
        ext,
        reverify=run_with_history if link else None,
        jobs=args.jobs,
        worker=(batch_worker, (args, render_factory)),
    )


# --------------------------------------------------------------------------- assertions


def add_arguments(p: argparse.ArgumentParser) -> None:
    """Add the verifier-side assertion options (``verify``, ``assess``, ``record make``)."""
    g = p.add_argument_group(
        "what you assert as the verifier",
        "Values you, the person running the verifier, assert from your own records. They are "
        "not read from the bundle and not stored by 'pack'. Amounts are in minor units "
        "followed by the currency code: 12500 USD is USD 125.00, 500 JPY is JPY 500.",
    )
    g.add_argument(
        "--require-pinned",
        action="store_true",
        help="do not accept signatures that verify only under keys supplied inside the bundle: "
        "such a check becomes a required SKIP, so the verdict is at best INCOMPLETE",
    )
    g.add_argument(
        "--expect-agent-key",
        metavar="FILE",
        help="public key of the agent the closed mandates must be bound to (JWK, JWKS with one "
        "key, PEM public key or certificate)",
    )
    g.add_argument(
        "--expect-checkout-id", metavar="ID", help="the checkout id the checkout must carry"
    )
    g.add_argument(
        "--expect-merchant-id", metavar="ID", help="the merchant id the checkout must name"
    )
    g.add_argument(
        "--expect-total",
        nargs=2,
        metavar=("MINOR_UNITS", "CURRENCY"),
        help="the checkout total and payment amount you expect, e.g. 9998 USD for USD 99.98",
    )
    g.add_argument(
        "--require-constraint",
        action="append",
        metavar="TYPE",
        help="a constraint type the open mandates must carry (repeatable), e.g. "
        "payment.amount_range; one of: " + ", ".join(CONSTRAINT_TYPES),
    )
    g.add_argument(
        "--prior-total",
        nargs=2,
        metavar=("MINOR_UNITS", "CURRENCY"),
        help="what you assert was already paid under the open payment mandate before this "
        "payment (for payment.budget), e.g. 12500 USD for USD 125.00",
    )
    g.add_argument(
        "--prior-uses",
        type=int,
        metavar="N",
        help="how many payments you assert were already made under the open payment mandate "
        "(for payment.agent_recurrence)",
    )
