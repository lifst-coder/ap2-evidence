"""Linking the payments of one batch run (``verify FOLDER --link-payments``).

Each bundle is first verified alone. This module then reads the bundles as one set and adds
the checks across bundles (``LK01``-``LK04``, :data:`~ap2_evidence.checks.LINK_REGISTRY`) to
each report. The rules, and what they cannot show, are in ``docs/linking-payments.md``:

* Identity. Every signed token is identified by what it signs, never by its signature:
  :func:`~ap2_evidence.jose.signed_content_id`, the SHA-256 of its payload as canonical JSON.
  Nobody can change that value without the signer's key, and the signer cannot change it by
  signing the same claims again, with another header or another serialisation. The open
  payment mandate is identified by segment 1 of the payment mandate chain, the closed one by
  its last segment. A checkout is identified by the merchant's signed checkout: its signed
  contents, and its ``id`` under the merchant key that verified it (CM32); a payment mandate
  whose checkout JWT is not disclosed falls back to its ``transaction_id``. A payment is
  identified by the receipt's ``payment_id`` under its ``iss`` (the processor); a receipt
  without a ``payment_id`` shows at most one payment per closed mandate.
* Payments. One grouping of the files into payments (:meth:`_Linker.payment_of`, each
  report's ``linked.payment_group``) is used by LK01-LK04, the batch summary and the
  readiness assessment. Files with the same bytes, the same four artifacts (compared by signed
  contents), the same closed mandate with the same payment receipt or payment (or none), or a
  retry (same checkout and amount, same payment id) are one payment (LK01). Only receipts that
  count, report success and carry different payment ids show a second payment (LK02, LK03);
  what the receipts leave open (one payment id for different payments, receipts without a
  payment id) is counted as one payment and never passes silently (LK01, LK04 WARN).
* History. A payment counts as spent when the open mandate's issuer signature (PM03), the
  closed mandate (PM08, PM09, PM13) and its payment receipt (:meth:`Report.receipt_says` is
  ``success``) verified, whatever else its bundle fails: the processor's signed receipt is what
  shows that money moved. A declined payment spends nothing.
* Order. The payment processor's receipt ``iat``, else the agent's closed mandate ``iat``; ties
  are broken by the closed mandate ``iat``. Payments still tied, or without a usable time, are
  treated as simultaneous: each is in the other's history.
* Cumulative limits are evaluated by re-verifying the bundle with the folder history as
  ``history=``, the same path as ``--prior-total`` / ``--prior-uses``, and taking its PM39.
  The folder history is a lower bound, so LK04 can show a limit exceeded but never that it
  was respected; PM39 itself stays a required SKIP.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from . import constraints as C
from .checks import LINK_REGISTRY
from .jose import JoseError, parse_compact, signed_content_id
from .report import (
    FAIL,
    PASS,
    SKIP,
    WARN,
    CheckResult,
    Report,
    action_text,
    plain_text,
)
from .sdjwt import SdJwtError, mandate_items, parse_chain, resolve

ARTIFACT_MEMBERS = ("checkout_mandate", "payment_mandate", "checkout_receipt", "payment_receipt")

LOWER_BOUND = (
    "This history is only what is in this folder: payments under the same mandate that are "
    "not in it are not counted, so a pass here does not show that the limit was respected "
    "(PM39 stays not verified)."
)
REL_IDENTICAL = "identical file"
"""Relation (``linked.related[].relations``): the two files have the same bytes."""
REL_SAME_EVIDENCE = "same mandates and receipts"
"""Relation: the same four artifacts, compared by signed contents."""
REL_SAME_PAYMENT = "same payment"
"""Relation: one payment by the ledger's rule (:meth:`_Linker.payment_of`), not a copy of the
file or of all four artifacts."""
REL_SAME_CLOSED = "same closed payment mandate"
REL_SAME_OPEN = "same open payment mandate"
REL_SAME_CHECKOUT = "same checkout"
UNCERTAIN_REASONS: dict[str, str] = {
    "receipts_without_id": "receipts without a payment id cannot tell whether a checkout was "
    "paid once or more than once",
    "payment_id_reused": "one payment id is given for different checkouts or amounts, so it "
    "cannot be told whether that is one payment or several",
}
"""Why a count of payments is a range (``linking.uncertain``, ``linked.count_uncertain``)."""


def payments_words(lo: int, hi: int) -> str:
    """'2 distinct payments', or '1 or 2 distinct payments' / '3 to 5 ...' for a range."""
    if hi <= lo:
        return f"{lo} distinct payment{'' if lo == 1 else 's'}"
    span = f"{lo} or {hi}" if hi == lo + 1 else f"{lo} to {hi}"
    return f"{span} distinct payments"


def uncertain_words(reasons: list[str] | tuple[str, ...]) -> str:
    """The reasons of a range, in words joined by '; '."""
    return "; ".join(UNCERTAIN_REASONS.get(r, r) for r in reasons)


REL_OTHER_OUTCOME = "same payment id, other outcome"
"""Relation: receipts that count give the same ``iss`` and ``payment_id`` but report different
outcomes (one success, one declined). The files are not copies of one payment."""
RELATIONS = (
    REL_IDENTICAL,
    REL_SAME_EVIDENCE,
    REL_SAME_PAYMENT,
    REL_SAME_CLOSED,
    REL_SAME_OPEN,
    REL_SAME_CHECKOUT,
    REL_OTHER_OUTCOME,
)
"""Every relation string a linked report can carry, in the order they are listed."""
COPY_RELATIONS = frozenset({REL_IDENTICAL, REL_SAME_EVIDENCE, REL_SAME_PAYMENT})
"""Relations that make two files one payment (LK01). The readiness assessment groups files by
their ``linked.payment_group`` (:func:`ap2_evidence.assess.copy_groups`), which is the same rule
(:meth:`_Linker.payment_of`)."""

_FOLDER = "taken from the earlier payments in this folder, a lower bound"

_PAYMENT = "payment "
"""Prefix of a payment identity taken from the receipt's ``iss`` and ``payment_id``."""
_MANDATE = "mandate "
"""Prefix of a payment identity for a receipt without ``payment_id``: its closed mandate."""


@dataclass
class Entry:
    """One bundle of a batch run, after it was verified alone."""

    file: str
    sha256: str
    bundle: dict[str, Any]
    report: Report


@dataclass
class _Facts:
    file: str
    sha256: str
    evidence: tuple[Any, ...]
    open_id: str | None = None
    closed_id: str | None = None
    tx: str | None = None
    checkout_keys: list[tuple[str, str]] = field(default_factory=list)
    checkout_ref: tuple[str, str] | None = None
    amount: dict[str, Any] | None = None
    closed_iat: int | None = None
    receipt_id: str | None = None
    receipt_iat: int | None = None
    payment_id: str | None = None
    says: str | None = None
    authentic: bool = False
    alone: str = ""
    bundle_keys: bool = False
    unreadable: str = ""
    """What of this bundle the linker could not identify (empty if everything it needs was
    identified): such a bundle is compared with nothing but identical files, and says so."""
    ambiguous: str = ""
    """Why this bundle's success receipt is not counted as a payment of its own, although it
    counts: it has no payment id and could belong to either of two payments (empty if not)."""

    @property
    def spent(self) -> bool:
        """True if this payment counts as spent in the history (see the module docstring)."""
        return (
            self.authentic
            and self.says == "success"
            and self.amount is not None
            and self.open_id is not None
        )

    @property
    def unit(self) -> str | None:
        """The payment this bundle shows, if its receipt counts and reports success.

        ``payment [iss, payment_id]``, or ``mandate <closed id>`` for a receipt without a
        payment id (such receipts show at most one payment per closed mandate). The same
        payment id from the same processor is one payment, also when two receipts give it for
        two different closed mandates (a processor that deduplicates two authorisations of
        one checkout does exactly that).
        """
        if self.authentic and self.says == "success" and self.closed_id:
            if self.payment_id is not None:
                return _PAYMENT + self.payment_id
            return _MANDATE + self.closed_id
        return None

    @property
    def paid(self) -> bool:
        """True if this bundle shows a payment that is counted (see :attr:`unit`)."""
        return self.unit is not None and not self.ambiguous and not self.unreadable

    @property
    def time(self) -> tuple[int, int | None] | None:
        primary = self.receipt_iat if self.says is not None else None
        if primary is None:
            primary = self.closed_iat
        return None if primary is None else (primary, self.closed_iat)


def _ok(report: Report, cid: str) -> bool:
    try:
        c = report.check(cid)
    except KeyError:
        return False
    return c.status == PASS or (c.status == SKIP and not c.required)


def _status(report: Report, cid: str) -> str | None:
    try:
        return report.check(cid).status
    except KeyError:
        return None


def authentic(report: Report) -> bool:
    """True if the payment authorisation of this bundle verified (PM03, PM08, PM09, PM13).

    The open mandate's issuer signature must PASS; the agent's closed mandate checks must PASS
    or be skipped as not required.
    """
    return all(_ok(report, c) for c in ("PM03", "PM08", "PM09", "PM13")) and (
        _status(report, "PM03") == PASS
    )


def receipt_payment_id(token: Any) -> str | None:
    """``[iss, payment_id]`` of a receipt token as JSON, unverified; None without both."""
    try:
        p = parse_compact(token).payload
    except (JoseError, ValueError, TypeError, RecursionError):
        return None
    if not isinstance(p, dict):
        return None
    pid, iss = p.get("payment_id"), p.get("iss")
    if isinstance(pid, str) and pid and isinstance(iss, str):
        return json.dumps([iss, pid])
    return None


def payment_unit(report: Report) -> str | None:
    """The payment a linked report's bundle shows (``linked.payment``), or None.

    Two bundles with the same value show one payment: receipts for the same payment id from
    the same processor, or, for receipts without a payment id, the same closed payment mandate.
    None if the bundle shows no payment of its own or was not linked.
    """
    value = (report.linked or {}).get("payment")
    return value if isinstance(value, str) else None


def token_id(token: Any) -> str | None:
    """The identity of one compact JWS (:func:`~ap2_evidence.jose.signed_content_id`)."""
    try:
        return signed_content_id(parse_compact(token))
    except (JoseError, ValueError, RecursionError):
        return None


def segment_ids(chain: Any) -> tuple[str | None, str | None]:
    """(open id, closed id) of a payment mandate chain, unverified; None where absent.

    Each id is the signed contents of the segment's issuer-signed JWT
    (:func:`~ap2_evidence.jose.signed_content_id`): it does not depend on the signature, the
    JWS header, the disclosures presented with it or the JSON serialisation.
    """
    if not isinstance(chain, str):
        return None, None
    try:
        segs = parse_chain(chain)
        ids = [signed_content_id(s.jws) for s in segs]
    except (SdJwtError, JoseError, ValueError, RecursionError):
        return None, None
    if not ids:
        return None, None
    return (ids[0] if len(ids) == 2 else None), ids[-1]


def open_mandate_id(bundle: Any) -> str | None:
    """The open payment mandate's id (its signed contents), not verified."""
    if not isinstance(bundle, dict):
        return None
    return segment_ids(bundle.get("payment_mandate"))[0]


def count_shared(bundles: list[Any]) -> int:
    """How many of ``bundles`` share their open payment mandate with another one."""
    seen: dict[str, int] = {}
    for b in bundles:
        oid = open_mandate_id(b)
        if oid is not None:
            seen[oid] = seen.get(oid, 0) + 1
    return sum(n for n in seen.values() if n > 1)


def _artifact_id(value: Any) -> str | None:
    """An artifact compared by what is signed: every JWS in it replaced by its signed contents.

    Disclosures stay as they are (a disclosure is bound to its signed digest byte for byte).
    """
    if value is None:
        return None
    if isinstance(value, str):
        parts = []
        for piece in value.strip().split("~"):
            tid = token_id(piece) if piece.count(".") == 2 else None
            parts.append("jws:" + tid if tid is not None else piece)
        return "~".join(parts)
    try:
        return json.dumps(value, sort_keys=True, default=str)
    except (TypeError, ValueError, RecursionError):
        return repr(type(value))


def _closed_object(chain: str) -> tuple[dict[str, Any] | None, int | None]:
    try:
        segs = parse_chain(chain)
    except (SdJwtError, JoseError, ValueError):
        return None, None
    if not segs:
        return None, None
    seg = segs[-1]
    res = resolve(seg)
    items = mandate_items(res.payload) if isinstance(res.payload, dict) else []
    obj = items[0] if len(items) == 1 and isinstance(items[0], dict) else None
    iat = seg.jws.payload.get("iat") if isinstance(seg.jws.payload, dict) else None
    if len(segs) == 1 and obj is not None and "iat" in obj:
        iat = obj.get("iat")
    return obj, iat if C.is_int(iat) else None


def _verifying_key(report: Report, role: str, used_for: str) -> str | None:
    """Thumbprint of the key of ``role`` that verified ``used_for`` in this report."""
    for k in report.evidence.get("keys") or []:
        if (
            isinstance(k, dict)
            and k.get("role") == role
            and used_for in (k.get("used_for") or [])
            and isinstance(k.get("thumbprint"), str)
        ):
            return str(k["thumbprint"])
    return None


def _checkout(f: _Facts, b: dict[str, Any], r: Report) -> None:
    """The checkout identities of a payment whose transaction_id is known (see LK03)."""
    assert f.tx is not None
    f.checkout_keys = [("tx", f.tx)]
    if _status(r, "PM30") != PASS:
        return
    cm = b.get("checkout_mandate")
    obj = _closed_object(cm)[0] if isinstance(cm, str) else None
    cj = obj.get("checkout_jwt") if obj is not None else None
    if not isinstance(cj, str):
        return  # not disclosed: PM30 compared transaction_id with checkout_hash only
    try:
        jws = parse_compact(cj)
    except (JoseError, ValueError, RecursionError):
        return
    try:
        content = signed_content_id(jws)
    except (ValueError, TypeError, RecursionError):
        f.unreadable = f.unreadable or "the merchant's signed checkout"
        return
    f.checkout_keys.append(("checkout", content))
    merchant = _verifying_key(r, "merchant", "the checkout JWT")
    cid = jws.payload.get("id") if isinstance(jws.payload, dict) else None
    if merchant and isinstance(cid, str) and cid and _status(r, "CM32") == PASS:
        f.checkout_ref = (merchant, cid)
        f.checkout_keys.append(("checkout_ref", json.dumps([merchant, cid])))


def _facts(e: Entry) -> _Facts:
    b, r = e.bundle, e.report
    ev = tuple(_artifact_id(b.get(m)) for m in ARTIFACT_MEMBERS)
    f = _Facts(e.file, e.sha256, ev, alone=r.verdict)
    chain = b.get("payment_mandate")
    f.open_id, f.closed_id = segment_ids(chain)
    f.authentic = authentic(r)
    if f.closed_id is None and _status(r, "PM01") == PASS:
        # the bundle's own checks read the chain, but its identity could not be computed
        f.unreadable = "the payment mandate"
    if isinstance(chain, str) and f.closed_id is not None:
        obj, f.closed_iat = _closed_object(chain)
        if obj is not None and r.check("PM13").status == PASS:
            tx = obj.get("transaction_id")
            f.tx = tx if isinstance(tx, str) else None
            amt = obj.get("payment_amount")
            if (
                isinstance(amt, dict)
                and C.is_int(amt.get("amount"))
                and isinstance(amt.get("currency"), str)
            ):
                f.amount = {"amount": amt["amount"], "currency": amt["currency"]}
    if f.tx is not None:
        _checkout(f, b, r)
    rec = b.get("payment_receipt")
    if isinstance(rec, str):
        f.says = r.receipt_says("payment")
        f.receipt_id = token_id(rec)
        if f.receipt_id is None:
            if _status(r, "PR01") == PASS:
                f.unreadable = f.unreadable or "the payment receipt"
            f.receipt_id = (
                "unreadable " + hashlib.sha256(rec.encode("utf-8", "replace")).hexdigest()
            )
        try:
            p = parse_compact(rec).payload
        except JoseError:
            p = {}
        if isinstance(p, dict):
            f.receipt_iat = p["iat"] if C.is_int(p.get("iat")) else None
            f.payment_id = receipt_payment_id(rec)
    for cid in ("PM03", "PR02"):
        prov = r.check(cid).key_provenance or ""
        if "bundle" in prov.split("/"):
            f.bundle_keys = True
    return f


def _safe_facts(e: Entry) -> _Facts:
    """:func:`_facts`, or only the file identity if the bundle defeats it.

    Such a bundle then links to nothing but identical files, counts for nothing, and its LK01
    says that it could not be identified (``identity_unreadable``).
    """
    try:
        return _facts(e)
    except Exception:  # noqa: BLE001 - one hostile bundle must not stop the run
        return _Facts(e.file, e.sha256, (), alone=e.report.verdict, unreadable="this bundle")


def _outcomes_differ(f: _Facts, g: _Facts) -> bool:
    """True if both receipts count and one reports success, the other a decline."""
    return f.says is not None and g.says is not None and f.says != g.says


class _UnionFind:
    """Union-find over the bundle indexes of a run (the smaller index becomes the root)."""

    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, i: int) -> int:
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)

    def copy(self) -> _UnionFind:
        out = _UnionFind(0)
        out.parent = list(self.parent)
        return out


def _before_or_same(u: _Facts, e: _Facts) -> bool:
    tu, te = u.time, e.time
    if tu is None or te is None:
        return True
    if tu[0] != te[0]:
        return tu[0] < te[0]
    if tu[1] is None or te[1] is None:
        return True
    return tu[1] <= te[1]


def _result(
    cid: str, status: str, detail: str, reason: str | None = None, **kw: Any
) -> CheckResult:
    d = LINK_REGISTRY[cid]
    if status != PASS and reason is None:
        reason = "not_applicable" if status == SKIP else "unspecified"
    return CheckResult(
        id=cid,
        group=d.group,
        title=d.title,
        status=status,
        required=False,
        detail=detail,
        spec_ref=d.spec_ref,
        reason=None if status == PASS else reason,
        **kw,
    )


RELATED_MAX = 100
"""At most this many related files are listed per report (the rest are counted)."""
_NAMES_MAX = 20


def _names(fs: list[_Facts]) -> str:
    return _list(sorted({f.file for f in fs}))


def _list(names: list[str]) -> str:
    more = f" and {len(names) - _NAMES_MAX} more" if len(names) > _NAMES_MAX else ""
    return ", ".join(names[:_NAMES_MAX]) + more


def _amount(a: dict[str, Any] | None) -> str:
    return C.amount_label(a) if a else "an unknown amount"


def _payment_label(unit: str) -> str:
    """A payment identity in words."""
    if unit.startswith(_PAYMENT):
        try:
            iss, pid = json.loads(unit[len(_PAYMENT) :])
        except (ValueError, TypeError):
            return C.u(unit, 80)
        return f"payment id {C.q(pid, 60)} from {C.q(iss, 60)}"
    return "a receipt without a payment id"


def _closed(f: _Facts) -> str | None:
    return f.closed_id


def _one_per(fs: list[_Facts], key: Callable[[_Facts], Any]) -> list[str]:
    """One file name per distinct ``key`` (the first name in sorted order): copies once."""
    first: dict[Any, str] = {}
    for g in fs:
        k = key(g)
        if k not in first or g.file < first[k]:
            first[k] = g.file
    return sorted(first.values())


_KEYS_NOTE = (
    " Some of these signatures were checked only with keys supplied inside the bundles; whoever "
    "assembled the folder could have made them. Pin the keys with --trusted-keys and add "
    "--require-pinned so that such bundles do not count."
)


@dataclass
class Linking:
    """What the ``--link-payments`` run found, for the batch summary."""

    open_mandates: list[dict[str, Any]] = field(default_factory=list)
    duplicate_files: list[list[str]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    cumulative_checked: int = 0
    """Bundles whose budget or use limit was evaluated with the folder history (LK04)."""
    files: int = 0
    """Bundles read together."""
    payments: int = 0
    """Distinct payments among them (:meth:`_Linker.payment_of`; the ``payment_group`` of the
    linked reports): copies and other files of one payment are one."""
    unidentified: list[str] = field(default_factory=list)
    """Files the linker could not identify (LK01 ``identity_unreadable``)."""
    payments_max: int = 0
    """Distinct payments if every grouping the receipts leave open is a separate payment (the
    certain grouping); equal to :attr:`payments` when nothing is uncertain."""
    uncertain: list[str] = field(default_factory=list)
    """Why the count is a range (:data:`UNCERTAIN_REASONS` codes), empty when it is not."""

    def to_dict(self) -> dict[str, Any]:
        """JSON form (the ``linking`` member of the batch summary)."""
        return {
            "enabled": True,
            "open_mandates": self.open_mandates,
            "duplicate_files": self.duplicate_files,
            "findings": self.findings,
            "cumulative_checked": self.cumulative_checked,
            "files": self.files,
            "payments": self.payments,
            "unidentified": self.unidentified,
            "payments_max": self.payments_max,
            "uncertain": self.uncertain,
        }


def _keys(f: _Facts) -> list[tuple[str, str]]:
    keys = [("sha", f.sha256)]
    if f.unreadable:
        return keys  # compared with identical files only
    if f.payment_id is not None and f.says is not None:
        keys.append(("pid", f.payment_id))
    if any(x is not None for x in f.evidence):
        ev = json.dumps(f.evidence, sort_keys=True, default=str)
        keys.append(("evidence", hashlib.sha256(ev.encode("utf-8", "replace")).hexdigest()))
    for name, value in (("closed", f.closed_id), ("open", f.open_id)):
        if value is not None:
            keys.append((name, value))
    keys += f.checkout_keys
    return keys


class _Linker:
    def __init__(self, entries: list[Entry], reverify: Callable[[Entry, dict[str, Any]], Report]):
        self.entries = entries
        self.reverify = reverify
        self.facts = [_safe_facts(e) for e in entries]
        self.index: dict[tuple[str, str], list[int]] = {}
        for i, f in enumerate(self.facts):
            for k in _keys(f):
                self.index.setdefault(k, []).append(i)
        self.checkouts = self._checkout_groups()
        self.files: dict[tuple[int, str], list[str]] = {}
        """Per (bundle, check): the files a FAIL or WARN is about, one per payment."""
        self.where: dict[tuple[int, str], str] = {}
        """Per (bundle, check): a sentence naming the files that hold the other payments."""
        self._closed_payments: dict[str, int] = {}
        self.unreadable = sorted({f.file for f in self.facts if f.unreadable})
        """Files the linker could not identify (each says so in its LK01)."""
        self.reused: dict[int, set[int]] = {}
        """Per bundle: the bundles whose receipts give the same payment id from the same
        processor for a different checkout or amount (``payment_id_reused``)."""
        self.uncertain: dict[int, str] = {}
        """Per payment (root index of :attr:`full`): why it may be more than one payment."""
        self._by_root: dict[int, list[int]] = {}
        self.certain, self.full = self._payments()

    def _checkout_groups(self) -> dict[int, list[int]]:
        """Authentic payments with a transaction_id, grouped by checkout.

        Two payments are for the same checkout when they share one checkout identity
        (transaction_id, signed contents of the checkout JWT, or its id under the same
        merchant key), directly or through a third payment.
        """
        parent: dict[tuple[str, str], tuple[str, str]] = {}

        def find(k: tuple[str, str]) -> tuple[str, str]:
            while parent[k] != k:
                parent[k] = parent[parent[k]]
                k = parent[k]
            return k

        members = [
            i
            for i, f in enumerate(self.facts)
            if f.authentic and f.checkout_keys and not f.unreadable
        ]
        for i in members:
            keys = self.facts[i].checkout_keys
            for k in keys:
                parent.setdefault(k, k)
            for k in keys[1:]:
                a, b = find(keys[0]), find(k)
                if a != b:
                    parent[max(a, b)] = min(a, b)
        groups: dict[tuple[str, str], list[int]] = {}
        for i in members:
            groups.setdefault(find(self.facts[i].checkout_keys[0]), []).append(i)
        return {i: groups[find(self.facts[i].checkout_keys[0])] for i in members}

    def paid_same(self, f: _Facts, g: _Facts) -> bool:
        """True if ``f`` and ``g`` hold the same closed payment mandate and the same payment.

        With a payment receipt in both: the same receipt (by signed contents); receipts for the
        same payment id that do not report different outcomes; or two receipts that report
        success where at least one has no payment id (the prose form), when the receipts with
        this closed mandate show one payment (a receipt without a payment id cannot be told
        apart from a receipt issued again for that payment, so it never shows a second one). A
        file without a payment receipt is the same payment as the others with its closed
        payment mandate only when those others show at most one payment; otherwise it could
        belong to either, and joining it would merge two payments.
        """
        if f.unreadable or g.unreadable:
            return False
        if f.closed_id is None or g.closed_id != f.closed_id:
            return False
        if f.receipt_id is not None and g.receipt_id is not None:
            if f.receipt_id == g.receipt_id:
                return True
            if f.payment_id is not None and f.payment_id == g.payment_id:
                return not _outcomes_differ(f, g)
            if (f.payment_id is None or g.payment_id is None) and f.says == g.says == "success":
                return self._payments_of_closed(f.closed_id) <= 1
            return False
        return self._payments_of_closed(f.closed_id) <= 1

    def _payments_of_closed(self, closed_id: str) -> int:
        """How many payments the receipts with this closed payment mandate show at most.

        Receipts with a payment id are one per payment id and outcome; receipts without one
        that report success are one payment together, and none besides a payment id that
        reports success; any other receipt (declined without a payment id, or one that does
        not count) is one of its own.
        """
        if closed_id not in self._closed_payments:
            keys: set[tuple[str, ...]] = set()
            for g in self.same("closed", closed_id):
                if g.receipt_id is None or g.unreadable:
                    continue
                if g.payment_id is not None:
                    keys.add(("pid", g.payment_id, g.says or ""))
                elif g.says == "success":
                    keys.add(("prose",))
                else:
                    keys.add(("receipt", g.receipt_id))
            if ("prose",) in keys and any(k[0] == "pid" and k[2] == "success" for k in keys):
                keys.discard(("prose",))
            self._closed_payments[closed_id] = len(keys)
        return self._closed_payments[closed_id]

    def _pid_payments(self, closed_id: str) -> set[str]:
        """The payment ids of the success receipts with this closed payment mandate."""
        return {
            g.payment_id
            for g in self.same("closed", closed_id)
            if g.payment_id is not None and g.says == "success" and not g.unreadable
        }

    def _retry(self, a: int, b: int) -> bool:
        """True if bundles ``a`` and ``b``, with one payment id, are a retry of one payment.

        A retry is for the same checkout (:meth:`_checkout_groups`) and the same amount; one
        payment id for a different checkout or amount is a contradiction of the processor's
        receipts (``payment_id_reused``).
        """
        f, g = self.facts[a], self.facts[b]
        if f.amount is None or f.amount != g.amount:
            return False
        return b in self.checkouts.get(a, [])

    def _payments(self) -> tuple[_UnionFind, _UnionFind]:
        """Group the bundles of the run into payments: (certain groups, groups as counted).

        Every bundle belongs to exactly one payment (a payment may also be one that was
        declined or shows no receipt). Certain: identical files, the same four artifacts,
        :meth:`paid_same`, and receipts with one payment id from one processor under the
        same closed mandate or for a retry (:meth:`_retry`). As counted, a lower bound:
        besides, receipts with one payment id for a different checkout or amount
        (``payment_id_reused``), and success receipts without a payment id for a checkout
        that one other payment (or none) paid, are one payment (the receipts do not show two).
        Such payments are recorded in :attr:`uncertain`. A receipt without a payment id next
        to two payments of its closed mandate or checkout could belong to either: it is
        counted with neither (:attr:`_Facts.ambiguous`).
        """
        facts = self.facts
        certain = _UnionFind(len(facts))
        for i, f in enumerate(facts):
            has_ev = any(x is not None for x in f.evidence)
            for j in self.near(i):
                g = facts[j]
                if j < i:
                    continue
                if (
                    g.sha256 == f.sha256
                    or (
                        has_ev
                        and not f.unreadable
                        and not g.unreadable
                        and g.evidence == f.evidence
                    )
                    or self.paid_same(f, g)
                ):
                    certain.union(i, j)
        for f in facts:
            if f.unit is None or f.payment_id is not None or f.closed_id is None or f.unreadable:
                continue
            if len(self._pid_payments(f.closed_id)) >= 2:
                f.ambiguous = (
                    "its Payment Receipt has no payment id, and the receipts with its closed "
                    "payment mandate show two payments, so it could belong to either"
                )
        by_pid: dict[str, list[int]] = {}
        for i, f in enumerate(facts):
            if f.paid and f.payment_id is not None:
                by_pid.setdefault(f.payment_id, []).append(i)
        conflicts: list[tuple[int, int]] = []
        for idx in by_pid.values():
            for a in idx:
                for b in idx:
                    if b <= a:
                        continue
                    fa, fb = facts[a], facts[b]
                    if fa.closed_id == fb.closed_id or self._retry(a, b):
                        certain.union(a, b)
                    else:
                        conflicts.append((a, b))
                        self.reused.setdefault(a, set()).add(b)
                        self.reused.setdefault(b, set()).add(a)
        full = certain.copy()
        unsure: list[tuple[int, str]] = []
        for a, b in conflicts:
            full.union(a, b)
            unsure.append((a, "payment_id_reused"))
        for members in {tuple(sorted(g)) for g in self.checkouts.values()}:
            payers = [j for j in members if facts[j].paid]
            roots: dict[int, bool] = {}
            for j in payers:
                r = full.find(j)
                roots[r] = roots.get(r, False) or facts[j].payment_id is not None
            with_id = [r for r, has in roots.items() if has]
            without = [r for r, has in roots.items() if not has]
            if not without:
                continue
            if len(with_id) >= 2:
                for j in payers:
                    if full.find(j) in without:
                        facts[j].ambiguous = (
                            "its Payment Receipt has no payment id, and the receipts for its "
                            "checkout show two payments, so it could belong to either"
                        )
                continue
            if len(with_id) + len(without) < 2:
                continue
            first = (with_id or without)[0]
            for r in without:
                if full.find(r) != full.find(first):
                    full.union(first, r)
                    unsure.append((first, "receipts_without_id"))
        for j, why in unsure:
            r = full.find(j)
            if self.uncertain.get(r) != "payment_id_reused":
                self.uncertain[r] = why
        return certain, full

    def payment_of(self, i: int) -> int:
        """The payment of bundle ``i`` as counted (a root index of :attr:`full`)."""
        return self.full.find(i)

    def _members(self, i: int) -> list[int]:
        if not self._by_root:
            for j in range(len(self.facts)):
                self._by_root.setdefault(self.full.find(j), []).append(j)
        return self._by_root[self.full.find(i)]

    def certain_name(self, i: int) -> str:
        """The first file name of bundle ``i``'s payment in the certain grouping."""
        root = self.certain.find(i)
        return min(f.file for j, f in enumerate(self.facts) if self.certain.find(j) == root)

    def payment_name(self, i: int) -> str:
        """A stable name of bundle ``i``'s payment: the first file name of its files."""
        return min(self.facts[j].file for j in self._members(i))

    def same_payment(self, i: int) -> list[_Facts]:
        """The other bundles of bundle ``i``'s payment, as counted."""
        return [self.facts[j] for j in self._members(i) if j != i]

    def outcome_differs(self, i: int) -> list[_Facts]:
        """Bundles whose counting receipt gives this one's payment id with another outcome."""
        f = self.facts[i]
        if f.payment_id is None or f.says is None:
            return []
        return [g for g in self.same("pid", f.payment_id) if _outcomes_differ(f, g)]

    def near(self, i: int) -> list[int]:
        """Indexes of the other bundles that share any identity with bundle ``i``."""
        out = {j for k in _keys(self.facts[i]) for j in self.index[k]}
        out |= set(self.checkouts.get(i, []))
        out.discard(i)
        return sorted(out)

    def same(self, name: str, value: str | None) -> list[_Facts]:
        """Every bundle (including the one asked about) with this identity."""
        return [self.facts[j] for j in self.index.get((name, value), [])] if value else []

    def others(self, i: int, pred: Callable[[_Facts], bool]) -> list[_Facts]:
        return [self.facts[j] for j in self.near(i) if pred(self.facts[j])]

    # ---------------------------------------------------------------- LK01
    def lk01(self, i: int) -> CheckResult:
        f = self.facts[i]
        if f.unreadable:
            same_file = self.others(i, lambda g: g.sha256 == f.sha256)
            self.files[(i, "LK01")] = sorted({f.file, *(g.file for g in same_file)})
            return _result(
                "LK01",
                WARN,
                f"the identity of {f.unreadable} of this bundle could not be computed (its "
                "signed contents cannot be written as canonical JSON, or could not be read), so "
                "it was compared with no other file"
                + (f" except identical ones ({_names(same_file)})" if same_file else "")
                + ": whether it is a copy of another payment, a second use of a payment mandate "
                "or checkout, or an earlier payment under a budget cannot be told. The checks "
                "across bundles of this run cannot show that it was not.",
                "identity_unreadable",
            )
        has_ev = any(x is not None for x in f.evidence)
        same_file = self.others(i, lambda g: g.sha256 == f.sha256)
        same_ev = self.others(
            i, lambda g: g.sha256 != f.sha256 and has_ev and g.evidence == f.evidence
        )
        rest = [
            g
            for g in self.same_payment(i)
            if g.sha256 != f.sha256 and not (has_ev and g.evidence == f.evidence)
        ]
        reused_ix = self.reused.get(i, set())
        reused = [self.facts[j] for j in sorted(reused_ix)]
        same_closed = [g for g in rest if g.closed_id is not None and g.closed_id == f.closed_id]
        mine = self.certain.find(i)
        index = {id(g): j for j, g in enumerate(self.facts)}
        unsure = [
            g
            for g in rest
            if g not in same_closed and g not in reused and self.certain.find(index[id(g)]) != mine
        ]
        retry = [g for g in rest if g not in same_closed and g not in reused and g not in unsure]
        other_outcome = self.outcome_differs(i)
        parts = []
        if same_file:
            parts.append(f"identical file: {_names(same_file)}")
        if same_ev:
            parts.append(
                "the same mandates and receipts (the same signed contents), with other bundle "
                f"members or other signatures: {_names(same_ev)}"
            )
        if same_closed:
            parts.append(
                "the same closed payment mandate with the same payment receipt, a receipt for "
                "the same payment id, a receipt without a payment id, or without a receipt where "
                "the others show one payment: " + _names(same_closed)
            )
        if retry:
            parts.append(
                "another payment authorisation for the same checkout and amount whose receipt "
                "gives the same payment id, or whose receipt has no payment id while the "
                "receipts do not show two payments (see LK03): "
                + _names(retry)
                + ("." + _KEYS_NOTE if self._bundle_keys(i, retry) else "")
            )
        if unsure:
            parts.append(
                "another payment authorisation for the same checkout whose receipt has no payment "
                f"id: {_names(unsure)}. The receipts cannot tell whether the checkout was paid "
                "once or more than once, so these files show one payment or more: counted as "
                "one, a lower bound, not shown to be one payment (see LK03)"
                + (_KEYS_NOTE if self._bundle_keys(i, unsure) else "")
            )
        if reused:
            parts.append(
                "a receipt with the same payment id from the same processor, but for a different "
                f"checkout or amount: {_names(reused)}. The processor's receipts contradict each "
                "other: one payment id for two different payment authorisations. They are counted "
                "as one payment here, which may hide a payment"
                + (_KEYS_NOTE if self._bundle_keys(i, reused) else "")
            )
        if other_outcome:
            parts.append(
                "a receipt with the same payment id from the same processor that reports another "
                f"outcome (one success, one declined): {_names(other_outcome)}. These files are "
                "not copies of one payment: the two receipts contradict each other, and only the "
                "payment processor can say what happened"
                + (_KEYS_NOTE if self._bundle_keys(i, other_outcome) else "")
            )
        if not parts:
            return _result("LK01", PASS, "no other file of this run holds this payment's evidence")
        reason = (
            "payment_id_reused"
            if reused
            else "receipt_outcome_differs"
            if other_outcome
            else "duplicate_file"
            if same_file
            else "duplicate_evidence"
            if same_ev
            else "same_payment_partial"
        )
        copies = same_file + same_ev + rest
        self.files[(i, "LK01")] = sorted({f.file, *(g.file for g in copies + other_outcome)})
        lead = (
            "the evidence of this payment is also in other files, counted as one payment: "
            if copies
            else "other files hold receipts for this payment id: "
        )
        return _result("LK01", WARN, lead + "; ".join(parts), reason)

    def _bundle_keys(self, i: int, others: list[_Facts]) -> bool:
        """True if this bundle's or one of ``others``' signatures rest on keys from a bundle."""
        return self.facts[i].bundle_keys or any(g.bundle_keys for g in others)

    # ---------------------------------------------------------------- LK02
    def _unreadable_skip(self, cid: str, f: _Facts) -> CheckResult:
        return _result(
            cid,
            SKIP,
            f"not evaluated: the identity of {f.unreadable} of this bundle could not be "
            "computed, so it was compared with no other file (see LK01)",
            "identity_unreadable",
        )

    def _not_compared(self, i: int) -> str:
        """A sentence naming the files of the run that could not be compared, or ''."""
        names = [n for n in self.unreadable if n != self.facts[i].file]
        if not names:
            return ""
        return (
            f". Not compared, because the linker could not identify them (see their LK01): "
            f"{_list(names)}"
        )

    def lk02(self, i: int) -> CheckResult:
        f = self.facts[i]
        if f.unreadable:
            return self._unreadable_skip("LK02", f)
        if f.closed_id is None:
            return _result("LK02", SKIP, "the payment mandate could not be read")
        group = self.same("closed", f.closed_id)
        others = [g for g in group if g is not f]
        short = f.closed_id[:12]
        if not others:
            return _result(
                "LK02",
                PASS,
                f"the closed payment mandate {short}... is in no other bundle"
                + self._not_compared(i),
            )
        units: dict[str, list[_Facts]] = {}
        for g in group:
            if g.paid and g.unit is not None:
                units.setdefault(g.unit, []).append(g)
        if any(g.unit is not None and g.ambiguous for g in group):
            units.setdefault(_MANDATE + f.closed_id, [])
        paid = {u: gs for u, gs in units.items() if u.startswith(_PAYMENT)}
        keys = any(g.bundle_keys for gs in paid.values() for g in gs)
        if len(paid) >= 2:
            listed = "; ".join(
                f"{_payment_label(u)} in {_names(gs)}" for u, gs in sorted(paid.items())
            )
            files = _one_per([g for gs in paid.values() for g in gs], lambda g: g.unit)
            self.files[(i, "LK02")] = files
            self.where[(i, "LK02")] = f"The receipts of these payments are in {_list(files)}."
            return _result(
                "LK02",
                FAIL,
                f"the closed payment mandate {short}... of this bundle is also in "
                f"{_names(others)}. The payment processor signed {len(paid)} receipts that report "
                f"success with different payment ids for it ({listed}): one payment authorisation "
                "was used for more than one payment." + (_KEYS_NOTE if keys else ""),
                "closed_mandate_reused",
                expected="one payment per closed payment mandate",
                actual=f"{len(paid)} payments",
            )
        with_receipt = [g for g in group if g.receipt_id is not None]
        receipts = {g.receipt_id for g in with_receipt}
        if len(receipts) >= 2:
            self.files[(i, "LK02")] = _one_per(with_receipt, lambda g: g.receipt_id)
            if any(u.startswith(_MANDATE) for u in units):
                why = (
                    "a receipt without a payment id cannot be told apart from a receipt issued "
                    "again for the same payment, so it never shows a second payment"
                )
            else:
                why = (
                    "the receipts are for the same payment id, or at most one of them counts "
                    "and reports success"
                )
            return _result(
                "LK02",
                WARN,
                f"the closed payment mandate {short}... of this bundle is also in {_names(others)} "
                f"with {len(receipts)} payment receipts of different signed contents, but they do "
                f"not show two completed payments: {why}. Two payments are shown only by two "
                "receipts that count (signature, fields, reference and time checks passed), "
                "report success and carry different payment ids."
                + (_KEYS_NOTE if self._bundle_keys(i, with_receipt) else ""),
                "closed_mandate_presented_again",
            )
        return _result(
            "LK02",
            PASS,
            f"the closed payment mandate {short}... is also in {_names(others)}, with the same "
            "payment receipt or without one: the same payment (LK01)" + self._not_compared(i),
        )

    # ---------------------------------------------------------------- LK03
    def _checkout_label(self, f: _Facts) -> str:
        if f.checkout_ref is not None:
            merchant, cid = f.checkout_ref
            return f"checkout id {C.q(cid, 60)} signed by merchant key {merchant[:12]}..."
        return f"transaction_id {C.u(f.tx, 60)}"

    def lk03(self, i: int) -> CheckResult:
        f = self.facts[i]
        if f.unreadable:
            return self._unreadable_skip("LK03", f)
        if f.tx is None or not f.authentic or i not in self.checkouts:
            return _result(
                "LK03",
                SKIP,
                "the closed payment mandate's transaction_id is not usable here (its signatures "
                "or fields did not verify, PM03/PM08/PM09/PM13)",
            )
        same = [self.facts[j] for j in self.checkouts[i]]
        label = self._checkout_label(f)
        closed = {g.closed_id for g in same}
        if len(closed) < 2:
            return _result(
                "LK03",
                PASS,
                f"no other payment authorisation in this run is for the same checkout ({label})"
                + self._not_compared(i),
            )
        # one file per other closed mandate: copies of an authorisation are not named again
        others_text = _list(_one_per([g for g in same if g.closed_id != f.closed_id], _closed))
        payers = [j for j in self.checkouts[i] if self.facts[j].paid]
        by_payment: dict[int, list[_Facts]] = {}
        for j in payers:
            by_payment.setdefault(self.payment_of(j), []).append(self.facts[j])
        paid_closed = {self.facts[j].closed_id for j in payers}
        keys = any(g.bundle_keys for g in same)
        mine = self.payment_of(i)
        own_files = sorted({g.file for g in self.same_payment(i)})
        same_as = f" Same payment as this bundle: {_list(own_files)}." if own_files else ""
        other_payments = "; ".join(
            " = ".join(sorted({g.file for g in gs}))
            for root, gs in sorted(by_payment.items(), key=lambda kv: min(g.file for g in kv[1]))
            if root != mine
        )
        different = (
            f" A different payment for the same checkout: {other_payments}."
            if other_payments
            else ""
        )
        if len(paid_closed) >= 2 and len(by_payment) >= 2:
            n = len(by_payment)
            files = sorted(min(g.file for g in gs) for gs in by_payment.values())
            self.files[(i, "LK03")] = files
            self.where[(i, "LK03")] = f"The payments for this checkout are in {_list(files)}."
            if f.closed_id in paid_closed:
                return _result(
                    "LK03",
                    FAIL,
                    f"{len(closed)} different closed payment mandates are for the same checkout "
                    f"({label}): this bundle and {others_text}, and the payment processor "
                    f"reports success for {n} different payments under them (in {_list(files)}): "
                    f"the checkout was paid more than once.{same_as}{different}"
                    + (_KEYS_NOTE if keys else ""),
                    "checkout_paid_twice",
                    expected="one payment per checkout",
                    actual=f"{n} payments",
                )
            return _result(
                "LK03",
                WARN,
                f"this bundle's payment authorisation is for a checkout ({label}) that other "
                f"payment authorisations paid {n} times (in {_list(files)}); this "
                "bundle's own closed payment mandate has no payment receipt in this run that "
                "counts and reports success"
                + (f" ({f.ambiguous})" if f.ambiguous else "")
                + f", so it shows no payment of its own.{different}"
                + (_KEYS_NOTE if keys else ""),
                "checkout_paid_twice_elsewhere",
            )
        self.files[(i, "LK03")] = _one_per(same, _closed)
        if by_payment and all(any(g.payment_id is None for g in gs) for gs in by_payment.values()):
            hi = len({self.certain.find(j) for j in payers})
            why = (
                "receipts without a payment id (the prose form) cannot show a second payment, "
                "so they are counted as one"
                + (
                    f"; they show {payments_words(len(by_payment), hi)}: it cannot be told "
                    "whether the checkout was paid once or more than once, so this is not shown "
                    "to be one payment"
                    if hi > len(by_payment)
                    else ""
                )
            )
        else:
            why = (
                "at most one of them has a payment receipt that counts and reports success, or "
                "the receipts are for the same payment"
            )
        return _result(
            "LK03",
            WARN,
            f"{others_text} holds another closed payment mandate for the same checkout "
            f"({label}); the receipts do not show two payments ({why}).{same_as}"
            + (_KEYS_NOTE if keys else ""),
            "checkout_payment_repeated",
        )

    # ---------------------------------------------------------------- LK04
    def _history(
        self, i: int, uf: _UnionFind
    ) -> tuple[list[_Facts], list[tuple[_Facts, str]], set[str]]:
        """The earlier payments of bundle ``i``'s open mandate, one bundle per payment of ``uf``.

        Returns the payments (the bundle shown for each: the smallest amount among its files,
        then the first file name), the bundles not counted with the reason, and the files of
        the payments involved (this bundle's own included) that may be more than one payment
        (:attr:`uncertain`).
        """
        f = self.facts[i]
        mine = uf.find(i)
        chosen: dict[int, _Facts] = {}
        not_counted: list[tuple[_Facts, str]] = []
        unsure: set[str] = set()
        if self.uncertain.get(self.full.find(i)) and f.paid:
            unsure |= {f.file, *(g.file for g in self.same_payment(i))}
        for j in self.index.get(("open", f.open_id or ""), []):
            g = self.facts[j]
            if j == i:
                continue
            if not f.paid and g.closed_id == f.closed_id:
                continue  # possibly this payment itself, with its receipt
            if not g.spent or g.ambiguous or g.unreadable:
                why = (
                    "its mandate signatures or fields did not verify (PM03, PM08, PM09, PM13)"
                    if not g.authentic
                    else "its payment was declined"
                    if g.says == "declined"
                    else "no payment receipt that counts reports success"
                    if g.says != "success"
                    else g.ambiguous or g.unreadable
                    if g.ambiguous or g.unreadable
                    else "its amount is not readable"
                )
                not_counted.append((g, f"{g.file} ({why})"))
                continue
            root = uf.find(j)
            if root == mine or not _before_or_same(g, f):
                continue
            have = chosen.get(root)
            amount = (g.amount or {}).get("amount", 0)
            if have is None or (amount, g.file) < ((have.amount or {}).get("amount", 0), have.file):
                chosen[root] = g  # copies count once, with the smallest amount among them
            if self.uncertain.get(self.full.find(j)):
                unsure |= {h.file for h in self.same_payment(j)} | {g.file}
        hist = sorted(chosen.values(), key=lambda g: (g.time or (0, 0), g.file))
        return hist, not_counted, unsure

    @staticmethod
    def _history_value(
        f: _Facts, hist: list[_Facts]
    ) -> tuple[str | None, dict[str, Any], list[_Facts]]:
        """(currency, the ``history=`` value, payments left out for their currency)."""
        cur = (f.amount or {}).get("currency") or next(
            (g.amount["currency"] for g in hist if g.amount), None
        )
        summed = [g for g in hist if g.amount and g.amount["currency"] == cur]
        other_cur = [g for g in hist if g not in summed]
        history: dict[str, Any] = {"prior_uses": len(hist)}
        if isinstance(cur, str):
            total = sum(g.amount["amount"] for g in summed if g.amount)
            history["prior_total"] = {"amount": total, "currency": cur}
        return (cur if isinstance(cur, str) else None), history, other_cur

    def lk04(self, i: int) -> CheckResult:
        e, f = self.entries[i], self.facts[i]
        pm39 = e.report.check("PM39")
        if f.unreadable:
            return self._unreadable_skip("LK04", f)
        if f.open_id is None:
            return _result(
                "LK04",
                SKIP,
                "the payment mandate has no open mandate that could be shared (it is not a "
                "two-segment chain, or it could not be read)",
            )
        if pm39.status != SKIP or pm39.reason == "no_constraint":
            why = (
                "the open payment mandate has no disclosed budget or recurrence constraint"
                if pm39.reason == "no_constraint"
                else f"PM39 needs no history here (it is {pm39.status})"
            )
            return _result("LK04", SKIP, why)
        if pm39.blocked_by:
            return _result(
                "LK04",
                SKIP,
                f"PM39 could not run: {pm39.detail}",
                "blocked",
                blocked_by="PM39",
            )
        hist, not_counted, unsure = self._history(i, self.full)
        cur, history, other_cur = self._history_value(f, hist)
        try:
            res = self.reverify(e, history).check("PM39")
            alt = None
            if unsure and res.status == PASS:
                hist2 = self._history(i, self.certain)[0]
                alt = self.reverify(e, self._history_value(f, hist2)[1]).check("PM39")
        except Exception as exc:  # noqa: BLE001 - one bundle must not stop the run
            return _result(
                "LK04", SKIP, f"could not be evaluated: {type(exc).__name__}", "internal_error"
            )
        listed = "; ".join(f"{g.file}: {_amount(g.amount)}" for g in hist[:_NAMES_MAX]) or "none"
        if len(hist) > _NAMES_MAX:
            listed += f"; and {len(hist) - _NAMES_MAX} more"
        parts = [
            f"earlier payments in this folder under the same open payment mandate that count: "
            f"{len(hist)} ({listed})."
        ]
        if other_cur:
            parts.append(
                f"Not added to the spend because they are in another currency than {cur}: "
                f"{_names(other_cur)}."
            )
        counted = {g.closed_id for g in hist}
        shown = sorted(text for g, text in not_counted if g.closed_id not in counted)
        if shown:
            more = f"; and {len(shown) - _NAMES_MAX} more" if len(shown) > _NAMES_MAX else ""
            parts.append("Not counted: " + "; ".join(shown[:_NAMES_MAX]) + more + ".")
        parts.append("PM39's rule with this history: " + res.detail.replace(C._OPERATOR, _FOLDER))
        if alt is not None:
            names = _list(sorted(unsure))
            what = (
                "receipts with one payment id from one processor for different checkouts or amounts"
                if any(
                    self.uncertain.get(self.payment_of(j)) == "payment_id_reused"
                    for j, g in enumerate(self.facts)
                    if g.file in unsure
                )
                else "receipts without a payment id for a checkout that another receipt paid"
            )
            then = (
                "the earlier payments in this folder exceed the limit"
                if alt.status == FAIL
                else "the limit is still not exceeded"
            )
            parts.append(
                f"Cannot tell how many payments these files show: {names} ({what}). They are "
                f"counted as one payment above; counted as separate payments, {then}. Ask the "
                "payment processor which payments it made."
            )
            parts.append(LOWER_BOUND)
            return _result(
                "LK04",
                WARN,
                " ".join(parts),
                "count_uncertain",
                expected=res.expected,
                actual=res.actual,
            )
        if res.status == PASS:
            parts.append(LOWER_BOUND)
        elif res.status == FAIL:
            parts.append("Payments that are not in this folder can only add to this.")
            if any(g.bundle_keys for g in hist):
                parts.append(_KEYS_NOTE.strip())
            if hist:
                self.where[(i, "LK04")] = (
                    f"The earlier payments counted are in {_list([g.file for g in hist])}."
                )
        return _result(
            "LK04",
            res.status,
            " ".join(parts),
            res.reason,
            expected=res.expected,
            actual=res.actual,
        )

    # ---------------------------------------------------------------- per bundle
    def related(self, i: int) -> list[dict[str, Any]]:
        f = self.facts[i]
        has_ev = any(x is not None for x in f.evidence)
        checkout = set(self.checkouts.get(i, []))
        out: dict[str, list[str]] = {}
        for j in self.near(i):
            g = self.facts[j]
            rel = []
            if g.sha256 == f.sha256:
                rel.append(REL_IDENTICAL)
            elif has_ev and g.evidence == f.evidence:
                rel.append(REL_SAME_EVIDENCE)
            elif self.payment_of(j) == self.payment_of(i):
                rel.append(REL_SAME_PAYMENT)
            elif (
                f.payment_id is not None
                and _outcomes_differ(f, g)
                and (g.payment_id == f.payment_id)
            ):
                rel.append(REL_OTHER_OUTCOME)
            if f.closed_id is not None and g.closed_id == f.closed_id:
                rel.append(REL_SAME_CLOSED)
            elif f.open_id is not None and g.open_id == f.open_id:
                rel.append(REL_SAME_OPEN)
            if j in checkout and g.closed_id != f.closed_id:
                rel.append(REL_SAME_CHECKOUT)
            if rel:
                out.setdefault(g.file, [])
                out[g.file] += [r for r in rel if r not in out[g.file]]
        return [{"file": k, "relations": v} for k, v in sorted(out.items())]

    def apply(self, i: int) -> None:
        r, f = self.entries[i].report, self.facts[i]
        alone = r.verdict
        old_finding = r.effective_finding()
        r.link_checks = []
        checks = (
            ("LK01", self.lk01),
            ("LK02", self.lk02),
            ("LK03", self.lk03),
            ("LK04", self.lk04),
        )
        for cid, fn in checks:
            try:
                r.link_checks.append(fn(i))
            except Exception as exc:  # noqa: BLE001 - every check is isolated
                why = f"could not be evaluated: {type(exc).__name__}"
                r.link_checks.append(_result(cid, SKIP, why, "internal_error"))
        related = self.related(i)
        r.linked = {
            "verdict_alone": alone,
            "open_mandate": f.open_id,
            "closed_mandate": f.closed_id,
            "payment": f.unit if f.paid else None,
            "payment_group": self.payment_name(i),
            "payment_group_certain": self.certain_name(i),
            "count_uncertain": self.uncertain.get(self.full.find(i)),
            "not_compared": [n for n in self.unreadable if n != f.file][:RELATED_MAX],
            "related": related[:RELATED_MAX],
            "related_omitted": max(0, len(related) - RELATED_MAX),
        }
        issues = [c for c in r.link_checks if c.status in (FAIL, WARN)]
        if not issues:
            return
        for c in issues:
            where = self.where.get((i, c.id))
            if where:
                r.plain_overrides[c.id] = plain_text(c, r) + " " + where
        if r.verdict != alone:
            fails = [c for c in r.link_checks if c.status == FAIL]
            r.finding = (
                " ".join(plain_text(c, r) for c in fails)
                + f" Taken alone, this bundle is {alone}: {old_finding}"
            )
            steps = [action_text(c, r) for c in fails]
            r.next_steps = steps + [s for s in r.effective_next_steps() if s not in steps]
        else:
            r.notes = [
                *r.notes,
                "Read together with the other bundles of this run (see 'Across bundles'): "
                + " ".join(plain_text(c, r) for c in issues),
            ]
        prefix = "".join(n + " " for n in r.notes)
        r.conclusion = (
            f"{prefix}{r.verdict_label}. {r.effective_finding()} {r.effective_meaning()} "
            f"{r.key_trust_sentence()}"
        )


def link(entries: list[Entry], reverify: Callable[[Entry, dict[str, Any]], Report]) -> Linking:
    """Add the checks across bundles to every entry's report; return the run-level summary.

    ``reverify(entry, history)`` must verify ``entry.bundle`` again, with the options of the run
    and ``history=history``. The result does not depend on the order of ``entries``.
    """
    lk = _Linker(entries, reverify)
    for i in range(len(entries)):
        lk.apply(i)
    out = Linking()
    groups: dict[str, list[str]] = {}
    for f in lk.facts:
        if f.open_id is not None:
            groups.setdefault(f.open_id, []).append(f.file)
    out.open_mandates = [
        {"id": oid, "files": sorted(fs)} for oid, fs in sorted(groups.items()) if len(fs) > 1
    ]
    by_sha: dict[str, list[str]] = {}
    for f in lk.facts:
        by_sha.setdefault(f.sha256, []).append(f.file)
    out.duplicate_files = sorted(sorted(fs) for fs in by_sha.values() if len(fs) > 1)
    seen: set[tuple[str, str, tuple[str, ...]]] = set()
    for i, (e, f) in enumerate(zip(entries, lk.facts, strict=True)):
        for c in e.report.link_checks:
            if c.status not in (FAIL, WARN):
                continue
            files = tuple(lk.files.get((i, c.id)) or [f.file])
            key = (c.id, c.reason or "", files)
            if key in seen:
                continue
            seen.add(key)
            out.findings.append(
                {"check": c.id, "status": c.status, "reason": c.reason, "files": list(files)}
            )
    out.findings.sort(key=lambda x: (x["check"], x["files"], x["status"]))
    out.files = len(entries)
    out.payments = len({lk.payment_of(i) for i in range(len(entries))})
    out.payments_max = len({lk.certain.find(i) for i in range(len(entries))})
    out.uncertain = sorted(set(lk.uncertain.values()))
    out.unidentified = list(lk.unreadable)
    out.cumulative_checked = sum(
        1 for e in entries for c in e.report.link_checks if c.id == "LK04" and c.status != SKIP
    )
    return out
