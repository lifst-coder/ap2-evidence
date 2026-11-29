"""Evidence readiness assessment: ``ap2-evidence assess FOLDER``.

A batch verification (:mod:`ap2_evidence.batch`) answers "is each payment's evidence intact".
This module turns the per-bundle results of such a run into the write-up a team needs before
launch: will the evidence its system keeps be enough when a payment is disputed months later,
and what has to change now. It does not verify anything itself; every answer is derived from
the results of the 86 checks, using the report layer's root-cause rules
(:meth:`~ap2_evidence.report.Report.causes`) so that consequences of one problem are not
counted as separate problems.

By default the bundles are read together, as ``verify FOLDER --link-payments`` does
(:mod:`ap2_evidence.ledger`): the checks across bundles (LK01-LK04) give the set-level question
``single_use``, set-level findings (scope ``set``), and an answer to the cumulative-limit
question that keeps the lower bound (a limit can be shown exceeded, never shown respected).
``--no-link-payments`` verifies every bundle on its own.

The output has a fixed reading order (see ``docs/readiness-assessment.md``): scope, overall
statement, readiness questions, findings, fix list, what the assessment cannot tell, and one
line per bundle. The fixed words (answers, statements, group names) are defined once below and
are part of the output contract, like check IDs.

Untrusted strings: the assessment prints no value from inside the evidence. The only strings
that do not come from this module are file and folder names and the error message of a file
that could not be read; they are escaped exactly as the verification report escapes token
values (control and bidirectional characters made visible; Markdown and HTML metacharacters
escaped), and in the text format every body line is indented so that a name cannot imitate a
heading or the statement line.

Exit code: the worst-verdict rule of a batch run (2 if any file could not be read, else 1 if
any bundle is FAILED, else 3 if any is INCOMPLETE, else 0), and 2 when no bundle could be
read at all.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import re
import sys
import textwrap
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import batch as batchmod
from . import cliopts
from ._version import __version__
from .bundle import (
    DOCS_URL,
    ROLES,
    InputError,
    KeyStore,
    parse_bundle_text,
    require_bundle_object,
)
from .checks import (
    LINK_CANNOT_SHOW,
    LINK_MEANINGS,
    LINK_REGISTRY,
    PLAIN_TITLES,
    REGISTRY,
    context,
    fix_for,
    generic_action,
    reason_text,
)
from .describe import receipt_steps
from .fileio import decode_text, read_bytes, write_text
from .html import CSS
from .html import e as _h
from .ledger import payment_unit, payments_words, uncertain_words
from .report import (
    ARTIFACT_PARTIES,
    DEFAULT_SKEW,
    FAIL,
    FAILED,
    FULL,
    INCOMPLETE,
    LIMITS,
    PASS,
    REFERENCE_PROSE,
    SIGNATURE_ROLES,
    SKIP,
    VERIFIED,
    WARN,
    CheckResult,
    Report,
    clean,
    md,
    undermines_one,
)
from .verify import verify_bundle

ASSESSMENT_VERSION = "1"
"""Version of the JSON form (``schemas/assessment.schema.json``)."""

# --------------------------------------------------------------------------- fixed words

YES = "Yes"
NO = "No"
PARTLY = "Partly"
CANNOT_TELL = "Cannot tell"
DOES_NOT_APPLY = "Does not apply"
ANSWERS = (YES, NO, PARTLY, CANNOT_TELL, DOES_NOT_APPLY)
"""The only answers a readiness question can have (part of the output contract)."""

NOT_READY = "not_ready"
READY_WITH_GAPS = "ready_with_gaps"
NO_DEFECTS = "no_defects_found"
NOTHING = "nothing_to_assess"
STATEMENT_LABELS: dict[str, str] = {
    NOT_READY: "Not ready",
    READY_WITH_GAPS: "Ready with gaps",
    NO_DEFECTS: "No defects found in this sample",
    NOTHING: "Nothing to assess",
}
"""Overall statement code -> its fixed label (part of the output contract)."""

STATEMENT_RULE = (
    "Nothing to assess if no evidence bundle could be read. Otherwise Not ready if at least one "
    "file is FAILED or INCOMPLETE, or at least one file in the folder could not be assessed "
    "(unreadable, too large, or a bundle without bundle_version); only files left out with "
    "--exclude and .json files that are plainly not bundles are not counted. Otherwise Ready "
    "with gaps if at least one finding is in the group 'Should fix'. Otherwise No defects found "
    "in this sample (findings in 'Worth knowing' do not change the statement)."
)
"""The rule that chooses the overall statement, printed in every format."""

MUST = "must_fix"
SHOULD = "should_fix"
WORTH = "worth_knowing"
GROUP_LABELS: dict[str, str] = {
    MUST: "Must fix before relying on this evidence",
    SHOULD: "Should fix",
    WORTH: "Worth knowing",
}
"""Fix-list group code -> its fixed label, in report order (part of the output contract)."""

GROUP_RULES: dict[str, str] = {
    MUST: "the finding makes at least one payment FAILED or INCOMPLETE",
    SHOULD: "the payments can still be VERIFIED, but the evidence is weaker than it should be: "
    "signatures checked only with keys from inside the bundle, or a warning that points to a "
    "defect",
    WORTH: "information that needs no change to the evidence: a declined payment, receipts that "
    "disagree, an accepted older receipt form or token spelling",
}
"""Why a finding is in each group: the general rule (the fix list prints
:func:`group_rule`, which names only what the group holds)."""

_GROUP_PARTS: dict[str, tuple[tuple[str, str], ...]] = {
    SHOULD: (
        ("key_trust", "signatures checked only with keys from inside the bundle"),
        ("warning", "warnings that point to a defect"),
    ),
    WORTH: (
        ("declined", "a declined payment"),
        ("conflicting", "receipts that disagree"),
        ("form", "an accepted older receipt form or token spelling"),
        ("ucp", "a checkout not in the standard UCP format"),
        ("copies", "copies of a payment in several files"),
        ("repeated", "a mandate or checkout that appears again without a second completed payment"),
    ),
}


def _part_of(f: Finding) -> str:
    if f.kind == KIND_KEY_TRUST:
        return "key_trust"
    if f.kind == KIND_OUTCOME:
        return "declined" if f.reason == "declined" else "conflicting"
    if f.group == SHOULD:
        return "warning"
    if f.check_id == "LK01":
        return "copies"
    if f.check_id in ("LK02", "LK03"):
        return "repeated"
    if f.reason in ("prose_receipt_form", "typ_variant"):
        return "form"
    if f.reason == "not_ucp":
        return "ucp"
    return "warning"


def group_rule(group: str, items: list[Finding]) -> str:
    """Why the findings of ``group`` are there, naming only the kinds the group holds."""
    if group == MUST or not items:
        return GROUP_RULES[group]
    have = {_part_of(f) for f in items}
    parts = [text for key, text in _GROUP_PARTS[group] if key in have]
    if group == SHOULD:
        return (
            "the payments can still be VERIFIED, but the evidence is weaker than it should be: "
            + "; ".join(parts)
        )
    return "information that needs no change to the evidence: " + "; ".join(parts)


GLOSSARY: tuple[tuple[str, str], ...] = (
    (
        "Open mandate",
        "the user's signed instructions to an AI agent: which agent may act, and within which "
        "limits (merchants, items, amounts, budget).",
    ),
    (
        "Closed mandate",
        "the agent's own signed approval of one specific checkout or payment, made under an "
        "open mandate.",
    ),
    (
        "Checkout mandate",
        "the pair of open and closed mandate about what is bought; it contains the merchant's "
        "signed checkout (items, prices, total).",
    ),
    (
        "Payment mandate",
        "the pair of open and closed mandate about the payment: amount, payee and card or account.",
    ),
    (
        "Receipt",
        "a signed statement of the outcome: the Checkout Receipt from the merchant, the Payment "
        "Receipt from the payment processor.",
    ),
    (
        "Disclosure",
        "a part of a mandate that is revealed separately; the signature covers only its "
        "fingerprint, so a changed disclosure no longer matches.",
    ),
    (
        "Withheld",
        "a disclosure left out of the stored evidence; its content cannot be seen or checked.",
    ),
    (
        "Pinned key",
        "a public key you gave the verifier yourself (--trusted-keys or --issuer-key, "
        "--merchant-key, --processor-key), as opposed to a key that came inside the evidence.",
    ),
    (
        "VERIFIED, FAILED, INCOMPLETE",
        "the verdict of one bundle: every required check passed; at least one check failed; "
        "nothing failed, but at least one required check could not be done.",
    ),
)
"""Plain definitions printed in every format of the assessment (section 7, glossary)."""

KIND_FAIL = "fail"
KIND_NOT_VERIFIED = "not_verified"
KIND_WARNING = "warning"
KIND_KEY_TRUST = "key_trust"
KIND_OUTCOME = "outcome"

ANSWER_RULE = (
    "Each question is answered from the bundles that could be read. A bundle counts as yes, "
    "no, cannot tell, or does not apply, from the checks listed with the question. The answer "
    "is Does not apply if the question applies to no bundle; Yes if every bundle it applies to "
    "is yes; No if none is yes and at least one is no; Cannot tell if every one is cannot tell; "
    "otherwise Partly (at least one yes, and at least one no or cannot tell)."
)
"""How the answer of a question is formed from its per-bundle results."""

BUNDLE_RULE = (
    "For one bundle, the listed checks are read as follows unless the question says otherwise: "
    "PASS is yes; a WARN is yes, except for the warnings the question names; a FAIL is no, "
    "except when it is a consequence of another failure (then cannot tell); a required check "
    "that was skipped is cannot tell; a check skipped because it does not apply, or because "
    "the document it reads is not in the bundle, is left out (missing documents are counted by "
    "the first question). The bundle is no if any check is no, else cannot tell if any is, else "
    "yes; does not apply if no check counted."
)

CANNOT_TELL_ITEMS: tuple[str, ...] = (
    "This is a sample. The assessment describes the evidence of the payments in the folders "
    "given, usually sandbox or test payments. It does not show what your production system "
    "will store, and the counts are not rates: they do not predict how often evidence will "
    "fail in production or how often payments will be disputed.",
    "Keys are not bound to legal identities. The tool checks signatures against the keys it "
    "is given. Unless you pinned keys that you obtained from each party yourself, it cannot "
    "tell whose keys signed the evidence, and pinned keys are only as reliable as the way you "
    "got them.",
    "Keys and records change. The signatures were checked with the keys given for this run. "
    "The assessment cannot tell whether the same keys, and the stored documents, will still "
    "be available when a dispute arrives 30 to 120 days after the purchase.",
    "Linking sees only this folder. The bundles were read together, so a payment mandate or "
    "checkout used for two payments within the folder is found, but payments that are not in "
    "the folder are not seen: a budget or use limit can be shown exceeded by the payments in "
    "the folder, never shown respected, and a mandate with such a limit stays not verified.",
    "The tool checks the evidence, not the decision. It does not tell whether a card network, "
    "a payment processor, an arbitrator or a court would accept this evidence, and it does not "
    "decide a dispute. It is not legal advice.",
    "Nothing after the receipts is covered: delivery, refunds and chargebacks are outside AP2 "
    "evidence, and so is anything outside AP2 such as card-network messages.",
    "What was not stored cannot be seen. A withheld part of a mandate, a receipt that was "
    "never kept, or a payment history that was not recorded cannot be reconstructed by this "
    "tool, and the assessment cannot tell whether it still exists elsewhere.",
)
"""What a readiness assessment cannot tell (section 6; printed in every format)."""

_LINKED_ITEM = 3
"""Index in :data:`CANNOT_TELL_ITEMS` of the item about reading the bundles together."""

ONE_BY_ONE_ITEM = (
    "One bundle is one payment. The bundles were verified one by one (--no-link-payments): "
    "whether the same mandate was used for several payments, and whether a budget or a use "
    "limit was kept across payments, was not checked; a mandate with such a limit is reported "
    "as not checkable."
)
"""Replaces the linking item of :data:`CANNOT_TELL_ITEMS` when the bundles were not linked."""

# --------------------------------------------------------------------------- questions

_KEY_REASONS = frozenset({"no_key", "x5c_unsupported", "key_not_pinned"})
_WITHHELD = frozenset(
    {
        "hidden_constraint",
        "withheld_claim",
        "none_revealed",
        "item_not_revealed",
        "reference_unverifiable_withheld",
        "issuer_jwt_form_with_withheld",
    }
)
_HISTORY = frozenset({"history_needed", "cumulative_unverifiable"})
_ROLE_CHECKS: dict[str, tuple[str, ...]] = {
    "mandate_issuer": ("CM03", "PM03"),
    "merchant": ("CM32", "CR02"),
    "payment_processor": ("PR02",),
}

_Y, _N, _U, _NA = "yes", "no", "cannot_tell", "does_not_apply"


def _r(prefix: str, *nums: int) -> tuple[str, ...]:
    return tuple(f"{prefix}{n:02d}" for n in nums)


@dataclass(frozen=True)
class Question:
    """A readiness question and how one bundle's check results answer it.

    Attributes:
        id: Stable identifier (part of the output contract).
        text: The question as printed.
        checks: The check IDs that decide it.
        basis: How a bundle is read for this question, when it differs from the generic rule.
        no_warn: WARN reasons that count as no.
        no_skip: Required-SKIP reasons that count as no.
        unknown_fail: FAIL reasons that count as cannot tell.
        ignore: Reasons that are left out (another question counts them).
        judge: A function replacing the generic per-bundle rule.
        scope: ``bundle`` (answered per bundle); ``set`` is reserved for questions about the
            folder as a whole.
    """

    id: str
    text: str
    checks: tuple[str, ...]
    basis: str = ""
    no_warn: frozenset[str] = frozenset()
    no_skip: frozenset[str] = frozenset()
    unknown_fail: frozenset[str] = frozenset()
    ignore: frozenset[str] = frozenset()
    judge: Callable[[Question, Report], tuple[str, list[str]]] | None = None
    scope: str = "bundle"


def _combine(votes: list[tuple[str, str]]) -> tuple[str, list[str]]:
    """Per-check votes -> (bundle result, check IDs that decided it)."""
    for want in (_N, _U, _Y):
        ids = [cid for v, cid in votes if v == want]
        if ids:
            return want, ([] if want == _Y else sorted(set(ids)))
    return _NA, []


def _generic(q: Question, r: Report) -> tuple[str, list[str]]:
    by_id = {c.id: c for c in r.checks + r.link_checks}
    causes = r.causes()
    votes: list[tuple[str, str]] = []
    for cid in q.checks:
        c = by_id.get(cid)
        if c is None or (c.reason is not None and c.reason in q.ignore):
            continue
        if cid in LINK_REGISTRY:
            # a check across bundles counts only when it shows a defect: the folder is a lower
            # bound, so its PASS does not show that the payment kept within its limits
            if c.status == FAIL:
                votes.append((_N, cid))
            continue
        vote = _vote(q, c, cid in causes)
        if vote is not None:
            votes.append((vote, cid))
    return _combine(votes)


def _vote(q: Question, c: CheckResult, consequence: bool) -> str | None:
    if c.status == PASS:
        return _Y
    if c.status == WARN:
        return _N if c.reason in q.no_warn else _Y
    if c.status == FAIL:
        return _U if consequence or c.reason in q.unknown_fail else _N
    if not c.required or c.reason == "missing_artifact":
        return None
    return _N if c.reason in q.no_skip else _U


def _judge_artifacts(q: Question, r: Report) -> tuple[str, list[str]]:
    b01, b02 = _get(r, "B01"), _get(r, "B02")
    if b01 is not None and b01.status == FAIL:
        return _N, ["B01"]
    if b02 is None:
        return _U, ["B02"]
    if b02.status == PASS:
        return _Y, []
    return (_N if b02.reason in ("missing_artifact", "no_artifacts") else _U), ["B02"]


def _key_judge(role: str) -> Callable[[Question, Report], tuple[str, list[str]]]:
    def judge(q: Question, r: Report) -> tuple[str, list[str]]:
        votes: list[tuple[str, str]] = []
        for cid in _ROLE_CHECKS[role]:
            c = _get(r, cid)
            if c is None:
                continue
            provs = (c.key_provenance or "").split("/")
            if c.status in (PASS, FAIL) and c.key_provenance:
                if "bundle" in provs:
                    votes.append((_N, cid))
                elif c.status == FAIL and c.reason == "signature_invalid":
                    # a pinned key was used, but the signature did not verify with it: whether
                    # the signer's own key was checked cannot be told
                    votes.append((_U, cid))
                else:
                    votes.append((_Y, cid))
            elif c.status == SKIP and c.reason in _KEY_REASONS:
                votes.append((_N, cid))
            elif c.status == SKIP and (c.reason == "missing_artifact" or not c.required):
                continue
            else:
                votes.append((_U, cid))
        return _combine(votes)

    return judge


def _judge_withheld(q: Question, r: Report) -> tuple[str, list[str]]:
    causes = r.causes()
    votes: list[tuple[str, str]] = []
    for cid in q.checks:
        c = _get(r, cid)
        if c is None:
            continue
        if cid in ("CM22", "PM22"):
            vote = _vote(q, c, cid in causes)
            if vote is not None:
                votes.append((vote, cid))
        elif c.reason in _WITHHELD:
            votes.append((_U if cid in causes else _N, cid))
    return _combine(votes)


def _judge_history(q: Question, r: Report) -> tuple[str, list[str]]:
    c = _get(r, "PM39")
    if c is None:
        return _NA, []
    if c.reason in _HISTORY:
        lk = _get(r, "LK04")
        if lk is not None and lk.status == FAIL:
            return _Y, []  # the payments in the folder alone already exceed the limit
        if lk is not None and lk.status in (PASS, WARN):
            return _U, ["PM39", "LK04"]  # not exceeded by the folder: a lower bound only
        return _N, ["PM39"]
    if c.status in (PASS, FAIL) and "PM39" not in r.causes():
        return _Y, []
    if c.status == SKIP and (not c.required or c.reason == "missing_artifact"):
        return _NA, []
    return _U, ["PM39"]


def _judge_aud_nonce(q: Question, r: Report) -> tuple[str, list[str]]:
    causes = r.causes()
    votes: list[tuple[str, str]] = []
    for cid in q.checks:
        c = _get(r, cid)
        if c is None or c.reason == "missing_artifact":
            continue
        if c.status == SKIP and c.reason in ("no_expected_value", "not_expected"):
            votes.append((_U, cid))
            continue
        vote = _vote(q, c, cid in causes)
        if vote is not None:
            votes.append((vote, cid))
    return _combine(votes)


def _judge_outcome(q: Question, r: Report) -> tuple[str, list[str]]:
    # what the receipts say counts only when the evidence as a whole holds (as in a batch run)
    if r.verdict != VERIFIED or not _present(r, "payment_receipt"):
        return _NA, []
    outcome = r.outcome
    if outcome == "success":
        return _Y, []
    if outcome in ("declined", "conflicting"):
        return _N, ["PR05"] + (["CR05"] if outcome == "conflicting" else [])
    return _U, ["CR05", "PR05"]


def _judge_form(q: Question, r: Report) -> tuple[str, list[str]]:
    votes: list[tuple[str, str]] = []
    for prefix, member in (("CR", "checkout_receipt"), ("PR", "payment_receipt")):
        if not _present(r, member):
            continue
        fields, ref = _get(r, prefix + "03"), _get(r, prefix + "04")
        if fields is not None and fields.reason == "prose_receipt_form":
            votes.append((_N, prefix + "03"))
        if ref is None or ref.status != PASS:
            votes.append((_U, prefix + "04"))
        elif ref.reference_form == REFERENCE_PROSE:
            votes.append((_N, prefix + "04"))
        else:
            votes.append((_Y, prefix + "04"))
    return _combine(votes)


def _get(r: Report, cid: str) -> CheckResult | None:
    """The result of ``cid``, also of a check across bundles; None if the report has none."""
    if cid in LINK_REGISTRY:
        return next((c for c in r.link_checks if c.id == cid), None)
    try:
        return r.check(cid)
    except KeyError:
        return None


_UNSURE_LK01 = frozenset({"identity_unreadable", "payment_id_reused"})
"""LK01 warnings that leave open whether a payment authorisation or checkout was used twice."""


def _judge_single_use(q: Question, r: Report) -> tuple[str, list[str]]:
    if r.linked is None:
        return _U, []  # the bundles were not read together (--no-link-payments)
    votes: list[tuple[str, str]] = []
    lk01 = _get(r, "LK01")
    if lk01 is not None and lk01.status == WARN and lk01.reason in _UNSURE_LK01:
        votes.append((_U, "LK01"))  # this bundle could not be identified, or one payment id
        # was given to different payment authorisations
    for cid in q.checks:
        c = _get(r, cid)
        if c is None:
            continue
        if c.status == SKIP:
            if c.reason == "identity_unreadable":
                votes.append((_U, cid))
            continue
        if c.reason == ELSEWHERE:
            votes.append((_N, cid))  # its checkout was paid twice, by other bundles
            continue
        if c.status == PASS and (r.linked or {}).get("not_compared"):
            votes.append((_U, cid))  # files the linker could not identify were not compared
            continue
        votes.append(({PASS: _Y, WARN: _U}.get(c.status, _N), cid))
    return _combine(votes)


def _present(r: Report, member: str) -> bool:
    """True unless the document is not in the bundle (:meth:`Report.missing_artifacts`)."""
    return member not in r.missing_artifacts()


QUESTIONS: tuple[Question, ...] = (
    Question(
        "artifacts_kept",
        "Is every artifact kept (both mandates and both receipts)?",
        ("B01", "B02"),
        basis="yes if B02 passed; no if a document is missing (B02) or the bundle is not "
        "readable (B01).",
        judge=_judge_artifacts,
    ),
    Question(
        "receipts_signed",
        "Is every kept receipt a signed receipt, with the required fields, from the expected "
        "party?",
        _r("CR", 1, 2, 3, 7) + _r("PR", 1, 2, 3, 7),
        basis="an unsigned receipt (unsigned_receipt) and a receipt issued by an unexpected "
        "party (issuer_mismatch) count as no; a receipt whose signature could not be checked "
        "counts as cannot tell; missing receipts are left out.",
        no_warn=frozenset({"issuer_mismatch"}),
        no_skip=frozenset({"unsigned_receipt"}),
    ),
    Question(
        "mandates_intact",
        "Are the mandates and the merchant's checkout intact as signed (readable, signatures "
        "and disclosures verify)?",
        _r("CM", 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 20, 21, 30, 32, 33)
        + _r("PM", 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 20, 21)
        + ("B03",),
    ),
    Question(
        "issuer_key_pinned",
        "Were the mandate issuer's signatures verified with a key you pinned (one you hold "
        "outside the evidence)?",
        _ROLE_CHECKS["mandate_issuer"],
        basis="yes if every mandate-issuer signature check used a pinned key and the signature "
        "verified with it; no if one used a key from inside the bundle, or no key (or no pinned "
        "key, with --require-pinned) was available; cannot tell if a pinned key was used but the "
        "signature did not verify with it (the note says how many: either the key pinned is "
        "not the signer's or the file was changed after signing), or if the check did not get "
        "that far.",
        judge=_key_judge("mandate_issuer"),
    ),
    Question(
        "merchant_key_pinned",
        "Were the merchant's signatures verified with a key you pinned (one you hold outside the "
        "evidence)?",
        _ROLE_CHECKS["merchant"],
        basis="as for the mandate issuer, for the merchant's checkout and Checkout Receipt.",
        judge=_key_judge("merchant"),
    ),
    Question(
        "processor_key_pinned",
        "Was the payment processor's signature verified with a key you pinned (one you hold "
        "outside the evidence)?",
        _ROLE_CHECKS["payment_processor"],
        basis="as for the mandate issuer, for the Payment Receipt.",
        judge=_key_judge("payment_processor"),
    ),
    Question(
        "limits_visible",
        "Are the limits the user set visible in full, with no part of a mandate withheld?",
        ("CM22", "PM22", "CM34", "CM35", "PM31", "PM33", "PM34"),
        basis="no if a constraint or claim was withheld (CM22, PM22) or a result says the "
        "bundle shows too little of a mandate to decide (none_revealed, item_not_revealed, "
        "reference_unverifiable_withheld, issuer_jwt_form_with_withheld); other results of "
        "CM34, CM35, PM31, PM33 and PM34 belong to other questions.",
        no_skip=frozenset({"withheld_claim"}),
        judge=_judge_withheld,
    ),
    Question(
        "within_limits",
        "Does each payment stay within the limits of its mandate?",
        _r("CM", 17, 18, 34, 35) + _r("PM", 17, 18, 32, 33, 34, 35, 36, 37, 38, 39) + ("LK04",),
        basis="a FAIL that only says the bundle shows too little of the allowed entries to "
        "decide (none_revealed, item_not_revealed) counts as cannot tell; an item that is not "
        "allowed while every allowed item is shown (item_not_acceptable) counts as no; PM39 "
        "counts only when history was supplied "
        "(a missing history is counted by the cumulative-limit question); LK04 counts only when "
        "it FAILED, that is when the earlier payments in the folder already exceed a budget or "
        "use limit.",
        unknown_fail=frozenset({"none_revealed", "item_not_revealed"}),
        ignore=_HISTORY,
    ),
    Question(
        "links_hold",
        "Do the links between the artifacts hold (mandate binding, checkout hash, transaction "
        "id, payment reference, receipt references, amount and payee)?",
        ("CM09", "PM09", "CM31", "PM30", "PM31", "XC01", "XC02", "XC03", "XC04", "CR04", "PR04"),
        basis="the warnings that the two mandates bind different agent or issuer keys, or that "
        "the payee's details differ from the merchant's, count as no.",
        no_warn=frozenset({"agent_key_differs", "issuer_key_differs", "payee_details_differ"}),
    ),
    Question(
        "order_consistent",
        "Is the order of events consistent (mandates, approvals and receipts)?",
        ("CM16", "PM16", "CM19", "PM19", "CR06", "PR06"),
    ),
    Question(
        "single_use",
        "Across the bundles of the folder, was each payment mandate and each checkout used for "
        "one payment only?",
        ("LK02", "LK03"),
        basis="answered from the bundles read together (the default of assess; with "
        "--no-link-payments every bundle is cannot tell): no if the payment processor reports "
        "success for two payments under one closed payment mandate (LK02) or for one checkout "
        "(LK03), also for a bundle whose own authorisation shows no payment for a checkout that "
        "others paid twice (checkout_paid_twice_elsewhere); cannot tell if a mandate or "
        "checkout appears again with receipts that do not "
        "show a second completed payment (also when those receipts were checked only with keys "
        "from inside the bundles), if one payment id is given to different payment "
        "authorisations (LK01 payment_id_reused), or if a bundle could not be identified "
        "(identity_unreadable, for that bundle and for every bundle it was not compared with); "
        "yes if no other bundle in the folder shows a second "
        "use. Payments that are not in the folder are not seen.",
        judge=_judge_single_use,
        scope="set",
    ),
    Question(
        "cumulative_checkable",
        "Could cumulative limits (budget, number of uses) be checked?",
        ("PM39", "LK04"),
        basis="does not apply when the mandate sets no budget or use limit; yes when PM39 was "
        "evaluated with a history you supplied; no when no payment history was available "
        "(history_needed, cumulative_unverifiable). With the bundles read together, LK04 adds "
        "the earlier payments in the folder, which are a lower bound: a limit they already "
        "exceed counts as yes (shown exceeded); a limit they do not exceed counts as cannot "
        "tell, because a limit can be shown exceeded but never shown respected.",
        judge=_judge_history,
    ),
    Question(
        "aud_nonce_match",
        "Do the audience (aud) and nonce of each mandate match values you expected?",
        ("CM14", "CM15", "PM14", "PM15"),
        basis="no expected value given counts as cannot tell; a mandate that names no audience "
        "or carries no nonce (aud_missing, nonce_missing) counts as no.",
        no_warn=frozenset({"aud_missing", "nonce_missing"}),
        judge=_judge_aud_nonce,
    ),
    Question(
        "expectations_met",
        "Does the evidence match the values you said to expect (agent key, checkout id, "
        "merchant id, total, required limits)?",
        _r("EX", 1, 2, 3, 4, 5),
        basis="does not apply unless such values were given on the command line.",
    ),
    Question(
        "payments_completed",
        "Do the authentic receipts show each payment as completed (no declined payment, no "
        "receipts that disagree)?",
        ("CR05", "PR05"),
        basis="answered for VERIFIED bundles only, because what the receipts say counts only "
        "when the evidence holds (as in a batch summary): success is yes; a declined payment "
        "or disagreeing receipts are no; any other outcome is cannot tell; a bundle without a "
        "Payment Receipt is left out.",
        judge=_judge_outcome,
    ),
    Question(
        "sdk_receipt_form",
        "Do the receipts use the form of the official AP2 SDK (not the earlier prose form)?",
        ("CR03", "CR04", "PR03", "PR04"),
        basis="no if a receipt uses the prose fields (result instead of status) or its "
        "reference hashes the prose way; both forms are accepted by the verifier, so this is "
        "information, not a defect.",
        judge=_judge_form,
    ),
)
"""The readiness questions, in report order. Question IDs are part of the output contract."""

# --------------------------------------------------------------------------- data model


@dataclass
class Answer:
    """The answer to one readiness question."""

    question: Question
    answer: str
    counts: dict[str, int]
    deciding: list[str]
    examples: dict[str, list[str]]
    note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """JSON form."""
        q = self.question
        return {
            "id": q.id,
            "scope": q.scope,
            "question": q.text,
            "answer": self.answer,
            "counts": dict(self.counts),
            "checks": list(q.checks),
            "deciding_checks": list(self.deciding),
            "examples": {k: list(v) for k, v in self.examples.items()},
            "basis": q.basis or None,
            "note": self.note,
        }


@dataclass
class Finding:
    """One root cause, with every bundle it affects."""

    key: str
    kind: str
    group: str
    check_id: str | None
    check_ids: list[str]
    reason: str | None
    title: str
    what_is_wrong: str
    in_a_dispute: str
    who: str
    next_step: str
    change: str | None
    bundles: list[str] = field(default_factory=list)
    consequences: int = 0
    id: str = ""
    scope: str = "bundle"
    plain: str = ""
    """What the check expects, in plain words (``checks.PLAIN_TITLES``); empty for findings
    whose title already says what was found (a missing document, keys, receipt outcomes)."""
    headline: str = ""
    """What was found, in plain words, without a final full stop: the first words of the
    finding. Empty means :attr:`title` already says it."""

    @property
    def count(self) -> int:
        """Number of bundles affected."""
        return len(self.bundles)

    @property
    def heading(self) -> str:
        """What was found, in plain words (:attr:`headline`, else :attr:`title`)."""
        return self.headline or self.title

    def checks_line(self) -> str:
        """The checks of this finding with their titles, e.g. 'CM03 Root token signature'."""
        return "; ".join(f"{cid} {check_title(cid)}" for cid in self.check_ids)

    def to_dict(self) -> dict[str, Any]:
        """JSON form."""
        return {
            "id": self.id,
            "key": self.key,
            "scope": self.scope,
            "group": self.group,
            "kind": self.kind,
            "check_id": self.check_id,
            "check_ids": list(self.check_ids),
            "reason": self.reason,
            "title": self.title,
            "headline": self.heading,
            "expected": self.plain or None,
            "count": self.count,
            "bundles": list(self.bundles),
            "examples": self.bundles[:2],
            "consequences": self.consequences,
            "what_is_wrong": self.what_is_wrong,
            "in_a_dispute": self.in_a_dispute,
            "who": self.who,
            "change": self.change,
            "next_step": self.next_step,
        }


@dataclass
class BundleLine:
    """One line of the appendix."""

    file: str
    verdict: str
    verdict_label: str | None
    outcome: str | None
    key_trust: str | None
    findings: list[str]
    root_checks: list[str]
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """JSON form."""
        return {
            "file": self.file,
            "verdict": self.verdict,
            "verdict_label": self.verdict_label,
            "outcome": self.outcome,
            "key_trust": self.key_trust,
            "findings": list(self.findings),
            "root_checks": list(self.root_checks),
            "error": self.error,
        }


@dataclass
class Assessment:
    """The result of :func:`assess`. Render with :func:`render`."""

    generated_at: str
    sources: list[str]
    files: int
    verified: int
    unreadable: int
    skipped: list[dict[str, str]]
    counts: dict[str, int]
    exit_code: int
    worst_verdict: str
    keys: list[dict[str, Any]]
    options: dict[str, Any]
    statement: str
    statement_text: str
    not_defended: int
    answers: list[Answer]
    findings: list[Finding]
    lines: list[BundleLine]
    limits: list[str] = field(default_factory=lambda: list(LIMITS))
    cannot_tell: list[str] = field(default_factory=lambda: list(CANNOT_TELL_ITEMS))
    linking: dict[str, Any] = field(
        default_factory=lambda: {
            "enabled": False,
            "shared_open_mandates": None,
            "bundles_sharing": 0,
            "findings": 0,
            "cumulative_checked": 0,
        }
    )
    """How the bundles were read (``scope.linking`` in the JSON form)."""
    tally: _Tally | None = None
    """Files and distinct payments (None only for an assessment built by hand)."""

    def skew_line(self) -> str | None:
        """'Clock skew allowed: ...' when the run did not use the default, else None."""
        skew = self.options.get("skew_seconds")
        if not isinstance(skew, int) or skew == DEFAULT_SKEW:
            return None
        return (
            f"Clock skew allowed: {skew} seconds (the default is {DEFAULT_SKEW}); the order of "
            "events in every bundle was checked with this tolerance."
        )

    @property
    def payments(self) -> int | None:
        """Distinct payments among the files read; None when copies were not looked for."""
        return self.tally.payments if self.tally is not None else None

    @property
    def statement_label(self) -> str:
        """The fixed label of the overall statement."""
        return STATEMENT_LABELS[self.statement]

    def fix_list(self) -> list[tuple[str, list[Finding]]]:
        """(group code, findings) for each group, in report order (empty groups included)."""
        return [(g, [f for f in self.findings if f.group == g]) for g in GROUP_LABELS]

    def fix_items(self) -> list[tuple[str, list[FixItem]]]:
        """(group code, items) for each group, as the fix list shows them (:func:`fix_items`)."""
        return [(g, fix_items(g, items)) for g, items in self.fix_list()]

    def to_dict(self) -> dict[str, Any]:
        """JSON form (fixed by ``schemas/assessment.schema.json``)."""
        return {
            "assessment_version": ASSESSMENT_VERSION,
            "tool": {"name": "ap2-evidence", "version": __version__},
            "ap2_spec": "0.2",
            "generated_at": self.generated_at,
            "exit_code": self.exit_code,
            "worst_verdict": self.worst_verdict,
            "scope": {
                "sources": list(self.sources),
                "files": self.files,
                "verified": self.verified,
                "unreadable": self.unreadable,
                "skipped": [dict(s) for s in self.skipped],
                "counts": dict(self.counts),
                "keys": [dict(k) for k in self.keys],
                "options": dict(self.options),
                "linking": dict(self.linking),
            },
            "overall": {
                "statement": self.statement,
                "label": self.statement_label,
                "text": self.statement_text,
                "rule": STATEMENT_RULE,
                "not_defended": self.not_defended,
                "total": self.files,
                "payments": self.payments,
                "payments_not_defended": (
                    self.tally.failed_payments if self.tally is not None else None
                ),
                "payments_max": self.tally.payments_max if self.tally is not None else None,
                "payments_uncertain": list(self.tally.uncertain) if self.tally is not None else [],
                "unidentified": list(self.tally.unidentified) if self.tally is not None else [],
                "not_assessed": self.unreadable,
            },
            "glossary": [{"term": t, "definition": d} for t, d in GLOSSARY],
            "answer_rule": ANSWER_RULE,
            "bundle_rule": BUNDLE_RULE,
            "questions": [a.to_dict() for a in self.answers],
            "findings": [f.to_dict() for f in self.findings],
            "fix_list": [
                {
                    "group": g,
                    "label": GROUP_LABELS[g],
                    "rule": group_rule(g, items),
                    "order": FIX_ORDER_RULE if g == MUST else None,
                    "items": [
                        {
                            "finding": item.ids[0],
                            "findings": item.ids,
                            "text": item.body(),
                            "count": item.count,
                        }
                        for item in fix_items(g, items)
                    ],
                }
                for g, items in self.fix_list()
            ],
            "cannot_tell": list(self.cannot_tell),
            "verifier_limits": list(self.limits),
            "bundles": [b.to_dict() for b in self.lines],
        }


# --------------------------------------------------------------------------- findings


_INFO_WARN = frozenset({"prose_receipt_form", "typ_variant", "not_ucp"})
"""Warnings that need no change to the evidence (group 'Worth knowing')."""

_STORE = "the party storing evidence"


def plural(n: int, word: str, words: str | None = None) -> str:
    """'1 file', '2 files' (``words`` for an irregular plural)."""
    return f"{n} {word if n == 1 else (words or word + 's')}"


def check_title(cid: str) -> str:
    """The technical title of a check, also of a check across bundles."""
    d = REGISTRY.get(cid) or LINK_REGISTRY.get(cid)
    return d.title if d is not None else cid


def _headline(text: str) -> str:
    """The first sentence of ``text`` without its final full stop."""
    return _first_sentence(text).rstrip().removesuffix(".")


def _role_words(role: str) -> str:
    return role.replace("_", " ")


def _key_change(role: str) -> str:
    who = _role_words(role)
    return (
        f"Obtain the {who}'s public key from the {who} through a channel you trust, keep it "
        "outside the evidence, and verify with it pinned (--trusted-keys)."
    )


_WITHHELD_CHANGE = (
    "Store the open mandates exactly as issued, with all of their disclosures; a withheld part "
    "cannot be recovered from the bundle later."
)
_HISTORY_CHANGE = (
    "Keep, for each open payment mandate, the amount and the number of every payment made under "
    "it, so that budgets and use limits can be checked when a payment is disputed."
)
_FAIL_CHANGE = (
    "Find out which part of your system produced this result and correct it before launch; "
    "evidence like this would be FAILED in a dispute."
)


def _dispute_sentence(kind: str, c: CheckResult | None, status: dict[str, str]) -> str:
    if kind == KIND_FAIL:
        text = (
            "A bundle with this result is FAILED: it cannot be used to show that the payment was "
            "authorised."
        )
        if c is not None:
            more = undermines_one(c, status)
            if more:
                text += " " + more
        return text
    if kind == KIND_NOT_VERIFIED:
        return (
            "A bundle with this gap is INCOMPLETE: it does not show that the payment was "
            "authorised until the missing part is supplied."
        )
    if kind == KIND_KEY_TRUST:
        return (
            "The verdict can still be VERIFIED, but the signatures were checked with keys that "
            "came inside the evidence, so they show only that the file agrees with itself: "
            "whoever assembled the file could have chosen those keys."
        )
    return (
        "It does not change the verdict; each report lists it as a warning to review before "
        "relying on the evidence."
    )


def _finding_for(c: CheckResult, kind: str, status: dict[str, str]) -> Finding:
    """A finding for one check result that is a root cause (FAIL, required SKIP or WARN)."""
    rt = reason_text(c.id, c.reason)
    party = context(c.id)["party"]
    who = party.removeprefix("the ")
    fx = fix_for(c.id, c.reason)
    change: str | None = None
    if fx is not None:
        who, change = fx.who, fx.change
    elif c.id.startswith("B"):
        who = _STORE
    elif kind == KIND_FAIL:
        change = _FAIL_CHANGE
    if kind == KIND_WARNING and c.reason in _INFO_WARN:
        change = None  # information only: nothing to change
    group = MUST if kind in (KIND_FAIL, KIND_NOT_VERIFIED) else SHOULD
    if kind == KIND_WARNING and c.reason in _INFO_WARN:
        group = WORTH
    what = rt.plain if rt else f"{REGISTRY[c.id].title}: this check did not pass."
    headline = _headline(what)
    key = f"{c.id}:{c.reason}"
    if (
        c.reason == "signature_invalid"
        and c.id in SIGNATURE_ROLES
        and "trusted" in (c.key_provenance or "").split("/")
    ):
        role = SIGNATURE_ROLES[c.id]
        headline = (
            f"The key you pinned for the {role} does not match the key that signed these files"
        )
        what = (
            f"{headline}: check that you pinned the right key. If it is the right key, the file "
            f"was changed after it was signed. ({what})"
        )
        key += PINNED_MISMATCH
    return Finding(
        key=key,
        kind=kind,
        group=group,
        check_id=c.id,
        check_ids=[c.id],
        reason=c.reason,
        title=REGISTRY[c.id].title,
        what_is_wrong=what,
        in_a_dispute=_dispute_sentence(kind, c, status),
        who=who,
        next_step=(rt.action if rt and rt.action else generic_action(c.id)),
        change=change,
        plain=PLAIN_TITLES.get(c.id, ""),
        headline=headline,
    )


PINNED_MISMATCH = ":pinned"
"""Suffix of the key of a finding whose signature did not verify with the key you pinned."""


def _missing_finding(member: str) -> Finding:
    name, party = ARTIFACT_PARTIES[member]
    return Finding(
        key=f"B02:missing_artifact:{member}",
        kind=KIND_NOT_VERIFIED,
        group=MUST,
        check_id="B02",
        check_ids=["B02"],
        reason="missing_artifact",
        title=f"{name[:1].upper() + name[1:]} is not kept",
        what_is_wrong=f"{name[:1].upper() + name[1:]} is not in the bundle.",
        in_a_dispute=_dispute_sentence(KIND_NOT_VERIFIED, None, {}),
        who=f"{_STORE} ({name} comes from {party})",
        next_step=f"Ask {party} for {name}.",
        change=f"Store {name} with every transaction, as {party} returns it.",
    )


def _key_finding(role: str, reason: str, ids: list[str]) -> Finding:
    words = _role_words(role)
    first = ids[0]
    rt = reason_text(first, "key_not_pinned" if reason == "key_from_bundle" else reason)
    if reason == "key_from_bundle":
        kind, group = KIND_KEY_TRUST, SHOULD
        title = f"The {words}'s signatures were checked only with keys from inside the bundle"
        what = (
            f"The {words}'s signatures verified, but only with keys that came inside the bundle "
            "itself, not with keys you pinned. With --require-pinned these signatures are not "
            "accepted, the payments are INCOMPLETE, and this finding is in the group "
            f"'{GROUP_LABELS[MUST]}'."
        )
    else:
        kind, group = KIND_NOT_VERIFIED, MUST
        title = f"The {words}'s signatures could not be checked with a usable key"
        what = rt.plain if rt else f"The {words}'s signature could not be checked."
    return Finding(
        key=f"KEY:{reason}:{role}",
        kind=kind,
        group=group,
        check_id=None,
        check_ids=list(ids),
        reason=reason,
        title=title,
        what_is_wrong=what,
        in_a_dispute=_dispute_sentence(kind, None, {}),
        who=f"{_STORE} and the {words} (who must supply its public key)",
        next_step=rt.action if rt and rt.action else generic_action(first),
        change=_key_change(role),
    )


def _outcome_finding(r: Report) -> Finding | None:
    outcome = r.outcome
    if outcome == "declined":
        rt = reason_text("PR05", "declined")
        return Finding(
            key="OUTCOME:declined",
            kind=KIND_OUTCOME,
            group=WORTH,
            check_id="PR05",
            check_ids=["PR05"],
            reason="declined",
            title="Authentic evidence of a declined payment",
            what_is_wrong=rt.plain if rt else "The Payment Receipt says the payment was declined.",
            in_a_dispute="The evidence is authentic and says the payment was declined; nothing "
            "in it shows that money moved.",
            who="the payment processor",
            next_step=rt.action if rt and rt.action else generic_action("PR05"),
            change=None,
        )
    if outcome != "conflicting":
        return None
    paid = r.receipt_says("payment") == "success"
    steps = receipt_steps(r)  # the existing next-step wording for this outcome
    return Finding(
        key="OUTCOME:conflicting:" + ("payment_success" if paid else "payment_declined"),
        kind=KIND_OUTCOME,
        group=WORTH,
        check_id=None,
        check_ids=["CR05", "PR05"],
        reason="conflicting",
        title="Authentic receipts that disagree",
        what_is_wrong=(
            "The Payment Receipt says the payment succeeded; the Checkout Receipt says the order "
            "failed."
            if paid
            else "The Payment Receipt says the payment was declined; the Checkout Receipt says "
            "the order succeeded."
        ),
        in_a_dispute=(
            "Both receipts are authentic but disagree: money may have moved without an order."
            if paid
            else "Both receipts are authentic but disagree: the order may have been placed "
            "without payment."
        ),
        who="the merchant and the payment processor",
        next_step=steps[0] if steps else "Ask the merchant and the payment processor.",
        change=None,
    )


def _root_findings(r: Report) -> list[tuple[Finding, int]]:
    """The root causes of one report: (finding, number of consequences folded into it).

    Consequences (:meth:`Report.causes`) and checks that could not run because an earlier
    check did not pass (``blocked_by``) are never findings of their own; nor are the other
    checks of a document that is not in the bundle (B02 names the document).
    """
    status = {c.id: c.status for c in r.checks}
    causes = r.causes()
    out: list[tuple[Finding, int]] = []
    key_skips: dict[tuple[str, str], list[str]] = {}
    for c in r.checks:
        if c.status == FAIL and c.id not in causes:
            n = sum(1 for root in causes.values() if root == c.id)
            out.append((_finding_for(c, KIND_FAIL, status), n))
        elif c.status == SKIP and c.required and not c.blocked_by:
            if c.reason == "missing_artifact":
                if c.id == "B02":
                    for member in ARTIFACT_PARTIES:
                        if not _present(r, member):
                            out.append((_missing_finding(member), 0))
                continue  # the other checks of a missing document follow from B02
            role = SIGNATURE_ROLES.get(c.id)
            if c.reason in _KEY_REASONS and role is not None:
                key_skips.setdefault((role.replace(" ", "_"), c.reason or ""), []).append(c.id)
                continue
            out.append((_finding_for(c, KIND_NOT_VERIFIED, status), 0))
        elif c.status == WARN:
            if (
                c.id in ("CR05", "PR05")
                and c.reason in ("declined", "rejected")
                and r.receipt_counts("payment" if c.id == "PR05" else "checkout")
            ):
                continue  # reported as an outcome below
            out.append((_finding_for(c, KIND_WARNING, status), 0))
    for (role, reason), ids in key_skips.items():
        out.append((_key_finding(role, reason, ids), 0))
    for words in r.key_roles()["bundle"]:
        role = words.replace(" ", "_")
        ids = [cid for cid in _ROLE_CHECKS[role] if _from_bundle(r, cid)]
        out.append((_key_finding(role, "key_from_bundle", ids or list(_ROLE_CHECKS[role])), 0))
    outcome = _outcome_finding(r)
    if outcome is not None:
        out.append((outcome, 0))
    return out


# --------------------------------------------------------------------------- across bundles

_NAMES_SHOWN = 10


class _Sets:
    """Union-find over the bundles of a linked run."""

    def __init__(self, names: list[str]) -> None:
        self.parent = {n: n for n in names}

    def find(self, n: str) -> str:
        while self.parent[n] != n:
            self.parent[n] = self.parent[self.parent[n]]
            n = self.parent[n]
        return n

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)

    def groups(self) -> list[list[str]]:
        out: dict[str, list[str]] = {}
        for n in sorted(self.parent):
            out.setdefault(self.find(n), []).append(n)
        return sorted(out.values())


def _lk(r: Report, cid: str) -> CheckResult | None:
    return next((c for c in r.link_checks if c.id == cid), None)


def copy_groups(pairs: Sequence[tuple[batchmod.Row, Report]]) -> list[list[str]] | None:
    """The files of a linked run grouped by payment, exactly as the checks across bundles count.

    The groups are those of each report's ``linked.payment_group`` (the ledger's one definition of a
    payment, :meth:`ap2_evidence.ledger._Linker.payment_of`; LK01, LK03, LK04 and the batch
    summary use the same groups). Returns None when the run was not linked (copies were then
    not looked for).
    """
    if not pairs or any(rep.linked is None for _row, rep in pairs):
        return None
    groups: dict[str, set[str]] = {}
    for row, rep in pairs:
        key = (rep.linked or {}).get("payment_group") or row.file
        groups.setdefault(str(key), set()).add(row.file)
    return sorted(sorted(g) for g in groups.values())


def certain_groups(pairs: Sequence[tuple[batchmod.Row, Report]]) -> list[list[str]] | None:
    """The files grouped by payment without the groupings the receipts leave open.

    Each report's ``linked.payment_group_certain``: copies, and the same payment presented
    again with the same payment id, but not receipts without a payment id joined for one
    checkout, nor one payment id given for different checkouts or amounts. The number of these
    groups is the upper end of the count of distinct payments.
    """
    if not pairs or any(rep.linked is None for _row, rep in pairs):
        return None
    groups: dict[str, set[str]] = {}
    for row, rep in pairs:
        linked = rep.linked or {}
        key = linked.get("payment_group_certain") or linked.get("payment_group") or row.file
        groups.setdefault(str(key), set()).add(row.file)
    return sorted(sorted(g) for g in groups.values())


def _names(files: list[str]) -> str:
    more = f" and {len(files) - _NAMES_SHOWN} more" if len(files) > _NAMES_SHOWN else ""
    return ", ".join(files[:_NAMES_SHOWN]) + more


def _set_findings(
    pairs: Sequence[tuple[batchmod.Row, Report]], groups: list[list[str]] | None
) -> list[Finding]:
    """Findings of the checks across bundles (scope ``set``), one per set of related files.

    A set-level finding names the files in roles: the payments that conflict (a file whose own
    Payment Receipt counts and reports success, with its copies), and separately the other
    files that only share the mandate or the checkout. A file without a Payment Receipt of its
    own is never named as a payment.
    """
    reps = {row.file: rep for row, rep in pairs}
    payment_of: dict[str, str] = {}
    for g in groups or [[n] for n in reps]:
        for n in g:
            payment_of[n] = g[0]
    out: list[Finding] = []
    # LK01: copies of one payment, one finding for the run
    copies = [g for g in groups or [] if len(g) > 1]
    if copies:
        files = [n for g in copies for n in g]
        shown = "; ".join(" = ".join(g[:_NAMES_SHOWN]) for g in copies[:_NAMES_SHOWN])
        # taken alone (the verdict before the checks across bundles)
        bad = [
            n
            for n in files
            if (reps[n].linked or {}).get("verdict_alone", reps[n].verdict) != VERIFIED
        ]
        own = f"; {len(bad)} of them are FAILED or INCOMPLETE on their own" if bad else ""
        out.append(
            _set_finding(
                "LK01",
                "copies",
                files,
                title="Copies of the same payment in several files",
                what=f"{plural(len(files), 'file')} hold {plural(len(copies), 'payment')}, "
                "each payment counted once (files of one payment are joined with =): "
                f"{shown}."
                + (
                    f" Of these files, {len(bad)} are FAILED or INCOMPLETE on their own; each "
                    "has its own findings."
                    if bad
                    else ""
                ),
                headline=f"{plural(len(files), 'file')} are copies of "
                f"{plural(len(copies), 'payment')}{own}",
                fail=False,
            )
        )
    # LK01 warnings that are not about copies: one finding per reason for the run
    for reason, group, title in (
        (
            "identity_unreadable",
            SHOULD,
            "Bundles the checks across bundles could not identify",
        ),
        (
            "payment_id_reused",
            SHOULD,
            "One payment id for different payment authorisations",
        ),
        (
            "receipt_outcome_differs",
            SHOULD,
            "Receipts with one payment id that report different outcomes",
        ),
    ):
        warned = sorted(
            n
            for n, rep in reps.items()
            if (c := _lk(rep, "LK01")) is not None and c.status == WARN and c.reason == reason
        )
        if not warned:
            continue
        rt = reason_text("LK01", reason)
        keys = any(_from_bundle(reps[n], "PR02") for n in warned)
        out.append(
            _set_finding(
                "LK01",
                reason,
                warned,
                title=title,
                what=(rt.plain if rt else title + ".")
                + f" Files: {_names(warned)}."
                + (_KEYS_SENTENCE if keys and reason != "identity_unreadable" else ""),
                headline=title,
                fail=False,
                group=group,
            )
        )

    # LK02, LK03: one finding per set of related files with the same result. A bundle for
    # a checkout that other bundles paid twice (LK03 checkout_paid_twice_elsewhere) belongs to
    # the failed set of that checkout, and an LK02 warning of a file in a set whose checkout
    # was paid twice is part of that finding, not one of its own.
    def status_of(cid: str, rep: Report) -> str | None:
        c = _lk(rep, cid)
        if c is None or c.status not in (FAIL, WARN):
            return None
        if cid == "LK03" and c.reason == ELSEWHERE:
            return FAIL
        return c.status

    folded: set[str] = set()
    for cid in ("LK03", "LK02"):
        for status in (FAIL, WARN):
            hit = {n for n, rep in reps.items() if status_of(cid, rep) == status}
            if cid == "LK02" and status == WARN:
                hit -= folded
            if not hit:
                continue
            sets = _Sets(sorted(hit))
            for n in hit:
                for rel in (reps[n].linked or {}).get("related", []):
                    if rel.get("file") in hit:
                        sets.union(n, rel["file"])
            for members in sets.groups():
                also: list[str] = []
                if cid == "LK03" and status == FAIL:
                    near = set(members) | {
                        rel["file"]
                        for n in members
                        for rel in (reps[n].linked or {}).get("related", [])
                    }
                    also = sorted(
                        n for n in near if n in reps and status_of("LK02", reps[n]) == WARN
                    )
                    folded.update(also)
                out.append(_conflict_finding(cid, status, members, reps, payment_of, also))
    # LK04: per reason, the bundles whose limit the folder shows exceeded
    by_reason: dict[str, list[str]] = {}
    for n, rep in reps.items():
        c = _lk(rep, "LK04")
        if c is not None and c.status == FAIL:
            by_reason.setdefault(c.reason or "", []).append(n)
    for reason, files in sorted(by_reason.items()):
        rt = reason_text("LK04", reason)
        out.append(
            _set_finding(
                "LK04",
                reason,
                sorted(files),
                title=LINK_REGISTRY["LK04"].title,
                what=(rt.plain if rt else "The payments in this folder exceed a limit.")
                + f" Bundles: {_names(sorted(files))}.",
                headline=_LK04_HEADLINES.get(reason, ""),
                fail=True,
            )
        )
    uncertain = sorted(
        n
        for n, rep in reps.items()
        if (c := _lk(rep, "LK04")) is not None
        and c.status == WARN
        and c.reason == "count_uncertain"
    )
    if uncertain:
        rt = reason_text("LK04", "count_uncertain")
        out.append(
            _set_finding(
                "LK04",
                "count_uncertain",
                uncertain,
                title=LINK_REGISTRY["LK04"].title,
                what=(rt.plain if rt else "")
                + f" Bundles whose budget or use limit this concerns: {_names(uncertain)}.",
                headline="Cannot tell how many payments some files show, and a budget or use "
                "limit depends on it",
                fail=False,
                group=SHOULD,
            )
        )
    return out


_KEYS_SENTENCE = (
    " Some of these receipts were checked only with keys supplied inside the bundles; whoever "
    "assembled the folder could have made them, so they do not show which payment is which."
)


_LK04_HEADLINES = {
    "budget_exceeded": "The payments in this folder under one mandate exceed the user's budget",
    "occurrences_exceeded": "The payments in this folder under one mandate are more than the "
    "number of payments the user allowed",
}

ELSEWHERE = "checkout_paid_twice_elsewhere"
"""LK03 warning of a bundle whose checkout other bundles paid twice (part of their finding)."""


def _conflict_finding(
    cid: str,
    status: str,
    members: list[str],
    reps: dict[str, Report],
    payment_of: dict[str, str],
    also: Sequence[str] = (),
) -> Finding:
    what_set = "payment authorisation" if cid == "LK02" else "checkout"
    # one entry per payment as the ledger counts payments: copies of one payment, and files
    # whose receipts give the same payment id, are one payment
    by_payment: dict[str, list[str]] = {}
    for n in sorted(members):
        if payment_unit(reps[n]) is not None:
            by_payment.setdefault(payment_of.get(n, n), []).append(n)
    payments = sorted(by_payment.values())
    in_payment = {n for g in payments for n in g}
    others = [n for n in members if n not in in_payment]
    parts = [
        f"Payments for this {what_set} (each a file whose own Payment Receipt counts and reports "
        "success; files of one payment, copies or receipts for the same payment id, are joined "
        "with =): "
        + ("; ".join(" = ".join(g) for g in payments) if payments else "none in this set")
        + "."
    ]
    if others:
        parts.append(
            f"Other files for the same {what_set}, not payments of their own (no Payment "
            f"Receipt that counts and reports success): {_names(others)}."
        )
    if also:
        parts.append(
            "The same files also show a payment authorisation of the agent presented again with "
            "another receipt that does not show a second completed payment (LK02, a warning): "
            f"{_names(list(also))}."
        )
    if status == FAIL:
        if cid == "LK02":
            lead = "One payment authorisation of the agent was used for more than one payment."
        elif len(payments) > 1:
            lead = (
                f"One checkout was paid {len(payments)} times, under separate payment "
                "authorisations, and the payment processor reports each payment as successful."
            )
        else:
            lead = (
                "One checkout was paid more than once, under separate payment authorisations "
                "that the payment processor reports as successful."
            )
    else:
        lead = (
            "One payment authorisation of the agent appears in several files with different "
            "receipts, but the receipts do not show a second completed payment."
            if cid == "LK02"
            else "Several payment authorisations are for one checkout, but the receipts do not "
            "show that more than one payment went through."
        )
    reason = next(
        (
            c.reason
            for n in members
            if (c := _lk(reps[n], cid)) is not None and c.reason and c.reason != ELSEWHERE
        ),
        "",
    )
    files = [n for g in payments for n in g] + others
    files += [n for n in also if n not in files]
    keys = any(_from_bundle(reps[n], "PR02") or _from_bundle(reps[n], "PM03") for n in members)
    if keys:
        parts.append(_KEYS_SENTENCE.strip())
    # the payments of this set are counted as one where the receipts cannot tell (receipts
    # without a payment id, one payment id for different payments): not shown to be one
    unsure = sorted(
        {str(r) for n in members if (r := (reps[n].linked or {}).get("count_uncertain"))}
    )
    if unsure and status != FAIL:
        parts.append(
            f"How many payments these files show cannot be told: {uncertain_words(unsure)}. "
            "They are counted as one, a lower bound; they are not shown to be one payment."
        )
    return _set_finding(
        cid,
        reason,
        files,
        title=LINK_REGISTRY[cid].title,
        what=lead + " " + " ".join(parts),
        headline=lead.removesuffix("."),
        fail=status == FAIL,
        key_extra=members[0],
        extra_checks=["LK02"] if also else [],
        # a warning that rests on keys from inside the bundles does not show that the payments
        # are one: it points to a defect, so it is in 'Should fix' (never 'No defects found')
        group=SHOULD if (keys or unsure) and status != FAIL else None,
    )


def _set_finding(
    cid: str,
    reason: str,
    files: list[str],
    *,
    title: str,
    what: str,
    fail: bool,
    key_extra: str = "",
    headline: str = "",
    extra_checks: Sequence[str] = (),
    group: str | None = None,
) -> Finding:
    code = "same_payment_partial" if (cid, reason) == ("LK01", "copies") else reason
    rt = reason_text(cid, code)
    fx = fix_for(cid, code)
    meaning = LINK_MEANINGS.get((cid, reason)) or LINK_MEANINGS[("", "")]
    group = group or (MUST if fail else WORTH)
    return Finding(
        key=f"{cid}:{reason}:{key_extra}",
        kind=KIND_FAIL if fail else KIND_WARNING,
        group=group,
        check_id=cid,
        check_ids=[cid, *extra_checks],
        reason=reason or None,
        title=title,
        headline=headline or _headline(what),
        what_is_wrong=what,
        in_a_dispute=(
            f"{meaning} {LINK_CANNOT_SHOW}"
            if fail
            else "It does not change the verdict; each report lists it as a warning to review "
            "before relying on the evidence."
        ),
        who=fx.who if fx else _STORE,
        next_step=rt.action if rt and rt.action else generic_action(cid),
        change=fx.change if fx and group != WORTH else None,  # 'Worth knowing' needs no change
        bundles=list(files),
        scope="set",
        plain=PLAIN_TITLES.get(cid, ""),
    )


def _from_bundle(r: Report, cid: str) -> bool:
    c = _get(r, cid)
    return c is not None and "bundle" in (c.key_provenance or "").split("/")


_GROUP_ORDER = {g: i for i, g in enumerate(GROUP_LABELS)}


def _first_sentence(text: str) -> str:
    """The first sentence of ``text`` (up to the first '. ' outside parentheses)."""
    depth = 0
    for i, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == "." and depth == 0 and text[i + 1 : i + 2] in (" ", ""):
            return text[: i + 1]
    return text


_READER_SIDE = ("the party storing evidence", "whoever runs the verifier")
"""Words in a fix's 'who' that name the reader of the assessment (who stores the evidence or
runs the verifier); a fix without them can only be asked of another party."""


def _party(who: str) -> str:
    """'the agent provider' -> 'the agent provider'; several parties -> 'them'."""
    return "them" if (" and " in who or "," in who) else who


def fix_parts(f: Finding) -> list[str]:
    """A fix-list item that reads on its own, as parts.

    The parts are the finding and what was expected, what was found, what to change and who
    can change it (or the next step when nothing needs to change).
    """
    head = f"{f.id} ({', '.join(f.check_ids)}; {plural(f.count, 'bundle')})"
    parts = [f"{head}: expected: {f.plain[:1].lower() + f.plain[1:]}." if f.plain else head + ":"]
    parts.append(f"Found: {_first_sentence(f.what_is_wrong)}")
    if f.change:
        who = f"Who can change it: {f.who}."
        if not any(side in f.who for side in _READER_SIDE):
            who += (
                " Nothing can be changed on your side (in the evidence you store or in how you "
                f"run the verifier) except asking {_party(f.who)} to change it."
            )
        parts += [f"What to change: {f.change}", who]
    else:
        parts.append(f"Next step: {f.next_step}")
    return parts


def _fix_text(f: Finding) -> str:
    """The fix-list item on one line, without the finding id (JSON ``fix_list[].items[].text``)."""
    return " ".join(fix_parts(f)[1:])


def fix_item(f: Finding) -> str:
    """The fix-list item on one line (Markdown and HTML)."""
    return " ".join(fix_parts(f))


FIX_ORDER_RULE = (
    "Listed in the order to work on them: first the causes that can explain other findings "
    "(a key you pinned that does not match the key that signed, a key that could not be used, "
    "then a document that was not kept), then the others by the number of bundles affected"
)
"""How the items of 'Must fix' are ordered (the other groups follow the findings' ranking)."""


@dataclass
class FixItem:
    """One item of the fix list: one finding, or several findings with one cause."""

    findings: list[Finding]
    parts: list[str]
    count: int
    """Bundles affected by any of the findings."""

    @property
    def ids(self) -> list[str]:
        """The finding ids, e.g. ['F1', 'F3']."""
        return [f.id for f in self.findings]

    def text(self) -> str:
        """The item on one line (Markdown and HTML)."""
        return " ".join(self.parts)

    def body(self) -> str:
        """The item on one line without its head (JSON ``fix_list[].items[].text``)."""
        return " ".join(self.parts[1:])


def _tier(f: Finding) -> int:
    """0 for a key problem, 1 for a document not kept, 2 otherwise (see FIX_ORDER_RULE)."""
    if f.key.endswith(PINNED_MISMATCH) or f.key.startswith("KEY:"):
        return 0
    if f.key.startswith("B02:missing_artifact"):
        return 1
    return 2


def _pinned_item(items: list[Finding]) -> FixItem:
    """One fix-list item for every signature that did not verify with the key you pinned."""
    by_role: dict[str, list[str]] = {}
    for f in items:
        for cid in f.check_ids:
            by_role.setdefault(SIGNATURE_ROLES.get(cid, "signer"), []).append(cid)
    roles = [f"the {role} ({', '.join(ids)})" for role, ids in by_role.items()]
    named = roles[0] if len(roles) == 1 else ", ".join(roles[:-1]) + " and " + roles[-1]
    bundles = {b for f in items for b in f.bundles}
    counts = "; ".join(f"{f.check_id} in {plural(f.count, 'bundle')}" for f in items)
    head = (
        f"{', '.join(f.id for f in items)} ({counts}; {plural(len(bundles), 'bundle')} in all): "
        "expected: every signature verifies with the key you pinned for its signer."
    )
    return FixItem(
        list(items),
        [
            head,
            "Found: The keys you pinned do not match the keys that signed these files, for "
            f"{named}.",
            "What to change: For each of these signers, check that the key given to the "
            "verifier is the key the signer signs with, obtained from that signer. If it is, "
            "find the step that changes the signed documents after they are signed "
            "(re-serialised JSON, changed encoding or whitespace) and store each token exactly "
            "as received.",
            "Who can change it: whoever runs the verifier (the keys), then the signers named "
            "above or the party storing evidence.",
        ],
        len(bundles),
    )


def fix_items(group: str, items: list[Finding]) -> list[FixItem]:
    """The fix-list items of one group, in the order to work on them.

    In 'Must fix', the findings whose signature did not verify with a key you pinned are one
    item (one cause the tool can name), and the items follow :data:`FIX_ORDER_RULE`.
    """
    out: list[tuple[int, int, FixItem]] = []
    pinned = [f for f in items if f.key.endswith(PINNED_MISMATCH)] if group == MUST else []
    if len(pinned) < 2:
        pinned = []
    for pos, f in enumerate(items):
        if f in pinned:
            if f is pinned[0]:
                item = _pinned_item(pinned)
                out.append((0, pos, item))
            continue
        tier = _tier(f) if group == MUST else 0
        out.append((tier, pos, FixItem([f], fix_parts(f), f.count)))
    out.sort(key=lambda x: (x[0], -x[2].count, x[1]))
    return [item for _t, _p, item in out]


# --------------------------------------------------------------------------- assess


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _examples(files: list[str]) -> list[str]:
    return files[:2]


def assess(
    result: batchmod.Batch,
    reports: Sequence[Report | None],
    *,
    sources: Sequence[str] = (),
    trusted: KeyStore | None = None,
    options: dict[str, Any] | None = None,
    generated_at: str | None = None,
) -> Assessment:
    """Build the readiness assessment from the per-bundle results of a batch run.

    Args:
        result: The batch result (:func:`ap2_evidence.batch.run`).
        reports: One entry per row of ``result``: the bundle's report, or None for a row that
            could not be read (verdict ERROR).
        sources: The files and folders the run was given (shown in the scope).
        trusted: The pinned keys the run used (only counted per role, never printed).
        options: Verification options to record in the scope (e.g. ``require_pinned``).
        generated_at: Timestamp to print (default: now, UTC).

    Returns:
        The assessment.

    Raises:
        ValueError: If ``reports`` does not match the rows of ``result``.
    """
    rows = result.rows
    if len(reports) != len(rows):
        raise ValueError("reports must have one entry per batch row")
    pairs: list[tuple[batchmod.Row, Report]] = []
    for row, rep in zip(rows, reports, strict=True):
        if (row.verdict == batchmod.ERROR) != (rep is None):
            raise ValueError(f"report and row do not match for {row.file}")
        if rep is not None:
            pairs.append((row, rep))

    answers = [_answer(q, pairs) for q in QUESTIONS]

    merged: dict[str, Finding] = {}
    per_bundle: list[list[str]] = []
    for row, rep in pairs:
        keys: list[str] = []
        for f, n in _root_findings(rep):
            have = merged.setdefault(f.key, f)
            if f.key not in keys:
                # one bundle counts once per finding, also if it is given twice under one name
                have.bundles.append(row.file)
                keys.append(f.key)
            have.consequences += n
            for cid in f.check_ids:
                if cid not in have.check_ids:
                    have.check_ids.append(cid)
        per_bundle.append(keys)
    groups = copy_groups(pairs)
    file_keys: dict[str, list[str]] = {}
    # the findings name payments only as far as they are certain (copies, the same payment
    # presented again); what the receipts leave open is a finding of its own
    for f in _set_findings(pairs, certain_groups(pairs) or groups):
        have = merged.setdefault(f.key, f)
        for name in f.bundles:
            file_keys.setdefault(name, []).append(f.key)
        if have is not f:  # pragma: no cover - set keys are unique
            have.bundles += [b for b in f.bundles if b not in have.bundles]
    for keys, (row, _rep) in zip(per_bundle, pairs, strict=True):
        keys += [k for k in file_keys.get(row.file, []) if k not in keys]
    findings = sorted(
        merged.values(),
        key=lambda f: (-f.count, _GROUP_ORDER[f.group], f.check_id or "~", f.key),
    )
    for i, f in enumerate(findings, start=1):
        f.id = f"F{i}"
    ids = {f.key: f.id for f in findings}

    lines: list[BundleLine] = []
    it = iter(zip(per_bundle, pairs, strict=True))
    for row in rows:
        if row.verdict == batchmod.ERROR:
            lines.append(BundleLine(row.file, row.verdict, None, None, None, [], [], row.error))
            continue
        keys, (_row, rep) = next(it)
        roots = [merged[k] for k in keys]
        lines.append(
            BundleLine(
                row.file,
                row.verdict,
                rep.verdict_label,
                rep.outcome,
                rep.key_trust,
                sorted({ids[k] for k in keys}, key=lambda x: int(x[1:])),
                sorted({cid for f in roots for cid in f.check_ids}),
            )
        )

    counts = result.counts()
    verified = len(pairs)
    not_defended = counts[FAILED] + counts[INCOMPLETE] + counts[batchmod.ERROR]
    if verified == 0:
        statement = NOTHING
    elif not_defended:
        statement = NOT_READY
    elif any(f.group == SHOULD for f in findings):
        statement = READY_WITH_GAPS
    else:
        statement = NO_DEFECTS
    should = sum(1 for f in findings if f.group == SHOULD)
    tally = _Tally.of(pairs, groups, counts[batchmod.ERROR])
    text = _statement_text(statement, tally, should)
    exit_code = result.exit_code if verified else 2
    cannot_tell = list(CANNOT_TELL_ITEMS)
    if not result.linked:
        cannot_tell[_LINKED_ITEM] = ONE_BY_ONE_ITEM
    return Assessment(
        tally=tally,
        cannot_tell=cannot_tell,
        linking=_linking_scope(result),
        generated_at=generated_at or _now(),
        sources=[clean(s, 300) for s in sources],
        files=len(rows),
        verified=verified,
        unreadable=counts[batchmod.ERROR],
        skipped=[dict(s) for s in result.skipped],
        counts=counts,
        exit_code=exit_code,
        worst_verdict=result.worst if verified else batchmod.ERROR,
        keys=_key_scope(trusted, [rep for _row, rep in pairs]),
        options=dict(options or {}),
        statement=statement,
        statement_text=text,
        not_defended=not_defended,
        answers=answers,
        findings=findings,
        lines=lines,
    )


def _linking_scope(result: batchmod.Batch) -> dict[str, Any]:
    """How the bundles were read: together (``--link-payments``) or one by one."""
    lk = result.linking or {}
    if not result.linked:
        return {
            "enabled": False,
            "shared_open_mandates": None,
            "bundles_sharing": int(lk.get("bundles_sharing_an_open_mandate", 0)),
            "findings": 0,
            "cumulative_checked": 0,
        }
    groups = lk.get("open_mandates", [])
    return {
        "enabled": True,
        "shared_open_mandates": len(groups),
        "bundles_sharing": sum(len(g["files"]) for g in groups),
        "findings": len(lk.get("findings", [])),
        "cumulative_checked": int(lk.get("cumulative_checked", 0)),
    }


@dataclass
class _Tally:
    """Files and distinct payments of the run, for the overall statement."""

    files: int
    """Bundle files that were read and verified."""
    failed_files: int
    """Of those, FAILED or INCOMPLETE."""
    not_assessed: int
    """Files that could not be read or verified (rows with verdict ERROR)."""
    payments: int | None
    """Distinct payments among the files read (None: copies were not looked for)."""
    failed_payments: int | None
    """Distinct payments none of whose files is VERIFIED."""
    payments_max: int | None = None
    """Distinct payments if every grouping the receipts leave open is a separate payment."""
    uncertain: tuple[str, ...] = ()
    """Why the number of payments is a range (``ledger.UNCERTAIN_REASONS`` codes)."""
    unidentified: tuple[str, ...] = ()
    """Files the checks across bundles could not identify (LK01 identity_unreadable)."""

    @classmethod
    def of(
        cls,
        pairs: Sequence[tuple[batchmod.Row, Report]],
        groups: list[list[str]] | None,
        not_assessed: int,
    ) -> _Tally:
        bad = {row.file for row, rep in pairs if rep.verdict != VERIFIED}
        failed = sum(1 for row, rep in pairs if rep.verdict != VERIFIED)
        if groups is None:
            return cls(len(pairs), failed, not_assessed, None, None)
        failed_payments = sum(1 for g in groups if all(n in bad for n in g))
        certain = certain_groups(pairs) or groups
        uncertain = sorted(
            {str(r) for _row, rep in pairs if (r := (rep.linked or {}).get("count_uncertain"))}
        )
        unidentified = sorted(
            row.file
            for row, rep in pairs
            if (c := _lk(rep, "LK01")) is not None and c.reason == "identity_unreadable"
        )
        return cls(
            len(pairs),
            failed,
            not_assessed,
            len(groups),
            failed_payments,
            max(len(certain), len(groups)),
            tuple(uncertain),
            tuple(unidentified),
        )

    def payments_text(self) -> str:
        """'10 distinct payments', or '1 or 2 distinct payments: WHY' when the count is a range."""
        lo = self.payments or 0
        hi = self.payments_max if self.payments_max is not None else lo
        text = payments_words(lo, hi)
        if hi > lo:
            text += (
                f" ({uncertain_words(self.uncertain)}; counted as {lo}, a lower bound: not "
                f"shown to be {lo})"
            )
        return text

    def lower_text(self) -> str:
        """'10 distinct payments', or 'at least 1 distinct payment (up to 2: WHY)'."""
        lo = self.payments or 0
        hi = self.payments_max if self.payments_max is not None else lo
        if hi <= lo:
            return plural(lo, "distinct payment")
        return (
            f"at least {plural(lo, 'distinct payment')} (there may be {hi}: "
            f"{uncertain_words(self.uncertain)})"
        )

    def unidentified_words(self) -> str:
        """A sentence naming the files that could not be compared, or ''."""
        if not self.unidentified:
            return ""
        names = ", ".join(self.unidentified[:5]) + (
            f" and {len(self.unidentified) - 5} more" if len(self.unidentified) > 5 else ""
        )
        return (
            f"{plural(len(self.unidentified), 'file')} could not be compared with the other "
            f"files, because the checks across bundles could not identify "
            f"{'it' if len(self.unidentified) == 1 else 'them'} ({names}): whether a payment "
            "there was made twice cannot be told"
        )

    def files_words(self) -> str:
        """'25 files, 19 distinct payments' (or that copies were not looked for)."""
        if self.payments is None:
            return (
                f"{plural(self.files, 'file')}, read one by one (--no-link-payments): the "
                "payments were not compared with each other, so copies, a payment mandate or "
                "checkout used for two payments, and limits across payments were not checked"
            )
        return f"{plural(self.files, 'file')}, {self.payments_text()}"

    def not_assessed_words(self) -> str:
        if not self.not_assessed:
            return ""
        return (
            f"; {plural(self.not_assessed, 'further file')} in the folder could not be assessed "
            "(listed in the scope)"
        )


def _statement_text(statement: str, t: _Tally, should: int) -> str:
    label = STATEMENT_LABELS[statement]
    if statement == NOTHING:
        if t.not_assessed:
            return (
                f"{label}: none of the {plural(t.not_assessed, 'file')} could be read as an "
                "evidence bundle."
            )
        return f"{label}: no evidence bundle was found."
    if statement == NOT_READY:
        if t.failed_files == 0 and t.not_assessed:
            # the only reason is files that could not be read: say that first
            read = f"{plural(t.files, 'file')} that could be read" + (
                "" if t.payments is None else f" ({plural(t.payments, 'distinct payment')})"
            )
            return (
                f"{label}: {plural(t.not_assessed, 'file')} in the folder could not be read or "
                "assessed as evidence (listed in the scope), and count as not defended. The "
                f"evidence of the {read} held."
            )
        if t.failed_payments is not None:
            held = (
                f"{t.failed_files} of {plural(t.files, 'file')}, holding {t.failed_payments} "
                f"of {t.lower_text()}, could not be defended with "
                "the evidence as stored"
            )
        else:
            held = (
                f"{t.failed_files} of {plural(t.files, 'file')} could not be defended with the "
                "evidence as stored (the files were read one by one (--no-link-payments), so "
                "the payments were not compared with each other)"
            )
        return f"{label}: {held}{t.not_assessed_words()}."
    if t.payments is None:
        # read one by one: the headline itself says that payments were not compared
        held = f"the evidence of all {plural(t.files, 'file')} held when each was read on its own"
        gaps = (
            f", but {plural(should, 'finding')} to fix weaken it"
            if statement == READY_WITH_GAPS
            else ""
        )
        return (
            f"{label}: {held}{gaps}. The files were read one by one (--no-link-payments), so "
            "the payments were not compared: copies, a payment mandate or checkout used for "
            "two payments, and budgets or use limits across payments were not checked."
        )
    if statement == READY_WITH_GAPS:
        if t.unidentified:
            # never reassuring first: the files that could not be compared lead
            return (
                f"{label}: {t.unidentified_words()}. Apart from that, the evidence of all "
                f"{t.files_words()} held, but {plural(should, 'finding')} to fix weaken it."
            )
        return (
            f"{label}: the evidence of all {t.files_words()} held, but "
            f"{plural(should, 'finding')} to fix weaken it."
        )
    return f"{label} ({t.files_words()})."


def _answer(q: Question, pairs: list[tuple[batchmod.Row, Report]]) -> Answer:
    judge = q.judge or _generic
    per: dict[str, list[str]] = {_Y: [], _N: [], _U: [], _NA: []}
    deciding: set[str] = set()
    self_asserted = 0
    names: set[str] = set()
    cumulative = 0
    for row, rep in pairs:
        res, ids = judge(q, rep)
        per[res].append(row.file)
        deciding.update(ids)
        if q.id == "aud_nonce_match":
            pinned = set(rep.options.get("expected_pinned") or [])
            found = [
                name
                for cid, name in _EXPECTED_CLAIMS
                if (c := _get(rep, cid)) is not None and c.status == PASS and name not in pinned
            ]
            if found:
                self_asserted += 1
                names.update(found)
        if q.id == "cumulative_checkable":
            lk = _get(rep, "LK04")
            cumulative += lk is not None and lk.status != SKIP
    word = answer_word(len(per[_Y]), len(per[_N]), len(per[_U]))
    note = None
    role = _KEY_QUESTIONS.get(q.id)
    pinned_bad = [rep for _row, rep in pairs if role and _pinned_mismatch(rep, role)]
    if pinned_bad:
        ids = sorted(
            {c.id for rep in pinned_bad for c in _pinned_failures(rep, role or "")},
            key=_check_order,
        )
        note = (
            f"In {len(pinned_bad)} of {plural(len(pairs), 'bundle')} a key you pinned was used "
            "but the "
            f"signature did not verify ({', '.join(ids)}); these bundles count as cannot tell. "
            f"The key you pinned for the {_role_words(role or '')} does not match "
            "the key that signed these files: check first that you pinned the right key; if you "
            "did, the files were changed after they were signed."
        )
    elif self_asserted:
        shown = ", ".join(n for _c, n in _EXPECTED_CLAIMS if n in names)
        note = (
            f"Self-asserted values: in {self_asserted} of {plural(len(pairs), 'bundle')}, a "
            "matching "
            f"value ({shown}) was compared only with the bundle's own 'expected' member, not "
            "with a value you gave. Such a match is counted as yes above, but it shows only "
            "that the mandate agrees with what was stored with it, not that it was meant for "
            "you. Give --expect-checkout-aud and --expect-payment-aud to compare the audience "
            "with your own value; a nonce belongs to one transaction, so in an assessment it "
            "can only come from each bundle."
        )
    elif cumulative:
        note = (
            f"With the bundles read together, {plural(cumulative, 'bundle')} had a budget or "
            "use limit checked against the earlier payments in the folder (LK04). Those payments "
            "are a lower bound: they can show a limit exceeded, never that it was respected."
        )
    return Answer(
        q,
        word,
        {k: len(v) for k, v in per.items()},
        sorted(deciding, key=_check_order),
        {k: _examples(v) for k, v in per.items() if k != _NA},
        note,
    )


_KEY_QUESTIONS = {
    "issuer_key_pinned": "mandate_issuer",
    "merchant_key_pinned": "merchant",
    "processor_key_pinned": "payment_processor",
}


def _pinned_failures(r: Report, role: str) -> list[CheckResult]:
    """Signature checks of ``role`` that used a pinned key and did not verify."""
    out = []
    for cid in _ROLE_CHECKS.get(role, ()):
        c = _get(r, cid)
        if (
            c is not None
            and c.status == FAIL
            and c.reason == "signature_invalid"
            and "trusted" in (c.key_provenance or "").split("/")
        ):
            out.append(c)
    return out


def _pinned_mismatch(r: Report, role: str) -> bool:
    return bool(_pinned_failures(r, role))


_EXPECTED_CLAIMS = (
    ("CM14", "checkout.aud"),
    ("CM15", "checkout.nonce"),
    ("PM14", "payment.aud"),
    ("PM15", "payment.nonce"),
)


def answer_word(yes: int, no: int, cannot_tell: int) -> str:
    """The answer from the number of bundles that are yes, no and cannot tell (see ANSWER_RULE)."""
    if yes + no + cannot_tell == 0:
        return DOES_NOT_APPLY
    if no == 0 and cannot_tell == 0:
        return YES
    if yes == 0:
        return NO if no else CANNOT_TELL
    return PARTLY


_ORDER = {cid: i for i, cid in enumerate([*REGISTRY, *LINK_REGISTRY])}


def _check_order(cid: str) -> int:
    return _ORDER.get(cid, len(_ORDER))


def _key_scope(trusted: KeyStore | None, reps: list[Report]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for role in ROLES:
        words = _role_words(role)
        pinned_keys = (
            sum(1 for e in trusted.entries if e.role == role and e.provenance == "trusted")
            if trusted is not None
            else 0
        )
        pinned = sum(1 for r in reps if words in r.key_roles()["trusted"])
        from_bundle = sum(1 for r in reps if words in r.key_roles()["bundle"])
        out.append(
            {
                "role": role,
                "pinned_keys": pinned_keys,
                "bundles_pinned": pinned,
                "bundles_from_bundle": from_bundle,
                "bundles_not_checked": len(reps) - pinned - from_bundle,
            }
        )
    return out


# --------------------------------------------------------------------------- run a folder


def assess_paths(
    paths: Sequence[str],
    *,
    recursive: bool = False,
    trusted_keys: KeyStore | None = None,
    generated_at: str | None = None,
    link_payments: bool = True,
    **verify_options: Any,
) -> Assessment:
    """Verify every bundle under ``paths`` (as ``verify FOLDER`` does) and assess the results.

    ``verify_options`` are passed to :func:`~ap2_evidence.verify.verify_bundle` (``skew``,
    ``at``, ``expected``, ``require_pinned``). With ``link_payments`` (the default, as for
    ``ap2-evidence assess``) the bundles are read together, as ``verify FOLDER
    --link-payments`` does, and the assessment has set-level questions and findings.

    Raises:
        InputError: If a folder cannot be listed or holds too many files.
    """
    items = batchmod.collect(list(paths), recursive)

    def one(bundle: Any) -> Report:
        return verify_bundle(bundle, trusted_keys=trusted_keys, **verify_options)

    def again(bundle: Any, history: dict[str, Any]) -> Report:
        return verify_bundle(
            bundle, trusted_keys=trusted_keys, **{**verify_options, "history": history}
        )

    result = batchmod.run(items, one, reverify=again if link_payments else None)
    opts = _options_record(
        recursive=recursive,
        require_pinned=bool(verify_options.get("require_pinned")),
        trusted=trusted_keys,
        expected=verify_options.get("expected") or {},
        reports=result.reports(),
        linked=result.linked,
    )
    return assess(
        result,
        result.reports(),
        sources=list(paths),
        trusted=trusted_keys,
        options=opts,
        generated_at=generated_at,
    )


# --------------------------------------------------------------------------- rendering


def _counts_text(a: Answer) -> str:
    c = a.counts
    return (
        f"yes {c[_Y]}, no {c[_N]}, cannot tell {c[_U]}, does not apply {c[_NA]}; "
        f"{sum(c.values())} bundles read"
    )


def _shown_examples(a: Answer) -> list[tuple[str, list[str]]]:
    if a.answer == YES:
        order = [_Y]
    elif a.answer == NO:
        order = [_N]
    elif a.answer == CANNOT_TELL:
        order = [_U]
    elif a.answer == PARTLY:
        order = [_N, _U]
    else:
        order = []
    words = {_Y: "yes", _N: "no", _U: "cannot tell"}
    return [(words[k], a.examples[k]) for k in order if a.examples.get(k)]


def _scope_lines(a: Assessment) -> list[str]:
    srcs = ", ".join(a.sources) or "(none)"
    ignored = [s for s in a.skipped if not s["reason"].startswith(batchmod.EXCLUDED)]
    left_out = [s for s in a.skipped if s["reason"].startswith(batchmod.EXCLUDED)]
    if a.payments is not None:
        payments = (
            f" They hold {a.tally.payments_text() if a.tally else a.payments}: copies of one "
            "payment in "
            "several "
            "files are counted once."
        )
    else:
        payments = (
            " Copies of one payment in several files were not detected (--no-link-payments), "
            "so every file counts as one payment."
        )
    out = [
        f"Bundles: {plural(a.files, 'file')} from {srcs}: {a.verified} verified, {a.unreadable} "
        "could "
        f"not be assessed.{payments if a.verified else ''}",
        f"Verified at: {a.generated_at} (UTC), with ap2-evidence {__version__}, against AP2 v0.2.",
    ]
    errors = [b for b in a.lines if b.verdict == batchmod.ERROR]
    if errors:
        out.append(
            f"Not assessed ({len(errors)}): these files are counted as not defended, so the "
            "overall statement cannot be better than Not ready while they are in the folder; "
            "fix them, or leave them out on purpose with --exclude: "
            + "; ".join(f"{b.file} ({b.error})" for b in errors[:20])
            + (f"; and {len(errors) - 20} more (see the appendix)" if len(errors) > 20 else "")
            + "."
        )
    if ignored:
        out.append(
            f"Ignored ({len(ignored)}): .json files that are plainly not evidence bundles (no "
            "bundle_version member and no mandate or receipt, for example a keys file or a "
            "report): "
            + ", ".join(s["file"] for s in ignored[:20])
            + (f" and {len(ignored) - 20} more" if len(ignored) > 20 else "")
            + "."
        )
    if left_out:
        out.append(
            f"Left out on purpose ({len(left_out)}, --exclude): "
            + ", ".join(s["file"] for s in left_out[:20])
            + (f" and {len(left_out) - 20} more" if len(left_out) > 20 else "")
            + "."
        )
    c = a.counts
    out.append(
        f"Verdicts: VERIFIED {c[VERIFIED]}, FAILED {c[FAILED]}, INCOMPLETE {c[INCOMPLETE]}, "
        f"could not be assessed {c[batchmod.ERROR]}. Worst: {a.worst_verdict} (exit code "
        f"{a.exit_code})."
    )
    for k in a.keys:
        words = _role_words(k["role"])
        out.append(
            f"Keys, {words}: {plural(k['pinned_keys'], 'pinned key')} given; signatures checked "
            f"with a pinned key in {plural(k['bundles_pinned'], 'bundle')}, only with a key from "
            "inside the "
            f"bundle in {k['bundles_from_bundle']}, not checked in {k['bundles_not_checked']}."
        )
    lk = a.linking
    if lk["enabled"]:
        out.append(
            "Read together (--link-payments): "
            f"{plural(lk['shared_open_mandates'] or 0, 'open payment mandate')} shared by "
            f"{plural(lk['bundles_sharing'], 'bundle')}; "
            f"{plural(lk['findings'], 'finding')} across bundles; "
            f"{plural(lk['cumulative_checked'], 'bundle')} had a budget or "
            "use limit checked against the earlier payments in the folder (a lower bound)."
        )
    else:
        shared = (
            f" {plural(lk['bundles_sharing'], 'bundle')} "
            f"{'shares' if lk['bundles_sharing'] == 1 else 'share'} an open payment mandate."
            if lk["bundles_sharing"]
            else ""
        )
        out.append(
            "Read one by one (--no-link-payments): a mandate or checkout used for two payments, "
            f"and limits across payments, were not checked.{shared}"
        )
    opts = a.options
    parts = []
    if opts.get("require_pinned"):
        parts.append("--require-pinned")
    if opts.get("at"):
        parts.append(f"--at {opts['at']}")
    skew = opts.get("skew_seconds")
    if isinstance(skew, int) and skew != DEFAULT_SKEW:
        parts.append(
            f"--skew {skew} (clock skew allowed: {skew} seconds; the default is {DEFAULT_SKEW})"
        )
    if opts.get("recursive"):
        parts.append("--recursive")
    for name in opts.get("expected") or []:
        parts.append(f"expected {name}")
    out.append("Options: " + (", ".join(parts) if parts else "none beyond the keys") + ".")
    return out


def _fix_count(items: list[Finding], fixes: list[FixItem]) -> str:
    """'3' or, when findings with one cause share an item, '5 findings in 1 item'."""
    if len(items) == len(fixes):
        return str(len(items))
    return f"{plural(len(items), 'finding')} in {plural(len(fixes), 'item')}"


def _checks_label(f: Finding) -> str:
    return "Check" if len(f.check_ids) == 1 else "Checks"


def _consequences(f: Finding) -> str:
    return plural(f.consequences, "further failed check")


def _bundles_shown(f: Finding) -> str:
    """The first files of a finding, and how many more (the appendix lists all of them)."""
    shown = ", ".join(f.bundles[:3])
    more = len(f.bundles) - 3
    return shown + (f" and {more} more, see the appendix" if more > 0 else "")


def _roots_text(b: BundleLine) -> str:
    roots = ", ".join(b.findings) if b.findings else "none"
    return roots + (f" ({', '.join(b.root_checks)})" if b.root_checks else "")


def _bundle_summary(b: BundleLine) -> str:
    """Verdict, what the receipts say (only for a VERIFIED bundle, as in a batch summary)."""
    if b.verdict == batchmod.ERROR:
        return f"could not be assessed: {b.error}"
    said = f"; receipts say {b.outcome}" if _says(b) else ""
    return f"{b.verdict_label}{said}; keys {b.key_trust}; root causes: {_roots_text(b)}"


def _says(b: BundleLine) -> bool:
    """Whether to show what the receipts say: for VERIFIED only, unless the label says it."""
    return b.verdict == VERIFIED and b.outcome not in (None, "declined", "conflicting")


_LABEL_LIKE = re.compile(
    r"(?:overall|statement|rule|answer|bundles|checks|decided by|examples|note|basis|"
    r"expected|found|next step|who can change it|not assessed|ignored|left out|"
    r"what is wrong|in a dispute|who can fix it|what to change|what to do next|"
    r"consequences folded in|verdicts|keys|options|verified at|limits)"
    r"(?:\s*\([^)]{0,40}\))?\s*:"
    r"|generated at\b|[qf]\d+\s|\[|-\s|\d+\.\s|=+$|-+$|\|",
    re.IGNORECASE,
)
"""Line starts that only the assessment's own labels may produce."""


class _Text:
    WIDTH = 100

    def __init__(self) -> None:
        self.out: list[str] = []

    def para(self, text: str, indent: int = 2, first: str = "") -> None:
        pad = " " * indent
        wrapped = textwrap.wrap(
            clean(text.replace("…", "..."), FULL),
            width=self.WIDTH,
            initial_indent=pad + first,
            subsequent_indent=pad + " " * len(first),
            break_long_words=True,
            break_on_hyphens=False,
        )
        for i in range(1, len(wrapped)):
            body = wrapped[i].lstrip(" ")
            if _LABEL_LIKE.match(body):
                wrapped[i] = wrapped[i][: len(wrapped[i]) - len(body)] + "| " + body
        self.out.extend(wrapped or [pad + first])

    def heading(self, text: str) -> None:
        self.out += ["", text, "-" * len(text)]


def render_text(a: Assessment) -> str:
    """Plain-text assessment (ASCII markers; every body line indented)."""
    t = _Text()
    title = f"AP2 evidence readiness assessment (ap2-evidence {__version__}, AP2 v0.2)"
    t.out += [title, "=" * len(title)]
    t.out.append(f"OVERALL: {a.statement_label.upper()}")
    t.para(a.statement_text)
    if a.skew_line():
        t.para(a.skew_line() or "")
    t.heading("1. Scope")
    for line in _scope_lines(a):
        t.para(line)
    t.heading("2. Overall statement")
    t.para(f"Statement: {a.statement_text}")
    t.para(f"Rule: {STATEMENT_RULE}")
    t.heading(f"3. Readiness questions ({len(a.answers)})")
    t.para(ANSWER_RULE)
    t.para(BUNDLE_RULE)
    for i, ans in enumerate(a.answers, start=1):
        t.out.append("")
        t.para(ans.question.text, first=f"Q{i} ")
        t.para(f"Answer: {ans.answer} ({_counts_text(ans)})", indent=6)
        if ans.note:  # right under the answer: it qualifies it
            t.para(f"Note: {ans.note}", indent=6)
        t.para(f"Checks: {', '.join(ans.question.checks)}", indent=6)
        if ans.deciding:
            t.para(f"Decided by: {', '.join(ans.deciding)}", indent=6)
        for word, files in _shown_examples(ans):
            t.para(f"Examples ({word}): {', '.join(files)}", indent=6)
        if ans.question.basis:
            t.para(f"Basis: {ans.question.basis}", indent=6)
    t.heading(f"4. Findings ({len(a.findings)}, ranked by the number of bundles affected)")
    if not a.findings:
        t.para("None.")
    else:
        t.para(
            "Each finding is one root cause. Failures that follow from another failure are "
            "folded into it (counted under 'Consequences') and are not listed separately."
        )
    for f in a.findings:
        t.out.append("")
        t.para(f"{f.heading}.", first=f"{f.id} [{GROUP_LABELS[f.group]}] ")
        t.para(f"{_checks_label(f)}: {f.checks_line()}", indent=6)
        t.para(f"Bundles: {f.count} of {a.verified} ({_bundles_shown(f)})", indent=6)
        if f.plain:
            t.para(f"Expected: {f.plain}.", indent=6)
        t.para(f"What is wrong: {f.what_is_wrong}", indent=6)
        t.para(f"In a dispute: {f.in_a_dispute}", indent=6)
        t.para(f"Who can fix it: {f.who}", indent=6)
        if f.change:
            t.para(f"What to change: {f.change}", indent=6)
        t.para(f"What to do next (from the reports): {f.next_step}", indent=6)
        if f.consequences:
            t.para(f"Consequences folded in: {_consequences(f)}", indent=6)
    t.heading("5. Fix list")
    for (g, items), (_g, fixes) in zip(a.fix_list(), a.fix_items(), strict=True):
        t.out.append("")
        t.para(f"{GROUP_LABELS[g]} ({_fix_count(items, fixes)}): {group_rule(g, items)}.")
        if g == MUST and fixes:
            t.para(f"{FIX_ORDER_RULE}.")
        if not fixes:
            t.para("None.", indent=4)
        for fix in fixes:
            for i, part in enumerate(fix.parts):
                if i == 0:
                    t.para(part, indent=4, first="- ")
                else:
                    t.para(part, indent=6)
    t.heading("6. What this assessment cannot tell")
    for item in a.cannot_tell:
        t.para(item, first="- ")
    t.out.append("")
    t.para("Limits of the verifier itself (printed in every report):")
    for lim in a.limits:
        t.para(lim, indent=4, first="- ")
    t.heading("7. Words used in this assessment")
    for term, definition in GLOSSARY:
        t.para(f"{term}: {definition}", first="- ")
    t.heading(f"8. Appendix: one line per bundle ({len(a.lines)})")
    if not a.lines:
        t.para("None.")
    for b in a.lines:
        # the file name on a line of its own, so that a long name cannot run into the result
        t.para(b.file, first="- ")
        t.para(_bundle_summary(b), indent=6)
    t.out += ["", f"  Generated at {a.generated_at}."]
    return "\n".join(t.out) + "\n"


def _mdcell(value: Any, limit: int = 400) -> str:
    return md(value, limit)


def render_markdown(a: Assessment) -> str:
    """Markdown assessment; file names and other untrusted strings are escaped."""
    out: list[str] = [
        "# AP2 evidence readiness assessment",
        "",
        f"ap2-evidence {__version__}, AP2 v0.2. Generated at {md(a.generated_at)}.",
        "",
        f"**Overall: {md(a.statement_text, FULL)}**",
        "",
        *([md(a.skew_line() or "", FULL), ""] if a.skew_line() else []),
        "## 1. Scope",
        "",
    ]
    out += [f"- {md(line, FULL)}" for line in _scope_lines(a)]
    out += [
        "",
        "## 2. Overall statement",
        "",
        f"**{md(a.statement_text, FULL)}**",
        "",
        f"Rule: {md(STATEMENT_RULE, FULL)}",
        "",
        f"## 3. Readiness questions ({len(a.answers)})",
        "",
        md(ANSWER_RULE, FULL),
        "",
        md(BUNDLE_RULE, FULL),
        "",
        "| # | Question | Answer | Bundles | Checks | Examples |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for i, ans in enumerate(a.answers, start=1):
        ex = "; ".join(f"{w}: {', '.join(files)}" for w, files in _shown_examples(ans))
        checks = ", ".join(ans.question.checks)
        if ans.deciding:
            checks += f" (decided by {', '.join(ans.deciding)})"
        see = " (see the note below)" if ans.note else ""
        out.append(
            f"| Q{i} | {md(ans.question.text)} | **{ans.answer}**{see} | "
            f"{md(_counts_text(ans))} | {md(checks)} | {md(ex, 800) or '-'} |"
        )
    noted = [(i, ans) for i, ans in enumerate(a.answers, start=1) if ans.note]
    if noted:
        out += ["", "Notes on the answers:", ""]
        out += [f"- **Q{i}: {md(ans.note or '', FULL)}**" for i, ans in noted]
    notes = [(i, ans) for i, ans in enumerate(a.answers, start=1) if ans.question.basis]
    if notes:
        out += ["", "How each answer is read:", ""]
        for i, ans in notes:
            out.append(f"- Q{i}: {md(ans.question.basis, FULL)}")
    out += [
        "",
        f"## 4. Findings ({len(a.findings)}, ranked by the number of bundles affected)",
        "",
    ]
    if not a.findings:
        out += ["None.", ""]
    else:
        out += [
            "Each finding is one root cause. Failures that follow from another failure are "
            "folded into it (counted under Consequences) and are not listed separately.",
            "",
        ]
    for f in a.findings:
        out += [
            f"### {f.id} {md(f.heading)} ({md(GROUP_LABELS[f.group])})",
            "",
            f"- {_checks_label(f)}: {md(f.checks_line())}",
            f"- Bundles: {f.count} of {a.verified} ({md(_bundles_shown(f), 800)})",
            *([f"- Expected: {md(f.plain, FULL)}."] if f.plain else []),
            f"- What is wrong: {md(f.what_is_wrong, FULL)}",
            f"- In a dispute: {md(f.in_a_dispute, FULL)}",
            f"- Who can fix it: {md(f.who, FULL)}",
        ]
        if f.change:
            out.append(f"- What to change: {md(f.change, FULL)}")
        out.append(f"- What to do next (from the reports): {md(f.next_step, FULL)}")
        if f.consequences:
            out.append(f"- Consequences folded in: {_consequences(f)}")
        out.append("")
    out += ["## 5. Fix list", ""]
    for (g, items), (_g, fixes) in zip(a.fix_list(), a.fix_items(), strict=True):
        out += [
            f"**{md(GROUP_LABELS[g])}** ({_fix_count(items, fixes)}): "
            f"{md(group_rule(g, items), FULL)}.",
            "",
        ]
        if g == MUST and fixes:
            out += [f"{md(FIX_ORDER_RULE, FULL)}.", ""]
        if not fixes:
            out += ["- None.", ""]
            continue
        out += [f"- {md(fix.text(), FULL)}" for fix in fixes]
        out.append("")
    out += ["## 6. What this assessment cannot tell", ""]
    out += [f"- {md(item, FULL)}" for item in a.cannot_tell]
    out += ["", "Limits of the verifier itself (printed in every report):", ""]
    out += [f"- {md(lim, FULL)}" for lim in a.limits]
    out += ["", "## 7. Words used in this assessment", ""]
    out += [f"- **{md(term)}**: {md(d, FULL)}" for term, d in GLOSSARY]
    out += [
        "",
        f"## 8. Appendix: one line per bundle ({len(a.lines)})",
        "",
        "| File | Verdict | Receipts say | Keys | Root causes |",
        "| --- | --- | --- | --- | --- |",
    ]
    for b in a.lines:
        out.append("| " + " | ".join(_mdcell(x, 600) for x in _appendix_cells(b)) + " |")
    return "\n".join(out) + "\n"


def _appendix_cells(b: BundleLine) -> list[str]:
    if b.verdict == batchmod.ERROR:
        return [b.file, "could not be assessed", "-", "-", b.error or ""]
    said = b.outcome if b.verdict == VERIFIED and b.outcome else "-"  # as in a batch summary
    return [b.file, b.verdict_label or b.verdict, said, b.key_trust or "-", _roots_text(b)]


_ASSESS_CSS = """
.answer{font-weight:700;white-space:nowrap}
.answer.Yes{color:var(--ok)}.answer.No{color:var(--fail)}
.answer.Partly,.answer.Cannot{color:var(--inc)}
"""

_BANNER = {
    NOT_READY: "failed",
    READY_WITH_GAPS: "incomplete",
    NO_DEFECTS: "verified",
    NOTHING: "incomplete",
}
_ANSWER_CLASS = {YES: "Yes", NO: "No", PARTLY: "Partly", CANNOT_TELL: "Cannot", DOES_NOT_APPLY: ""}


def render_html(a: Assessment) -> str:
    """One self-contained HTML page (same safety rules as the verification report)."""
    out: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none'\">",
        '<meta name="referrer" content="no-referrer">',
        '<meta name="color-scheme" content="light dark">',
        f"<title>AP2 evidence readiness assessment: {_h(a.statement_label)}</title>",
        f"<style>{CSS}{_ASSESS_CSS}</style>",
        "</head>",
        "<body>",
        "<main>",
        "<h1>AP2 evidence readiness assessment</h1>",
        f'<section class="banner {_BANNER[a.statement]}">',
        f'<div class="verdict">{_h(a.statement_label)}</div>',
        f"<p>{_h(a.statement_text)}</p>",
        *([f"<p>{_h(a.skew_line())}</p>"] if a.skew_line() else []),
        f'<div class="muted">Rule: {_h(STATEMENT_RULE)}</div>',
        "</section>",
        "<h2>1. Scope</h2>",
        "<ul>",
        *[f"<li>{_h(line)}</li>" for line in _scope_lines(a)],
        "</ul>",
        "<h2>2. Overall statement</h2>",
        f"<p><strong>{_h(a.statement_text)}</strong></p>",
        f"<p>Rule: {_h(STATEMENT_RULE)}</p>",
        f"<h2>3. Readiness questions ({len(a.answers)})</h2>",
        f'<p class="muted">{_h(ANSWER_RULE)}</p>',
        f'<p class="muted">{_h(BUNDLE_RULE)}</p>',
        '<div class="tablewrap"><table>',
        "<thead><tr><th>#</th><th>Question</th><th>Answer</th><th>Bundles</th><th>Checks</th>"
        "<th>Examples</th></tr></thead><tbody>",
    ]
    for i, ans in enumerate(a.answers, start=1):
        ex = "; ".join(f"{w}: {', '.join(files)}" for w, files in _shown_examples(ans))
        checks = ", ".join(ans.question.checks)
        if ans.deciding:
            checks += f" (decided by {', '.join(ans.deciding)})"
        cls = _ANSWER_CLASS[ans.answer]
        out.append(
            f"<tr><td>Q{i}</td><td>{_h(ans.question.text)}"
            + (f'<div class="muted">{_h(ans.question.basis)}</div>' if ans.question.basis else "")
            + f'</td><td><span class="answer {cls}">{_h(ans.answer)}</span>'
            + (f"<div><strong>Note:</strong> {_h(ans.note)}</div>" if ans.note else "")
            + f'</td><td>{_h(_counts_text(ans))}</td><td class="mono">{_h(checks)}</td>'
            f"<td>{_h(ex) or '-'}</td></tr>"
        )
    out += ["</tbody></table></div>"]
    out.append(f"<h2>4. Findings ({len(a.findings)}, ranked by bundles affected)</h2>")
    if not a.findings:
        out.append("<p>None.</p>")
    else:
        out.append(
            "<p>Each finding is one root cause. Failures that follow from another failure are "
            "folded into it (counted under Consequences) and are not listed separately.</p>"
        )
    for f in a.findings:
        cls = {MUST: "fail", SHOULD: "warn", WORTH: "skip"}[f.group]
        rows = [
            (_checks_label(f), f.checks_line()),
            ("Bundles", f"{f.count} of {a.verified} ({_bundles_shown(f)})"),
            ("Expected", f"{f.plain}." if f.plain else ""),
            ("What is wrong", f.what_is_wrong),
            ("In a dispute", f.in_a_dispute),
            ("Who can fix it", f.who),
            ("What to change", f.change or ""),
            ("What to do next (from the reports)", f.next_step),
            ("Consequences folded in", _consequences(f) if f.consequences else ""),
        ]
        out.append(
            f'<div class="item {cls}"><div><strong>{_h(f.id)} {_h(f.heading)}</strong> '
            f'<span class="muted">({_h(GROUP_LABELS[f.group])})</span></div><dl>'
            + "".join(f"<dt>{_h(k)}</dt><dd>{_h(v)}</dd>" for k, v in rows if v)
            + "</dl></div>"
        )
    out.append("<h2>5. Fix list</h2>")
    for (g, items), (_g, fixes) in zip(a.fix_list(), a.fix_items(), strict=True):
        order = f'<p class="muted">{_h(FIX_ORDER_RULE)}.</p>' if g == MUST and fixes else ""
        out.append(
            f"<h3>{_h(GROUP_LABELS[g])} ({_h(_fix_count(items, fixes))})</h3>"
            f'<p class="muted">{_h(group_rule(g, items))}.</p>{order}<ul>'
        )
        if not fixes:
            out.append("<li>None.</li>")
        out += [f"<li>{_h(fix.text())}</li>" for fix in fixes]
        out.append("</ul>")
    out += ["<h2>6. What this assessment cannot tell</h2>", "<ul>"]
    out += [f"<li>{_h(item)}</li>" for item in a.cannot_tell]
    out += ["</ul>", "<p>Limits of the verifier itself (printed in every report):</p>", "<ul>"]
    out += [f"<li>{_h(lim)}</li>" for lim in a.limits]
    out += ["</ul>", "<h2>7. Words used in this assessment</h2>", "<dl>"]
    out += [f"<dt><strong>{_h(t)}</strong></dt><dd>{_h(d)}</dd>" for t, d in GLOSSARY]
    out += [
        "</dl>",
        '<section class="appendix">',
        f"<h2>8. Appendix: one line per bundle ({len(a.lines)})</h2>",
        '<div class="tablewrap"><table>',
        "<thead><tr><th>File</th><th>Verdict</th><th>Receipts say</th><th>Keys</th>"
        "<th>Root causes</th></tr></thead><tbody>",
    ]
    for b in a.lines:
        out.append("<tr>" + "".join(f"<td>{_h(x)}</td>" for x in _appendix_cells(b)) + "</tr>")
    out += [
        "</tbody></table></div>",
        "</section>",
        "</main>",
        "<footer>",
        f"<p>ap2-evidence {_h(__version__)}, AP2 v0.2. Generated at {_h(a.generated_at)} "
        "(UTC).</p>",
        "</footer>",
        "</body>",
        "</html>",
    ]
    return "\n".join(out) + "\n"


def render_json(a: Assessment) -> str:
    """JSON form (ASCII only; fixed by ``schemas/assessment.schema.json``)."""
    return json.dumps(a.to_dict(), indent=2, ensure_ascii=True) + "\n"


FORMATS = ("text", "md", "html", "json")
_RENDER: dict[str, Callable[[Assessment], str]] = {
    "text": render_text,
    "md": render_markdown,
    "html": render_html,
    "json": render_json,
}


def render(a: Assessment, fmt: str = "text") -> str:
    """Render ``a`` in one of :data:`FORMATS`."""
    return _RENDER[fmt](a)


# --------------------------------------------------------------------------- command line


def add_parser(subparsers: Any) -> argparse.ArgumentParser:
    """Register the ``assess`` subcommand on an ``add_subparsers()`` object."""
    p: argparse.ArgumentParser = subparsers.add_parser(
        "assess",
        help="check that the evidence a system stores is enough, before launch",
        description="Verify every evidence bundle in one or more folders (as 'verify FOLDER "
        "--link-payments' does) and write an evidence readiness assessment: scope, an overall "
        "statement, readiness questions answered Yes / No / Partly / Cannot tell / Does not "
        "apply, findings ranked by the number of bundles affected, a fix list, and what the "
        "assessment cannot tell. The bundles are read together (--link-payments) unless "
        f"--no-link-payments is given. See {DOCS_URL}/readiness-assessment.md.",
        epilog="Exit codes, the worst over all bundles as in a batch run: 0 every bundle "
        "VERIFIED, 1 at least one FAILED, 3 at least one INCOMPLETE and none FAILED, 2 a file "
        "in the folder could not be assessed (the assessment is still written), or nothing to "
        "assess or a usage error (one line on stderr, no assessment).",
        formatter_class=cliopts.HelpFormatter,
    )
    p.add_argument(
        "bundle",
        nargs="+",
        metavar="FOLDER",
        help="folder of bundle JSON files (or bundle files); several may be given",
    )
    p.add_argument("--recursive", action="store_true", help="also look into subfolders of a folder")
    cliopts.add_exclude(p)
    cliopts.add_keys(p)
    cliopts.add_expect(
        p,
        "takes precedence over expected in the bundle; nonces belong to one transaction and "
        "are read from each bundle's expected member",
        nonce=False,
    )
    cliopts.add_time(p)
    cliopts.add_arguments(p)
    linking = p.add_argument_group("reading the bundles together")
    cliopts.add_linking(linking, default=True)
    p.add_argument(
        "--format", choices=FORMATS, default="text", help="output format (default: text)"
    )
    p.add_argument(
        "--out",
        metavar="FILE",
        help="write the assessment to FILE (UTF-8; replaced if it exists, but never an input "
        "file of the run)",
    )
    p.set_defaults(func=run)
    return p


def run(args: argparse.Namespace) -> int:
    """Run the ``assess`` subcommand; returns the exit code.

    Raises:
        InputError: For a usage error or unreadable keys (the caller prints it, exit 2).
    """
    cliopts.check_skew(args)
    if "-" in args.bundle:
        raise InputError("'-' (stdin) cannot be assessed; give a folder of bundles")
    cliopts.check_batch_options(args, "an assessment of many bundles")
    cliopts.check_paths_exist(args.bundle, "assess")
    for arg in args.bundle:
        _require_folder_or_bundle(arg)
    items = batchmod.collect(list(args.bundle), args.recursive, None, args.exclude)
    cliopts.check_outputs([("--out", args.out)], args)
    if not any(i.excluded is None for i in items):
        raise InputError(
            f"nothing to assess: no .json files found in {', '.join(args.bundle)}"
            + ("" if args.recursive else "; add --recursive to look into subfolders")
            + (" (all of them were left out with --exclude)" if items else "")
        )
    trusted = cliopts.read_trusted(args)[0]
    result = cliopts.run_batch(args, items, trusted, link=args.link_payments)
    # every file read as a bundle (or that could not be read) is an input --out must not replace
    cliopts.check_outputs([("--out", args.out)], args, result.protected(items))
    if not result.verified_rows:
        first = next((r.error for r in result.rows if r.error), None)
        if first is None:
            raise InputError(
                "nothing to assess: no evidence bundle in "
                + ", ".join(args.bundle)
                + " (every .json file there is plainly not a bundle: "
                + "; ".join(s["file"] for s in result.skipped[:5])
                + ")"
            )
        more = f" (and {len(result.rows) - 1} more)" if len(result.rows) > 1 else ""
        raise InputError(f"nothing to assess: no evidence bundle could be read: {first}{more}")
    a = assess(
        result,
        result.reports(),
        sources=list(args.bundle),
        trusted=trusted,
        options=_scope_options(args, result, trusted),
    )
    text = render(a, args.format)
    if args.out is None:
        sys.stdout.write(text)
        sys.stdout.flush()
    else:
        write_text(args.out, text)
        print(f"wrote {args.out} ({a.statement_label.upper()})", file=sys.stderr)
    return a.exit_code


def _require_folder_or_bundle(arg: str) -> None:
    """A path given to ``assess`` must be a folder, or one evidence bundle file.

    Raises:
        InputError: One line, for a missing path or a file that is not an evidence bundle.
    """
    p = Path(arg)
    if p.is_dir():
        return
    if not p.exists():
        raise InputError(f"nothing to assess: {arg} not found; check the path")
    try:
        where = f"bundle {arg}"
        value = parse_bundle_text(decode_text(read_bytes(arg, "bundle"), where), where)
        require_bundle_object(value, arg)
    except InputError as exc:
        raise InputError(
            f"cannot assess {arg}: assess takes a folder of evidence bundles (or bundle files), "
            f"and this file is not one: {exc}"
        ) from None


def _scope_options(
    args: argparse.Namespace, result: batchmod.Batch, trusted: KeyStore | None
) -> dict[str, Any]:
    """The verification options recorded in the scope (never a value from the evidence)."""
    opts = cliopts.verifier_options(args)
    return _options_record(
        recursive=args.recursive,
        require_pinned=bool(opts.get("require_pinned")),
        trusted=trusted,
        expected=opts.get("expected") or {},
        reports=result.reports(),
        linked=result.linked,
    )


def _options_record(
    *,
    recursive: bool,
    require_pinned: bool,
    trusted: KeyStore | None,
    expected: dict[str, Any],
    reports: Sequence[Report | None],
    linked: bool,
) -> dict[str, Any]:
    first = next((r for r in reports if r is not None), None)
    return {
        "recursive": recursive,
        "require_pinned": require_pinned,
        "at": first.options.get("at") if first is not None else None,
        "skew_seconds": first.options.get("skew_seconds") if first is not None else None,
        "trusted_keys": bool(trusted is not None and trusted.has_trusted()),
        "expected": sorted(expected.keys()),
        "link_payments": linked,
    }


def main(argv: list[str] | None = None) -> int:
    """``python -m ap2_evidence.assess FOLDER ...`` (the same as ``ap2-evidence assess``)."""
    from . import cli  # imported here: cli imports this module

    return cli.main(["assess", *(sys.argv[1:] if argv is None else argv)])


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
