"""Readiness assessment: the answers, the overall statement and the findings."""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ap2_evidence import assess as A
from ap2_evidence.bundle import KeyStore, load_trusted_keys
from ap2_evidence.checks import LINK_REGISTRY, REGISTRY
from ap2_evidence.demo import MERCHANT, DemoBuilder, SdElem
from helpers import NOW, ROOT, build

FX = ROOT / "tests" / "fixtures" / "upstream-sdk"
STAMP = "2026-01-01T00:00:00Z"
T0 = NOW - 3600

_DEMO_KEYS = build()["keys"]
PINNED = load_trusted_keys(json.dumps(_DEMO_KEYS))
ISSUER_ONLY = load_trusted_keys(json.dumps({"mandate_issuer": _DEMO_KEYS["mandate_issuer"]}))


def write(folder: Path, name: str, bundle: Any) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    p = folder / name
    p.write_text(bundle if isinstance(bundle, str) else json.dumps(bundle), encoding="utf-8")
    return p


def run(folder: Path, trusted: KeyStore | None = PINNED, **kw: Any) -> A.Assessment:
    return A.assess_paths([str(folder)], trusted_keys=trusted, generated_at=STAMP, **kw)


def answer(a: A.Assessment, qid: str) -> A.Answer:
    return next(x for x in a.answers if x.question.id == qid)


def drop(*members: str) -> Any:
    def post(b: dict[str, Any]) -> None:
        for m in members:
            b.pop(m)

    return post


def upstream(folder: Path, case: str, name: str) -> KeyStore:
    folder.mkdir(parents=True, exist_ok=True)
    shutil.copy(FX / case / "bundle.json", folder / name)
    return load_trusted_keys((FX / case / "trusted_keys.json").read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- mutations


def distinct(n: int, then: Callable[[DemoBuilder], None] | None = None) -> Any:
    """Make the n-th bundle of a folder its own checkout and payment.

    The demo builder signs the same contents every time, and linking identifies tokens by
    their signed contents, so two plain builds are one checkout signed twice.
    """

    def mutate(b: DemoBuilder) -> None:
        b.checkout_payload["id"] = f"checkout-{n}"
        b.payment_receipt["payment_id"] = f"pay-{n}"
        if then is not None:
            then(b)

    return mutate


def tamper_amount(b: DemoBuilder) -> None:
    b.closed_payment["payment_amount"] = {"amount": 25000, "currency": "USD"}


def unsigned_payment_receipt(bundle: dict[str, Any]) -> None:
    bundle["payment_receipt"] = {"status": "Success", "payment_id": "p1"}


def narrowed(b: DemoBuilder) -> None:
    other = {"id": "merchant_2", "name": "Second", "website": "https://second.example"}
    b.open_checkout["constraints"][1]["allowed"] = [SdElem(dict(MERCHANT)), SdElem(other)]
    b.withhold["checkout"] = lambda d: (
        len(d) == 2 and isinstance(d[1], dict) and d[1].get("id") == "merchant_2"
    )


def receipt_too_early(b: DemoBuilder) -> None:
    b.payment_receipt["iat"] = T0 - 5000


def wrong_receipt_reference(b: DemoBuilder) -> None:
    b.payment_receipt["reference"] = "A" * 43


def prose_reference(b: DemoBuilder) -> None:
    b.reference_form["payment"] = "prose"


def disclosure_swap(bundle: dict[str, Any]) -> None:
    from ap2_evidence.demo import _swap_merchant_disclosure

    bundle["checkout_mandate"] = _swap_merchant_disclosure(bundle["checkout_mandate"], None)


# --------------------------------------------------------------------------- the catalogue


def test_every_check_decides_at_least_one_question() -> None:
    used = {cid for q in A.QUESTIONS for cid in q.checks}
    # LK01 (a copy of the same payment) is never a defect: it is a 'worth knowing' finding only
    assert used == set(REGISTRY) | (set(LINK_REGISTRY) - {"LK01"})


def test_question_ids_are_unique_and_fixed_words_are_the_contract() -> None:
    assert len({q.id for q in A.QUESTIONS}) == len(A.QUESTIONS)
    assert A.ANSWERS == ("Yes", "No", "Partly", "Cannot tell", "Does not apply")
    assert list(A.STATEMENT_LABELS.values()) == [
        "Not ready",
        "Ready with gaps",
        "No defects found in this sample",
        "Nothing to assess",
    ]
    assert list(A.GROUP_LABELS.values()) == [
        "Must fix before relying on this evidence",
        "Should fix",
        "Worth knowing",
    ]


@pytest.mark.parametrize(
    ("yes", "no", "cannot", "word"),
    [
        (0, 0, 0, "Does not apply"),
        (3, 0, 0, "Yes"),
        (0, 3, 0, "No"),
        (0, 2, 1, "No"),  # none yes: never Partly
        (0, 0, 2, "Cannot tell"),
        (2, 1, 0, "Partly"),
        (2, 0, 1, "Partly"),
        (1, 1, 1, "Partly"),
    ],
)
def test_answer_word_rule(yes: int, no: int, cannot: int, word: str) -> None:
    assert A.answer_word(yes, no, cannot) == word


# --------------------------------------------------------------------------- answers


def test_complete_pinned_folder_answers(tmp_path: Path) -> None:
    for i in range(2):
        write(tmp_path / "ev", f"b{i}.json", build(distinct(i)))
    a = run(tmp_path / "ev")
    want = {
        "artifacts_kept": A.YES,
        "receipts_signed": A.YES,
        "mandates_intact": A.YES,
        "issuer_key_pinned": A.YES,
        "merchant_key_pinned": A.YES,
        "processor_key_pinned": A.YES,
        "limits_visible": A.YES,
        "within_limits": A.YES,
        "links_hold": A.YES,
        "order_consistent": A.YES,
        "single_use": A.YES,
        "cumulative_checkable": A.DOES_NOT_APPLY,
        "aud_nonce_match": A.YES,
        "expectations_met": A.DOES_NOT_APPLY,
        "payments_completed": A.YES,
        "sdk_receipt_form": A.YES,
    }
    assert {x.question.id: x.answer for x in a.answers} == want
    assert a.statement == A.NO_DEFECTS
    assert a.findings == []
    assert a.exit_code == 0


def test_artifacts_kept_partly_and_no(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    write(ev, "a_ok.json", build())
    write(ev, "b_no_payment_receipt.json", build(post=drop("payment_receipt")))
    write(ev, "c_no_receipts.json", build(post=drop("payment_receipt", "checkout_receipt")))
    a = run(ev)
    q = answer(a, "artifacts_kept")
    assert q.answer == A.PARTLY
    assert q.counts == {"yes": 1, "no": 2, "cannot_tell": 0, "does_not_apply": 0}
    assert q.deciding == ["B02"]
    assert [Path(f).name for f in q.examples["no"]] == [
        "b_no_payment_receipt.json",
        "c_no_receipts.json",
    ]
    only_missing = tmp_path / "missing"
    write(only_missing, "x.json", build(post=drop("payment_receipt")))
    assert answer(run(only_missing), "artifacts_kept").answer == A.NO
    # a missing receipt is left out of the receipt questions, not counted as cannot tell
    assert answer(run(only_missing), "processor_key_pinned").answer == A.DOES_NOT_APPLY
    assert answer(run(only_missing), "links_hold").answer == A.YES


def test_receipts_signed(tmp_path: Path) -> None:
    write(tmp_path / "no", "x.json", build(post=unsigned_payment_receipt))
    a = run(tmp_path / "no")
    assert answer(a, "receipts_signed").answer == A.NO
    assert answer(a, "receipts_signed").deciding == ["PR01"]
    # an unsigned receipt is present: the first question says yes
    assert answer(a, "artifacts_kept").answer == A.YES
    # no key at all for any role: the receipts' signatures cannot be checked
    write(tmp_path / "nokeys", "x.json", build(post=drop("keys")))
    assert answer(run(tmp_path / "nokeys", trusted=None), "receipts_signed").answer == (
        A.CANNOT_TELL
    )


def test_mandates_intact_no_for_altered_disclosure(tmp_path: Path) -> None:
    write(tmp_path / "ev", "x.json", build(post=disclosure_swap))
    q = answer(run(tmp_path / "ev"), "mandates_intact")
    assert q.answer == A.NO and q.deciding == ["CM04"]


def test_keys_pinned_per_role(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    write(ev, "x.json", build())
    from_bundle = run(ev, trusted=None)
    for qid in ("issuer_key_pinned", "merchant_key_pinned", "processor_key_pinned"):
        assert answer(from_bundle, qid).answer == A.NO
    mixed = run(ev, trusted=ISSUER_ONLY)
    assert answer(mixed, "issuer_key_pinned").answer == A.YES
    assert answer(mixed, "merchant_key_pinned").answer == A.NO
    write(tmp_path / "nokeys", "x.json", build(post=drop("keys")))
    none = run(tmp_path / "nokeys", trusted=None)
    assert answer(none, "issuer_key_pinned").answer == A.NO  # no_key
    # --require-pinned: a bundle key is not accepted (key_not_pinned), still no
    strict = run(ev, trusted=ISSUER_ONLY, require_pinned=True)
    assert answer(strict, "merchant_key_pinned").answer == A.NO
    assert strict.statement == A.NOT_READY


def test_limits_visible_no_when_disclosures_withheld(tmp_path: Path) -> None:
    write(tmp_path / "ev", "x.json", build(mutate=narrowed))
    a = run(tmp_path / "ev")
    q = answer(a, "limits_visible")
    assert q.answer == A.NO
    assert "PM31" in q.deciding


def test_limits_visible_no_for_redacted_upstream_mandate(tmp_path: Path) -> None:
    keys = upstream(tmp_path / "ev", "v_redact", "redacted.json")
    a = run(tmp_path / "ev", trusted=keys)
    assert answer(a, "limits_visible").answer == A.NO
    # CM35 none_revealed: every acceptable item is withheld, so the bundle cannot tell
    assert answer(a, "within_limits").answer == A.CANNOT_TELL


def test_within_limits_no_and_links_no_for_amount(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    write(ev, "a.json", build())
    write(ev, "b.json", build(mutate=tamper_amount))
    a = run(ev)
    assert answer(a, "within_limits").answer == A.PARTLY
    assert answer(a, "within_limits").deciding == ["PM32"]
    assert answer(a, "links_hold").deciding == ["XC01"]


def test_links_no_for_receipt_of_another_mandate(tmp_path: Path) -> None:
    write(tmp_path / "ev", "x.json", build(mutate=wrong_receipt_reference))
    q = answer(run(tmp_path / "ev"), "links_hold")
    assert q.answer == A.NO and q.deciding == ["PR04"]


def test_order_consistent_no(tmp_path: Path) -> None:
    write(tmp_path / "ev", "x.json", build(mutate=receipt_too_early))
    q = answer(run(tmp_path / "ev"), "order_consistent")
    assert q.answer == A.NO and q.deciding == ["PR06"]


def test_cumulative_checkable_no_without_history(tmp_path: Path) -> None:
    keys = upstream(tmp_path / "ev", "v_extras_usd", "budget.json")
    a = run(tmp_path / "ev", trusted=keys, link_payments=False)
    q = answer(a, "cumulative_checkable")
    assert q.answer == A.NO and q.deciding == ["PM39"]
    # read together, the folder holds no other payment: not exceeded, but not shown respected
    linked = answer(run(tmp_path / "ev", trusted=keys), "cumulative_checkable")
    assert linked.answer == A.CANNOT_TELL and linked.deciding == ["PM39", "LK04"]
    assert linked.note is not None and "lower bound" in linked.note
    assert answer(a, "within_limits").answer == A.YES  # the history gap is counted once
    f = next(f for f in a.findings if f.check_id == "PM39")
    assert f.group == A.MUST and f.reason == "history_needed"


def test_aud_nonce_answers(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    write(ev, "x.json", build())
    a = run(ev)
    q = answer(a, "aud_nonce_match")
    assert q.answer == A.YES
    assert q.note is not None and "own 'expected' member" in q.note
    write(tmp_path / "noexp", "x.json", build(post=drop("expected")))
    assert answer(run(tmp_path / "noexp"), "aud_nonce_match").answer == A.CANNOT_TELL
    wrong = run(ev, expected={"checkout": {"aud": "someone-else"}})
    assert answer(wrong, "aud_nonce_match").answer == A.NO


def test_expectations_met(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    write(ev, "x.json", build())
    assert answer(run(ev), "expectations_met").answer == A.DOES_NOT_APPLY
    ok = run(ev, expected={"merchant_id": MERCHANT["id"]})
    assert answer(ok, "expectations_met").answer == A.YES
    bad = run(ev, expected={"merchant_id": "merchant_999"})
    assert answer(bad, "expectations_met").answer == A.NO


def test_payments_completed_no_for_disagreeing_receipts(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    keys = upstream(ev, "card", "a_ok.json")
    upstream(ev, "tamper/K7_error_receipt", "b_error.json")
    a = run(ev, trusted=keys)
    q = answer(a, "payments_completed")
    assert q.answer == A.PARTLY
    assert [Path(f).name for f in q.examples["no"]] == ["b_error.json"]
    f = next(f for f in a.findings if f.kind == A.KIND_OUTCOME)
    assert f.group == A.WORTH and f.key == "OUTCOME:conflicting:payment_declined"
    # both are VERIFIED and pinned, but read together the two receipts give one payment id with
    # different outcomes: the receipts contradict each other, so at best 'Ready with gaps'
    assert a.statement == A.READY_WITH_GAPS
    assert next(f for f in a.findings if f.reason == "receipt_outcome_differs").group == A.SHOULD
    assert a.exit_code == 0
    # read together, the declined receipt is a second presentation of the same authorisation
    lk = next(f for f in a.findings if f.check_id == "LK02")
    assert (
        lk.group == A.WORTH and lk.scope == "set" and lk.reason == "closed_mandate_presented_again"
    )
    # receipts of a bundle that is not VERIFIED are not read for this question
    upstream(ev, "tamper/K1_amount_over_cap", "c_failed.json")
    q = answer(run(ev, trusted=keys, link_payments=False), "payments_completed")
    assert q.counts == {"yes": 1, "no": 1, "cannot_tell": 0, "does_not_apply": 1}
    # read together the same: the tampered copy's receipt carries the payment id of a_ok, so
    # it is the same payment and changes no verdict
    assert answer(run(ev, trusted=keys), "payments_completed").counts == q.counts


def test_sdk_receipt_form(tmp_path: Path) -> None:
    write(tmp_path / "ev", "x.json", build(mutate=prose_reference))
    a = run(tmp_path / "ev")
    q = answer(a, "sdk_receipt_form")
    assert q.answer == A.NO and q.deciding == ["PR04"]
    assert a.statement == A.NO_DEFECTS  # an accepted form is information, not a defect


def test_cannot_tell_for_consequences(tmp_path: Path) -> None:
    write(tmp_path / "ev", "x.json", build(post=disclosure_swap))
    a = run(tmp_path / "ev")
    # CM09 and PM31 fail only because CM04 shows altered data: cannot tell, not no
    assert answer(a, "links_hold").answer == A.CANNOT_TELL
    assert answer(a, "within_limits").answer == A.CANNOT_TELL


# --------------------------------------------------------------------------- overall statement


def test_statement_nothing_to_assess_for_empty_folder(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    a = run(tmp_path / "empty")
    assert a.statement == A.NOTHING
    assert a.files == 0 and a.exit_code == 2
    assert all(x.answer == A.DOES_NOT_APPLY for x in a.answers)
    assert "no evidence bundle was found" in a.statement_text


def test_statement_nothing_to_assess_when_nothing_readable(tmp_path: Path) -> None:
    write(tmp_path / "ev", "broken.json", '{"bundle_version": "ap2-evidence/1", "x')
    a = run(tmp_path / "ev")
    assert a.statement == A.NOTHING and a.exit_code == 2
    assert a.unreadable == 1
    assert a.lines[0].verdict == "ERROR" and a.lines[0].error


def test_statement_boundaries(tmp_path: Path) -> None:
    good = tmp_path / "good"
    for i in range(3):
        write(good, f"b{i}.json", build(distinct(i)))
    a = run(good)
    assert (a.statement, a.exit_code) == (A.NO_DEFECTS, 0)

    # the same evidence with the keys only inside the bundles: still VERIFIED, but weaker
    gaps = run(good, trusted=None)
    assert (gaps.statement, gaps.exit_code) == (A.READY_WITH_GAPS, 0)
    assert gaps.statement_text.startswith(
        "Ready with gaps: the evidence of all 3 files, 3 distinct payments held"
    )
    assert [f.group for f in gaps.findings] == [A.SHOULD] * 3
    assert all(f.kind == A.KIND_KEY_TRUST for f in gaps.findings)

    incomplete = tmp_path / "incomplete"
    shutil.copytree(good, incomplete)
    write(incomplete, "b3.json", build(distinct(3), post=drop("payment_receipt")))
    a = run(incomplete)
    assert (a.statement, a.exit_code, a.not_defended) == (A.NOT_READY, 3, 1)
    assert a.statement_text == (
        "Not ready: 1 of 4 files, holding 1 of 4 distinct payments, could not be defended "
        "with the evidence as stored."
    )

    failed = tmp_path / "failed"
    shutil.copytree(incomplete, failed)
    write(failed, "b4.json", build(mutate=distinct(4, tamper_amount)))
    a = run(failed)
    assert (a.statement, a.exit_code, a.not_defended) == (A.NOT_READY, 1, 2)

    unreadable = tmp_path / "unreadable"
    shutil.copytree(good, unreadable)
    write(unreadable, "zz.json", "not json")
    a = run(unreadable)
    assert (a.statement, a.exit_code, a.not_defended) == (A.NOT_READY, 2, 1)
    assert a.lines[-1].verdict == "ERROR"


def test_non_bundle_json_is_skipped_not_counted(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    write(ev, "a.json", build())
    write(ev, "package.json", {"name": "x"})
    a = run(ev)
    assert a.files == 1 and len(a.skipped) == 1
    assert a.statement == A.NO_DEFECTS


# --------------------------------------------------------------------------- findings


def test_consequences_are_not_counted_as_findings(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    write(ev, "a.json", build(distinct(0), post=disclosure_swap))
    write(ev, "b.json", build(distinct(1), post=disclosure_swap))
    a = run(ev)
    assert [f.key for f in a.findings] == ["CM04:unreferenced_disclosure"]
    f = a.findings[0]
    assert f.count == 2
    assert f.consequences == 6  # CM09, CM34 and PM31 in each bundle
    assert f.group == A.MUST and f.kind == A.KIND_FAIL
    assert "does not match what was signed" in f.in_a_dispute
    assert "Whoever" not in f.in_a_dispute  # what was observed, not who is to blame
    assert [b.root_checks for b in a.lines] == [["CM04"], ["CM04"]]


def test_missing_receipt_is_one_finding_not_seven(tmp_path: Path) -> None:
    write(tmp_path / "ev", "x.json", build(post=drop("payment_receipt", "checkout_receipt")))
    a = run(tmp_path / "ev")
    assert sorted(f.key for f in a.findings) == [
        "B02:missing_artifact:checkout_receipt",
        "B02:missing_artifact:payment_receipt",
    ]
    f = next(f for f in a.findings if f.key.endswith("payment_receipt"))
    assert f.title == "The Payment Receipt is not kept"
    assert f.next_step == "Ask the payment processor for the Payment Receipt."
    assert f.change == "Store the Payment Receipt with every transaction, as the payment " + (
        "processor returns it."
    )


def test_unsigned_receipt_is_one_finding(tmp_path: Path) -> None:
    write(tmp_path / "ev", "x.json", build(post=unsigned_payment_receipt))
    a = run(tmp_path / "ev")
    assert [f.key for f in a.findings] == ["PR01:unsigned_receipt"]
    assert a.findings[0].who == "the payment processor and the party storing evidence"


def test_findings_ranked_by_count_and_reuse_report_texts(tmp_path: Path) -> None:
    from ap2_evidence.checks import reason_text

    ev = tmp_path / "ev"
    write(ev, "a.json", build(mutate=distinct(0, tamper_amount)))
    write(ev, "b.json", build(distinct(1), post=drop("payment_receipt")))
    write(ev, "c.json", build(distinct(2), post=drop("payment_receipt")))
    a = run(ev)
    assert [f.id for f in a.findings] == ["F1", "F2", "F3"]
    assert a.findings[0].key == "B02:missing_artifact:payment_receipt"
    assert a.findings[0].count == 2
    pm32 = next(f for f in a.findings if f.check_id == "PM32")
    rt = reason_text("PM32", "amount_above_max")
    assert rt is not None
    assert pm32.what_is_wrong == rt.plain and pm32.next_step == rt.action
    assert pm32.who == "the agent provider"
    # every finding is traceable from the fix list
    listed = [f.id for _g, items in a.fix_list() for f in items]
    assert sorted(listed) == sorted(f.id for f in a.findings)
    shown = [i for _g, items in a.fix_items() for item in items for i in item.ids]
    assert sorted(shown) == sorted(listed)
    # a document that was not kept is worked on before a limit the agent exceeded
    must = [item.ids for g, items in a.fix_items() if g == A.MUST for item in items]
    assert must[0] == [a.findings[0].id] and a.findings[0].key.startswith("B02:")


def test_key_findings_merge_both_mandates(tmp_path: Path) -> None:
    write(tmp_path / "ev", "x.json", build(post=drop("keys")))
    a = run(tmp_path / "ev", trusted=None)
    issuer = next(f for f in a.findings if f.key == "KEY:no_key:mandate_issuer")
    assert issuer.check_ids == ["CM03", "PM03"]
    assert issuer.group == A.MUST
    assert "--issuer-key" in issuer.next_step


def test_report_rows_must_match(tmp_path: Path) -> None:
    from ap2_evidence.batch import Batch, Row

    with pytest.raises(ValueError):
        A.assess(Batch([Row("x", "VERIFIED")], []), [])
    with pytest.raises(ValueError):
        A.assess(Batch([Row("x", "ERROR", error="e")], []), [object()])  # type: ignore[list-item]
