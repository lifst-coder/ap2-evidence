"""Third review of the checks across bundles: one definition of a payment, and no silent PASS.

Each test is a scenario of the adversarial or the first-time-user review: a payment id given
to two different payments (N3), one payment's receipt in the schema and the prose form (N2),
a token whose identity cannot be computed (N1), a receipt signed with a key from inside a
bundle (N5), a declined and a successful receipt with one payment id, and the counts of the
assessment and the batch summary (U3).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from ap2_evidence import assess as A
from ap2_evidence import ledger
from ap2_evidence.bundle import load_trusted_keys
from ap2_evidence.cli import main
from ap2_evidence.demo import DemoBuilder
from ap2_evidence.jose import parse_compact, public_jwk, sign_es256
from helpers import KEYS, NOW, trusted_for
from test_ledger import Mint, detail, link, lk

STAMP = "2026-01-01T00:00:00Z"


def _prose(b: DemoBuilder) -> DemoBuilder:
    """The receipt in the AP2 prose form: ``result`` and no payment id."""
    for k in ("status", "payment_id", "psp_confirmation_id", "network_confirmation_id"):
        b.payment_receipt.pop(k, None)
    b.payment_receipt["result"] = "success"
    return b


def _keys() -> dict[str, Any]:
    return trusted_for(DemoBuilder(keys=KEYS, now=NOW, seed=1))


def _folder(tmp_path: Path, bundles: dict[str, dict[str, Any]]) -> Path:
    ev = tmp_path / "ev"
    ev.mkdir(exist_ok=True)
    for name, b in bundles.items():
        (ev / name).write_text(json.dumps(b, indent=1), encoding="utf-8")
    return ev


def _assess(folder: Path, keys: dict[str, Any] | None = None, **kw: Any) -> A.Assessment:
    trusted = load_trusted_keys(json.dumps(keys or _keys()))
    return A.assess_paths([str(folder)], trusted_keys=trusted, generated_at=STAMP, **kw)


def _answer(a: A.Assessment, qid: str) -> A.Answer:
    return next(x for x in a.answers if x.question.id == qid)


def _group(r: Any) -> str:
    return str(r.linked["payment_group"])


# --------------------------------------------------------------------------- N2


def test_one_payment_with_a_schema_and_a_prose_receipt_is_counted_once() -> None:
    """r4d_resign: the processor's receipt re-issued in the prose form, same closed mandate."""
    m = Mint()
    p1 = m.payment(1, 15000, 100)
    p2 = m.payment(2, 10000, 300)
    rj = parse_compact(p1["payment_receipt"])
    pl = {
        k: v
        for k, v in rj.payload.items()
        if k not in ("status", "payment_id", "psp_confirmation_id", "network_confirmation_id")
    }
    pl["result"] = "success"
    prose = copy.deepcopy(p1)
    prose["payment_receipt"] = sign_es256(rj.header, pl, KEYS.processor)
    r = link({"p1.json": p1, "p1-prose.json": prose, "p2.json": p2})
    # 150 + 100 under a budget of 300: not exceeded (before the fix: 150 + 150 + 100, FAIL)
    assert lk(r["p2.json"], "LK04") == ("PASS", None)
    assert _group(r["p1.json"]) == _group(r["p1-prose.json"]) != _group(r["p2.json"])
    assert lk(r["p1-prose.json"], "LK01") == ("WARN", "same_payment_partial")
    assert lk(r["p1.json"], "LK02") == ("WARN", "closed_mandate_presented_again")


def test_two_closed_mandates_for_one_checkout_with_a_prose_receipt_only_warn() -> None:
    """r4_mixed_forms: a receipt without a payment id can only warn (docs/linking-payments.md)."""
    m = Mint()
    schema = m.payment(1, 15000, 100)
    prose = _prose(m.builder(1, 15000, 100)).build().bundle
    later = m.payment(2, 10000, 300)
    r = link({"p1-schema.json": schema, "p1-prose.json": prose, "p2.json": later})
    for name in ("p1-schema.json", "p1-prose.json"):
        assert lk(r[name], "LK03") == ("WARN", "checkout_payment_repeated"), detail(r[name], "LK03")
        assert "prose form" in detail(r[name], "LK03")
    assert _group(r["p1-schema.json"]) == _group(r["p1-prose.json"])
    # counted once (150 + 100) the budget holds, counted twice (400) it does not: not a PASS
    assert lk(r["p2.json"], "LK04") == ("WARN", "count_uncertain")
    text = detail(r["p2.json"], "LK04")
    assert "Cannot tell how many payments" in text and "exceed the limit" in text


def test_two_prose_receipts_on_two_closed_mandates_for_one_checkout_warn() -> None:
    m = Mint(constraints=())
    a = _prose(m.builder(1, 10000, 100)).build().bundle
    b = _prose(m.builder(1, 10000, 300))
    b.closed_payment_kb["nonce"] = "other"
    b.expected["payment"]["nonce"] = "other"
    r = link({"a.json": a, "b.json": b.build().bundle})
    assert lk(r["a.json"], "LK03") == ("WARN", "checkout_payment_repeated")
    assert lk(r["b.json"], "LK03") == ("WARN", "checkout_payment_repeated")


# --------------------------------------------------------------------------- N3


def test_one_payment_id_for_two_different_payments_is_never_a_silent_pass() -> None:
    """r3_ledger case 1: 200 and 180 under a 300 budget, the receipts share a payment id."""
    m = Mint()
    a = m.builder(1, 20000, 100)
    b = m.builder(2, 18000, 200)
    b.payment_receipt["payment_id"] = a.payment_receipt["payment_id"]
    r = link({"a.json": a.build().bundle, "b.json": b.build().bundle})
    for name in ("a.json", "b.json"):
        assert lk(r[name], "LK01") == ("WARN", "payment_id_reused")
        assert lk(r[name], "LK04") == ("WARN", "count_uncertain")
        assert "different checkout or amount" in detail(r[name], "LK01")
    assert "exceed the limit" in detail(r["b.json"], "LK04")


def test_a_retry_with_the_same_payment_id_is_one_payment() -> None:
    """Same checkout, same amount, a new closed mandate, the same payment id: one payment."""
    m = Mint(constraints=())
    first = m.builder(1, 10000, 100)
    retry = m.builder(1, 10000, 300)
    retry.closed_payment_kb["nonce"] = "retry"
    retry.expected["payment"]["nonce"] = "retry"
    r = link({"first.json": first.build().bundle, "retry.json": retry.build().bundle})
    assert _group(r["first.json"]) == _group(r["retry.json"])
    assert lk(r["retry.json"], "LK01") == ("WARN", "same_payment_partial")
    assert "retry" not in (lk(r["retry.json"], "LK01")[1] or "")
    assert lk(r["retry.json"], "LK03") == ("WARN", "checkout_payment_repeated")
    assert "Same payment as this bundle: first.json" in detail(r["retry.json"], "LK03")


def test_assessment_of_a_reused_payment_id(tmp_path: Path) -> None:
    m = Mint()
    a = m.builder(1, 20000, 100)
    b = m.builder(2, 18000, 200)
    b.payment_receipt["payment_id"] = a.payment_receipt["payment_id"]
    ev = _folder(tmp_path, {"a.json": a.build().bundle, "b.json": b.build().bundle})
    got = _assess(ev)
    f = next(f for f in got.findings if f.reason == "payment_id_reused")
    assert f.group == A.SHOULD and f.count == 2
    assert next(f for f in got.findings if f.reason == "count_uncertain").group == A.SHOULD
    assert _answer(got, "single_use").answer == A.CANNOT_TELL


# --------------------------------------------------------------------------- declined


def _declined_twin(same_closed: bool) -> dict[str, dict[str, Any]]:
    m = Mint(constraints=())
    ok = m.builder(3, 10000, 100)
    bad = m.builder(3, 10000, 100 if same_closed else 300)
    if not same_closed:
        bad.closed_payment_kb["nonce"] = "second-attempt"
        bad.expected["payment"]["nonce"] = "second-attempt"
    bad.payment_receipt.update(status="Error", error="card_declined", error_description="no")
    bad.payment_receipt.pop("psp_confirmation_id", None)
    bad.payment_receipt.pop("network_confirmation_id", None)
    bad.checkout_receipt.update(status="Error", error="payment_failed", error_description="no")
    return {"ok.json": ok.build().bundle, "declined.json": bad.build().bundle}


@pytest.mark.parametrize("same_closed", [True, False])
def test_a_declined_receipt_is_not_a_copy_of_the_successful_payment(same_closed: bool) -> None:
    r = link(_declined_twin(same_closed))
    assert r["declined.json"].outcome == "declined"
    for name in ("ok.json", "declined.json"):
        assert lk(r[name], "LK01") == ("WARN", "receipt_outcome_differs"), detail(r[name], "LK01")
        assert "not copies of one payment" in detail(r[name], "LK01")
    assert _group(r["ok.json"]) != _group(r["declined.json"])
    rel = {x["file"]: x["relations"] for x in r["ok.json"].linked["related"]}
    assert ledger.REL_OTHER_OUTCOME in rel["declined.json"]
    assert ledger.REL_SAME_PAYMENT not in rel["declined.json"]
    assert r["declined.json"].linked["payment"] is None


def test_assessment_does_not_call_a_declined_receipt_a_copy(tmp_path: Path) -> None:
    got = _assess(_folder(tmp_path, _declined_twin(True)))
    assert got.payments == 2
    assert not any(f.reason == "copies" for f in got.findings)
    f = next(f for f in got.findings if f.reason == "receipt_outcome_differs")
    assert f.group == A.SHOULD and sorted(f.bundles) == sorted(
        str(tmp_path / "ev" / n) for n in ("declined.json", "ok.json")
    )


# --------------------------------------------------------------------------- N1 (b)


def _unreadable(monkeypatch: pytest.MonkeyPatch, chain: str) -> None:
    real = ledger.segment_ids

    def fake(c: Any) -> tuple[str | None, str | None]:
        if c == chain:
            return None, None  # as when signed_content_id raises on this chain
        return real(c)

    monkeypatch.setattr(ledger, "segment_ids", fake)


def test_a_bundle_whose_identity_cannot_be_computed_is_visible(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    m = Mint(constraints=())
    p1 = m.payment(7, 10000, 100)
    b2 = m.builder(7, 10000, 300)
    b2.payment_receipt["payment_id"] = "pay-second"
    p2 = b2.build().bundle
    _unreadable(monkeypatch, p2["payment_mandate"])
    r = link({"p1.json": p1, "p2.json": p2})
    assert lk(r["p2.json"], "LK01") == ("WARN", "identity_unreadable")
    for cid in ("LK02", "LK03", "LK04"):
        assert lk(r["p2.json"], cid) == ("SKIP", "identity_unreadable")
    # the other bundle's PASS names the file it could not be compared with
    assert lk(r["p1.json"], "LK03") == ("PASS", None)
    assert "Not compared" in detail(r["p1.json"], "LK03") and "p2.json" in detail(
        r["p1.json"], "LK03"
    )
    assert r["p1.json"].linked["not_compared"] == ["p2.json"]


def test_assessment_cannot_tell_for_an_unidentified_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """r5c_inf_lk03 at the ledger level: no 'No defects found', single use cannot tell."""
    m = Mint(constraints=())
    p1 = m.payment(7, 10000, 100)
    b2 = m.builder(7, 10000, 300)
    b2.payment_receipt["payment_id"] = "pay-second"
    p2 = b2.build().bundle
    _unreadable(monkeypatch, p2["payment_mandate"])
    got = _assess(_folder(tmp_path, {"p1.json": p1, "p2.json": p2}))
    assert got.statement != A.NO_DEFECTS
    q = _answer(got, "single_use")
    assert q.answer == A.CANNOT_TELL and q.counts["yes"] == 0
    f = next(f for f in got.findings if f.reason == "identity_unreadable")
    assert f.group == A.SHOULD
    # R3-2: the statement leads with the file that could not be compared, never reassurance
    assert got.statement == A.READY_WITH_GAPS
    first = got.statement_text.split(". ")[0]
    assert "could not be compared" in first and "p2.json" in first


def test_infinite_numbers_make_the_token_unreadable_not_unidentified(tmp_path: Path) -> None:
    """r5c_inf_lk03 end to end: a claim 1e400 makes the bundle FAILED alone (PM01)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    import ap2_evidence.demo as demo
    from ap2_evidence.jose import b64url_encode

    def sign_inf(header: Any, payload: Any, key: Any) -> str:
        def seg(v: Any) -> str:
            return b64url_encode(json.dumps(v).replace("Infinity", "1e400").encode())

        si = f"{seg(dict(header))}.{seg(payload)}"
        r, s = decode_dss_signature(key.sign(si.encode(), ec.ECDSA(hashes.SHA256())))
        return si + "." + b64url_encode(r.to_bytes(32, "big") + s.to_bytes(32, "big"))

    real = demo.sign_es256
    demo.sign_es256 = sign_inf
    try:
        m = Mint(constraints=())
        b1 = m.builder(7, 10000, 100)
        b2 = m.builder(7, 10000, 300)
        b2.payment_receipt["payment_id"] = "pay-second"
        b1.closed_payment_kb["x"] = float("inf")
        b2.closed_payment_kb["x"] = float("inf")
        bundles = {"p1.json": b1.build().bundle, "p2.json": b2.build().bundle}
    finally:
        demo.sign_es256 = real
    r = link(bundles)
    for name in ("p1.json", "p2.json"):
        assert r[name].verdict == "FAILED"
        assert r[name].check("PM01").reason == "parse_error"
    got = _assess(_folder(tmp_path, bundles))
    assert got.statement == A.NOT_READY


# --------------------------------------------------------------------------- N5


def test_a_receipt_with_a_bundle_key_claiming_a_payment_id_is_not_trusted(tmp_path: Path) -> None:
    """r7_forged_pid: the processor key is not pinned; a rogue receipt claims p1's payment id."""
    from cryptography.hazmat.primitives.asymmetric import ec

    m = Mint(constraints=())
    cache: dict[str, str] = {}
    real = __import__("ap2_evidence.demo", fromlist=["sign_es256"]).sign_es256
    import ap2_evidence.demo as demo

    def reuse(h: Any, p: Any, k: Any) -> str:
        if isinstance(p, dict) and "line_items" in p:
            key = json.dumps(p, sort_keys=True)
            cache.setdefault(key, real(h, p, k))
            return cache[key]
        return str(real(h, p, k))

    demo.sign_es256 = reuse
    try:
        p1 = m.payment(4, 10000, 100)
        b2 = m.builder(4, 10000, 300)
        b2.payment_receipt["payment_id"] = "pay-second"
        p2 = b2.build().bundle
    finally:
        demo.sign_es256 = real
    rogue = ec.generate_private_key(ec.SECP256R1())
    r = parse_compact(p2["payment_receipt"])
    pl = dict(r.payload, payment_id=parse_compact(p1["payment_receipt"]).payload["payment_id"])
    p2["payment_receipt"] = sign_es256(r.header, pl, rogue)
    p2["keys"]["payment_processor"] = [public_jwk(rogue, r.header.get("kid"))]
    keys = _keys()
    keys.pop("payment_processor")
    store = load_trusted_keys(json.dumps(keys))
    rep = link({"p1.json": p1, "p2.json": p2}, trusted_keys=store)
    assert lk(rep["p2.json"], "LK03") == ("WARN", "checkout_payment_repeated")
    assert "keys supplied inside the bundles" in detail(rep["p2.json"], "LK03")
    got = _assess(_folder(tmp_path, {"p1.json": p1, "p2.json": p2}), keys=keys)
    assert got.statement != A.NO_DEFECTS
    assert _answer(got, "single_use").answer == A.CANNOT_TELL
    f = next(f for f in got.findings if f.check_id == "LK03")
    assert f.group == A.SHOULD and "keys supplied inside the bundles" in f.what_is_wrong


# --------------------------------------------------------------------------- U3


def _link1() -> dict[str, dict[str, Any]]:
    """The first-time user's folder: A, a byte copy, A signed again, B for the same checkout."""

    def mk(seed: int, pay_id: str | None = None, nonce: str | None = None) -> dict[str, Any]:
        b = DemoBuilder(keys=KEYS, now=NOW, seed=seed)
        if pay_id:
            b.payment_receipt["payment_id"] = pay_id
        if nonce:
            b.closed_payment_kb["nonce"] = nonce
            b.expected["payment"]["nonce"] = nonce
        return b.build().bundle

    a = mk(1)
    a2 = mk(1)
    a2["note"] = "stored by the archive job"
    return {
        "01_payment_a.json": a,
        "02_payment_a_copy.json": copy.deepcopy(a),
        "03_payment_a_resigned.json": a2,
        "04_payment_b_same_checkout.json": mk(1, "pay-demo-0002", "demo-payment-nonce-OTHER"),
    }


def test_counts_agree_in_the_first_time_users_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundles = _link1()
    r = link(bundles)
    groups = {n: _group(rep) for n, rep in r.items()}
    assert len(set(groups.values())) == 2
    assert groups["01_payment_a.json"] == groups["03_payment_a_resigned.json"]
    assert lk(r["03_payment_a_resigned.json"], "LK01") == ("WARN", "same_payment_partial")
    text = detail(r["01_payment_a.json"], "LK03")
    assert "2 different payments" in text
    assert "Same payment as this bundle: 02_payment_a_copy.json, 03_payment_a_resigned.json" in text
    assert "A different payment for the same checkout: 04_payment_b_same_checkout.json" in text
    ev = _folder(tmp_path, bundles)
    got = _assess(ev)
    assert got.payments == 2
    assert "4 of 4 files, holding 2 of 2 distinct payments" in got.statement_text
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps(_keys()), encoding="utf-8")
    capsys.readouterr()
    code = main(["verify", str(ev), "--link-payments", "--trusted-keys", str(keys)])
    out = capsys.readouterr().out
    assert code == 1
    assert "4 bundle file(s) hold 2 distinct payment(s)" in out
    code = main(
        ["verify", str(ev), "--link-payments", "--trusted-keys", str(keys), "--format", "json"]
    )
    summary = json.loads(capsys.readouterr().out)
    assert summary["linking"]["files"] == 4 and summary["linking"]["payments"] == 2
    assert len({row["link"]["payment_group"] for row in summary["bundles"]}) == 2


def test_assessment_counts_come_from_the_ledger(tmp_path: Path) -> None:
    """Every headline count of the assessment is the number of payment groups of the ledger."""
    bundles = _link1()
    got = _assess(_folder(tmp_path, bundles))
    r = link(bundles)
    assert got.payments == len({_group(rep) for rep in r.values()})


# --------------------------------------------------------------------------- U4, U5


def test_a_byte_copy_says_what_to_do_and_who(tmp_path: Path) -> None:
    b = Mint(constraints=()).payment(1, 10000, 100)
    r = link({"a.json": b, "b.json": copy.deepcopy(b)})
    from ap2_evidence.report import action_text

    c = next(c for c in r["a.json"].link_checks if c.id == "LK01")
    step = action_text(c, r["a.json"])
    assert "Keep one complete copy" in step
    assert "list of all checks" not in step and "agent provider" not in step


def test_one_by_one_headline_says_payments_were_not_compared(tmp_path: Path) -> None:
    ev = _folder(tmp_path, {"a.json": Mint(constraints=()).payment(1, 10000, 100)})
    got = _assess(ev, link_payments=False)
    assert got.statement == A.NO_DEFECTS
    assert "read one by one (--no-link-payments)" in got.statement_text
    assert "payments were not compared" in got.statement_text


def test_a_fix_only_another_party_can_make_says_so(tmp_path: Path) -> None:
    m = Mint()
    ev = _folder(tmp_path, {"1.json": m.payment(1, 20000, 100), "2.json": m.payment(2, 15000, 400)})
    got = _assess(ev)
    f = next(f for f in got.findings if f.check_id == "LK04" and f.reason == "budget_exceeded")
    text = " ".join(A.fix_parts(f))
    assert "Nothing can be changed on your side" in text and "agent provider" in text


# --------------------------------------------------------------------------- R3-1


def _prose_twice() -> dict[str, dict[str, Any]]:
    """s6_prose_twice: two closed mandates for one checkout, two success receipts, no ids."""
    m = Mint(constraints=())
    c1 = _prose(m.builder(17, 15000, 100)).build().bundle
    b = _prose(m.builder(17, 15000, 300))
    b.closed_payment_kb["nonce"] = "second"
    b.expected["payment"]["nonce"] = "second"
    return {"c1.json": c1, "c2.json": b.build().bundle}


def test_an_uncertain_count_is_a_range_not_a_fact(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundles = _prose_twice()
    r = link(bundles)
    for name in bundles:
        assert r[name].verdict == "VERIFIED"  # a WARN changes no verdict
        assert lk(r[name], "LK03") == ("WARN", "checkout_payment_repeated")
        assert "1 or 2 distinct payments" in detail(r[name], "LK03")
        assert r[name].linked["count_uncertain"] == "receipts_without_id"
        assert "not shown to be one payment" in detail(r[name], "LK01")
    ev = _folder(tmp_path, bundles)
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps(_keys()), encoding="utf-8")
    capsys.readouterr()
    assert main(["verify", str(ev), "--link-payments", "--trusted-keys", str(keys)]) == 0
    out = capsys.readouterr().out
    assert "2 bundle file(s) hold 1 or 2 distinct payment(s): receipts without a payment id" in out
    assert "not shown to be paid once" in out
    main(["verify", str(ev), "--link-payments", "--trusted-keys", str(keys), "--format", "json"])
    linking = json.loads(capsys.readouterr().out)["linking"]
    assert linking["payments"] == 1 and linking["payments_max"] == 2
    assert linking["uncertain"] == ["receipts_without_id"]
    got = _assess(ev)
    assert got.statement == A.READY_WITH_GAPS  # never "No defects found"
    assert "1 or 2 distinct payments" in got.statement_text
    assert got.to_dict()["overall"]["payments_max"] == 2
    f = next(f for f in got.findings if f.check_id == "LK03")
    assert f.group == A.SHOULD and "not shown to be one payment" in f.what_is_wrong
    assert not any(f.reason == "copies" for f in got.findings)
    assert _answer(got, "single_use").answer == A.CANNOT_TELL


def test_a_certain_count_has_no_range(tmp_path: Path) -> None:
    """A byte copy and the same payment presented again stay certain and 'Worth knowing'."""
    b = Mint(constraints=()).payment(1, 10000, 100)
    got = _assess(_folder(tmp_path, {"a.json": b, "b.json": copy.deepcopy(b)}))
    assert got.statement == A.NO_DEFECTS
    assert got.statement_text == "No defects found in this sample (2 files, 1 distinct payment)."
    assert got.to_dict()["overall"]["payments_max"] == 1
    assert next(f for f in got.findings if f.reason == "copies").group == A.WORTH
