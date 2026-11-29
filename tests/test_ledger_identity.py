"""Identities across bundles do not depend on signatures (docs/linking-payments.md, "Identity").

ECDSA signatures are malleable: anyone can turn (r, s) into (r, n - s), and a signer who signs
the same payload twice gets another signature each time. These tests make every such second
serialisation of a token and check that linking treats it as the same thing: a copy is never
a second payment, and splitting a group with one does not hide a reuse or a budget overrun.
"""

from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

import pytest

import ap2_evidence.demo as demo
from ap2_evidence import ledger
from ap2_evidence.bundle import load_trusted_keys
from ap2_evidence.jose import b64url_decode, b64url_encode, parse_compact, sign_es256
from ap2_evidence.verify import verify_bundle
from helpers import KEYS, NOW, trusted_for
from test_ledger import BUDGET, Mint, _Shared, declined, detail, link, lk

N_P256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def high_s(token: str) -> str:
    """The same compact JWS with its ECDSA s replaced by n - s; it still verifies."""
    h, p, s = token.split(".")
    raw = b64url_decode(s)
    r, sv = raw[:32], int.from_bytes(raw[32:], "big")
    return f"{h}.{p}.{b64url_encode(r + (N_P256 - sv).to_bytes(32, 'big'))}"


def resign(token: str, key: Any, header: dict[str, Any] | None = None) -> str:
    """The same payload signed again (a new random signature), optionally with another header."""
    jws = parse_compact(token)
    return sign_es256(header if header is not None else jws.header, jws.payload, key)


def pinned() -> dict[str, Any]:
    keys = load_trusted_keys(json.dumps(trusted_for(demo.DemoBuilder(keys=KEYS, now=NOW))))
    return {"trusted_keys": keys, "require_pinned": True}


def prose(b: demo.DemoBuilder) -> dict[str, Any]:
    """A payment whose receipt is in the prose form (result: success, no payment_id)."""
    for k in ("status", "payment_id", "psp_confirmation_id", "network_confirmation_id"):
        b.payment_receipt.pop(k, None)
    b.payment_receipt["result"] = "success"
    return b.build().bundle


# --------------------------------------------------------------------------- H1, L1: receipts


@pytest.mark.parametrize("form", ["prose", "schema"])
def test_high_s_receipt_copy_is_the_same_payment(form: str) -> None:
    """H1 and L1: a key-less second serialisation of the receipt frames nobody."""
    b = Mint(constraints=()).builder(1, 10000, 100)
    honest = prose(b) if form == "prose" else b.build().bundle
    twin = copy.deepcopy(honest)
    twin["payment_receipt"] = high_s(honest["payment_receipt"])
    assert twin["payment_receipt"] != honest["payment_receipt"]
    r = link({"honest.json": honest, "copy.json": twin}, **pinned())
    for name in r:
        assert r[name].linked["verdict_alone"] == "VERIFIED"  # type: ignore[index]
        assert r[name].verdict == "VERIFIED"
        assert lk(r[name], "LK01") == ("WARN", "duplicate_evidence")
        assert lk(r[name], "LK02")[0] == "PASS"
        assert lk(r[name], "LK03")[0] == "PASS"


@pytest.mark.parametrize("variant", ["resigned", "other_header", "high_s"])
def test_reissued_receipt_with_the_same_contents_is_a_copy(variant: str) -> None:
    b = Mint(constraints=()).builder(1, 10000, 100)
    honest = prose(b)
    rec = honest["payment_receipt"]
    hdr = dict(reversed(list(parse_compact(rec).header.items())), x5u="https://p.example/k")
    again = {
        "resigned": lambda: resign(rec, KEYS.processor),
        "other_header": lambda: resign(rec, KEYS.processor, hdr),
        "high_s": lambda: high_s(rec),
    }[variant]()
    twin = dict(honest, payment_receipt=again)
    r = link({"a.json": honest, "b.json": twin}, **pinned())
    assert lk(r["a.json"], "LK02")[0] == "PASS"
    assert lk(r["a.json"], "LK01")[0] == "WARN"
    assert r["a.json"].verdict == r["b.json"].verdict == "VERIFIED"


def test_budget_is_not_double_counted_through_a_high_s_copy() -> None:
    """H1 in a budget folder: 100 + 150 of 300, plus a high-S copy of the first payment."""
    m = Mint()
    p1 = prose(m.builder(1, 10000, 100))
    p2 = prose(m.builder(2, 15000, 200))
    p1c = dict(p1, payment_receipt=high_s(p1["payment_receipt"]))
    r = link({"p1.json": p1, "p2.json": p2, "p1-copy.json": p1c}, **pinned())
    for name in r:
        assert r[name].verdict == "INCOMPLETE", name
        assert lk(r[name], "LK02")[0] in ("PASS", "SKIP")
    assert lk(r["p2.json"], "LK04")[0] == "PASS"
    assert "count: 1 (" in detail(r["p2.json"], "LK04")


def test_prose_receipts_with_other_contents_warn_never_fail() -> None:
    """Without a payment_id a second receipt cannot be told from one issued again."""
    b = Mint(constraints=()).builder(1, 10000, 100)
    honest = prose(b)
    p = parse_compact(honest["payment_receipt"])
    payload = dict(p.payload, iat=p.payload["iat"] + 60)
    again = dict(honest, payment_receipt=sign_es256(p.header, payload, KEYS.processor))
    r = link({"a.json": honest, "b.json": again}, **pinned())
    for name in r:
        assert lk(r[name], "LK02") == ("WARN", "closed_mandate_presented_again")
        assert "cannot be told apart" in detail(r[name], "LK02")
        assert r[name].verdict == "VERIFIED"


def test_same_payment_id_with_another_outcome_or_time_is_one_payment() -> None:
    b = Mint(constraints=()).builder(1, 10000, 100)
    honest = b.build().bundle
    p = parse_compact(honest["payment_receipt"])
    later = dict(p.payload, iat=p.payload["iat"] + 60, psp_confirmation_id="other")
    failed = dict(p.payload, status="Error", error="card_declined", error_description="no")
    for payload in (later, failed):
        again = dict(honest, payment_receipt=sign_es256(p.header, payload, KEYS.processor))
        r = link({"a.json": honest, "b.json": again}, **pinned())
        assert lk(r["a.json"], "LK02") == ("WARN", "closed_mandate_presented_again")
        assert r["a.json"].verdict == "VERIFIED"


def test_two_payment_ids_still_fail() -> None:
    b = Mint(constraints=()).builder(1, 10000, 100)
    honest = b.build().bundle
    p = parse_compact(honest["payment_receipt"])
    payload = dict(p.payload, payment_id="pay-second", iat=p.payload["iat"] + 60)
    again = dict(honest, payment_receipt=sign_es256(p.header, payload, KEYS.processor))
    r = link({"a.json": honest, "b.json": again}, **pinned())
    assert lk(r["a.json"], "LK02") == ("FAIL", "closed_mandate_reused")
    # the reader learns in the first lines why, and which file holds the other payment
    assert "b.json" in r["a.json"].effective_finding().split("Taken alone")[0]


# --------------------------------------------------------------------------- H2: checkouts


def _two_payments_for_checkout_1(second: Any = None) -> dict[str, dict[str, Any]]:
    m = Mint(constraints=())
    b1 = m.builder(1, 10000, 100)
    b2 = m.builder(1, 10000, 300)  # the same checkout payload, signed again by the merchant
    b2.payment_receipt["payment_id"] = "pay-second"
    if second is not None:
        second(b2)
    return {"p1.json": b1.build().bundle, "p2.json": b2.build().bundle}


def test_checkout_signed_again_and_paid_twice_fails() -> None:
    """H2: the merchant's identical checkout payload under a new signature is one checkout."""
    bundles = _two_payments_for_checkout_1()
    c1 = parse_compact(bundles["p1.json"]["payment_receipt"])  # sanity: different payments
    assert c1.payload["payment_id"] == "pay-1"
    r = link(bundles, **pinned())
    for name in r:
        assert r[name].linked["verdict_alone"] == "VERIFIED"  # type: ignore[index]
        assert lk(r[name], "LK03") == ("FAIL", "checkout_paid_twice")
        assert r[name].verdict == "FAILED"


def test_checkout_high_s_variant_paid_twice_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """H2: the second payment pays the high-S variant of the merchant's checkout JWT."""
    orig = demo.sign_es256
    cache: dict[str, str] = {}
    state = {"malleate": False}

    def sign(header: Any, payload: Any, key: Any) -> str:
        if isinstance(payload, dict) and "line_items" in payload:
            k = json.dumps(payload, sort_keys=True)
            tok = cache.setdefault(k, orig(header, payload, key))
            return high_s(tok) if state["malleate"] else tok
        return orig(header, payload, key)

    monkeypatch.setattr(demo, "sign_es256", sign)
    m = Mint(constraints=())
    p1 = m.builder(1, 10000, 100).build().bundle
    state["malleate"] = True
    b2 = m.builder(1, 10000, 300)
    b2.payment_receipt["payment_id"] = "pay-second"
    p2 = b2.build().bundle
    r = link({"p1.json": p1, "p2.json": p2}, **pinned())
    for name in r:
        assert lk(r[name], "LK03") == ("FAIL", "checkout_paid_twice")


def test_withheld_checkout_leaves_only_transaction_id(monkeypatch: pytest.MonkeyPatch) -> None:
    """The documented limit: without the checkout mandate LK03 groups by transaction_id only.

    The second payment pays the high-S variant of the checkout JWT, so its transaction_id
    differs, and its bundle leaves the checkout mandate out. LK03 then cannot join the two
    payments; the bundle that does this is INCOMPLETE on its own (docs/linking-payments.md,
    "Checkout"). Withholding only the checkout JWT is FAILED on its own (CM30, upstream fixture
    tamper/N3_drop_checkout_jwt_disclosure in test_upstream_sdk.py).
    """
    orig = demo.sign_es256
    cache: dict[str, str] = {}
    state = {"malleate": False}

    def sign(header: Any, payload: Any, key: Any) -> str:
        if isinstance(payload, dict) and "line_items" in payload:
            k = json.dumps(payload, sort_keys=True)
            tok = cache.setdefault(k, orig(header, payload, key))
            return high_s(tok) if state["malleate"] else tok
        return orig(header, payload, key)

    monkeypatch.setattr(demo, "sign_es256", sign)
    m = Mint(constraints=())
    p1 = m.builder(1, 10000, 100).build().bundle
    state["malleate"] = True
    b2 = m.builder(1, 10000, 300)
    b2.payment_receipt["payment_id"] = "pay-second"
    p2 = b2.build().bundle
    del p2["checkout_mandate"]
    r = link({"p1.json": p1, "p2.json": p2}, **pinned())
    assert lk(r["p1.json"], "LK03")[0] == "PASS"  # not joined: the limit
    assert r["p2.json"].linked["verdict_alone"] == "INCOMPLETE"  # type: ignore[index]
    assert r["p2.json"].check("B02").status == "SKIP"


def test_updated_checkout_with_the_same_id_paid_twice_fails() -> None:
    """The merchant updated the checkout (same id, another total); both versions were paid."""

    def updated(b: demo.DemoBuilder) -> None:
        b.checkout_payload["links"] = b.checkout_payload["links"][:1]

    r = link(_two_payments_for_checkout_1(updated), **pinned())
    assert lk(r["p1.json"], "LK03") == ("FAIL", "checkout_paid_twice")
    assert "checkout id 'checkout-1'" in detail(r["p1.json"], "LK03")


def test_checkout_paid_once_after_a_declined_attempt_warns() -> None:
    bundles = _two_payments_for_checkout_1()
    b = Mint(constraints=()).builder(1, 10000, 300)
    bundles["p2.json"] = declined(b)
    r = link(bundles, **pinned())
    assert lk(r["p1.json"], "LK03") == ("WARN", "checkout_payment_repeated")
    assert r["p1.json"].verdict == "VERIFIED"


def test_one_payment_id_for_two_authorisations_is_one_payment() -> None:
    """A processor that deduplicates two authorisations of one checkout returns one id."""
    r = link(_two_payments_for_checkout_1(lambda b: b.payment_receipt.update(payment_id="pay-1")))
    assert lk(r["p1.json"], "LK03") == ("WARN", "checkout_payment_repeated")


def test_authorisation_without_receipt_is_not_called_paid_twice() -> None:
    bundles = _two_payments_for_checkout_1()
    b3 = Mint(constraints=()).builder(1, 10000, 500).build().bundle
    del b3["payment_receipt"]
    bundles["p3.json"] = b3
    bundles["p1-copy.json"] = copy.deepcopy(bundles["p1.json"])
    r = link(bundles, **pinned())
    assert lk(r["p3.json"], "LK03") == ("WARN", "checkout_paid_twice_elsewhere")
    assert r["p3.json"].verdict == r["p3.json"].linked["verdict_alone"]  # type: ignore[index]
    assert "paid twice" not in r["p3.json"].effective_finding()
    # the FAILED bundles name the other file in their first lines
    first = r["p1.json"].effective_finding().split("Taken alone")[0]
    assert "p2.json" in first
    # byte copies are not listed as a second payment: one file per payment
    paid = [f for f in summary(bundles)["findings"] if f["reason"] == "checkout_paid_twice"]
    assert [f["files"] for f in paid] == [["p1-copy.json", "p2.json"]]


def summary(bundles: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """The ``linking`` member of the batch summary for these bundles (pinned keys)."""
    opts = pinned()
    entries = []
    for name, b in bundles.items():
        raw = json.dumps(b, sort_keys=True).encode()
        entries.append(
            ledger.Entry(name, hashlib.sha256(raw).hexdigest(), b, verify_bundle(b, **opts))
        )
    return ledger.link(entries, lambda e, h: verify_bundle(e.bundle, history=h, **opts)).to_dict()


def test_second_closed_mandate_with_another_iat_for_one_checkout() -> None:
    """The agent signs a second closed mandate (another iat) for one checkout."""
    m = Mint(constraints=())
    one = m.builder(1, 10000, 100)
    p1 = one.build().bundle
    two = m.builder(1, 10000, 100)
    two.closed_payment_kb["iat"] += 7
    p2 = two.build().bundle
    del p2["payment_receipt"]
    r = link({"p1.json": p1, "p2.json": p2}, **pinned())
    assert lk(r["p1.json"], "LK03") == ("WARN", "checkout_payment_repeated")
    two = m.builder(1, 10000, 100)
    two.closed_payment_kb["iat"] += 7
    two.payment_receipt["payment_id"] = "pay-second"
    r = link({"p1.json": p1, "p2.json": two.build().bundle}, **pinned())
    assert lk(r["p1.json"], "LK03") == ("FAIL", "checkout_paid_twice")


# --------------------------------------------------------------------------- H3: open mandates


class _Variant(_Shared):
    """Presents the shared open payment mandate with a high-S issuer signature."""

    malleate = False

    def _root(self, mandate: dict[str, Any], header: dict[str, Any], signer: Any = None) -> str:
        tok = super()._root(mandate, header, signer)
        if self.malleate and mandate.get("vct") == "mandate.payment.open.1":
            jwt, rest = tok.split("~", 1)
            return high_s(jwt) + "~" + rest
        return tok


def _variant(m: Mint, n: int, amount: int, at: int, malleate: bool) -> dict[str, Any]:
    b = m.builder(n, amount, at)
    v = _Variant(m.cache, keys=KEYS, now=NOW, seed=n)
    v.__dict__.update({k: val for k, val in b.__dict__.items() if k != "cache"})
    v.cache = m.cache
    v.malleate = malleate
    return v.build().bundle


def test_budget_split_by_a_high_s_open_mandate_fails() -> None:
    """H3: three payments of 150 under a 300 budget, payment 2 with a high-S issuer signature."""
    m = Mint(constraints=(BUDGET,))
    bundles = {f"p{n}.json": _variant(m, n, 15000, 100 * n, n == 2) for n in (1, 2, 3)}
    assert bundles["p1.json"]["payment_mandate"] != bundles["p2.json"]["payment_mandate"]
    r = link(bundles, **pinned())
    ids = {r[n].linked["open_mandate"] for n in r}  # type: ignore[index]
    assert len(ids) == 1
    assert lk(r["p3.json"], "LK04") == ("FAIL", "budget_exceeded")
    assert r["p3.json"].verdict == "FAILED"
    assert "p1.json" in r["p3.json"].effective_finding().split("Taken alone")[0]


def test_open_mandate_signed_again_with_another_header_is_one_mandate() -> None:
    m = Mint(constraints=(BUDGET,))
    p1 = m.payment(1, 15000, 100)
    seg, rest = m.cache["mandate.payment.open.1"].split("~", 1)
    jws = parse_compact(seg)
    m.cache["mandate.payment.open.1"] = (
        sign_es256(
            dict(jws.header, kid=jws.header.get("kid"), x5u="https://i.example"),
            jws.payload,
            KEYS.issuer,
        )
        + "~"
        + rest
    )
    p2 = m.payment(2, 15000, 200)
    p3 = m.payment(3, 15000, 300)
    r = link({"p1.json": p1, "p2.json": p2, "p3.json": p3}, **pinned())
    assert lk(r["p3.json"], "LK04") == ("FAIL", "budget_exceeded")


def test_identity_ignores_signature_and_header() -> None:
    b = Mint(constraints=()).payment(1, 10000, 100)
    chain = b["payment_mandate"]
    first, rest = chain.split("~", 1)
    assert ledger.segment_ids(chain) == ledger.segment_ids(high_s(first) + "~" + rest)
    assert ledger.token_id(b["payment_receipt"]) == ledger.token_id(high_s(b["payment_receipt"]))
    assert ledger.token_id(b["payment_receipt"]) == ledger.token_id(
        resign(b["payment_receipt"], KEYS.merchant, {"alg": "ES256", "extra": 1})
    )
    p = parse_compact(b["payment_receipt"])
    other = sign_es256(p.header, dict(p.payload, iat=p.payload["iat"] + 1), KEYS.processor)
    assert ledger.token_id(other) != ledger.token_id(b["payment_receipt"])
