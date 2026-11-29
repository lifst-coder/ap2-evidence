"""Linking the payments of a batch run (``verify FOLDER --link-payments``, ``ledger.py``).

Every rule in docs/linking-payments.md has a test here: copies are not reuse, two receipts
for one closed mandate are, history comes only from payments in the folder that count, equal
times are simultaneous, and a run without linking writes the same reports as before.
"""

from __future__ import annotations

import copy
import hashlib
import json
import random
import re
from pathlib import Path
from typing import Any

import pytest

from ap2_evidence import ledger
from ap2_evidence.batch import Item, render_csv, render_json, render_text, run, to_dict
from ap2_evidence.cli import main
from ap2_evidence.demo import DemoBuilder
from ap2_evidence.report import Report
from ap2_evidence.verify import verify_bundle
from helpers import KEYS, NOW, ROOT, trusted_for

UPSTREAM = ROOT / "tests" / "fixtures" / "upstream-sdk"
BUDGET = {"type": "payment.budget", "max": 300.00, "currency": "USD"}
RECURRENCE = {"type": "payment.agent_recurrence", "frequency": "ON_DEMAND", "max_occurrences": 2}


class _Shared(DemoBuilder):
    """A demo builder whose open mandates are signed once and reused by every payment."""

    def __init__(self, cache: dict[str, str], **kw: Any) -> None:
        super().__init__(**kw)
        self.cache = cache

    def _root(self, mandate: dict[str, Any], header: dict[str, Any], signer: Any = None) -> str:
        vct = mandate.get("vct")
        if vct in ("mandate.checkout.open.1", "mandate.payment.open.1"):
            if vct not in self.cache:
                self.cache[vct] = super()._root(mandate, header, signer)
            return self.cache[vct]
        return super()._root(mandate, header, signer)


class Mint:
    """Payments under one open payment mandate (shared keys and clock)."""

    def __init__(self, constraints: tuple[dict[str, Any], ...] = (BUDGET,)) -> None:
        self.cache: dict[str, str] = {}
        self.constraints = constraints

    def builder(self, n: int, amount: int, at: int, receipt_at: int | None = None) -> DemoBuilder:
        b = _Shared(self.cache, keys=KEYS, now=NOW, seed=n)
        b.open_payment["constraints"] += [copy.deepcopy(c) for c in self.constraints]
        b.checkout_payload["id"] = f"checkout-{n}"
        b.checkout_payload["line_items"][0]["item"]["price"] = amount
        b.checkout_payload["line_items"][0]["totals"] = [
            {"type": "subtotal", "amount": amount},
            {"type": "total", "amount": amount},
        ]
        b.checkout_payload["totals"] = [
            {"type": "subtotal", "amount": amount},
            {"type": "total", "amount": amount},
        ]
        b.closed_payment["payment_amount"] = {"amount": amount, "currency": "USD"}
        t0 = b.t_open
        b.closed_checkout_kb["iat"] = t0 + at - 1
        b.closed_payment_kb["iat"] = t0 + at
        b.checkout_receipt["iat"] = t0 + at + 1
        b.payment_receipt["iat"] = t0 + (at + 2 if receipt_at is None else receipt_at)
        b.payment_receipt["payment_id"] = f"pay-{n}"
        b.checkout_receipt["order_id"] = f"order-{n}"
        return b

    def payment(self, n: int, amount: int, at: int, **kw: Any) -> dict[str, Any]:
        return self.builder(n, amount, at, **kw).build().bundle


def declined(bundle_builder: DemoBuilder) -> dict[str, Any]:
    bundle_builder.payment_receipt.update(
        status="Error", error="card_declined", error_description="declined"
    )
    bundle_builder.checkout_receipt.update(
        status="Error", error="payment_failed", error_description="no payment"
    )
    bundle = bundle_builder.build().bundle
    assert verify_bundle(bundle).outcome == "declined"
    return bundle


def link(bundles: dict[str, dict[str, Any]], **opts: Any) -> dict[str, Report]:
    """Verify the bundles alone, then link them, as a batch run does."""
    entries = []
    for name, b in bundles.items():
        raw = json.dumps(b, sort_keys=True).encode()
        entries.append(
            ledger.Entry(name, hashlib.sha256(raw).hexdigest(), b, verify_bundle(b, **opts))
        )
    ledger.link(entries, lambda e, h: verify_bundle(e.bundle, history=h, **opts))
    return {e.file: e.report for e in entries}


def lk(report: Report, cid: str) -> tuple[str, str | None]:
    c = next(c for c in report.link_checks if c.id == cid)
    return c.status, c.reason


def detail(report: Report, cid: str) -> str:
    return next(c for c in report.link_checks if c.id == cid).detail


# --------------------------------------------------------------------------- copies and reuse


def test_duplicate_file_is_not_reuse() -> None:
    m = Mint()
    b = m.payment(1, 10000, 100)
    r = link({"a.json": b, "b.json": copy.deepcopy(b)})
    for name in ("a.json", "b.json"):
        assert lk(r[name], "LK01") == ("WARN", "duplicate_file")
        assert lk(r[name], "LK02")[0] == "PASS"
        assert lk(r[name], "LK03")[0] == "PASS"
        # the copy is not an earlier payment: the budget check has no history
        assert lk(r[name], "LK04")[0] == "PASS"
        assert (
            "earlier payments in this folder under the same open payment mandate that "
            "count: 0" in detail(r[name], "LK04")
        )
        assert r[name].verdict == r[name].linked["verdict_alone"]  # type: ignore[index]


def test_same_evidence_with_other_members_is_a_copy() -> None:
    b = Mint().payment(1, 10000, 100)
    other = copy.deepcopy(b)
    other["note"] = "stored again by another system"
    r = link({"a.json": b, "b.json": other})
    assert lk(r["a.json"], "LK01") == ("WARN", "duplicate_evidence")
    assert lk(r["a.json"], "LK02")[0] == "PASS"


def test_same_payment_without_its_receipt_is_a_copy() -> None:
    b = Mint().payment(1, 10000, 100)
    partial = copy.deepcopy(b)
    del partial["payment_receipt"]
    r = link({"a.json": b, "b.json": partial})
    assert lk(r["b.json"], "LK01") == ("WARN", "same_payment_partial")
    assert lk(r["a.json"], "LK02")[0] == "PASS"
    assert r["a.json"].verdict == r["a.json"].linked["verdict_alone"]  # type: ignore[index]


def _second_receipt(bundle: dict[str, Any], payment_id: str, status: str = "Success") -> str:
    from ap2_evidence.jose import b64url_decode, sign_es256

    jwt = bundle["payment_receipt"]
    header = json.loads(b64url_decode(jwt.split(".")[0]))
    payload = json.loads(b64url_decode(jwt.split(".")[1]))
    payload.update(payment_id=payment_id, iat=payload["iat"] + 60)
    if status != "Success":
        payload.update(status=status, error="card_declined", error_description="no")
    return sign_es256(header, payload, KEYS.processor)


def test_two_payments_on_one_closed_mandate() -> None:
    b = Mint().payment(1, 10000, 100)
    again = copy.deepcopy(b)
    again["payment_receipt"] = _second_receipt(b, "pay-again")
    r = link({"first.json": b, "second.json": again})
    for name in ("first.json", "second.json"):
        assert lk(r[name], "LK02") == ("FAIL", "closed_mandate_reused")
        assert r[name].verdict == "FAILED"
        assert r[name].linked["verdict_alone"] == "INCOMPLETE"  # type: ignore[index]
        assert "Taken alone, this bundle is INCOMPLETE" in r[name].effective_finding()
    assert "first.json" in detail(r["second.json"], "LK02")
    # the second use spends too: with a budget each sees the other as history
    assert "second.json" in detail(r["first.json"], "LK04") or "first.json" in detail(
        r["second.json"], "LK04"
    )


def test_a_declined_second_attempt_is_not_proven_reuse() -> None:
    b = Mint().payment(1, 10000, 100)
    again = copy.deepcopy(b)
    again["payment_receipt"] = _second_receipt(b, "pay-again", status="Error")
    r = link({"first.json": b, "second.json": again})
    assert lk(r["first.json"], "LK02") == ("WARN", "closed_mandate_presented_again")
    assert r["first.json"].verdict == r["first.json"].linked["verdict_alone"]  # type: ignore[index]


def test_second_authorisation_for_a_checkout_without_receipt_warns() -> None:
    keys = json.loads((UPSTREAM / "card" / "trusted_keys.json").read_text("utf-8"))
    card = json.loads((UPSTREAM / "card" / "bundle.json").read_text("utf-8"))
    k1 = json.loads((UPSTREAM / "tamper" / "K1_amount_over_cap" / "bundle.json").read_text("utf-8"))
    del k1["payment_receipt"]
    r = link({"card.json": card, "k1.json": k1}, trusted_keys=keys)
    assert lk(r["card.json"], "LK03") == ("WARN", "checkout_payment_repeated")
    assert r["card.json"].verdict == "VERIFIED"
    assert any("Read together with the other bundles" in n for n in r["card.json"].notes)


def test_same_checkout_in_upstream_tamper_fixtures() -> None:
    """K1 is a second, validly signed payment authorisation for the card checkout.

    Its receipt carries the card receipt's payment_id from the same processor (iss), so the
    processor's receipts show one payment for two authorisations, not two payments.
    """
    keys = json.loads((UPSTREAM / "card" / "trusted_keys.json").read_text("utf-8"))
    card = json.loads((UPSTREAM / "card" / "bundle.json").read_text("utf-8"))
    k1 = json.loads((UPSTREAM / "tamper" / "K1_amount_over_cap" / "bundle.json").read_text("utf-8"))
    r = link({"card.json": card, "k1.json": k1}, trusted_keys=keys)
    assert lk(r["card.json"], "LK03") == ("WARN", "checkout_payment_repeated")
    assert "the receipts are for the same payment" in detail(r["card.json"], "LK03")
    assert r["card.json"].verdict == r["card.json"].linked["verdict_alone"] == "VERIFIED"  # type: ignore[index]


def test_rogue_agent_payment_does_not_count() -> None:
    """K5c is signed by a key the user did not bind: it shows no second payment."""
    keys = json.loads((UPSTREAM / "card" / "trusted_keys.json").read_text("utf-8"))
    card = json.loads((UPSTREAM / "card" / "bundle.json").read_text("utf-8"))
    k5c = json.loads(
        (
            UPSTREAM / "tamper" / "K5c_closed_payment_signed_by_rogue_agent" / "bundle.json"
        ).read_text("utf-8")
    )
    r = link({"card.json": card, "k5c.json": k5c}, trusted_keys=keys)
    assert lk(r["card.json"], "LK03")[0] == "PASS"
    assert r["card.json"].verdict == "VERIFIED"


# --------------------------------------------------------------------------- cumulative limits


def test_budget_exceeded_only_when_the_earlier_payment_is_in_the_folder() -> None:
    m = Mint()
    first, second = m.payment(1, 20000, 100), m.payment(2, 15000, 400)
    r = link({"1.json": first, "2.json": second})
    assert lk(r["2.json"], "LK04") == ("FAIL", "budget_exceeded")
    assert r["2.json"].verdict == "FAILED"
    assert "1.json: USD 200.00" in detail(r["2.json"], "LK04")
    assert lk(r["1.json"], "LK04")[0] == "PASS"
    assert r["1.json"].verdict == "INCOMPLETE"  # within on folder history is not proven
    assert r["1.json"].check("PM39").status == "SKIP"
    assert ledger.LOWER_BOUND in detail(r["1.json"], "LK04")
    alone = link({"2.json": second})
    assert lk(alone["2.json"], "LK04")[0] == "PASS"
    assert alone["2.json"].verdict == "INCOMPLETE"


def test_recurrence_counts_earlier_payments() -> None:
    m = Mint(constraints=(BUDGET, RECURRENCE))
    r = link(
        {
            "1.json": m.payment(1, 1000, 100),
            "2.json": m.payment(2, 1000, 200),
            "3.json": m.payment(3, 1000, 300),
        }
    )
    assert lk(r["3.json"], "LK04") == ("FAIL", "occurrences_exceeded")
    assert lk(r["2.json"], "LK04")[0] == "PASS"


def test_failed_earlier_payment_with_bad_signature_does_not_count() -> None:
    m = Mint()
    rogue = m.builder(1, 20000, 100)
    from ap2_evidence.demo import _new_key

    rogue.closed_payment_signer = _new_key()  # not the agent key the user bound (PM08)
    first = rogue.build().bundle
    assert verify_bundle(first).check("PM08").status == "FAIL"
    r = link({"1.json": first, "2.json": m.payment(2, 15000, 400)})
    assert lk(r["2.json"], "LK04")[0] == "PASS"
    assert "1.json (its mandate signatures or fields did not verify" in detail(r["2.json"], "LK04")


def test_failed_earlier_payment_with_a_processed_payment_counts() -> None:
    """A payment FAILED for another reason still spent money: the receipt shows it."""
    m = Mint()
    bad = m.builder(1, 20000, 100)
    bad.checkout_payload["totals"] = [{"type": "total", "amount": 19000}]  # XC01 fails
    first = bad.build().bundle
    alone = verify_bundle(first)
    assert alone.verdict == "FAILED" and alone.outcome == "success"
    assert [c.id for c in alone.checks if c.status == "FAIL"] == ["XC01"]
    r = link({"1.json": first, "2.json": m.payment(2, 15000, 400)})
    assert lk(r["2.json"], "LK04") == ("FAIL", "budget_exceeded")
    # an assembler cannot take it out by breaking an unrelated member of its bundle
    broken = copy.deepcopy(m.payment(3, 20000, 100))
    broken["expected"]["payment"]["nonce"] = "not-the-nonce"
    assert verify_bundle(broken).verdict == "FAILED"
    r = link({"1.json": broken, "2.json": m.payment(2, 15000, 400)})
    assert lk(r["2.json"], "LK04") == ("FAIL", "budget_exceeded")


def test_declined_earlier_payment_spends_nothing() -> None:
    m = Mint()
    first = declined(m.builder(1, 20000, 100))
    r = link({"1.json": first, "2.json": m.payment(2, 15000, 400)})
    assert lk(r["2.json"], "LK04")[0] == "PASS"
    assert "1.json (its payment was declined)" in detail(r["2.json"], "LK04")


def test_earlier_payment_without_receipt_is_not_counted() -> None:
    m = Mint()
    first = m.payment(1, 20000, 100)
    del first["payment_receipt"]
    r = link({"1.json": first, "2.json": m.payment(2, 15000, 400)})
    assert lk(r["2.json"], "LK04")[0] == "PASS"
    assert "no payment receipt that counts" in detail(r["2.json"], "LK04")


def test_equal_times_are_simultaneous() -> None:
    m = Mint()
    a = m.payment(1, 20000, 100, receipt_at=150)
    b = m.payment(2, 15000, 100, receipt_at=150)
    r = link({"a.json": a, "b.json": b})
    # nothing signed orders them: each is in the other's history, both exceed together
    assert lk(r["a.json"], "LK04") == ("FAIL", "budget_exceeded")
    assert lk(r["b.json"], "LK04") == ("FAIL", "budget_exceeded")


def test_receipt_time_orders_before_the_agents_time() -> None:
    m = Mint()
    # the agent signed payment 2 "earlier", but the processor processed payment 1 first
    one = m.payment(1, 20000, 300, receipt_at=310)
    two = m.payment(2, 15000, 100, receipt_at=400)
    r = link({"1.json": one, "2.json": two})
    assert lk(r["2.json"], "LK04")[0] == "FAIL"
    assert lk(r["1.json"], "LK04")[0] == "PASS"


@pytest.mark.parametrize("seed", range(6))
def test_no_order_of_times_hides_an_exceeded_budget(seed: int) -> None:
    """Whatever times are signed, the last payment has the others as history."""
    rng = random.Random(seed)
    m = Mint()
    bundles = {
        f"{n}.json": m.payment(n, 12000, rng.randrange(50, 900), receipt_at=rng.randrange(950, 999))
        for n in range(1, 4)
    }
    r = link(bundles)
    assert any(lk(x, "LK04")[0] == "FAIL" for x in r.values())


def test_result_does_not_depend_on_file_order() -> None:
    m = Mint()
    bundles = {f"{n}.json": m.payment(n, 9000 + n, 100 * n) for n in range(1, 5)}
    bundles["copy.json"] = copy.deepcopy(bundles["2.json"])
    want = {
        k: [(c.id, c.status, c.reason) for c in v.link_checks] for k, v in link(bundles).items()
    }
    names = list(bundles)
    random.Random(3).shuffle(names)
    got = link({n: bundles[n] for n in names})
    assert {k: [(c.id, c.status, c.reason) for c in v.link_checks] for k, v in got.items()} == want


def test_require_pinned_drops_history_signed_with_bundle_keys() -> None:
    m = Mint()
    first, second = m.payment(1, 20000, 100), m.payment(2, 15000, 400)
    r = link({"1.json": first, "2.json": second})
    assert "keys supplied inside the bundles" in detail(r["2.json"], "LK04")
    pinned = link({"1.json": first, "2.json": second}, require_pinned=True)
    assert lk(pinned["2.json"], "LK04")[0] != "FAIL"
    trusted = trusted_for(m.builder(9, 1, 1))
    both = link({"1.json": first, "2.json": second}, trusted_keys=trusted, require_pinned=True)
    assert lk(both["2.json"], "LK04") == ("FAIL", "budget_exceeded")
    assert "keys supplied inside" not in detail(both["2.json"], "LK04")


def test_unrelated_bundles_change_nothing() -> None:
    a = Mint().payment(1, 10000, 100)
    b = Mint().payment(2, 10000, 100)  # another open mandate: signed again
    r = link({"a.json": a, "b.json": b})
    for name, x in r.items():
        assert [c.status for c in x.link_checks] == ["PASS", "PASS", "PASS", "PASS"], name
        assert x.linked["related"] == []  # type: ignore[index]
        assert x.verdict == x.linked["verdict_alone"]  # type: ignore[index]
        assert x.notes == verify_bundle(a if name == "a.json" else b).notes


def test_upstream_sdk_budget_fixtures() -> None:
    """The three SDK-minted variants with a cumulative budget, linked as one folder."""
    bundles = {
        name: json.loads((UPSTREAM / name / "bundle.json").read_text("utf-8"))
        for name in ("v_extras_usd", "v_extras_jpy", "v_extras_kwd")
    }
    r = link(bundles)
    for name, x in r.items():
        alone = verify_bundle(bundles[name])
        assert alone.check("PM39").reason == "history_needed", name
        status, _ = lk(x, "LK04")
        assert status == "PASS", (name, detail(x, "LK04"))
        assert ledger.LOWER_BOUND in detail(x, "LK04")
        assert x.verdict == alone.verdict == "INCOMPLETE"
        assert x.check("PM39").status == "SKIP"


# --------------------------------------------------------------------------- batch and CLI


def _folder(tmp_path: Path, bundles: dict[str, dict[str, Any]]) -> Path:
    d = tmp_path / "in"
    d.mkdir()
    for name, b in bundles.items():
        (d / name).write_text(json.dumps(b), encoding="utf-8")
    return d


def _cli(*args: str, capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    code = main(list(args))
    return code, capsys.readouterr().out


def test_cli_link_payments(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    m = Mint()
    d = _folder(tmp_path, {"1.json": m.payment(1, 20000, 100), "2.json": m.payment(2, 15000, 400)})
    code, out = _cli("verify", str(d), capsys=capsys)
    assert code == 3
    assert "2 bundles share an open mandate; add --link-payments" in out
    code, out = _cli("verify", str(d), "--link-payments", "--format", "json", capsys=capsys)
    assert code == 1
    summary = json.loads(out)
    assert summary["linking"]["enabled"] is True
    assert summary["linking"]["findings"] == [
        {
            "check": "LK04",
            "status": "FAIL",
            "reason": "budget_exceeded",
            "files": [str(d / "2.json")],
        }
    ]
    row = next(r for r in summary["bundles"] if r["file"].endswith("2.json"))
    assert row["verdict"] == "FAILED" and row["link"]["verdict_alone"] == "INCOMPLETE"
    assert "LK04" in row["failing_checks"]
    code, out = _cli(
        "verify", str(d), "--link-payments", "--out-dir", str(tmp_path / "r"), capsys=capsys
    )
    text = (tmp_path / "r" / "2.report.txt").read_text("utf-8")
    assert "Across bundles (read together with --link-payments)" in text
    assert "[FAIL] LK04" in text
    assert "1.json" in re.sub(r"\s+", "", text)
    assert "linked payments (--link-payments)" in out


def test_cli_link_payments_needs_a_batch(capsys: pytest.CaptureFixture[str]) -> None:
    b = UPSTREAM / "card" / "bundle.json"
    assert main(["verify", str(b), "--link-payments"]) == 2
    assert "--link-payments needs a batch run" in capsys.readouterr().err


def test_one_unreadable_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    m = Mint()
    d = _folder(tmp_path, {"1.json": m.payment(1, 20000, 100), "2.json": m.payment(2, 15000, 400)})
    (d / "0-broken.json").write_text("{not json", encoding="utf-8")
    code, out = _cli("verify", str(d), "--link-payments", capsys=capsys)
    assert code == 2
    assert re.search(r"ERROR .*0-broken\.json", out)
    assert re.search(r"FAILED .*2\.json .*LK04", out)


def test_summary_formats_with_linking(tmp_path: Path) -> None:
    m = Mint()
    items, bundles = [], {"1.json": m.payment(1, 20000, 100), "2.json": m.payment(2, 15000, 400)}
    for name, b in bundles.items():
        (tmp_path / name).write_text(json.dumps(b), encoding="utf-8")
        items.append(Item(str(tmp_path / name), name, name, True))
    batch = run(
        items,
        lambda b: verify_bundle(b),
        reverify=lambda b, h: verify_bundle(b, history=h),
    )
    csv_text = render_csv(batch)
    assert csv_text.splitlines()[0].endswith("verdict_alone,open_mandate,link_checks,related_files")
    assert "LK04:FAIL:budget_exceeded" in csv_text
    assert "LK04 FAIL budget_exceeded: 2.json" in render_text(batch)
    assert to_dict(batch)["linking"]["cumulative_checked"] == 2
    jsonschema = pytest.importorskip("jsonschema")
    from importlib import resources

    def schema(name: str) -> Any:
        text = resources.files("ap2_evidence").joinpath("schemas", name).read_text("utf-8")
        return json.loads(text)

    jsonschema.validate(json.loads(render_json(batch)), schema("batch-summary.schema.json"))
    reports = link(bundles)
    for r in reports.values():
        jsonschema.validate(r.to_dict(), schema("report.schema.json"))


def test_every_format_renders_the_section() -> None:
    m = Mint()
    r = link({"1.json": m.payment(1, 20000, 100), "2.json": m.payment(2, 15000, 400)})["2.json"]
    assert "## 2. Across bundles (read together with --link-payments)" in r.to_markdown()
    assert "Across bundles" in r.to_html()
    assert "| LK04 | FAIL |" in r.to_issue()
    assert r.to_dict()["linked"]["verdict_alone"] == "INCOMPLETE"


def test_explain_link_check(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["explain", "lk02"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("LK02: Closed payment mandate used for one payment only")
    assert "Across bundles" in out
    assert main(["explain", "--list"]) == 0
    assert "  LK04 " in capsys.readouterr().out


# --------------------------------------------------------------------------- linking off


_STAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")
# A check ID as a word of its own. A bare "LK0" can occur by chance inside a base64url key
# thumbprint or hash of the freshly generated keys, so a substring test is not reliable.
_LK_ID = re.compile(r"(?<![A-Za-z0-9_-])LK0[1-4](?![A-Za-z0-9_-])")


@pytest.mark.parametrize("fmt", ["text", "md", "json", "issue", "html"])
def test_linking_off_reports_equal_single_reports(
    tmp_path: Path, fmt: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """A batch run without --link-payments writes each report exactly as verifying it alone.

    The single-bundle path is unchanged by linking; the comparison with the code before
    linking existed was made when the feature was written (docs/linking-payments.md).
    """
    m = Mint()
    d = _folder(
        tmp_path,
        {
            "1.json": m.payment(1, 20000, 100),
            "2.json": m.payment(2, 15000, 400),
            "3.json": json.loads((UPSTREAM / "card" / "bundle.json").read_text("utf-8")),
        },
    )
    out_dir = tmp_path / "out"
    main(["verify", str(d), "--format", fmt, "--out-dir", str(out_dir)])
    capsys.readouterr()
    ext = {"text": "txt", "md": "md", "json": "json", "issue": "md", "html": "html"}[fmt]
    for name in ("1", "2", "3"):
        main(["verify", str(d / f"{name}.json"), "--format", fmt])
        single = capsys.readouterr().out
        batch = (out_dir / f"{name}.report.{ext}").read_text("utf-8")
        assert _STAMP.sub("T", batch) == _STAMP.sub("T", single), name
        assert "Across bundles" not in batch and not _LK_ID.search(batch)


def test_hostile_bundles_do_not_stop_linking() -> None:
    good = Mint().payment(1, 10000, 100)
    odd = copy.deepcopy(good)
    odd["payment_receipt"] = "é" + odd["payment_receipt"]
    junk = {"bundle_version": "ap2-evidence/1", "payment_mandate": "~~é~", "note": "x"}
    r = link({"good.json": good, "odd.json": odd, "junk.json": junk})
    assert len(r["junk.json"].link_checks) == 4
    assert lk(r["good.json"], "LK02")[0] in ("PASS", "WARN")


# --------------------------------------------------------------------------- --jobs


def test_jobs_gives_the_same_output(tmp_path: Path) -> None:
    from helpers import run_cli

    m = Mint()
    bundles = {f"{n}.json": m.payment(n, 9000 + n, 100 * n) for n in range(1, 6)}
    bundles["copy.json"] = copy.deepcopy(bundles["2.json"])
    d = _folder(tmp_path, bundles)
    (d / "broken.json").write_text("{", encoding="utf-8")
    outs = {}
    for jobs in ("1", "3"):
        out = tmp_path / f"r{jobs}"
        p = run_cli(
            "verify",
            str(d),
            "--link-payments",
            "--format",
            "json",
            "--out-dir",
            str(out),
            "--jobs",
            jobs,
        )
        assert p.returncode == 2, p.stderr
        summary = p.stdout.decode("utf-8").replace(json.dumps(str(out))[1:-1], "OUT")
        reports = {f.name: _STAMP.sub("T", f.read_text("utf-8")) for f in sorted(out.iterdir())}
        outs[jobs] = (summary, reports)
    assert outs["1"] == outs["3"]
    assert len(outs["1"][1]) == 6


def test_jobs_needs_a_batch_and_a_sane_number(capsys: pytest.CaptureFixture[str]) -> None:
    b = str(UPSTREAM / "card" / "bundle.json")
    assert main(["verify", b, "--jobs", "2"]) == 2
    assert "--jobs needs a batch run" in capsys.readouterr().err
    assert main(["verify", b, b, "--jobs", "0"]) == 2
    assert "--jobs must be between 1 and 61" in capsys.readouterr().err
