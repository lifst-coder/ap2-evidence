"""The readiness assessment with the bundles read together (the default of ``assess``).

Set-level questions and findings come from the checks across bundles (LK01-LK04). The
cumulative-limit question keeps the lower bound: a limit can be shown exceeded by the payments
in the folder, never shown respected.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from ap2_evidence import assess as A
from ap2_evidence.bundle import load_trusted_keys
from ap2_evidence.cli import main
from helpers import KEYS, NOW, trusted_for
from test_ledger import Mint, _second_receipt

STAMP = "2026-01-01T00:00:00Z"


def _keys() -> Any:
    from ap2_evidence.demo import DemoBuilder

    return trusted_for(DemoBuilder(keys=KEYS, now=NOW, seed=1))


def _folder(tmp_path: Path, bundles: dict[str, dict[str, Any]]) -> Path:
    ev = tmp_path / "ev"
    ev.mkdir()
    for name, b in bundles.items():
        (ev / name).write_text(json.dumps(b), encoding="utf-8")
    return ev


def _assess(folder: Path, **kw: Any) -> A.Assessment:
    trusted = load_trusted_keys(json.dumps(_keys()))
    return A.assess_paths([str(folder)], trusted_keys=trusted, generated_at=STAMP, **kw)


def _answer(a: A.Assessment, qid: str) -> A.Answer:
    return next(x for x in a.answers if x.question.id == qid)


def test_budget_exceeded_across_the_folder(tmp_path: Path) -> None:
    m = Mint()
    ev = _folder(tmp_path, {"1.json": m.payment(1, 20000, 100), "2.json": m.payment(2, 15000, 400)})
    a = _assess(ev)
    assert a.linking["enabled"] is True and a.linking["cumulative_checked"] == 2
    q = _answer(a, "cumulative_checkable")
    # 2.json: the folder alone exceeds the budget (shown); 1.json: not exceeded, not shown kept
    assert q.counts["yes"] == 1 and q.counts["cannot_tell"] == 1 and q.answer == A.PARTLY
    assert q.note is not None and "never that it was respected" in q.note
    assert _answer(a, "within_limits").answer == A.PARTLY
    assert "LK04" in _answer(a, "within_limits").deciding
    f = next(f for f in a.findings if f.check_id == "LK04")
    assert f.scope == "set" and f.group == A.MUST and f.reason == "budget_exceeded"
    assert [Path(b).name for b in f.bundles] == ["2.json"]
    assert a.statement == A.NOT_READY
    # read one by one, the same folder cannot show it
    alone = _assess(ev, link_payments=False)
    assert alone.linking["enabled"] is False
    assert _answer(alone, "cumulative_checkable").answer == A.NO
    assert not any(f.scope == "set" for f in alone.findings)
    assert A.ONE_BY_ONE_ITEM in alone.cannot_tell
    assert A.ONE_BY_ONE_ITEM not in a.cannot_tell


def test_one_authorisation_paid_twice_is_a_set_finding(tmp_path: Path) -> None:
    b = Mint().payment(1, 10000, 100)
    again = copy.deepcopy(b)
    again["payment_receipt"] = _second_receipt(b, "pay-again")
    a = _assess(_folder(tmp_path, {"first.json": b, "second.json": again}))
    q = _answer(a, "single_use")
    assert q.question.scope == "set"
    assert q.answer == A.NO and q.deciding == ["LK02"]
    f = next(f for f in a.findings if f.check_id == "LK02")
    assert f.group == A.MUST and f.scope == "set" and f.count == 2
    assert f.change and "only once" in f.change
    assert a.counts["FAILED"] == 2 and a.exit_code == 1


def test_duplicates_are_worth_knowing(tmp_path: Path) -> None:
    b = Mint().payment(1, 10000, 100)
    a = _assess(_folder(tmp_path, {"a.json": b, "copy.json": b}))
    f = next(f for f in a.findings if f.check_id == "LK01")
    assert f.group == A.WORTH and f.reason == "copies" and f.count == 2
    assert f.key.startswith("LK01:copies") and f.change is None  # worth knowing: no change
    assert "2 files hold 1 payment" in f.what_is_wrong and f.heading.startswith(
        "2 files are copies of 1 payment"
    )
    assert a.payments == 1 and "2 of 2 files, holding 1 of 1 distinct payment," in (
        a.statement_text
    )
    assert _answer(a, "single_use").answer == A.YES


def test_single_use_cannot_tell_when_not_linked(tmp_path: Path) -> None:
    b = Mint().payment(1, 10000, 100)
    a = _assess(_folder(tmp_path, {"a.json": b}), link_payments=False)
    q = _answer(a, "single_use")
    assert q.answer == A.CANNOT_TELL and q.counts["cannot_tell"] == 1


@pytest.mark.parametrize("fmt", A.FORMATS)
def test_cli_links_by_default_and_can_be_turned_off(
    tmp_path: Path, fmt: str, capsys: pytest.CaptureFixture[str]
) -> None:
    m = Mint()
    ev = _folder(tmp_path, {"1.json": m.payment(1, 20000, 100), "2.json": m.payment(2, 15000, 400)})
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps(_keys()), encoding="utf-8")
    assert main(["assess", str(ev), "--trusted-keys", str(keys), "--format", fmt]) == 1
    linked = capsys.readouterr().out
    assert "LK04" in linked
    assert ('"enabled": true' if fmt == "json" else "Read together (--link-payments)") in linked
    code = main(["assess", str(ev), "--trusted-keys", str(keys), "--format", fmt, "--jobs", "2"])
    assert code == 1
    assert _unstamp(capsys.readouterr().out) == _unstamp(linked)  # --jobs changes nothing
    assert main(["assess", str(ev), "--trusted-keys", str(keys), "--no-link-payments"]) == 3
    assert "--no-link-payments" in capsys.readouterr().out


def _unstamp(text: str) -> str:
    import re

    return re.sub(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", "TIME", text)


def test_json_scope_linking_validates(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    from importlib import resources

    schema = json.loads(
        resources.files("ap2_evidence")
        .joinpath("schemas/assessment.schema.json")
        .read_text("utf-8")
    )
    b = Mint().payment(1, 10000, 100)
    again = copy.deepcopy(b)
    again["payment_receipt"] = _second_receipt(b, "pay-again")
    ev = _folder(tmp_path, {"first.json": b, "second.json": again})
    for extra in ([], ["--no-link-payments"]):
        main(["assess", str(ev), "--format", "json", *extra])
        d = json.loads(capsys.readouterr().out)
        jsonschema.validate(d, schema)
        assert d["scope"]["linking"]["enabled"] is (not extra)
        assert d["scope"]["options"]["link_payments"] is (not extra)
        scopes = {q["id"]: q["scope"] for q in d["questions"]}
        assert scopes["single_use"] == "set"
