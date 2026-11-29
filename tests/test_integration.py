"""The three features as one tool: shared options, help, errors, and the shared fixes.

Covers the presence map (an unsigned JSON receipt is in the bundle, not missing), the
machine-readable receipt reference form on CR04 / PR04, ``batch.run`` keeping the reports,
the help of every subcommand, the one-line error format and the exit-code table.
"""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from ap2_evidence import batch, cli, describe, report
from ap2_evidence.demo import DemoBuilder, build_demo_bundle
from ap2_evidence.verify import verify_bundle
from helpers import ROOT, run_cli

SUBCOMMANDS = ("demo", "verify", "assess", "record", "pack", "inspect", "explain")


# --------------------------------------------------------------------------- task C


def _unsigned_payment_receipt_no_checkout_receipt() -> dict[str, Any]:
    b = build_demo_bundle(None)
    del b["checkout_receipt"]
    b["payment_receipt"] = {"status": "Success", "payment_id": "p-1"}
    return b


def test_unsigned_json_receipt_is_not_reported_missing() -> None:
    r = verify_bundle(_unsigned_payment_receipt_no_checkout_receipt())
    b02 = r.check("B02")
    assert b02.reason == "missing_artifact"
    assert r.inputs["payment_receipt"] is None  # the JSON form is unchanged
    assert r.missing_artifacts() == ["checkout_receipt"]
    assert report.plain_text(b02, r) == "The Checkout Receipt is not in the bundle."
    steps = r.effective_next_steps()
    assert "Ask the merchant for the Checkout Receipt." in steps
    assert "Ask the payment processor for the Payment Receipt." not in steps
    assert "Ask the payment processor for the Payment Receipt as a signed receipt." in steps
    text = r.to_text()
    assert "the Payment Receipt are not in the bundle" not in text
    assert "Payment Receipt is missing" not in text


def test_presence_map_matches_b02_for_every_member() -> None:
    full = build_demo_bundle(None)
    for member in ("checkout_mandate", "payment_mandate", "checkout_receipt", "payment_receipt"):
        b = dict(full)
        del b[member]
        r = verify_bundle(b)
        assert r.missing_artifacts() == [member]
        assert member in r.check("B02").detail.split(";")[0]
    nulls = dict(full, payment_receipt=None)
    assert verify_bundle(nulls).missing_artifacts() == ["payment_receipt"]
    assert verify_bundle(full).missing_artifacts() == []


def test_report_without_presence_map_falls_back_to_inputs() -> None:
    r = verify_bundle(_unsigned_payment_receipt_no_checkout_receipt())
    r.present = None
    assert r.missing_artifacts() == ["checkout_receipt", "payment_receipt"]


# --------------------------------------------------------------------------- reference form


def _receipt_checks(form: str) -> dict[str, Any]:
    b = DemoBuilder()
    b.reference_form["payment"] = form
    r = verify_bundle(b.build().bundle)
    return {c["id"]: c for c in r.to_dict()["checks"]}


def test_reference_form_is_machine_readable_and_additive() -> None:
    sdk = _receipt_checks("sdk")
    assert sdk["PR04"]["status"] == "PASS" and sdk["PR04"]["reference_form"] == "sdk"
    prose = _receipt_checks("prose")
    assert prose["PR04"]["status"] == "PASS" and prose["PR04"]["reference_form"] == "prose"
    # every other result has exactly the members it had before
    for cid, c in prose.items():
        if cid not in ("CR04", "PR04"):
            assert "reference_form" not in c, cid
    keys = set(sdk["CM01"])
    assert keys == {
        "id",
        "group",
        "title",
        "status",
        "required",
        "detail",
        "hint",
        "expected",
        "actual",
        "spec_ref",
        "blocked_by",
        "key_provenance",
        "reason",
    }


def test_reference_form_absent_when_the_reference_fails() -> None:
    from ap2_evidence.demo import build_demo_bundle as demo

    r = verify_bundle(demo("receipt"))
    pr04 = next(c for c in r.to_dict()["checks"] if c["id"] == "PR04")
    assert pr04["status"] == "FAIL" and "reference_form" not in pr04


def test_report_with_reference_form_validates() -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(
        resources.files("ap2_evidence").joinpath("schemas/report.schema.json").read_text("utf-8")
    )
    for form in ("sdk", "prose"):
        b = DemoBuilder()
        b.reference_form["payment"] = form
        jsonschema.validate(verify_bundle(b.build().bundle).to_dict(), schema)


# --------------------------------------------------------------------------- shared helpers


def test_public_helpers_replace_private_imports() -> None:
    assert callable(report.undermines_one)
    assert callable(describe.receipt_steps)
    src = (ROOT / "src" / "ap2_evidence" / "assess.py").read_text("utf-8")
    src += (ROOT / "src" / "ap2_evidence" / "record.py").read_text("utf-8")
    for private in ("cli._", "_undermines_one", "_receipt_steps", "from .cli import"):
        assert private not in src, private


def test_batch_run_keeps_reports(tmp_path: Path) -> None:
    (tmp_path / "a.json").write_text(json.dumps(build_demo_bundle(None)), encoding="utf-8")
    (tmp_path / "bad.json").write_text("{", encoding="utf-8")
    items = batch.collect([str(tmp_path)], False)
    result = batch.run(items, verify_bundle)
    reps = result.reports()
    assert len(reps) == len(result.rows) == 2
    by_file = {Path(r.file).name: r for r in result.rows}
    assert by_file["bad.json"].verification is None
    good = by_file["a.json"].verification
    assert good is not None and good.verdict == by_file["a.json"].verdict
    assert "verification" not in by_file["a.json"].to_dict()


# --------------------------------------------------------------------------- help and errors


def test_top_level_help_lists_every_subcommand_and_the_exit_codes() -> None:
    p = run_cli("--help")
    assert p.returncode == 0
    out = p.stdout.decode("ascii")  # ASCII only, so a cp949 console shows it
    for name in SUBCOMMANDS:
        assert f"\n    {name} " in out, name
    assert "exit codes of record check" in out and "  4  the signature is not valid" in out


@pytest.mark.parametrize("name", SUBCOMMANDS)
def test_every_subcommand_help_is_ascii(name: str) -> None:
    parser = cli.build_parser()
    sub = next(a for a in parser._actions if a.__class__.__name__ == "_SubParsersAction").choices[
        name
    ]  # type: ignore[union-attr]
    text = sub.format_help()
    text.encode("ascii")
    assert "Exit codes" in text or name == "record"
    assert "Exit codes" in text if name != "record" else "Exit codes" in sub.epilog


@pytest.mark.parametrize(
    "argv",
    [
        ["verify"],
        ["assess", "no-such-folder"],
        ["record"],
        ["record", "make", "x.json"],
        ["verify", "--bogus"],
        ["assess"],
    ],
)
def test_errors_are_one_line_with_exit_2(argv: list[str]) -> None:
    p = run_cli(*argv)
    assert p.returncode == 2
    err = p.stderr.decode("utf-8")
    assert err.startswith("ap2-evidence: error: ") and err.count("\n") == 1, err


def test_shared_options_mean_the_same_in_every_command() -> None:
    parser = cli.build_parser()
    subs = next(a for a in parser._actions if a.__class__.__name__ == "_SubParsersAction")
    choices: dict[str, Any] = subs.choices  # type: ignore[assignment]
    make = next(
        a for a in choices["record"]._actions if a.__class__.__name__ == "_SubParsersAction"
    ).choices["make"]

    def opts(p: Any) -> dict[str, tuple[Any, Any, Any]]:
        return {
            o: (a.dest, a.default, a.help)
            for a in p._actions
            for o in a.option_strings
            if o.startswith("--")
        }

    v, a, m = opts(choices["verify"]), opts(choices["assess"]), opts(make)
    shared = ("--trusted-keys", "--issuer-key", "--skew", "--at", "--require-pinned")
    for flag in shared + ("--expect-agent-key", "--prior-total", "--expect-checkout-aud"):
        assert v[flag][:2] == a[flag][:2] == m[flag][:2], flag
    for flag in shared:
        assert v[flag][2] == a[flag][2] == m[flag][2], flag
    assert v["--link-payments"][1] is False and a["--link-payments"][1] is True
    assert "--link-payments" not in m and "--expect-checkout-nonce" not in a


# --------------------------------------------------------------------------- explain


def test_explain_knows_the_checks_across_bundles(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["explain", "lk02"]) == 0
    assert capsys.readouterr().out.startswith("LK02: ")
    assert cli.main(["explain", "--list"]) == 0
    out = capsys.readouterr().out
    head, _, tail = out.partition("Across bundles")
    assert "LK0" not in head
    assert all(f"LK0{i}" in tail for i in range(1, 5))
    assert "assess" in tail.splitlines()[0]
