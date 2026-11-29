"""Findings of the second review round (first-time user and adversarial reviewer).

One test or more per finding: outputs never replace inputs; files in a folder that are not
assessed; distinct payments; pinned keys that do not match; set-level findings in roles;
observed wording instead of blame; a fix list that reads on its own; linked reports that agree
with themselves; the three CM35 reason codes; one-line errors; the --skew bound; console output
through a pipe.
"""

from __future__ import annotations

import copy
import io
import json
import os
import re
from pathlib import Path
from typing import Any

import pytest

from ap2_evidence import assess as A
from ap2_evidence import batch as B
from ap2_evidence import checks as C
from ap2_evidence import cliopts, fileio
from ap2_evidence.bundle import load_trusted_keys
from ap2_evidence.cli import build_parser, main
from ap2_evidence.constraints import eval_line_items
from ap2_evidence.demo import DemoBuilder
from ap2_evidence.report import FAIL, LIMITS, NOTHING_MORE, Report, plain_text
from ap2_evidence.verify import verify_bundle
from helpers import KEYS, NOW, build, run_cli, trusted_for, verify
from test_assess import disclosure_swap, drop, run, tamper_amount, write
from test_assess_linked import _assess
from test_ledger import Mint, _second_receipt

FX = Path(__file__).parent / "fixtures" / "upstream-sdk"


def _keys_file(tmp_path: Path) -> Path:
    p = tmp_path / "keys.json"
    p.write_text(json.dumps(build()["keys"]), encoding="utf-8")
    return p


# --------------------------------------------------------------------------- 1. outputs


def test_assess_out_never_replaces_a_bundle_in_the_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    one = tmp_path / "one"
    target = write(one, "b.json", build())
    before = target.read_bytes()
    code = main(["assess", str(one), "--out", str(one / "b.json"), "--format", "html"])
    assert code == 2
    err = capsys.readouterr().err
    assert "writing it would destroy the input" in err and "b.json" in err
    assert target.read_bytes() == before


def test_verify_outputs_never_replace_a_bundle_in_the_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    one = tmp_path / "one"
    target = write(one, "b.json", build())
    write(one, "c.json", build(mutate=tamper_amount))
    before = target.read_bytes()
    for flag in ("--out", "--summary-csv"):
        assert main(["verify", str(one), flag, str(target)]) == 2
        assert "would destroy the input" in capsys.readouterr().err
    assert target.read_bytes() == before


@pytest.mark.skipif(os.name != "nt", reason="file names are case-insensitive on Windows only")
def test_output_check_ignores_case_on_windows(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    one = tmp_path / "one"
    target = write(one, "b.json", build())
    before = target.read_bytes()
    assert main(["assess", str(one), "--out", str(one / "B.JSON")]) == 2
    assert "would destroy the input" in capsys.readouterr().err
    assert target.read_bytes() == before


def test_out_dir_report_never_replaces_an_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ev = tmp_path / "ev"
    write(ev, "a.json", build())
    victim = write(ev, "a.report.json", build())  # a bundle that happens to have that name
    before = victim.read_bytes()
    code = main(["verify", str(ev), "--out-dir", str(ev), "--format", "json", "--force"])
    assert code == 2
    assert "would write the report a.report.json over" in capsys.readouterr().err
    assert victim.read_bytes() == before


def test_out_may_replace_a_summary_of_an_earlier_run(tmp_path: Path) -> None:
    """A file that is plainly not a bundle (an earlier summary) is not an input that counts."""
    ev = tmp_path / "ev"
    write(ev, "a.json", build())
    summary = ev / "summary.json"
    for _ in range(2):
        assert main(["verify", str(ev), "--format", "json", "--out", str(summary)]) in (0, 3)
    assert json.loads(summary.read_text(encoding="utf-8"))["summary_version"] == "1"


def test_demo_refuses_a_folder_before_printing_anything(tmp_path: Path) -> None:
    p = run_cli("demo", "--save-bundle", str(tmp_path))
    assert p.returncode == 2
    assert p.stderr.count(b"\n") == 1 and b"is a folder" in p.stderr
    assert b"ap2-evidence demo:" not in p.stderr


def test_inspect_out_never_replaces_its_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = write(tmp_path, "b.json", build())
    assert main(["inspect", str(f), "--out", str(f)]) == 2
    assert "would destroy the input" in capsys.readouterr().err


# --------------------------------------------------------------------------- 2a. not assessed


def _unversioned(b: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(b)
    out.pop("bundle_version")
    return out


def test_a_bundle_without_bundle_version_prevents_no_defects(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    write(ev, "good.json", build())
    write(ev, "lost.json", _unversioned(build(mutate=tamper_amount)))
    a = run(ev)
    assert a.statement == A.NOT_READY and a.exit_code == 2
    # the only reason is a file that could not be read: the statement says that first
    assert a.statement_text.startswith(
        "Not ready: 1 file in the folder could not be read or assessed as evidence"
    )
    text = A.render_text(a)
    assert "Not assessed (1)" in text and "lost.json" in text
    assert "it has checkout_mandate, payment_mandate" in re.sub(r"\s+", " ", text)


def test_plainly_not_a_bundle_is_ignored_and_listed(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    write(ev, "good.json", build())
    write(ev, "keys.json", build()["keys"])
    write(ev, "list.json", [1, 2, 3])
    a = run(ev)
    assert a.statement == A.NO_DEFECTS and a.exit_code == 0
    text = re.sub(r"\s+", " ", A.render_text(a))
    assert "Ignored (2)" in text and "keys.json" in text and "list.json" in text


def test_exclude_leaves_a_file_out_on_purpose(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ev = tmp_path / "ev"
    write(ev, "good.json", build())
    write(ev, "Lost.json", _unversioned(build()))
    keys = _keys_file(tmp_path)
    assert main(["assess", str(ev), "--trusted-keys", str(keys)]) == 2
    capsys.readouterr()
    assert main(["assess", str(ev), "--trusted-keys", str(keys), "--exclude", "lost*"]) == 0
    out = re.sub(r"\s+", " ", capsys.readouterr().out)
    assert "OVERALL: NO DEFECTS FOUND IN THIS SAMPLE" in out
    assert "Left out on purpose (1, --exclude)" in out and "Lost.json" in out


def test_verify_folder_reports_a_lost_bundle_version(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    write(ev, "good.json", build())
    write(ev, "lost.json", _unversioned(build()))
    write(ev, "keys.json", build()["keys"])
    result = B.run(B.collect([str(ev)], False), verify_bundle)
    rows = {Path(r.file).name: r for r in result.rows}
    assert rows["lost.json"].verdict == B.ERROR and "bundle_version" in (
        rows["lost.json"].error or ""
    )
    assert [Path(s["file"]).name for s in result.skipped] == ["keys.json"]
    assert result.exit_code == 2


def test_looks_like_bundle_rule() -> None:
    assert B.looks_like_bundle({"payment_mandate": "x"})
    assert B.looks_like_bundle({"bundleVersion": "ap2-evidence/1"})
    assert B.looks_like_bundle({"Bundle-Version": 1})
    assert B.looks_like_bundle({"mandate_issuer": []}) is None  # a keys file
    assert B.looks_like_bundle({"summary_version": "1", "bundles": []}) is None
    assert B.looks_like_bundle({"assessment_version": "1"}) is None


# --------------------------------------------------------------------------- 2b. copies


def test_copies_count_as_one_distinct_payment(tmp_path: Path) -> None:
    b = Mint().payment(1, 10000, 100)
    ev = tmp_path / "ev"
    for i in range(20):
        write(ev, f"copy{i:02d}.json", b)
    a = _assess(ev)
    assert a.payments == 1
    assert "20 of 20 files, holding 1 of 1 distinct payment," in a.statement_text
    alone = _assess(ev, link_payments=False)
    assert alone.payments is None
    assert "read one by one (--no-link-payments)" in alone.statement_text


# --------------------------------------------------------------------------- 2c. pinned keys


def test_pinned_key_that_does_not_match_is_said_first(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    write(ev, "card.json", json.loads((FX / "card" / "bundle.json").read_text("utf-8")))
    wrong = json.loads((FX / "card" / "trusted_keys.json").read_text("utf-8"))
    other = build()["keys"]  # the demo's keys: valid keys, but not the ones that signed
    wrong["mandate_issuer"] = other["mandate_issuer"]
    a = run(ev, trusted=load_trusted_keys(json.dumps(wrong)))
    q = next(x for x in a.answers if x.question.id == "issuer_key_pinned")
    # a pinned key was used, but the signature did not verify with it: not a bare Yes
    assert q.answer == A.CANNOT_TELL
    assert "verified with a key you pinned" in q.question.text
    assert q.note and "count as cannot tell" in q.note
    assert q.note and "does not match the key that signed these files" in q.note
    f = next(f for f in a.findings if f.check_id == "CM03")
    assert f.what_is_wrong.startswith(
        "The key you pinned for the mandate issuer does not match the key that signed these "
        "files: check that you pinned the right key."
    )
    assert f.key == "CM03:signature_invalid:pinned"


# --------------------------------------------------------------------------- 2d. roles


def _without(b: dict[str, Any], member: str) -> dict[str, Any]:
    out = copy.deepcopy(b)
    out.pop(member)
    return out


def _paid_twice(ev: Path) -> None:
    """One checkout paid twice (p1 and p2), with a copy of p1, p1 without its receipt, and a
    third authorisation for the checkout (p3) that shows no payment of its own."""
    m = Mint(constraints=())
    p1 = m.builder(1, 10000, 100).build().bundle
    b2 = m.builder(1, 10000, 300)  # the same checkout, a second payment authorisation
    b2.payment_receipt["payment_id"] = "pay-second"
    p3 = m.builder(1, 10000, 500).build().bundle
    del p3["payment_receipt"]
    write(ev, "p1.json", p1)
    write(ev, "p1-copy.json", p1)
    write(ev, "p2.json", b2.build().bundle)
    write(ev, "no_receipt.json", _without(p1, "payment_receipt"))
    write(ev, "p3.json", p3)


_MINT_KEYS = load_trusted_keys(json.dumps(trusted_for(DemoBuilder(keys=KEYS, now=NOW))))


def test_checkout_paid_twice_names_the_files_in_roles(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    _paid_twice(ev)
    a = run(ev, trusted=_MINT_KEYS)
    lk03 = [f for f in a.findings if f.check_id == "LK03"]
    # one finding for the checkout: p3's warning (paid twice elsewhere) is part of it
    assert len(lk03) == 1 and lk03[0].group == A.MUST, [(f.group, f.reason) for f in lk03]
    f = lk03[0]
    assert f.heading == (
        "One checkout was paid 2 times, under separate payment authorisations, and the payment "
        "processor reports each payment as successful"
    )
    flat = re.sub(r"\s+", " ", f.what_is_wrong)
    payments, _, others = flat.partition("Other files")
    assert "p1-copy.json = " in payments and "p2.json" in payments
    assert "no_receipt.json" not in payments and "p3.json" not in payments
    assert "no_receipt.json" in others and "p3.json" in others
    assert f.scope == "set" and set(f.bundles) == {
        str(ev / n) for n in ("p1.json", "p1-copy.json", "p2.json", "no_receipt.json", "p3.json")
    }
    # every file's checkout was paid twice, p3's by the others: no for all five
    single = next(x for x in a.answers if x.question.id == "single_use")
    assert single.counts["no"] == 5 and single.counts["cannot_tell"] == 0
    # p1, its copy and p1 without its receipt are one payment; p2 and p3 are one each
    assert a.payments == 3  # p1, p2 and p3 (an authorisation without a payment of its own)


def test_lk02_warning_is_part_of_the_lk03_failure_of_the_same_set(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    _paid_twice(ev)
    p1 = json.loads((ev / "p1.json").read_text("utf-8"))
    again = copy.deepcopy(p1)
    again["payment_receipt"] = _second_receipt(p1, "pay-retry", status="Declined")
    write(ev, "p1-declined.json", again)
    a = run(ev, trusted=_MINT_KEYS)
    assert not [f for f in a.findings if f.check_id == "LK02"]
    f = next(f for f in a.findings if f.check_id == "LK03")
    assert f.check_ids == ["LK03", "LK02"] and str(ev / "p1-declined.json") in f.bundles
    assert "(LK02, a warning)" in f.what_is_wrong


def test_linked_report_of_a_bundle_without_its_own_payment(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    _paid_twice(ev)
    result = B.run(
        B.collect([str(ev)], False),
        lambda b: verify_bundle(b, trusted_keys=_MINT_KEYS),
        reverify=lambda b, h: verify_bundle(b, trusted_keys=_MINT_KEYS, history=h),
    )
    reps = {Path(row.file).name: row.verification for row in result.rows}
    # p1 without its receipt holds the authorisation that p1 paid: FAILED with the payments
    nr = reps["no_receipt.json"]
    assert nr is not None and nr.verdict == "FAILED"
    lk03 = next(c for c in nr.link_checks if c.id == "LK03")
    assert (lk03.status, lk03.reason) == ("FAIL", "checkout_paid_twice")
    where = f"The payments for this checkout are in {ev / 'p1-copy.json'}, {ev / 'p2.json'}."
    assert plain_text(lk03, nr).endswith(where)
    # p3 shows no payment of its own: a warning, its verdict is the one it has alone
    p3 = reps["p3.json"]
    assert p3 is not None and p3.verdict == p3.linked["verdict_alone"]  # type: ignore[index]
    c = next(c for c in p3.link_checks if c.id == "LK03")
    assert (c.status, c.reason) == ("WARN", "checkout_paid_twice_elsewhere")
    assert "does not show a payment of its own" in re.sub(r"\s+", " ", p3.to_text())


# --------------------------------------------------------------------------- 2e. wording


def test_no_sentence_blames_a_party() -> None:
    texts = [rt.plain for rt in C.REASONS.values()] + [rt.plain for rt in C.CHECK_REASONS.values()]
    texts += [d.why for d in C.REGISTRY.values()]
    for t in texts:
        assert "supplied altered" not in t and "manipulated" not in t, t
    r = verify(build(post=disclosure_swap))
    assert "Whoever" not in r.meaning and "does not match what was signed" in r.meaning


# --------------------------------------------------------------------------- 3. fix list


def test_every_reason_that_can_be_a_finding_has_a_change() -> None:
    for cid, codes in C.CHECK_RESULTS.items():
        assert cid in C.REGISTRY or cid in C.LINK_REGISTRY, cid
        for code in codes:
            assert code in C.REASONS or (cid, code) in C.CHECK_REASONS, (cid, code)
            if code in C.NO_FIX:
                assert C.fix_for(cid, code) is None
                continue
            fx = C.fix_for(cid, code)
            assert fx is not None, (cid, code)
            assert "{" not in fx.change and "{" not in fx.who, (cid, code, fx)
            assert fx.change != A._FAIL_CHANGE
    for code in C.FIXES:
        assert code in C.REASONS or any(code == r for _c, r in C.CHECK_REASONS), code
    assert set(C.PLAIN_TITLES) == set(C.REGISTRY) | set(C.LINK_REGISTRY)


def test_fixture_results_are_in_the_table() -> None:
    from ap2_evidence.bundle import parse_bundle_text

    generic = {"blocked", "missing_artifact", "not_applicable", "internal_error"}
    seen: set[tuple[str, str]] = set()
    for p in sorted((Path(__file__).parent / "fixtures").rglob("bundle*.json")):
        try:
            b = parse_bundle_text(p.read_bytes())
        except Exception:  # noqa: BLE001 - not every fixture is a bundle
            continue
        keys = p.parent / "trusted_keys.json"
        kw: dict[str, Any] = {}
        if keys.is_file():
            kw["trusted_keys"] = load_trusted_keys(keys.read_text("utf-8"))
        for c in verify_bundle(b, **kw).checks:
            if c.status != "PASS" and c.reason not in generic:
                seen.add((c.id, c.reason or ""))
    missing = sorted(x for x in seen if x[1] not in C.CHECK_RESULTS.get(x[0], ()))
    assert not missing, missing


def test_fix_list_items_read_on_their_own(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    write(ev, "a.json", build(mutate=tamper_amount))
    write(ev, "b.json", build(post=drop("payment_receipt")))
    a = run(ev)
    for _g, items in a.fix_list():
        for f in items:
            parts = A.fix_parts(f)
            assert parts[0].startswith(f"{f.id} (")
            assert parts[1].startswith("Found: ")
            assert any(p.startswith(("What to change: ", "Next step: ")) for p in parts)
    pm32 = next(f for f in a.findings if f.check_id == "PM32")
    item = A.fix_item(pm32)
    assert "expected: the amount is within the user's limit." in item
    assert "Find out which part of your system" not in item
    assert "Who can change it: the agent provider." in item


@pytest.mark.parametrize("fmt", A.FORMATS)
def test_glossary_in_every_format(tmp_path: Path, fmt: str) -> None:
    ev = tmp_path / "ev"
    write(ev, "a.json", build())
    out = A.render(run(ev), fmt)
    for term, _d in A.GLOSSARY:
        assert term in out, term
    assert "Pinned key" in out and "Withheld" in out


def test_should_fix_heading_names_what_the_group_holds(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    write(ev, "a.json", build())
    a = run(ev, trusted=None)  # keys only from inside the bundle
    items = [f for g, fs in a.fix_list() if g == A.SHOULD for f in fs]
    rule = A.group_rule(A.SHOULD, items)
    assert "keys from inside the bundle" in rule and "warnings" not in rule


def test_no_version_specific_sentence_in_the_limits() -> None:
    for text in LIMITS + list(A.CANNOT_TELL_ITEMS):
        assert not re.search(r"\bin 0\.\d\b|\bin version 0", text), text


# --------------------------------------------------------------------------- 4. linked reports


def _linked_reports(tmp_path: Path) -> dict[str, Any]:
    b = Mint().payment(1, 10000, 100)
    again = copy.deepcopy(b)
    again["payment_receipt"] = _second_receipt(b, "pay-again")
    ev = tmp_path / "ev"
    write(ev, "first.json", b)
    write(ev, "second.json", again)
    out = tmp_path / "out"
    main(["verify", str(ev), "--link-payments", "--out-dir", str(out)])
    main(
        ["verify", str(ev), "--link-payments", "--out-dir", str(tmp_path / "md"), "--format", "md"]
    )
    return {
        "text": (out / "second.report.txt").read_text("utf-8"),
        "md": (tmp_path / "md" / "second.report.md").read_text("utf-8"),
    }


def test_linked_report_agrees_with_itself(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    r = _linked_reports(tmp_path)
    capsys.readouterr()
    text = r["text"]
    assert "VERDICT: FAILED" in text
    assert "(checks of this bundle alone); checks across bundles: pass" in text
    assert re.search(r"checks across bundles: pass \d+, fail 1", text)
    heads = [ln for ln in text.splitlines() if re.match(r"\d+\. ", ln)]
    assert heads[:3] == [
        "1. Conclusion",
        "2. Across bundles (read together with --link-payments)",
        "3. Broken links in this bundle alone (0)",
    ]
    flat = re.sub(r"\s+", " ", text)
    assert (
        "None in this bundle alone. The bundle is FAILED because of a check across bundles" in flat
    )
    assert NOTHING_MORE.split(";")[0] not in flat
    assert "or more money, than it allows" not in flat
    assert C.LINK_MEANINGS[("LK02", "closed_mandate_reused")][:60] in flat
    assert "## 3. Broken links in this bundle alone (0)" in r["md"]


def test_batch_summary_fail_column_counts_checks_across_bundles(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    b = Mint().payment(1, 10000, 100)
    again = copy.deepcopy(b)
    again["payment_receipt"] = _second_receipt(b, "pay-again")
    ev = tmp_path / "ev"
    write(ev, "first.json", b)
    write(ev, "second.json", again)
    main(["verify", str(ev), "--link-payments"])
    rows = [ln for ln in capsys.readouterr().out.splitlines() if "second.json" in ln]
    assert rows and re.match(r"FAILED\s+-\s+\S+\s+1\s", rows[0]), rows


def test_nothing_more_never_follows_a_failed_verdict() -> None:
    r = verify(build(mutate=tamper_amount))
    assert r.verdict == "FAILED"
    assert NOTHING_MORE not in r.effective_next_steps()
    empty = Report(r.checks, r.evidence, r.inputs, r.options, r.generated_at)
    assert NOTHING_MORE not in empty.effective_next_steps()


# --------------------------------------------------------------------------- 5. CM35


def _items(*reqs: tuple[list[Any], int]) -> dict[str, Any]:
    return {
        "type": "checkout.line_items",
        "items": [
            {"id": f"r{i}", "acceptable_items": acc, "quantity": q}
            for i, (acc, q) in enumerate(reqs)
        ],
    }


class _Hidden(list):  # type: ignore[type-arg]
    """An SD array with undisclosed entries, as the resolver gives it."""

    def __init__(self, items: list[Any], hidden: int) -> None:
        super().__init__(items)
        self.hidden = hidden


_CART = [{"item": {"id": "sku_x"}, "quantity": 1}]


def test_cm35_none_revealed_when_nothing_is_shown() -> None:
    out = eval_line_items(_items((_Hidden([], 2), 1)), _CART)
    assert (out.status, out.reason) == ("FAIL", "none_revealed")


def test_cm35_item_not_revealed_when_some_are_hidden() -> None:
    out = eval_line_items(_items((_Hidden([{"id": "sku_y"}], 1), 1)), _CART)
    assert (out.status, out.reason) == ("FAIL", "item_not_revealed")
    assert "may be one of them" in out.detail


def test_cm35_item_not_acceptable_only_when_nothing_is_hidden() -> None:
    out = eval_line_items(_items(([{"id": "sku_y"}], 1)), _CART)
    assert (out.status, out.reason) == ("FAIL", "item_not_acceptable")
    # empty: any item, as the SDK reads it; a warning because the specification text is silent
    empty = eval_line_items(_items(([], 1)), _CART)
    assert (empty.status, empty.reason) == ("WARN", "empty_acceptable_items")
    # one empty requirement lets every item through, also one no other requirement lists
    cart = [*_CART, {"item": {"id": "sku_y"}, "quantity": 1}]
    both = eval_line_items(_items(([{"id": "sku_y"}], 1), ([], 1)), cart)
    assert (both.status, both.reason) == ("WARN", "empty_acceptable_items")
    assert "no checkout item is rejected" in both.detail


def test_cm35_on_the_redacted_upstream_fixture() -> None:
    b = json.loads((FX / "v_redact" / "bundle.json").read_text("utf-8"))
    keys = load_trusted_keys((FX / "v_redact" / "trusted_keys.json").read_text("utf-8"))
    r = verify_bundle(b, trusted_keys=keys)
    assert r.verdict == "FAILED"
    assert (r.check("CM35").status, r.check("CM35").reason) == (FAIL, "none_revealed")
    assert r.check("CM34").reason == "none_revealed"


def test_explain_lists_the_cm35_reason_codes(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["explain", "CM35"]) == 0
    out = capsys.readouterr().out
    for code in ("item_not_acceptable", "item_not_revealed", "none_revealed"):
        assert f"- {code}:" in out
    assert "What to change:" in out


# --------------------------------------------------------------------------- 6. errors, options


def test_link_payments_errors_name_the_real_problem(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["verify", str(tmp_path / "missing"), "--link-payments"]) == 2
    assert "not found" in capsys.readouterr().err
    f = write(tmp_path, "one.json", build())
    assert main(["verify", str(f), "--link-payments"]) == 2
    err = capsys.readouterr().err
    assert "needs more than one bundle" in err and "one bundle file" in err


@pytest.mark.parametrize("kind", ["empty", "plain.txt", "notbundle.json", "missing"])
def test_nothing_to_assess_is_a_one_line_error(tmp_path: Path, kind: str) -> None:
    target = tmp_path / kind
    if kind == "empty":
        target.mkdir()
    elif kind == "plain.txt":
        target.write_text("hello", encoding="utf-8")
    elif kind == "notbundle.json":
        target.write_text(json.dumps({"a": 1}), encoding="utf-8")
    p = run_cli("assess", str(target))
    assert p.returncode == 2
    assert p.stdout == b""
    assert p.stderr.startswith(b"ap2-evidence: error: ") and p.stderr.count(b"\n") == 1


def test_assess_one_bundle_file_is_assessed(tmp_path: Path) -> None:
    f = write(tmp_path, "one.json", build())
    p = run_cli("assess", str(f), "--format", "json")
    assert p.returncode in (0, 3)
    assert json.loads(p.stdout)["scope"]["files"] == 1


def test_link_and_no_link_are_exclusive(tmp_path: Path) -> None:
    write(tmp_path / "one", "b.json", build())
    p = run_cli("assess", str(tmp_path / "one"), "--link-payments", "--no-link-payments")
    assert p.returncode == 2 and b"not allowed with argument" in p.stderr


def test_skew_is_bounded(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = write(tmp_path, "b.json", build())
    assert main(["verify", str(f), "--skew", "999999999"]) == 2
    assert f"more than {cliopts.MAX_SKEW} seconds" in capsys.readouterr().err
    assert main(["verify", str(f), "--skew", str(cliopts.MAX_SKEW)]) in (0, 3)
    out = capsys.readouterr().out
    assert f"Clock skew allowed: {cliopts.MAX_SKEW} seconds (the default is 300)" in out
    assert main(["verify", str(f)]) in (0, 3)
    assert "Clock skew allowed" not in capsys.readouterr().out
    assert main(["assess", str(tmp_path), "--skew", "600"]) in (0, 3)
    head = "\n".join(capsys.readouterr().out.splitlines()[:6])
    assert "Clock skew allowed: 600 seconds" in head


def test_help_points_to_the_published_docs(capsys: pytest.CaptureFixture[str]) -> None:
    for argv in (["assess", "--help"], ["verify", "--help"], ["--help"]):
        with pytest.raises(SystemExit):
            build_parser().parse_args(argv)
        out = capsys.readouterr().out
        if argv == ["--help"]:
            assert not re.search(r"\bdocs/[a-z-]+\.md", out)
            continue
        assert "https://github.com/lifst-coder/ap2-evidence/blob/main/docs/" in out
        assert not re.search(r"(?<!/)docs/[a-z-]+\.md", out.replace("blob/main/docs/", ""))


# --------------------------------------------------------------------------- 7. console


LF = chr(10)


class _Pipe(io.TextIOWrapper):
    def isatty(self) -> bool:
        return False


def test_legacy_code_page_pipe_degrades_to_escapes(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = io.BytesIO()
    stream = _Pipe(raw, encoding="cp949", errors="strict", newline=LF)
    monkeypatch.delenv("PYTHONIOENCODING", raising=False)
    monkeypatch.setattr("sys.stdout", stream)
    monkeypatch.setattr("sys.stderr", io.StringIO())
    fileio.safe_stream_setup()
    stream.write("파일.json\n")
    stream.flush()
    assert raw.getvalue() == b"\\ud30c\\uc77c.json\n"


def test_utf8_pipe_is_left_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = io.BytesIO()
    stream = _Pipe(raw, encoding="utf-8", newline=LF)
    monkeypatch.delenv("PYTHONIOENCODING", raising=False)
    monkeypatch.setattr("sys.stdout", stream)
    monkeypatch.setattr("sys.stderr", io.StringIO())
    fileio.safe_stream_setup()
    stream.write("파일\n")
    stream.flush()
    assert raw.getvalue() == "파일\n".encode()


def test_same_path_compares_real_paths(tmp_path: Path) -> None:
    a = write(tmp_path, "a.json", build())
    assert fileio.same_path(str(a), str(tmp_path / "." / "a.json"))
    link = tmp_path / "link.json"
    try:
        os.symlink(a, link)
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symbolic links here")
    assert fileio.same_path(str(a), str(link))


def test_every_reason_the_ledger_reports_is_in_the_tables() -> None:
    """A reason code added to the ledger must have its wording, its change and its meaning."""
    import ast
    import inspect

    from ap2_evidence import ledger

    generic = {"blocked", "not_applicable", "internal_error", "unspecified"}
    found: set[tuple[str, str]] = set()
    for node in ast.walk(ast.parse(inspect.getsource(ledger))):
        if not (isinstance(node, ast.Call) and getattr(node.func, "id", "") == "_result"):
            continue
        first, *rest = node.args
        if isinstance(first, ast.Constant) and len(rest) >= 3:
            code = rest[2]
            if isinstance(code, ast.Constant):
                found.add((str(first.value), str(code.value)))
    assert ("LK03", "checkout_paid_twice_elsewhere") in found
    for cid, code in found:
        if code in generic:
            continue
        assert code in C.CHECK_RESULTS[cid], (cid, code)
        assert (cid, code) in C.CHECK_REASONS, (cid, code)
        assert C.fix_for(cid, code) is not None, (cid, code)
        assert C.PLAIN_TITLES[cid]
        status = "FAIL" if code in ("closed_mandate_reused", "checkout_paid_twice") else "WARN"
        if status == "FAIL":
            assert (cid, code) in C.LINK_MEANINGS, (cid, code)
    # LK04 takes PM39's codes: every one that can FAIL has a meaning
    for code in ("budget_exceeded", "occurrences_exceeded", "currency_mismatch"):
        assert ("LK04", code) in C.LINK_MEANINGS and code in C.CHECK_RESULTS["LK04"]
    # the relation strings are defined once, in the ledger, and the assessment uses them
    assert {"identical file", "same mandates and receipts", "same payment"} == set(
        ledger.COPY_RELATIONS
    )
    # files with one payment id and different outcomes are related, but not one payment
    assert ledger.REL_OTHER_OUTCOME in ledger.RELATIONS
    assert ledger.REL_OTHER_OUTCOME not in ledger.COPY_RELATIONS
