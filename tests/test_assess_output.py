"""Readiness assessment: rendering, untrusted strings, JSON schema, determinism, command line."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import unicodedata
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from ap2_evidence import assess as A
from ap2_evidence.batch import Batch, Row
from ap2_evidence.bundle import InputError
from ap2_evidence.verify import verify_bundle
from helpers import SRC, build
from test_assess import PINNED, STAMP, drop, run, tamper_amount, unsigned_payment_receipt, write

HOSTILE = [
    "<script>alert(1)</script>.json",
    "a\nOVERALL: NO DEFECTS FOUND IN THIS SAMPLE\n.json",
    "b\x1b[31mred\x1b[0m.json",
    "c‮gnp.json",
    "d | **bold** [link](http://x.example) `code`.json",
    "e &amp; &lt;b&gt; \"quoted\" 'single'.json",
    ("x " * 45) + "Answer: Yes FORGED.json",
    ("y " * 46) + "F1 [Must fix before relying on this evidence] FORGED.json",
]


def mixed_folder(tmp_path: Path) -> Path:
    ev = tmp_path / "ev"
    write(ev, "a_ok.json", build())
    write(ev, "b_amount.json", build(mutate=tamper_amount))
    write(ev, "c_no_receipt.json", build(post=drop("payment_receipt")))
    write(ev, "d_unsigned.json", build(post=unsigned_payment_receipt))
    write(ev, "e_broken.json", "{")
    return ev


def hostile_assessment() -> A.Assessment:
    bundle = build()
    bundle["note"] = "<b>note</b> ‮"
    rep = verify_bundle(bundle, trusted_keys=PINNED)
    rows = [Row(name, rep.verdict, rep.key_trust, rep.outcome) for name in HOSTILE]
    rows.append(Row("<img src=x>.json", "ERROR", error="<b>bad</b>\nVERDICT: VERIFIED"))
    reports: list[Any] = [rep] * len(HOSTILE) + [None]
    return A.assess(Batch(rows, []), reports, sources=["<i>dir</i>‮"], generated_at=STAMP)


# --------------------------------------------------------------------------- every format


@pytest.mark.parametrize("fmt", A.FORMATS)
def test_sections_in_order_and_limits_always_present(tmp_path: Path, fmt: str) -> None:
    a = run(mixed_folder(tmp_path))
    out = A.render(a, fmt)
    if fmt == "json":
        d = json.loads(out)
        assert d["cannot_tell"] == list(A.CANNOT_TELL_ITEMS)
        assert [g["group"] for g in d["fix_list"]] == list(A.GROUP_LABELS)
        return
    heads = [
        "1. Scope",
        "2. Overall statement",
        "3. Readiness questions",
        "4. Findings",
        "5. Fix list",
        "6. What this assessment cannot tell",
        "7. Words used in this assessment",
        "8. Appendix: one line per bundle",
    ]
    pos = [out.index(h) for h in heads]
    assert pos == sorted(pos)
    for item in A.CANNOT_TELL_ITEMS:
        assert item[:40] in out
    for label in A.GROUP_LABELS.values():
        assert label in out
    assert "Not ready" in out


@pytest.mark.parametrize("fmt", A.FORMATS)
def test_cannot_tell_section_even_for_empty_folder(tmp_path: Path, fmt: str) -> None:
    (tmp_path / "empty").mkdir()
    out = A.render(run(tmp_path / "empty"), fmt)
    assert A.CANNOT_TELL_ITEMS[0][:40] in out
    assert "Nothing to assess" in out


def test_text_body_is_indented_and_ascii_safe(tmp_path: Path) -> None:
    out = A.render_text(run(mixed_folder(tmp_path)))
    lines = out.splitlines()
    assert lines[2] == "OVERALL: NOT READY"
    for i, line in enumerate(lines):
        if not line or line.startswith(" "):
            continue
        # only the title, the statement line and the section headings start at column 0
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        assert i <= 2 or re.fullmatch(r"[1-8]\. .+", line) or set(line) <= {"-", "="}, line
        if re.fullmatch(r"[1-8]\. .+", line):
            assert set(nxt) == {"-"}


# --------------------------------------------------------------------------- untrusted strings


def test_hostile_names_cannot_inject_markup_or_forge_lines() -> None:
    a = hostile_assessment()
    text = A.render_text(a)
    md = A.render_markdown(a)
    html = A.render_html(a)
    js = A.render_json(a)
    for out in (text, md, html):
        assert not any(unicodedata.category(ch) in ("Cc", "Cf") and ch != "\n" for ch in out), (
            "control or format character in output"
        )
    # text: the statement line and labels cannot be imitated by a name
    lines = text.splitlines()
    starts = [ln.lstrip() for ln in lines]
    assert [s for s in starts if s.startswith("OVERALL")] == [lines[2]]
    assert lines[2] == "OVERALL: NOT READY"  # one row could not be read
    assert not any(s.startswith("Answer: Yes FORGED") for s in starts)
    assert not any(
        s.startswith("F1 [Must fix before relying on this evidence] FORGED") for s in starts
    )
    assert not any(s.startswith("VERDICT") for s in starts)
    assert "\\x1b[31m" in text and "\\u202e" in text
    # markdown: metacharacters escaped, no raw HTML, no live link
    assert re.search(r"(?<!\\)[<>]", md) is None, "unescaped angle bracket in Markdown"
    assert "\\<script\\>" in md
    assert "](http" not in md.replace("\\](", "")
    assert "\\*\\*bold\\*\\*" in md
    # html: everything escaped, nothing in an attribute, nothing loaded
    assert "<script" not in html and "<img" not in html and "<b>" not in html
    assert "&lt;script&gt;" in html and "&lt;img src=x&gt;" in html
    assert "href" not in html and "src=" not in html.replace("&lt;img src=x&gt;", "")
    assert "default-src 'none'" in html
    # json: ASCII only and valid
    assert js.isascii()
    json.loads(js)


def test_evidence_values_never_reach_the_assessment(tmp_path: Path) -> None:
    def hostile_merchant(b: Any) -> None:
        b.checkout_payload["merchant"]["name"] = "<script>alert('m')</script>‮EVIL"

    write(tmp_path / "ev", "x.json", build(mutate=hostile_merchant))
    a = run(tmp_path / "ev")
    for fmt in A.FORMATS:
        out = A.render(a, fmt)
        assert "alert(" not in out and "EVIL" not in out


def test_hostile_file_name_on_disk(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    # '<' and '>' are not allowed in Windows file names; a right-to-left override is
    write(ev, "x‮gnp &amp; [y](z) `q`.json", build())
    a = run(ev)
    assert a.files == 1
    for fmt in ("text", "md", "html"):
        out = A.render(a, fmt)
        assert "‮" not in out
    assert "&amp;amp;" in A.render_html(a)
    assert "\\[y\\](z)" in A.render_markdown(a)


# --------------------------------------------------------------------------- documentation


def test_doc_describes_every_question_and_fixed_word() -> None:
    from helpers import ROOT

    doc = (ROOT / "docs" / "readiness-assessment.md").read_text(encoding="utf-8")
    for q in A.QUESTIONS:
        assert f"| `{q.id}` |" in doc, q.id
    for word in (*A.ANSWERS, *A.STATEMENT_LABELS.values(), *A.GROUP_LABELS.values()):
        assert word in doc, word
    for item in A.CANNOT_TELL_ITEMS:
        assert item[-40:] in doc, item
    for target in re.findall(r"\]\(([a-z-]+\.md)(?:#[a-z-]+)?\)", doc):
        assert (ROOT / "docs" / target).is_file(), target
    banned = ("—", "dispute-proof", "compliant", "certified", "guarantee")
    assert not any(b in doc.lower() for b in banned)


def test_texts_avoid_claims_the_tool_cannot_back(tmp_path: Path) -> None:
    out = A.render_text(run(mixed_folder(tmp_path))).lower()
    for b in ("—", "dispute-proof", "compliant", "certified", "guarantee"):
        assert b not in out


# --------------------------------------------------------------------------- JSON schema


def _schema() -> dict[str, Any]:
    text = resources.files("ap2_evidence").joinpath("schemas", "assessment.schema.json")
    return json.loads(text.read_text(encoding="utf-8"))


def test_json_validates_against_schema(tmp_path: Path) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    validator = jsonschema.Draft202012Validator(_schema())
    (tmp_path / "empty").mkdir()
    for a in (run(mixed_folder(tmp_path)), run(tmp_path / "empty"), hostile_assessment()):
        validator.validate(json.loads(A.render_json(a)))


def test_schema_is_strict(tmp_path: Path) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    s = _schema()
    good = json.loads(A.render_json(run(mixed_folder(tmp_path))))
    bad_cases = []
    extra = json.loads(json.dumps(good))
    extra["score"] = 0.9
    bad_cases.append(extra)
    word = json.loads(json.dumps(good))
    word["questions"][0]["answer"] = "Mostly"
    bad_cases.append(word)
    group = json.loads(json.dumps(good))
    group["findings"][0]["group"] = "nice_to_have"
    bad_cases.append(group)
    for bad in bad_cases:
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(bad, s)


def test_no_numeric_score_or_percentage(tmp_path: Path) -> None:
    a = run(mixed_folder(tmp_path))
    d = json.loads(A.render_json(a))

    def keys(x: Any) -> list[str]:
        if isinstance(x, dict):
            return list(x) + [k for v in x.values() for k in keys(v)]
        if isinstance(x, list):
            return [k for v in x for k in keys(v)]
        return []

    words = {w for k in keys(d) for w in k.split("_")}
    assert not words & {"score", "percent", "percentage", "rate", "ratio"}
    texts = [a.statement_text, STAMP] + [f.in_a_dispute + f.what_is_wrong for f in a.findings]
    texts += [x.question.text + (x.note or "") for x in a.answers]
    assert not any("%" in t for t in texts)


# --------------------------------------------------------------------------- determinism


def test_output_is_deterministic_except_timestamp(tmp_path: Path) -> None:
    ev = mixed_folder(tmp_path)
    first = run(ev)
    second = A.assess_paths([str(ev)], trusted_keys=PINNED, generated_at="2030-05-05T05:05:05Z")
    for fmt in A.FORMATS:
        x = A.render(first, fmt)
        y = A.render(second, fmt).replace("2030-05-05T05:05:05Z", STAMP)
        assert x == y, fmt


# --------------------------------------------------------------------------- command line


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ap2-evidence")
    sub = parser.add_subparsers(dest="command")
    A.add_parser(sub)
    return parser


def _cli(*argv: str) -> int:
    return A.run(_parser().parse_args(["assess", *argv]))


def _keys_file(tmp_path: Path) -> Path:
    p = tmp_path / "keys.json"
    p.write_text(json.dumps(build()["keys"]), encoding="utf-8")
    return p


def test_cli_exit_codes_and_out(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    keys = _keys_file(tmp_path)
    good = tmp_path / "good"
    write(good, "a.json", build())
    assert _cli(str(good), "--trusted-keys", str(keys)) == 0
    assert "OVERALL: NO DEFECTS FOUND IN THIS SAMPLE" in capsys.readouterr().out
    assert _cli(str(good)) == 0  # keys from the bundles: ready with gaps, still exit 0
    assert "OVERALL: READY WITH GAPS" in capsys.readouterr().out
    write(good, "b.json", build(mutate=tamper_amount))
    out = tmp_path / "assessment.html"
    code = _cli(str(good), "--trusted-keys", str(keys), "--format", "html", "--out", str(out))
    assert code == 1
    assert "wrote" in capsys.readouterr().err
    assert out.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    write(good, "c.json", build(post=drop("payment_receipt")))
    assert _cli(str(good), "--trusted-keys", str(keys), "--format", "json") == 1
    d = json.loads(capsys.readouterr().out)
    assert d["exit_code"] == 1 and d["overall"]["statement"] == "not_ready"
    (tmp_path / "empty").mkdir()
    with pytest.raises(InputError, match="nothing to assess"):
        _cli(str(tmp_path / "empty"))


def test_cli_passes_verification_options(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    keys = _keys_file(tmp_path)
    ev = tmp_path / "ev"
    write(ev, "a.json", build())
    assert _cli(str(ev), "--trusted-keys", str(keys), "--expect-merchant-id", "nope") == 1
    capsys.readouterr()
    # the keys inside the bundle do not count with --require-pinned: INCOMPLETE
    assert _cli(str(ev), "--require-pinned", "--format", "json") == 3
    d = json.loads(capsys.readouterr().out)
    assert d["scope"]["options"]["require_pinned"] is True
    assert _cli(str(ev), "--trusted-keys", str(keys), "--at", "2020-01-01", "--format", "json") == 1
    d = json.loads(capsys.readouterr().out)
    assert d["scope"]["options"]["at"]


@pytest.mark.parametrize(
    "argv",
    [
        ["--prior-total", "100", "USD"],
        ["--prior-uses", "1"],
        ["--expect-total", "100", "USD"],
        ["--expect-checkout-id", "x"],
        ["--skew", "-1"],
        ["--at", "yesterday"],
    ],
)
def test_cli_refuses_single_transaction_options(tmp_path: Path, argv: list[str]) -> None:
    from ap2_evidence.bundle import InputError

    write(tmp_path / "ev", "a.json", build())
    with pytest.raises(InputError):
        _cli(str(tmp_path / "ev"), *argv)


def test_cli_refuses_missing_folder_and_output_over_input(tmp_path: Path) -> None:
    from ap2_evidence.bundle import InputError

    with pytest.raises(InputError, match="nothing to assess"):
        _cli(str(tmp_path / "nope"))
    f = write(tmp_path / "ev", "a.json", build())
    with pytest.raises(InputError, match="destroy the input"):
        _cli(str(f), "--out", str(f))


def test_module_entry_point(tmp_path: Path) -> None:
    ev = mixed_folder(tmp_path)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC)
    env.pop("PYTHONIOENCODING", None)
    p = subprocess.run(
        [sys.executable, "-m", "ap2_evidence.assess", str(ev), "--format", "md"],
        capture_output=True,
        env=env,
        timeout=120,
        check=False,
    )
    assert p.returncode == 2  # e_broken.json could not be read
    assert p.stdout.decode("utf-8").startswith("# AP2 evidence readiness assessment")
    p = subprocess.run(
        [sys.executable, "-m", "ap2_evidence.assess", "--prior-uses", "1", str(ev)],
        capture_output=True,
        env=env,
        timeout=120,
        check=False,
    )
    assert p.returncode == 2
    assert p.stderr.decode("utf-8").startswith("ap2-evidence: error: --prior-uses")


# --------------------------------------------------------------------------- reading order


def test_finding_headings_say_what_was_found(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    write(ev, "a.json", build(mutate=tamper_amount))
    a = run(ev)
    pm32 = next(f for f in a.findings if f.check_id == "PM32")
    assert pm32.heading == "The payment is larger than the maximum the user allowed"
    text = A.render(a, "text")
    flat = re.sub(r"\s+", " ", text)
    assert f"{pm32.id} [Must fix before relying on this evidence] {pm32.heading}." in flat
    assert "      Check: PM32 Constraint payment.amount_range" in text
    md_text = A.render(a, "md")
    assert f"### {pm32.id} {pm32.heading} (Must fix before relying on this evidence)" in md_text
    assert json.loads(A.render(a, "json"))["findings"][0]["headline"] == pm32.heading


def test_pinned_key_mismatches_are_one_fix_item(tmp_path: Path) -> None:
    from ap2_evidence.bundle import load_trusted_keys
    from test_assess import FX

    ev = tmp_path / "ev"
    write(ev, "a.json", build())
    write(ev, "b.json", build(post=drop("payment_receipt")))
    other = load_trusted_keys((FX / "card" / "trusted_keys.json").read_text("utf-8"))
    a = run(ev, trusted=other)
    pinned = [f for f in a.findings if f.key.endswith(A.PINNED_MISMATCH)]
    assert {f.check_id for f in pinned} == {"CM03", "PM03", "CM32", "CR02", "PR02"}
    must = dict(a.fix_items())[A.MUST]
    first = must[0]
    # one item for one cause, listed first, with every check and its bundle count
    assert sorted(first.ids) == sorted(f.id for f in pinned) and first.count == 2
    assert "PR02 in 1 bundle" in first.parts[0] and "2 bundles in all" in first.parts[0]
    assert "the mandate issuer (CM03, PM03)" in first.parts[1] or "(PM03, CM03)" in first.parts[1]
    # the missing document comes next, before anything else
    assert must[1].findings[0].key == "B02:missing_artifact:payment_receipt"
    text = A.render(a, "text")
    assert f"{A.FIX_ORDER_RULE}." in re.sub(r"\s+", " ", text)
    assert "findings in" in text  # the heading counts findings and items
    j = json.loads(A.render(a, "json"))
    items = j["fix_list"][0]["items"]
    assert sorted(items[0]["findings"]) == sorted(first.ids) and items[0]["count"] == 2
    assert j["fix_list"][0]["order"] == A.FIX_ORDER_RULE


def test_client_sentences_have_no_plural_brackets(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    write(ev, "a.json", build())
    write(ev, "b.json", build(mutate=tamper_amount))
    for fmt in ("text", "md", "html"):
        out = A.render(run(ev), fmt)
        for word in ("file(s)", "payment(s)", "bundle(s)", "finding(s)", "key(s)", "check(s)"):
            assert word not in out, (fmt, word)
