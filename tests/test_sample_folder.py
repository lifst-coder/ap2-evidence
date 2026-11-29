"""``ap2-evidence demo --sample-folder``, and the documentation samples made from it.

The sample folder is the newcomer's way to see ``assess`` and ``--link-payments`` at work. The
README, docs/readiness-assessment.md and docs/linking-payments.md show its output; the tests
below run the same commands and compare every line the documents show (the keys are fresh on
every run, so the documents show nothing that depends on them).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from ap2_evidence import demo
from ap2_evidence.cli import main
from ap2_evidence.verify import verify_bundle
from helpers import ROOT, SRC

ALONE = {
    "01_payment.json": "VERIFIED",
    "02_payment_copy.json": "VERIFIED",
    "03_payment_presented_again.json": "VERIFIED",
    "04_second_payment_same_checkout.json": "VERIFIED",
    "05_payment.json": "VERIFIED",
    "06_over_limit.json": "FAILED",
    "07_missing_receipt.json": "INCOMPLETE",
    "08_tampered.json": "FAILED",
    "09_declined.json": "VERIFIED",
    "10_budget_payment_1.json": "INCOMPLETE",
    "11_budget_payment_2.json": "INCOMPLETE",
    "12_budget_payment_3.json": "INCOMPLETE",
}


def _cli(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, PYTHONPATH=str(SRC), PYTHONIOENCODING="utf-8")
    return subprocess.run(
        [sys.executable, "-m", "ap2_evidence", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
        check=False,
    )


@pytest.fixture(scope="module")
def sample(tmp_path_factory: pytest.TempPathFactory) -> Path:
    cwd = tmp_path_factory.mktemp("sample-run")
    p = _cli(cwd, "demo", "--sample-folder", "sample")
    assert p.returncode == 0, p.stderr
    return cwd


def test_the_sample_folder_holds_what_it_says(sample: Path) -> None:
    ev = sample / "sample" / "evidence"
    assert sorted(f.name for f in ev.iterdir()) == sorted(ALONE)
    keys = json.loads((sample / "sample" / "trusted-keys.json").read_text("utf-8"))
    assert set(keys) == {"mandate_issuer", "merchant", "payment_processor"}
    readme = (sample / "sample" / "README.txt").read_text("utf-8")
    for name, _what in demo.SAMPLE_FILES:
        assert name in readme
    from ap2_evidence.bundle import load_trusted_keys

    store = load_trusted_keys(json.dumps(keys))
    for name, verdict in ALONE.items():
        r = verify_bundle(json.loads((ev / name).read_text("utf-8")), trusted_keys=store)
        assert r.verdict == verdict, (name, r.verdict)
        assert r.key_trust == "pinned"
    assert (ev / "01_payment.json").read_bytes() == (ev / "02_payment_copy.json").read_bytes()
    r = verify_bundle(json.loads((ev / "09_declined.json").read_text("utf-8")), trusted_keys=store)
    assert r.outcome == "declined"


def test_the_sample_folder_never_replaces_files_without_force(tmp_path: Path) -> None:
    assert main(["demo", "--sample-folder", str(tmp_path / "s")]) == 0
    first = (tmp_path / "s" / "evidence" / "01_payment.json").read_bytes()
    assert main(["demo", "--sample-folder", str(tmp_path / "s")]) == 2
    assert (tmp_path / "s" / "evidence" / "01_payment.json").read_bytes() == first
    assert main(["demo", "--sample-folder", str(tmp_path / "s"), "--force"]) == 0
    assert (tmp_path / "s" / "evidence" / "01_payment.json").read_bytes() != first
    # an unrelated file in the folder is never touched, and is named
    other = tmp_path / "s" / "evidence" / "mine.json"
    other.write_text("{}", encoding="utf-8")
    assert main(["demo", "--sample-folder", str(tmp_path / "s"), "--force"]) == 0
    assert other.read_text("utf-8") == "{}"


def test_the_sample_folder_option_is_refused_with_other_options(tmp_path: Path) -> None:
    assert main(["demo", "--sample-folder", str(tmp_path / "a"), "--tamper", "amount"]) == 2
    assert main(["demo", "--force"]) == 2
    assert not (tmp_path / "a").exists()


def test_the_keys_file_is_not_counted_as_evidence(sample: Path) -> None:
    p = _cli(sample, "assess", "sample/evidence", "--trusted-keys", "sample/trusted-keys.json")
    assert p.returncode == 1, p.stderr
    assert "12 verified, 0 could not be assessed" in p.stdout
    assert "Ignored" not in p.stdout


# --------------------------------------------------------------------------- the documents

_TEXT = re.compile(r"```text\n(.*?)```", re.DOTALL)


def _block_after(doc: Path, marker: str) -> list[str]:
    text = doc.read_text(encoding="utf-8")
    start = text.index(marker)
    m = _TEXT.search(text, start)
    assert m, (doc, marker)
    return m.group(1).splitlines()


def _norm(lines: list[str]) -> list[str]:
    return [line.replace("\\", "/").rstrip() for line in lines]


def _shown_in_order(doc_lines: list[str], output: str) -> None:
    out = _norm(output.splitlines())
    at = 0
    for line in _norm(doc_lines):
        if line.strip() in ("...", ""):
            continue
        try:
            at = out.index(line, at) + 1
        except ValueError:
            pytest.fail(f"documented line not in the output (in this order): {line!r}")


ASSESS = ("assess", "sample/evidence", "--trusted-keys", "sample/trusted-keys.json")
LINKED = (
    "verify",
    "sample/evidence",
    "--link-payments",
    "--trusted-keys",
    "sample/trusted-keys.json",
)


def test_readiness_assessment_sample_is_real_output(sample: Path) -> None:
    doc = ROOT / "docs" / "readiness-assessment.md"
    p = _cli(sample, *ASSESS)
    _shown_in_order(_block_after(doc, "## Sample"), p.stdout)
    assert "ap2-evidence demo --sample-folder sample" in doc.read_text("utf-8")


def test_readme_sample_is_real_output(sample: Path) -> None:
    doc = ROOT / "README.md"
    p = _cli(sample, *ASSESS)
    _shown_in_order(_block_after(doc, "On the sample folder of the tour"), p.stdout)


def test_linking_payments_sample_is_real_output(sample: Path) -> None:
    doc = ROOT / "docs" / "linking-payments.md"
    p = _cli(sample, *LINKED)
    assert p.returncode == 1, p.stderr
    _shown_in_order(_block_after(doc, "## Try it on the sample folder"), p.stdout)


def test_counts_of_the_sample_agree_everywhere(sample: Path) -> None:
    """U3: the assessment, the batch summary and the reports count the same payments."""
    p = _cli(sample, *LINKED, "--format", "json")
    summary = json.loads(p.stdout)
    groups = {row["file"]: row["link"]["payment_group"] for row in summary["bundles"]}
    assert summary["linking"]["payments"] == len(set(groups.values())) == 10
    a = _cli(sample, *ASSESS, "--format", "json")
    assessment = json.loads(a.stdout)
    assert assessment["overall"]["payments"] == 10


def test_a_keys_file_with_an_unknown_role_is_refused_in_plain_words(tmp_path: Path) -> None:
    """U6: a refused keys file must not say 'unknown role ignored'."""
    from ap2_evidence.bundle import InputError, load_trusted_keys

    with pytest.raises(InputError) as exc:
        load_trusted_keys(json.dumps({"issuer": []}))
    text = str(exc.value)
    assert "ignored" not in text
    assert "unknown role 'issuer'" in text and "refused" in text


def test_try_commands_quote_a_folder_name_with_a_space(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """R3-5: the printed and README commands can be copied for 'demo 샘플'."""
    target = tmp_path / "demo 샘플"
    assert main(["demo", "--sample-folder", str(target)]) == 0
    out = capsys.readouterr().out
    ev = str(target / "evidence")
    assert f'ap2-evidence assess "{ev}" --trusted-keys "{target / "trusted-keys.json"}"' in out
    readme = (target / "README.txt").read_text("utf-8")
    assert f'ap2-evidence assess "{ev}"' in readme
    assert demo.shell_arg("sample/evidence") == "sample/evidence"
