"""The "linked set" reading of AMEP's fixtures in tools/cross_check, and its column file.

The AMEP clone is not available offline, so these tests read the committed results.json: the
column file must be exactly what it renders to, and the counts of the two older readings must
stay what was published.
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "cross_check"))

import columns  # noqa: E402
import layout  # noqa: E402
import page  # noqa: E402
from wire import load_json  # noqa: E402

DOC = load_json(layout.RESULTS)
AMEP = [r for r in DOC["rows"] if r["group"] == "amep"]


def _counts(key: str) -> tuple[int, ...]:
    c = Counter(r[key]["classification"] for r in AMEP)
    return tuple(c[k] for k in ("agree", "agree (incomplete input)", "stricter", "disagree"))


def _payment_counts(key: str) -> tuple[int, ...]:
    c = Counter(page.merged_class(rs, key) for rs in page.payment_rows(AMEP).values())
    return tuple(c[k] for k in ("agree", "agree (incomplete input)", "stricter", "disagree"))


def test_older_readings_unchanged() -> None:
    assert len(AMEP) == 37
    assert _counts("result") == (13, 11, 2, 11)
    assert _counts("result_with_context") == (16, 11, 2, 8)
    assert len(page.payment_rows(AMEP)) == 33
    assert _payment_counts("result") == (13, 11, 2, 7)
    assert _payment_counts("result_with_context") == (16, 11, 2, 4)


def test_linked_reading() -> None:
    assert _counts("result_linked") == (24, 9, 2, 2)
    assert _payment_counts("result_linked") == (20, 9, 2, 2)
    replay = [r for r in AMEP if "redeemed-twice" in r["id"]]
    assert len(replay) == 8
    for r in replay:
        assert r["result_linked"]["classification"] == "agree"
        assert "LK02:closed_mandate_reused" in r["result_linked"]["failing"]
    left = {r["id"] for r in AMEP if r["result_linked"]["classification"] == "disagree"}
    assert left == {"sdk.sdk-budget.p1", "sdk-checkout.sdk-budget.p1"}
    assert all(
        r["result_linked"]["reason"] == "same-second-payments" for r in AMEP if r["id"] in left
    )


def test_column_file_is_current() -> None:
    for name, render in columns.RENDERERS.items():
        assert load_json(layout.COLUMNS / f"{name}.json") == render(DOC), (
            f"tools/cross_check/columns/{name}.json is stale; run tools/cross_check run"
        )


def test_column_file_has_pins_and_no_local_paths() -> None:
    col = load_json(layout.COLUMNS / "amep.json")
    assert set(col["inputs_sha256"]) == {
        "packages/conformance/test/fixtures/ap2/sdk-bundles.json",
        "packages/conformance/test/fixtures/ap2/bundles.json",
        "packages/conformance/test/fixtures/ap2/sdk-bundles-v2.json",
        "interop/ap2/verdicts.json",
        "interop/ap2/verdicts-checkout.json",
    }
    assert col["inputs_sha256"]["packages/conformance/test/fixtures/ap2/bundles.json"].startswith(
        "bd530228"
    )
    assert col["counts"]["presentation_rows"] == 37 and col["counts"]["payment_rows"] == 33
    text = (layout.COLUMNS / "amep.json").read_text(encoding="utf-8")
    assert "Users" not in text and "@" not in text
