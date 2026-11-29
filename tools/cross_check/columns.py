"""Column files: one source's rows in a form other verifier authors can join mechanically.

``columns/amep.json`` is rendered from ``results.json`` only (like the results page), so the
test-suite can regenerate it offline and compare it with the committed file.
"""

from __future__ import annotations

from typing import Any

import page
import run

FORMAT = "ap2-evidence-column/1"
READING_KEYS = {
    "bundle_alone": "result",
    "with_history": "result_with_context",
    "linked_set": "result_linked",
}


def _reading(res: dict[str, Any]) -> dict[str, Any]:
    return {
        "verdict": res["verdict"],
        "outcome": res.get("outcome"),
        "failed": res["failing"],
        "required_skipped": res["blocking"],
        "required_skipped_missing_artifact": res.get("skipped_missing_artifact", []),
        "required_skipped_blocked": res.get("skipped_blocked", []),
        "classification_against_amep": res["classification"],
        "reason_code": res["reason"],
    }


def amep(doc: dict[str, Any]) -> dict[str, Any]:
    """The AMEP column: one object per presented chain and one per AMEP payment row."""
    repo = doc["repos"]["amep"]
    rows = [r for r in doc["rows"] if r["group"] == "amep"]
    presentations = []
    for r in rows:
        a = r["facts"]["amep"]
        presentations.append(
            {
                "fixture": a["fixture"],
                "bundle": a["bundle"],
                "chain": a["chain"],
                "payment": a["payment"],
                "transaction_id": a["transaction_id"],
                "our_id": r["id"],
                "amep": {
                    "outcome": a["outcome"],
                    "invariant": a["invariant"],
                    "blame": a["blame"],
                    "gaps": a["gaps"],
                },
                "expected": r["expected"],
                **{name: _reading(r[key]) for name, key in READING_KEYS.items()},
            }
        )
    payments = []
    for (fixture, bundle, payment), rs in page.payment_rows(rows).items():
        a = rs[0]["facts"]["amep"]
        entry: dict[str, Any] = {
            "fixture": fixture,
            "bundle": bundle,
            "payment": payment,
            "transaction_id": a["transaction_id"],
            "chains": [r["facts"]["amep"]["chain"] for r in rs],
            "amep": {
                "outcome": a["outcome"],
                "invariant": a["invariant"],
                "blame": a["blame"],
                "gaps": a["gaps"],
            },
        }
        for name, key in READING_KEYS.items():
            verdicts = sorted({r[key]["verdict"] for r in rs})
            entry[name] = {
                "verdict": verdicts[0] if len(verdicts) == 1 else verdicts,
                "classification_against_amep": page.merged_class(rs, key),
            }
        payments.append(entry)
    counts: dict[str, Any] = {
        "presentation_rows": len(presentations),
        "payment_rows": len(payments),
    }
    for name, key in READING_KEYS.items():
        counts[f"presentations_{name}"] = {
            c: sum(1 for r in rows if r[key]["classification"] == c) for c in run.CLASSES
        }
        counts[f"payments_{name}"] = {
            c: sum(1 for p in payments if p[name]["classification_against_amep"] == c)
            for c in run.CLASSES
        }
    return {
        "format": FORMAT,
        "verifier": f"ap2-evidence {doc['tool_version']}",
        "source": {"name": repo["name"], "url": repo["url"], "commit": repo["commit"]},
        "inputs_sha256": repo.get("files_sha256", {}),
        "readings": {
            "bundle_alone": "each presented chain as one bundle, no context",
            "with_history": "each presented chain as one bundle, with prior_total / prior_uses "
            "from the earlier successful payments of the same AMEP bundle",
            "linked_set": "the presented chains of one AMEP bundle verified as one folder with "
            "verify FOLDER --link-payments, no context",
        },
        "join_key": "presentations: (fixture, bundle, chain), chain 0-based; payments: "
        "(fixture, bundle, payment), payment = AMEP's 1-based payment index. transaction_id "
        "is AMEP's (null where verdicts.json has none).",
        "payment_class_rule": "a payment row takes the least agreeing classification of its "
        "presentations: disagree, then stricter, then agree (incomplete input), then agree",
        "counts": counts,
        "presentations": presentations,
        "payments": payments,
    }


RENDERERS = {"amep": amep}
