"""Run the verifier in-process and classify each verdict against the author's expectation."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from ap2_evidence import ledger, verify_bundle
from ap2_evidence.report import Report

AGREE = "agree"
AGREE_INCOMPLETE = "agree (incomplete input)"
STRICTER = "stricter"
DISAGREE = "disagree"
CLASSES = (AGREE, AGREE_INCOMPLETE, STRICTER, DISAGREE)

#: Required-SKIP reasons that only say "something else is missing"; not listed as blocking.
NOT_BLOCKING = frozenset({"missing_artifact", "blocked"})


def classify(expected: str, verdict: str) -> str:
    """Compare our verdict with the author's expected outcome.

    ``agree (incomplete input)``: the author accepts, we say INCOMPLETE (we could not check
    everything with what the vector provides). ``stricter``: the author leaves the outcome open
    (indeterminate / unresolved), we say FAILED.
    """
    if expected == "accept":
        return {"VERIFIED": AGREE, "INCOMPLETE": AGREE_INCOMPLETE}.get(verdict, DISAGREE)
    if expected == "reject":
        return AGREE if verdict == "FAILED" else DISAGREE
    return {"INCOMPLETE": AGREE, "FAILED": STRICTER}.get(verdict, DISAGREE)


def _summarise(report: Report, detail: bool) -> dict[str, Any]:
    checks = report.checks + report.link_checks
    failing = [f"{c.id}:{c.reason or '-'}" for c in checks if c.status == "FAIL"]
    skips = [c for c in report.checks if c.status == "SKIP" and c.required]
    blocking = [f"{c.id}:{c.reason or '-'}" for c in skips if c.reason not in NOT_BLOCKING]
    out: dict[str, Any] = {"verdict": report.verdict, "failing": failing, "blocking": blocking}
    if detail:
        out["outcome"] = report.outcome
        out["skipped_missing_artifact"] = sorted(
            {c.id for c in skips if c.reason == "missing_artifact"}
        )
        out["skipped_blocked"] = sorted({c.id for c in skips if c.reason == "blocked"})
    return out


def verify(bundle: dict[str, Any], options: dict[str, Any], detail: bool = False) -> dict[str, Any]:
    """Verify one bundle; return verdict, failing and blocking checks as ``ID:reason``.

    With ``detail``, also the outcome and the required SKIPs for a missing artifact or a check
    that could not run (the column file of a source lists them).
    """
    return _summarise(verify_bundle(bundle, **options), detail)


def verify_linked(
    items: list[tuple[str, dict[str, Any], dict[str, Any]]], detail: bool = False
) -> dict[str, dict[str, Any]]:
    """Verify ``(id, bundle, options)`` items as one folder with ``--link-payments``.

    Each bundle is verified alone with its options, then the set is linked
    (:func:`ap2_evidence.ledger.link`), exactly as ``verify FOLDER --link-payments`` does.
    """
    entries = []
    opts: dict[str, dict[str, Any]] = {}
    for vid, bundle, options in items:
        report = verify_bundle(bundle, **options)
        raw = json.dumps(bundle, sort_keys=True).encode("utf-8")
        entries.append(ledger.Entry(vid, hashlib.sha256(raw).hexdigest(), bundle, report))
        opts[vid] = options
    ledger.link(entries, lambda e, h: verify_bundle(e.bundle, history=h, **opts[e.file]))
    return {e.file: _summarise(e.report, detail) for e in entries}
