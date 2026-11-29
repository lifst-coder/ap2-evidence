"""Signed verification records: ``record make``, ``record check``, ``record new-key``."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import io
import json
import os
import re
import zipfile
from importlib import resources
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ap2_evidence import record
from ap2_evidence.jose import (
    b64url_decode,
    b64url_encode,
    jwk_thumbprint,
    parse_compact,
    public_jwk,
    sign_es256_bytes,
)
from ap2_evidence.keys import signing_key_pem
from ap2_evidence.verify import verify_bundle
from helpers import ROOT

SAMPLE = ROOT / "tests" / "fixtures" / "upstream-sdk" / "samples_hnp_card"
BUNDLE = SAMPLE / "bundle.json"
KEYS = SAMPLE / "trusted_keys.json"
TAMPERED = ROOT / "examples" / "demo-tamper-amount.bundle.json"
FIXED = dt.datetime(2026, 11, 1, 12, 0, 0, tzinfo=dt.timezone.utc)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ap2-evidence")
    sub = p.add_subparsers(dest="command")
    record.add_parser(sub)
    return p


def run(*argv: Any) -> int:
    from ap2_evidence.cli import main

    return main(["record", *[str(a) for a in argv]])


@pytest.fixture
def signer(tmp_path: Path) -> tuple[Path, Path]:
    key, pub = tmp_path / "signer.pem", tmp_path / "signer.jwk"
    assert run("new-key", "--out", key, "--public-out", pub) == 0
    return key, pub


@pytest.fixture
def made(tmp_path: Path, signer: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> Path:
    out = tmp_path / "rec.jws"
    code = run("make", BUNDLE, "--trusted-keys", KEYS, "--signing-key", signer[0], "--out", out)
    assert code == 0
    capsys.readouterr()
    return out


def statement_of(path: Path) -> dict[str, Any]:
    payload = parse_compact(path.read_text("ascii").strip()).payload
    assert isinstance(payload, dict)
    return payload


def other_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def write_key(path: Path, key: ec.EllipticCurvePrivateKey) -> Path:
    path.write_bytes(signing_key_pem(key))
    return path


def write_jwk(path: Path, key: ec.EllipticCurvePrivateKey) -> Path:
    path.write_text(json.dumps(public_jwk(key)), encoding="utf-8")
    return path


# ------------------------------------------------------------------------------ make and check


def test_make_and_check_reproduces(
    made: Path, signer: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    code = run("check", made, "--bundle", BUNDLE, "--trusted-keys", KEYS, "--signer-key", signer[1])
    out = capsys.readouterr().out
    assert code == record.EXIT_REPRODUCED, out
    assert "the signer key matches the one you supplied" in out
    n = len(statement_of(made)["result"]["checks"])
    assert f"All {n} checks, the verdict, the outcome, the key trust, the exit code" in out
    assert "Report hash: the same as recorded." in out
    assert (
        "RESULT: RECORD VALID AND REPRODUCED (exit 0); the recorded verdict is VERIFIED, keys "
        "pinned. Exit 0 means the record is genuine and gives the same result again, not that "
        "the evidence is good."
    ) in out
    assert "The signer used the options 'verify' uses by default" in out
    assert "Options (chosen by the signer" in out and "all are the defaults" in out
    assert "signer's own clock, not an independent timestamp" in out


def test_check_without_signer_key_says_what_it_shows(
    made: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("check", made, "--bundle", BUNDLE, "--trusted-keys", KEYS) == 0
    out = capsys.readouterr().out
    assert "signed by the key carried in the record" in out
    assert "this shows the record was not altered after signing, not who signed it" in out


def test_check_signature_only_is_not_rerun(made: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run("check", made) == record.EXIT_NOT_RERUN
    out = capsys.readouterr().out
    assert "Bundle: not given" in out
    assert "NOT RE-RUN (exit 3)" in out


def test_check_without_keys_is_not_rerun(made: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run("check", made, "--bundle", BUNDLE) == record.EXIT_NOT_RERUN
    out = capsys.readouterr().out
    assert "lists 3 pinned key(s) but none were given" in out


def test_statement_contents(made: Path, signer: tuple[Path, Path]) -> None:
    st = statement_of(made)
    data = BUNDLE.read_bytes()
    assert st["record_version"] == "ap2-evidence-record/2"
    assert "key_trust_text" not in st["result"]
    assert [f["name"] for f in st["files"]] == ["pinned-keys.json", "report.json", "report.html"]
    assert st["bundle"] == {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    assert st["trusted_keys"]["file_sha256"] == hashlib.sha256(KEYS.read_bytes()).hexdigest()
    assert [k["role"] for k in st["trusted_keys"]["keys"]] == [
        "mandate_issuer",
        "merchant",
        "payment_processor",
    ]
    pub = json.loads(signer[1].read_text("utf-8"))
    assert st["signer"]["thumbprint"] == jwk_thumbprint(pub) == pub["kid"]
    header = parse_compact(made.read_text("ascii").strip()).header
    assert header["alg"] == "ES256" and header["kid"] == pub["kid"]
    assert jwk_thumbprint(header["jwk"]) == pub["kid"]
    report = verify_bundle(json.loads(data), trusted_keys=json.loads(KEYS.read_text("utf-8")))
    assert st["result"]["verdict"] == report.verdict == "VERIFIED"
    assert [(c["id"], c["status"], c["reason"]) for c in st["result"]["checks"]] == [
        (c.id, c.status, c.reason) for c in report.checks
    ]
    assert st["report"]["sha256"] == record.report_digest(report.to_dict())
    assert st["time_source"] == "signer_clock"
    # the payload is exactly the canonical JSON of the statement
    jws = parse_compact(made.read_text("ascii").strip())
    assert b64url_decode(jws.payload_b64) == record.canonical_json(st)


def test_untrusted_evidence_strings_stay_out(tmp_path: Path, signer: tuple[Path, Path]) -> None:
    bundle = json.loads(TAMPERED.read_text("utf-8"))
    bundle["note"] = "NOTE-FROM-THE-EVIDENCE"
    path = tmp_path / "b.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    out = tmp_path / "r.jws"
    assert run("make", path, "--signing-key", signer[0], "--out", out) == 1
    raw = record.canonical_json(statement_of(out))
    # hashes and thumbprints are random-looking and may contain "250" by chance
    raw = re.sub(rb'"[0-9a-f]{64}"|"[A-Za-z0-9_-]{43}"', b'"H"', raw)
    for text in (b"NOTE-FROM-THE-EVIDENCE", b"Demo Merchant", b"demo-checkout-0001", b"250"):
        assert text not in raw
    assert str(tmp_path).encode() not in raw and b"b.json" not in raw


def test_report_digest_canonicalisation() -> None:
    assert record.canonical_json({"b": 1, "a": ["é", None, True]}) == (
        b'{"a":["\\u00e9",null,true],"b":1}'
    )
    d = {"generated_at": "x", "z": 1}
    assert record.report_digest(d) == hashlib.sha256(b'{"z":1}').hexdigest()


# ----------------------------------------------------------------------- FAILED and INCOMPLETE


def test_record_for_failed_bundle(
    tmp_path: Path, signer: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "failed.jws"
    assert run("make", TAMPERED, "--signing-key", signer[0], "--out", out) == 1
    text = capsys.readouterr().out
    assert "VERDICT: FAILED" in text and "a signed record of defective evidence" in text
    st = statement_of(out)
    assert st["result"]["verdict"] == "FAILED" and st["result"]["exit_code"] == 1
    failing = {c["id"] for c in st["result"]["checks"] if c["status"] == "FAIL"}
    assert {"PM32", "XC01"} <= failing
    assert run("check", out, "--bundle", TAMPERED, "--signer-key", signer[1]) == 0
    result = capsys.readouterr().out.splitlines()
    line = next(x for x in result if x.startswith("RESULT:"))
    assert line.startswith(
        "RESULT: RECORD VALID AND REPRODUCED (exit 0); the recorded verdict is FAILED, keys "
        "supplied in the bundle, not pinned; no key was pinned."
    )


def test_record_for_incomplete_bundle(
    tmp_path: Path, signer: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "inc.jws"
    assert run("make", BUNDLE, "--signing-key", signer[0], "--out", out) == 3
    st = statement_of(out)
    assert st["result"]["verdict"] == "INCOMPLETE"
    assert st["trusted_keys"] == {"file_sha256": None, "keys": []}
    capsys.readouterr()
    assert run("check", out, "--bundle", BUNDLE) == 0
    # keys given at check time are not used when the record had none
    assert run("check", out, "--bundle", BUNDLE, "--trusted-keys", KEYS) == 0
    assert "the keys you gave were not used" in capsys.readouterr().out


# ------------------------------------------------------------------------------ options


def test_options_are_recorded_and_honoured(
    tmp_path: Path, signer: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "opts.jws"
    code = run(
        "make", BUNDLE, "--trusted-keys", KEYS, "--signing-key", signer[0], "--out", out,
        "--expect-total", "1", "usd", "--require-constraint", "payment.amount_range",
        "--require-constraint", "payment.amount_range", "--prior-total", "0", "USD",
        "--prior-uses", "0", "--require-pinned", "--skew", "60",
    )  # fmt: skip
    assert code == 1  # the expected total is wrong
    opts = statement_of(out)["options"]
    assert opts == {
        "skew_seconds": 60,
        "at": None,
        "require_pinned": True,
        "expected": {
            "total": {"amount": 1, "currency": "USD"},
            "require_constraints": ["payment.amount_range"],
        },
        "history": {"prior_total": {"amount": 0, "currency": "USD"}, "prior_uses": 0},
    }
    capsys.readouterr()
    # if the re-run ignored --expect-total the verdict would be VERIFIED and differ
    assert run("check", out, "--bundle", BUNDLE, "--trusted-keys", KEYS) == 0
    assert "verdict FAILED" in capsys.readouterr().out


def test_at_in_the_past_reproduces_today(
    tmp_path: Path, signer: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "at.jws"
    args = ("make", BUNDLE, "--trusted-keys", KEYS, "--signing-key", signer[0], "--out", out)
    code = run(*args, "--at", "2001-01-01")
    st = statement_of(out)
    assert st["options"]["at"] == 978307200
    direct = verify_bundle(
        json.loads(BUNDLE.read_bytes()),
        trusted_keys=json.loads(KEYS.read_text("utf-8")),
        at=978307200,
    )
    assert code == direct.exit_code
    assert st["result"]["verdict"] == direct.verdict
    assert direct.verdict != "VERIFIED"  # the mandates did not exist yet in 2001
    capsys.readouterr()
    assert run("check", out, "--bundle", BUNDLE, "--trusted-keys", KEYS) == 0


def test_deterministic_statement() -> None:
    key = other_key()
    data = BUNDLE.read_bytes()
    a = record.make_record(data, signing_key=key, now=FIXED)
    b = record.make_record(data, signing_key=key, now=FIXED)
    assert a.statement_bytes == b.statement_bytes
    assert a.token != b.token  # ECDSA signatures are randomised
    assert a.token.split(".")[:2] == b.token.split(".")[:2]
    assert a.statement["verified_at"] == "2026-11-01T12:00:00Z"
    assert record.build_archive(a, data, None) == record.build_archive(a, data, None)


def test_deterministic_via_cli(
    tmp_path: Path, signer: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(record, "_clock", lambda: FIXED)
    outs = [tmp_path / "1.jws", tmp_path / "2.jws"]
    for out in outs:
        run("make", BUNDLE, "--trusted-keys", KEYS, "--signing-key", signer[0], "--out", out)
    payloads = [o.read_text("ascii").split(".")[1] for o in outs]
    assert payloads[0] == payloads[1]


# ------------------------------------------------------------------------------ schema


def _schema() -> dict[str, Any]:
    text = resources.files("ap2_evidence").joinpath("schemas", "record.schema.json")
    return json.loads(text.read_text(encoding="utf-8"))


def test_statement_validates_against_schema(
    tmp_path: Path, signer: tuple[Path, Path], made: Path
) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    agent = write_jwk(tmp_path / "agent.jwk", other_key())
    rich = tmp_path / "rich.jws"
    run(
        "make", BUNDLE, "--trusted-keys", KEYS, "--signing-key", signer[0], "--out", rich,
        "--at", "2026-04-28T02:30:00Z", "--require-pinned", "--expect-agent-key", agent,
        "--expect-checkout-id", "c1", "--expect-merchant-id", "m1", "--expect-total", "9998",
        "USD", "--prior-total", "5", "EUR", "--prior-uses", "2", "--expect-checkout-aud", "a",
        "--expect-payment-nonce", "n", "--require-constraint", "payment.budget",
    )  # fmt: skip
    failed = tmp_path / "f.jws"
    run("make", TAMPERED, "--signing-key", signer[0], "--out", failed)
    schema = _schema()
    for path in (made, rich, failed):
        st = statement_of(path)
        jsonschema.validate(st, schema)
        record.validate_statement(st)
    st = statement_of(rich)
    assert set(st["options"]["expected"]) == {
        "agent_key", "checkout_id", "merchant_id", "total", "checkout", "payment",
        "require_constraints",
    }  # fmt: skip


def _mutations(st: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for path, value in (
        (("record_version",), "ap2-evidence-record/1"),
        (("result", "key_trust_text"), "keys: pinned"),
        (("files", 0, "name"), "notes.txt"),
        (("bundle", "sha256"), "ABC"),
        (("result", "verdict"), "OK"),
        (("result", "checks", 0, "status"), "GOOD"),
        (("result", "checks", 0, "reason"), "Not A Code"),
        (("options", "skew_seconds"), -1),
        (("options", "require_pinned"), "yes"),
        (("verified_at",), "yesterday"),
        (("signer", "thumbprint"), "short"),
        (("extra",), 1),
        (("options", "expected", "surprise"), 1),
    ):
        m = json.loads(json.dumps(st))
        node = m
        for p in path[:-1]:
            node = node[p]
        node[path[-1]] = value
        out.append(m)
    m = json.loads(json.dumps(st))
    del m["scope"]
    out.append(m)
    return out


def test_schema_and_validator_are_strict(made: Path) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = _schema()
    for bad in _mutations(statement_of(made)):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(bad, schema)
        with pytest.raises(record.InputError):
            record.validate_statement(bad)


# ------------------------------------------------------------------------------ hostile records


def _resign(st: dict[str, Any], key: ec.EllipticCurvePrivateKey, path: Path) -> Path:
    path.write_text(record.sign_statement(st, key) + "\n", encoding="ascii")
    return path


def test_one_byte_of_payload_changed(
    tmp_path: Path, made: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    h, p, s = made.read_text("ascii").strip().split(".")
    raw = bytearray(b64url_decode(p))
    i = raw.index(b'"verdict":"VERIFIED"') + len(b'"verdict":"')
    raw[i : i + 1] = b"X"  # still valid JSON, one byte different
    bad = tmp_path / "bad.jws"
    bad.write_text(f"{h}.{b64url_encode(bytes(raw))}.{s}", encoding="ascii")
    assert run("check", bad, "--bundle", BUNDLE, "--trusted-keys", KEYS) == record.EXIT_SIGNATURE
    out = capsys.readouterr().out
    assert "Signature: NOT VALID" in out and "altered after signing" in out


def test_key_swapped_and_resigned(
    tmp_path: Path, made: Path, signer: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    attacker = other_key()
    st = statement_of(made)
    st["signer"]["thumbprint"] = jwk_thumbprint(public_jwk(attacker))
    forged = _resign(st, attacker, tmp_path / "forged.jws")
    code = run(
        "check", forged, "--bundle", BUNDLE, "--trusted-keys", KEYS, "--signer-key", signer[1]
    )
    out = capsys.readouterr().out
    assert code == record.EXIT_SIGNATURE
    assert "valid signature by a different key than the one you supplied" in out
    assert jwk_thumbprint(public_jwk(attacker)) in out
    # without --signer-key the check can only say which key signed
    assert run("check", forged, "--bundle", BUNDLE, "--trusted-keys", KEYS) == 0
    out = capsys.readouterr().out
    assert "not who signed it" in out and jwk_thumbprint(public_jwk(attacker)) in out


def test_header_key_swapped_without_resigning(
    tmp_path: Path, made: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    jws = parse_compact(made.read_text("ascii").strip())
    attacker = public_jwk(other_key())
    header = dict(jws.header, jwk=attacker, kid=jwk_thumbprint(attacker))
    h = b64url_encode(record.canonical_json(header))
    bad = tmp_path / "swap.jws"
    bad.write_text(f"{h}.{jws.payload_b64}.{jws.signature_b64}", encoding="ascii")
    assert run("check", bad) == record.EXIT_SIGNATURE
    assert "does not verify" in capsys.readouterr().out


def test_statement_names_other_signer(
    tmp_path: Path, made: Path, signer: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    st = statement_of(made)
    st["signer"]["thumbprint"] = jwk_thumbprint(public_jwk(other_key()))
    key = serialization.load_pem_private_key(signer[0].read_bytes(), None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    assert run("check", _resign(st, key, tmp_path / "x.jws")) == record.EXIT_SIGNATURE
    assert "names a different signer key" in capsys.readouterr().out


@pytest.mark.parametrize("alg", ["none", "None", "HS256", "HS512", "RS256"])
def test_alg_none_and_hmac_refused(
    tmp_path: Path, made: Path, alg: str, capsys: pytest.CaptureFixture[str]
) -> None:
    jws = parse_compact(made.read_text("ascii").strip())
    header = dict(jws.header, alg=alg)
    h = b64url_encode(record.canonical_json(header))
    signing_input = f"{h}.{jws.payload_b64}".encode("ascii")
    if alg.startswith("HS"):
        sig = b64url_encode(hmac.new(b"secret", signing_input, hashlib.sha256).digest())
    else:
        sig = ""
    bad = tmp_path / "alg.jws"
    bad.write_text(f"{h}.{jws.payload_b64}.{sig}", encoding="ascii")
    assert run("check", bad, "--bundle", BUNDLE, "--trusted-keys", KEYS) == record.EXIT_SIGNATURE
    out = capsys.readouterr().out
    assert "SIGNATURE NOT VALID" in out
    if alg.startswith("HS"):
        assert "HMAC" in out
    elif alg.lower() == "none":
        assert "'none'" in out


def test_extra_header_member_refused(
    tmp_path: Path, made: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    jws = parse_compact(made.read_text("ascii").strip())
    h = b64url_encode(record.canonical_json(dict(jws.header, crit=["exp"])))
    bad = tmp_path / "crit.jws"
    bad.write_text(f"{h}.{jws.payload_b64}.{jws.signature_b64}", encoding="ascii")
    assert run("check", bad) == record.EXIT_SIGNATURE


def test_non_canonical_statement_refused(
    tmp_path: Path, made: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key = other_key()
    st = statement_of(made)
    st["signer"]["thumbprint"] = jwk_thumbprint(public_jwk(key))
    header = record.record_header(public_jwk(key))
    token = sign_es256_bytes(
        record.canonical_json(header), json.dumps(st, indent=1).encode("ascii"), key
    )
    bad = tmp_path / "nc.jws"
    bad.write_text(token, encoding="ascii")
    assert run("check", bad) == record.EXIT_USAGE
    assert "not in canonical JSON form" in capsys.readouterr().err


def test_unknown_record_version(
    tmp_path: Path, made: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key = other_key()
    st = statement_of(made)
    st["record_version"] = "ap2-evidence-record/9"
    st["signer"]["thumbprint"] = jwk_thumbprint(public_jwk(key))
    assert run("check", _resign(st, key, tmp_path / "v.jws")) == record.EXIT_USAGE
    assert "reads only 'ap2-evidence-record/2'" in capsys.readouterr().err


@pytest.mark.parametrize("text", ["", "not a jws", "a.b", "{}"])
def test_unreadable_record(tmp_path: Path, text: str) -> None:
    p = tmp_path / "r.jws"
    p.write_text(text, encoding="ascii")
    assert run("check", p) == record.EXIT_USAGE


def test_newer_tool_version_is_reported(
    tmp_path: Path, made: Path, signer: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    st = statement_of(made)
    st["tool"]["version"] = "0.0.1"
    key = serialization.load_pem_private_key(signer[0].read_bytes(), None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    rec = _resign(st, key, tmp_path / "old.jws")
    assert run("check", rec, "--bundle", BUNDLE, "--trusted-keys", KEYS) == 0
    out = capsys.readouterr().out
    assert "made with ap2-evidence 0.0.1" in out and "can legitimately differ" in out


def test_recorded_result_differs_is_reported(
    tmp_path: Path, made: Path, signer: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    st = statement_of(made)
    st["result"]["checks"][0]["status"] = "WARN"
    st["result"]["checks"][0]["reason"] = "invented"
    st["result"]["summary"]["pass"] -= 1
    st["result"]["summary"]["warn"] += 1
    key = serialization.load_pem_private_key(signer[0].read_bytes(), None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    rec = _resign(st, key, tmp_path / "d.jws")
    assert run("check", rec, "--bundle", BUNDLE, "--trusted-keys", KEYS) == record.EXIT_DIFFERENT
    out = capsys.readouterr().out
    assert "B01: recorded WARN (invented), now PASS" in out
    assert "summary: recorded 71 pass, 0 fail, 1 warn" in out


@pytest.mark.parametrize(
    "change",
    [
        {"summary": {"pass": 86, "fail": 0, "warn": 0, "skip": 0}},
        {"exit_code": 0},
        {"verdict": "FAILED", "exit_code": 1},
        {"key_trust": "pinned"},
    ],
)
def test_record_disagreeing_with_itself_is_refused(
    tmp_path: Path, signer: tuple[Path, Path], change: dict[str, Any]
) -> None:
    """M1: a re-signed record whose summary, exit code or key trust its checks do not support."""
    out = tmp_path / "inc.jws"
    assert run("make", BUNDLE, "--signing-key", signer[0], "--out", out) == 3  # no keys pinned
    st = statement_of(out)
    st["result"].update(change)
    key = serialization.load_pem_private_key(signer[0].read_bytes(), None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    with pytest.raises(record.InputError, match="statement is not valid"):
        record.check_record(_resign(st, key, tmp_path / "x.jws").read_text("ascii").strip())


def test_forged_record_text_is_never_shown_as_fact(
    tmp_path: Path, signer: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """M1: an all-PASS, self-consistent forgery is shown as the record's claim and differs."""
    out = tmp_path / "r.jws"
    run("make", BUNDLE, "--signing-key", signer[0], "--out", out)
    st = statement_of(out)
    for c in st["result"]["checks"]:
        c["status"], c["reason"] = "PASS", None
    n = len(st["result"]["checks"])
    st["result"].update(
        verdict="VERIFIED", exit_code=0, summary={"pass": n, "fail": 0, "warn": 0, "skip": 0}
    )
    key = serialization.load_pem_private_key(signer[0].read_bytes(), None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    forged = _resign(st, key, tmp_path / "f.jws")
    capsys.readouterr()
    assert run("check", forged, "--bundle", BUNDLE) == record.EXIT_DIFFERENT
    text = capsys.readouterr().out
    assert "Record (the signer's statement, checked below)" in text
    assert "verdict: recorded VERIFIED, now INCOMPLETE" in text
    assert f"summary: recorded {n} pass" in text
    assert "pinned (all three" not in text
    assert "RESULT: RECORD VALID BUT NOT REPRODUCED" in text


# ------------------------------------------------------------------------------ changed inputs


def test_bundle_changed_after(
    tmp_path: Path, made: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = bytearray(BUNDLE.read_bytes())
    data[data.index(b'"bundle_version"') + 1] = ord("B")  # one byte
    changed = tmp_path / "changed.json"
    changed.write_bytes(bytes(data))
    assert run("check", made, "--bundle", changed, "--trusted-keys", KEYS) == record.EXIT_DIFFERENT
    out = capsys.readouterr().out
    assert "these are not the bytes that were verified" in out
    assert "NOT REPRODUCED" in out


def test_keys_file_changed_after(
    tmp_path: Path, made: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    keys = json.loads(KEYS.read_text("utf-8"))
    keys["merchant"] = [public_jwk(other_key())]
    changed = tmp_path / "keys.json"
    changed.write_text(json.dumps(keys), encoding="utf-8")
    assert run("check", made, "--bundle", BUNDLE, "--trusted-keys", changed) == 1
    out = capsys.readouterr().out
    assert "the record lists merchant key" in out and "which you did not give" in out


def test_keys_file_reformatted_still_reproduces(
    tmp_path: Path, made: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reformatted = tmp_path / "keys.json"
    reformatted.write_text(json.dumps(json.loads(KEYS.read_text("utf-8"))), encoding="utf-8")
    assert run("check", made, "--bundle", BUNDLE, "--trusted-keys", reformatted) == 0
    assert "the same 3 key(s)" in capsys.readouterr().out


# ------------------------------------------------------------------------------ make refusals


def test_unreadable_input_is_not_signed(
    tmp_path: Path, signer: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "r.jws"
    notjson = tmp_path / "x.json"
    notjson.write_text("not json", encoding="utf-8")
    for bundle in (notjson, tmp_path / "missing.json", KEYS):
        assert run("make", bundle, "--signing-key", signer[0], "--out", out) == 2
        assert not out.exists()
    empty = tmp_path / "empty.json"
    empty.write_text("{}", encoding="utf-8")
    assert run("make", empty, "--signing-key", signer[0], "--out", out) == 2
    assert not out.exists()


def test_make_refuses_to_overwrite(tmp_path: Path, made: Path, signer: tuple[Path, Path]) -> None:
    before = made.read_bytes()
    assert run("make", BUNDLE, "--signing-key", signer[0], "--out", made) == 2
    assert made.read_bytes() == before
    assert run("make", BUNDLE, "--signing-key", signer[0], "--out", made, "--force") == 3
    assert made.read_bytes() != before


def test_make_refuses_output_over_input(tmp_path: Path, signer: tuple[Path, Path]) -> None:
    copy = tmp_path / "b.json"
    copy.write_bytes(BUNDLE.read_bytes())
    assert run("make", copy, "--signing-key", signer[0], "--out", copy, "--force") == 2
    assert copy.read_bytes() == BUNDLE.read_bytes()
    out = tmp_path / "r.jws"
    assert run("make", copy, "--signing-key", signer[0], "--out", out, "--archive", out) == 2


def test_signing_key_forms(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    key = other_key()
    sec1 = tmp_path / "sec1.pem"
    sec1.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    assert run("make", BUNDLE, "--signing-key", sec1, "--out", tmp_path / "a.jws") == 3
    enc = tmp_path / "enc.pem"
    enc.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"pw"),
        )
    )
    capsys.readouterr()
    assert run("make", BUNDLE, "--signing-key", enc, "--out", tmp_path / "b.jws") == 2
    assert "never prompts" in capsys.readouterr().err
    pub = tmp_path / "pub.pem"
    pub.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    assert run("make", BUNDLE, "--signing-key", pub, "--out", tmp_path / "c.jws") == 2
    p384 = tmp_path / "p384.pem"
    pem = signing_key_pem(ec.generate_private_key(ec.SECP384R1()))
    p384.write_bytes(pem)
    assert run("make", BUNDLE, "--signing-key", p384, "--out", tmp_path / "d.jws") == 2
    err = capsys.readouterr().err
    assert "not an EC P-256 key" in err
    assert pem.decode().splitlines()[1] not in err  # key material is never echoed


def test_signer_key_must_be_public(
    tmp_path: Path, made: Path, signer: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("check", made, "--signer-key", signer[0]) == 2
    assert "PRIVATE key" in capsys.readouterr().err


# ------------------------------------------------------------------------------ new-key


def test_new_key(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    key, pub = tmp_path / "k.pem", tmp_path / "k.jwk"
    assert run("new-key", "--out", key, "--public-out", pub) == 0
    out = capsys.readouterr().out
    loaded = serialization.load_pem_private_key(key.read_bytes(), None)
    assert isinstance(loaded, ec.EllipticCurvePrivateKey)
    assert key.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    thumb = jwk_thumbprint(public_jwk(loaded))
    assert f"public key thumbprint (RFC 7638): {thumb}" in out
    assert "private" in out.splitlines()[-1]
    assert json.loads(pub.read_text("utf-8"))["kid"] == thumb
    if os.name != "nt":
        assert (key.stat().st_mode & 0o777) == 0o600


def test_new_key_refuses_to_overwrite(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    key, pub = tmp_path / "k.pem", tmp_path / "k.jwk"
    key.write_text("keep me", encoding="ascii")
    assert run("new-key", "--out", key) == 2
    assert key.read_text("ascii") == "keep me"
    assert "already exists" in capsys.readouterr().err
    other = tmp_path / "other.pem"
    pub.write_text("keep", encoding="ascii")
    assert run("new-key", "--out", other, "--public-out", pub) == 2
    assert not other.exists() and pub.read_text("ascii") == "keep"


def test_run_without_sub_verb(capsys: pytest.CaptureFixture[str]) -> None:
    from ap2_evidence.bundle import InputError

    with pytest.raises(InputError, match="record make"):
        record.run(parser().parse_args(["record"]))
    assert run() == 2
    err = capsys.readouterr().err
    assert err.startswith("ap2-evidence: error: give one of: record make") and err.count("\n") == 1


def test_no_forbidden_words() -> None:
    texts = [
        (ROOT / "src" / "ap2_evidence" / "record.py").read_text("utf-8"),
        (ROOT / "docs" / "verification-record.md").read_text("utf-8"),
    ]
    for text in texts:
        low = text.lower()
        for word in ("certificate", "certified", "notarized", "notarised", "proof of", "legally"):
            assert word not in low, word
        assert "—" not in text


def test_archive_bytes_hold_no_local_paths(tmp_path: Path, signer: tuple[Path, Path]) -> None:
    out, arch = tmp_path / "r.jws", tmp_path / "a.zip"
    run("make", BUNDLE, "--trusted-keys", KEYS, "--signing-key", signer[0], "--out", out,
        "--archive", arch)  # fmt: skip
    with zipfile.ZipFile(io.BytesIO(arch.read_bytes())) as zf:
        names = [i.filename for i in zf.infolist()]
        manifest = zf.read("MANIFEST.txt")
    assert names == [
        "MANIFEST.txt", "record.jws", "bundle.json", "trusted-keys.json", "pinned-keys.json",
        "report.json", "report.html",
    ]  # fmt: skip
    assert str(tmp_path).encode() not in manifest and b"signer.pem" not in manifest
