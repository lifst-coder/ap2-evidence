"""What a record's options, signer and inputs are, in words (review findings H4, L2, L3)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from ap2_evidence import record
from ap2_evidence.bundle import load_trusted_keys
from ap2_evidence.demo import DemoBuilder
from ap2_evidence.jose import jwk_thumbprint, public_jwk, sign_es256_bytes
from ap2_evidence.keys import signing_key_pem
from helpers import KEYS, NOW, trusted_for
from test_ledger import Mint
from test_record import BUNDLE, run


@pytest.fixture
def files(tmp_path: Path) -> dict[str, Path]:
    key, pub = tmp_path / "signer.pem", tmp_path / "signer.jwk"
    assert run("new-key", "--out", key, "--public-out", pub) == 0
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps(trusted_for(DemoBuilder(keys=KEYS, now=NOW))), encoding="utf-8")
    # the payment receipt is signed 2000 s before the closed mandate: out of order
    late = Mint(constraints=()).builder(1, 15000, 2000, receipt_at=10).build().bundle
    bundle = tmp_path / "pay.json"
    bundle.write_text(json.dumps(late), encoding="utf-8")
    return {"key": key, "pub": pub, "keys": keys, "bundle": bundle}


def _make(files: dict[str, Path], out: Path, *extra: Any) -> int:
    return run(
        "make", files["bundle"], "--trusted-keys", files["keys"], "--signing-key", files["key"],
        "--out", out, "--archive", out.with_suffix(".zip"), *extra,
    )  # fmt: skip


def test_plain_verify_fails_the_out_of_order_bundle(files: dict[str, Path]) -> None:
    from ap2_evidence.cli import main

    assert main(["verify", str(files["bundle"]), "--trusted-keys", str(files["keys"])]) == 1


def test_huge_skew_is_not_signed(
    tmp_path: Path, files: dict[str, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "r.jws"
    assert _make(files, out, "--skew", "999999999") == record.EXIT_USAGE
    assert "--skew 999999999 is more than 86400 seconds (one day)" in capsys.readouterr().err
    assert not out.exists()
    with pytest.raises(record.InputError):
        record.make_record(files["bundle"].read_bytes(), signing_key=_key(), skew=86401)


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def test_options_are_shown_and_marked(
    tmp_path: Path, files: dict[str, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """H4: make and check list every option; check says on the RESULT line that they differ."""
    out = tmp_path / "r.jws"
    assert _make(files, out, "--skew", "86400", "--prior-total", "0", "USD") == 0
    made = capsys.readouterr().out
    assert "  * time tolerance (--skew): 86400 seconds (default 300)" in made
    assert "  * earlier spend under the mandate (--prior-total): 0 minor units of USD" in made
    assert "    only pinned keys accepted (--require-pinned): no (the default)" in made
    assert "note: these options differ from what 'verify' uses by default" in made
    code = run("check", "--archive", out.with_suffix(".zip"), "--signer-key", files["pub"])
    text = capsys.readouterr().out
    assert code == record.EXIT_REPRODUCED
    result = next(x for x in text.splitlines() if x.startswith("RESULT:"))
    assert "the recorded verdict is VERIFIED, keys pinned" in result
    assert (
        "Reproduced with the signer's options, which differ from the defaults: time tolerance "
        "86400 seconds (default 300); earlier spend asserted as 0 minor units of USD"
    ) in result
    assert "With the default options the verdict is FAILED." in result
    assert "With the default options (what 'verify BUNDLE --trusted-keys KEYS' gives you" in text
    # --defaults turns that into a difference
    code = run(
        "check", "--archive", out.with_suffix(".zip"), "--signer-key", files["pub"], "--defaults"
    )
    text = capsys.readouterr().out
    assert code == record.EXIT_DIFFERENT
    assert "with the default options the verdict is FAILED, but the record says VERIFIED" in text


def test_forged_record_with_a_huge_skew_is_shown(
    tmp_path: Path, files: dict[str, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """A record made outside 'record make' with --skew 999999999 is displayed, not hidden."""
    data = files["bundle"].read_bytes()
    store = load_trusted_keys(files["keys"].read_text("utf-8"))
    key = _key()
    options = record.normalise_options(999999999, None, {})
    rep = record.cliopts.verify_bundle_bytes(data, "bundle", **record.verify_kwargs(store, options))
    assert rep.verdict == "VERIFIED"
    st = record.build_statement(
        bundle_bytes=data, store=store, trusted_file_bytes=None, options=options, report=rep,
        signer_jwk=public_jwk(key), verified_at="2026-11-01T00:00:00Z",
    )  # fmt: skip
    rec = tmp_path / "f.jws"
    rec.write_text(record.sign_statement(st, key), encoding="ascii")
    code = run("check", rec, "--bundle", files["bundle"], "--trusted-keys", files["keys"])
    text = capsys.readouterr().out
    assert code == record.EXIT_REPRODUCED
    assert "  * time tolerance (--skew): 999999999 seconds (default 300)" in text
    result = next(x for x in text.splitlines() if x.startswith("RESULT:"))
    assert "time tolerance 999999999 seconds (default 300)" in result
    assert "With the default options the verdict is FAILED." in result


def test_check_with_default_options_says_so(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key, pub = tmp_path / "s.pem", tmp_path / "s.jwk"
    run("new-key", "--out", key, "--public-out", pub)
    out = tmp_path / "r.jws"
    assert run("make", BUNDLE, "--signing-key", key, "--out", out) == 3
    make_text = capsys.readouterr().out
    assert "pinned keys: none. No key was pinned" in make_text
    assert run("check", out, "--bundle", BUNDLE, "--defaults") == 0
    text = capsys.readouterr().out
    assert "The signer used the options 'verify' uses by default" in text
    result = next(x for x in text.splitlines() if x.startswith("RESULT:"))
    assert "the recorded verdict is INCOMPLETE" in result and "no key was pinned" in result


def test_header_jwk_with_extra_members_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """L2: the header jwk is exactly crv, kty, x, y."""
    key = _key()
    made = record.make_record(BUNDLE.read_bytes(), signing_key=key)
    for extra in ({"kid": "Bank of Example, legal dept"}, {"x5c": ["MIIB"]}, {"use": "sig"}):
        jwk = dict(public_jwk(key), **extra)
        header = {"alg": "ES256", "typ": record.RECORD_TYP, "kid": jwk_thumbprint(jwk), "jwk": jwk}
        token = sign_es256_bytes(
            record.canonical_json(header), record.canonical_json(made.statement), key
        )
        res = record.check_record(token, bundle_bytes=BUNDLE.read_bytes())
        assert res.exit_code == record.EXIT_SIGNATURE
        assert "only crv, kty, x and y" in "\n".join(res.lines)


def test_signer_that_is_a_party_is_named(
    tmp_path: Path, files: dict[str, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """L3: a record signed with the payment processor's own key says so in make and check."""
    proc = tmp_path / "processor.pem"
    proc.write_bytes(signing_key_pem(KEYS.processor))
    good = Mint(constraints=()).payment(1, 10000, 100)
    files["bundle"].write_text(json.dumps(good), encoding="utf-8")
    out = tmp_path / "r.jws"
    code = run(
        "make", files["bundle"], "--trusted-keys", files["keys"], "--signing-key", proc,
        "--out", out,
    )  # fmt: skip
    assert code == 0
    note = "the record's signing key is also an evidence key (payment processor key pinned"
    assert note in capsys.readouterr().out
    assert run("check", out, "--bundle", files["bundle"], "--trusted-keys", files["keys"]) == 0
    text = capsys.readouterr().out
    assert note in text and "key carried in the bundle" in text
    assert "is that party's statement about its own evidence" in text


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (json.dumps({"bundle_version": "ap2-evidence/1"}), "looks like an evidence bundle"),
        (json.dumps({"record_version": "ap2-evidence-record/2"}), "statement as plain JSON"),
        ("[1, 2]", "this is a JSON file, not a record"),
    ],
)
def test_json_given_as_the_record(
    tmp_path: Path, content: str, message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    p = tmp_path / "b.json"
    p.write_text(content, encoding="utf-8")
    assert run("check", p) == record.EXIT_USAGE
    err = capsys.readouterr().err
    assert message in err and "dot-separated" not in err


def test_option_rows_cover_every_option() -> None:
    options: dict[str, Any] = {
        "skew_seconds": 60,
        "at": 1777593600,
        "require_pinned": True,
        "expected": {
            "checkout": {"aud": "a"},
            "checkout_id": "c1",
            "total": {"amount": 1, "currency": "USD"},
            "require_constraints": ["payment.budget"],
            "agent_key": public_jwk(_key()),
        },
        "history": {"prior_total": {"amount": 0, "currency": "USD"}, "prior_uses": 2},
    }
    rows = record.option_rows(options)
    assert all(differs for differs, _line, _short in rows)
    text = "\n".join(line for _d, line, _s in rows)
    for want in (
        "60 seconds (default 300)",
        "2026-05-01T00:00:00Z",
        "--require-pinned): yes",
        "--expect-checkout-aud): 'a'",
        "checkout id (--expect-checkout-id): 'c1'",
        "1 minor units of USD",
        "payment.budget",
        "key thumbprint",
        "(--prior-uses): 2",
    ):
        assert want in text, want
    assert record.non_default(record.DEFAULT_OPTIONS) == []
