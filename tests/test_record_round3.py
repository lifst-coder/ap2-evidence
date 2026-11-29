"""Third review of ``record check``: damaged archives, altered records, the other signature form.

N4: every unreadable or damaged archive gives exit 2 with one line, never a traceback. U1: a
record whose bytes changed after signing is a signature failure (exit 4) whenever its header
can be read. N7: the other valid ECDSA signature over the same record is the same record.
"""

from __future__ import annotations

import io
import random
import zipfile
from pathlib import Path

import pytest

from ap2_evidence import strictjson
from ap2_evidence.jose import b64url_decode, b64url_encode
from test_record import BUNDLE, KEYS, run

N_P256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _high_s(token: str) -> str:
    h, p, s = token.split(".")
    raw = b64url_decode(s)
    r, sv = raw[:32], int.from_bytes(raw[32:], "big")
    return f"{h}.{p}.{b64url_encode(r + (N_P256 - sv).to_bytes(32, 'big'))}"


@pytest.fixture
def made(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> tuple[Path, Path, Path]:
    key, pub = tmp_path / "signer.pem", tmp_path / "signer.jwk"
    assert run("new-key", "--out", key, "--public-out", pub) == 0
    out, arch = tmp_path / "rec.jws", tmp_path / "a.zip"
    code = run(
        "make", BUNDLE, "--trusted-keys", KEYS, "--signing-key", key, "--out", out,
        "--archive", arch,
    )  # fmt: skip
    assert code == 0
    capsys.readouterr()
    return arch, out, pub


def _one_line(err: str) -> str:
    lines = [x for x in err.splitlines() if x.strip()]
    assert len(lines) == 1, err
    assert "Traceback" not in err
    return lines[0]


def test_damaged_deflate_data_is_exit_2_with_one_line(
    made: tuple[Path, Path, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """r6b_zlib: the deflate stream of bundle.json damaged in the middle."""
    arch = made[0]
    raw = bytearray(arch.read_bytes())
    with zipfile.ZipFile(arch) as zf:
        info = zf.getinfo("bundle.json")
    start = info.header_offset + 30 + len(info.filename) + len(info.extra)
    for k in range(start + 20, start + 60):
        raw[k] ^= 0x5A
    bad = tmp_path / "zlib.zip"
    bad.write_bytes(bytes(raw))
    assert run("check", "--archive", bad) == 2
    assert "damaged" in _one_line(capsys.readouterr().err)


def test_archive_fuzz_never_crashes(
    made: tuple[Path, Path, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """r6_fuzz, archive part: damaged bytes, damaged runs and truncation give an exit code."""
    good = made[0].read_bytes()
    rng = random.Random(3)
    target = tmp_path / "f.zip"
    for _ in range(120):
        z = bytearray(good)
        mode = rng.random()
        if mode < 0.5:
            for _ in range(rng.randint(1, 6)):
                z[rng.randrange(len(z))] = rng.randrange(256)
        elif mode < 0.8:
            a = rng.randrange(len(z))
            for k in range(a, min(len(z), a + rng.randint(4, 80))):
                z[k] ^= 0x5A
        else:
            z = z[: rng.randrange(1, len(z))]
        target.write_bytes(bytes(z))
        code = run("check", "--archive", target)
        out, err = capsys.readouterr()
        assert code in (0, 1, 2, 3, 4)
        assert "Traceback" not in err + out
        if code == 2:
            _one_line(err)


def test_unsupported_compression_and_encryption_are_refused(
    made: tuple[Path, Path, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with zipfile.ZipFile(made[0]) as zf:
        items = [(i.filename, zf.read(i)) for i in zf.infolist()]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_BZIP2) as zf:
        for name, data in items:
            zf.writestr(name, data)
    bz = tmp_path / "bz.zip"
    bz.write_bytes(buf.getvalue())
    assert run("check", "--archive", bz) == 2
    assert "compression" in _one_line(capsys.readouterr().err)
    raw = bytearray(made[0].read_bytes())
    central = raw.find(b"PK\x01\x02")
    raw[central + 8] |= 0x1  # the first central directory entry says "encrypted"
    enc = tmp_path / "enc.zip"
    enc.write_bytes(bytes(raw))
    assert run("check", "--archive", enc) == 2
    _one_line(capsys.readouterr().err)


@pytest.mark.parametrize("where", [150, 200, 400, 800])
def test_payload_bytes_altered_after_signing_is_exit_4(
    made: tuple[Path, Path, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str], where: int
) -> None:
    """U1: a changed byte inside the payload is a signature failure, not 'not a JWS'."""
    _arch, out, pub = made
    h, p, s = out.read_text("ascii").strip().split(".")
    raw = bytearray(b64url_decode(p))
    raw[where % len(raw)] = 0x01  # a control character: the payload is no longer JSON
    bad = tmp_path / "altered.jws"
    bad.write_text(f"{h}.{b64url_encode(bytes(raw))}.{s}\n", encoding="ascii")
    assert run("check", bad, "--bundle", BUNDLE, "--signer-key", pub) == 4
    text = capsys.readouterr().out
    assert "SIGNATURE NOT VALID (exit 4)" in text


def test_non_jws_input_stays_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    junk = tmp_path / "junk.jws"
    junk.write_text("not a record at all\n", encoding="ascii")
    assert run("check", junk, "--bundle", BUNDLE) == 2
    assert "not a compact JWS" in _one_line(capsys.readouterr().err)


def test_json_error_message_has_no_doubled_at() -> None:
    with pytest.raises(strictjson.StrictJsonError) as exc:
        strictjson.loads('{"a": "x\x01"}')
    assert "at at" not in str(exc.value)
    assert "Invalid control character at position" in str(exc.value)


def test_the_other_signature_form_of_a_record_is_the_same_record(
    made: tuple[Path, Path, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """N7: the high-S form of a genuine record, checked with its own archive."""
    arch, out, _pub = made
    hs = tmp_path / "hs.jws"
    hs.write_text(_high_s(out.read_text("ascii").strip()) + "\n", encoding="ascii")
    code = run("check", hs, "--archive", arch)
    text = capsys.readouterr().out
    assert code == 0, text
    assert "is not the record that was checked" not in text
    assert "another valid signature over the same signed header and statement" in text


def test_strict_json_refuses_numbers_it_cannot_represent() -> None:
    """N1 (a): 1e400 is read as infinity by Python's json; refused like Infinity itself."""
    for text in ("1e400", "-1e400", "[1E999]", '{"x": 1e400}', "123e456"):
        with pytest.raises(strictjson.StrictJsonError):
            strictjson.loads(text)
    assert strictjson.loads("1e308") == 1e308
    assert strictjson.loads("1e-400") == 0.0
