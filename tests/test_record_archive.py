"""Archives written by ``record make --archive`` and read by ``record check --archive``."""

from __future__ import annotations

import hashlib
import io
import json
import warnings
import zipfile
from pathlib import Path

import pytest

from ap2_evidence import record
from ap2_evidence.jose import parse_compact
from test_record import BUNDLE, KEYS, run


@pytest.fixture
def archive(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> tuple[Path, Path, Path]:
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


def members(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as zf:
        return {i.filename: zf.read(i) for i in zf.infolist()}


def rezip(path: Path, items: list[tuple[str, bytes]]) -> Path:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # duplicate names on purpose
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data in items:
                zf.writestr(name, data)
    return path


def test_archive_contents(archive: tuple[Path, Path, Path]) -> None:
    arch, out, _pub = archive
    m = members(arch)
    assert m["bundle.json"] == BUNDLE.read_bytes()
    assert m["trusted-keys.json"] == KEYS.read_bytes()
    assert m["record.jws"].decode().strip() == out.read_text("ascii").strip()
    assert m["report.html"].startswith(b"<!DOCTYPE html>") or b"<html" in m["report.html"][:200]
    manifest = m["MANIFEST.txt"].decode()
    for name in ("record.jws", "bundle.json", "pinned-keys.json", "report.json", "report.html"):
        assert record.sha256_hex(m[name]) in manifest
    assert "ap2-evidence record check --archive" in manifest
    with zipfile.ZipFile(arch) as zf:
        for info in zf.infolist():
            assert info.date_time == record.ZIP_TIME
            assert info.create_system == 3


def test_documented_report_hash(archive: tuple[Path, Path, Path]) -> None:
    """The Python snippet in docs/verification-record.md gives the recorded report hash."""
    arch, out, _pub = archive
    report = json.loads(members(arch)["report.json"].decode("utf-8"))
    report.pop("generated_at")
    canonical = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(canonical.encode("ascii")).hexdigest()
    payload = parse_compact(out.read_text("ascii").strip()).payload
    assert digest == payload["report"]["sha256"]


def test_check_archive_reproduces(
    archive: tuple[Path, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    arch, out, pub = archive
    assert run("check", "--archive", arch, "--signer-key", pub) == 0
    text = capsys.readouterr().out
    assert "Bundle (archive bundle.json)" in text
    assert "RECORD VALID AND REPRODUCED" in text
    assert run("check", out, "--archive", arch, "--signer-key", pub) == 0


def test_archive_with_changed_bundle(
    tmp_path: Path, archive: tuple[Path, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    arch, _out, pub = archive
    m = members(arch)
    m["bundle.json"] = m["bundle.json"].replace(b"{", b"{ ", 1)  # still the same JSON
    bad = rezip(tmp_path / "bad.zip", list(m.items()))
    assert run("check", "--archive", bad, "--signer-key", pub) == record.EXIT_DIFFERENT
    text = capsys.readouterr().out
    assert "bundle.json: covered by the signature, but it DIFFERS from the record" in text
    assert "these are not the bytes that were verified" in text
    assert text.count("these are not the bytes") == 1  # reported once
    # what the changed bytes give is said, without endorsing them
    assert "For information only: the bytes you gave (not the ones the record is about)" in text


def test_archive_with_other_record(
    tmp_path: Path, archive: tuple[Path, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    arch, out, pub = archive
    m = members(arch)
    m["report.json"] = m["report.json"].replace(b'"VERIFIED"', b'"FAILED"', 1)
    bad = rezip(tmp_path / "bad.zip", list(m.items()))
    assert run("check", out, "--archive", bad, "--signer-key", pub) == record.EXIT_DIFFERENT
    assert "the archive's report.json is not the file the record names" in capsys.readouterr().out


def test_forged_report_html_with_updated_manifest(
    tmp_path: Path, archive: tuple[Path, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """M2: report.html is bound to the signed statement; the unsigned manifest decides nothing."""
    arch, _out, pub = archive
    m = members(arch)
    fake = b"<!doctype html><title>Report</title><h1>VERDICT: VERIFIED (keys: pinned)</h1>"
    old = m["report.html"]
    line = f"{record.sha256_hex(old)}  {len(old)}  report.html".encode()
    assert line in m["MANIFEST.txt"]
    m["MANIFEST.txt"] = m["MANIFEST.txt"].replace(
        line, f"{record.sha256_hex(fake)}  {len(fake)}  report.html".encode()
    )
    m["report.html"] = fake
    bad = rezip(tmp_path / "forged.zip", list(m.items()))
    assert run("check", "--archive", bad, "--signer-key", pub) == record.EXIT_DIFFERENT
    text = capsys.readouterr().out
    assert "report.html: covered by the signature, but it DIFFERS from the record" in text
    assert "the archive's report.html is not the file the record names" in text
    assert "MANIFEST.txt: not covered by the signature" in text


def test_every_member_is_covered_or_named(
    archive: tuple[Path, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    arch, _out, pub = archive
    assert run("check", "--archive", arch, "--signer-key", pub) == 0
    text = capsys.readouterr().out
    for name in ("bundle.json", "trusted-keys.json", "pinned-keys.json", "report.json"):
        assert f"  {name}: covered by the signature; its SHA-256 matches the record" in text
    assert "  report.html: covered by the signature; its SHA-256 matches the record" in text
    assert "  record.jws: the record checked here" in text


def test_missing_member_named_by_the_record(
    tmp_path: Path, archive: tuple[Path, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    arch, _out, pub = archive
    m = members(arch)
    del m["report.html"]
    bad = rezip(tmp_path / "less.zip", list(m.items()))
    assert run("check", "--archive", bad, "--signer-key", pub) == record.EXIT_DIFFERENT
    assert "the record names report.html, which is not in the archive" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("name", "message"),
    [
        ("../bundle.json", "goes up a folder"),
        ("a/../../x", "goes up a folder"),
        ("/etc/passwd", "absolute path"),
        ("C:/x.json", "absolute path"),
        ("dir/", "folder entry"),
        ("bad\x01name", "disallowed character"),
    ],
)
def test_hostile_member_names(
    tmp_path: Path,
    archive: tuple[Path, Path, Path],
    name: str,
    message: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    arch, _out, _pub = archive
    items = list(members(arch).items()) + [(name, b"x")]
    bad = rezip(tmp_path / "bad.zip", items)
    assert run("check", "--archive", bad) == record.EXIT_USAGE
    assert message in capsys.readouterr().err
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(
        ["a.zip", "bad.zip", "rec.jws", "signer.jwk", "signer.pem"]
    )  # nothing was extracted


def test_backslash_member_name(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo("x")
        zf.writestr(info, b"1")
    raw = buf.getvalue().replace(b"x", b"\\", 2)  # local header and central directory name
    bad = tmp_path / "b.zip"
    bad.write_bytes(raw)
    assert run("check", "--archive", bad) == record.EXIT_USAGE


@pytest.mark.parametrize("dup", ["record.jws", "RECORD.jws"])
def test_duplicate_member_names(
    tmp_path: Path,
    archive: tuple[Path, Path, Path],
    dup: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    arch, _out, _pub = archive
    items = list(members(arch).items()) + [(dup, b"other")]
    bad = rezip(tmp_path / "dup.zip", items)
    assert run("check", "--archive", bad) == record.EXIT_USAGE
    assert "two members named" in capsys.readouterr().err


def test_member_larger_than_limit(
    tmp_path: Path,
    archive: tuple[Path, Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    arch, _out, _pub = archive
    monkeypatch.setitem(record._MEMBER_LIMITS, "bundle.json", 1000)
    assert run("check", "--archive", arch) == record.EXIT_USAGE
    assert "'bundle.json' is larger than 1000 bytes" in capsys.readouterr().err
    monkeypatch.setattr(record, "MAX_MEMBER_BYTES", 1000)
    assert run("check", "--archive", arch) == record.EXIT_USAGE
    assert "is larger than 1000 bytes" in capsys.readouterr().err


def test_highly_compressed_member(
    tmp_path: Path, archive: tuple[Path, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    arch, _out, _pub = archive
    items = list(members(arch).items()) + [("padding.bin", b"\0" * (4 * 1024 * 1024))]
    bad = rezip(tmp_path / "bomb.zip", items)
    assert run("check", "--archive", bad) == record.EXIT_USAGE
    assert "compressed more than 200 to 1" in capsys.readouterr().err


def test_too_many_members(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = rezip(tmp_path / "many.zip", [(f"f{i}", b"x") for i in range(record.MAX_MEMBERS + 1)])
    assert run("check", "--archive", bad) == record.EXIT_USAGE
    assert "members" in capsys.readouterr().err


def test_not_a_zip(tmp_path: Path) -> None:
    bad = tmp_path / "x.zip"
    bad.write_bytes(b"PK\x03\x04 not really")
    assert run("check", "--archive", bad) == record.EXIT_USAGE


def test_unknown_safe_member_is_ignored(
    tmp_path: Path, archive: tuple[Path, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    arch, _out, pub = archive
    items = list(members(arch).items()) + [("notes.txt", b"hello")]
    extra = rezip(tmp_path / "extra.zip", items)
    assert run("check", "--archive", extra, "--signer-key", pub) == 0
    assert "  notes.txt: NOT covered by the signature; not read" in capsys.readouterr().out


def test_symlink_member(
    tmp_path: Path, archive: tuple[Path, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    arch, _out, _pub = archive
    buf = tmp_path / "link.zip"
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in members(arch).items():
            zf.writestr(name, data)
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = (0o120777) << 16
        zf.writestr(info, b"/etc/passwd")
    assert run("check", "--archive", buf) == record.EXIT_USAGE
    assert "symbolic link" in capsys.readouterr().err
