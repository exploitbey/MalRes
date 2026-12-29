import asyncio
import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app.analyzers.hash_calculator import HashCalculator


def write_sample(tmp_path, name, payload):
    path = tmp_path / name
    path.write_bytes(payload)
    return str(path)


def expected(payload):
    return {
        "md5": hashlib.md5(payload).hexdigest(),
        "sha1": hashlib.sha1(payload).hexdigest(),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }


def test_abc_matches_known_test_vectors(tmp_path):
    path = write_sample(tmp_path, "abc.bin", b"abc")
    result = asyncio.run(HashCalculator().analyze(path))
    assert result == {
        "md5": "900150983cd24fb0d6963f7d28e17f72",
        "sha1": "a9993e364706816aba3e25717850c26c9cd0d89d",
        "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    }


def test_empty_file_produces_standard_empty_digests(tmp_path):
    path = write_sample(tmp_path, "empty", b"")
    result = asyncio.run(HashCalculator().analyze(path))
    assert result == expected(b"")
    assert result["md5"] == "d41d8cd98f00b204e9800998ecf8427e"
    assert result["sha1"] == "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    assert result["sha256"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_binary_payload_with_nulls_and_high_bytes(tmp_path):
    payload = b"\x00\xffMZ\x90\x00" * 64 + bytes(range(256))
    path = write_sample(tmp_path, "blob.bin", payload)
    result = asyncio.run(HashCalculator().analyze(path))
    assert result == expected(payload)


@pytest.mark.parametrize("size", [1, 8191, 8192, 8193, 16384, 20000])
def test_files_around_chunk_boundaries(tmp_path, size):
    payload = bytes((i * 31 + 7) % 256 for i in range(size))
    path = write_sample(tmp_path, f"chunk_{size}.bin", payload)
    result = asyncio.run(HashCalculator().analyze(path))
    assert result == expected(payload)
    assert len(result["md5"]) == 32
    assert len(result["sha1"]) == 40
    assert len(result["sha256"]) == 64


def test_digest_is_lowercase_hex(tmp_path):
    path = write_sample(tmp_path, "text.txt", b"malres hash check")
    result = asyncio.run(HashCalculator().analyze(path))
    for value in result.values():
        assert value == value.lower()
        int(value, 16)


def test_run_wraps_result_with_metadata(tmp_path):
    payload = b"wrapped payload for metadata"
    path = write_sample(tmp_path, "meta.bin", payload)
    wrapped = asyncio.run(HashCalculator().run(path))
    assert wrapped["analyzer"] == "hash_calculator"
    assert wrapped["success"] is True
    assert wrapped["data"] == expected(payload)
    assert wrapped["duration_seconds"] >= 0
    assert "error" not in wrapped


def test_run_reports_failure_for_missing_file(tmp_path):
    wrapped = asyncio.run(HashCalculator().run(str(tmp_path / "does-not-exist.bin")))
    assert wrapped["success"] is False
    assert wrapped["data"] is None
    assert "does-not-exist.bin" in wrapped["error"]


def test_single_byte_change_changes_every_digest(tmp_path):
    first = asyncio.run(HashCalculator().analyze(write_sample(tmp_path, "a.bin", b"sample-data")))
    second = asyncio.run(HashCalculator().analyze(write_sample(tmp_path, "b.bin", b"sample-datb")))
    for key in ("md5", "sha1", "sha256"):
        assert first[key] != second[key]
