"""Offline checks of how a bundle is pinned and put together.

Run from the repository root:

    uv run --project licensedb pytest tests
"""

from __future__ import annotations

import contextlib
import io
import json
import re
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(ROOT / "scripts"))

import assemble_bundle  # noqa: E402
import check_digests  # noqa: E402


def test_no_override_holds_a_package_below_what_its_dependents_ask_for():
    """An override is there to raise a version, and nothing says when upstream has passed it."""

    def numbers(version: str) -> list[int]:
        return [int(part) for part in version.split(".")]

    lock = (ROOT / "bun.lock").read_text()
    for name, held in json.loads((ROOT / "package.json").read_text())["overrides"].items():
        asked = re.findall(rf'"{re.escape(name)}": "[\^~]?(\d+\.\d+\.\d+)"', lock)
        assert numbers(held) >= max(map(numbers, asked)), name


def archive_of(path: Path, *members: tuple[str, bytes, str]) -> Path:
    """A tar with these members, each a name, its type and where it links to."""
    with tarfile.open(path, "w:gz") as tar:
        for name, kind, target in members:
            entry = tarfile.TarInfo(name)
            entry.type, entry.linkname, entry.mode = kind, target, 0o755
            entry.size = 4 if kind == tarfile.REGTYPE else 0
            tar.addfile(entry, io.BytesIO(b"tool"))
    return path


def test_an_archive_unpacks_with_its_links_and_modes(tmp_path):
    """The shapes vendors ship: a wrapper directory, a tool, and links to it."""
    archive = archive_of(
        tmp_path / "a.tar.gz",
        ("jdk/bin", tarfile.DIRTYPE, ""),
        ("jdk/bin/java", tarfile.REGTYPE, ""),
        ("jdk/legal/java", tarfile.SYMTYPE, "../bin/java"),
        ("jdk/bin/same", tarfile.LNKTYPE, "jdk/bin/java"),
    )
    assemble_bundle.safe_extract(archive, tmp_path / "into")
    jdk = tmp_path / "into" / "jdk"
    assert (jdk / "legal" / "java").readlink() == Path("../bin/java")
    assert (jdk / "bin" / "same").read_bytes() == b"tool"
    assert (jdk / "bin" / "java").stat().st_mode & 0o777 == 0o755


@pytest.mark.parametrize("members", [
    [("../into-too/tool", tarfile.REGTYPE, "")],
    # Each link looks harmless until the one before it is on disk.
    [("a/up", tarfile.SYMTYPE, ".."), ("a/out", tarfile.SYMTYPE, "up/.."), ("a/out/tool", tarfile.REGTYPE, "")],
    # A hard link names its target from the top of the archive.
    [("a/tool", tarfile.LNKTYPE, "../outside")],
])
def test_an_archive_cannot_reach_outside_its_directory(tmp_path, members):
    outside = tmp_path / "outside"
    outside.write_text("mine")
    archive = archive_of(tmp_path / "a.tar.gz", *members)
    # Some versions of Python refuse a link and some rewrite it to stay inside.
    with contextlib.suppress(tarfile.FilterError):
        assemble_bundle.safe_extract(archive, tmp_path / "into")
    assert {p.name for p in tmp_path.iterdir()} <= {"a.tar.gz", "into", "outside"}
    assert outside.stat().st_nlink == 1


def test_a_zip_cannot_reach_a_sibling_with_a_longer_name(tmp_path):
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as zf:
        zf.writestr("../into-too/tool", "tool")
    with pytest.raises(SystemExit):
        assemble_bundle.safe_extract(tmp_path / "a.zip", tmp_path / "into")


# Stands in for keytool: two roots in a file, listed the way keytool prints them.
# The date is German unless the caller asks for English, as it is on such a machine.
FAKE_KEYTOOL = """#!/bin/bash
store="$(dirname "$0")/../lib/security/cacerts"
case "$*" in
  *-delete*) sed -i.bak "/^${@: -1} /d" "$store" ;;
  *)
    day="25.08.2016"
    case "$*" in *-Duser.language=en*) day="Aug 25, 2016" ;; esac
    while read -r alias fingerprint; do
      echo "$alias, $day, trustedCertEntry, "
      echo "Certificate fingerprint (SHA-256): $fingerprint"
    done < "$store"
    ;;
esac
"""


@pytest.fixture
def jdk(tmp_path: Path) -> Path:
    for path, content in {"bin/keytool": FAKE_KEYTOOL, "lib/security/cacerts": "good AA:01\nbad BB:02\n"}.items():
        (tmp_path / path).parent.mkdir(parents=True)
        (tmp_path / path).write_text(content)
    (tmp_path / "bin" / "keytool").chmod(0o755)
    return tmp_path


def test_a_distrusted_root_is_removed_whatever_the_locale(jdk):
    assemble_bundle.remove_trusted_roots("jdk", jdk, ["bb:02", "CC:03"])
    assert (jdk / "lib" / "security" / "cacerts").read_text() == "good AA:01\n"


def test_a_keystore_nothing_was_read_from_stops_the_build(jdk):
    keytool = jdk / "bin" / "keytool"
    keytool.write_text(FAKE_KEYTOOL.replace("trustedCertEntry", "trusted"))
    with pytest.raises(SystemExit):
        assemble_bundle.remove_trusted_roots("jdk", jdk, ["BB:02"])


@pytest.mark.parametrize("unreachable, code", [("arm64", 1), ("nothing", 0)])
def test_an_update_that_could_not_read_every_asset_fails(monkeypatch, tmp_path, unreachable, code):
    pins = "\n".join(
        f'[bundle.b.upstream.t.{arch}]\nurl = "https://x.example/{arch}"\nsha256 = "old-{arch}"'
        for arch in ("amd64", "arm64")
    )
    manifest = tmp_path / "bundles.toml"
    manifest.write_text(f'[bundle.b.upstream.t]\nversion = "1"\n{pins}\n')
    monkeypatch.setattr(check_digests, "MANIFEST", manifest)
    monkeypatch.setattr(check_digests, "PHP_RELEASE", tmp_path / "none")
    monkeypatch.setattr(check_digests, "digest_of", lambda url, _: None if url.endswith(unreachable) else "new")
    monkeypatch.setattr(sys, "argv", ["check_digests.py", "--update"])
    assert check_digests.main() == code
    # What could be read is written all the same.
    assert 'sha256 = "new"' in manifest.read_text()
    assert ('sha256 = "old-arm64"' in manifest.read_text()) is bool(code)
