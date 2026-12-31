"""Offline checks for the license database generator.

Run from the repository root:

    uv run --project licensedb pytest licensedb

The drift check is the one that matters. The generator's version lists live
here and the lifecycle table lives in sbomify-action, so a distro release added
to one and not the other drifts silently: a database built with no lifecycle
data attached, or a supported release that never gets a database at all. A
Dependabot bump of sbomify-action that brings a new release fails here, which
says exactly which repository config to add.
"""

from __future__ import annotations

import calendar
import gzip
import io
import json
import lzma
import subprocess
import sys
import tarfile
import threading
from datetime import date
from pathlib import Path
from types import SimpleNamespace

import license_expression
import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate  # noqa: E402
import matrix  # noqa: E402
from sbomify_action._enrichment import license_normalizer  # noqa: E402
from sbomify_action._enrichment.lifecycle_data import DISTRO_LIFECYCLE  # noqa: E402


def _end_of(value: str) -> date | None:
    """The last day a lifecycle date could mean: '2026-10' is all of October.

    lifecycle_data.py allows 'YYYY-MM-DD', 'YYYY-MM' and 'YYYY-Qn'. Resolving to
    the upper bound keeps "has this passed?" conservative.
    """
    text = value.strip()
    try:
        if len(text) == 10:
            return date.fromisoformat(text)
        if len(text) == 7 and text[4] == "-":
            year = int(text[:4])
            month = int(text[6]) * 3 if text[5] == "Q" else int(text[5:])
            return date(year, month, calendar.monthrange(year, month)[1])
    except ValueError:
        return None
    return None


def _generator_versions() -> dict[str, set[str]]:
    # Only distros where the generator pins an explicit per-version config are
    # comparable. Alpine builds its repository URL straight from the version
    # string, and Wolfi is a rolling release, so neither has a list of its own.
    versions = {
        "ubuntu": set(generate.UBUNTU_CODENAMES),
        "debian": set(generate.DEBIAN_CODENAMES),
    }
    for distro, repos in generate.RPM_DISTRO_REPOS.items():
        versions[distro] = set(repos)
    return versions


@pytest.mark.parametrize("distro", sorted(_generator_versions()))
def test_generator_and_lifecycle_table_agree(distro):
    built = _generator_versions()[distro]
    tracked = set(DISTRO_LIFECYCLE.get(distro, {}))

    untracked = sorted(built - tracked)
    assert not untracked, (
        f"{distro} {untracked}: the generator builds these but sbomify-action's lifecycle_data.py has no entry"
    )

    # Lifecycle data for a release the generator no longer builds is expected:
    # SBOMs of old images still name it. Only a supported one is a gap.
    today = date.today()
    missing = []
    for version in sorted(tracked - built):
        eol_raw = DISTRO_LIFECYCLE[distro][version].get("end_of_life")
        eol = _end_of(eol_raw) if eol_raw else None
        if eol is None or eol >= today:
            missing.append(version)
    assert not missing, (
        f"{distro} {missing}: sbomify-action tracks these and they are still supported, "
        f"but the generator has no repository configured for them"
    )


def test_matrix_covers_every_distro_the_generator_accepts():
    entries = matrix.build_matrix()
    assert len(entries) == len({(e["distro"], e["version"]) for e in entries}), "duplicate matrix entries"
    distros = {e["distro"] for e in entries}
    assert distros == {"alpine", "amazonlinux", "centos", "debian", "ubuntu", "rocky", "almalinux", "fedora", "wolfi"}


# sbomify-action looks packages up by these exact strings. A change here is a
# change to the database format and has to land in the action as well.
@pytest.mark.parametrize(
    "purl, expected",
    [
        (
            generate.make_apk_purl("musl", "1.2.5-r0", "3.20"),
            "pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64&distro=alpine-3.20",
        ),
        (
            generate.make_deb_purl("bash", "5.2-1", "debian", "12"),
            "pkg:deb/debian/bash@5.2-1?arch=amd64&distro=debian-12",
        ),
        (
            generate.make_rpm_purl("bash", "5.1.8", "9.el9", "rocky", "9"),
            "pkg:rpm/rocky/bash@5.1.8-9.el9?arch=x86_64&distro=rocky-9",
        ),
        (
            generate.make_wolfi_purl("glibc", "2.40-r1"),
            "pkg:apk/wolfi/glibc@2.40-r1?arch=x86_64",
        ),
    ],
)
def test_purl_keys(purl, expected):
    assert purl == expected


COPYRIGHT = """Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/

Files: *
Copyright: Example
License: MIT
"""


def test_the_license_names_are_loaded_before_the_threads_start(monkeypatch, run):
    built_in_main_thread = []

    class Tokenizer(license_expression.AdvancedTokenizer):
        def __init__(self):
            built_in_main_thread.append(threading.current_thread() is threading.main_thread())
            super().__init__()

    monkeypatch.setattr(license_expression, "AdvancedTokenizer", Tokenizer)
    monkeypatch.setattr(license_normalizer._spdx_licensing, "advanced_tokenizer", None)

    assert run(FakeMirror(size=20), "ubuntu", "24.04")
    assert built_in_main_thread == [True]


def test_parse_apkindex():
    index = "P:musl\nV:1.2.5-r0\nL:MIT\n\nP:zlib\nV:1.3.1-r1\nL:Zlib\n"
    assert [p["P"] for p in generate.parse_apkindex(index)] == ["musl", "zlib"]


def test_parse_deb822_continuation_lines():
    text = "Package: bash\nDescription: GNU shell\n more text\n\nPackage: dash\n"
    stanzas = list(generate.parse_deb822(text))
    assert [s["Package"] for s in stanzas] == ["bash", "dash"]
    assert stanzas[0]["Description"] == "GNU shell\nmore text"


INDEXES = ("APKINDEX.tar.gz", "Packages.gz", "Packages.xz", "mirror.list", "repomd.xml", "primary.xml.gz")


class FakeMirror:
    """Stands in for the session: every index it is asked for holds `size` packages of its own."""

    def __init__(self, size: int = 1, unreachable: tuple[str, ...] = (), missing: tuple[str, ...] = ()):
        self.size, self.unreachable, self.missing = size, unreachable, missing
        self.requested: list[str] = []

    def get(self, url: str, **_kwargs) -> requests.Response:
        self.requested.append(url)
        response = requests.Response()
        response.url = url
        response.status_code = 503 if url.endswith(self.unreachable) else 404 if url.endswith(self.missing) else 200
        response.raw = io.BytesIO(self.content(url))
        return response

    def indexes(self) -> list[str]:
        return [url for url in self.requested if url.endswith(INDEXES)]

    def content(self, url: str) -> bytes:
        names = [f"p{len(self.requested)}-{n}" for n in range(self.size)]
        if url.endswith("APKINDEX.tar.gz"):
            index = "".join(f"P:{n}\nV:1-r0\nL:MIT\n\n" for n in names).encode()
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
                entry = tarfile.TarInfo("APKINDEX")
                entry.size = len(index)
                tar.addfile(entry, io.BytesIO(index))
            return buffer.getvalue()
        if "/Packages." in url:
            index = "".join(
                f"Package: {n}\nVersion: 1\nFilename: pool/main/p/{n}/{n}_1_amd64.deb\n\n" for n in names
            ).encode()
            return lzma.compress(index) if url.endswith(".xz") else gzip.compress(index)
        if url.endswith("mirror.list"):
            return b"https://mirror.example/repo/\n"
        if url.endswith("repomd.xml"):
            return (
                b'<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="primary">'
                b'<location href="repodata/primary.xml.gz"/></data></repomd>'
            )
        if url.endswith("primary.xml.gz"):
            packages = "".join(
                f'<package type="rpm"><name>{n}</name><arch>x86_64</arch><version epoch="0" ver="1" rel="1"/>'
                f"<format><rpm:license>MIT</rpm:license></format></package>"
                for n in names
            )
            return gzip.compress(
                '<metadata xmlns="http://linux.duke.edu/metadata/common" '
                f'xmlns:rpm="http://linux.duke.edu/metadata/rpm">{packages}</metadata>'.encode()
            )
        return COPYRIGHT.encode()


@pytest.fixture
def run(monkeypatch, tmp_path):
    """Run the generator against a mirror. Returns the packages it wrote, or None."""

    def run(mirror: FakeMirror, distro: str, version: str, *options: str):
        monkeypatch.setattr(generate, "SESSION", mirror)
        monkeypatch.setattr(generate, "UNREADABLE_PACKAGES", [])
        monkeypatch.setattr(generate, "copyright_service_back_at", 0.0)
        output = tmp_path / "out" / f"{distro}-{version}.json.gz"
        output.parent.mkdir(exist_ok=True)
        argv = ["generate.py", "--distro", distro, "--version", version, "--output", str(output), *options]
        monkeypatch.setattr(sys, "argv", argv)
        try:
            generate.main()
        except (Exception, SystemExit) as e:
            print(f"refused: {e}")
            assert not list(output.parent.iterdir()), "a refused run left a file to upload"
            return None
        with gzip.open(output, "rt") as f:
            return json.load(f)["packages"]

    return run


@pytest.mark.parametrize(
    "distro, version",
    [
        ("alpine", "3.20"),
        ("wolfi", "rolling"),
        ("debian", "11"),
        ("debian", "12"),
        ("ubuntu", "22.04"),
        ("rocky", "9"),
        ("amazonlinux", "2023"),
    ],
)
def test_a_database_that_lost_a_source_is_not_written(run, distro, version):
    healthy = FakeMirror()
    assert run(healthy, distro, version)
    Path(sys.argv[sys.argv.index("--output") + 1]).unlink()
    assert healthy.indexes()
    for index in healthy.indexes():
        assert run(FakeMirror(unreachable=(index,)), distro, version) is None, index


@pytest.fixture
def last_published(tmp_path):
    def last_published(size: int) -> tuple[str, str]:
        path = tmp_path / "last.json.gz"
        with gzip.open(path, "wt") as f:
            json.dump({"packages": {str(n): {} for n in range(size)}}, f)
        return "--last-published", str(path)

    return last_published


@pytest.mark.parametrize(
    "before, after, written",
    [
        # The largest drop between two published copies that were both right.
        (16449, 14849, True),
        (1000, 800, True),
        (1000, 799, False),
        (1000, 2000, True),
    ],
)
def test_a_much_smaller_database_is_not_written(run, last_published, before, after, written):
    packages = run(FakeMirror(size=after), "wolfi", "rolling", *last_published(before))
    assert (packages is not None) == written


def test_a_person_can_allow_a_smaller_database_but_not_an_empty_one(run, last_published):
    assert len(run(FakeMirror(size=10), "wolfi", "rolling", *last_published(1000), "--allow-shrink")) == 10
    Path(sys.argv[sys.argv.index("--output") + 1]).unlink()
    assert run(FakeMirror(size=0), "wolfi", "rolling", "--allow-shrink") is None
    assert run(FakeMirror(unreachable=("APKINDEX.tar.gz",)), "wolfi", "rolling", "--allow-shrink") is None


@pytest.mark.parametrize("size, written", [(200, True), (100, False)])
def test_packages_lost_to_failed_downloads_are_counted(run, size, written):
    # The copyright file of one package in each index is not published and its
    # .deb cannot be had: half a percent of the packages, or one percent.
    mirror = FakeMirror(size=size, missing=("-7_1/copyright",), unreachable=("-7_1_amd64.deb",))
    packages = run(mirror, "ubuntu", "22.04")
    assert (packages is not None) == written
    if packages:
        assert len(packages) == len(mirror.indexes()) * (size - 1)


# Stanzas as the two archives publish them. Each address was checked to answer,
# and only the first is what the name of the .deb would have given.
@pytest.mark.parametrize(
    "distro, package, version, source, filename, expected",
    [
        (
            "debian", "apt", "2.6.1", None,
            "pool/main/a/apt/apt_2.6.1_amd64.deb",
            "main/a/apt/apt_2.6.1_copyright",
        ),
        (  # rebuilt, so the binary has a version its source never had
            "debian", "acpid", "1:2.0.33-2+b1", "acpid (1:2.0.33-2)",
            "pool/main/a/acpid/acpid_2.0.33-2+b1_amd64.deb",
            "main/a/acpid/acpid_2.0.33-2_copyright",
        ),
        (  # no version given, so the epoch comes with the binary's
            "debian", "zlib1g", "1:1.2.13.dfsg-1", "zlib",
            "pool/main/z/zlib/zlib1g_1.2.13.dfsg-1_amd64.deb",
            "main/z/zlib/zlib_1.2.13.dfsg-1_copyright",
        ),
        (
            "debian", "comerr-dev", "2.1-1.47.0-2+b2", "e2fsprogs (1.47.0-2)",
            "pool/main/e/e2fsprogs/comerr-dev_2.1-1.47.0-2+b2_amd64.deb",
            "main/e/e2fsprogs/e2fsprogs_1.47.0-2_copyright",
        ),
        (
            "ubuntu", "cpp", "4:13.2.0-7ubuntu1", "gcc-defaults (1.214ubuntu1)",
            "pool/main/g/gcc-defaults/cpp_13.2.0-7ubuntu1_amd64.deb",
            "pool/main/g/gcc-defaults/gcc-defaults_1.214ubuntu1/copyright",
        ),
        (
            "ubuntu", "libssl3t64", "3.0.13-0ubuntu3", "openssl",
            "pool/main/o/openssl/libssl3t64_3.0.13-0ubuntu3_amd64.deb",
            "pool/main/o/openssl/openssl_3.0.13-0ubuntu3/copyright",
        ),
    ],
)
def test_the_copyright_file_is_looked_up_by_source(monkeypatch, distro, package, version, source, filename, expected):
    mirror = FakeMirror()
    monkeypatch.setattr(generate, "SESSION", mirror)
    stanza = {"Package": package, "Version": version, "Filename": filename} | ({"Source": source} if source else {})
    assert generate.find_source_license([stanza], "https://archive.example/", distro) == "MIT"
    host = {"ubuntu": "changelogs.ubuntu.com", "debian": "metadata.ftp-master.debian.org"}[distro]
    assert mirror.requested == [f"https://{host}/changelogs/{expected}"]


class OneSource(FakeMirror):
    """Every package is built from the same source, and is listed under a version of its own."""

    def content(self, url: str) -> bytes:
        if "/Packages." not in url:
            return super().content(url)
        index = "".join(
            f"Package: lib{len(self.requested)}-{n}\nVersion: 2+b1\nSource: lib (1:1)\n"
            f"Filename: pool/main/l/lib/lib{len(self.requested)}-{n}_2+b1_amd64.deb\n\n"
            for n in range(self.size)
        ).encode()
        return gzip.compress(index)


def test_a_source_is_read_once_for_all_its_packages(run):
    mirror = OneSource(size=20)
    packages = run(mirror, "debian", "12")
    assert len(packages) == len(mirror.indexes()) * 20
    assert {(p["version"], p["spdx"]) for p in packages.values()} == {("2+b1", "MIT")}
    assert [url for url in mirror.requested if url not in mirror.indexes()] == [
        "https://metadata.ftp-master.debian.org/changelogs/main/l/lib/lib_1_copyright"
    ]


SIBLINGS = [
    {
        "Package": f"lib{n}", "Version": "2", "Source": "lib (1)", "Size": str(size),
        "Filename": f"pool/main/l/lib/lib{n}_2_amd64.deb",
    }
    for n, size in enumerate((3000, 200, 100))
]
OTHER = {"Package": "other", "Version": "1", "Filename": "pool/main/o/other/other_1_amd64.deb"}


@pytest.fixture
def license_of(monkeypatch):
    """Look a source up in a mirror where only the packages named in `holders` hold the copyright file."""
    clock = SimpleNamespace(now=100.0)
    clock.monotonic = lambda: clock.now
    clock.sleep = lambda seconds: setattr(clock, "now", clock.now + seconds)
    monkeypatch.setattr(generate, "time", clock)
    monkeypatch.setattr(generate, "copyright_service_back_at", 0.0)
    monkeypatch.setattr(generate, "UNREADABLE_PACKAGES", [])

    def license_of(mirror, packages, holders=("lib0", "lib1")):
        monkeypatch.setattr(generate, "SESSION", mirror)
        monkeypatch.setattr(subprocess, "run", fake_deb_tools(holders))
        mirror.requested.clear()
        found = generate.find_source_license(packages, "https://archive.example/", "ubuntu")
        return found, [url.rpartition("/")[2] for url in mirror.requested]

    return license_of


class Limited(FakeMirror):
    """Turns copyright requests away until `back_at`, as changelogs.ubuntu.com does after 40 of them."""

    back_at = 110.0

    def get(self, url, **kwargs):
        response = super().get(url, **kwargs)
        if url.endswith("/copyright") and generate.time.monotonic() < self.back_at:
            response.status_code = 429
        return response


def test_the_smallest_deb_that_has_the_file_speaks_for_its_source(license_of):
    found, asked = license_of(FakeMirror(missing=("/copyright",)), SIBLINGS)
    # lib2 is the smallest, and only links to the documentation of another.
    assert (found, asked) == ("MIT", ["copyright", "lib2_2_amd64.deb", "lib1_2_amd64.deb"])
    # Without a file anywhere there is no license, and nothing went wrong.
    assert license_of(FakeMirror(missing=("/copyright",)), SIBLINGS, holders=())[0] is None
    assert generate.UNREADABLE_PACKAGES == []


def test_a_limited_copyright_service_costs_no_license(license_of):
    mirror = Limited()
    assert license_of(mirror, SIBLINGS) == ("MIT", ["copyright", "lib2_2_amd64.deb", "lib1_2_amd64.deb"])
    # It is left alone for a while, and asked again after that.
    assert license_of(mirror, [OTHER], holders=("other",)) == ("MIT", ["other_1_amd64.deb"])
    generate.time.sleep(generate.COPYRIGHT_SERVICE_PAUSE)
    assert license_of(mirror, [OTHER]) == ("MIT", ["copyright"])
    assert generate.UNREADABLE_PACKAGES == []


def test_a_file_that_only_a_limited_service_has_is_waited_for(license_of):
    mirror = Limited()
    debs = [f"lib{n}_2_amd64.deb" for n in (2, 1, 0)]
    assert license_of(mirror, SIBLINGS, holders=()) == ("MIT", ["copyright", *debs, "copyright"])
    assert generate.UNREADABLE_PACKAGES == []

    mirror.back_at = float("inf")
    assert license_of(mirror, SIBLINGS, holders=())[0] is None
    assert generate.UNREADABLE_PACKAGES == ["lib0", "lib1", "lib2"]


def test_a_deb_that_cannot_be_had_counts_only_if_no_other_has_the_file(license_of):
    broken = FakeMirror(missing=("/copyright",), unreachable=("lib1_2_amd64.deb",))
    assert license_of(broken, SIBLINGS)[0] == "MIT"
    assert generate.UNREADABLE_PACKAGES == []
    assert license_of(broken, SIBLINGS, holders=("lib1",))[0] is None
    assert generate.UNREADABLE_PACKAGES == ["lib0", "lib1", "lib2"]


def test_a_limited_service_is_asked_again_when_a_deb_cannot_be_had(license_of):
    debs = tuple(f"lib{n}_2_amd64.deb" for n in (2, 1, 0))
    mirror = Limited(missing=debs)
    assert license_of(mirror, SIBLINGS) == ("MIT", ["copyright", *debs, "copyright"])
    assert generate.UNREADABLE_PACKAGES == []

    # That it has no file does not say that the .deb had none.
    mirror = Limited(missing=("/copyright", *debs))
    mirror.back_at = generate.time.monotonic() + 10
    assert license_of(mirror, SIBLINGS) == (None, ["copyright", *debs, "copyright"])
    assert generate.UNREADABLE_PACKAGES == ["lib0", "lib1", "lib2"]


def fake_deb_tools(holders):
    """`ar x`, then `tar` printing the copyright file of the package if it is one of `holders`."""

    def run(command, cwd, **_kwargs):
        if command[0] == "ar":
            (Path(cwd) / "data.tar.xz").touch()
            return subprocess.CompletedProcess(command, 0)
        package = command[-1].removeprefix("./usr/share/doc/").removesuffix("/copyright")
        found = package in holders
        return subprocess.CompletedProcess(command, 0 if found else 2, stdout=COPYRIGHT.encode() if found else b"")

    return run
