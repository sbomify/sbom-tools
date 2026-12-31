"""Generate license database for Linux distro packages.

This module extracts license information from Linux distro packages,
validates them against SPDX, and outputs a JSON database keyed by PURL
for sbomify-action to look up during SBOM enrichment.

Supported distros:
- Alpine Linux (3.13-3.24)
- Wolfi (Chainguard) - rolling release
- Amazon Linux (2, 2023)
- CentOS Stream (8, 9, 10)
- Debian (11, 12, 13)
- Ubuntu (20.04, 22.04, 24.04, 26.04)
- Rocky Linux (8, 9, 10)
- AlmaLinux (8, 9, 10)
- Fedora (39-44)

License normalization and the distro lifecycle table are not copied here:
both are imported from the sbomify-action release pinned in uv.lock, which
uses them at run time as well. test_licensedb.py verifies the set of
versions configured below agrees with that lifecycle table.

Usage (from the repository root):
    uv run --project licensedb licensedb/generate.py --distro alpine --version 3.20 --output alpine-3.20.json.gz
    uv run --project licensedb licensedb/generate.py --distro wolfi --version rolling --output wolfi-rolling.json.gz
    uv run --project licensedb licensedb/generate.py --distro debian --version 12 --output debian-12.json.gz
    uv run --project licensedb licensedb/generate.py --distro ubuntu --version 24.04 --output ubuntu-24.04.json.gz
    uv run --project licensedb licensedb/generate.py --distro rocky --version 9 --output rocky-9.json.gz
"""

import argparse
import gzip
import io
import json
import logging
import lzma
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from itertools import chain
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Tuple
from urllib.parse import urljoin

import defusedxml.ElementTree as ET  # hardened against XXE; parses untrusted remote XML
import requests
from packageurl import PackageURL
from requests.adapters import HTTPAdapter
from sbomify_action._enrichment.license_normalizer import (
    extract_dep5_license,
    normalize_rpm_license,
    validate_spdx_expression,
)
from sbomify_action._enrichment.lifecycle_data import DISTRO_LIFECYCLE
from urllib3.util import Retry

logger = logging.getLogger("licensedb")

USER_AGENT = "sbom-tools-licensedb (+https://github.com/sbomify/sbom-tools; hello@sbomify.com)"

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": USER_AGENT})
# A source that stays unreachable fails its database, so a blip is ridden out.
SESSION.mount(
    "https://",
    HTTPAdapter(
        max_retries=Retry(
            total=4, read=2, backoff_factor=1, status_forcelist=(429, 500, 502, 503, 504), raise_on_status=False
        )
    ),
)
# These two have a fallback instead, and are asked tens of thousands of times:
# waiting for each while one is down would take longer than the job may run.
for host in ("https://changelogs.ubuntu.com/", "https://metadata.ftp-master.debian.org/"):
    SESSION.mount(host, HTTPAdapter())
# So one that does not answer is left alone for this many seconds, and the
# fallback serves meanwhile. changelogs.ubuntu.com turns a client away after 40
# requests, for just under half a minute, and does not say for how long.
COPYRIGHT_SERVICE_PAUSE = 30
copyright_service_back_at = 0.0

# Timeouts
DEFAULT_TIMEOUT = 30
DOWNLOAD_TIMEOUT = 120

# What a new database may lose and still replace the last published one. Over
# the five releases up to 26.12.2 the largest drop was a tenth, in Wolfi, which
# prunes old packages, and all but one of the others stayed within one percent.
MIN_SHARE_OF_LAST_PUBLISHED = 0.8
# How many packages, for each one in the database, may be missing because their
# copyright file could not be read. The one other drop was this: 26.12.0 went
# out with 4% of Ubuntu 20.04 lost to failed downloads.
MAX_UNREADABLE_SHARE = 0.01


class SourceError(RuntimeError):
    """A package index or a copyright file could not be read, which is not the same as there being none."""


# Packages left out because their copyright file could not be read, as opposed to
# those that declare no license. Appended to from the worker threads.
UNREADABLE_PACKAGES: list[str] = []


# =============================================================================
# Data Classes
# =============================================================================


@dataclass
class PackageMetadata:
    """Full metadata for a single package."""

    purl: str
    name: str
    version: str
    # License info
    spdx: Optional[str]
    license_raw: str
    # Description
    description: Optional[str]
    # Supplier/Maintainer
    supplier: Optional[str]
    maintainer_name: Optional[str]
    maintainer_email: Optional[str]
    # URLs
    homepage: Optional[str]
    download_url: Optional[str]
    # Metadata
    confidence: str
    source: str


@dataclass
class DatabaseMetadata:
    """Metadata about the generated database."""

    distro: str
    version: str
    codename: Optional[str]
    generated_at: str
    package_count: int
    schema_version: int = 1
    # CLE (Common Lifecycle Enumeration) fields
    release_date: Optional[str] = None  # ISO 8601 date when distro version was released
    end_of_support: Optional[str] = None  # ISO 8601 date when security fixes stop
    end_of_life: Optional[str] = None  # ISO 8601 date when all support ends


# Note: DISTRO_LIFECYCLE is imported from sbomify-action's lifecycle_data.py


# =============================================================================
# PURL Construction
# =============================================================================


def make_deb_purl(
    name: str,
    version: str,
    distro: str,
    distro_version: str,
    arch: str = "amd64",
) -> str:
    """Construct a PURL for a Debian/Ubuntu package."""
    purl = PackageURL(
        type="deb",
        namespace=distro,
        name=name,
        version=version,
        qualifiers={"arch": arch, "distro": f"{distro}-{distro_version}"},
    )
    return str(purl)


def make_rpm_purl(
    name: str,
    version: str,
    release: str,
    distro: str,
    distro_version: str,
    arch: str = "x86_64",
    epoch: Optional[str] = None,
) -> str:
    """Construct a PURL for an RPM package."""
    full_version = f"{version}-{release}"
    if epoch and epoch != "0":
        full_version = f"{epoch}:{full_version}"

    purl = PackageURL(
        type="rpm",
        namespace=distro,
        name=name,
        version=full_version,
        qualifiers={"arch": arch, "distro": f"{distro}-{distro_version}"},
    )
    return str(purl)


def make_apk_purl(
    name: str,
    version: str,
    distro_version: str,
    arch: str = "x86_64",
) -> str:
    """Construct a PURL for an Alpine APK package."""
    purl = PackageURL(
        type="apk",
        namespace="alpine",
        name=name,
        version=version,
        qualifiers={"arch": arch, "distro": f"alpine-{distro_version}"},
    )
    return str(purl)


# =============================================================================
# Alpine Package Processing
# =============================================================================

ALPINE_CDN_BASE = "https://dl-cdn.alpinelinux.org/alpine/"
ALPINE_REPOS = ["main", "community"]

# Wolfi (Chainguard) repository - rolling release
WOLFI_REPO_BASE = "https://packages.wolfi.dev/os/"


@dataclass
class ApkPackageInfo:
    """Package info from Alpine APKINDEX."""

    name: str  # P:
    version: str  # V:
    arch: str  # A:
    description: Optional[str]  # T:
    url: Optional[str]  # U:
    license: Optional[str]  # L:
    maintainer: Optional[str]  # m:
    origin: Optional[str]  # o:


def parse_apkindex(content: str) -> Iterator[Dict[str, str]]:
    """Parse APKINDEX file format (single-letter fields, blank line separators)."""
    current: Dict[str, str] = {}

    for line in content.splitlines():
        line = line.rstrip()

        if not line:
            if current:
                yield current
                current = {}
            continue

        if ":" in line:
            key, _, value = line.partition(":")
            current[key] = value

    if current:
        yield current


def fetch_alpine_packages(
    version: str,
    repo: str = "main",
    arch: str = "x86_64",
) -> Iterator[ApkPackageInfo]:
    """Fetch and parse Alpine APKINDEX."""
    url = f"{ALPINE_CDN_BASE}v{version}/{repo}/{arch}/APKINDEX.tar.gz"

    logger.info(f"Fetching {url}")

    try:
        response = SESSION.get(url, timeout=DOWNLOAD_TIMEOUT)
        response.raise_for_status()

        # APKINDEX.tar.gz contains APKINDEX file
        with tarfile.open(fileobj=io.BytesIO(response.content), mode="r:gz") as tar:
            for member in tar.getmembers():
                if member.name == "APKINDEX":
                    f = tar.extractfile(member)
                    if f:
                        content = f.read().decode("utf-8", errors="replace")
                        for pkg_data in parse_apkindex(content):
                            name = pkg_data.get("P")
                            version_str = pkg_data.get("V")
                            if not name or not version_str:
                                continue

                            yield ApkPackageInfo(
                                name=name,
                                version=version_str,
                                arch=pkg_data.get("A", arch),
                                description=pkg_data.get("T"),
                                url=pkg_data.get("U"),
                                license=pkg_data.get("L"),
                                maintainer=pkg_data.get("m"),
                                origin=pkg_data.get("o"),
                            )
                        break
            else:
                raise ValueError("the archive holds no APKINDEX")

    except Exception as e:
        raise SourceError(f"Failed to fetch APKINDEX from {url}: {e}") from e


def normalize_alpine_license(license_str: str) -> Optional[str]:
    """Normalize Alpine license string to SPDX.

    Alpine packages should already use SPDX identifiers per their policy,
    but we still validate them.
    """
    if not license_str:
        return None

    # Alpine often uses SPDX-compatible identifiers directly
    # First try the raw string
    if validate_spdx_expression(license_str):
        return license_str

    # Some Alpine packages use slightly different formats
    # Try common transformations
    normalized = license_str.strip()

    # Handle "AND" / "OR" operators (Alpine uses spaces sometimes)
    if " " in normalized and " AND " not in normalized and " OR " not in normalized:
        # Check if it's multiple licenses separated by space
        parts = normalized.split()
        if all(validate_spdx_expression(p) for p in parts):
            # Multiple licenses - treat as AND
            return " AND ".join(parts)

    # Try direct validation again with cleaned string
    if validate_spdx_expression(normalized):
        return normalized

    return None


def process_alpine_package(
    pkg_info: ApkPackageInfo,
    distro_version: str,
) -> Optional[PackageMetadata]:
    """Process a single Alpine package and extract all metadata."""
    if not pkg_info.license:
        return None

    spdx = normalize_alpine_license(pkg_info.license)
    if not spdx:
        return None

    purl = make_apk_purl(
        name=pkg_info.name,
        version=pkg_info.version,
        distro_version=distro_version,
        arch=pkg_info.arch,
    )

    description = pkg_info.description
    if description:
        description = description.strip()[:500]

    maintainer_name, maintainer_email = parse_maintainer(pkg_info.maintainer)

    return PackageMetadata(
        purl=purl,
        name=pkg_info.name,
        version=pkg_info.version,
        spdx=spdx,
        license_raw=pkg_info.license,
        description=description,
        supplier=None,  # Alpine doesn't have vendor field
        maintainer_name=maintainer_name,
        maintainer_email=maintainer_email,
        homepage=pkg_info.url,
        download_url=None,  # Would need to construct from origin
        confidence="high",
        source="apk_metadata",
    )


# =============================================================================
# Wolfi (Chainguard) Package Processing
# =============================================================================


def make_wolfi_purl(
    name: str,
    version: str,
    arch: str = "x86_64",
) -> str:
    """Construct a PURL for a Wolfi package."""
    purl = PackageURL(
        type="apk",
        namespace="wolfi",
        name=name,
        version=version,
        qualifiers={"arch": arch},
    )
    return str(purl)


def fetch_wolfi_packages(arch: str = "x86_64") -> Iterator[ApkPackageInfo]:
    """Fetch and parse Wolfi APKINDEX."""
    url = f"{WOLFI_REPO_BASE}{arch}/APKINDEX.tar.gz"

    logger.info(f"Fetching {url}")

    try:
        response = SESSION.get(url, timeout=DOWNLOAD_TIMEOUT)
        response.raise_for_status()

        # APKINDEX.tar.gz contains APKINDEX file
        with tarfile.open(fileobj=io.BytesIO(response.content), mode="r:gz") as tar:
            for member in tar.getmembers():
                if member.name == "APKINDEX":
                    f = tar.extractfile(member)
                    if f:
                        content = f.read().decode("utf-8", errors="replace")
                        for pkg_data in parse_apkindex(content):
                            name = pkg_data.get("P")
                            version_str = pkg_data.get("V")
                            if not name or not version_str:
                                continue

                            yield ApkPackageInfo(
                                name=name,
                                version=version_str,
                                arch=pkg_data.get("A", arch),
                                description=pkg_data.get("T"),
                                url=pkg_data.get("U"),
                                license=pkg_data.get("L"),
                                maintainer=pkg_data.get("m"),
                                origin=pkg_data.get("o"),
                            )
                        break
            else:
                raise ValueError("the archive holds no APKINDEX")

    except Exception as e:
        raise SourceError(f"Failed to fetch APKINDEX from {url}: {e}") from e


def process_wolfi_package(pkg_info: ApkPackageInfo) -> Optional[PackageMetadata]:
    """Process a single Wolfi package and extract all metadata."""
    if not pkg_info.license:
        return None

    # Wolfi uses SPDX identifiers like Alpine
    spdx = normalize_alpine_license(pkg_info.license)
    if not spdx:
        return None

    purl = make_wolfi_purl(
        name=pkg_info.name,
        version=pkg_info.version,
        arch=pkg_info.arch,
    )

    description = pkg_info.description
    if description:
        description = description.strip()[:500]

    maintainer_name, maintainer_email = parse_maintainer(pkg_info.maintainer)

    return PackageMetadata(
        purl=purl,
        name=pkg_info.name,
        version=pkg_info.version,
        spdx=spdx,
        license_raw=pkg_info.license,
        description=description,
        supplier="Chainguard",  # Wolfi is maintained by Chainguard
        maintainer_name=maintainer_name,
        maintainer_email=maintainer_email,
        homepage=pkg_info.url,
        download_url=None,
        confidence="high",
        source="apk_metadata",
    )


# =============================================================================
# Ubuntu/Debian Package Processing
# =============================================================================

UBUNTU_ARCHIVE_BASE = "https://archive.ubuntu.com/ubuntu/"
UBUNTU_CODENAMES = {
    "20.04": "focal",
    "22.04": "jammy",
    "24.04": "noble",
    "26.04": "resolute",
}
UBUNTU_COMPONENTS = ["main", "universe", "restricted", "multiverse"]
UBUNTU_POCKETS = ["-security", "-updates", ""]

# Debian archive configuration
DEBIAN_ARCHIVE_BASE = "https://deb.debian.org/debian/"
DEBIAN_CODENAMES = {
    "11": "bullseye",
    "12": "bookworm",
    "13": "trixie",
}
DEBIAN_COMPONENTS = ["main", "contrib", "non-free", "non-free-firmware"]
# Firmware was split out of non-free in bookworm.
DEBIAN_ABSENT = {("bullseye", "non-free-firmware")}
DEBIAN_POCKETS = ["-updates", ""]  # No -security, that's in security.debian.org


def parse_deb822(text: str) -> Iterator[Dict[str, str]]:
    """Parse Debian control-style stanzas."""
    cur: Dict[str, str] = {}
    last_key: Optional[str] = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip("\n")
        if not line.strip():
            if cur:
                yield cur
                cur = {}
                last_key = None
            continue

        if line.startswith((" ", "\t")) and last_key:
            cur[last_key] = cur[last_key] + "\n" + line.lstrip()
            continue

        if ":" not in line:
            continue

        k, v = line.split(":", 1)
        cur[k.strip()] = v.lstrip()
        last_key = k.strip()

    if cur:
        yield cur


def fetch_ubuntu_packages(
    codename: str,
    component: str = "main",
    pocket: str = "",
    arch: str = "amd64",
) -> Iterator[Dict[str, str]]:
    """Fetch and parse Ubuntu Packages.gz index."""
    suite = f"{codename}{pocket}"
    url = urljoin(
        UBUNTU_ARCHIVE_BASE,
        f"dists/{suite}/{component}/binary-{arch}/Packages.gz",
    )

    logger.info(f"Fetching {url}")

    try:
        response = SESSION.get(url, timeout=DOWNLOAD_TIMEOUT)
        response.raise_for_status()

        with gzip.GzipFile(fileobj=io.BytesIO(response.content)) as gz:
            text = gz.read().decode("utf-8", errors="replace")

        yield from parse_deb822(text)
    except Exception as e:
        raise SourceError(f"Failed to fetch {url}: {e}") from e


def deb_source(pkg_info: Dict[str, str]) -> Tuple[str, str]:
    """Name and version of the source package a binary package was built from.

    The Source field is there only when either differs from the binary's own,
    and gives a version only when that does: "gcc-defaults (1.214ubuntu1)". The
    epoch is dropped, because no file name carries it.
    """
    name, _, version = pkg_info.get("Source", "").partition(" ")
    version = version.strip("() ") or pkg_info["Version"]
    return name or pkg_info["Package"], version.partition(":")[2] or version


def source_copyright_url(pkg_info: Dict[str, str], distro: str) -> str:
    """Where the distro publishes the copyright file of a package.

    Both services file it under the source package, in the directory the pool
    keeps the .deb in:
    - Ubuntu: https://changelogs.ubuntu.com/changelogs/pool/main/a/apt/apt_2.4.11/copyright
    - Debian: https://metadata.ftp-master.debian.org/changelogs/main/a/apt/apt_2.6.1_copyright
    """
    source, version = deb_source(pkg_info)
    pool_dir = pkg_info["Filename"].rpartition("/")[0]
    if distro == "ubuntu":
        return f"https://changelogs.ubuntu.com/changelogs/{pool_dir}/{source}_{version}/copyright"
    return (
        f"https://metadata.ftp-master.debian.org/changelogs/{pool_dir.removeprefix('pool/')}/"
        f"{source}_{version}_copyright"
    )


def fetch_copyright_http(url: str, wait: bool = False) -> Optional[str]:
    """Fetch a published copyright file, or None when there is none.

    Raises SourceError when the service did not say. It does so at once during
    the pause that follows, or with `wait` asks when the pause is over.
    """
    global copyright_service_back_at
    pause = copyright_service_back_at - time.monotonic()
    if pause > 0:
        if not wait:
            raise SourceError(f"Did not ask for {url} during a pause")
        time.sleep(pause)
    try:
        response = SESSION.get(url, timeout=DEFAULT_TIMEOUT)
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return response.text
    except requests.RequestException as e:
        copyright_service_back_at = time.monotonic() + COPYRIGHT_SERVICE_PAUSE
        raise SourceError(f"Failed to fetch {url}: {e}") from e


def by_source(packages: list[Dict[str, str]], distro: str) -> list[list[Dict[str, str]]]:
    """The packages, grouped by the source they were built from."""
    groups: Dict[str, list[Dict[str, str]]] = {}
    for pkg_info in packages:
        if pkg_info.get("Version") and pkg_info.get("Filename"):
            groups.setdefault(source_copyright_url(pkg_info, distro), []).append(pkg_info)
    return list(groups.values())


def find_source_license(packages: list[Dict[str, str]], archive_base: str, distro: str) -> Optional[str]:
    """License of the packages built from one source, which share a copyright file.

    That file is the one the distro publishes, or else the one in the smallest
    .deb that has it: some only link to the documentation of another. In the
    databases of Debian 12 and Ubuntu 24.04 no source had two licenses.
    """
    url = source_copyright_url(packages[0], distro)
    text, asked, unreadable = None, True, False
    try:
        text = fetch_copyright_http(url)
    except SourceError as e:
        logger.debug(e)
        asked = False

    if not text:
        for pkg_info in sorted(packages, key=lambda p: int(p.get("Size", 0))):
            try:
                text = download_and_extract_deb(pkg_info["Filename"], pkg_info["Package"], archive_base)
            except SourceError as e:
                logger.warning(e)
                unreadable = True
            if text:
                break

    # No .deb gave the file: none has it, or one could not be had. Rare enough
    # to wait for: none has it in 22 of the 38367 sources of Ubuntu 24.04.
    if not text and not asked:
        try:
            text = fetch_copyright_http(url, wait=True)
        except SourceError as e:
            logger.warning(e)
            unreadable = True

    if text:
        return extract_dep5_license(text)
    if unreadable:
        UNREADABLE_PACKAGES.extend(p["Package"] for p in packages)
    return None


def download_and_extract_deb(filename: str, package_name: str, archive_base: str) -> Optional[str]:
    """Get the copyright file out of a .deb, or None if it has none. Only that file is extracted."""
    url = urljoin(archive_base, filename)
    base_name = package_name.split(":")[0]

    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            deb_path = Path(tmpdir) / "package.deb"

            response = SESSION.get(url, timeout=DOWNLOAD_TIMEOUT, stream=True)
            response.raise_for_status()

            with open(deb_path, "wb") as f:
                for chunk in response.iter_content(chunk_size=8192):
                    f.write(chunk)

            subprocess.run(
                ["ar", "x", str(deb_path)],
                cwd=tmpdir,
                check=True,
                capture_output=True,
                timeout=30,
            )

            data_tar = None
            for matches in [list(Path(tmpdir).glob("data.tar.*"))]:
                if matches:
                    data_tar = matches[0]
                    break

            if not data_tar:
                return None

            # Extract copyright directly to stdout
            for cp_path in [f"./usr/share/doc/{package_name}/copyright", f"./usr/share/doc/{base_name}/copyright"]:
                try:
                    result = subprocess.run(
                        ["tar", "xf", str(data_tar), "-O", cp_path],
                        cwd=tmpdir,
                        capture_output=True,
                        timeout=30,
                    )
                    if result.returncode == 0 and result.stdout:
                        return result.stdout.decode("utf-8", errors="replace")
                except subprocess.TimeoutExpired:
                    pass

    except Exception as e:
        raise SourceError(f"Failed to extract copyright from {package_name}: {e}") from e

    return None


def parse_maintainer(maintainer: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    """Parse maintainer field into name and email."""
    if not maintainer:
        return None, None

    # Format: "Name <email>" or just "Name"
    match = re.match(r"^(.+?)\s*<([^>]+)>", maintainer)
    if match:
        return match.group(1).strip(), match.group(2).strip()
    return maintainer.strip(), None


def process_ubuntu_package(
    pkg_info: Dict[str, str],
    distro_version: str,
    codename: str,
    spdx: Optional[str],
) -> Optional[PackageMetadata]:
    """Process a single Ubuntu package and extract all metadata."""
    name = pkg_info.get("Package")
    version = pkg_info.get("Version")
    filename = pkg_info.get("Filename")

    if not name or not version:
        return None

    # We still require a valid license for inclusion
    if not spdx:
        return None

    # Extract other metadata from Packages.gz
    description = pkg_info.get("Description")
    if description:
        # Take first line only (rest is long description)
        description = description.split("\n")[0].strip()

    maintainer = pkg_info.get("Maintainer")
    maintainer_name, maintainer_email = parse_maintainer(maintainer)

    homepage = pkg_info.get("Homepage")

    # Construct download URL
    download_url = None
    if filename:
        download_url = urljoin(UBUNTU_ARCHIVE_BASE, filename)

    purl = make_deb_purl(
        name=name,
        version=version,
        distro="ubuntu",
        distro_version=distro_version,
    )

    return PackageMetadata(
        purl=purl,
        name=name,
        version=version,
        spdx=spdx,
        license_raw=spdx,
        description=description,
        supplier=maintainer,
        maintainer_name=maintainer_name,
        maintainer_email=maintainer_email,
        homepage=homepage,
        download_url=download_url,
        confidence="high",
        source="deb_metadata",
    )


def fetch_debian_packages(
    codename: str,
    component: str = "main",
    pocket: str = "",
    arch: str = "amd64",
) -> Iterator[Dict[str, str]]:
    """Fetch and parse Debian Packages index (.gz or .xz)."""
    suite = f"{codename}{pocket}"
    base_url = f"dists/{suite}/{component}/binary-{arch}/Packages"

    # Try .gz first, then .xz (some pockets like -updates only have .xz)
    for ext in [".gz", ".xz"]:
        url = urljoin(DEBIAN_ARCHIVE_BASE, f"{base_url}{ext}")
        logger.info(f"Fetching {url}")

        try:
            response = SESSION.get(url, timeout=DOWNLOAD_TIMEOUT)
            response.raise_for_status()

            if ext == ".gz":
                with gzip.GzipFile(fileobj=io.BytesIO(response.content)) as gz:
                    text = gz.read().decode("utf-8", errors="replace")
            else:  # .xz
                text = lzma.decompress(response.content).decode("utf-8", errors="replace")

            yield from parse_deb822(text)
            return  # Success, don't try other formats
        except requests.exceptions.HTTPError as e:
            if e.response is not None and e.response.status_code == 404:
                logger.debug(f"Not found: {url}, trying next format...")
                continue
            raise SourceError(f"Failed to fetch {url}: {e}") from e
        except Exception as e:
            raise SourceError(f"Failed to fetch {url}: {e}") from e

    raise SourceError(f"No Packages index found for {suite}/{component}")


def process_debian_package(
    pkg_info: Dict[str, str],
    distro_version: str,
    codename: str,
    spdx: Optional[str],
) -> Optional[PackageMetadata]:
    """Process a single Debian package and extract all metadata."""
    name = pkg_info.get("Package")
    version = pkg_info.get("Version")
    filename = pkg_info.get("Filename")

    if not name or not version:
        return None

    # We still require a valid license for inclusion
    if not spdx:
        return None

    # Extract other metadata from Packages.gz
    description = pkg_info.get("Description")
    if description:
        # Take first line only (rest is long description)
        description = description.split("\n")[0].strip()

    maintainer = pkg_info.get("Maintainer")
    maintainer_name, maintainer_email = parse_maintainer(maintainer)

    homepage = pkg_info.get("Homepage")

    # Construct download URL
    download_url = None
    if filename:
        download_url = urljoin(DEBIAN_ARCHIVE_BASE, filename)

    purl = make_deb_purl(
        name=name,
        version=version,
        distro="debian",
        distro_version=distro_version,
    )

    return PackageMetadata(
        purl=purl,
        name=name,
        version=version,
        spdx=spdx,
        license_raw=spdx,
        description=description,
        supplier=maintainer,
        maintainer_name=maintainer_name,
        maintainer_email=maintainer_email,
        homepage=homepage,
        download_url=download_url,
        confidence="high",
        source="deb_metadata",
    )


# =============================================================================
# RPM Package Processing
# =============================================================================

RPM_DISTRO_REPOS = {
    "rocky": {
        "8": [
            "https://download.rockylinux.org/pub/rocky/8/BaseOS/x86_64/os/",
            "https://download.rockylinux.org/pub/rocky/8/AppStream/x86_64/os/",
        ],
        "9": [
            "https://download.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/",
            "https://download.rockylinux.org/pub/rocky/9/AppStream/x86_64/os/",
        ],
        "10": [
            "https://download.rockylinux.org/pub/rocky/10/BaseOS/x86_64/os/",
            "https://download.rockylinux.org/pub/rocky/10/AppStream/x86_64/os/",
        ],
    },
    "almalinux": {
        "8": [
            "https://repo.almalinux.org/almalinux/8/BaseOS/x86_64/os/",
            "https://repo.almalinux.org/almalinux/8/AppStream/x86_64/os/",
        ],
        "9": [
            "https://repo.almalinux.org/almalinux/9/BaseOS/x86_64/os/",
            "https://repo.almalinux.org/almalinux/9/AppStream/x86_64/os/",
        ],
        "10": [
            "https://repo.almalinux.org/almalinux/10/BaseOS/x86_64/os/",
            "https://repo.almalinux.org/almalinux/10/AppStream/x86_64/os/",
        ],
    },
    "amazonlinux": {
        # Amazon Linux uses mirror.list files that return the actual repo URL with GUID
        "2": [
            "mirror:https://cdn.amazonlinux.com/2/core/2.0/x86_64/mirror.list",
        ],
        "2023": [
            "mirror:https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list",
        ],
    },
    "centos": {
        # Stream 8 is EOL, use vault archive
        "stream8": [
            "https://vault.centos.org/centos/8-stream/BaseOS/x86_64/os/",
            "https://vault.centos.org/centos/8-stream/AppStream/x86_64/os/",
        ],
        "stream9": [
            "https://mirror.stream.centos.org/9-stream/BaseOS/x86_64/os/",
            "https://mirror.stream.centos.org/9-stream/AppStream/x86_64/os/",
        ],
        "stream10": [
            "https://mirror.stream.centos.org/10-stream/BaseOS/x86_64/os/",
            "https://mirror.stream.centos.org/10-stream/AppStream/x86_64/os/",
        ],
    },
    "fedora": {
        # Fedora keeps only currently supported releases on the main download server;
        # older releases are moved to the archives. Releases listed with
        # archives.fedoraproject.org URLs are end-of-life, while those with
        # dl.fedoraproject.org URLs are still supported. When a release reaches
        # end-of-life, move its entry to the archives pattern and add the new
        # current release with a dl.fedoraproject.org URL.
        "39": ["https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/39/Everything/x86_64/os/"],
        "40": ["https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/40/Everything/x86_64/os/"],
        "41": ["https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/41/Everything/x86_64/os/"],
        # Fedora 42 went EOL on 2026-05-27 and has moved to the archives.
        "42": ["https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/42/Everything/x86_64/os/"],
        "43": ["https://dl.fedoraproject.org/pub/fedora/linux/releases/43/Everything/x86_64/os/"],
        "44": ["https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Everything/x86_64/os/"],
    },
}


@dataclass
class RpmPackageInfo:
    """Package info from RPM primary.xml."""

    name: str
    version: str
    release: str
    epoch: Optional[str]
    arch: str
    license: Optional[str]
    location_href: Optional[str]
    # Additional metadata
    summary: Optional[str] = None
    description: Optional[str] = None
    url: Optional[str] = None
    vendor: Optional[str] = None
    packager: Optional[str] = None


def fetch_rpm_repomd(repo_url: str) -> str:
    """Fetch repomd.xml and return the primary.xml.gz href."""
    repomd_url = urljoin(repo_url, "repodata/repomd.xml")

    try:
        response = SESSION.get(repomd_url, timeout=DEFAULT_TIMEOUT)
        response.raise_for_status()

        root = ET.fromstring(response.content)
        ns_match = re.match(r"\{([^}]+)\}", root.tag)
        ns = ns_match.group(1) if ns_match else ""

        def q(tag: str) -> str:
            return f"{{{ns}}}{tag}" if ns else tag

        for data in root.findall(q("data")):
            if data.get("type") == "primary":
                location = data.find(q("location"))
                if location is not None and location.get("href"):
                    # defusedxml ships no stubs, so its elements are Any; the
                    # annotation is where that stops.
                    href: str = location.get("href")
                    return href
        raise ValueError("it names no primary.xml")
    except Exception as e:
        raise SourceError(f"Failed to fetch repomd.xml from {repo_url}: {e}") from e


def fetch_rpm_packages(repo_url: str) -> Iterator[RpmPackageInfo]:
    """Fetch and parse RPM repository primary.xml (gzip or zstd compressed)."""
    primary_href = fetch_rpm_repomd(repo_url)
    primary_url = urljoin(repo_url, primary_href)
    logger.info(f"Fetching {primary_url}")

    try:
        response = SESSION.get(primary_url, timeout=DOWNLOAD_TIMEOUT)
        response.raise_for_status()

        # Handle both gzip and zstd compression
        if primary_href.endswith(".zst"):
            import zstandard as zstd

            dctx = zstd.ZstdDecompressor()
            # Use streaming decompression for files without content size in header
            reader = dctx.stream_reader(io.BytesIO(response.content))
            data = reader.read()
            reader.close()  # type: ignore[no-untyped-call]
        else:
            with gzip.GzipFile(fileobj=io.BytesIO(response.content)) as gz:
                data = gz.read()

        root = ET.fromstring(data)
        ns_match = re.match(r"\{([^}]+)\}", root.tag)
        ns_primary = ns_match.group(1) if ns_match else ""

        def q(tag: str) -> str:
            return f"{{{ns_primary}}}{tag}" if ns_primary else tag

        for pkg_elem in root.findall(q("package")):
            if pkg_elem.get("type") and pkg_elem.get("type") != "rpm":
                continue

            name_elem = pkg_elem.find(q("name"))
            arch_elem = pkg_elem.find(q("arch"))
            version_elem = pkg_elem.find(q("version"))
            location_elem = pkg_elem.find(q("location"))

            if name_elem is None or version_elem is None:
                continue

            name = name_elem.text or ""
            arch = (arch_elem.text or "") if arch_elem is not None else ""
            epoch = version_elem.get("epoch")
            version = version_elem.get("ver") or ""
            release = version_elem.get("rel") or ""
            location_href = location_elem.get("href") if location_elem is not None else None

            # Extract top-level elements
            summary_elem = pkg_elem.find(q("summary"))
            desc_elem = pkg_elem.find(q("description"))
            url_elem = pkg_elem.find(q("url"))
            packager_elem = pkg_elem.find(q("packager"))

            summary = summary_elem.text if summary_elem is not None else None
            description = desc_elem.text if desc_elem is not None else None
            url = url_elem.text if url_elem is not None else None
            packager = packager_elem.text if packager_elem is not None else None

            # License and vendor are in <format> block
            license_str = None
            vendor = None
            fmt = pkg_elem.find(q("format"))
            if fmt is not None:
                for child in list(fmt):
                    tag = child.tag
                    if tag.endswith("}license") or tag == "license":
                        license_str = child.text
                    elif tag.endswith("}vendor") or tag == "vendor":
                        vendor = child.text

            yield RpmPackageInfo(
                name=name,
                version=version,
                release=release,
                epoch=epoch,
                arch=arch,
                license=license_str,
                location_href=location_href,
                summary=summary,
                description=description,
                url=url,
                vendor=vendor,
                packager=packager,
            )

    except Exception as e:
        raise SourceError(f"Failed to fetch primary.xml from {repo_url}: {e}") from e


def process_rpm_package(
    pkg_info: RpmPackageInfo,
    distro: str,
    distro_version: str,
    repo_url: str,
) -> Optional[PackageMetadata]:
    """Process a single RPM package and extract all metadata."""
    if not pkg_info.license:
        return None

    # Use shared library for normalization
    result = normalize_rpm_license(pkg_info.license)

    if not result.spdx:
        return None

    purl = make_rpm_purl(
        name=pkg_info.name,
        version=pkg_info.version,
        release=pkg_info.release,
        distro=distro,
        distro_version=distro_version,
        arch=pkg_info.arch,
        epoch=pkg_info.epoch,
    )

    # Use summary as description (shorter), fallback to full description
    description = pkg_info.summary or pkg_info.description
    if description:
        description = description.strip()[:500]  # Truncate long descriptions

    # Supplier: prefer vendor, fallback to packager
    supplier = pkg_info.vendor or pkg_info.packager
    maintainer_name, maintainer_email = parse_maintainer(pkg_info.packager)

    # Construct download URL
    download_url = None
    if pkg_info.location_href:
        download_url = urljoin(repo_url, pkg_info.location_href)

    return PackageMetadata(
        purl=purl,
        name=pkg_info.name,
        version=f"{pkg_info.version}-{pkg_info.release}",
        spdx=result.spdx,
        license_raw=result.raw[:500],
        description=description,
        supplier=supplier,
        maintainer_name=maintainer_name,
        maintainer_email=maintainer_email,
        homepage=pkg_info.url,
        download_url=download_url,
        confidence=result.confidence,
        source="rpm_metadata",
    )


# =============================================================================
# Database Generation
# =============================================================================


def generate_alpine_db(
    distro_version: str,
    output_path: Path,
    max_packages: Optional[int] = None,
) -> None:
    """Generate license database for Alpine Linux."""
    logger.info(f"Generating license database for Alpine {distro_version}")

    # Collect all packages first to know total count
    all_packages = []
    seen_names: set[str] = set()
    for repo in ALPINE_REPOS:
        for pkg_info in fetch_alpine_packages(distro_version, repo):
            if pkg_info.name not in seen_names:
                seen_names.add(pkg_info.name)
                all_packages.append(pkg_info)

    total = len(all_packages)
    if max_packages:
        all_packages = all_packages[:max_packages]
        total = len(all_packages)

    logger.info(f"Found {total} unique packages to process")

    packages: Dict[str, Dict[str, Any]] = {}
    count = 0
    skipped = 0

    for idx, pkg_info in enumerate(all_packages, 1):
        result = process_alpine_package(pkg_info, distro_version)
        if result:
            packages[result.purl] = {
                "name": result.name,
                "version": result.version,
                "spdx": result.spdx,
                "license_raw": result.license_raw,
                "description": result.description,
                "supplier": result.supplier,
                "maintainer_name": result.maintainer_name,
                "maintainer_email": result.maintainer_email,
                "homepage": result.homepage,
                "download_url": result.download_url,
                "confidence": result.confidence,
                "source": result.source,
            }
            count += 1
        else:
            skipped += 1

        if idx % 500 == 0 or idx == total:
            pct = (idx / total) * 100
            logger.info(f"Processed {idx}/{total} ({pct:.1f}%) - {count} valid licenses...")

    # Get CLE lifecycle data
    lifecycle = DISTRO_LIFECYCLE.get("alpine", {}).get(distro_version, {})

    db = {
        "metadata": asdict(
            DatabaseMetadata(
                distro="alpine",
                version=distro_version,
                codename=None,
                generated_at=datetime.now(timezone.utc).isoformat(),
                package_count=len(packages),
                release_date=lifecycle.get("release_date"),
                end_of_support=lifecycle.get("end_of_support"),
                end_of_life=lifecycle.get("end_of_life"),
            )
        ),
        "packages": packages,
    }

    with gzip.open(output_path, "wt", encoding="utf-8") as f:
        json.dump(db, f, separators=(",", ":"))

    logger.info(f"Wrote {len(packages)} packages to {output_path}")
    logger.info(f"Skipped: {skipped} (license not validated)")
    logger.info(f"Total: {total}, Success rate: {len(packages) / max(total, 1) * 100:.1f}%")


def generate_wolfi_db(
    output_path: Path,
    max_packages: Optional[int] = None,
) -> None:
    """Generate license database for Wolfi (Chainguard)."""
    logger.info("Generating license database for Wolfi (rolling release)")

    # Collect all packages first to know total count
    all_packages = []
    seen_names: set[str] = set()
    for pkg_info in fetch_wolfi_packages():
        if pkg_info.name not in seen_names:
            seen_names.add(pkg_info.name)
            all_packages.append(pkg_info)

    total = len(all_packages)
    if max_packages:
        all_packages = all_packages[:max_packages]
        total = len(all_packages)

    logger.info(f"Found {total} unique packages to process")

    packages: Dict[str, Dict[str, Any]] = {}
    count = 0
    skipped = 0

    for idx, pkg_info in enumerate(all_packages, 1):
        result = process_wolfi_package(pkg_info)
        if result:
            packages[result.purl] = {
                "name": result.name,
                "version": result.version,
                "spdx": result.spdx,
                "license_raw": result.license_raw,
                "description": result.description,
                "supplier": result.supplier,
                "maintainer_name": result.maintainer_name,
                "maintainer_email": result.maintainer_email,
                "homepage": result.homepage,
                "download_url": result.download_url,
                "confidence": result.confidence,
                "source": result.source,
            }
            count += 1
        else:
            skipped += 1

        if idx % 500 == 0 or idx == total:
            pct = (idx / total) * 100
            logger.info(f"Processed {idx}/{total} ({pct:.1f}%) - {count} valid licenses...")

    # Get CLE lifecycle data (rolling release - dates may be null)
    lifecycle = DISTRO_LIFECYCLE.get("wolfi", {}).get("rolling", {})

    db = {
        "metadata": asdict(
            DatabaseMetadata(
                distro="wolfi",
                version="rolling",
                codename=None,
                generated_at=datetime.now(timezone.utc).isoformat(),
                package_count=len(packages),
                release_date=lifecycle.get("release_date"),
                end_of_support=lifecycle.get("end_of_support"),
                end_of_life=lifecycle.get("end_of_life"),
            )
        ),
        "packages": packages,
    }

    with gzip.open(output_path, "wt", encoding="utf-8") as f:
        json.dump(db, f, separators=(",", ":"))

    logger.info(f"Wrote {len(packages)} packages to {output_path}")
    logger.info(f"Skipped: {skipped} (license not validated)")
    logger.info(f"Total: {total}, Success rate: {len(packages) / max(total, 1) * 100:.1f}%")


def generate_ubuntu_db(
    distro_version: str,
    output_path: Path,
    max_packages: Optional[int] = None,
) -> None:
    """Generate license database for Ubuntu."""
    codename = UBUNTU_CODENAMES.get(distro_version)
    if not codename:
        logger.error(f"Unknown Ubuntu version: {distro_version}")
        sys.exit(1)

    logger.info(f"Generating license database for Ubuntu {distro_version} ({codename})")

    # Collect all packages first to know total count
    all_packages = []
    seen_names: set[str] = set()
    for component in UBUNTU_COMPONENTS:
        for pocket in UBUNTU_POCKETS:
            for pkg_info in fetch_ubuntu_packages(codename, component, pocket):
                name = pkg_info.get("Package")
                if name and name not in seen_names:
                    seen_names.add(name)
                    all_packages.append(pkg_info)

    total = len(all_packages)
    if max_packages:
        all_packages = all_packages[:max_packages]
        total = len(all_packages)

    logger.info(f"Found {total} unique packages to process")

    packages: Dict[str, Dict[str, Any]] = {}
    count = 0
    skipped = 0
    processed = 0

    # Use parallel processing for faster downloads
    # Default to 5 workers to limit disk usage (each .deb can be 10-100MB)
    max_workers = int(os.environ.get("SBOMIFY_LICENSE_DB_WORKERS", "5"))
    logger.info(f"Using {max_workers} parallel workers")

    def process_one(pkg_info: Dict[str, str], spdx: Optional[str]) -> Optional[Tuple[str, Dict[str, Any]]]:
        """Process a single package and return (purl, data) or None."""
        result = process_ubuntu_package(pkg_info, distro_version, codename, spdx)
        if result:
            return (
                result.purl,
                {
                    "name": result.name,
                    "version": result.version,
                    "spdx": result.spdx,
                    "license_raw": result.license_raw,
                    "description": result.description,
                    "supplier": result.supplier,
                    "maintainer_name": result.maintainer_name,
                    "maintainer_email": result.maintainer_email,
                    "homepage": result.homepage,
                    "download_url": result.download_url,
                    "confidence": result.confidence,
                    "source": result.source,
                },
            )
        return None

    def process_source(siblings: list[Dict[str, str]]) -> list[Optional[Tuple[str, Dict[str, Any]]]]:
        """Process the packages of one source."""
        spdx = find_source_license(siblings, UBUNTU_ARCHIVE_BASE, "ubuntu")
        return [process_one(pkg_info, spdx) for pkg_info in siblings]

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(process_source, siblings) for siblings in by_source(all_packages, "ubuntu")]

        for result in chain.from_iterable(future.result() for future in as_completed(futures)):
            processed += 1
            if result:
                purl, data = result
                packages[purl] = data
                count += 1
            else:
                skipped += 1

            if processed % 100 == 0 or processed == total:
                pct = (processed / total) * 100
                logger.info(f"Processed {processed}/{total} ({pct:.1f}%) - {count} valid licenses...")

    # Get CLE lifecycle data
    lifecycle = DISTRO_LIFECYCLE.get("ubuntu", {}).get(distro_version, {})

    db = {
        "metadata": asdict(
            DatabaseMetadata(
                distro="ubuntu",
                version=distro_version,
                codename=codename,
                generated_at=datetime.now(timezone.utc).isoformat(),
                package_count=len(packages),
                release_date=lifecycle.get("release_date"),
                end_of_support=lifecycle.get("end_of_support"),
                end_of_life=lifecycle.get("end_of_life"),
            )
        ),
        "packages": packages,
    }

    with gzip.open(output_path, "wt", encoding="utf-8") as f:
        json.dump(db, f, separators=(",", ":"))

    logger.info(f"Wrote {len(packages)} packages to {output_path}")
    logger.info(f"Skipped: {skipped} (license not validated)")
    logger.info(f"Total: {total}, Success rate: {len(packages) / max(total, 1) * 100:.1f}%")


def generate_debian_db(
    distro_version: str,
    output_path: Path,
    max_packages: Optional[int] = None,
) -> None:
    """Generate license database for Debian."""
    codename = DEBIAN_CODENAMES.get(distro_version)
    if not codename:
        logger.error(f"Unknown Debian version: {distro_version}")
        sys.exit(1)

    logger.info(f"Generating license database for Debian {distro_version} ({codename})")

    # Collect all packages first to know total count
    all_packages = []
    seen_names: set[str] = set()
    for component in DEBIAN_COMPONENTS:
        if (codename, component) in DEBIAN_ABSENT:
            continue
        for pocket in DEBIAN_POCKETS:
            for pkg_info in fetch_debian_packages(codename, component, pocket):
                name = pkg_info.get("Package")
                if name and name not in seen_names:
                    seen_names.add(name)
                    all_packages.append(pkg_info)

    total = len(all_packages)
    if max_packages:
        all_packages = all_packages[:max_packages]
        total = len(all_packages)

    logger.info(f"Found {total} unique packages to process")

    packages: Dict[str, Dict[str, Any]] = {}
    count = 0
    skipped = 0
    processed = 0

    # Use parallel processing for faster downloads
    # Default to 5 workers to limit disk usage (each .deb can be 10-100MB)
    max_workers = int(os.environ.get("SBOMIFY_LICENSE_DB_WORKERS", "5"))
    logger.info(f"Using {max_workers} parallel workers")

    def process_one(pkg_info: Dict[str, str], spdx: Optional[str]) -> Optional[Tuple[str, Dict[str, Any]]]:
        """Process a single package and return (purl, data) or None."""
        result = process_debian_package(pkg_info, distro_version, codename, spdx)
        if result:
            return (
                result.purl,
                {
                    "name": result.name,
                    "version": result.version,
                    "spdx": result.spdx,
                    "license_raw": result.license_raw,
                    "description": result.description,
                    "supplier": result.supplier,
                    "maintainer_name": result.maintainer_name,
                    "maintainer_email": result.maintainer_email,
                    "homepage": result.homepage,
                    "download_url": result.download_url,
                    "confidence": result.confidence,
                    "source": result.source,
                },
            )
        return None

    def process_source(siblings: list[Dict[str, str]]) -> list[Optional[Tuple[str, Dict[str, Any]]]]:
        """Process the packages of one source."""
        spdx = find_source_license(siblings, DEBIAN_ARCHIVE_BASE, "debian")
        return [process_one(pkg_info, spdx) for pkg_info in siblings]

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(process_source, siblings) for siblings in by_source(all_packages, "debian")]

        for result in chain.from_iterable(future.result() for future in as_completed(futures)):
            processed += 1
            if result:
                purl, data = result
                packages[purl] = data
                count += 1
            else:
                skipped += 1

            if processed % 100 == 0 or processed == total:
                pct = (processed / total) * 100
                logger.info(f"Processed {processed}/{total} ({pct:.1f}%) - {count} valid licenses...")

    # Get CLE lifecycle data
    lifecycle = DISTRO_LIFECYCLE.get("debian", {}).get(distro_version, {})

    db = {
        "metadata": asdict(
            DatabaseMetadata(
                distro="debian",
                version=distro_version,
                codename=codename,
                generated_at=datetime.now(timezone.utc).isoformat(),
                package_count=len(packages),
                release_date=lifecycle.get("release_date"),
                end_of_support=lifecycle.get("end_of_support"),
                end_of_life=lifecycle.get("end_of_life"),
            )
        ),
        "packages": packages,
    }

    with gzip.open(output_path, "wt", encoding="utf-8") as f:
        json.dump(db, f, separators=(",", ":"))

    logger.info(f"Wrote {len(packages)} packages to {output_path}")
    logger.info(f"Skipped: {skipped} (license not validated)")
    logger.info(f"Total: {total}, Success rate: {len(packages) / max(total, 1) * 100:.1f}%")


def resolve_mirror_url(mirror_list_url: str) -> str:
    """Resolve a mirror.list URL to the actual repository URL.

    Amazon Linux uses mirror.list files that return the actual repo URL with GUID.
    """
    try:
        response = SESSION.get(mirror_list_url, timeout=DEFAULT_TIMEOUT)
        response.raise_for_status()
        # mirror.list contains one URL per line, use the first one
        lines = response.text.strip().splitlines()
        if lines:
            repo_url = lines[0].strip()
            # Ensure it ends with /
            if not repo_url.endswith("/"):
                repo_url += "/"
            return repo_url
        raise ValueError("it is empty")
    except Exception as e:
        raise SourceError(f"Failed to resolve mirror list {mirror_list_url}: {e}") from e


def generate_rpm_db(
    distro: str,
    distro_version: str,
    output_path: Path,
    max_packages: Optional[int] = None,
) -> None:
    """Generate license database for RPM-based distro."""
    repos = RPM_DISTRO_REPOS.get(distro, {}).get(distro_version)
    if not repos:
        logger.error(f"Unknown distro/version: {distro} {distro_version}")
        sys.exit(1)

    # Resolve any mirror.list URLs
    resolved_repos = []
    for repo_url in repos:
        if repo_url.startswith("mirror:"):
            mirror_list_url = repo_url[7:]  # Remove "mirror:" prefix
            resolved_repos.append(resolve_mirror_url(mirror_list_url))
        else:
            resolved_repos.append(repo_url)

    repos = resolved_repos

    logger.info(f"Generating license database for {distro} {distro_version}")

    # Collect all packages first to know total count
    # Store as (pkg_info, repo_url) tuples since we need repo_url for processing
    all_packages = []
    seen_names: set[str] = set()
    for repo_url in repos:
        for pkg_info in fetch_rpm_packages(repo_url):
            if pkg_info.name not in seen_names:
                seen_names.add(pkg_info.name)
                all_packages.append((pkg_info, repo_url))

    total = len(all_packages)
    if max_packages:
        all_packages = all_packages[:max_packages]
        total = len(all_packages)

    logger.info(f"Found {total} unique packages to process")

    packages: Dict[str, Dict[str, Any]] = {}
    count = 0
    skipped = 0

    for idx, (pkg_info, repo_url) in enumerate(all_packages, 1):
        result = process_rpm_package(pkg_info, distro, distro_version, repo_url)
        if result:
            packages[result.purl] = {
                "name": result.name,
                "version": result.version,
                "spdx": result.spdx,
                "license_raw": result.license_raw,
                "description": result.description,
                "supplier": result.supplier,
                "maintainer_name": result.maintainer_name,
                "maintainer_email": result.maintainer_email,
                "homepage": result.homepage,
                "download_url": result.download_url,
                "confidence": result.confidence,
                "source": result.source,
            }
            count += 1
        else:
            skipped += 1

        if idx % 500 == 0 or idx == total:
            pct = (idx / total) * 100
            logger.info(f"Processed {idx}/{total} ({pct:.1f}%) - {count} valid licenses...")

    # Get CLE lifecycle data
    lifecycle = DISTRO_LIFECYCLE.get(distro, {}).get(distro_version, {})

    db = {
        "metadata": asdict(
            DatabaseMetadata(
                distro=distro,
                version=distro_version,
                codename=None,
                generated_at=datetime.now(timezone.utc).isoformat(),
                package_count=len(packages),
                release_date=lifecycle.get("release_date"),
                end_of_support=lifecycle.get("end_of_support"),
                end_of_life=lifecycle.get("end_of_life"),
            )
        ),
        "packages": packages,
    }

    with gzip.open(output_path, "wt", encoding="utf-8") as f:
        json.dump(db, f, separators=(",", ":"))

    logger.info(f"Wrote {len(packages)} packages to {output_path}")
    logger.info(f"Skipped: {skipped} (license not validated)")
    logger.info(f"Total: {total}, Success rate: {len(packages) / max(total, 1) * 100:.1f}%")


# =============================================================================
# CLI Entry Point
# =============================================================================


def package_count(database: Path) -> int:
    """How many packages a database holds."""
    with gzip.open(database, "rt", encoding="utf-8") as f:
        return len(json.load(f)["packages"])


def refusal(database: Path, last_published: Optional[Path], allow_shrink: bool) -> Optional[str]:
    """Why a finished database must not be published, or None if it may be.

    A database replaces the one before it, and sbomify-action cannot tell a
    package that has no license from one that went missing.
    """
    count = package_count(database)
    if count == 0:
        return "the database is empty"
    if allow_shrink:
        return None
    if len(UNREADABLE_PACKAGES) > count * MAX_UNREADABLE_SHARE:
        return (
            f"{len(UNREADABLE_PACKAGES)} packages could not be read, and the database holds {count}. "
            "Pass --allow-shrink to write it without them."
        )
    if last_published:
        before = package_count(last_published)
        if count < before * MIN_SHARE_OF_LAST_PUBLISHED:
            return (
                f"the database holds {count} packages, and the last published one {before}. "
                "Pass --allow-shrink if they are meant to be gone."
            )
    return None


def main() -> None:
    """CLI entry point for license database generation."""
    parser = argparse.ArgumentParser(
        prog="generate.py",
        description="Generate license database for Linux distro packages",
    )
    parser.add_argument(
        "--distro",
        required=True,
        choices=["alpine", "amazonlinux", "centos", "debian", "ubuntu", "rocky", "almalinux", "fedora", "wolfi"],
        help="Distribution name",
    )
    parser.add_argument(
        "--version",
        required=True,
        help="Distribution version (e.g., 24.04, 9, 41)",
    )
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Output file path (will be gzipped JSON)",
    )
    parser.add_argument(
        "--max-packages",
        type=int,
        default=None,
        help="Maximum number of packages to process (for testing)",
    )
    parser.add_argument(
        "--last-published",
        type=Path,
        default=None,
        help="Database this one would replace; a much smaller result is refused",
    )
    parser.add_argument(
        "--allow-shrink",
        action="store_true",
        help="Write the database however many packages it lost; an unreachable source still fails",
    )

    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    # The normalizer builds its table of license names on first use, and the
    # packages are processed by several threads. Two of them building it at once
    # is an AttributeError somewhere in the middle, so it is built here.
    validate_spdx_expression("MIT")

    output_path = args.output
    if not str(output_path).endswith(".gz"):
        output_path = Path(str(output_path) + ".gz")

    # Written aside, and moved into place only once it may be published.
    with tempfile.TemporaryDirectory(dir=output_path.parent) as staging:
        database = Path(staging) / output_path.name

        if args.distro == "alpine":
            generate_alpine_db(args.version, database, args.max_packages)
        elif args.distro == "wolfi":
            # Wolfi is rolling release, version is ignored
            generate_wolfi_db(database, args.max_packages)
        elif args.distro == "debian":
            generate_debian_db(args.version, database, args.max_packages)
        elif args.distro == "ubuntu":
            generate_ubuntu_db(args.version, database, args.max_packages)
        else:
            generate_rpm_db(args.distro, args.version, database, args.max_packages)

        if reason := refusal(database, args.last_published, args.allow_shrink):
            sys.exit(f"Refusing to write {output_path}: {reason}")
        database.replace(output_path)


if __name__ == "__main__":
    main()
