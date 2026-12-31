"""Offline checks for the rules the workflows enforce before they publish.

Run from the repository root:

    uv run --project licensedb pytest tests

GitHub runs a workflow, but the shell inside one runs anywhere. These take the
steps out of the YAML and run them, so a guard is tested as it is written
rather than as it is described.
"""

from __future__ import annotations

import io
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"

sys.path.insert(0, str(ROOT / "tests"))

import integration  # noqa: E402


def jobs(workflow: str) -> dict[str, dict]:
    return yaml.safe_load((WORKFLOWS / workflow).read_text())["jobs"]


def needs(job: dict) -> list[str]:
    wanted = job.get("needs", [])
    return [wanted] if isinstance(wanted, str) else wanted


def git(repo: Path, *args: str) -> str:
    settings = ("user.name=t", "user.email=t@example.com", "commit.gpgsign=false", "tag.gpgsign=false")
    options = [option for setting in settings for option in ("-c", setting)]
    return subprocess.run(
        ["git", *options, *args], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def commits(tmp_path: Path) -> dict[str, str]:
    """A clone as actions/checkout leaves it: two commits on master, one off it."""
    git(tmp_path, "init", "-q")
    found = {}
    for name in ("released", "head"):
        git(tmp_path, "commit", "-q", "--allow-empty", "-m", name)
        found[name] = git(tmp_path, "rev-parse", "HEAD")
    git(tmp_path, "update-ref", "refs/remotes/origin/master", "HEAD")
    git(tmp_path, "commit", "-q", "--allow-empty", "-m", "unreviewed")
    return {**found, "unreviewed": git(tmp_path, "rev-parse", "HEAD"), "repo": str(tmp_path)}


def guard_output(job: dict, commits: dict[str, str], **env: str) -> str | None:
    """What the guard's own shell, run the way Actions runs it, passes on. None if it refuses."""
    script = next(s["run"] for s in job["steps"] if "--is-ancestor" in s.get("run", ""))
    output = Path(commits["repo"]) / ".git" / "github-output"
    output.write_text("")
    result = subprocess.run(
        ["bash", "-e", "-c", script],
        cwd=commits["repo"],
        env={"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(output), **env},
        capture_output=True,
        text=True,
    )
    return output.read_text() if result.returncode == 0 else None


def guard_accepts(job: dict, commits: dict[str, str], **env: str) -> bool:
    return guard_output(job, commits, **env) is not None


@pytest.mark.parametrize(
    "event, ref, commit, published",
    [
        ("push", "refs/heads/master", "head", True),
        # A run that waited in the queue while master moved on.
        ("push", "refs/heads/master", "released", True),
        ("workflow_dispatch", "refs/heads/master", "head", True),
        ("release", "refs/tags/v1", "released", True),
        ("release", "refs/tags/v1", "unreviewed", False),
        ("workflow_dispatch", "refs/heads/feature", "unreviewed", False),
        ("workflow_dispatch", "refs/tags/v1", "unreviewed", False),
        # Reviewed, but an old build must not replace the current rolling one.
        ("workflow_dispatch", "refs/tags/v1", "released", False),
    ],
)
def test_build_publishes_reviewed_commits_only(commits, event, ref, commit, published):
    accepted = guard_accepts(
        jobs("build.yml")["reviewed"],
        commits,
        GITHUB_EVENT_NAME=event,
        GITHUB_REF=ref,
        GITHUB_SHA=commits[commit],
    )
    assert accepted is published


@pytest.mark.parametrize("event, ref, tag, group", [
    ("push", "refs/heads/master", None, "build-rolling"),
    ("workflow_dispatch", "refs/heads/master", None, "build-rolling"),
    ("release", "refs/tags/v1", "v1", "build-v1"),
    ("workflow_dispatch", "refs/heads/feature", None, "build-refs/heads/feature"),
    ("workflow_dispatch", "refs/tags/v1", None, "build-refs/tags/v1"),
])
def test_only_builds_that_publish_to_the_same_release_queue_together(event, ref, tag, group):
    """A run that waits is dropped for a newer one of its group."""
    github = SimpleNamespace(
        event_name=event, ref=ref, event=SimpleNamespace(release=SimpleNamespace(tag_name=tag))
    )
    template = yaml.safe_load((WORKFLOWS / "build.yml").read_text())["concurrency"]["group"]
    prefix, expression = template.removesuffix("}}").split("${{")
    # On strings these two operators mean the same in both languages.
    python = expression.replace("&&", "and").replace("||", "or").strip()
    assert prefix + eval(python, {"github": github}) == group


def test_every_build_job_that_can_publish_waits_for_the_guard():
    for name, job in jobs("build.yml").items():
        if "write" in job.get("permissions", {}).values():
            assert "reviewed" in needs(job), f"{name} can publish without the guard"
            # always() runs a job whatever its needs did, so it has to ask.
            if "always()" in job.get("if", ""):
                assert "needs.reviewed.result == 'success'" in job["if"], name


@pytest.mark.parametrize("workflow, job, variable", [
    ("sboms.yml", "reviewed", "BUILT"),
    ("licensedb.yml", "prepare-matrix", "GITHUB_SHA"),
])
def test_the_other_publishers_accept_reviewed_commits_only(commits, workflow, job, variable):
    guard = jobs(workflow)[job]
    for reviewed in (commits["head"], commits["released"]):
        assert guard_accepts(guard, commits, **{variable: reviewed})
    # The last is a commit the clone does not have, as one from a fork is.
    for refused in (commits["unreviewed"], "", "0" * 40):
        assert not guard_accepts(guard, commits, **{variable: refused})


@pytest.mark.parametrize("event, ref, tag, target", [
    ("push", "refs/heads/master", "", "rolling"),
    ("workflow_dispatch", "refs/heads/master", "", "rolling"),
    ("workflow_dispatch", "refs/heads/master", "rolling", "rolling"),
    # A database that a release lacks, made by the generator on master.
    ("workflow_dispatch", "refs/heads/master", "v1", "v1"),
    ("release", "refs/tags/v1", "", "v1"),
    ("workflow_dispatch", "refs/tags/v1", "v1", "v1"),
    # An older generator, or a branch, must not write over rolling.
    ("workflow_dispatch", "refs/tags/v1", "", None),
    ("workflow_dispatch", "refs/tags/v1", "rolling", None),
    ("workflow_dispatch", "refs/tags/rolling", "rolling", None),
    ("workflow_dispatch", "refs/heads/feature", "rolling", None),
    # Nor may a name that only turns into rolling when it is passed on.
    ("workflow_dispatch", "refs/tags/v1", "rolling\n", None),
    ("workflow_dispatch", "refs/tags/v1", "v1\ntag=rolling", None),
    ("workflow_dispatch", "refs/tags/v1", "v2", None),
])
def test_rolling_databases_come_from_master_or_a_release_only(tmp_path, event, ref, tag, target):
    step = next(s for s in jobs("licensedb.yml")["prepare-matrix"]["steps"] if s.get("id") == "tag")
    release = ref.removeprefix("refs/tags/") if event == "release" else ""
    context = {"github.event_name": event, "github.event.release.tag_name": release, "inputs.tag": tag}
    output = tmp_path / "output"
    result = run_step(step, context, tmp_path, GITHUB_REF=ref, GITHUB_OUTPUT=str(output))
    if target is None:
        assert result.returncode != 0
        assert not output.exists()
    else:
        assert output.read_text() == f"tag={target}\n"


@pytest.mark.parametrize("workflow, job", [
    ("build.yml", "reviewed"), ("sboms.yml", "reviewed"), ("licensedb.yml", "prepare-matrix")
])
def test_a_tag_cannot_stand_in_for_master(commits, workflow, job):
    """git reads `origin/master` as the tag of that name, if there is one."""
    git(Path(commits["repo"]), "tag", "origin/master", commits["unreviewed"])
    sha = {"GITHUB_SHA": commits["unreviewed"], "BUILT": commits["unreviewed"]}
    assert not guard_accepts(jobs(workflow)[job], commits, GITHUB_EVENT_NAME="release", **sha)


def test_sboms_describe_the_commit_the_guard_looked_at(commits):
    """A release tag is resolved once: a branch may have its name, and both can move."""
    repo, guard = Path(commits["repo"]), jobs("sboms.yml")["reviewed"]
    git(repo, "tag", "-a", "-m", "annotated, so not a commit itself", "v1", commits["released"])
    git(repo, "update-ref", "refs/heads/v1", commits["unreviewed"])
    git(repo, "update-ref", "refs/remotes/origin/v1", commits["unreviewed"])
    git(repo, "tag", "v2", commits["unreviewed"])
    git(repo, "update-ref", "refs/remotes/origin/v3", commits["head"])

    assert guard_output(guard, commits, TAG="v1", BUILT=commits["head"]) == f"sha={commits['released']}\n"
    assert guard_output(guard, commits, BUILT=commits["head"]) == f"sha={commits['head']}\n"
    # A tag on an unreviewed commit, a branch, nothing at all, and an older
    # commit than the one whose release would be described.
    git(repo, "tag", "v5", commits["head"])
    for tag in ("v2", "v3", "v4", "v5~1"):
        assert not guard_accepts(guard, commits, TAG=tag, BUILT=commits["head"])

    for name in ("sources", "bundles"):
        steps = jobs("sboms.yml")[name]["steps"]
        checkouts = [s for s in steps if s.get("uses", "").startswith("actions/checkout@")]
        assert [s.get("with", {}).get("ref") for s in checkouts] == ["${{ needs.reviewed.outputs.sha }}"], name


def test_only_a_version_is_described_in_production(commits):
    """Any name goes to production, and the tags of the rolling releases are on master as well."""
    guard = jobs("sboms.yml")["reviewed"]
    names = {"v26.12.2": True, "tools-26.10.2": True, "rolling": False, "tools-rolling": False, "vendored": False}
    for name, accepted in names.items():
        git(Path(commits["repo"]), "tag", name, commits["head"])
        # Typed in, or taken from the release that was built or the ref of the run.
        for typed in ({"TAG": name}, {}):
            assert guard_accepts(guard, commits, RELEASE=name, BUILT=commits["head"], **typed) is accepted, name

    # That is the name the other jobs publish under.
    looked_at = next(s for s in guard["steps"] if s.get("id") == "commit")["env"]["RELEASE"]
    for name in ("sources", "bundles"):
        cfg = next(s for s in jobs("sboms.yml")[name]["steps"] if s.get("id") == "cfg")
        assert cfg["env"]["TAG"] == looked_at, name


@pytest.mark.parametrize("workflow, guard", [("sboms.yml", "reviewed"), ("licensedb.yml", "prepare-matrix")])
def test_every_other_job_that_can_publish_waits_for_its_guard(workflow, guard):
    writers = {n: j for n, j in jobs(workflow).items() if "write" in j.get("permissions", {}).values()}
    assert writers
    for name, job in writers.items():
        assert guard in needs(job), f"{name} can publish without the guard"
        # A status function runs the job whatever the guard said, so it has to ask.
        if "always()" in job.get("if", "") or "cancelled()" in job.get("if", ""):
            assert f"&& needs.{guard}.result == 'success'" in job["if"], name


def test_the_job_that_reads_packages_cannot_publish_and_the_one_that_can_signs():
    licensedb = jobs("licensedb.yml")
    assert "licensedb/generate.py" in str(licensedb["generate"]["steps"])
    assert "write" not in licensedb["generate"].get("permissions", {}).values()
    # Nothing but these, so no code of the repository or of a package runs here.
    steps = [s.get("uses", "").split("@")[0] or s["run"].split(' "')[0] for s in licensedb["publish"]["steps"]]
    assert steps == ["actions/download-artifact", "actions/attest-build-provenance", "gh release upload"]


# Stands in for gh: hands out one archive for every asset, and refuses to verify
# the asset named in REFUSED. The syft inside notes that it was started.
FAKE_GH = """#!/bin/bash
echo "$*" >> gh.log
case "$1 $2" in
  "release download") cp archive.tar.gz "${7:-unnamed}" ;;
  "attestation verify") [ "$3" != "$REFUSED" ] ;;
  *) exit 1 ;;
esac
"""


def run_step(step: dict, context: dict[str, str], cwd: Path, **env: str) -> subprocess.CompletedProcess:
    """Run a step's shell with its env filled in from `context`, as Actions does."""

    def filled(value: str) -> str:
        return re.sub(r"\$\{\{ (.+?) \}\}", lambda found: context[found[1]], value)

    given = {name: filled(value) for name, value in step.get("env", {}).items() if name not in env}
    return subprocess.run(
        ["bash", "-e", "-c", filled(step["run"])],
        cwd=cwd,
        env={"PATH": f"{cwd}:{os.environ['PATH']}", **given, **env},
        capture_output=True,
        text=True,
    )


def describe_bundle(cwd: Path, tag: str, refused: str = "") -> tuple[bool, list[str], bool]:
    """Run the step that unpacks a bundle: whether it passed, what gh was asked, whether anything ran."""
    (cwd / "gh").write_text(FAKE_GH)
    (cwd / "gh").chmod(0o755)
    (cwd / "bin").mkdir()
    (cwd / "bin" / "syft").write_text("#!/bin/bash\ntouch started\n")
    (cwd / "bin" / "syft").chmod(0o755)
    with tarfile.open(cwd / "archive.tar.gz", "w:gz") as tar:
        tar.add(cwd / "bin", "bin")

    steps = jobs("sboms.yml")["bundles"]["steps"]
    output = cwd / "output"
    settings = {"STAGING_PRODUCT_ID": "s", "PROD_PRODUCT_ID": "p", "GITHUB_OUTPUT": str(output)}
    cfg = run_step(next(s for s in steps if s.get("id") == "cfg"), {}, cwd, TAG=tag, HEAD_SHA="c" * 40, **settings)
    assert cfg.returncode == 0, cfg.stderr
    outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())

    context = {f"steps.cfg.outputs.{name}": value for name, value in outputs.items()}
    context |= {"matrix.bundle": "go", "needs.reviewed.outputs.sha": "c" * 40, "secrets.GITHUB_TOKEN": "t"}
    result = run_step(
        next(s for s in steps if "syft scan" in s.get("run", "")),
        context,
        cwd,
        GITHUB_REPOSITORY="o/r",
        GITHUB_SERVER_URL="https://github.example",
        REFUSED=refused,
    )
    unpacked = (cwd / "started").exists() or (cwd / "unpacked").exists() or (cwd / "scanner").exists()
    return result.returncode == 0, (cwd / "gh.log").read_text().splitlines(), unpacked


@pytest.mark.parametrize("tag, signer", [
    # The commit is checked too for a release, whose tag may have been moved.
    ("v1", "refs/tags/v1 --source-digest " + "c" * 40),
    ("", "refs/heads/master"),
])
def test_a_published_bundle_is_verified_before_it_is_unpacked(tmp_path, tag, signer):
    passed, asked, unpacked = describe_bundle(tmp_path, tag)
    assert passed and unpacked
    for asset in ("go-linux-amd64.tar.gz", "syft-linux-amd64.tar.gz"):
        verified = (
            f"attestation verify {asset} --repo o/r --limit 1000"
            f" --cert-identity https://github.example/o/r/.github/workflows/build.yml@{signer}"
        )
        download = f"release download {tag or 'rolling'} --repo o/r --pattern {asset} --dir . --clobber"
        assert asked.index(verified) == asked.index(download) + 1


@pytest.mark.parametrize("refused", ["go-linux-amd64.tar.gz", "syft-linux-amd64.tar.gz"])
def test_a_bundle_nobody_vouches_for_is_not_unpacked(tmp_path, refused):
    passed, _, unpacked = describe_bundle(tmp_path, "v1", refused)
    assert not passed and not unpacked


def test_a_tag_name_is_not_read_as_shell(tmp_path):
    tag = 'v1";touch${IFS}owned;"'
    _, asked, _ = describe_bundle(tmp_path, tag)
    assert not (tmp_path / "owned").exists()
    assert asked[0].startswith(f"release download {tag} --repo ")


@pytest.mark.parametrize("change, passes", [
    ({}, True),
    ({"bin/tool": "exit 1"}, False),
    ({"jdk/bin/java": "exit 1"}, False),
    # The runner has a `cat`, but the bundle promised to bring one.
    ({"bundle.toml": '[bundle]\nprovides = ["cat"]\nbin_dirs = ["bin"]\n'}, False),
])
def test_a_bundle_whose_tool_does_not_start_is_not_published(tmp_path, change, passes):
    contents = {
        "bundle.toml": '[bundle]\nprovides = ["jdk", "tool"]\nbin_dirs = ["bin", "jdk/bin"]\n'
        '[env]\nJAVA_HOME = "{prefix}/jdk"\n',
        "bin/tool": '[ "$1" = version ] && [ "$HOME" = / ]',
        # Has no version, and nothing the bundle provides goes by its name.
        "bin/helper": "exit 1",
        "jdk/bin/java": '[ "$0" = "$JAVA_HOME/bin/java" ] && [ "$1" = --version ]',
        **change,
    }
    (tmp_path / "out").mkdir()
    with tarfile.open(tmp_path / "out" / "b-linux-amd64.tar.gz", "w:gz") as tar:
        for name, text in contents.items():
            data = (text if name == "bundle.toml" else f"#!/bin/sh\n{text}\n").encode()
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(data), 0o755
            tar.addfile(entry, io.BytesIO(data))

    steps = jobs("build.yml")["assemble"]["steps"]
    names = [s.get("name") for s in steps]
    check = names.index("Verify it runs unpacked, as a plain user")
    assert check < names.index("Attest build provenance") < names.index("Publish")
    context = {"matrix.bundle": "b", "matrix.arch": "amd64"}
    result = run_step(steps[check], context, tmp_path, GITHUB_STEP_SUMMARY=str(tmp_path / "summary"))
    assert (result.returncode == 0) is passes, result.stderr


@pytest.mark.parametrize("workflow", sorted(p.name for p in WORKFLOWS.glob("*.yml")))
def test_no_script_is_written_around_a_value_from_outside(workflow):
    """Actions pastes an expression into the text of a script. Only what this repository sets is."""
    ours = ("matrix.", "steps.pin.outputs.", "steps.attest.outputs.bundle-path", "job.status")
    for name, job in jobs(workflow).items():
        for step in job["steps"]:
            pasted = re.findall(r"\$\{\{\s*(.+?)\s*\}\}", step.get("run", ""), re.S)
            assert [e for e in pasted if not re.fullmatch(r"[\w.-]+", e) or not e.startswith(ours)] == [], name


def restores_a_cache(step: dict) -> bool:
    """Whether a step unpacks an Actions cache entry. The setup actions do by default."""
    action, options = step.get("uses", "").split("@")[0], step.get("with", {})
    if action.startswith("actions/cache"):
        return True
    return (action == "actions/setup-go" and options.get("cache") is not False) or (
        action == "astral-sh/setup-uv" and options.get("enable-cache") is not False
    )


@pytest.mark.parametrize("workflow", ["build.yml", "sboms.yml", "licensedb.yml"])
def test_nothing_published_is_built_from_a_restored_cache(workflow):
    restoring = [name for name, job in jobs(workflow).items() if any(map(restores_a_cache, job["steps"]))]
    assert not restoring


def test_cargo_cyclonedx_is_compiled_from_the_repository_lockfile():
    """`cargo install` reads the lockfile inside the crate and never ours."""
    script = "\n".join(s.get("run", "") for s in jobs("build.yml")["build-rust"]["steps"])
    commands = [" ".join(c.split()) for c in script.replace("\\\n", " ").splitlines()]
    cargo = [c for c in commands if c.startswith("cargo ")]
    assert len(cargo) == 1
    assert cargo[0].startswith("cargo build ") and "--locked" in cargo[0].split()


@pytest.mark.parametrize("release", ["rolling", "v1"])
def test_integration_never_reuses_a_bundle_an_earlier_run_left(monkeypatch, tmp_path, release):
    monkeypatch.setattr(integration, "RELEASE", release)
    monkeypatch.setattr(integration, "CACHE", tmp_path / "cache")
    integration.fetch_bundle.cache_clear()
    unpacked = tmp_path / "cache" / "bundles" / "go-amd64"
    unpacked.mkdir(parents=True)
    (unpacked / "bundle.toml").write_text('[bundle]\nbin_dirs = ["stale"]\n')
    (unpacked / "stale").write_text("")
    (tmp_path / "cache" / "go-linux-amd64.tar.gz").write_text("stale")

    published = io.BytesIO()
    with tarfile.open(fileobj=published, mode="w:gz") as tar:
        manifest = b'[bundle]\nbin_dirs = ["fresh"]\n'
        entry = tarfile.TarInfo("bundle.toml")
        entry.size = len(manifest)
        tar.addfile(entry, io.BytesIO(manifest))
    fetched = []

    def download(url, timeout):
        fetched.append(url)
        return io.BytesIO(published.getvalue())

    monkeypatch.setattr(integration.urllib.request, "urlopen", download)
    # Twice, as two projects of one bundle do: one download serves the run.
    for _ in range(2):
        assert integration.fetch_bundle("go", "amd64", None).bin_dirs == ["fresh"]
    assert fetched == [f"{integration.RELEASE_BASE}/{release}/go-linux-amd64.tar.gz"]
    assert not (unpacked / "stale").exists()


def test_the_integration_cache_holds_projects_only():
    """A cached bundle would cost a gigabyte per run and never be used."""
    steps = jobs("integration.yml")["integration"]["steps"]
    cached = [s["with"]["path"] for s in steps if s.get("uses", "").startswith("actions/cache@")]
    assert cached == ["~/.cache/sbom-tools-it/projects"]


@pytest.mark.parametrize("event, branch, release", [
    ("release", "v1", "v1"), ("push", "master", "rolling"), (None, None, "rolling"),
])
def test_integration_downloads_what_the_build_published(event, branch, release):
    step = next(s for s in jobs("integration.yml")["integration"]["steps"] if s.get("name") == "Run")
    run = SimpleNamespace(event=event, head_branch=branch)
    expression = step["env"]["SBOM_TOOLS_RELEASE"].removeprefix("${{").removesuffix("}}")
    python = expression.replace("&&", "and").replace("||", "or").strip()
    assert eval(python, {"github": SimpleNamespace(event=SimpleNamespace(workflow_run=run))}) == release
