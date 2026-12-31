# sbom-tools

The SBOM tooling [sbomify-action](https://github.com/sbomify/sbomify-action)
runs, and the vulnerability scanner [sbomify](https://github.com/sbomify/sbomify)
and [pypi-tea](https://github.com/sbomify/pypi-tea) run over the SBOMs they
store, built from source and published with build provenance.

| tool | pinned in |
| --- | --- |
| [syft](https://github.com/anchore/syft) | `go.mod` |
| [cosign](https://github.com/sigstore/cosign) | `go.mod` |
| [crane](https://github.com/google/go-containerregistry) | `go.mod` |
| [cyclonedx-gomod](https://github.com/CycloneDX/cyclonedx-gomod) | `go.mod` |
| [osv-scanner](https://github.com/google/osv-scanner) | `tools/osv-scanner/go.mod` |
| [cargo-cyclonedx](https://github.com/CycloneDX/cyclonedx-rust-cargo) | `Cargo.lock` |

Nothing here is a library. The manifests exist so each tool is pinned in the
package manager its own ecosystem uses, where Dependabot maintains it, rather
than in a bespoke version file nothing watches.

## Why this is a separate repository

These binaries used to be built inside sbomify-action, which made the action's
release the only way to publish them. That is circular: the action fetches its
tools from a release that only exists once the action has released. It also
meant bumping syft required cutting an action release, and buried two dozen
tool binaries in the release list of a repository that is not about tools.

Splitting them apart gives the tools their own cadence, and makes the
attestation signer a genuinely separate identity from the thing it vouches for.

## Bundles

Consumers fetch one archive per ecosystem. Each holds the tools built here
plus the toolchain they shell out to, unpacks anywhere writable, and runs
without root.

| bundle | contents | size |
| --- | --- | ---: |
| `go` | cyclonedx-gomod + Go toolchain | 99.9 MiB |
| `rust` | cargo-cyclonedx + cargo, rustc | 176.1 MiB |
| `jvm` | cdxgen + JDK, Maven, Gradle, sbt | 466.7 MiB |
| `dotnet` | cdxgen + .NET SDK | 289.0 MiB |
| `php` | cdxgen + PHP, Composer | 78.0 MiB |
| `cdxgen` | cdxgen alone | 70.3 MiB |
| `syft` | syft | 27.1 MiB |
| `sigstore` | cosign, crane | 32.9 MiB |
| `osv` | osv-scanner | 20.0 MiB |

Sizes are the amd64 archive. arm64 is smaller in every case, by 3% for
`jvm` and 20% for `rust`.

### Which bundle an ecosystem needs

Mirrors [Supported Lockfiles](https://github.com/sbomify/sbomify-action/#supported-lockfiles)
in sbomify-action, which is the list this repository exists to serve. Read it
the other way round from the table above: a consumer knows what it has
checked out, not which tool it wants.

| Language | Files | bundle |
| --- | --- | --- |
| Python | `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `uv.lock`, `pyproject.toml` | none -- cyclonedx-py is pure Python and ships in the image |
| JavaScript | `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock` | `cdxgen` |
| Java | `pom.xml`, `build.gradle`, `build.gradle.kts`, `gradle.lockfile` | `jvm` |
| Go | `go.mod`, `go.sum` | `go` |
| Rust | `Cargo.lock` | `rust` |
| Ruby | `Gemfile.lock` | `cdxgen` |
| PHP | `composer.lock` | `cdxgen` |
| PHP | `composer.json` (no lock file) | `php` |
| .NET/C# | `packages.lock.json` | `dotnet` |
| Swift | `Package.swift`, `Package.resolved` | `syft` |
| Dart | `pubspec.lock` | `cdxgen` |
| Elixir | `mix.lock` | `cdxgen` |
| Scala | `build.sbt` | `jvm` |
| C++ | `conan.lock` | `cdxgen` |
| Terraform | `.terraform.lock.hcl` | `syft` |

Six languages share the `cdxgen` bundle because cdxgen reads their lock files
directly and needs none of their toolchains: a PHP or Ruby project is parsed
without PHP or Ruby installed. The bundles that carry a toolchain do so
because their generator shells out to it -- cyclonedx-gomod runs `go list`,
and the Maven and Gradle plugins run inside the build.

Two rows are honest gaps rather than choices. **Swift** has no maintained
CycloneDX generator: cyclonedx-cocoapods covers CocoaPods only, and the one
SwiftPM project died in 2021, so Swift falls to syft and produces a thinner
SBOM than the rest. **Terraform** has no native generator either. Both work;
neither is as good as what the other ecosystems get.

`syft` also serves every ecosystem for SPDX where the native tool emits only
CycloneDX, which is most of them -- see the format table in sbomify-action.
`sigstore` generates nothing; it is how a consumer verifies these bundles
before trusting them. Neither does `osv`: it is for the other end, matching
SBOMs that already exist against the [OSV database](https://osv.dev/).

The JVM is one bundle rather than three because all of Maven, Gradle and sbt
need the same 190MB JDK.

Every archive carries a `bundle.toml` describing what it provides, which
directories hold executables, and what environment to set, so a consumer
unpacks it and reads what to do rather than being taught each layout.

## Where the versions live

Nothing here restates a version that a package manager already owns, because
a literal is a pin no bot can see — and a stale pin never fails, since a tool
that is still downloadable never complains about being old.

| pinned in | maintained by | covers |
| --- | --- | --- |
| `go.mod` | Dependabot `gomod` | syft, cosign, crane, cyclonedx-gomod, the Go toolchain |
| `tools/osv-scanner/go.mod` | Dependabot `gomod` | osv-scanner |
| `Cargo.lock` | Dependabot `cargo` | cargo-cyclonedx |
| `bun.lock` | Dependabot `bun` | cdxgen |
| `global.json` | Dependabot `dotnet-sdk` | the .NET SDK |
| `licensedb/uv.lock` | Dependabot `uv` | the license database generator, and the sbomify-action it takes its license and lifecycle data from |
| `bun.lock` | Dependabot `bun` | cdxgen |
| `bundles.toml` | `scripts/check_tool_versions.py` | the JDK, bun, Maven, Gradle, sbt, Rust |

The last row is the residue, and it is all *runtimes* rather than our tools:
no Dependabot ecosystem covers a JDK, a bun or Maven or Gradle distribution,
an sbt launcher or a Rust toolchain. Those stay literal and are watched by a
script instead.

osv-scanner has a module of its own because it cannot share the root one:
syft and osv-scanner need incompatible releases of go-diskfs (v1.9 changed
`fat32.ReadDir`'s return type, and osv-scalibr still calls the v1.7 one), and
a single `go.mod` selects exactly one version of each module. Split out, it
resolves to precisely the dependency set upstream's own `go.mod` records. It
also declares its own Go version, which can run ahead of the toolchain the
`go` bundle ships.

Everything in the rows above is one of our own tools, and every one of them
is pinned by the package manager that owns it — nothing here maintains a
second, parallel pin. cdxgen was the last exception: it shipped as upstream's
prebuilt binary under a sha256 of our own, and now comes from `bun.lock`,
which records a sha512 for it and 197 other packages and refuses anything
that does not match.

The bundle stays self-contained. `bun install --frozen-lockfile` runs when
the bundle is *assembled*, not when it is fetched — what ships is bun plus a
populated `node_modules`, ready to run with nothing to install.

URLs for the manifest-driven pins are templated on `{version}`, so a bump
reaches the download. The digest beside it does **not** follow, which is why
`scripts/check_digests.py` runs on every pull request: it downloads every
pinned asset and says exactly which digest needs refreshing, rather than
letting a release discover it. `--update` rewrites them.

## Releases

| trigger | published to |
| --- | --- |
| push to `master` | the `rolling` pre-release, replaced in place |
| published tag | that release's assets, immutable |

`rolling` is what lets master run against a freshly bumped tool before a
release is cut. Cutting a release to find out whether a bump works is
backwards: the release is the thing the bump might break. It is a pre-release
so it never displaces the real latest release, and it is not a supported
download.

Only commits that reached `master` are published: `rolling` from `master`
itself, a release from a tag on a commit `master` contains. Any other run
builds, and stops before it signs or uploads anything.

Every binary ships next to its Sigstore bundle:

```
syft-linux-amd64
syft-linux-amd64.sigstore.json
```

## Verifying

```console
$ cosign verify-blob-attestation \
    --bundle syft-linux-amd64.sigstore.json \
    --new-bundle-format \
    --type slsaprovenance1 \
    --certificate-identity-regexp '^https://github\.com/sbomify/sbom-tools/\.github/workflows/build\.yml@refs/(heads/master|tags/.+)$' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    syft-linux-amd64
```

`--new-bundle-format` and `--type slsaprovenance1` are both required: cosign v3
validates `--type` against the predicate type, and
`actions/attest-build-provenance` emits `https://slsa.dev/provenance/v1`, which
cosign aliases to `slsaprovenance1`.

The bundle carries the subject digest inside the signed statement, so this
checks a digest that was signed rather than one copied into a file by hand.
That is why consumers pin no digest of their own.

The expression above accepts any tag. A consumer that knows which release it
fetched should name that one instead, with `--certificate-identity` and the
identity ending in `@refs/tags/<tag>` for a release or `@refs/heads/master` for
`rolling`.

## License databases

sbomify-action fills in licenses for Linux distro packages from one
pre-computed database per distro release -- `alpine-3.20.json.gz`,
`ubuntu-24.04.json.gz` and so on, keyed by PURL. `licensedb/` builds them and
`.github/workflows/licensedb.yml` publishes them as release assets, following
the release model above: a published tag gets its own, and a push to master
that touches `licensedb/` rebuilds `rolling`. Nothing else does, because the
Ubuntu and Debian databases take hours and a syft bump has no bearing on
them.

They are data the action downloads, not part of the action, which is why they
moved here. Two things stay in sbomify-action because it runs them itself --
the license normalizer and the distro lifecycle table -- and the generator
imports both from the sbomify-action release pinned in `licensedb/uv.lock`
rather than keeping copies that drift.

A database replaces the one before it, so a bad day must not get that far. The
job publishes nothing when a package index could not be read, when more than
one package in a hundred was lost to failed downloads, or when the result holds
less than 80% of the packages of the last published copy; what is on the
release stays there. Run the failed job again once the mirror is back. When a
database is right although it is that much smaller, dispatch the workflow on
`master` for that distro and release with `allow_shrink`. That lifts the two
limits on size; an index that cannot be read, and an empty result, are always
refused.

A refused database is missing from a new release rather than wrong in it, so
check for red jobs after publishing one. The others are signed and uploaded
together, once the slowest of them is done. To check one that was downloaded,
run `gh attestation verify alpine-3.20.json.gz --repo sbomify/sbom-tools`.

```console
$ uv run --project licensedb licensedb/generate.py --distro alpine --version 3.20 --output alpine-3.20.json.gz
$ uv run --project licensedb pytest licensedb
```

The tests are offline. The one that matters checks the generator's
configured releases against the action's lifecycle table, so a Dependabot
bump of sbomify-action that brings a new distro release fails here and names
the repository config to add.

## What is deliberately not here

Language runtimes and SDKs — Go, Rust, the JDK, Maven — and cdxgen. Runtimes
are what the tools above shell out to, and building a JDK or rustc from source
to avoid trusting a vendor is not a trade worth making. cdxgen is a bundled
Node application that resolves data files against `__dirname`, so a plain
`bun build --compile` of the published package yields a binary that dies with
`ENOENT: /data/lic-mapping.json`; upstream needs a 599-line build script in a
distro container to produce theirs, and a worse copy of an artifact they
already test helps nobody.

Consumers pin those upstream, by digest.

## Integration tests

Building a bundle proves the archive assembles. It does not prove the tools
inside it can produce an SBOM of a real project, and every defect worth
finding so far has been of the second kind — the .NET SDK sitting at the
payload root so nothing reached `PATH`, sbt 2.x whose launcher dies before a
build loads, a Gradle plugin class spelled `CyclonedxPlugin` rather than
`CycloneDxPlugin`. Each of those assembled, verified and published perfectly
well.

`tests/integration.py` clones real repositories, runs each bundle's tools
against them, and checks the result is worth having:

```console
$ python tests/integration.py --bundle jvm
project       bundle   format     generator     count  floor  verdict
maven         jvm      cyclonedx  maven           106     40  ok
maven         jvm      spdx       maven_spdx      106     40  ok
maven-large   jvm      cyclonedx  maven           340    200  ok
...
```

Every project has a floor because a zero-component SBOM is not an error to
any of these tools — it validates, it uploads, and it looks like success.
Floors catch "empty" and "collapsed", not small changes in what upstream
reports.

### Both formats, best tool for each

A bundle should answer either question well, and the best tool differs:

| ecosystem | CycloneDX | SPDX |
| --- | --- | --- |
| Maven | cyclonedx-maven-plugin | converted from it |
| Gradle | cyclonedx-gradle-plugin | converted from it |
| sbt | sbt-sbom | converted from it |
| Go | cyclonedx-gomod | converted from it |
| Rust | cargo-cyclonedx | converted from it |
| everything else | cdxgen | syft |

Wherever an ecosystem has its own resolver, SPDX is converted from that
rather than scanned for — the resolver knows the dependency graph and a
scanner is guessing at it from files on disk.

Comparing the two directly is what settled it, and the counts alone were
misleading. syft reports **more** packages than the Gradle plugin for
okhttp, 306 against 288, and the two sets turn out to be **completely
disjoint**: syft's are `@colors/colors` and `@jridgewell/*`, because okhttp
carries a JavaScript toolchain for its docs. It was cataloguing
`node_modules`, not Java. For hugo and fd syft is a strict superset whose
extras are `actions/checkout` and `actions/setup-go` — GitHub Actions from
`.github/workflows`, which are not part of the shipped software.

Conversion uses syft, which is already in every bundle. cyclonedx-cli is
marginally more faithful (106 packages at 100% purls against 108 at 99%)
but is a 77MB self-contained .NET binary, which is a poor trade for one
percent.
