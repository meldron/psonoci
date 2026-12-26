# psonoci software bill of materials

Starting with 0.7.0, each release archive has a matching CycloneDX 1.6 software bill of materials,
or SBOM.

The [primary GitLab releases](https://gitlab.com/esaqa/psono/psono-ci/-/releases)
publish archives, SBOMs and `.sig` signatures on `get.psono.com`.
[GitHub](https://github.com/meldron/psonoci) is the secondary repository; its
release builds use `.asc` signatures and include GitHub artifact attestations.

The filenames identify the release and Rust target:

```text
psonoci-<release>-<rust-target>.cdx.json
psonoci-<release>-<rust-target>.cdx.json.sig  # Primary GitLab release
psonoci-<release>-<rust-target>.cdx.json.asc  # Secondary GitHub release
```

The psonoci release SBOM policy implements selected fields and checks informed
by Regulation EU 2024/2847 (the Cyber Resilience Act) and BSI TR-03183-2 v2.1.0.
It is a project policy, not a complete CRA or BSI conformity validator. Other
CRA obligations include vulnerability handling, reporting, support periods,
and product requirements.

## How it works

The release pipeline builds and checks each SBOM as follows:

1. `cargo-auditable` 0.7.8 builds the executable and embeds its resolved Cargo
   dependency graph in the binary.
2. Syft 1.50.0 scans the executable. Its
   `cargo-auditable-binary-cataloger` reads the embedded packages and dependency
   graph, then writes a CycloneDX 1.6 document.
3. `scripts/sbom.py` compares the scan with `cargo tree`. It excludes build-only
   crates and procedural macros. The scan must contain every runtime package
   and dependency relationship that Cargo reports. Syft may omit dependency
   records for packages with no dependencies and include additional
   relationships found in the binary.
4. A final-link recorder captures the exact Rust and native library inputs in
   the build environment. A runtime collector hashes those inputs and reads
   the executable's ELF, Mach-O, or PE imports. It identifies bundled runtimes
   and direct external runtime dependencies; unresolved inputs stop the build.
5. The adapter checks the archive and executable hashes, target and commit,
   adds native OpenSSL and AWS-LC where linked, and applies the repository's
   required-field and coverage checks. Runtime evidence is embedded in the
   SBOM and covered by its detached signature.
6. The pipeline signs the archive and SBOM. The official CycloneDX CLI checks
   the SBOM against the schema before publication.
7. The publish job verifies both signatures and checks the required SBOM
   fields again. It compares the archive and executable hashes with the SBOM.
   It also reads imports from the archived executable and compares them with
   the runtime evidence. Every target must have one archive, one SBOM, and both
   signatures. Missing targets and unexpected files stop publication.

GitHub build jobs also produce GitHub artifact attestations for each archive
and SBOM, binding their digests to the workflow, runner and source commit.
The workflow commit identifies the collector and recorder implementation.
Release actions are pinned by commit. For Linux, `builderImage` in the
SBOM's signed runtime evidence identifies the unmodified upstream Cross
image by registry digest. The runner supplies Rust, the audit plugin and the link
recorder separately. Host tool installations and native builds still depend
on the runner. Attestations authenticate build claims without guaranteeing
inventory completeness. GitLab publishes detached signatures independently
of GitHub Actions.

New GitHub releases stay in draft during the build and checks. The workflow
uploads the files to the release's Assets section and checks that the uploaded
filenames match the validated set. It then publishes the release. Failed runs
of a new release leave its draft for inspection. The workflow refuses to modify published
releases except for the rolling `release-test` release, whose assets may be
replaced by later runs. It publishes `release-test` and release-candidate tags
as prereleases without marking them as the latest stable release.

## What is included

Each SBOM describes one target's release archive and includes:

- the archive and executable filenames and SHA-512 hashes;
- the executable's Rust target, checked against its architecture, and the hash
  of the matching executable in the archive;
- the release version, commit, timestamp, and tools used to generate the SBOM;
- all transitive runtime Rust packages found in the binary;
- dependency relationships, exact versions, Package URLs, SPDX license
  expressions, and creator or project identity;
- vendored OpenSSL as a native component, with the upstream version derived
  from the locked `openssl-src` package, the active `openssl-sys` vendored feature,
  and build-time guards rejecting environment overrides that disable vendoring
  or static linkage;
- AWS-LC on targets that link it, with its native version, registry package
  checksum, source commit, license and dependency edge from `aws-lc-sys`; and
- the BSI CycloneDX properties for executable, archive, structured-file,
  filename, and effective-license classification.

The SBOM excludes build tools, development dependencies, and procedural macros
from the delivered inventory. Direct external runtimes are identified, but
their own dependency subgraphs are not recursively inventoried. The composition
remains `incomplete`; this discloses the boundary and does not waive coverage
checks for the delivered software or its direct imports.

The Rust standard library is identified by its Rust distribution release and
source commit, with hashes of the linked sysroot libraries. Compiler builtins,
native LLVM libunwind and target startup objects are recorded separately when
linked. Their reviewed license sources and checksums are stored under
`sbom/toolchain-sources/<rust-release>/`: compiler builtins preserves its composite
SPDX expression, libunwind carries its complete notice, and startup objects use
the LLVM compiler-rt license. Toolchain upgrades require reviewing this catalog.
Distribution versions identify redistributed packages; they do not assert
registry-byte equivalence for in-tree compiler crates or resolve every upstream
source release inside the distribution.

For musl, the collector reads allocated version data in `version.lo` inside the
linked `libc.a`. It does not substitute the Cargo `libc` crate version or the
builder's installed libc version. A missing or ambiguous version stops generation.
GNU libc uses its captured release banner. GCC runtime identities require the
linked file to match the compiler's resolved runtime file by hash.
MinGW-w64 uses the runtime banner in the linked `libmingw32.a`, preserving any
snapshot qualifier. Its composite runtime and winpthreads license notices from
upstream v13.0.0 are retained in `sbom/licenses/mingw-w64-runtime-13.txt` and
embedded as a named license with full text. New runtime major versions require
reviewing their corresponding notices.

Native import archives shipped by Cargo packages are checked against their
registry file checksum or the cached `.crate` archive member. Their registry
package checksum must match `Cargo.lock`, and their owner must occur in the
runtime dependency graph. This avoids misclassifying package-owned native assets
as unidentified platform libraries.

External macOS system libraries carry their SDK link-interface versions from
Mach-O load commands, backed by linked SDK stubs. On native Windows, normal and
delay imports are resolved to build-host DLL files and file versions, including
API-set aliases. DLL entry points are not run. Version context is explicit:
neither SDK ABI versions nor build-host DLL versions establish minimum supported
deployment OS versions. Searched Windows SDK import libraries that do not
produce executable imports retain their SDK package identity and hashes, without
claiming a runtime DLL version. GNU shared-library aliases are matched to actual
executable imports using their ELF SONAME.
All SDK stubs consumed by the linker, including reexports, are identified. The
TBD v4 default interface version is 1.0 when `current-version` is omitted.
For compiler post-link Mach-O metadata processing, both original and final
binary hashes are recorded, and runtime sections, loader settings and dyld
payloads must remain identical. Code or dependency changes are rejected.

These checks do not constitute a full BSI conformity assessment. Source-level
attribution within toolchain distributions and the interpretation of external
platform version identifiers require review against the intended SBOM profile.

| Policy area | Implemented check | Remaining boundary |
| --- | --- | --- |
| Artifact binding | Full archive inventory, executable/ archive hashes, target checks, signatures | Current archives contain exactly one executable; adding files requires extending the inventory |
| Package identity | Runtime Cargo graph, reviewed native providers and exact sysroot archive hashes | Link inputs and Cargo resolution do not prove per-function retention or reachability |
| BSI properties | File classification and effective-license properties for delivered components | External runtime/interface components intentionally omit delivery-file classification; full taxonomy conformance is not claimed |
| Licensing | Manifest declarations, reviewed toolchain notices, hash-specific overrides | Declaration and nonempty fields do not establish legal applicability; some SDK labels require further review |
| Dependency completeness | Direct imports covered; unknown/partial runtime graphs scoped as incomplete | External transitive closure and exact std feature activation remain unresolved |
| Vulnerability handling | Cargo and reviewed native identity matching controls | Findings require triage; VEX/CSAF, deployment context and other CRA obligations are separate |

## Rust runtime registry packages

The shared build helper automatically expands registry crates supplied by Rust's
standard-library distribution into normal Cargo package identities for all eight
release targets shared by GitLab and the secondary GitHub workflow.

This runs in local builds and CI workflows that use
`scripts/build-with-runtime-evidence.py`. The helper installs the corresponding
host-side Rust target distribution and checks that its archives exactly match
the inputs captured at the final link. Rust release and source commit must agree.
The resulting `psonoci.runtime.json` already contains the enrichment; the
normal SBOM generation command consumes it without additional flags.

Preparation downloads Rust's `library/Cargo.lock` at the captured source commit
and verifies each selected registry archive against its locked SHA-256. Package
versions, licenses, and repository URLs come from those verified manifests.
The build helper caches each catalog under
`.sbom-tools/rust-runtime/<rust-release>/<target>/` so toolchain upgrades
leave earlier catalogs intact. A verified cache avoids downloads.
`prepare --offline` requires all source metadata to be cached.
`prepare --refresh` replaces corrupt or stale entries after checking each
download's checksum. Enrichment is offline.
Ambiguous package versions, changed registry archives, and mismatching toolchain
inputs stop the build. The exact-commit HTTPS source-lock download is trusted
build input; its recorded checksum is an integrity check, not an upstream signature.

For a manual comparison using an existing capture, regenerate an unenriched
sidecar first, then prepare and enrich it. For example:

```sh
python3 scripts/runtime_evidence.py \
  --target x86_64-unknown-linux-musl \
  --binary target/x86_64-unknown-linux-musl/release/psonoci \
  --capture target/x86_64-unknown-linux-musl/release/runtime-capture \
  --output .sbom-tools/psonoci-unenriched.runtime.json

release=$(rustc -vV | sed -n 's/^release: //p')
catalog=".sbom-tools/rust-runtime/$release/x86_64-unknown-linux-musl"
python3 scripts/enrich-rust-runtime.py prepare \
  --evidence .sbom-tools/psonoci-unenriched.runtime.json \
  --catalog "$catalog"

python3 scripts/enrich-rust-runtime.py enrich \
  --evidence .sbom-tools/psonoci-unenriched.runtime.json \
  --catalog "$catalog" \
  --sysroot "$(rustc --print sysroot)" \
  --output .sbom-tools/psonoci-enriched.runtime.json
```

Pass the selected sidecar with `--runtime-evidence` to the SBOM generator. Use
the same binary, archive, and Syft output for both documents. The adapter merges
shared application/sysroot package identities and retains their dependency
relationships and both sets of attribution evidence. The SBOM records the
runtime enricher's version and the verified source-lock and package checksums.

The scope is registry packages observed in supplied sysroot linker archives.
Internal Rust crates, compiler builtins, and native unwind code retain their
distribution identities. Archive input evidence does not establish retention of
every function or exploitability of a package advisory. Completeness remains
`incomplete`.

Registry edges come from the exact source lockfile and are restricted to observed
registry inputs; they do not prove feature-specific activation. Internal std
facades remain source declarations instead of backedges into the aggregate std
component. Unknown runtime subgraphs have no explicit empty dependency record;
partial graphs and their component scope remain marked incomplete.

Scanner results also depend on identifier support. Grype recognizes the Cargo
PURLs; generic native package PURLs alone may lack a supported matching identity.
The adapter emits reviewed upstream CPE mappings for musl and OpenSSL. It does
not guess CPEs for Rust/GCC distributions or build-host DLLs. CI runs isolated
positive controls for Cargo, musl and OpenSSL matching, plus a negative control.
Controls use intentionally old versions and are never added to release SBOMs.
An advisory match is a triage candidate, not proof of vulnerability reachability.

## Dependencies

Linux builds use a local Cargo override of `openssl-src` to consume the pinned
official OpenSSL 3.5.9 LTS source with the existing OpenSSL 3.x Rust bindings.
Initialize its direct source submodule with
`git submodule update --init --depth 1 vendor/openssl-src/openssl` before building.
The build helper checks the clean release commit, source version, and unchanged
upstream build adapter. The native SBOM identity includes the captured source
provenance and exact upstream Git commit. See
`vendor/openssl-src/README.psonoci.md` for maintenance instructions.

### RUSTSEC-2026-0620 and stable Rust

`cargo audit` reports [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html)
for `curve25519-dalek` 4.1.3. The affected AVX-512 backend in
[version 4.1.3](https://docs.rs/curve25519-dalek/4.1.3/curve25519_dalek/#simd-backend)
only compiles on nightly Rust. The stable toolchain pinned in `rust-toolchain.toml`
excludes that code even on CPUs that support AVX-512. The upstream fix starts
at 5.1.0, but `crypto_box` 0.9.1 requires the 4.x series. Recheck this assessment
when changing the toolchain or either dependency.

### AWS-LC provenance

The adapter follows the target's runtime graph and the captured linker inputs.
The x86_64 and AArch64 Linux and macOS builds and Windows MSVC use AWS-LC.
The ARMv7 and Windows GNU builds use ring. A lockfile entry alone never adds
AWS-LC to the inventory.

The release helper sets `AWS_LC_SYS_USE_SYSTEM=0` and `AWS_LC_SYS_STATIC=1`.
The helper passes both into the Linux container. The recorder checks the values,
including target-specific overrides, and requires `AWS_LC_SYS_SYSTEM_DIR` to
be absent for AWS-LC builds. The collector records the SHA-512 of the linked
`aws-lc-sys` Rust archive and reads the native version string from that input.

At generation time the adapter checks the cached crates.io archive against
`Cargo.lock` and compares its manifest, version header and native license file
with their unpacked copies. It reads `AWSLC_VERSION_NUMBER_STRING` from
`aws-lc/include/openssl/base.h`, the source commit from
`package.metadata.aws-lc-sys.commit-hash` and the SPDX expression declared by
the distributing crate. The source and linked versions must agree. For example,
`aws-lc-sys 0.48.0` supplies `pkg:generic/aws-lc@5.16.0`. The native component
includes the registry, header and license SHA-256 digests in
`psonoci:runtime:source`. The release verifier checks the component and its
dependency edge against the embedded evidence offline.

When upgrading, retain the locked registry archive in Cargo's cache and
rebuild the executable and sidecar together. Review changes to the upstream
license, header and build options. The native AWS-LC component uses a generic
PURL. This adapter does not assign it a CPE.

### Tools

`sbom/tool-versions.env` pins the SBOM tool versions. Generation requires:

- the repository's pinned Rust toolchain and Cargo;
- `cargo-auditable` 0.7.8 at build time;
- Syft 1.50.0 at generation time; and
- Python 3.11 or newer for the psonoci adapter (GitHub uses 3.12; GitLab
  bootstraps a declared compatible interpreter on macOS and Windows).

Syft's generated tool metadata must identify the pinned version. The helper
checks cargo-auditable's Cargo installation record and records the result in
link evidence; `cargo auditable --version` forwards to Cargo and cannot verify
the plugin version. These are build checks, not executable-signature attestations.

The Python script uses only the standard library and needs no package
installation or virtual environment. If it gains third-party dependencies,
add `pyproject.toml` and `uv.lock` in the same change and run it with `uv run`.

Linux release builds need an x86_64 GNU/Linux host with Git, rustup, a host
C compiler and a Docker client connected to a Linux amd64 daemon. The daemon
can be remote, as in GitLab CI. Native builds can run without Docker. The
schema validation example below uses Docker on the local host.

## Generate locally

Run the following commands at the repository root. Install the pinned Syft
from an official Anchore package or release archive. Check that `syft version`
matches `SYFT_VERSION` in [the tool pins](sbom/tool-versions.env).

### Linux release builds

```sh
git submodule update --init --depth 1 vendor/openssl-src/openssl
. sbom/tool-versions.env
rustup target add x86_64-unknown-linux-musl
cargo install --locked --target x86_64-unknown-linux-musl \
  --root "$PWD/.sbom-tools/linux-tools" cargo-auditable --version "$CARGO_AUDITABLE_VERSION"
export PATH="$PWD/.sbom-tools/linux-tools/bin:$PATH"

target=x86_64-unknown-linux-musl
python3 scripts/build-with-runtime-evidence.py --target "$target" --cross
```

Substitute any of the four Linux targets in [Cross.toml](Cross.toml). The
static plugin and link recorder run even in the older ARMv7 GNU image.
The helper installs the required Rust target with rustup. It reads the image
digest from the target entry, checks the daemon's image identity and platform,
and verifies the target compiler and linker before compiling the application.
The helper uses Docker directly. The [local build instructions](README.md#linux-builds-with-cross)
cover the separate Cross CLI.

GitLab CI and GitHub Actions run this same command. GitLab uses its own
Docker-in-Docker service and can build and release independently of GitHub
Actions. A configured Docker context or `DOCKER_HOST` selects the daemon.

1. The client verifies the pinned OpenSSL checkout and runs `cargo vendor --locked`.
   It stages the build manifests and configuration, tracked Rust sources,
   OpenSSL adapter and submodule files, locked dependencies, pinned Rust
   tools and host and target libraries, audit plugin and static link recorder.
   The host Cargo home, Git metadata and CI credentials stay on the client.
2. The helper creates a container from the pinned image and transfers the
   staged files with `docker cp`. There are no bind mounts or image build
   steps. Inside the container, `cargo auditable rustc` builds offline with
   networking disabled. Only the final application link uses the recorder.
3. The build checks the embedded `.dep-v0` section and runs `psonoci --version`
   under QEMU for ARM or directly on x86_64. The client checks the container
   exit status, copies out the binary, link capture and Cargo timings, then
   removes the container even if the build or transfer fails. It verifies
   linkage and enriches the evidence against the host Rust distribution.

### Native builds

For native Windows and macOS release jobs, install the pinned plugin for the
host and omit `--cross`. This example builds for Apple Silicon.

```sh
. sbom/tool-versions.env
cargo install --locked cargo-auditable --version "$CARGO_AUDITABLE_VERSION"
python3 scripts/build-with-runtime-evidence.py --target aarch64-apple-darwin
```

A native Linux development build can use `--target x86_64-unknown-linux-gnu`
after initializing the OpenSSL submodule.

### Archive and generate the SBOM

The helper writes `psonoci.runtime.json` beside the executable after validation
and enrichment. It directs the linker to save raw inputs and traces under
`target/<target>/release/runtime-capture/`. The collector matches linked Rust
archives against Cargo's `compiler-artifact` messages in `cargo.jsonl` there.
This keeps evidence generation independent of Cargo's intermediate directory
layout, which changed in Cargo 1.100.

On Windows, Cargo can pass long compiler commands through an argument file.
Earlier versions of `cargo-auditable` could then [omit the dependency graph
without warning](https://github.com/rust-secure-code/cargo-auditable/issues/276).
The Windows build checks for the `.dep-v0` section in the final executable.
Syft and the SBOM adapter verify its contents against Cargo during generation.

Generate the SBOM from the exact binary and its sidecar.
Use `--runtime-evidence` to supply a different path
to that sidecar. For the four Linux release targets, the generator requires
`builderImage` to match the target's full image reference in [Cross.toml](Cross.toml).
Verifying an existing SBOM does not depend on the current image pins.

GitLab transports the sidecar with the build artifacts. The public release
still has four files per target because the SBOM embeds the runtime evidence.
Cargo timing reports in `target/cargo-timings/` include the `openssl-sys`
build script that compiles vendored OpenSSL. GitHub retains the reports in
release diagnostics. Both providers test the x86_64 musl binary against a
local HTTPS API, covering TLS 1.2 and 1.3, both backends, certificate and
hostname checks, trust stores and invalid Linux CA paths.

Create the release archive from that exact binary:

```sh
tar -czf psonoci-v0.7.0-x86_64-unknown-linux-musl.tar.gz \
  -C target/x86_64-unknown-linux-musl/release psonoci
```

Then run the wrapper:

```sh
scripts/generate-sbom.sh \
  x86_64-unknown-linux-musl \
  target/x86_64-unknown-linux-musl/release/psonoci \
  psonoci-v0.7.0-x86_64-unknown-linux-musl.tar.gz \
  psonoci-v0.7.0-x86_64-unknown-linux-musl.cdx.json \
  --commit "$(git rev-parse HEAD)" \
  --release-version v0.7.0
```

The wrapper creates a temporary Syft scan and passes it to the Python script
with the pinned cargo-auditable version. It uses `SOURCE_DATE_EPOCH` for the
SBOM timestamp. If that variable is unset, it uses the latest source commit's
timestamp. The commit, target, release version, binary hash, archive hash,
timestamp, and digest of the complete runtime evidence determine the UUIDv5
serial number. Identical inputs including captured evidence reproduce the
document. A new capture records wall-clock time, absolute input paths and build
host details; identical binaries across builds need not produce identical SBOM
bytes or serials. A serial change alone does not establish a dependency change.

You can also run Syft and the Python script separately:

```sh
. sbom/tool-versions.env
syft target/x86_64-unknown-linux-musl/release/psonoci \
  -o cyclonedx-json@1.6=raw-syft.cdx.json

python3 scripts/sbom.py generate \
  --target x86_64-unknown-linux-musl \
  --binary target/x86_64-unknown-linux-musl/release/psonoci \
  --artifact psonoci-v0.7.0-x86_64-unknown-linux-musl.tar.gz \
  --syft-input raw-syft.cdx.json \
  --commit "$(git rev-parse HEAD)" \
  --cargo-auditable-version "$CARGO_AUDITABLE_VERSION" \
  --release-version v0.7.0 \
  --output psonoci-v0.7.0-x86_64-unknown-linux-musl.cdx.json
```

Generation stops if required data is missing, the tag and Cargo versions
disagree, or the archive contains a different binary. It also stops if Syft
misses a runtime package or dependency relationship reported by Cargo.
`sbom/overrides.json` supplies metadata that upstream packages lack. Review
these overrides when `Cargo.lock` changes.

## Updating the Linux images

[Cross.toml](Cross.toml) is the only place to change a Linux builder pin.
The three musl digests were selected from `edge` with GCC 14.4.0. The ARMv7
GNU digest was selected from `0.2.5` with GCC 5.4.0 to retain the glibc 2.23
sysroot. The Cross CLI version in `sbom/tool-versions.env` does not select
an image. Review changes to the GNU baseline explicitly.

Inspect the candidate with Docker Buildx. Check for a `linux/amd64` builder
and use the top-level `Digest` from the registry. The image name always uses
the Rust target, even when the image's compiler uses a shorter target name.

```sh
target=aarch64-unknown-linux-musl
repository="ghcr.io/cross-rs/$target"
docker buildx imagetools inspect "$repository:edge"
# Replace the placeholder with the complete sha256 digest from the output.
candidate="$repository@sha256:<64 lowercase hex digits>"
python3 scripts/cross_toolchain.py --target "$target" --image "$candidate"
```

The diagnostic checks the crates.io archive against `Cargo.lock` and reads
`memcmp_invalid_stripped_check.c` from `aws-lc-sys` with its original attribution.
That crate skips this execution check during cross-compilation. The release
helper runs it for every Linux target, including ARMv7 with ring. It checks
the compiler and linker target triples, then compiles and executes the probe
at both `-O2` and `-O3` using QEMU for ARM. Each run must exit successfully
and report a nonzero comparison result. The previous GCC 9.2.0 musl
builders reproduced [GCC bug 95189](https://gcc.gnu.org/bugzilla/show_bug.cgi?id=95189)
at both levels.

After reviewing the candidate, replace that target's `image` value with the
tested `ghcr.io/cross-rs/<target>@sha256:…` reference. Keep the upstream
image unmodified. Run the diagnostic again without `--image`, then build and
verify the archive and SBOM as described above. Check the recorded digest,
OpenSSL and AWS-LC or ring identities, and ELF imports. The musl targets must
be static. ARMv7 GNU must run with the hard-float loader and glibc 2.23.
For changes to the shared helper, exercise all four Linux targets on a
GitLab branch and a GitHub pull request. Neither needs a release tag.
Reverting the digest in Git restores the previous toolchain.

## Unresolved runtime providers

Automatic identification is deliberately limited. An unrecognized native input
stops the build and produces `runtime-capture/unresolved-inputs.json`, listing
the original paths and SHA-512 hashes. Cross-built Windows binaries cannot use
native Windows DLL version discovery on a Linux build host. Their missing
runtime identities must be supplied using reviewed provider metadata, or the
build must run on a native Windows runner.

After verifying an input against its actual provider's source/build manifest,
add its exact hash to `sbom/runtime-providers.json`:

```json
{
  "format": 1,
  "bySha512": {
    "<128 lowercase hexadecimal characters>": {
      "name": "Actual provider component",
      "version": "1.2.3",
      "creator": "https://provider.example/",
      "license": "MIT",
      "source": "https://provider.example/releases/1.2.3",
      "method": "Verified provider build manifest and matching library checksum",
      "delivery": "bundled",
      "imports": []
    }
  }
}
```

Use `external` delivery with the exact executable import names when the provider
supplies an external runtime. First external components need identity metadata;
they are not falsely classified as non-executable delivered files. External
component licences may be omitted, while bundled runtimes require them.
Overrides do not match mutable paths, wildcard versions, or target names: an
input change requires a newly reviewed hash. Do not copy a version from an
unrelated host package or silently accept `unknown`.

## Validate and verify

Check the required SBOM fields:

```sh
python3 scripts/sbom.py validate \
  --input psonoci-v0.7.0-x86_64-unknown-linux-musl.cdx.json
```

Check that the archive and its executable match the hashes in the SBOM:

```sh
python3 scripts/sbom.py verify-release \
  --input psonoci-v0.7.0-x86_64-unknown-linux-musl.cdx.json \
  --artifact psonoci-v0.7.0-x86_64-unknown-linux-musl.tar.gz
```

Run the tests:

```sh
python3 -m unittest discover -s tests -p 'test_sbom*.py' -v
python3 scripts/test-sbom-linker.py
# Requires the pinned Grype and a current database. Add --offline to reuse one.
python3 scripts/test-sbom-scanner.py
```

Run the official schema check used by CI:

```sh
docker run --rm -v "$PWD:/work" \
  cyclonedx/cyclonedx-cli:0.33.1@sha256:252c2e26f468c25fea1e63ecde1bc3198ad6e9dbb57f5ed3236bddcb2281b3a7 \
  validate \
  --input-file /work/psonoci-v0.7.0-x86_64-unknown-linux-musl.cdx.json \
  --input-version v1_6 --fail-on-errors
```

Verify the detached signature with the psonoci release public key:

```sh
gpg --verify psonoci-v0.7.0-x86_64-unknown-linux-musl.cdx.json.sig \
  psonoci-v0.7.0-x86_64-unknown-linux-musl.cdx.json
```

For a secondary GitHub release, use its `.asc` signature instead, and verify
archive and SBOM provenance separately:

```sh
gh attestation verify psonoci-v0.7.0-x86_64-unknown-linux-musl.tar.gz --repo meldron/psonoci
gh attestation verify psonoci-v0.7.0-x86_64-unknown-linux-musl.cdx.json --repo meldron/psonoci
```

GitHub downloads the pinned Syft release through Anchore's action. GitLab
downloads the Linux archive and checks its official SHA-256. Both pipelines
require the complete asset set, valid signatures, matching hashes, the
repository's required SBOM fields, and a valid CycloneDX 1.6 document before
publication.

The SBOM excludes vulnerability findings. BSI TR-03183-2 calls for separate
vulnerability information, for example through VEX or CSAF.

## GitLab validation-only releases

The protected tags `gitlab-release-test-tag` and `gitlab-release-test-tag2`
build all eight GitLab targets, package and sign their archives and
SBOMs, and run the schema, signature, inventory, and static-binary TLS checks.
They do not upload to download storage or create GitLab Release entries.
Validation SBOMs omit download-server URLs because those files are not published.

Validation artifacts, including raw build outputs, are restricted to Maintainers
and Owners through GitLab's artifact download controls. Downstream CI jobs can
still fetch the artifacts through GitLab's job-token mechanisms. They expire
after one week, subject to the project's existing keep-latest setting, which can
retain the latest pipeline's artifacts longer. Cargo timing reports are retained
with the build artifacts. Production artifact access remains unchanged.

Before running a validation tag, edit the existing `GOOGLE_APPLICATION_CREDENTIALS`
variable in GitLab **Settings > CI/CD > Variables**. Change its environment scope
from `*` to `release-production`, preserving its value and protected status.
The two production upload jobs declare that environment; validation jobs do not.
A preflight job blocks validation if it receives the upload credential, lacks
the existing signing configuration, or cannot sign and verify a disposable message
with the repository's release key. Authentication and upload scripts also refuse
test tags before doing any external work.

Coordinate the setting change with the updated pipeline configuration: old
pipeline configurations without the environment declaration cannot obtain the
upload credential after its scope changes. Retrying an old job does not adopt
the new YAML. Use the updated configuration for subsequent production releases.

To recheck schemas after a validator change, run a pipeline on a branch with
`SBOM_SCHEMA_SOURCE_JOB_ID` set to the numeric ID of an existing successful
`collect-artifacts` job in this project. This selects only
`recheck-release-sbom-schemas`, downloads that job's SBOMs with the current CI job
token, and runs the same schema script and pinned validator as release pipelines.
The initiating user needs access to the source artifacts. A Maintainer-only
SHA-256 manifest identifies the exact documents checked; this does not rebuild
or re-sign binaries, or repeat the other release checks. Release tags always
run the complete pipeline, even if this variable is supplied.

## Prerelease downloads

Prereleases use the same SBOM, signature, schema and archive validation as stable
releases. GitLab prerelease release links point to the project's Generic Package
Registry instead of `get.psono.com`; the SBOM distribution URL points to that same
archive. The `.sig` verification commands above apply. GitHub prereleases retain
`.asc` signatures and build attestations. Both platforms build the same tagged
commit, but archives and signatures are produced independently.
