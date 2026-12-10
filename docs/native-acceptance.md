# Native package acceptance plan

All targets are candidates. Adding a CI image does not enable installer policy or establish support. Docker is unavailable on the implementation host, so the native matrix has not been run locally. Review actual workflow results before changing any support gate.

## Automated candidate matrix

The `Native package acceptance candidates` workflow runs independent disposable x86_64 Docker containers using official `ubuntu:24.04`, `debian:13`, and `fedora:43` images on an Ubuntu runner. Image tags are moving distro tags; each job saves the resolved image ID/digest and OS release with its diagnostics. No production signing environment, production private keys, deployment action, third-party dependency repository or schedule is involved. Fedora alone receives Docker `SETFCAP`: its official `gstreamer1` dependency installs file capabilities on `gst-ptp`, which fails with an otherwise capability-dropped container.

The fixed input is upstream `Free-IDE/FreeIDE` stable `v0.1.0`. Downloading verifies stable/non-draft Release identity and SHA256SUMS; acceptance additionally requires the committed DEB/RPM SHA256 pins. These pins preserve reviewed bytes, not independent upstream authenticity. Assets are mounted read-only, and each container verifies hashes again. For Fedora, the Ubuntu runner verifies those pins before generating a one-day, ephemeral **TEST ONLY** RSA signing key in an isolated keyring. The existing RPM builder signs a separate RPM copy and all repository metadata under a separate TEST site; it verifies the resulting RPM signature and checks original pins again. The private key is destroyed when preparation ends; only the public key, signed copy, metadata and TEST fingerprint survive. This proves the test trust chain, not an upstream publisher signature or production trust.

Every command has a timeout and a separate captured log. A failure keeps the step name/exit code, prints case-insensitive `error|failed|denied` matches with context from the complete failed-step log before its last 100 lines, and uploads diagnostics. Matrix failures do not cancel other candidates. Steps:

1. Install testing utilities from distribution repositories only.
2. Check actual native dependency resolution (`apt-get --simulate`, DNF download-only transaction).
3. Install the real package with APT/DNF. Ubuntu/Debian use the pinned local upstream DEB unchanged. Fedora imports only the ephemeral TEST public key and installs `freeide-0.1.0-1.x86_64` by package identity from `file:///testsite/rpm/x86_64/`, with `gpgcheck=1` and `repo_gpgcheck=1` explicitly required. Its TEST repository is disabled by default and enabled only in acceptance commands; an explicit allowlist permits only official Fedora `fedora`/`updates` dependency repositories plus this TEST source. Fedora disables weak dependencies because optional desktop/system services are unnecessary in the disposable smoke environment. No GPG bypass flags are used.
4. Confirm package version `0.1.0-1`; inspect dynamic linking for missing shared libraries.
5. Run the absolute installed path `/usr/lib/freeide/bin/FreeIDE --version` as an unprivileged test user. Require exit 0 and exact `FreeIDE 0.1.0` output.
6. Run the same binary under Xvfb and a D-Bus session as that user. Require the process to remain alive for eight seconds, then terminate the test process group. This detects immediate loader/startup failure; it does not prove window visibility, rendering correctness, editing or application responsiveness.
7. Remove/purge through the native package manager; require the package and installed executable to be absent. Test-user runtime data is discarded with the container. This is package-manager removal, not an installer-provided uninstaller.

No official openSUSE image or extra distro is added in this first bounded matrix. Fedora provides the initial real RPM dependency/install trial. Existing Ubuntu-only candidate policy remains disabled.

## Local reproduction on a disposable Docker-capable x86_64 host

Review the scripts first. The container acceptance script refuses to run without both a Docker marker and an explicit test flag. Never set that flag on an ordinary host.

```sh
python3 scripts/prepare_acceptance.py --output /tmp/freeide-acceptance-downloads
mkdir -p /tmp/freeide-native-results
docker run --rm --platform linux/amd64 \
  -e FREEIDE_ACCEPTANCE_CONTAINER=1 \
  -v "$PWD:/src:ro" \
  -v /tmp/freeide-acceptance-downloads/0.1.0:/assets:ro \
  -v /tmp/freeide-native-results:/results \
  ubuntu:24.04 bash /src/scripts/native_acceptance.sh ubuntu24.04
```

Use `debian:13`/`debian13` for Debian. Fedora additionally requires runner tools `gnupg`, `rpm` (including `rpmsign`) and `createrepo-c`, then a separate TEST repository:

```sh
python3 scripts/prepare_acceptance_rpm.py \
  --input /tmp/freeide-acceptance-downloads/0.1.0 \
  --output /tmp/freeide-native-testsite
docker run --rm --platform linux/amd64 --cap-add=SETFCAP \
  -e FREEIDE_ACCEPTANCE_CONTAINER=1 \
  -v "$PWD:/src:ro" \
  -v /tmp/freeide-acceptance-downloads/0.1.0:/assets:ro \
  -v /tmp/freeide-native-testsite:/testsite:ro \
  -v /tmp/freeide-native-results:/results \
  fedora:43 bash /src/scripts/native_acceptance.sh fedora43
```

The output directory must be new and separate from pinned inputs. Never publish this site or import its TEST key into a host. Record complete logs and image digest.

## Additional acceptance gates still unrun

- A real previous-to-next release upgrade with user configuration preservation and rollback testing. Reinstalling v0.1.0 is not an upgrade test.
- Interactive desktop tests for rendering, editing, resource loading and graceful exit.
- Native APT transport through a temporary **test-only** signed repository, and native-client wrong-key, expired metadata and corrupt package/index rejection. Fedora now exercises DNF transport through the temporary signed source with both checks required; actual workflow results remain necessary. Existing local integration verifies signatures and metadata with real tools. Never reuse test anchors in production or disable checks to force success.
- Installer end-to-end behavior on a real target OS, interrupted transactions and installer cleanup/uninstall policy.
- Native architecture builds beyond x86_64 and RPM distro-specific packaging/dependencies. Passing one distribution does not imply compatibility with another.

Only observed passing results plus the required remaining gates can justify an explicit reviewed support-policy change. Current production keys and enablement remain absent.

## Remote evidence — 2026-12-10

Run [48473522178](https://github.com/Free-IDE/FreeIDE-Repository/actions/runs/48473522178) passed actual v0.1.0 package dependency resolution, install, exact CLI version, unprivileged Xvfb process observation and removal on Ubuntu 24.04 and Debian 13 amd64. This is container process startup evidence, not desktop visual correctness or upgrade coverage.

The Fedora signed-TEST-repository run [48474780611](https://github.com/Free-IDE/FreeIDE-Repository/actions/runs/48474780611) passed test-key RPM signature verification, DNF metadata/package checks, install, loader scan and CLI. GUI startup failed because `libGLESv2.so.2` is dynamically opened but absent from the v0.1.0 declared runtime dependencies. The newer run [48475619749](https://github.com/Free-IDE/FreeIDE-Repository/actions/runs/48475619749) repeats Ubuntu/Debian success and Fedora rejection. Fedora remains unsupported; see [FreeIDE PR #13](https://github.com/Free-IDE/FreeIDE/pull/13) for the correction for future packages. Published v0.1.0 assets are not replaced.

The earlier Fedora container unpack failure for official GStreamer's `gst-ptp` was a test harness capability issue; the Fedora-only `SETFCAP` addition fixed that stage. No production trust/key policy was enabled by these tests.
