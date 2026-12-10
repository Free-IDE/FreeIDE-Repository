# Native package acceptance plan

All targets are candidates. Adding a CI image does not enable installer policy or establish support. Docker is unavailable on the implementation host, so the native matrix has not been run locally. Review actual workflow results before changing any support gate.

## Automated candidate matrix

The `Native package acceptance candidates` workflow runs independent disposable x86_64 Docker containers using official `ubuntu:24.04`, `debian:13`, and `fedora:43` images on an Ubuntu runner. Image tags are moving distro tags; each job saves the resolved image ID/digest and OS release with its diagnostics. No production signing environment, private keys, deployment action, third-party repository or schedule is involved.

The fixed input is upstream `Free-IDE/FreeIDE` stable `v0.1.0`. Downloading verifies stable/non-draft Release identity and SHA256SUMS; acceptance additionally requires the committed DEB/RPM SHA256 pins. These pins preserve reviewed bytes, not independent upstream authenticity. Assets are mounted read-only, and each container verifies hashes again.

Every command has a timeout and a separate captured log. A failure keeps the step name/exit code and uploads diagnostics. Matrix failures do not cancel other candidates. Steps:

1. Install testing utilities from distribution repositories only.
2. Check actual native dependency resolution (`apt-get --simulate`, DNF download-only transaction).
3. Install the real package with APT/DNF and distribution security defaults. No GPG bypass flags are used. A local upstream RPM asset is not a signed software-source test; if the distribution rejects it, record the failure instead of weakening policy.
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

Use `debian:13`/`debian13` or `fedora:43`/`fedora43` for the other cases. Record complete logs and image digest.

## Additional acceptance gates still unrun

- A real previous-to-next release upgrade with user configuration preservation and rollback testing. Reinstalling v0.1.0 is not an upgrade test.
- Interactive desktop tests for rendering, editing, resource loading and graceful exit.
- Clean native APT/DNF transport through a temporary **test-only** signed repository. Existing local integration verifies signatures and metadata with real tools but does not invoke native client transport. A future container test should generate/export a temporary test trust anchor, build a copied repository, mount/serve it only to disposable clients, configure `Signed-By` (APT) or both `gpgcheck=1` and `repo_gpgcheck=1` (DNF), and assert valid install plus wrong-key, expired metadata and corrupt package/index rejection. Never reuse test anchors in production or disable checks to force success.
- Installer end-to-end behavior on a real target OS, interrupted transactions and installer cleanup/uninstall policy.
- Native architecture builds beyond x86_64 and RPM distro-specific packaging/dependencies. Passing one distribution does not imply compatibility with another.

Only observed passing results plus the required remaining gates can justify an explicit reviewed support-policy change. Current production keys and enablement remain absent.
