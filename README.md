# FreeIDE-Repository

Standalone test-environment implementation for `Free-IDE/FreeIDE-Repository`. This repository owns the signed Linux repository pipeline and reviewed installer policy. It does not build FreeIDE, host the plugin catalog, or replace the organization website.

**Production installation and publishing are disabled.** No production public key/fingerprint is configured. `install.sh` prints “unavailable”, exits with status 1, and performs no writes or network requests. Ubuntu 24.04 amd64 is the sole candidate in policy and remains `enabled: false`; no distribution is currently claimed supported.

For the next production step, use the [offline key handoff guide](docs/production-handoff.md) and read-only `scripts/commissioning_readiness.py` check. Do not transmit private keys or passwords in chat.

See the [cross-repository status and remaining commissioning work](docs/status-2026-12-10.md) for actual CI evidence, published entry points, and unsupported paths.

## Implemented

- Hardened package builder ported from the main project's migration checkout: stable SemVer, exact package identity/architecture/version, nonempty expected application/resource payloads, path/link/device validation, duplicate/conflicting package rejection, copied RPM signing, original downloads unchanged.
- APT `InRelease` and `Release.gpg`, seven-day `Valid-Until`, `Acquire-By-Hash: yes`, immutable SHA256 aliases for plain/compressed package indexes. Gzip has fixed mtime. Repository output/signatures are time-dependent; byte-for-byte reproducibility is not claimed.
- RPM package signatures and detached `repomd.xml.asc`; SHA256 repository metadata. An independent verifier uses an isolated public keyring with `gpgv` and a temporary RPM database with `rpm --checksig`, verifies expiry, by-hash aliases, index hashes and DEB hashes.
- Strict stable Release selection and SHA256SUMS verification from the fixed upstream `Free-IDE/FreeIDE`. Checksums detect changed bytes; the upstream checksum manifest is not an independent publisher authentication mechanism.
- Fail-closed installer generator: production requires committed, unchanged key and policy files, pinned full primary fingerprint, usable signing key and an enabled tested support policy. No CLI switch enables test mode. Python tests explicitly generate isolated test-only installers with a temporary key.
- Enabled installer template checks root, tools, exact OS/version/architecture, HTTPS/key checksum/fingerprint/expiry/signing capability, and source/key conflicts before installing configuration. Uses APT deb822 `Signed-By`; never `apt-key`, `trusted=yes` or TLS bypass. Matching configuration is idempotent. APT update failure leaves verified configuration for diagnosis.
- CI runs unit tests, isolated installer mocks and real temporary-key DEB/RPM signature integration. A separate candidate matrix tests checksum-pinned v0.1.0 native installation, exact CLI version, bounded Xvfb startup and removal in official Ubuntu 24.04, Debian 13 and Fedora 43 containers; results are required before support can be enabled. See the [native acceptance plan](docs/native-acceptance.md). Production publishing is manual `workflow_dispatch` only, main-only, guarded by committed trust preflight, a protected `repository-signing` environment, independent verification and a fresh Pages artifact. Failure before artifact deployment preserves the old Pages deployment. There are no schedules.

## Run locally

Use Python 3.12+ and Ubuntu packaging tools:

```sh
sudo apt-get install python3 gnupg dpkg-dev apt-utils rpm createrepo-c
python3 -m unittest discover -s tests -v
bash -n install.sh scripts/install.sh.in
```

Integration creates one-day RSA2048 **test-only** keys and tiny inert packages in temporary directories. Fixture payload bytes are text, never launched or installed. The RPM fixture targets x86_64 without cross-compiling executable code. No production Secrets, remote changes or deployment are needed. Missing integration tools fail the test suite rather than silently skipping it.

Production preflight is intentionally expected to fail:

```sh
python3 scripts/production_preflight.py
python3 scripts/generate_installer.py --output /tmp/freeide-install.sh
```

The generator writes a safe unavailable stub and exits nonzero if trust configuration is absent. Do not publish an installation command until production gates are satisfied.

## Scope

- `scripts/`: fetch, validate, build, verify, trust policy, installer generation and protected production entrypoint.
- `policy/`: reviewed trust anchor/support gates; both disabled initially.
- `keys/`: public keys only; production key absent.
- `tests/`: inherited validation regressions, isolated shell harness and actual signature integration.
- `.github/workflows/`: validation and manually dispatched production publishing; no cron.
- `docs/signing-plan.md`: owner-controlled production commissioning and rotation plan.

## Tests still required before support is enabled

Native CI now covers actual v0.1.0 install/startup/removal on Ubuntu 24.04 and Debian 13, signed TEST APT fixture lifecycle and rejection paths, and the reviewed GLES-corrected Fedora 43 candidate. These are bounded process/client tests, not complete desktop correctness or a real application version-to-version upgrade. openSUSE, enterprise RPM distributions, ARM64 Linux, production key/subkey compatibility, production protected-environment API access and production Pages signing remain unverified. No production installation is enabled by these candidate results.

Seven-day APT validity requires a documented owner-operated refresh before expiry. No automatic refresh has been authorized or scheduled. By-hash aliases cover the generated artifact; cross-publication retention of previous hashes is not implemented, so delayed clients may need to retry an update after a site replacement. Establish retention and refresh procedures before production enablement.

## Local verification results

All 40 local tests passed with real temporary-key signature integration and reviewed-candidate provenance/ZIP checks. Shell syntax checks and Python compilation passed. Actual GnuPG tests confirm the production guard rejects an available primary secret and accepts an exported signing-subkey-only keyring. Checksum-verified upstream v0.1.0 DEB/RPM copies also passed the hardened builder and independent signature verifier using a fresh temporary test key. Original asset hashes remained unchanged. No application packages were installed and no production signing or deployment was performed.

## Native client evidence

Ubuntu 24.04 and Debian 13 amd64 passed the real v0.1.0 install/CLI/Xvfb-process/remove matrix. Published v0.1.0 Fedora fails GUI startup without dynamically loaded GLES; the separately pinned PR13 candidate passed signed TEST-source install, CLI, Xvfb startup and removal in [run 48477876859](https://github.com/Free-IDE/FreeIDE-Repository/actions/runs/48477876859). That candidate is not a replacement Release or a production package. See [native acceptance](docs/native-acceptance.md) and [APT client tests](docs/apt-client.md). TEST APT fixture install/upgrade/remove and five authenticated-client rejection paths passed [run 48475619788](https://github.com/Free-IDE/FreeIDE-Repository/actions/runs/48475619788). These test keys are never production trust anchors. Production installation remains disabled pending owner-managed signing materials and commissioning.
