# Reviewed PR13 Fedora candidate

The `Reviewed PR13 Fedora candidate` workflow is a disposable acceptance test for
the reviewed Linux GLES dependency fix. It runs manually or on pushes touching
its candidate test inputs. It has no schedule and grants only `contents: read`
and `actions: read`; it creates no upstream Release, tag, commit or deployment.
The existing Ubuntu/Debian/native stable acceptance matrix is unchanged.

The only allowed input is `Free-IDE/FreeIDE` run `48475189741` (`CI`, successful
`pull_request`) at reviewed head `12ef698c9c727da66ed957af2124007687cc0cd2`, from
PR13, subsequently merged as `d6bcd99`. The pinned artifact is
`16368460288`, named `FreeIDE-linux-x86_64`, with ZIP size `22039794` and SHA256
`b6ffad2147b60f6d5e2eba8b0e47667dc26c382b952f3dcfc7319289a7b052de`.
This explicit reviewed allowlist does not confer trust on arbitrary PR artifacts.
Expired or changed artifacts cause a failure; the test has no fallback input.

`prepare_candidate.py` requires `GH_TOKEN`, uses GET requests to fixed GitHub API
paths, verifies run and artifact metadata, and downloads the redirected HTTPS
blob without forwarding API credentials. Redirects from the blob are rejected.
The ZIP streams to temporary disk with a 32 MiB cap and must match the fixed
size and digest. Every member is inspected for unsafe paths, duplicates,
encryption, special files and bounded expanded sizes; only the two exact root
packages are streamed out, never the AppImage or the bulk ZIP contents:

- `FreeIDE-0.1.0-linux-amd64.deb`
- `FreeIDE-0.1.0-linux-x86_64.rpm`

The fresh output directory contains these nonempty packages, `SHA256SUMS`, and
`candidate-policy.json` recording their hashes and fixed reviewed provenance.
The policy is for candidate tests only and never updates committed production
or stable acceptance policy. Preparation uses a separate temporary workspace;
failed metadata/download/inspection cannot publish a complete output directory.

The workflow passes this explicit policy to `prepare_acceptance_rpm.py`, which
verifies original package hashes before generating an ephemeral TEST key. Only
a derived RPM copy is signed and exposed through the temporary file repository.
The Fedora 43 container mounts both the assets and policy read-only and opts in
with `FREEIDE_REVIEWED_CANDIDATE=1`. Only this marked disposable Fedora test may
use `/candidate-policy.json`. Normal acceptance uses the committed stable pins;
production code does not read this candidate environment variable or policy.
`prepare_acceptance.py --policy` is supported only with `--verify-existing`.

Fedora uses the same native installer capability scope, including `SETFCAP` for
official Fedora packages. Official dependency sources remain signature-checked;
the TEST repository keeps `gpgcheck=1` and `repo_gpgcheck=1`. Acceptance checks
resolution, installation, the loader's complete dependency set, exact `0.1.0`
CLI output, bounded unprivileged Xvfb startup, and native removal. The diagnostic
artifact includes the reviewed policy, TEST public fingerprint, image metadata
and per-step logs. A passing run establishes candidate acceptance only; it does
not promote these packages into a production repository.

Run the offline validation without network or signing tools:

```sh
python3 -m unittest discover -s tests -p test_candidate.py -v
bash -n scripts/native_acceptance.sh
```

The actual Fedora result is recorded by [run 48477876859](https://github.com/Free-IDE/FreeIDE-Repository/actions/runs/48477876859): source/payload verification, signed TEST DNF install, exact CLI, unprivileged Xvfb process observation and removal all passed. The correction resolves the missing GLES dependency for this candidate. This is not a complete rendering test or a production release/support enablement. Local offline ZIP fixtures alone would not establish that result.
