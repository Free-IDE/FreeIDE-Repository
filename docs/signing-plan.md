# Signing and commissioning plan

This is a production commissioning plan, not an assertion that production is configured. Only temporary test keys have been generated. Existing upstream Release files are never overwritten or re-signed in place; RPM repository signatures operate on copies.

## Current gates

Production signing policy is disabled, its fingerprint is null, the production public key is absent, and Ubuntu 24.04 amd64 remains a disabled candidate. Production preflight fails before a signing environment is requested, assets are downloaded or a Pages artifact is uploaded. The installer generator emits an unavailable stub and exits nonzero. No Secrets, environment, scheduled task or deployment was created.

## Owner-controlled enablement

1. Validate actual Ubuntu 24.04 amd64 dependencies/ABI and perform clean APT install, launch, upgrade and uninstall, including expired metadata, altered package/index and wrong-key refusal. Test the precise production key/subkey algorithm with APT, GnuPG and RPM. No RPM distribution is supported merely because an RPM repository is generated.
2. Generate and retain an offline primary key, revocation certificate and backups. Prefer an expiring RSA3072/4096 signing subkey after target tests. Never upload the primary private key to CI. Temporary test keys must never become production anchors.
3. Review and commit the ASCII-armored public key at `keys/freeide.asc`, its full primary fingerprint and the enabled signing policy. Independently publish the fingerprint through the project website/documentation. Commit `status: tested, enabled: true` only after actual Ubuntu acceptance. The generator checks key count, fingerprint, expiry/revocation/signing capability, and byte equality of these files to HEAD.
4. Configure branch protection for main. Create the `repository-signing` environment, restrict to protected branches, require named reviewers, prevent self-review, disable administrator bypass. The workflow checks GitHub API evidence of those settings and fails closed if the token cannot read it. Confirm API accessibility and protection feature availability for the organization before enabling.
5. Only after explicit production authorization, configure `REPOSITORY_GPG_PRIVATE_KEY` (dedicated signing subkey only) and `REPOSITORY_GPG_PASSPHRASE` as environment Secrets. They are not repository-wide Secrets. Public key mismatch, extra primary keys, invalid fingerprints and signature failures stop the build. The production entrypoint rejects an available primary private key and requires the GnuPG unavailable-primary (`#`) marker plus a local signing-subkey (`+`) marker; real temporary-key tests exercise both forms. Passphrases travel via stdin or a 0600 temporary file, never shell arguments. Private-key import diagnostics are captured and not logged.
6. Review upstream stable Release authenticity/provenance. The fetcher fixes the upstream repository, requires a nondraft nonprerelease `vMAJOR.MINOR.PATCH`, complete DEB/RPM pair and strict SHA256SUMS entries. SHA256SUMS alone is integrity, not independent publisher identity. Define additional provenance requirements before production trust decisions.
7. Dispatch publishing manually from main with the reviewed exact tag. A fresh output directory is built from downloaded copies. Independently verify APT/RPM signatures, expiry, index/package hashes and by-hash aliases, then generate the production installer. Only the resulting complete Pages artifact reaches deploy. A failure before deploy leaves existing Pages intact. No automatic schedule exists.

## Expiry, retention and rotation

APT metadata is valid for seven days. An owner must manually refresh before expiry; do not silently lengthen validity to hide missing maintenance. A recurring refresh needs separate explicit authorization. Preserve previous by-hash objects across releases before production commissioning; this implementation creates immutable aliases for the current artifact but does not merge previous Pages state. Document historical package and public-key retention and Pages storage limits.

Monitor expiry and revocation, test an overlapping key transition, keep rollback material and publish fingerprints through independent channels. For compromise: suspend publishing, revoke the signing subkey, publish an incident notice, rotate the anchor through reviewed commits and independently communicate it. CI must not invent a replacement production key.

## Verification boundaries

Temporary test integration uses real GnuPG/gpgv/rpmsign/rpm/createrepo/APT metadata tools and inert x86_64 packages on the local host. The shell harness mocks OS identity, root, network transport and APT while using real public-key parsing. These validate repository mechanics and failure behavior. Subsequent native APT fixture transport/lifecycle tests and real Ubuntu/Debian application smoke tests are recorded in [the status report](status-2026-12-10.md); they still do not establish production key/environment/deployment correctness.
