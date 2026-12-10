# TEST ONLY native APT client acceptance

The `TEST APT client acceptance` workflow exercises actual Ubuntu 24.04 amd64 APT transport and signature enforcement against disposable fixtures. It does not publish repositories, use production keys or Secrets, change installer policy, or establish FreeIDE platform support. Docker is unavailable on the implementation host: local tests cover fixture construction and read-only native APT transport, while the complete container lifecycle requires a passing CI run.

The workflow uses the official moving `ubuntu:24.04` image and saves its resolved image metadata, OS release, APT version, per-step logs, HTTP requests, assertion results and a public fixture manifest. Checkout is mounted read-only. The container has bounded memory, processes, step timeouts and an outer timeout; cleanup removes it even after failure. There is no deployment permission or scheduled trigger.

## Scope and evidence

`prepare_apt_fixture.py` creates two tiny packages named `freeide`, versions `0.1.0-1` and `0.1.1-1`, with `dpkg-deb`. Their executable-mode file contains inert text and is never run. The companion resources file is also inert text. There are no dependencies or maintainer scripts. Both packages pass the existing hardened DEB payload validator. These are fixture lifecycle tests, **not real FreeIDE application upgrade tests**; the real release installation and application smoke tests are separate native-acceptance work.

Fresh RSA-2048 signing and wrong-key anchors are generated with TEST ONLY identities and a one-day lifetime. The existing `build_repositories.build_apt` builds signed current and expired repositories without modifying the production builder or its HTTPS-only CLI. Fresh valid metadata lasts one day; deliberately expired metadata was generated three days earlier. SHA256 package hashes, signed `Valid-Until`, and by-hash aliases come from that builder.

The public repository trees have read-only file modes and are served by Python's GET/HEAD-only HTTP server as `nobody`, bound to `127.0.0.1` inside the container. HTTP loopback is a **TEST ONLY** transport exception; it does not relax production HTTPS requirements. The server document root excludes both private key homes. Only public manifests and logs are uploaded; secret key material is discarded with the container.

After installing tooling from the image's official distribution repositories, all fixture APT commands use isolated configuration, source lists, trust paths, list state, package cache and a separate dpkg administration database. `Signed-By` selects only the fixture public anchor; by-hash fetching is forced, using APT's default hash selection. Actual successful by-hash HTTP requests must appear in diagnostics. There are no `trusted=yes`, insecure-source flags, unauthenticated-package exceptions, or disabled expiry checks. The fixture source list contains no official repository, so those tests cannot fetch other packages. Package payload installation affects the disposable container filesystem only. The acceptance script requires root, `/.dockerenv`, and `FREEIDE_APT_TEST_CONTAINER=1`; never set this flag on an ordinary host.

The client must:

1. Fetch and authenticate the old repository, install `0.1.0-1`, and verify package status and exact installed fixture bytes.
2. Fetch the newer repository, upgrade to `0.1.1-1`, verify status and replaced bytes, then remove the package and verify both payload files are absent.
3. Reject the valid repository with an unrelated `Signed-By` key.
4. Reject correctly signed expired metadata through `Valid-Until` enforcement.
5. Reject modified clear-signed metadata, modified package indexes (canonical and by-hash copies), and a modified package download.
6. Record actual successful native-client by-hash HTTP fetches for both valid generations.

Every negative case starts with empty list state and cache. A nonzero exit alone is insufficient: the log must contain the expected signature, expiry, or checksum rejection. Timeouts and connection failures do not count as security passes. Tampered package rejection is download-only, so rejected bytes never reach dpkg.

## Reproduction and local validation

On a disposable Docker-capable amd64 host:

```sh
mkdir -p /tmp/freeide-apt-results
docker run --rm --platform linux/amd64 \
  -e FREEIDE_APT_TEST_CONTAINER=1 \
  -v "$PWD:/src:ro" \
  -v /tmp/freeide-apt-results:/results \
  ubuntu:24.04 bash /src/scripts/apt_client_acceptance.sh
```

Use the workflow's capability and resource limits when matching CI exactly. The source image needs network access to its official repositories only for tooling bootstrap. The fixture server is never exposed through Docker port publishing.

With Python 3.12, GnuPG, `dpkg-dev`, `apt-utils` and APT installed, run:

```sh
python3 -m unittest discover -s tests -p test_apt_fixture.py -v
bash -n scripts/apt_client_acceptance.sh
```

The Python tests validate packages, signed expiry, by-hash bytes, refusal to reuse output, and actual isolated APT fetch/rejection against a loopback server. They never install a package on the host. They skip when required native tooling is absent; report a skip as unverified, not passed coverage.

A passing container result proves this bounded fixture scenario on the recorded Ubuntu image and APT version. It does not cover production repository trust, HTTPS/Pages publication, real application dependencies or upgrades, user data preservation, rollback, desktop behavior, other distributions or architectures. Those remain independent acceptance gates.
