#!/usr/bin/env bash
# Destructive package lifecycle is allowed only inside a disposable TEST container.
set -euo pipefail
if [[ ${FREEIDE_APT_TEST_CONTAINER:-} != 1 || ! -f /.dockerenv || $EUID -ne 0 ]]; then
  echo 'Requires root, /.dockerenv, and FREEIDE_APT_TEST_CONTAINER=1 in a disposable container.' >&2
  exit 2
fi
if [[ $(dpkg --print-architecture) != amd64 ]]; then
  echo 'This bounded TEST covers amd64 only.' >&2
  exit 2
fi
export DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1 LC_ALL=C
results=${APT_TEST_RESULTS:-/results}
mkdir -p "$results"
work=$(mktemp -d /tmp/freeide-apt-client.XXXXXXXX)
chmod 755 "$work"
server_pid=
cleanup() {
  if [[ -n $server_pid ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
}
trap cleanup EXIT
run_step() {
  local name=$1 seconds=$2
  shift 2
  echo "TEST STEP: $name"
  local status=0
  timeout --kill-after=10s "${seconds}s" "$@" >"$results/$name.log" 2>&1 || status=$?
  cat "$results/$name.log"
  printf '%s\t%s\n' "$name" "$status" >>"$results/steps.tsv"
  return "$status"
}
# Bootstrap only from the official image's distribution sources. Subsequent apt
# invocations use a separate config, source list, cache, state and dpkg database.
run_step bootstrap-update 180 apt-get -o Acquire::Retries=0 -o Acquire::http::Timeout=30 update
run_step bootstrap-tools 240 apt-get -o Acquire::Retries=0 -o Acquire::http::Timeout=30 install -y --no-install-recommends python3 gnupg dpkg-dev apt-utils util-linux
cp /etc/os-release "$results/os-release"
apt-get --version >"$results/apt-version.txt"
run_step fixtures 120 python3 /src/scripts/prepare_apt_fixture.py --output "$work/fixture"
cp "$work/fixture/manifest.json" "$results/fixture-manifest.json"
# Public bytes only, read-only files and an unprivileged GET/HEAD-only server.
runuser -u nobody -- python3 -u -m http.server 18765 --bind 127.0.0.1 \
  --directory "$work/fixture/repos" >"$results/http.log" 2>&1 &
server_pid=$!
run_step server-ready 15 python3 -c '
import time, urllib.request
for attempt in range(50):
    try:
        with urllib.request.urlopen("http://127.0.0.1:18765/old/dists/stable/InRelease", timeout=1) as reply:
            assert reply.status == 200
        break
    except OSError:
        time.sleep(0.1)
else:
    raise SystemExit("TEST HTTP server did not start")
'
printf 'Dir::Etc::parts "-";\nDir::Etc::main "-";\n' >"$work/bootstrap.conf"
export APT_CONFIG="$work/bootstrap.conf"
client=
apt_options=()
new_client() {
  client="$work/client-$1"
  mkdir -p "$client/etc/empty" "$client/state/lists/partial" "$client/cache/archives/partial" \
    "$client/log" "$client/dpkg/info" "$client/dpkg/updates" "$client/dpkg/triggers"
  touch "$client/dpkg/status"
  chmod 755 "$client" "$client/state" "$client/state/lists" "$client/cache" "$client/cache/archives"
  apt_options=(
    -o "Dir=$client" -o "Dir::Etc=$client/etc"
    -o 'Dir::Etc::main=-' -o 'Dir::Etc::parts=-'
    -o "Dir::Etc::sourcelist=$client/etc/sources.list" -o 'Dir::Etc::sourceparts=-'
    -o "Dir::Etc::trusted=$client/etc/no-global-keyring.gpg" -o "Dir::Etc::trustedparts=$client/etc/empty"
    -o "Dir::State=$client/state" -o "Dir::State::status=$client/dpkg/status"
    -o "Dir::Cache=$client/cache" -o "Dir::Log=$client/log"
    -o "DPkg::Options::=--admindir=$client/dpkg"
    -o 'APT::Architecture=amd64' -o 'Acquire::Languages=none'
    -o 'Acquire::Retries=0' -o 'Acquire::http::Timeout=15'
    -o 'Acquire::http::Proxy=DIRECT' -o 'Acquire::https::Proxy=DIRECT'
    -o 'Acquire::Check-Date=true' -o 'Acquire::Check-Valid-Until=true'
    -o 'Acquire::AllowInsecureRepositories=false' -o 'Acquire::AllowDowngradeToInsecureRepositories=false'
    -o 'APT::Get::AllowUnauthenticated=false' -o 'APT::Get::List-Cleanup=false'
    -o 'APT::Update::Error-Mode=any' -o 'Dpkg::Use-Pty=0'
  )
}
source_for() {
  printf 'deb [arch=amd64 by-hash=force signed-by=%s] http://127.0.0.1:18765/%s stable main\n' \
    "$work/fixture/keys/$2.asc" "$1" >"$client/etc/sources.list"
}
apt_step() {
  local name=$1
  shift
  run_step "$name" 90 apt-get "${apt_options[@]}" "$@"
}
expect_failure() {
  local name=$1 pattern=$2 status=0
  shift 2
  apt_step "$name" "$@" || status=$?
  if [[ $status -eq 0 || $status -eq 124 || $status -eq 137 ]]; then
    echo "Expected APT security rejection, got status $status: $name" >&2
    return 1
  fi
  if ! grep -Eiq "$pattern" "$results/$name.log"; then
    echo "APT failed without the expected security reason: $name" >&2
    return 1
  fi
  printf '%s\tsecurity-rejection-verified\n' "$name" >>"$results/assertions.tsv"
}
assert_version() {
  local version
  version=$(dpkg-query --admindir="$client/dpkg" -W -f='${Status} ${Version}' freeide)
  [[ $version == "install ok installed $1" ]]
  [[ $(cat /usr/lib/freeide/bin/FreeIDE) == "INERT APT TEST FIXTURE ${1%-1} - DO NOT EXECUTE" ]]
  [[ $(cat /usr/lib/freeide/bin/FreeIDE.resources/huxerui/resources.bin) == "INERT APT TEST FIXTURE ${1%-1} - DO NOT EXECUTE" ]]
}
# Assert a clean disposable filesystem before installing our inert package.
if [[ -e /usr/lib/freeide || -L /usr/lib/freeide ]]; then
  echo 'Refusing to replace an existing FreeIDE payload.' >&2
  exit 2
fi
new_client lifecycle
source_for old signer
apt_step valid-update update
apt_step install-old -y install freeide=0.1.0-1
assert_version 0.1.0-1
source_for new signer
apt_step upgrade-update update
apt_step upgrade-new -y --only-upgrade install freeide
assert_version 0.1.1-1
apt_step remove -y remove freeide
if dpkg-query --admindir="$client/dpkg" -W -f='${Status}' freeide 2>/dev/null | grep -q 'install ok installed'; then
  echo 'Package still installed after removal.' >&2
  exit 1
fi
[[ ! -e /usr/lib/freeide/bin/FreeIDE && ! -e /usr/lib/freeide/bin/FreeIDE.resources/huxerui/resources.bin ]]
printf 'fixture-lifecycle\tinstall-0.1.0-1-upgrade-0.1.1-1-remove-verified\n' >>"$results/assertions.tsv"
# Every negative test starts with empty lists/cache/status: no stale success.
new_client wrong-key
source_for old wrong
expect_failure wrong-key 'NO_PUBKEY|public key is not available|signatures couldn.t be verified' update
new_client expired
source_for expired signer
expect_failure expired 'Release file .*expired|is expired' update
new_client tampered-release
source_for tampered-release signer
expect_failure tampered-release 'BADSIG|invalid signature|signatures were invalid' update
new_client tampered-index
source_for tampered-index signer
expect_failure tampered-index 'Hash Sum mismatch|File has unexpected size' update
new_client tampered-package
source_for tampered-package signer
apt_step tampered-package-update update
# Download exercises authenticated package bytes without letting dpkg touch them.
expect_failure tampered-package 'Hash Sum mismatch|File has unexpected size' -y --download-only install freeide=0.1.0-1
[[ ! -e /usr/lib/freeide/bin/FreeIDE ]]
# Prove actual native client by-hash HTTP fetches for both good repo generations.
for generation in old new; do
  grep -Eq "GET /$generation/dists/stable/main/binary-amd64/by-hash/(SHA256/[0-9a-f]{64}|SHA512/[0-9a-f]{128}) HTTP/1\.[01].* 200 " "$results/http.log"
done
printf 'by-hash\told-and-new-native-fetch-verified\n' >>"$results/assertions.tsv"
printf 'PASS: TEST ONLY APT fixture lifecycle and five rejection cases.\n' | tee "$results/result.txt"
