#!/usr/bin/env bash
# Test-only, destructive to its disposable container. Never run on a host.
set -euo pipefail
export LC_ALL=C
[[ ${FREEIDE_ACCEPTANCE_CONTAINER:-} == 1 && -f /.dockerenv && $(id -u) == 0 ]] || {
    printf '%s\n' 'Refusing: requires an explicitly marked disposable Docker container.' >&2
    exit 2
}
[[ $# == 1 ]] || exit 2
platform=$1
case "$platform" in ubuntu24.04|debian13|fedora43) ;; *) exit 2 ;; esac
# Candidate policy is an explicit opt-in for this disposable TEST container only.
# Production code never reads this environment variable or the mounted policy.
policy_args=()
if [[ ${FREEIDE_REVIEWED_CANDIDATE:-} == 1 ]]; then
    [[ "$platform" == fedora43 && -f /candidate-policy.json ]] || exit 2
    policy_args=(--policy /candidate-policy.json)
fi
mkdir -p /results
step=initialization
on_exit() {
    code=$?
    printf 'platform=%s\nlast_step=%s\nexit_code=%s\n' "$platform" "$step" "$code" > /results/status.txt
    if (( code != 0 )); then
        printf 'Acceptance failed: %s (%s)\n' "$platform" "$step" >&2
        printf '%s\n' 'Error matches from the complete failed-step log:' >&2
        grep -Ein -C 3 'error|failed|denied' "/results/$step.log" >&2 2>/dev/null || true
        printf '%s\n' 'Last 100 lines of the failed-step log:' >&2
        tail -n 100 "/results/$step.log" >&2 2>/dev/null || true
    fi
}
trap on_exit EXIT
run_step() {
    step=$1
    seconds=$2
    shift 2
    printf 'Running %s: %s\n' "$platform" "$step"
    timeout --signal=TERM --kill-after=15s "${seconds}s" "$@" > "/results/$step.log" 2>&1
}
cp /etc/os-release /results/os-release.txt
uname -a > /results/kernel.txt
[[ $(uname -m) == x86_64 ]] || { printf '%s\n' 'Acceptance requires native x86_64 runner.' >&2; exit 2; }
case "$platform" in
    ubuntu24.04|debian13)
        export DEBIAN_FRONTEND=noninteractive
        run_step update 180 apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=30 update
        run_step tooling 240 apt-get -y --no-install-recommends install python3 xvfb xauth dbus-x11 util-linux passwd ca-certificates
        asset=/assets/FreeIDE-0.1.0-linux-amd64.deb
        run_step hash-check 30 python3 /src/scripts/prepare_acceptance.py --verify-existing /assets "${policy_args[@]}"
        run_step solver 90 apt-get --simulate install "$asset"
        run_step install 300 apt-get -y --no-install-recommends install "$asset"
        run_step package-version 30 bash -c '[[ $(dpkg-query -W -f="\${Version}" freeide) == 0.1.0-1 ]]'
        ;;
    fedora43)
        # Use only official Fedora dependency sources plus the explicit TEST repo.
        # Weak dependencies add desktop/systemd services irrelevant to this bounded smoke.
        dnf_official=(dnf -y --setopt=retries=2 --setopt=timeout=30
            --setopt=install_weak_deps=False --disable-repo='*'
            --enable-repo=fedora --enable-repo=updates --setopt=gpgcheck=1)
        run_step tooling 240 "${dnf_official[@]}" install python3 xorg-x11-server-Xvfb xauth dbus-x11 util-linux shadow-utils procps-ng ca-certificates
        run_step hash-check 30 python3 /src/scripts/prepare_acceptance.py --verify-existing /assets "${policy_args[@]}"
        run_step test-repository 30 bash -c '[[ -s /testsite/TEST-ONLY.txt && -s /testsite/rpm/x86_64/repodata/repomd.xml.asc ]]'
        run_step test-key-import 30 rpm --import /testsite/rpm/freeide.asc
        run_step test-package-signature 30 bash -o pipefail -c 'rpm --checksig --verbose /testsite/rpm/x86_64/FreeIDE-0.1.0-linux-x86_64.rpm | tee /results/test-package-signature.txt && grep -Ei "signature.*: OK$" /results/test-package-signature.txt'
        cp /testsite/rpm/freeide.repo /etc/yum.repos.d/freeide-native-test.repo
        dnf_test=("${dnf_official[@]}" --enable-repo=freeide-native-test
            --setopt=freeide-native-test.gpgcheck=1 --setopt=freeide-native-test.repo_gpgcheck=1)
        run_step solver 240 "${dnf_test[@]}" install --downloadonly freeide-0.1.0-1.x86_64
        run_step install 300 "${dnf_test[@]}" install freeide-0.1.0-1.x86_64
        run_step package-version 30 bash -c '[[ $(rpm -q --qf "%{VERSION}-%{RELEASE}" freeide) == 0.1.0-1 ]]'
        ;;
esac
run_step loader 30 bash -c 'ldd /usr/lib/freeide/bin/FreeIDE; ! ldd /usr/lib/freeide/bin/FreeIDE | grep -F "not found"'
# GUI test runs unprivileged; system changes above belong to the native manager.
run_step test-user 30 useradd --create-home --uid 10001 freeide-test
run_step cli-version 30 runuser -u freeide-test -- python3 /src/scripts/smoke_installed.py version
run_step gui-startup 60 runuser -u freeide-test -- xvfb-run -a -s '-screen 0 1280x800x24' dbus-run-session -- python3 /src/scripts/smoke_installed.py gui
case "$platform" in
    ubuntu24.04|debian13)
        run_step remove 120 apt-get -y purge freeide
        run_step removed 30 bash -c '! dpkg-query -W -f="\${Status}" freeide 2>/dev/null | grep -Fx "install ok installed"; [[ ! -e /usr/lib/freeide/bin/FreeIDE ]]'
        ;;
    fedora43)
        run_step remove 120 dnf -y remove freeide
        run_step removed 30 bash -c '! rpm -q freeide; [[ ! -e /usr/lib/freeide/bin/FreeIDE ]]'
        ;;
esac
step=complete
printf '%s\n' 'PASS install, exact CLI version, bounded GUI process smoke and native removal.'
