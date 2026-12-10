"""Bounded process/CLI smoke for installed real FreeIDE; not a visual correctness test."""
import argparse
import os
from pathlib import Path
import signal
import subprocess
import time

BINARY = "/usr/lib/freeide/bin/FreeIDE"
EXPECTED_VERSION = b"FreeIDE 0.1.0\n"


def exact_version(binary=BINARY):
    result = subprocess.run([binary, "--version"], capture_output=True, timeout=15)
    print(f"version_exit={result.returncode}; stdout={result.stdout!r}; stderr={result.stderr!r}", flush=True)
    if result.returncode != 0 or result.stdout != EXPECTED_VERSION:
        raise ValueError("Installed application did not return exact FreeIDE 0.1.0 version")


def gui_smoke(binary=BINARY, duration=8):
    env = dict(os.environ, GDK_BACKEND="x11", LIBGL_ALWAYS_SOFTWARE="1")
    runtime = Path.home() / ".freeide-acceptance-runtime"
    runtime.mkdir(mode=0o700, exist_ok=True)
    env["XDG_RUNTIME_DIR"] = str(runtime)
    # Inherit captured step output so unprivileged startup diagnostics reach CI.
    process = subprocess.Popen([binary], env=env, start_new_session=True)
    try:
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            code = process.poll()
            if code is not None:
                raise ValueError(f"GUI exited before {duration}s startup observation: {code}")
            time.sleep(0.2)
        print(f"GUI process survived {duration}s under Xvfb; window/rendering correctness unverified", flush=True)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["version", "gui"])
    args = parser.parse_args()
    if args.mode == "version":
        exact_version()
    else:
        gui_smoke()


if __name__ == "__main__":
    main()
