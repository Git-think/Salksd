"""Exercise an isolated FreeBSD process; never use a deployed configuration."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


def wait_for(probe, process, message, timeout=45):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"Core exited during {message}, code={process.returncode}")
        try:
            if probe():
                return
        except (OSError, ValueError, urllib.error.URLError):
            pass
        time.sleep(0.2)
    raise RuntimeError("Timed out: " + message)


def unused_ports():
    sockets = []
    try:
        for _ in range(2):
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            sockets.append(listener)
        return [listener.getsockname()[1] for listener in sockets]
    finally:
        for listener in sockets:
            listener.close()


def write_config(path, port, api_port, users):
    # Generated test secrets only. No secret is printed or included in results.
    text = (f'bind-to = "127.0.0.1:{port}"\napi-bind-to = "127.0.0.1:{api_port}"\n'
            'debug = false\nconcurrency = 16\npublic-ipv4 = "127.0.0.1"\n'
            'public-ipv6 = "::1"\nauto-update = false\n[secrets]\n')
    text += "".join(f'{name} = "{secret}"\n' for name, secret in users.items())
    text += '\n[defense.anti-replay]\nenabled = true\nmax-size = "1MB"\n'
    temporary = path.with_suffix(".new")
    temporary.write_text(text, encoding="utf-8")
    temporary.chmod(0o600)
    temporary.replace(path)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
            raise RuntimeError("Core did not stop after SIGTERM")


def run(binary, result, require_freebsd):
    if require_freebsd and platform.system() != "FreeBSD":
        raise RuntimeError("This validation must run inside FreeBSD")
    binary = binary.resolve()
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    # Never accept proxies inherited from a runner for localhost requests.
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    checks = []
    with tempfile.TemporaryDirectory(prefix="salksd-mtg-smoke-") as directory:
        directory = Path(directory)
        executable = directory / "unbound_m"
        config = directory / "config.toml"
        log = directory / "runtime.log"
        port, api_port = unused_ports()
        users = {name: "ee" + secrets.token_hex(16) + b"localhost".hex() for name in ("owner", "guest")}
        write_config(config, port, api_port, users)
        shutil.copyfile(binary, executable)
        executable.chmod(0o700)
        subprocess.run([str(executable), "--version"], check=True, capture_output=True, timeout=15)
        checks.append("native-version")

        def stats():
            with client.open(f"http://127.0.0.1:{api_port}/stats", timeout=2) as response:
                return json.load(response)

        with log.open("wb") as stream:
            process = subprocess.Popen([str(executable), "run", str(config)], stdout=stream, stderr=subprocess.STDOUT)
            try:
                wait_for(lambda: set(stats()["users"]) == {"owner", "guest"}, process, "two-secret startup")
                with socket.create_connection(("127.0.0.1", port), timeout=3):
                    pass
                checks.append("two-secret-loopback-startup")
                executable.unlink()
                if executable.exists():
                    raise RuntimeError("Running executable still has a directory entry")
                checks.append("unlink-running-executable")
                del users["guest"]
                write_config(config, port, api_port, users)
                process.send_signal(signal.SIGHUP)
                wait_for(lambda: set(stats()["users"]) == {"owner"}, process, "reload after unlink")
                checks.append("remove-user-reload-after-unlink")
                retained = stats().get("secrets_sha256")
                if not retained:
                    raise RuntimeError("Stats API did not expose the loaded secret digest")
                offset = log.stat().st_size
                config.write_text("[broken", encoding="utf-8")
                process.send_signal(signal.SIGHUP)
                wait_for(lambda: b"cannot read config" in log.read_bytes()[offset:], process, "invalid reload acknowledgement")
                if stats().get("secrets_sha256") != retained:
                    raise RuntimeError("Invalid reload replaced active secrets")
                checks.append("invalid-reload-keeps-active-secrets")
                write_config(config, port, api_port, users)
                offset = log.stat().st_size
                process.send_signal(signal.SIGHUP)
                # The digest is unchanged; wait for acknowledgement rather than
                # deleting the config as soon as the signal has been sent.
                wait_for(lambda: b"secrets have been updated" in log.read_bytes()[offset:], process, "reload acknowledgement")
                config.unlink()
                if stats().get("secrets_sha256") != retained:
                    raise RuntimeError("Removing already-loaded config changed active state")
                checks.append("remove-config-after-acknowledgement")
            finally:
                stop(process)
            if process.returncode != 0:
                raise RuntimeError(f"Core shutdown failed: {process.returncode}")
            checks.append("graceful-stop")
            # Model recovery by supplying a new executable and the same secret
            # state, without requiring a persistent executable backup on server.
            shutil.copyfile(binary, executable)
            executable.chmod(0o700)
            write_config(config, port, api_port, users)
            process = subprocess.Popen([str(executable), "run", str(config)], stdout=stream, stderr=subprocess.STDOUT)
            try:
                wait_for(lambda: stats().get("secrets_sha256") == retained, process, "restart with same secret")
                executable.unlink()
                config.unlink()
                checks.append("restart-with-same-secret-and-unlink")
            finally:
                stop(process)
    result.parent.mkdir(parents=True, exist_ok=True)
    result.write_text(json.dumps({"passed": True, "system": platform.system(), "release": platform.release(),
                                  "binary_sha256": digest, "checks": checks}, indent=2) + "\n", encoding="utf-8")
    print("PASS:", ", ".join(checks))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--result", type=Path, default=Path("build-out/freebsd-smoke.json"))
    parser.add_argument("--require-freebsd", action="store_true")
    args = parser.parse_args()
    run(args.binary, args.result, args.require_freebsd)
