"""Validate the installer and a private systemd user-service instance (DDP 0.1)."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import uuid


def hello_check(sock_path, payload):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5.0)
        sock.connect(sock_path)
        sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        buf = b""
        while b"\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise RuntimeError(f"EOF during hello on {sock_path}")
            buf += chunk
    reply = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
    assert reply.get("id") == payload["id"] and "ok" in reply, reply
    assert reply["ok"]["major"] == 0 and reply["ok"]["minor"] >= 1, reply


root = Path(__file__).resolve().parent.parent
executable = os.environ.get("DICTATION_BROKER_EXE") or str(root / "target/debug/dictation-broker")
unit = "dictation-api-e2e-" + uuid.uuid4().hex
with tempfile.TemporaryDirectory(prefix="dictation-service-") as temporary:
    home = Path(temporary)
    env = {
        **os.environ,
        "XDG_CONFIG_HOME": str(home / "config"),
        "DICTATION_API_HOME": str(home / "broker"),
        "DICTATION_API_NO_NATIVE_FOCUS": "1",
        "DICTATION_API_NO_DBUS": "1",
    }
    subprocess.run([executable, "install", "--no-start"], env=env, check=True)
    subprocess.run(
        [
            "systemd-analyze",
            "--user",
            "verify",
            str(home / "config/systemd/user/dictation-broker.service"),
        ],
        env=env,
        check=True,
    )
    started = False
    try:
        subprocess.run(
            [
                "systemd-run",
                "--user",
                "--collect",
                "--unit=" + unit,
                "--setenv=DICTATION_API_HOME=" + str(home / "broker"),
                "--setenv=DICTATION_API_NO_NATIVE_FOCUS=1",
                "--setenv=DICTATION_API_NO_DBUS=1",
                executable,
                "run",
            ],
            check=True,
        )
        started = True
        endpoint_path = home / "broker/endpoint.json"
        deadline = time.monotonic() + 5
        while not endpoint_path.exists():
            if time.monotonic() > deadline:
                raise RuntimeError("User service did not publish endpoint")
            time.sleep(0.02)

        ep = json.loads(endpoint_path.read_text(encoding="utf-8"))
        assert ep["major"] == 0 and ep["minor"] >= 1, ep
        assert ep["transport"] == "unix", ep
        assert ep.get("consumer") and ep.get("provider"), ep

        hello_check(
            ep["consumer"],
            {
                "id": 1,
                "op": "hello",
                "major": 0,
                "minor": 1,
                "application": {"id": "service-e2e", "name": "Service E2E Consumer"},
            },
        )
        hello_check(
            ep["provider"],
            {
                "id": 1,
                "op": "hello",
                "major": 0,
                "minor": 1,
                "name": "Service E2E Provider",
            },
        )

        subprocess.run([executable, "status"], env=env, check=True)
        state = subprocess.check_output(
            ["systemctl", "--user", "show", unit, "--property=ActiveState", "--value"],
            text=True,
        ).strip()
        assert state == "active", state
        print("Linux systemd user-service DDP 0.1 E2E passed")
    finally:
        if started:
            subprocess.run(["systemctl", "--user", "stop", unit], check=True)
