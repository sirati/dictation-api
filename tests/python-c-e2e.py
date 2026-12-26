"""Exercise Python's DDP 0.1 Provider API against a C-ABI Consumer."""
import ctypes as c
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from dictation_api import CORE_FEATURES, DictationBrokerError, PROTOCOL_MINOR, Provider

root = Path(__file__).resolve().parent.parent
suffix = "dll" if sys.platform == "win32" else "dylib" if sys.platform == "darwin" else "so"
lib_name = "dictation_api_c.dll" if sys.platform == "win32" else f"libdictation_api_c.{suffix}"
lib_path = os.environ.get("DICTATION_C_LIB") or str(root / "target/debug" / lib_name)
lib = c.CDLL(lib_path)


class DictationApplication(c.Structure):
    _fields_ = [
        ("id", c.c_char_p),
        ("name", c.c_char_p),
        ("icon_png", c.c_char_p),
    ]


lib.dictation_connect.argtypes = [c.c_char_p, c.c_char_p, c.POINTER(c.c_void_p)]
lib.dictation_connect.restype = c.c_void_p
lib.dictation_connect_path.argtypes = [c.c_char_p, c.c_char_p, c.POINTER(c.c_void_p)]
lib.dictation_connect_path.restype = c.c_void_p
lib.dictation_consumer_connect.argtypes = [
    c.POINTER(DictationApplication),
    c.c_char_p,
    c.c_char_p,
    c.POINTER(c.c_void_p),
]
lib.dictation_consumer_connect.restype = c.c_void_p
lib.dictation_provider_connect.argtypes = [
    c.c_char_p,
    c.c_char_p,
    c.c_char_p,
    c.POINTER(c.c_void_p),
]
lib.dictation_provider_connect.restype = c.c_void_p
lib.dictation_request.argtypes = [c.c_void_p, c.c_char_p, c.POINTER(c.c_void_p)]
lib.dictation_request.restype = c.c_void_p
lib.dictation_next_event.argtypes = [c.c_void_p, c.c_uint32, c.POINTER(c.c_void_p)]
lib.dictation_next_event.restype = c.c_void_p
lib.dictation_string_free.argtypes = [c.c_void_p]
lib.dictation_close.argtypes = [c.c_void_p]


def consume(pointer):
    if not pointer:
        return None
    try:
        return c.string_at(pointer).decode()
    finally:
        lib.dictation_string_free(pointer)


def call(function, *args):
    error = c.c_void_p()
    value = function(*args, c.byref(error))
    if error.value:
        raise RuntimeError(consume(error.value))
    return value


def c_request(connection, **payload):
    raw = consume(call(lib.dictation_request, connection, json.dumps(payload).encode()))
    return json.loads(raw)


def c_event(connection, timeout_ms=3000):
    raw = consume(call(lib.dictation_next_event, connection, timeout_ms))
    return None if raw is None else json.loads(raw)


def send_control(control_sock, payload):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.connect(str(control_sock))
        sock.sendall((json.dumps(payload) + "\n").encode())
        buf = b""
        while b"\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
    line = buf.split(b"\n", 1)[0].decode()
    resp = json.loads(line)
    if not resp.get("ok"):
        raise RuntimeError(f"control command failed: {line}")
    return resp


with tempfile.TemporaryDirectory(prefix="dictation-python-c-") as home:
    default_exe = root / "target/debug" / (
        "dictation-broker.exe" if sys.platform == "win32" else "dictation-broker"
    )
    executable = os.environ.get("DICTATION_BROKER_EXE") or str(default_exe)
    is_unix = sys.platform != "win32"
    control_sock = Path(home) / "control.sock" if is_unix else None
    env = {
        **os.environ,
        "DICTATION_API_HOME": home,
        "DICTATION_API_NO_NATIVE_FOCUS": "1",
        "DICTATION_API_NO_DBUS": "1",
    }
    if control_sock is not None:
        env["DICTATION_BROKER_TEST_CONTROL_SOCK"] = str(control_sock)

    broker = subprocess.Popen([executable, "run"], env=env)
    connection = None
    provider = None
    try:
        endpoint = Path(home) / "endpoint.json"
        for _ in range(250):
            ready = endpoint.exists() and (control_sock is None or control_sock.exists())
            if ready:
                break
            if broker.poll() is not None:
                raise RuntimeError("broker exited")
            time.sleep(0.02)
        else:
            raise RuntimeError("timed out waiting for broker endpoint/control socket")

        ep_doc = json.loads(endpoint.read_text(encoding="utf-8"))
        assert ep_doc["major"] == 0, ep_doc
        assert ep_doc["minor"] >= PROTOCOL_MINOR, ep_doc
        assert ep_doc.get("consumer") and ep_doc.get("provider"), ep_doc

        if os.environ.get("DICTATION_C_SMOKE"):
            subprocess.run([os.environ["DICTATION_C_SMOKE"], str(endpoint)], check=True)

        # Verify direct C connect_path works as well.
        direct_conn = call(
            lib.dictation_connect_path,
            b"consumer",
            ep_doc["consumer"].encode(),
        )
        lib.dictation_close(direct_conn)

        app = DictationApplication(b"c-consumer", b"C receiving application", None)
        features_json = json.dumps(["visualization", "context"]).encode()
        connection = call(
            lib.dictation_consumer_connect,
            c.byref(app),
            features_json,
            str(endpoint).encode(),
        )

        provider = Provider("Python provider", str(endpoint), features=list(CORE_FEATURES))
        assert provider.protocol_minor == PROTOCOL_MINOR
        assert provider.has_feature("visualization")
        assert provider.has_feature("context")

        # Verify structured Python ApiError code propagation.
        try:
            provider.heartbeat("nonexistent-session")
            raise AssertionError("expected DictationBrokerError")
        except DictationBrokerError as err:
            assert err.code == "unknown_session", err.code

        if control_sock is not None:
            send_control(control_sock, {"op": "focus", "pid": os.getpid(), "app": None})

            session = provider.begin()
            offer = c_event(connection)
            assert offer["event"] == "offer", offer
            assert offer["session"] == session, offer

            snap = c_request(
                connection,
                op="accept",
                session=session,
                context={"field_kind": "plain_text", "before_cursor": "Hi "},
            )
            assert snap["session"] == session, snap
            assert snap["status"]["phase"] == "capturing", snap

            target_ev = provider.next_event(3000)
            assert target_ev["event"] == "target_updated", target_ev
            assert target_ev["captured"] is True, target_ev
            assert target_ev["target"]["name"] == "C receiving application", target_ev
            assert "process_id" not in target_ev["target"], target_ev
            assert target_ev["context"]["field_kind"] == "plain_text", target_ev

            provider.visualization(session, {"level": 0.5, "bands": [0.25, 0.75]})
            vis_ev = c_event(connection)
            assert vis_ev["event"] == "visualization", vis_ev
            assert vis_ev["frame"]["level"] == 0.5, vis_ev
            assert vis_ev["frame"]["bands"] == [0.25, 0.75], vis_ev

            provider.complete(session, {"text": "Python to C: α 🗣", "submit": True})
            tx_ev = c_event(connection)
            assert tx_ev["event"] == "transcript", tx_ev
            assert tx_ev["transcript"] == {
                "text": "Python to C: α 🗣",
                "submit": True,
            }, tx_ev

            c_request(connection, op="ack", session=session, applied=True)
            fin_ev = provider.next_event(3000)
            assert fin_ev["event"] == "finished", fin_ev
            assert fin_ev["applied"] is True, fin_ev
        else:
            session = provider.begin()
            target_ev = provider.next_event(3000)
            assert target_ev["event"] == "target_updated" and target_ev["captured"] is False
            provider.visualization(session, {"level": 0.5})
            provider.cancel(session, code="user_cancelled")

        print("Python/PyO3 and C/cbindgen DDP 0.1 socket E2E passed")
    finally:
        if provider:
            provider.close()
        if connection:
            lib.dictation_close(connection)
        broker.terminate()
        broker.wait(timeout=10)
