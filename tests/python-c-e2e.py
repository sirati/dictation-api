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

from dictation_api import (
    CORE_FEATURES,
    DictationBrokerError,
    PROCESSING_FEATURES,
    PROTOCOL_MINOR,
    Provider,
)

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
lib.dictation_processor_connect.argtypes = [
    c.c_char_p,
    c.c_char_p,
    c.c_char_p,
    c.POINTER(c.c_void_p),
]
lib.dictation_processor_connect.restype = c.c_void_p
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
    c_processor = None
    provider = None
    py_processor = None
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
        features_json = json.dumps(
            ["visualization", "live_transcript", "live_transcript_edit", "context"]
        ).encode()
        connection = call(
            lib.dictation_consumer_connect,
            c.byref(app),
            features_json,
            str(endpoint).encode(),
        )

        provider = Provider("Python provider", str(endpoint), features=list(CORE_FEATURES))
        assert provider.role == "capture", provider.role
        assert provider.protocol_minor == PROTOCOL_MINOR
        assert provider.has_feature("visualization")
        assert provider.has_feature("live_transcript_edit")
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

            structured_context = {
                "field_kind": "comment",
                "title": "DDP 0.1 Python/C E2E",
                "summary": "Verify structured context and live edits across Python and C.",
                "before_cursor": "Hi ",
                "items": [
                    {
                        "kind": "conversation_turn",
                        "role": "assistant",
                        "text": "The Broker enforces at most one capturing session at a time.",
                    },
                    {
                        "kind": "quoted_excerpt",
                        "role": "assistant",
                        "label": "Quoted passage",
                        "text": "at most one capturing session at a time",
                    },
                ],
            }
            snap = c_request(
                connection,
                op="accept",
                session=session,
                context=structured_context,
            )
            assert snap["session"] == session, snap
            assert snap["status"]["phase"] == "capturing", snap

            target_ev = provider.next_event(3000)
            assert target_ev["event"] == "target_updated", target_ev
            assert target_ev["captured"] is True, target_ev
            assert target_ev["target"]["name"] == "C receiving application", target_ev
            assert "process_id" not in target_ev["target"], target_ev
            assert target_ev["context"]["field_kind"] == "comment", target_ev
            assert target_ev["context"]["title"] == "DDP 0.1 Python/C E2E", target_ev
            assert (
                target_ev["context"]["summary"]
                == "Verify structured context and live edits across Python and C."
            ), target_ev
            assert target_ev["context"]["items"] == structured_context["items"], target_ev

            provider.visualization(session, {"level": 0.5, "bands": [0.25, 0.75]})
            vis_ev = c_event(connection)
            assert vis_ev["event"] == "visualization", vis_ev
            assert vis_ev["frame"]["level"] == 0.5, vis_ev
            assert vis_ev["frame"]["bands"] == [0.25, 0.75], vis_ev

            provider.live_transcript(session, revision=1, stable="Python ", tentative="to C")
            live_ev = c_event(connection)
            assert live_ev["event"] == "live_transcript", live_ev
            assert live_ev["transcript"]["revision"] == 1, live_ev

            c_request(
                connection,
                op="live_transcript_edit",
                session=session,
                edit={"edit_revision": 1, "base_revision": 1, "text": "Python to C edited"},
            )
            edit_ev = provider.next_event(3000)
            assert edit_ev["event"] == "live_transcript_edit", edit_ev
            assert edit_ev["edit"] == {
                "edit_revision": 1,
                "base_revision": 1,
                "text": "Python to C edited",
            }, edit_ev

            provider.complete(
                session,
                {"text": "Python to C: α 🗣", "submit": True, "acked_edit_revision": 1},
            )
            tx_ev = c_event(connection)
            assert tx_ev["event"] == "transcript", tx_ev
            assert tx_ev["transcript"] == {
                "text": "Python to C: α 🗣",
                "submit": True,
                "acked_edit_revision": 1,
            }, tx_ev

            c_request(connection, op="ack", session=session, applied=True)
            fin_ev = provider.next_event(3000)
            assert fin_ev["event"] == "finished", fin_ev
            assert fin_ev["applied"] is True, fin_ev

            # Verify Python Provider.connect_processor stage end-to-end.
            py_processor = Provider.connect_processor(
                "Python LLM processor",
                endpoint=str(endpoint),
                features=list(PROCESSING_FEATURES),
            )
            assert py_processor.role == "processor", py_processor.role
            for feat in PROCESSING_FEATURES:
                assert py_processor.has_feature(feat), feat
            assert not py_processor.has_feature("visualization")

            session2 = provider.begin()
            offer2 = c_event(connection)
            assert offer2["event"] == "offer" and offer2["session"] == session2, offer2
            c_request(
                connection,
                op="accept",
                session=session2,
                context=structured_context,
            )
            target2 = provider.next_event(3000)
            assert target2["event"] == "target_updated" and target2["captured"] is True, target2

            provider.complete(session2, {"text": "raw py draft", "submit": False})
            status2 = c_event(connection)
            assert status2["event"] == "status", status2
            assert status2["status"]["phase"] == "processing", status2
            assert status2["status"]["code"] == "formatting", status2

            proc_ev = py_processor.next_event(3000)
            assert proc_ev["event"] == "process_session", proc_ev
            assert proc_ev["session"] == session2, proc_ev
            assert proc_ev["transcript"] == {"text": "raw py draft", "submit": False}, proc_ev
            assert proc_ev["context"]["items"] == structured_context["items"], proc_ev

            py_processor.complete(session2, {"text": "Refined Python draft.", "submit": True})
            tx2 = c_event(connection)
            assert tx2["event"] == "transcript", tx2
            assert tx2["transcript"] == {"text": "Refined Python draft.", "submit": True}, tx2

            c_request(connection, op="ack", session=session2, applied=True)
            fin2 = provider.next_event(3000)
            assert fin2["event"] == "finished" and fin2["applied"] is True, fin2

            py_processor.close()
            py_processor = None

            # Verify C dictation_processor_connect stage end-to-end.
            c_processor = call(
                lib.dictation_processor_connect,
                b"C processor",
                json.dumps(list(PROCESSING_FEATURES)).encode(),
                str(endpoint).encode(),
            )
            session3 = provider.begin()
            offer3 = c_event(connection)
            assert offer3["event"] == "offer" and offer3["session"] == session3, offer3
            c_request(connection, op="accept", session=session3)
            target3 = provider.next_event(3000)
            assert target3["event"] == "target_updated" and target3["captured"] is True, target3

            provider.complete(session3, {"text": "raw c draft", "submit": False})
            status3 = c_event(connection)
            assert status3["event"] == "status" and status3["status"]["code"] == "formatting", status3

            c_proc_ev = c_event(c_processor)
            assert c_proc_ev["event"] == "process_session", c_proc_ev
            assert c_proc_ev["session"] == session3, c_proc_ev
            c_request(
                c_processor,
                op="complete",
                session=session3,
                transcript={"text": "Refined C draft.", "submit": False},
            )
            tx3 = c_event(connection)
            while tx3 is not None and tx3["event"] == "status":
                tx3 = c_event(connection)
            assert tx3["event"] == "transcript", tx3
            assert tx3["transcript"] == {"text": "Refined C draft.", "submit": False}, tx3

            c_request(connection, op="ack", session=session3, applied=True)
            fin3 = provider.next_event(3000)
            assert fin3["event"] == "finished" and fin3["applied"] is True, fin3
        else:
            session = provider.begin()
            target_ev = provider.next_event(3000)
            assert target_ev["event"] == "target_updated" and target_ev["captured"] is False
            provider.visualization(session, {"level": 0.5})
            provider.cancel(session, code="user_cancelled")

            py_processor = Provider.connect_processor(
                "Python LLM processor",
                endpoint=str(endpoint),
                features=list(PROCESSING_FEATURES),
            )
            assert py_processor.role == "processor", py_processor.role
            c_processor = call(
                lib.dictation_processor_connect,
                b"C processor",
                json.dumps(list(PROCESSING_FEATURES)).encode(),
                str(endpoint).encode(),
            )

        print("Python/PyO3 and C/cbindgen DDP 0.1 socket E2E passed")
    finally:
        if py_processor:
            py_processor.close()
        if provider:
            provider.close()
        if c_processor:
            lib.dictation_close(c_processor)
        if connection:
            lib.dictation_close(connection)
        broker.terminate()
        broker.wait(timeout=10)
