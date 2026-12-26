"""Real GTK/AT-SPI focus routing in a private, software-rendered Wayland desktop (DDP 0.1)."""
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


class UnixNdjsonClient:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(str(path))
        self.buf = b""
        self.next_id = 1

    def send_command(self, op, **fields):
        req_id = self.next_id
        self.next_id += 1
        frame = {"id": req_id, "op": op, **fields}
        self.sock.sendall((json.dumps(frame) + "\n").encode("utf-8"))
        while True:
            msg = self.recv_message(timeout=5.0)
            if msg is None:
                raise RuntimeError(f"timed out waiting for reply to {op}")
            if msg.get("id") == req_id:
                if "error" in msg:
                    raise RuntimeError(f"{op} failed: {msg['error']}")
                return msg["ok"]

    def recv_message(self, timeout=5.0):
        deadline = time.monotonic() + timeout
        while b"\n" not in self.buf:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self.sock.settimeout(remaining)
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                return None
            if not chunk:
                raise RuntimeError("broker disconnected")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line.decode("utf-8"))

    def close(self):
        self.sock.close()


if "--gtk" in sys.argv:
    import gi

    gi.require_version("Gtk", "4.0")
    from gi.repository import GLib, Gtk

    endpoint_path = Path(os.environ["DICTATION_API_HOME"]) / "endpoint.json"
    ep = json.loads(endpoint_path.read_text(encoding="utf-8"))
    consumer_sock = ep["consumer"]
    worker_error = []

    app = Gtk.Application(application_id="org.dictationapi.FocusFixture")

    def consumer_loop():
        client = None
        try:
            client = UnixNdjsonClient(consumer_sock)
            hello = client.send_command(
                "hello",
                major=0,
                minor=1,
                application={
                    "id": "org.dictationapi.FocusFixture",
                    "name": "Dictation focus fixture",
                },
                features=[],
            )
            assert hello["major"] == 0, hello
            deadline = time.monotonic() + 25.0
            while time.monotonic() < deadline:
                msg = client.recv_message(timeout=0.5)
                if msg is None:
                    continue
                ev = msg.get("event")
                if ev == "offer":
                    client.send_command("accept", session=msg["session"])
                elif ev == "transcript":
                    assert msg["transcript"]["text"] == "native focus transcript", msg
                    client.send_command("ack", session=msg["session"], applied=True)
                    break
        except Exception as exc:
            worker_error.append(exc)
        finally:
            if client is not None:
                client.close()
            GLib.idle_add(app.quit)

    def activate(application):
        window = Gtk.ApplicationWindow(application=application, title="Dictation focus fixture")
        window.set_child(Gtk.Entry(text="original input"))
        window.present()
        threading.Thread(target=consumer_loop, daemon=True).start()

    app.connect("activate", activate)
    app.run([])
    if worker_error:
        raise worker_error[0]
    raise SystemExit(0)

root = Path(__file__).resolve().parent.parent
broker_exe = os.environ.get("DICTATION_BROKER_EXE") or str(root / "target/debug/dictation-broker")
processes = []
with tempfile.TemporaryDirectory(prefix="dictation-wayland-") as temporary:
    home = Path(temporary)
    runtime = home / "runtime"
    runtime.mkdir(mode=0o700)
    env = {
        **os.environ,
        "XDG_RUNTIME_DIR": str(runtime),
        "DICTATION_API_HOME": str(home / "broker"),
        "WLR_BACKENDS": "headless",
        "WLR_RENDERER": "pixman",
        "WLR_LIBINPUT_NO_DEVICES": "1",
        "GTK_A11Y": "atspi",
        "GDK_BACKEND": "wayland",
        "SWAYSOCK": str(runtime / "sway.sock"),
    }
    env.pop("DISPLAY", None)
    env["GIO_USE_VFS"] = "local"
    env["GTK_USE_PORTAL"] = "0"
    # Bypass the distribution wrapper's preference for the host systemd bus broker.
    # The private desktop uses dbus-daemon and must never use the host's runtime socket.
    dbus = shutil.which("dbus-daemon")
    sway = shutil.which("sway")
    wayvnc = shutil.which("wayvnc")
    env["PATH"] = str(Path(dbus).parent)

    def spawn(args, **options):
        process = subprocess.Popen(args, env=env, start_new_session=True, **options)
        processes.append(process)
        return process

    def wait_for(predicate, description):
        deadline = time.monotonic() + 15
        while not predicate():
            if time.monotonic() > deadline:
                raise RuntimeError(f"Timed out waiting for {description}")
            time.sleep(0.02)

    try:
        session_config = home / "session.conf"
        session_config.write_text(
            f'<busconfig><type>session</type><listen>unix:tmpdir={runtime}</listen>'
            '<auth>EXTERNAL</auth><policy context="default"><allow send_destination="*"/>'
            '<allow receive_sender="*"/><allow own="*"/></policy></busconfig>'
        )
        daemon = spawn(
            [dbus, "--config-file=" + str(session_config), "--nofork", "--print-address=1"],
            stdout=subprocess.PIPE,
            text=True,
        )
        env["DBUS_SESSION_BUS_ADDRESS"] = daemon.stdout.readline().strip()
        atspi = Path(os.environ["DICTATION_TEST_ATSPI"])
        launcher = atspi / "libexec/.at-spi-bus-launcher-wrapped"
        spawn([str(launcher), "--launch-immediately"])
        config = home / "sway.conf"
        config.write_text("output * resolution 1024x768\nxwayland disable\nseat seat0 fallback true\n")
        with (home / "sway.log").open("w+") as log:
            spawn([sway, "--unsupported-gpu", "-c", str(config)], stdout=log, stderr=log)
            wait_for(
                lambda: any(p.is_socket() for p in runtime.glob("wayland-*")),
                "private Wayland socket",
            )
            env["WAYLAND_DISPLAY"] = next(
                p.name for p in runtime.glob("wayland-*") if p.is_socket()
            )
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            spawn([wayvnc, "127.0.0.1", str(port)], stdout=log, stderr=log)
            viewers = []

            def connect_viewer():
                try:
                    conn = socket.create_connection(("127.0.0.1", port), timeout=0.2)
                except OSError:
                    return False
                viewers.append(conn)
                return True

            wait_for(connect_viewer, "virtual keyboard server")
            viewer = viewers[0]

            def receive(count):
                data = b""
                while len(data) < count:
                    data += viewer.recv(count - len(data))
                return data

            receive(12)
            viewer.sendall(b"RFB 003.008\n")
            security = receive(receive(1)[0])
            assert 1 in security
            viewer.sendall(b"\x01")
            assert receive(4) == b"\0\0\0\0"
            viewer.sendall(b"\x01")
            header = receive(24)
            receive(struct.unpack(">I", header[20:24])[0])

            spawn([broker_exe, "run"])
            endpoint_path = home / "broker/endpoint.json"
            wait_for(endpoint_path.exists, "broker endpoint")
            ep = json.loads(endpoint_path.read_text(encoding="utf-8"))
            assert ep["major"] == 0 and ep["minor"] >= 1, ep
            assert ep["transport"] == "unix", ep
            assert ep.get("consumer") and ep.get("provider"), ep

            gtk = spawn([sys.executable, __file__, "--gtk"])
            provider = UnixNdjsonClient(ep["provider"])
            try:
                hello = provider.send_command(
                    "hello",
                    major=0,
                    minor=1,
                    name="Native focus validation",
                    features=[],
                )
                assert hello["major"] == 0, hello

                deadline = time.monotonic() + 20.0
                confirmed = False
                while time.monotonic() < deadline:
                    session = provider.send_command("begin")["session"]
                    target_ev = provider.recv_message(timeout=3.0)
                    assert target_ev and target_ev.get("event") == "target_updated", target_ev
                    if target_ev.get("captured"):
                        target = target_ev.get("target") or {}
                        assert target.get("id") == "org.dictationapi.FocusFixture", target_ev
                        assert "process_id" not in target, target_ev
                        provider.send_command(
                            "complete",
                            session=session,
                            transcript={"text": "native focus transcript", "submit": False},
                        )
                        fin = provider.recv_message(timeout=5.0)
                        assert fin and fin.get("event") == "finished" and fin.get("applied") is True, fin
                        confirmed = True
                        break
                    provider.send_command("cancel", session=session)
                    time.sleep(0.05)

                if not confirmed:
                    raise RuntimeError("native focus not observed within 20 seconds")
            finally:
                provider.close()

            assert gtk.wait(timeout=10) == 0
            viewer.close()
            print("Linux Wayland + GTK + AT-SPI native focus DDP 0.1 E2E passed")
    finally:
        for process in reversed(processes):
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        for process in processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
