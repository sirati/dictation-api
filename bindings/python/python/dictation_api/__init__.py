"""Two-sided DDP 0.1 dictation SDK. Blocking operations release Python's GIL."""

import json
import time

from ._native import BrokerConnection

PROTOCOL_MAJOR = 0
PROTOCOL_MINOR = 1
CORE_FEATURES = (
    "visualization",
    "live_transcript",
    "live_transcript_edit",
    "end_intent",
    "context",
)
PROCESSING_FEATURES = ("live_transcript", "live_transcript_edit", "context")
DEFAULT_SECURITY_LEVELS = ("online", "offline")

_API_ERROR_PREFIX = "DDP_API_ERROR:"
_DISCONNECTED_PREFIX = "DDP_DISCONNECTED:"
_TIMEOUT_PREFIX = "DDP_TIMEOUT:"

_CONSUMER_EVENTS = frozenset({
    "offer",
    "visualization",
    "live_transcript",
    "status",
    "transcript",
    "ended",
    "active_cleared",
    "disconnected",
})

_PROVIDER_EVENTS = frozenset({
    "start_session",
    "process_session",
    "target_updated",
    "context",
    "live_transcript_edit",
    "end_requested",
    "finished",
    "ended",
    "disconnected",
})


class DictationError(Exception):
    """Base exception for DDP 0.1 client errors."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class DictationBrokerError(DictationError):
    """Structured Broker ApiError with machine-readable code."""

    def __init__(self, code, message):
        super().__init__(code, f"{code}: {message}")
        self.message = message
        self.broker_message = message


class DictationDisconnectedError(DictationError):
    """Raised when the Broker connection closes unexpectedly."""

    def __init__(self, message="broker disconnected"):
        super().__init__("disconnected", message)


class DictationTimeoutError(DictationError):
    """Raised when a Broker request times out."""

    def __init__(self, message="broker request timed out"):
        super().__init__("timeout", message)


def _convert_native_error(exc):
    raw = str(exc)
    if raw.startswith(_API_ERROR_PREFIX):
        payload = raw[len(_API_ERROR_PREFIX):]
        try:
            data = json.loads(payload)
            if (
                isinstance(data, dict)
                and isinstance(data.get("code"), str)
                and isinstance(data.get("message"), str)
            ):
                return DictationBrokerError(data["code"], data["message"])
        except ValueError:
            pass
        return DictationError("api_error", payload or raw)
    if raw.startswith(_DISCONNECTED_PREFIX):
        detail = raw[len(_DISCONNECTED_PREFIX):].strip()
        return DictationDisconnectedError(detail or "broker disconnected")
    if raw.startswith(_TIMEOUT_PREFIX):
        detail = raw[len(_TIMEOUT_PREFIX):].strip()
        return DictationTimeoutError(detail or "broker request timed out")
    return DictationError("native_error", raw)


class Connection:
    """Low-level local IPC connection to the Broker's Consumer or Provider endpoint."""

    def __init__(self, role, endpoint=None, *, socket_path=None):
        self._role = role
        self._closed = False
        try:
            if socket_path is not None:
                self._connection = BrokerConnection.connect_path(role, str(socket_path))
            else:
                ep = None if endpoint is None else str(endpoint)
                self._connection = BrokerConnection(role, ep)
        except RuntimeError as exc:
            raise _convert_native_error(exc) from None

    @property
    def role(self):
        return self._role

    def request_raw(self, payload):
        try:
            reply = self._connection.request(json.dumps(payload))
            return json.loads(reply)
        except RuntimeError as exc:
            raise _convert_native_error(exc) from None

    def request(self, **request):
        return self.request_raw(request)

    def next_raw_event(self, timeout_ms=1000):
        clamped = max(0, min(0xFFFFFFFF, int(timeout_ms)))
        try:
            event = self._connection.next_event(clamped)
        except RuntimeError as exc:
            raise _convert_native_error(exc) from None
        return None if event is None else json.loads(event)

    def next_event(self, timeout_ms=1000):
        return self.next_raw_event(timeout_ms)

    def close(self):
        self._closed = True
        self._connection.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class Consumer(Connection):
    """High-level DDP 0.1 Consumer client (performs `hello` on initialization)."""

    def __init__(
        self,
        application,
        endpoint=None,
        *,
        features=None,
        min_security=None,
        socket_path=None,
    ):
        super().__init__("consumer", endpoint=endpoint, socket_path=socket_path)
        self.protocol_minor = 0
        self.features = ()
        self.security_levels = DEFAULT_SECURITY_LEVELS
        try:
            req = {
                "op": "hello",
                "major": PROTOCOL_MAJOR,
                "minor": PROTOCOL_MINOR,
                "application": application,
            }
            if features:
                req["features"] = list(features)
            if min_security is not None:
                req["min_security"] = min_security
            reply = self.request_raw(req)
            if reply.get("major") != PROTOCOL_MAJOR:
                raise DictationError(
                    "unsupported_version",
                    f"unsupported broker major version {reply.get('major')}",
                )
            self.protocol_minor = int(reply["minor"])
            self.features = tuple(reply["features"])
            self.security_levels = tuple(
                reply.get("security_levels") or DEFAULT_SECURITY_LEVELS
            )
        except Exception:
            self.close()
            raise

    @classmethod
    def connect(
        cls,
        application,
        endpoint=None,
        *,
        features=None,
        min_security=None,
        socket_path=None,
    ):
        return cls(
            application,
            endpoint=endpoint,
            features=features,
            min_security=min_security,
            socket_path=socket_path,
        )

    def has_feature(self, feature):
        return feature in self.features

    def set_security(self, min_security):
        self.request_raw({"op": "set_security", "min_security": min_security})

    def start(self, context=None, *, min_security=None):
        payload = {"op": "start"}
        if context is not None:
            payload["context"] = context
        if min_security is not None:
            payload["min_security"] = min_security
        return self.request_raw(payload)

    def accept(self, session, context=None):
        payload = {"op": "accept", "session": session}
        if context is not None:
            payload["context"] = context
        return self.request_raw(payload)

    def decline(self, session, *, min_security=None):
        payload = {"op": "decline", "session": session}
        if min_security is not None:
            payload["min_security"] = min_security
        self.request_raw(payload)

    def query_active(self):
        return bool(self.request_raw({"op": "query_active"})["active"])

    def claim(self, context=None, *, min_security=None):
        payload = {"op": "claim"}
        if context is not None:
            payload["context"] = context
        if min_security is not None:
            payload["min_security"] = min_security
        return self.request_raw(payload)

    def context(self, session, context):
        self.request_raw({"op": "context", "session": session, "context": context})

    def live_transcript_edit(
        self,
        session,
        edit=None,
        *,
        edit_revision=None,
        base_revision=None,
        text=None,
    ):
        if edit is None:
            if edit_revision is None or base_revision is None or text is None:
                raise ValueError(
                    "live_transcript_edit requires either edit dict or "
                    "edit_revision, base_revision, and text"
                )
            edit = {
                "edit_revision": edit_revision,
                "base_revision": base_revision,
                "text": text,
            }
        self.request_raw({"op": "live_transcript_edit", "session": session, "edit": edit})

    def end(self, session):
        return self.request_raw({"op": "end", "session": session})

    def ack(self, session, applied, message=None):
        payload = {"op": "ack", "session": session, "applied": bool(applied)}
        if message is not None:
            payload["message"] = message
        self.request_raw(payload)

    def cancel(self, session, code=None, message=None):
        payload = {"op": "cancel", "session": session}
        if code is not None:
            payload["code"] = code
        if message is not None:
            payload["message"] = message
        self.request_raw(payload)

    def next_event(self, timeout_ms=1000):
        deadline = time.monotonic() + max(0.0, float(timeout_ms) / 1000.0)
        while True:
            remaining_ms = max(0, int((deadline - time.monotonic()) * 1000.0))
            event = self.next_raw_event(remaining_ms)
            if event is None:
                return None
            name = event.get("event")
            if not isinstance(name, str):
                raise DictationError("invalid_response", "event missing string 'event' field")
            if name not in _CONSUMER_EVENTS:
                continue
            return event

    def events(self, timeout_ms=1000):
        while not self._closed:
            try:
                event = self.next_event(timeout_ms)
            except DictationDisconnectedError:
                if self._closed:
                    return
                raise
            if event is None:
                continue
            yield event
            if event.get("event") == "disconnected":
                return


class Provider(Connection):
    """High-level DDP 0.1 Provider client (performs `hello` on initialization)."""

    def __init__(
        self,
        name,
        endpoint=None,
        *,
        role="capture",
        features=None,
        socket_path=None,
    ):
        super().__init__("provider", endpoint=endpoint, socket_path=socket_path)
        self._provider_role = "capture" if role is None else role
        self.protocol_minor = 0
        self.features = ()
        self.security_levels = DEFAULT_SECURITY_LEVELS
        try:
            req = {
                "op": "hello",
                "major": PROTOCOL_MAJOR,
                "minor": PROTOCOL_MINOR,
                "name": name,
            }
            if role is not None:
                req["role"] = role
            if features:
                req["features"] = list(features)
            reply = self.request_raw(req)
            if reply.get("major") != PROTOCOL_MAJOR:
                raise DictationError(
                    "unsupported_version",
                    f"unsupported broker major version {reply.get('major')}",
                )
            self.protocol_minor = int(reply["minor"])
            self.features = tuple(reply["features"])
            self.security_levels = tuple(
                reply.get("security_levels") or DEFAULT_SECURITY_LEVELS
            )
        except Exception:
            self.close()
            raise

    @property
    def role(self):
        return self._provider_role

    @classmethod
    def connect(
        cls,
        name,
        endpoint=None,
        *,
        role="capture",
        features=None,
        socket_path=None,
    ):
        return cls(
            name,
            endpoint=endpoint,
            role=role,
            features=features,
            socket_path=socket_path,
        )

    @classmethod
    def connect_processor(
        cls,
        name,
        endpoint=None,
        *,
        features=None,
        socket_path=None,
    ):
        return cls(
            name,
            endpoint=endpoint,
            role="processor",
            features=features,
            socket_path=socket_path,
        )

    def has_feature(self, feature):
        return feature in self.features

    def begin(self):
        return self.request_raw({"op": "begin"})["session"]

    def start_result(self, session, accepted, message=None):
        payload = {"op": "start_result", "session": session, "accepted": bool(accepted)}
        if message is not None:
            payload["message"] = message
        self.request_raw(payload)

    def visualization(self, session, frame=None, *, level=None, bands=None):
        if frame is None:
            if level is None:
                raise ValueError("visualization requires either frame or level")
            frame = {"level": level}
            if bands is not None:
                frame["bands"] = list(bands)
        self.request_raw({"op": "visualization", "session": session, "frame": frame})

    def live_transcript(
        self,
        session,
        transcript=None,
        *,
        revision=None,
        stable="",
        tentative="",
        acked_edit_revision=None,
    ):
        if transcript is None:
            if revision is None:
                raise ValueError("live_transcript requires either transcript or revision")
            transcript = {
                "revision": revision,
                "stable": stable,
                "tentative": tentative,
            }
            if acked_edit_revision is not None:
                transcript["acked_edit_revision"] = acked_edit_revision
        elif acked_edit_revision is not None:
            transcript = dict(transcript)
            transcript["acked_edit_revision"] = acked_edit_revision
        self.request_raw({"op": "live_transcript", "session": session, "transcript": transcript})

    def status(
        self,
        session,
        status=None,
        *,
        phase=None,
        state=None,
        code=None,
        retry_after_ms=None,
        message=None,
    ):
        if status is None:
            if phase is None or state is None:
                raise ValueError("status requires either status dict or phase and state")
            status = {"phase": phase, "state": state}
            if code is not None:
                status["code"] = code
            if retry_after_ms is not None:
                status["retry_after_ms"] = retry_after_ms
            if message is not None:
                status["message"] = message
        self.request_raw({"op": "status", "session": session, "status": status})

    def heartbeat(self, session):
        self.request_raw({"op": "heartbeat", "session": session})

    def resolve_end(self, session, request_id, accepted, code=None, message=None):
        payload = {
            "op": "resolve_end",
            "session": session,
            "request_id": request_id,
            "accepted": bool(accepted),
        }
        if code is not None:
            payload["code"] = code
        if message is not None:
            payload["message"] = message
        self.request_raw(payload)

    def complete(
        self,
        session,
        transcript=None,
        submit=False,
        *,
        text=None,
        acked_edit_revision=None,
        post_process=None,
    ):
        if isinstance(transcript, dict):
            payload_transcript = dict(transcript)
            if acked_edit_revision is not None:
                payload_transcript["acked_edit_revision"] = acked_edit_revision
        else:
            actual_text = transcript if isinstance(transcript, str) else text
            if actual_text is None:
                raise ValueError("complete requires a transcript dict or text string")
            payload_transcript = {"text": actual_text, "submit": bool(submit)}
            if acked_edit_revision is not None:
                payload_transcript["acked_edit_revision"] = acked_edit_revision
        payload = {"op": "complete", "session": session, "transcript": payload_transcript}
        if post_process is not None:
            payload["post_process"] = bool(post_process)
        self.request_raw(payload)

    def cancel(self, session, code=None, message=None):
        payload = {"op": "cancel", "session": session}
        if code is not None:
            payload["code"] = code
        if message is not None:
            payload["message"] = message
        self.request_raw(payload)

    def next_event(self, timeout_ms=1000):
        deadline = time.monotonic() + max(0.0, float(timeout_ms) / 1000.0)
        while True:
            remaining_ms = max(0, int((deadline - time.monotonic()) * 1000.0))
            event = self.next_raw_event(remaining_ms)
            if event is None:
                return None
            name = event.get("event")
            if not isinstance(name, str):
                raise DictationError("invalid_response", "event missing string 'event' field")
            if name not in _PROVIDER_EVENTS:
                continue
            return event

    def events(self, timeout_ms=1000):
        while not self._closed:
            try:
                event = self.next_event(timeout_ms)
            except DictationDisconnectedError:
                if self._closed:
                    return
                raise
            if event is None:
                continue
            yield event
            if event.get("event") == "disconnected":
                return


__all__ = [
    "PROTOCOL_MAJOR",
    "PROTOCOL_MINOR",
    "CORE_FEATURES",
    "PROCESSING_FEATURES",
    "DEFAULT_SECURITY_LEVELS",
    "DictationError",
    "DictationBrokerError",
    "DictationDisconnectedError",
    "DictationTimeoutError",
    "Connection",
    "Consumer",
    "Provider",
]
