export type Transport = "unix" | "named_pipe";
export type Role = "consumer" | "provider";
export type Endpoint = {
    major: number;
    minor: number;
    transport: Transport;
    consumer?: string | null;
    provider?: string | null;
};
export type ApplicationInfo = {
    id: string;
    name: string;
    icon_png?: string | null;
};
export type VisualizationFrame = {
    level: number;
    bands?: Array<number> | null;
};
export type LiveTranscript = {
    revision: number;
    stable: string;
    tentative: string;
    acked_edit_revision?: number | null;
};
export type LiveTranscriptEdit = {
    edit_revision: number;
    base_revision: number;
    text: string;
};
export type SessionPhase = "capturing" | "processing";
export type ProviderStatus = {
    phase: SessionPhase;
    state: string;
    code?: string | null;
    retry_after_ms?: number | null;
    message?: string | null;
};
export type SessionStatus = {
    phase: SessionPhase;
    state: string;
    stalled: boolean;
    code?: string | null;
    retry_after_ms?: number | null;
    message?: string | null;
};
export type Transcript = {
    text: string;
    submit: boolean;
    acked_edit_revision?: number | null;
};
export type ContextItem = {
    kind: string;
    role?: string | null;
    label?: string | null;
    language?: string | null;
    text: string;
};
export type DictationContext = {
    field_kind?: string | null;
    language?: string | null;
    location?: string | null;
    title?: string | null;
    summary?: string | null;
    before_cursor?: string | null;
    selected?: string | null;
    after_cursor?: string | null;
    items?: Array<ContextItem> | null;
    vocabulary?: Array<string> | null;
};
export type ApiError = {
    code: string;
    message: string;
};
export type HelloReply = {
    major: number;
    minor: number;
    features: Array<string>;
    security_levels?: Array<string> | null;
};
export type EmptyOk = Record<string, never>;
export type ErrorResponse = {
    id: number;
    error: ApiError;
};
export type EndedEvent = {
    session: string;
    code: string;
    message?: string | null;
};
export type DisconnectedEvent = {
    code: string;
    message?: string | null;
};
export type SessionSnapshot = {
    session: string;
    provider: string;
    security_level?: string | null;
    features: Array<string>;
    status: SessionStatus;
    latest_transcript?: LiveTranscript | null;
    last_edit_revision?: number | null;
};
export type ActiveStatusReply = {
    active: boolean;
};
export type EndReply = {
    accepted: boolean;
    code?: string | null;
    message?: string | null;
};
export type ConsumerRequest = {
    "op": "hello";
    major: number;
    minor: number;
    application: ApplicationInfo;
    features?: Array<string>;
    min_security?: string | null;
} | {
    "op": "set_security";
    /**
     * Required on the wire even when `null` (clears standing `min_security`).
     */
    min_security: string | null;
} | {
    "op": "start";
    context?: DictationContext | null;
    min_security?: string | null;
} | {
    "op": "accept";
    session: string;
    context?: DictationContext | null;
} | {
    "op": "decline";
    session: string;
    min_security?: string | null;
} | {
    "op": "query_active";
} | {
    "op": "claim";
    context?: DictationContext | null;
    min_security?: string | null;
} | {
    "op": "context";
    session: string;
    /**
     * Required on the wire even when `null` (clears context).
     */
    context: DictationContext | null;
} | {
    "op": "live_transcript_edit";
    session: string;
    edit: LiveTranscriptEdit;
} | {
    "op": "end";
    session: string;
} | {
    "op": "ack";
    session: string;
    applied: boolean;
    message?: string | null;
} | {
    "op": "cancel";
    session: string;
    code?: string | null;
    message?: string | null;
};
export type ConsumerCommand = {
    id: number;
} & ({
    "op": "hello";
    major: number;
    minor: number;
    application: ApplicationInfo;
    features?: Array<string>;
    min_security?: string | null;
} | {
    "op": "set_security";
    /**
     * Required on the wire even when `null` (clears standing `min_security`).
     */
    min_security: string | null;
} | {
    "op": "start";
    context?: DictationContext | null;
    min_security?: string | null;
} | {
    "op": "accept";
    session: string;
    context?: DictationContext | null;
} | {
    "op": "decline";
    session: string;
    min_security?: string | null;
} | {
    "op": "query_active";
} | {
    "op": "claim";
    context?: DictationContext | null;
    min_security?: string | null;
} | {
    "op": "context";
    session: string;
    /**
     * Required on the wire even when `null` (clears context).
     */
    context: DictationContext | null;
} | {
    "op": "live_transcript_edit";
    session: string;
    edit: LiveTranscriptEdit;
} | {
    "op": "end";
    session: string;
} | {
    "op": "ack";
    session: string;
    applied: boolean;
    message?: string | null;
} | {
    "op": "cancel";
    session: string;
    code?: string | null;
    message?: string | null;
});
export type ConsumerReply = HelloReply | SessionSnapshot | ActiveStatusReply | EndReply | EmptyOk;
export type ConsumerEvent = {
    "event": "offer";
    session: string;
    provider: string;
    security_level?: string | null;
    features: Array<string>;
} | {
    "event": "visualization";
    session: string;
    frame: VisualizationFrame;
} | {
    "event": "live_transcript";
    session: string;
    transcript: LiveTranscript;
} | {
    "event": "status";
    session: string;
    status: SessionStatus;
} | {
    "event": "transcript";
    session: string;
    transcript: Transcript;
} | {
    "event": "ended";
    session: string;
    code: string;
    message?: string | null;
} | {
    "event": "active_cleared";
} | {
    "event": "disconnected";
    code: string;
    message?: string | null;
};
export type ProviderRole = "capture" | "processor";
export type BeginReply = {
    session: string;
};
export type ProviderRequest = {
    "op": "hello";
    major: number;
    minor: number;
    name: string;
    role?: ProviderRole | null;
    features?: Array<string>;
} | {
    "op": "begin";
} | {
    "op": "start_result";
    session: string;
    accepted: boolean;
    message?: string | null;
} | {
    "op": "visualization";
    session: string;
    frame: VisualizationFrame;
} | {
    "op": "live_transcript";
    session: string;
    transcript: LiveTranscript;
} | {
    "op": "status";
    session: string;
    status: ProviderStatus;
} | {
    "op": "heartbeat";
    session: string;
} | {
    "op": "resolve_end";
    session: string;
    request_id: number;
    accepted: boolean;
    code?: string | null;
    message?: string | null;
} | {
    "op": "complete";
    session: string;
    transcript: Transcript;
    post_process?: boolean | null;
} | {
    "op": "cancel";
    session: string;
    code?: string | null;
    message?: string | null;
};
export type ProviderCommand = {
    id: number;
} & ({
    "op": "hello";
    major: number;
    minor: number;
    name: string;
    role?: ProviderRole | null;
    features?: Array<string>;
} | {
    "op": "begin";
} | {
    "op": "start_result";
    session: string;
    accepted: boolean;
    message?: string | null;
} | {
    "op": "visualization";
    session: string;
    frame: VisualizationFrame;
} | {
    "op": "live_transcript";
    session: string;
    transcript: LiveTranscript;
} | {
    "op": "status";
    session: string;
    status: ProviderStatus;
} | {
    "op": "heartbeat";
    session: string;
} | {
    "op": "resolve_end";
    session: string;
    request_id: number;
    accepted: boolean;
    code?: string | null;
    message?: string | null;
} | {
    "op": "complete";
    session: string;
    transcript: Transcript;
    post_process?: boolean | null;
} | {
    "op": "cancel";
    session: string;
    code?: string | null;
    message?: string | null;
});
export type ProviderReply = HelloReply | BeginReply | EmptyOk;
export type ProviderEvent = {
    "event": "start_session";
    session: string;
    captured: boolean;
    target?: ApplicationInfo | null;
    context?: DictationContext | null;
    features: Array<string>;
    reason?: string | null;
} | {
    "event": "process_session";
    session: string;
    transcript: Transcript;
    last_revision: number;
    captured: boolean;
    target?: ApplicationInfo | null;
    context?: DictationContext | null;
    latest_edit?: LiveTranscriptEdit | null;
    features: Array<string>;
} | {
    "event": "target_updated";
    session: string;
    captured: boolean;
    target?: ApplicationInfo | null;
    context?: DictationContext | null;
    features: Array<string>;
} | {
    "event": "context";
    session: string;
    /**
     * Required on the wire even when `null` (clears context).
     */
    context: DictationContext | null;
} | {
    "event": "live_transcript_edit";
    session: string;
    edit: LiveTranscriptEdit;
} | {
    "event": "end_requested";
    session: string;
    request_id: number;
} | {
    "event": "finished";
    session: string;
    applied: boolean;
    transcript?: Transcript | null;
    message?: string | null;
} | {
    "event": "ended";
    session: string;
    code: string;
    message?: string | null;
} | {
    "event": "disconnected";
    code: string;
    message?: string | null;
};
