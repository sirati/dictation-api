import type { ApplicationInfo, ConsumerEvent, DictationContext, EndReply, LiveTranscript, LiveTranscriptEdit, ProviderEvent, ProviderRole, ProviderStatus, Role, SessionSnapshot, Transcript, VisualizationFrame } from '../generated/protocol.js';
export type { ActiveStatusReply, ApiError, ApplicationInfo, BeginReply, ConsumerCommand, ConsumerEvent, ConsumerReply, ConsumerRequest, ContextItem, DictationContext, DisconnectedEvent, EmptyOk, EndReply, EndedEvent, Endpoint, ErrorResponse, HelloReply, LiveTranscript, LiveTranscriptEdit, ProviderCommand, ProviderEvent, ProviderReply, ProviderRequest, ProviderRole, ProviderStatus, Role, SessionPhase, SessionSnapshot, SessionStatus, Transcript, Transport, VisualizationFrame, } from '../generated/protocol.js';
export declare const PROTOCOL_MAJOR: 0;
export declare const PROTOCOL_MINOR: 1;
export declare const CORE_FEATURES: readonly ["visualization", "live_transcript", "live_transcript_edit", "end_intent", "context"];
export declare const PROCESSING_FEATURES: readonly ["live_transcript", "live_transcript_edit", "context"];
export declare const DEFAULT_SECURITY_LEVELS: readonly ["online", "offline"];
export declare class DictationError extends Error {
    readonly code: string;
    constructor(code: string, message: string);
}
export declare class DictationApiError extends DictationError {
    readonly brokerMessage: string;
    constructor(code: string, brokerMessage: string);
}
export declare class DictationDisconnectedError extends DictationError {
    constructor(message?: string);
}
export declare class DictationTimeoutError extends DictationError {
    constructor(message?: string);
}
export declare function isDictationApiError(err: unknown): err is DictationApiError;
export declare function parseNativeError(err: unknown): Error;
export interface ConnectOptions {
    endpoint?: string;
    socketPath?: string;
    features?: readonly string[];
    minSecurity?: string | null;
}
export type ProviderConnectOptions = ConnectOptions & {
    role?: ProviderRole;
};
/** Low-level local IPC connection to the Broker's Consumer or Provider endpoint. */
export declare class Connection {
    private readonly connection;
    protected closed: boolean;
    constructor(role: Role, options?: {
        endpoint?: string;
        socketPath?: string;
    } | string);
    request<T = Record<string, unknown>>(request: Record<string, unknown>): Promise<T>;
    nextRawEvent(timeoutMs?: number): Promise<Record<string, unknown> | null>;
    close(): void;
}
/** High-level DDP 0.1 Consumer client (performs `hello` on `connect`). */
export declare class Consumer extends Connection {
    private _protocolMinor;
    private _features;
    private _securityLevels;
    protected constructor(options?: ConnectOptions);
    get protocolMinor(): number;
    get features(): readonly string[];
    get securityLevels(): readonly string[];
    static connect(application: ApplicationInfo, options?: ConnectOptions): Promise<Consumer>;
    hasFeature(feature: string): boolean;
    setSecurity(minSecurity: string | null): Promise<void>;
    start(context?: DictationContext | null, options?: {
        minSecurity?: string | null;
    }): Promise<SessionSnapshot>;
    accept(session: string, context?: DictationContext | null): Promise<SessionSnapshot>;
    decline(session: string, options?: {
        minSecurity?: string | null;
    }): Promise<void>;
    queryActive(): Promise<boolean>;
    claim(context?: DictationContext | null, options?: {
        minSecurity?: string | null;
    }): Promise<SessionSnapshot>;
    context(session: string, context: DictationContext | null): Promise<void>;
    liveTranscriptEdit(session: string, edit: LiveTranscriptEdit): Promise<void>;
    end(session: string): Promise<EndReply>;
    ack(session: string, applied: boolean, message?: string | null): Promise<void>;
    cancel(session: string, code?: string | null, message?: string | null): Promise<void>;
    nextEvent(timeoutMs?: number): Promise<ConsumerEvent | null>;
    events(): AsyncGenerator<ConsumerEvent>;
}
/** High-level DDP 0.1 Provider client (performs `hello` on `connect`). */
export declare class Provider extends Connection {
    readonly role: ProviderRole;
    private _protocolMinor;
    private _features;
    private _securityLevels;
    protected constructor(options?: ProviderConnectOptions);
    get protocolMinor(): number;
    get features(): readonly string[];
    get securityLevels(): readonly string[];
    static connect(name: string, options?: ProviderConnectOptions): Promise<Provider>;
    static connectProcessor(name: string, options?: ConnectOptions): Promise<Provider>;
    hasFeature(feature: string): boolean;
    begin(): Promise<string>;
    startResult(session: string, accepted: boolean, message?: string | null): Promise<void>;
    visualization(session: string, frame: VisualizationFrame): Promise<void>;
    liveTranscript(session: string, transcript: LiveTranscript): Promise<void>;
    status(session: string, status: ProviderStatus): Promise<void>;
    heartbeat(session: string): Promise<void>;
    resolveEnd(session: string, requestId: number, accepted: boolean, code?: string | null, message?: string | null): Promise<void>;
    complete(session: string, transcript: Transcript, options?: {
        postProcess?: boolean;
    }): Promise<void>;
    cancel(session: string, code?: string | null, message?: string | null): Promise<void>;
    nextEvent(timeoutMs?: number): Promise<ProviderEvent | null>;
    events(): AsyncGenerator<ProviderEvent>;
}
