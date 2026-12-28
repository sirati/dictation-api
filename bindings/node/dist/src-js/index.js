import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const native = require('../../native.cjs');
export const PROTOCOL_MAJOR = 0;
export const PROTOCOL_MINOR = 1;
export const CORE_FEATURES = [
    'visualization',
    'live_transcript',
    'live_transcript_edit',
    'end_intent',
    'context',
];
export const PROCESSING_FEATURES = [
    'live_transcript',
    'live_transcript_edit',
    'context',
];
export const DEFAULT_SECURITY_LEVELS = ['online', 'offline'];
const API_ERROR_PREFIX = 'DDP_API_ERROR:';
const DISCONNECTED_PREFIX = 'DDP_DISCONNECTED:';
const TIMEOUT_PREFIX = 'DDP_TIMEOUT:';
const CONSUMER_EVENT_NAMES = new Set([
    'offer',
    'visualization',
    'live_transcript',
    'status',
    'transcript',
    'ended',
    'active_cleared',
    'disconnected',
]);
const PROVIDER_EVENT_NAMES = new Set([
    'start_session',
    'process_session',
    'target_updated',
    'context',
    'live_transcript_edit',
    'end_requested',
    'finished',
    'ended',
    'disconnected',
]);
export class DictationError extends Error {
    code;
    constructor(code, message) {
        super(message);
        this.name = 'DictationError';
        this.code = code;
        Object.setPrototypeOf(this, new.target.prototype);
    }
}
export class DictationApiError extends DictationError {
    brokerMessage;
    constructor(code, brokerMessage) {
        super(code, `${code}: ${brokerMessage}`);
        this.name = 'DictationApiError';
        this.brokerMessage = brokerMessage;
        Object.setPrototypeOf(this, new.target.prototype);
    }
}
export class DictationDisconnectedError extends DictationError {
    constructor(message = 'broker disconnected') {
        super('disconnected', message);
        this.name = 'DictationDisconnectedError';
        Object.setPrototypeOf(this, new.target.prototype);
    }
}
export class DictationTimeoutError extends DictationError {
    constructor(message = 'broker request timed out') {
        super('timeout', message);
        this.name = 'DictationTimeoutError';
        Object.setPrototypeOf(this, new.target.prototype);
    }
}
export function isDictationApiError(err) {
    return err instanceof DictationApiError;
}
export function parseNativeError(err) {
    if (err instanceof DictationError) {
        return err;
    }
    const rawMessage = err instanceof Error
        ? err.message
        : typeof err === 'string'
            ? err
            : String(err);
    if (rawMessage.startsWith(API_ERROR_PREFIX)) {
        const jsonPart = rawMessage.slice(API_ERROR_PREFIX.length);
        try {
            const parsed = JSON.parse(jsonPart);
            if (typeof parsed.code === 'string' && typeof parsed.message === 'string') {
                return new DictationApiError(parsed.code, parsed.message);
            }
        }
        catch {
            // Fall through to generic DictationError when payload is not valid JSON.
        }
        return new DictationError('api_error', jsonPart || rawMessage);
    }
    if (rawMessage.startsWith(DISCONNECTED_PREFIX)) {
        const detail = rawMessage.slice(DISCONNECTED_PREFIX.length).trim();
        return new DictationDisconnectedError(detail || 'broker disconnected');
    }
    if (rawMessage.startsWith(TIMEOUT_PREFIX)) {
        const detail = rawMessage.slice(TIMEOUT_PREFIX.length).trim();
        return new DictationTimeoutError(detail || 'broker request timed out');
    }
    return err instanceof Error ? err : new DictationError('native_error', rawMessage);
}
/** Low-level local IPC connection to the Broker's Consumer or Provider endpoint. */
export class Connection {
    connection;
    closed = false;
    constructor(role, options) {
        try {
            if (typeof options === 'string') {
                this.connection = new native.BrokerConnection(role, options);
            }
            else if (options?.socketPath !== undefined) {
                this.connection = native.BrokerConnection.connectPath(role, options.socketPath);
            }
            else {
                this.connection = new native.BrokerConnection(role, options?.endpoint);
            }
        }
        catch (err) {
            throw parseNativeError(err);
        }
    }
    async request(request) {
        try {
            const raw = await this.connection.request(JSON.stringify(request));
            return JSON.parse(raw);
        }
        catch (err) {
            throw parseNativeError(err);
        }
    }
    async nextRawEvent(timeoutMs = 1000) {
        try {
            const clamped = Math.max(0, Math.min(0xffffffff, Math.floor(timeoutMs)));
            const raw = await this.connection.nextEvent(clamped);
            return raw == null ? null : JSON.parse(raw);
        }
        catch (err) {
            throw parseNativeError(err);
        }
    }
    close() {
        this.closed = true;
        this.connection.close();
    }
}
/** High-level DDP 0.1 Consumer client (performs `hello` on `connect`). */
export class Consumer extends Connection {
    _protocolMinor = 0;
    _features = [];
    _securityLevels = DEFAULT_SECURITY_LEVELS;
    constructor(options) {
        super('consumer', options);
    }
    get protocolMinor() {
        return this._protocolMinor;
    }
    get features() {
        return this._features;
    }
    get securityLevels() {
        return this._securityLevels;
    }
    static async connect(application, options) {
        const consumer = new Consumer(options);
        try {
            const req = {
                op: 'hello',
                major: PROTOCOL_MAJOR,
                minor: PROTOCOL_MINOR,
                application,
            };
            if (options?.features && options.features.length > 0) {
                req.features = [...options.features];
            }
            if (options?.minSecurity !== undefined) {
                req.min_security = options.minSecurity;
            }
            const reply = await consumer.request(req);
            if (reply.major !== PROTOCOL_MAJOR) {
                throw new DictationError('unsupported_version', `unsupported broker major version ${reply.major}`);
            }
            consumer._protocolMinor = reply.minor;
            consumer._features = Object.freeze([...reply.features]);
            consumer._securityLevels = Object.freeze([
                ...(reply.security_levels ?? DEFAULT_SECURITY_LEVELS),
            ]);
            return consumer;
        }
        catch (err) {
            consumer.close();
            throw err;
        }
    }
    hasFeature(feature) {
        return this._features.includes(feature);
    }
    async setSecurity(minSecurity) {
        await this.request({ op: 'set_security', min_security: minSecurity ?? null });
    }
    async start(context, options) {
        const req = { op: 'start' };
        if (context !== undefined) {
            req.context = context;
        }
        if (options?.minSecurity !== undefined) {
            req.min_security = options.minSecurity;
        }
        return this.request(req);
    }
    async accept(session, context) {
        const req = { op: 'accept', session };
        if (context !== undefined) {
            req.context = context;
        }
        return this.request(req);
    }
    async decline(session, options) {
        const req = { op: 'decline', session };
        if (options?.minSecurity !== undefined) {
            req.min_security = options.minSecurity;
        }
        await this.request(req);
    }
    async queryActive() {
        const reply = await this.request({ op: 'query_active' });
        return reply.active;
    }
    async claim(context, options) {
        const req = { op: 'claim' };
        if (context !== undefined) {
            req.context = context;
        }
        if (options?.minSecurity !== undefined) {
            req.min_security = options.minSecurity;
        }
        return this.request(req);
    }
    async context(session, context) {
        await this.request({ op: 'context', session, context: context ?? null });
    }
    async liveTranscriptEdit(session, edit) {
        await this.request({ op: 'live_transcript_edit', session, edit });
    }
    async end(session) {
        return this.request({ op: 'end', session });
    }
    async ack(session, applied, message) {
        const req = { op: 'ack', session, applied };
        if (message !== undefined) {
            req.message = message;
        }
        await this.request(req);
    }
    async cancel(session, code, message) {
        const req = { op: 'cancel', session };
        if (code !== undefined) {
            req.code = code;
        }
        if (message !== undefined) {
            req.message = message;
        }
        await this.request(req);
    }
    async nextEvent(timeoutMs = 1000) {
        const deadline = Date.now() + Math.max(0, timeoutMs);
        while (true) {
            const remaining = Math.max(0, deadline - Date.now());
            const raw = await this.nextRawEvent(remaining);
            if (raw === null) {
                return null;
            }
            const name = raw.event;
            if (typeof name !== 'string') {
                throw new DictationError('invalid_response', "event missing string 'event' field");
            }
            if (!CONSUMER_EVENT_NAMES.has(name)) {
                continue;
            }
            return raw;
        }
    }
    async *events() {
        while (!this.closed) {
            let event;
            try {
                event = await this.nextEvent(1000);
            }
            catch (err) {
                if (this.closed && err instanceof DictationDisconnectedError) {
                    return;
                }
                throw err;
            }
            if (event === null) {
                continue;
            }
            yield event;
            if (event.event === 'disconnected') {
                return;
            }
        }
    }
}
/** High-level DDP 0.1 Provider client (performs `hello` on `connect`). */
export class Provider extends Connection {
    role;
    _protocolMinor = 0;
    _features = [];
    _securityLevels = DEFAULT_SECURITY_LEVELS;
    constructor(options) {
        super('provider', options);
        this.role = options?.role ?? 'capture';
    }
    get protocolMinor() {
        return this._protocolMinor;
    }
    get features() {
        return this._features;
    }
    get securityLevels() {
        return this._securityLevels;
    }
    static async connect(name, options) {
        const provider = new Provider(options);
        try {
            const req = {
                op: 'hello',
                major: PROTOCOL_MAJOR,
                minor: PROTOCOL_MINOR,
                name,
            };
            if (options?.role !== undefined) {
                req.role = options.role;
            }
            if (options?.features && options.features.length > 0) {
                req.features = [...options.features];
            }
            const reply = await provider.request(req);
            if (reply.major !== PROTOCOL_MAJOR) {
                throw new DictationError('unsupported_version', `unsupported broker major version ${reply.major}`);
            }
            provider._protocolMinor = reply.minor;
            provider._features = Object.freeze([...reply.features]);
            provider._securityLevels = Object.freeze([
                ...(reply.security_levels ?? DEFAULT_SECURITY_LEVELS),
            ]);
            return provider;
        }
        catch (err) {
            provider.close();
            throw err;
        }
    }
    static async connectProcessor(name, options) {
        return Provider.connect(name, { ...options, role: 'processor' });
    }
    hasFeature(feature) {
        return this._features.includes(feature);
    }
    async begin() {
        const reply = await this.request({ op: 'begin' });
        return reply.session;
    }
    async startResult(session, accepted, message) {
        const req = { op: 'start_result', session, accepted };
        if (message !== undefined) {
            req.message = message;
        }
        await this.request(req);
    }
    async visualization(session, frame) {
        await this.request({ op: 'visualization', session, frame });
    }
    async liveTranscript(session, transcript) {
        await this.request({ op: 'live_transcript', session, transcript });
    }
    async status(session, status) {
        await this.request({ op: 'status', session, status });
    }
    async heartbeat(session) {
        await this.request({ op: 'heartbeat', session });
    }
    async resolveEnd(session, requestId, accepted, code, message) {
        const req = {
            op: 'resolve_end',
            session,
            request_id: requestId,
            accepted,
        };
        if (code !== undefined) {
            req.code = code;
        }
        if (message !== undefined) {
            req.message = message;
        }
        await this.request(req);
    }
    async complete(session, transcript, options) {
        const req = { op: 'complete', session, transcript };
        if (typeof options?.postProcess === 'boolean') {
            req.post_process = options.postProcess;
        }
        await this.request(req);
    }
    async cancel(session, code, message) {
        const req = { op: 'cancel', session };
        if (code !== undefined) {
            req.code = code;
        }
        if (message !== undefined) {
            req.message = message;
        }
        await this.request(req);
    }
    async nextEvent(timeoutMs = 1000) {
        const deadline = Date.now() + Math.max(0, timeoutMs);
        while (true) {
            const remaining = Math.max(0, deadline - Date.now());
            const raw = await this.nextRawEvent(remaining);
            if (raw === null) {
                return null;
            }
            const name = raw.event;
            if (typeof name !== 'string') {
                throw new DictationError('invalid_response', "event missing string 'event' field");
            }
            if (!PROVIDER_EVENT_NAMES.has(name)) {
                continue;
            }
            return raw;
        }
    }
    async *events() {
        while (!this.closed) {
            let event;
            try {
                event = await this.nextEvent(1000);
            }
            catch (err) {
                if (this.closed && err instanceof DictationDisconnectedError) {
                    return;
                }
                throw err;
            }
            if (event === null) {
                continue;
            }
            yield event;
            if (event.event === 'disconnected') {
                return;
            }
        }
    }
}
