import { createRequire } from 'node:module';
import type {
  ActiveStatusReply,
  ApiError,
  ApplicationInfo,
  BeginReply,
  ConsumerEvent,
  DictationContext,
  EndReply,
  HelloReply,
  LiveTranscript,
  LiveTranscriptEdit,
  ProviderEvent,
  ProviderRole,
  ProviderStatus,
  Role,
  SessionSnapshot,
  Transcript,
  VisualizationFrame,
} from '../generated/protocol.js';

export type {
  ActiveStatusReply,
  ApiError,
  ApplicationInfo,
  BeginReply,
  ConsumerCommand,
  ConsumerEvent,
  ConsumerReply,
  ConsumerRequest,
  ContextItem,
  DictationContext,
  DisconnectedEvent,
  EmptyOk,
  EndReply,
  EndedEvent,
  Endpoint,
  ErrorResponse,
  HelloReply,
  LiveTranscript,
  LiveTranscriptEdit,
  ProviderCommand,
  ProviderEvent,
  ProviderReply,
  ProviderRequest,
  ProviderRole,
  ProviderStatus,
  Role,
  SessionPhase,
  SessionSnapshot,
  SessionStatus,
  Transcript,
  Transport,
  VisualizationFrame,
} from '../generated/protocol.js';

const require = createRequire(import.meta.url);
const native = require('../../native.cjs') as typeof import('../generated/native.js');

export const PROTOCOL_MAJOR = 0 as const;
export const PROTOCOL_MINOR = 1 as const;
export const CORE_FEATURES = [
  'visualization',
  'live_transcript',
  'live_transcript_edit',
  'end_intent',
  'context',
] as const;

export const PROCESSING_FEATURES = [
  'live_transcript',
  'live_transcript_edit',
  'context',
] as const;

export const DEFAULT_SECURITY_LEVELS = ['online', 'offline'] as const;

const API_ERROR_PREFIX = 'DDP_API_ERROR:';
const DISCONNECTED_PREFIX = 'DDP_DISCONNECTED:';
const TIMEOUT_PREFIX = 'DDP_TIMEOUT:';

const CONSUMER_EVENT_NAMES = new Set<string>([
  'offer',
  'visualization',
  'live_transcript',
  'status',
  'transcript',
  'ended',
  'active_cleared',
  'disconnected',
]);

const PROVIDER_EVENT_NAMES = new Set<string>([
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
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'DictationError';
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class DictationApiError extends DictationError {
  readonly brokerMessage: string;

  constructor(code: string, brokerMessage: string) {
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

export function isDictationApiError(err: unknown): err is DictationApiError {
  return err instanceof DictationApiError;
}

export function parseNativeError(err: unknown): Error {
  if (err instanceof DictationError) {
    return err;
  }
  const rawMessage =
    err instanceof Error
      ? err.message
      : typeof err === 'string'
        ? err
        : String(err);

  if (rawMessage.startsWith(API_ERROR_PREFIX)) {
    const jsonPart = rawMessage.slice(API_ERROR_PREFIX.length);
    try {
      const parsed = JSON.parse(jsonPart) as Partial<ApiError>;
      if (typeof parsed.code === 'string' && typeof parsed.message === 'string') {
        return new DictationApiError(parsed.code, parsed.message);
      }
    } catch {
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
export class Connection {
  private readonly connection: InstanceType<typeof native.BrokerConnection>;
  protected closed = false;

  constructor(
    role: Role,
    options?: { endpoint?: string; socketPath?: string } | string,
  ) {
    try {
      if (typeof options === 'string') {
        this.connection = new native.BrokerConnection(role, options);
      } else if (options?.socketPath !== undefined) {
        this.connection = native.BrokerConnection.connectPath(role, options.socketPath);
      } else {
        this.connection = new native.BrokerConnection(role, options?.endpoint);
      }
    } catch (err) {
      throw parseNativeError(err);
    }
  }

  async request<T = Record<string, unknown>>(
    request: Record<string, unknown>,
  ): Promise<T> {
    try {
      const raw = await this.connection.request(JSON.stringify(request));
      return JSON.parse(raw) as T;
    } catch (err) {
      throw parseNativeError(err);
    }
  }

  async nextRawEvent(timeoutMs = 1000): Promise<Record<string, unknown> | null> {
    try {
      const clamped = Math.max(0, Math.min(0xffffffff, Math.floor(timeoutMs)));
      const raw = await this.connection.nextEvent(clamped);
      return raw == null ? null : (JSON.parse(raw) as Record<string, unknown>);
    } catch (err) {
      throw parseNativeError(err);
    }
  }

  close(): void {
    this.closed = true;
    this.connection.close();
  }
}

/** High-level DDP 0.1 Consumer client (performs `hello` on `connect`). */
export class Consumer extends Connection {
  private _protocolMinor = 0;
  private _features: readonly string[] = [];
  private _securityLevels: readonly string[] = DEFAULT_SECURITY_LEVELS;

  protected constructor(options?: ConnectOptions) {
    super('consumer', options);
  }

  get protocolMinor(): number {
    return this._protocolMinor;
  }

  get features(): readonly string[] {
    return this._features;
  }

  get securityLevels(): readonly string[] {
    return this._securityLevels;
  }

  static async connect(
    application: ApplicationInfo,
    options?: ConnectOptions,
  ): Promise<Consumer> {
    const consumer = new Consumer(options);
    try {
      const req: Record<string, unknown> = {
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
      const reply = await consumer.request<HelloReply>(req);
      if (reply.major !== PROTOCOL_MAJOR) {
        throw new DictationError(
          'unsupported_version',
          `unsupported broker major version ${reply.major}`,
        );
      }
      consumer._protocolMinor = reply.minor;
      consumer._features = Object.freeze([...reply.features]);
      consumer._securityLevels = Object.freeze([
        ...(reply.security_levels ?? DEFAULT_SECURITY_LEVELS),
      ]);
      return consumer;
    } catch (err) {
      consumer.close();
      throw err;
    }
  }

  hasFeature(feature: string): boolean {
    return this._features.includes(feature);
  }

  async setSecurity(minSecurity: string | null): Promise<void> {
    await this.request({ op: 'set_security', min_security: minSecurity ?? null });
  }

  async start(
    context?: DictationContext | null,
    options?: { minSecurity?: string | null },
  ): Promise<SessionSnapshot> {
    const req: Record<string, unknown> = { op: 'start' };
    if (context !== undefined) {
      req.context = context;
    }
    if (options?.minSecurity !== undefined) {
      req.min_security = options.minSecurity;
    }
    return this.request<SessionSnapshot>(req);
  }

  async accept(
    session: string,
    context?: DictationContext | null,
  ): Promise<SessionSnapshot> {
    const req: Record<string, unknown> = { op: 'accept', session };
    if (context !== undefined) {
      req.context = context;
    }
    return this.request<SessionSnapshot>(req);
  }

  async decline(
    session: string,
    options?: { minSecurity?: string | null },
  ): Promise<void> {
    const req: Record<string, unknown> = { op: 'decline', session };
    if (options?.minSecurity !== undefined) {
      req.min_security = options.minSecurity;
    }
    await this.request(req);
  }

  async queryActive(): Promise<boolean> {
    const reply = await this.request<ActiveStatusReply>({ op: 'query_active' });
    return reply.active;
  }

  async claim(
    context?: DictationContext | null,
    options?: { minSecurity?: string | null },
  ): Promise<SessionSnapshot> {
    const req: Record<string, unknown> = { op: 'claim' };
    if (context !== undefined) {
      req.context = context;
    }
    if (options?.minSecurity !== undefined) {
      req.min_security = options.minSecurity;
    }
    return this.request<SessionSnapshot>(req);
  }

  async context(session: string, context: DictationContext | null): Promise<void> {
    await this.request({ op: 'context', session, context: context ?? null });
  }

  async liveTranscriptEdit(
    session: string,
    edit: LiveTranscriptEdit,
  ): Promise<void> {
    await this.request({ op: 'live_transcript_edit', session, edit });
  }

  async end(session: string): Promise<EndReply> {
    return this.request<EndReply>({ op: 'end', session });
  }

  async ack(
    session: string,
    applied: boolean,
    message?: string | null,
  ): Promise<void> {
    const req: Record<string, unknown> = { op: 'ack', session, applied };
    if (message !== undefined) {
      req.message = message;
    }
    await this.request(req);
  }

  async cancel(
    session: string,
    code?: string | null,
    message?: string | null,
  ): Promise<void> {
    const req: Record<string, unknown> = { op: 'cancel', session };
    if (code !== undefined) {
      req.code = code;
    }
    if (message !== undefined) {
      req.message = message;
    }
    await this.request(req);
  }

  async nextEvent(timeoutMs = 1000): Promise<ConsumerEvent | null> {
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
      return raw as unknown as ConsumerEvent;
    }
  }

  async *events(): AsyncGenerator<ConsumerEvent> {
    while (!this.closed) {
      let event: ConsumerEvent | null;
      try {
        event = await this.nextEvent(1000);
      } catch (err) {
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
  readonly role: ProviderRole;
  private _protocolMinor = 0;
  private _features: readonly string[] = [];
  private _securityLevels: readonly string[] = DEFAULT_SECURITY_LEVELS;

  protected constructor(options?: ProviderConnectOptions) {
    super('provider', options);
    this.role = options?.role ?? 'capture';
  }

  get protocolMinor(): number {
    return this._protocolMinor;
  }

  get features(): readonly string[] {
    return this._features;
  }

  get securityLevels(): readonly string[] {
    return this._securityLevels;
  }

  static async connect(
    name: string,
    options?: ProviderConnectOptions,
  ): Promise<Provider> {
    const provider = new Provider(options);
    try {
      const req: Record<string, unknown> = {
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
      const reply = await provider.request<HelloReply>(req);
      if (reply.major !== PROTOCOL_MAJOR) {
        throw new DictationError(
          'unsupported_version',
          `unsupported broker major version ${reply.major}`,
        );
      }
      provider._protocolMinor = reply.minor;
      provider._features = Object.freeze([...reply.features]);
      provider._securityLevels = Object.freeze([
        ...(reply.security_levels ?? DEFAULT_SECURITY_LEVELS),
      ]);
      return provider;
    } catch (err) {
      provider.close();
      throw err;
    }
  }

  static async connectProcessor(
    name: string,
    options?: ConnectOptions,
  ): Promise<Provider> {
    return Provider.connect(name, { ...options, role: 'processor' });
  }

  hasFeature(feature: string): boolean {
    return this._features.includes(feature);
  }

  async begin(): Promise<string> {
    const reply = await this.request<BeginReply>({ op: 'begin' });
    return reply.session;
  }

  async startResult(
    session: string,
    accepted: boolean,
    message?: string | null,
  ): Promise<void> {
    const req: Record<string, unknown> = { op: 'start_result', session, accepted };
    if (message !== undefined) {
      req.message = message;
    }
    await this.request(req);
  }

  async visualization(session: string, frame: VisualizationFrame): Promise<void> {
    await this.request({ op: 'visualization', session, frame });
  }

  async liveTranscript(
    session: string,
    transcript: LiveTranscript,
  ): Promise<void> {
    await this.request({ op: 'live_transcript', session, transcript });
  }

  async status(session: string, status: ProviderStatus): Promise<void> {
    await this.request({ op: 'status', session, status });
  }

  async heartbeat(session: string): Promise<void> {
    await this.request({ op: 'heartbeat', session });
  }

  async resolveEnd(
    session: string,
    requestId: number,
    accepted: boolean,
    code?: string | null,
    message?: string | null,
  ): Promise<void> {
    const req: Record<string, unknown> = {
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

  async complete(
    session: string,
    transcript: Transcript,
    options?: { postProcess?: boolean },
  ): Promise<void> {
    const req: Record<string, unknown> = { op: 'complete', session, transcript };
    if (typeof options?.postProcess === 'boolean') {
      req.post_process = options.postProcess;
    }
    await this.request(req);
  }

  async cancel(
    session: string,
    code?: string | null,
    message?: string | null,
  ): Promise<void> {
    const req: Record<string, unknown> = { op: 'cancel', session };
    if (code !== undefined) {
      req.code = code;
    }
    if (message !== undefined) {
      req.message = message;
    }
    await this.request(req);
  }

  async nextEvent(timeoutMs = 1000): Promise<ProviderEvent | null> {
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
      return raw as unknown as ProviderEvent;
    }
  }

  async *events(): AsyncGenerator<ProviderEvent> {
    while (!this.closed) {
      let event: ProviderEvent | null;
      try {
        event = await this.nextEvent(1000);
      } catch (err) {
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
