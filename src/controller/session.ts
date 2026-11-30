// One connection on the controller side: network namespace, sandboxed worker, browser socket,
// API calls (host key, credential pull, events, recording parts, finish). The controller never
// interprets device output: the worker sends it already sanitized and redacted.

import {
  controlFrame,
  type ControlMessage,
  outputFrame,
  parseBrowserFrame,
  READY_FRAME,
  utf8Length,
} from '../shared/framing.ts';
import { type ExecResult, validExecResult } from '../shared/exec.ts';
import type {
  CommandEvent,
  CredentialRole,
  Facts,
  WorkerInit,
  WorkerToController,
} from '../shared/ipc.ts';
import type { Assignment, FinishBody, HostKeyResponse } from './contract.ts';
import { type Bridge, startBridge } from './bridge.ts';
import { MgmtVpnUnavailable, type SessionNet } from './netns.ts';
import { ControlPlaneRejected } from './control_plane.ts';
import type { Unwrapper } from './openvault.ts';
import { RecordingUploader } from './recording.ts';
import type { SandboxLimits } from './sandbox.ts';
import { OpenError, type OpenSpec, type TunnelStream } from '../shared/tunnel.ts';
import type { WorkerHandle, WorkerLauncher } from './worker_launcher.ts';

export interface RuntimeEvent {
  seq: number;
  at: string;
  type: 'state' | 'hostkey' | 'command' | 'notice' | 'credential';
  [key: string]: unknown;
}

/** API calls a session makes (implemented over the control plane; faked by tests). */
export interface SessionApi {
  hostKey(
    connection: string,
    body: {
      kind: 'ssh' | 'tls';
      algorithm: string;
      fingerprint: string;
      result: 'match' | 'mismatch' | 'unpinned';
    },
  ): Promise<HostKeyResponse>;
  /** `role` `new` (exec kind `rotate` only) pulls the staged replacement: `?role=new`. */
  credential(
    connection: string,
    role?: CredentialRole,
  ): Promise<{ credentialUseUUID: string; wrapToken: string; ttlSeconds: number }>;
  credentialResult(
    connection: string,
    body: {
      credentialUseUUID: string;
      result: 'used' | 'auth_failed' | 'unwrap_failed' | 'unused';
    },
  ): Promise<void>;
  events(connection: string, events: RuntimeEvent[]): Promise<void>;
  recordingPart(
    connection: string,
    index: number,
    bytes: Uint8Array,
    sha256: string,
  ): Promise<void>;
  finish(connection: string, body: FinishBody): Promise<void>;
  /** Result of an exec connection (AI copilot); posted once, before `finish`. */
  execResult(connection: string, result: ExecResult): Promise<void>;
  /** Consumes an attach ticket of a live support connection; rejects when the API refuses. */
  attach(connection: string, sha256: string): Promise<{ role: BrowserRole }>;
  /** The operator browser left a detachable connection (best effort). */
  detach(connection: string): Promise<void>;
}

export type BrowserRole = 'operator' | 'observer';

/** Output kept for a browser that attaches again (bounded memory). */
export const REPLAY_BYTES = 256 * 1024;
/** Output chunks of the replay ring are merged up to this size. */
const RING_CHUNK_BYTES = 4096;
/** Observers allowed per session. */
export const MAX_OBSERVERS = 4;

interface Client {
  socket: BrowserSocket;
  role: BrowserRole;
  queue: string[];
}

export interface SessionNetworkManager {
  create(
    connectionUUID: string,
    target: { address: string; port: number },
    mgmt?: { hubUUID: string; source: string } | null,
  ): Promise<SessionNet>;
  destroy(
    net: SessionNet,
    target: { address: string; port: number },
    mgmt?: { hubUUID: string; source: string } | null,
  ): Promise<void>;
}

export interface BrowserSocket {
  readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  onopen: ((event: Event) => void) | null;
  onmessage: ((event: MessageEvent) => void) | null;
  onclose: ((event: CloseEvent) => void) | null;
  onerror: ((event: Event) => void) | null;
}

/** Tunnels of the tenant connectors attached to this gateway (`ConnectorHub`). */
export interface ConnectorTransport {
  has(connectorUuid: string): boolean;
  open(connectorUuid: string, spec: OpenSpec, fingerprint?: string | null): Promise<TunnelStream>;
}

/**
 * Finish reasons a connector may cause. The connector is outside the platform's trust boundary, so
 * it cannot choose the reason text: anything not listed becomes `connector_open_failed`.
 */
const REFUSED_OPEN = new Set([
  'destination_refused',
  'not_allowed',
  'protocol_refused',
  'api_refused',
  'invalid_address',
  'invalid_port',
  'invalid_open',
  'connector_key_mismatch',
]);
const FAILED_OPEN = new Set([
  'connector_offline',
  'api_unavailable',
  'connect_failed',
  'connect_timeout',
  'open_timeout',
  'too_many_streams',
  'tunnel_closed',
  'tunnel_exhausted',
]);

/** Maps an open failure to the fixed (state, reason) pair reported to the API. */
export function openFailure(code: string): { state: 'refused' | 'failed'; reason: string } {
  if (REFUSED_OPEN.has(code)) return { state: 'refused', reason: code };
  if (FAILED_OPEN.has(code)) return { state: 'failed', reason: code };
  return { state: 'failed', reason: 'connector_open_failed' };
}

export interface SessionDeps {
  api: SessionApi;
  /** Connector transport (null when the node does not serve connectors). */
  connectors?: ConnectorTransport | null;
  /** Directory of the worker bridge sockets (tests use a temporary one). */
  bridgeDir?: string;
  unwrap: Unwrapper;
  launcher: WorkerLauncher;
  networks: SessionNetworkManager | null;
  sandbox: Omit<SandboxLimits, 'maxSessionSeconds'>;
  log(message: string): void;
  /** Waits between attempts to deliver an exec result (tests shorten it). */
  execResultRetryMs?: number[];
}

/** Default waits between attempts to deliver an exec result (first attempt is immediate). */
export const EXEC_RESULT_RETRY_MS = [1000, 3000, 8000, 20000, 30000];

/** Delivers an exec result with retry and backoff (shared by sessions and refused assignments). */
export async function postExecResult(
  deps: Pick<SessionDeps, 'api' | 'log' | 'execResultRetryMs'>,
  uuid: string,
  result: ExecResult,
) {
  const waits = [0, ...(deps.execResultRetryMs ?? EXEC_RESULT_RETRY_MS)];
  for (const wait of waits) {
    if (wait) await new Promise((resolve) => setTimeout(resolve, wait));
    try {
      await deps.api.execResult(uuid, result);
      return;
    } catch (error) {
      // A client error other than timeout/rate limit will not change by retrying.
      if (
        error instanceof ControlPlaneRejected && error.status >= 400 && error.status < 500 &&
        ![408, 425, 429].includes(error.status)
      ) {
        deps.log(`exec result of ${uuid} refused: ${error.message}`);
        return;
      }
      deps.log(`exec result of ${uuid} not delivered: ${(error as Error).message}`);
    }
  }
}

/** A failed result for a request that never ran. */
export function refusedExecResult(code: string, message: string): ExecResult {
  return {
    status: 'failed',
    steps: [],
    rollback: { method: 'none', armed: false, fired: false, pendingReboot: false },
    error: { code, message },
  };
}

const CLOSE_REASONS: Record<string, [number, string]> = {
  hostkey_mismatch: [4409, 'The device host key changed.'],
  hostkey_rejected: [4403, 'The device host key was not accepted.'],
  auth_failed: [4401, 'The device refused the credential.'],
  credential_unavailable: [4401, 'The credential is not available.'],
  output_limit: [4413, 'Device output limit reached.'],
  device_error: [4504, 'The device stopped answering.'],
  idle_timeout: [4408, 'Idle timeout.'],
  max_duration: [4408, 'Maximum session duration reached.'],
};

export class Session {
  readonly startedAt = Date.now();
  #worker: WorkerHandle | null = null;
  #net: SessionNet | null = null;
  #bridge: Bridge | null = null;
  #clients: Client[] = [];
  // Replay ring (detachable sessions only): merged chunks in a deque with a moving head.
  #ring: { data: string; bytes: number }[] = [];
  #ringHead = 0;
  #ringBytes = 0;
  #ready = false;
  #lastState: string | null = null;
  #lastHostkey: string | null = null;
  #pendingVerdict: { id: string; frame: string } | null = null;
  #detachTimer: ReturnType<typeof setTimeout> | null = null;
  #events: RuntimeEvent[] = [];
  #seq = 0;
  #eventTimer: ReturnType<typeof setInterval> | null = null;
  #eventChain: Promise<void> = Promise.resolve();
  #recording: RecordingUploader | null = null;
  #facts: Facts | null = null;
  #execResult: ExecResult | null = null;
  /** Open credential uses by role (a rotation holds a `current` and a `new` one). */
  #credentialUse = new Map<CredentialRole, string>();
  #exit: Extract<WorkerToController, { t: 'exit' }> | null = null;
  #finished = false;
  #closeReason: string | null = null;
  #maxTimer: ReturnType<typeof setTimeout> | null = null;
  #resolveDone!: () => void;
  readonly done = new Promise<void>((resolve) => (this.#resolveDone = resolve));

  constructor(readonly assignment: Assignment, private readonly deps: SessionDeps) {}

  get uuid() {
    return this.assignment.connectionUUID;
  }

  /** The worker handle (tests and drain). */
  get worker() {
    return this.#worker;
  }

  /** Console mode: the browser presented the ticket of this assignment. */
  attachBrowser(socket: BrowserSocket) {
    this.#addClient(socket, 'operator', false);
    void this.#run();
  }

  /** Bytes held by the replay ring (tests). */
  get replayBytes() {
    return this.#ringBytes;
  }

  get replayChunks() {
    return this.#ring.length - this.#ringHead;
  }

  get observerCount() {
    return this.#clients.filter((c) => c.role === 'observer').length;
  }

  /** Support session: a browser attaches again (operator) or watches (observer). */
  attachClient(socket: BrowserSocket, role: BrowserRole) {
    if (this.#finished || !this.assignment.detachable) {
      try {
        socket.close(1000, 'Console closed.');
      } catch { /* closed */ }
      return;
    }
    if (role === 'observer' && this.observerCount >= MAX_OBSERVERS) {
      try {
        socket.close(4429, 'Too many observers.');
      } catch { /* closed */ }
      return;
    }
    this.#addClient(socket, role, true);
  }

  #addClient(socket: BrowserSocket, role: BrowserRole, replay: boolean) {
    if (role === 'operator') {
      const previous = this.#clients.find((c) => c.role === 'operator');
      if (previous) {
        // The replaced browser must not end or detach the session when its socket closes.
        this.#clients = this.#clients.filter((c) => c !== previous);
        previous.socket.onclose = previous.socket.onerror = previous.socket.onmessage = null;
        try {
          previous.socket.close(4410, 'replaced');
        } catch { /* closed */ }
      }
    }
    const client: Client = { socket, role, queue: [] };
    this.#clients.push(client);
    if (role === 'operator' && this.#detachTimer) {
      clearTimeout(this.#detachTimer);
      this.#detachTimer = null;
    }
    if (replay) {
      if (this.#lastState) client.queue.push(this.#lastState);
      if (this.#ready) client.queue.push(READY_FRAME);
      for (let i = this.#ringHead; i < this.#ring.length; i++) {
        client.queue.push(outputFrame(this.#ring[i].data));
      }
      // Pending decisions go to the operator only; observers never see command lines.
      if (role === 'operator') {
        if (this.#lastHostkey) client.queue.push(this.#lastHostkey);
        if (this.#pendingVerdict) client.queue.push(this.#pendingVerdict.frame);
      }
    }
    const previousOpen = socket.onopen;
    socket.onopen = (event) => {
      previousOpen?.(event);
      this.#flush(client);
    };
    socket.onmessage = (event) => {
      if (client.role !== 'operator' || typeof event.data !== 'string') return;
      const frame = parseBrowserFrame(event.data);
      if (!frame || !this.#worker) return;
      if (frame.kind === 'input') this.#worker.send({ t: 'input', d: frame.data });
      else if (frame.kind === 'resize') {
        this.#worker.send({ t: 'resize', cols: frame.cols, rows: frame.rows });
      } else if (frame.kind === 'activity') this.#worker.send({ t: 'activity' });
      else if (frame.kind === 'confirm') this.#worker.send({ t: 'confirm', m: frame.message });
    };
    socket.onclose = () => this.#left(client);
    socket.onerror = () => this.#left(client);
    this.#flush(client);
  }

  /** A browser socket ended. Only the current operator of a non-detachable session ends it. */
  #left(client: Client) {
    if (!this.#clients.includes(client)) return;
    this.#clients = this.#clients.filter((c) => c !== client);
    if (client.role !== 'operator') return;
    if (this.assignment.detachable) {
      // Nobody drives the console: it ends like an idle one even if the device keeps talking.
      this.#detachTimer ??= setTimeout(
        () => this.close('idle_timeout'),
        this.assignment.limits.idleSeconds * 1000,
      );
      void this.deps.api.detach(this.uuid).catch((error) =>
        this.deps.log(`detach of ${this.uuid} not delivered: ${(error as Error).message}`)
      );
      return;
    }
    this.close('browser_closed');
  }

  /** Test mode ("Testar acesso"): no browser. */
  start() {
    void this.#run();
  }

  #toClients(frame: string, observers = true) {
    for (const client of this.#clients) {
      if (client.socket.readyState > 1) continue;
      if (client.role === 'observer' && !observers) continue;
      client.queue.push(frame);
      this.#flush(client);
    }
  }

  #flush(client: Client) {
    if (client.socket.readyState !== 1) return;
    for (const frame of client.queue.splice(0)) client.socket.send(frame);
  }

  /** Sanitized device output to every browser and the replay ring (public for tests). */
  emitOutput(data: string) {
    if (this.assignment.detachable) this.#remember(data);
    this.#toClients(outputFrame(data));
  }

  #remember(data: string) {
    const bytes = utf8Length(data);
    const last = this.#ring.at(-1);
    if (this.#ring.length > this.#ringHead && last && last.bytes < RING_CHUNK_BYTES) {
      last.data += data;
      last.bytes += bytes;
      this.#ringBytes += bytes;
    } else {
      // Frame header included in the count.
      this.#ring.push({ data, bytes: bytes + 12 });
      this.#ringBytes += bytes + 12;
    }
    while (this.#ringBytes > REPLAY_BYTES && this.#ring.length - this.#ringHead > 1) {
      this.#ringBytes -= this.#ring[this.#ringHead++].bytes;
    }
    if (this.#ringHead >= 256 && this.#ringHead * 2 >= this.#ring.length) {
      this.#ring.splice(0, this.#ringHead);
      this.#ringHead = 0;
    }
  }

  /** Observers see only state and notice controls (never commands or verdicts). */
  #control(message: ControlMessage) {
    const frame = controlFrame(message);
    if (message.type === 'state') this.#lastState = frame;
    else if (message.type === 'hostkey') this.#lastHostkey = frame;
    else if (message.type === 'verdict') this.#pendingVerdict = { id: message.id, frame };
    else if (message.type === 'resolved' && this.#pendingVerdict?.id === message.id) {
      this.#pendingVerdict = null;
    }
    this.#toClients(frame, message.type === 'state' || message.type === 'notice');
  }

  #event(type: RuntimeEvent['type'], fields: Record<string, unknown>) {
    this.#events.push({ seq: ++this.#seq, at: new Date().toISOString(), type, ...fields });
    if (this.#events.length >= 50) this.#flushEvents();
  }

  #flushEvents() {
    if (!this.#events.length) return this.#eventChain;
    const batch = this.#events.splice(0);
    this.#eventChain = this.#eventChain.then(() =>
      this.deps.api.events(this.uuid, batch).catch((error) =>
        this.deps.log(`events of ${this.uuid} not delivered: ${(error as Error).message}`)
      )
    );
    return this.#eventChain;
  }

  /** Ends the connection (browser closed, API cancel, gateway shutdown, duration limit). */
  close(reason: string) {
    this.#closeReason ??= reason;
    // Before the worker exists the reason is applied as soon as it starts (see #run).
    this.#worker?.send({ t: 'close', reason });
    // A worker that does not exit in time is killed; the sandbox unit leaves nothing behind.
    setTimeout(() => {
      if (!this.#finished) void this.#worker?.kill();
    }, 5000);
  }

  /** Opens the tunnel stream of a connector connection; finishes the connection and returns null on failure. */
  async #openConnectorStream(): Promise<TunnelStream | null> {
    const a = this.assignment;
    try {
      if (!this.deps.connectors) throw new OpenError('connector_offline');
      return await this.deps.connectors.open(a.connectorUuid!, {
        connectionUuid: a.connectionUUID,
        host: a.target.address,
        port: a.target.port,
      }, a.connectorKeyFingerprint);
    } catch (error) {
      const failure = openFailure(error instanceof OpenError ? error.code : 'connector_failed');
      await this.#finish({
        t: 'exit',
        state: failure.state,
        reason: failure.reason,
        bytesIn: 0,
        bytesOut: 0,
      });
      return null;
    }
  }

  /** Session network or connector bridge; false when the connection was already finished. */
  async #prepareTransport(): Promise<boolean> {
    const a = this.assignment;
    if (a.transport !== 'connector') {
      if (this.deps.networks) {
        try {
          this.#net = await this.deps.networks.create(a.connectionUUID, a.target, a.mgmtVpn);
        } catch (error) {
          if (!(error instanceof MgmtVpnUnavailable)) throw error;
          this.deps.log(`connection ${this.uuid}: ${error.reason}`);
          await this.#finish({
            t: 'exit',
            state: 'failed',
            reason: error.reason,
            bytesIn: 0,
            bytesOut: 0,
          });
          return false;
        }
      } else if (a.transport === 'mgmt_vpn') {
        await this.#finish({
          t: 'exit',
          state: 'failed',
          reason: 'mgmt_vpn_unavailable',
          bytesIn: 0,
          bytesOut: 0,
        });
        return false;
      }
      return true;
    }
    const stream = await this.#openConnectorStream();
    if (!stream) return false;
    try {
      this.#bridge = await startBridge(stream, this.deps.bridgeDir);
    } catch (error) {
      stream.close();
      throw error;
    }
    return true;
  }

  async #run() {
    const a = this.assignment;
    this.#event('state', { state: 'starting' });
    this.#eventTimer = setInterval(() => this.#flushEvents(), 1000);
    this.#control({ type: 'state', state: 'connecting' });
    try {
      if (!(await this.#prepareTransport())) return;
      this.#worker = await this.deps.launcher.launch(
        a.target,
        this.#net,
        { ...this.deps.sandbox, maxSessionSeconds: a.limits.maxSessionSeconds },
        this.#bridge ? { connectionUUID: a.connectionUUID, path: this.#bridge.path } : null,
      );
    } catch (error) {
      this.deps.log(`connection ${this.uuid}: sandbox failed: ${(error as Error).message}`);
      await this.#finish({
        t: 'exit',
        state: 'failed',
        reason: 'sandbox_failed',
        bytesIn: 0,
        bytesOut: 0,
      });
      return;
    }
    if (this.#closeReason) this.#worker.send({ t: 'close', reason: this.#closeReason });
    if (a.mode === 'console' && a.recording.enabled) {
      this.#recording = new RecordingUploader(
        (index, bytes, sha256) => this.deps.api.recordingPart(this.uuid, index, bytes, sha256),
        a.recording.partBytes,
        a.recording.partSeconds,
      );
    }
    this.#maxTimer = setTimeout(
      () => this.close('max_duration'),
      a.limits.maxSessionSeconds * 1000,
    );
    const init: WorkerInit = {
      t: 'init',
      connectionUUID: a.connectionUUID,
      mode: a.mode,
      protocol: a.protocol,
      target: a.target,
      ...(this.#bridge
        ? {
          transport: 'connector' as const,
          bridge: this.#worker.bridgePath ?? this.#bridge.path,
          bridgeSecret: this.#bridge.secret,
        }
        : {}),
      shellDialect: a.shellDialect,
      username: a.username,
      level: a.level,
      hostKey: a.hostKey,
      tls: a.tls,
      terminal: a.terminal,
      limits: {
        connectTimeoutSeconds: 15,
        idleSeconds: a.limits.idleSeconds,
        maxOutputBytesPerSecond: a.limits.maxOutputBytesPerSecond,
        maxOutputBytes: a.limits.maxOutputBytes,
        verdictTimeoutSeconds: 120,
      },
      recording: this.#recording !== null,
      ...(a.exec ? { exec: a.exec } : {}),
    };
    this.#worker.send(init);
    const worker = this.#worker;
    try {
      for await (const raw of worker.messages) {
        const message = raw as WorkerToController;
        if (message.t === 'exit') {
          this.#exit = message;
          break;
        }
        await this.#onWorker(message);
      }
    } catch (error) {
      this.deps.log(`connection ${this.uuid}: worker stream failed: ${(error as Error).message}`);
    }
    await worker.exited.catch(() => -1);
    await this.#finish(
      this.#exit ??
        {
          t: 'exit',
          state: 'failed',
          reason: this.#closeReason ?? 'worker_failed',
          bytesIn: 0,
          bytesOut: 0,
        },
    );
  }

  async #onWorker(message: WorkerToController) {
    const worker = this.#worker!;
    switch (message.t) {
      case 'output':
        this.emitOutput(message.d);
        break;
      case 'control':
        this.#control(message.m);
        if (message.m.type === 'state' || message.m.type === 'notice') {
          this.#event(message.m.type, { ...message.m });
        }
        break;
      case 'ready':
        this.#ready = true;
        this.#toClients(READY_FRAME);
        break;
      case 'cast':
        this.#recording?.add(message.line);
        break;
      case 'event':
        this.#event('command', { ...(message.e as CommandEvent) });
        break;
      case 'facts':
        this.#facts = message.facts;
        break;
      case 'exec_result':
        // A malformed result from the worker is replaced by a failure (see #postExecResult).
        if (validExecResult(message.result)) this.#execResult ??= message.result;
        break;
      case 'hostkey': {
        let decision: HostKeyResponse = { decision: 'block', pinned: false };
        try {
          decision = await this.deps.api.hostKey(this.uuid, {
            kind: message.kind,
            algorithm: message.algorithm,
            fingerprint: message.fingerprint,
            result: message.result,
          });
        } catch (error) {
          this.deps.log(
            `connection ${this.uuid}: host key report failed: ${(error as Error).message}`,
          );
        }
        this.#event('hostkey', {
          kind: message.kind,
          fingerprint: message.fingerprint,
          result: message.result,
          decision: decision.decision,
        });
        // A pinned key decides locally (match/mismatch); an unpinned one needs the API to pin it.
        if (message.result === 'unpinned') {
          worker.send({
            t: 'hostkey_decision',
            accept: decision.decision === 'accept' && decision.pinned,
          });
        }
        break;
      }
      case 'need_credential': {
        if (message.role !== undefined && message.role !== 'current' && message.role !== 'new') {
          worker.send({ t: 'credential_unavailable' });
          this.#event('credential', { result: 'unavailable' });
          break;
        }
        const role: CredentialRole = message.role ?? 'current';
        let use: string | null = null;
        // A use still open for this role is closed first (never two open uses for one role).
        const open = this.#credentialUse.get(role);
        if (open) {
          this.#credentialUse.delete(role);
          await this.deps.api.credentialResult(this.uuid, {
            credentialUseUUID: open,
            result: 'unused',
          }).catch(() => {});
        }
        try {
          // The staged replacement exists only for a credential rotation.
          if (role === 'new' && this.assignment.exec?.kind !== 'rotate') {
            throw new Error('role new is only for exec kind rotate');
          }
          const grant = role === 'new'
            ? await this.deps.api.credential(this.uuid, 'new')
            : await this.deps.api.credential(this.uuid);
          use = grant.credentialUseUUID;
          this.#credentialUse.set(role, use);
          const secret = await this.deps.unwrap(grant.wrapToken);
          worker.send({ t: 'credential', ...secret, role });
          this.#event('credential', { result: 'delivered' });
        } catch (error) {
          this.deps.log(
            `connection ${this.uuid}: credential (${role}) unavailable: ${
              (error as Error).message
            }`,
          );
          worker.send({ t: 'credential_unavailable', role });
          this.#event('credential', { result: 'unavailable' });
          if (use) {
            await this.deps.api.credentialResult(this.uuid, {
              credentialUseUUID: use,
              result: 'unwrap_failed',
            }).catch(() => {});
            this.#credentialUse.delete(role);
          }
        }
        break;
      }
      case 'credential_result': {
        const role: CredentialRole = message.role ?? 'current';
        const use = this.#credentialUse.get(role);
        if (use) {
          this.#credentialUse.delete(role);
          await this.deps.api.credentialResult(this.uuid, {
            credentialUseUUID: use,
            result: message.result,
          }).catch(
            (error) =>
              this.deps.log(
                `connection ${this.uuid}: credential result not delivered: ${
                  (error as Error).message
                }`,
              ),
          );
        }
        break;
      }
      case 'started':
        break;
    }
  }

  /** Posts the exec result once (retry with backoff; the API is idempotent). */
  async #postExecResult(exit: Extract<WorkerToController, { t: 'exit' }>, reason: string) {
    const result: ExecResult = this.#execResult ?? {
      status: 'failed',
      steps: [],
      rollback: { method: 'none', armed: false, fired: false, pendingReboot: false },
      error: {
        code: (exit.state === 'closed' ? 'EXEC_NO_RESULT' : reason).toUpperCase(),
        message: 'The request ended without a result.',
      },
    };
    await postExecResult(this.deps, this.uuid, result);
  }

  async #finish(exit: Extract<WorkerToController, { t: 'exit' }>) {
    if (this.#finished) return;
    this.#finished = true;
    if (this.#maxTimer) clearTimeout(this.#maxTimer);
    if (this.#detachTimer) clearTimeout(this.#detachTimer);
    if (this.#eventTimer) clearInterval(this.#eventTimer);
    const reason = this.#closeReason && exit.reason === 'gateway_closed'
      ? this.#closeReason
      : exit.reason;
    for (const [role, use] of [...this.#credentialUse]) {
      this.#credentialUse.delete(role);
      await this.deps.api.credentialResult(this.uuid, {
        credentialUseUUID: use,
        result: 'unused',
      }).catch(() => {});
    }
    this.#event('state', { state: exit.state, reason });
    const recording = (await this.#recording?.finish()) ?? null;
    await this.#flushEvents();
    if (this.#clients.length) {
      this.#control({
        type: 'state',
        state: exit.state === 'closed' ? 'closed' : 'failed',
        reason,
      });
      const [code, text] = CLOSE_REASONS[reason] ??
        [exit.state === 'closed' ? 1000 : 4500, 'Console closed.'];
      const clients = this.#clients;
      this.#clients = [];
      for (const client of clients) {
        try {
          client.socket.close(code, text);
        } catch { /* closed */ }
      }
    }
    this.#bridge?.close();
    if (this.#net && this.deps.networks) {
      await this.deps.networks.destroy(this.#net, this.assignment.target, this.assignment.mgmtVpn)
        .catch(() => {});
    }
    if (this.assignment.mode === 'exec') await this.#postExecResult(exit, reason);
    const body: FinishBody = {
      state: exit.state,
      reason,
      bytesFromDevice: exit.bytesIn,
      bytesToDevice: exit.bytesOut,
      durationMs: Date.now() - this.startedAt,
      recording: recording
        ? { parts: recording.parts, bytes: recording.bytes, sha256: recording.sha256 }
        : null,
      facts: this.#facts
        ? Object.fromEntries(
          Object.entries(this.#facts).filter(([, v]) => typeof v === 'string'),
        ) as Record<string, string>
        : null,
    };
    await this.deps.api.finish(this.uuid, body).catch((error) =>
      this.deps.log(`connection ${this.uuid}: finish not delivered: ${(error as Error).message}`)
    );
    this.#resolveDone();
  }
}
