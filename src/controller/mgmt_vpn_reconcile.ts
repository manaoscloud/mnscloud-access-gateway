// RouterOS 7 REST reconciliation for the management-VPN hub. Only MNSCloud-tagged objects are
// writable. TLS is pinned on the socket before the first HTTP byte is written.
import tls from 'node:tls';
import { cidrContains, cidrOffset, formatAddress, parseAddress, parseCidr } from '../shared/ip.ts';

const TENANT = 'MNSCloud: VPN de gerencia - tenant';
const PEER = 'MNSCloud: VPN de gestao - ';
const BASE_TCP_RULE = 'MNSCloud: VPN de gerencia - suporte para equipamentos (tcp)';
const INPUT_ANCHOR = 'MNSCloud: VPN de gerencia - gerencia do concentrador pelo tunel';
const HEX64 = /^[a-f0-9]{64}$/i;
export type ReconcileMode = 'off' | 'report' | 'apply';
export type ReconcileResult =
  | 'in_sync'
  | 'drift'
  | 'applied'
  | 'failed'
  | 'unreachable'
  | 'blocked';
export interface ReconcileOperation {
  path: string;
  action: 'add' | 'set' | 'remove' | 'move';
  id?: string;
  fields?: Record<string, unknown>;
}
export interface ReconcilePeer {
  address: string;
  ownerLabel: string;
  protocol: string;
  publicKey?: string | null;
  allowedAddresses: string[];
}
export interface ReconcileDesired {
  gatewayNet: string;
  gatewayPublicKey?: string | null;
  owners?: Array<{ label: string; source: string; addresses?: string[]; devices?: string[] }>;
  deviceTcpPorts?: number[];
  peers?: ReconcilePeer[];
}
export interface ReconcileHub {
  uuid: string;
  mode: ReconcileMode;
  apiAddress: string;
  apiTlsSha256: string;
  excludedNets?: string[];
  desired: ReconcileDesired;
  desiredDigest: string;
}
export interface ReconcileApi {
  mgmtVpnReconcile(): Promise<unknown>;
  mgmtVpnReconcileCredential(): Promise<{ wrapToken: string }>;
  mgmtVpnReconcileReport(body: Record<string, unknown>): Promise<void>;
}
export interface ReconcileCredential {
  username?: string;
  password?: string;
  privateKey?: string;
  passphrase?: string;
}
export type Unwrap = (token: string) => Promise<ReconcileCredential>;

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${
      Object.keys(value as Record<string, unknown>).sort().map((k) =>
        `${JSON.stringify(k)}:${canonical((value as Record<string, unknown>)[k])}`
      ).join(',')
    }}`;
  }
  return JSON.stringify(value);
}
export async function digest(value: unknown): Promise<string> {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical(value)));
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
const csv = (v: unknown) =>
  String(v ?? '').split(',').map((x) => x.trim()).filter(Boolean).sort().join(',');
const same = (a: unknown, b: unknown, key: string) =>
  ['allowed-address', 'dst-port', 'to-addresses'].includes(key)
    ? csv(a) === csv(b)
    : String(a ?? '') === String(b ?? '');
const idOf = (row: Record<string, unknown>) => String(row['.id'] ?? row.id ?? '');
function basePorts(snapshot: Record<string, Array<Record<string, unknown>>>): string[] {
  const row = (snapshot['/ip/firewall/filter'] ?? []).find((x) => x.comment === BASE_TCP_RULE);
  return String(row?.['dst-port'] ?? '').split(',').filter(Boolean);
}
function natAddress(snapshot: Record<string, Array<Record<string, unknown>>>): string | undefined {
  const row = (snapshot['/ip/firewall/address-list'] ?? []).find((x) => x.list === 'mgmt-support');
  const c = parseCidr(String(row?.address ?? ''));
  if (!c) return;
  const size = 1n << BigInt(c.family === 4 ? 32 - c.prefix : 128 - c.prefix);
  return size < 2n ? undefined : formatAddress(c.family, cidrOffset(c, size - 2n));
}

function tenantObjects(
  d: ReconcileDesired,
  snapshot: Record<string, Array<Record<string, unknown>>>,
): Array<{ path: string; fields: Record<string, unknown> }> {
  const out: Array<{ path: string; fields: Record<string, unknown> }> = [];
  const comment = (s: string) => `${TENANT}${s}`;
  if (d.gatewayPublicKey) {
    out.push({
      path: '/interface/wireguard/peers',
      fields: {
        interface: 'wg-mgmt',
        'public-key': d.gatewayPublicKey,
        'allowed-address': d.gatewayNet,
        comment: comment(' - gateway de acesso'),
      },
    });
  }
  out.push({
    path: '/ip/firewall/address-list',
    fields: {
      list: 'mgmt-gateway',
      address: d.gatewayNet,
      comment: comment(' - origens do gateway de acesso'),
    },
  });
  for (const owner of d.owners ?? []) {
    const addresses = [...(owner.addresses ?? owner.devices ?? [])].sort();
    for (const address of addresses) {
      out.push({
        path: '/ip/firewall/address-list',
        fields: {
          list: `mns-mgmt-t-${owner.label}`,
          address,
          comment: comment(` - ${owner.label}`),
        },
      });
    }
    if (addresses.length) {
      const ports = (d.deviceTcpPorts ?? basePorts(snapshot)).join(',');
      out.push({
        path: '/ip/firewall/filter',
        fields: {
          chain: 'forward',
          action: 'accept',
          'src-address': owner.source,
          'dst-address-list': `mns-mgmt-t-${owner.label}`,
          protocol: 'tcp',
          'dst-port': ports,
          comment: comment(` - ${owner.label} (tcp)`),
        },
      });
      out.push({
        path: '/ip/firewall/filter',
        fields: {
          chain: 'forward',
          action: 'accept',
          'src-address': owner.source,
          'dst-address-list': `mns-mgmt-t-${owner.label}`,
          protocol: 'icmp',
          comment: comment(` - ${owner.label} (icmp)`),
        },
      });
    }
  }
  out.push({
    path: '/ip/firewall/filter',
    fields: {
      chain: 'forward',
      action: 'drop',
      'src-address-list': 'mgmt-gateway',
      comment: comment(' - gateway drop resto (tenant nunca alcanca outro tenant)'),
    },
  });
  out.push({
    path: '/ip/firewall/filter',
    fields: {
      chain: 'input',
      action: 'drop',
      'src-address-list': 'mgmt-gateway',
      comment: comment(' - gateway nao gerencia o concentrador'),
    },
  });
  const to = natAddress(snapshot);
  out.push({
    path: '/ip/firewall/nat',
    fields: {
      chain: 'srcnat',
      action: 'src-nat',
      'src-address-list': 'mgmt-gateway',
      'out-interface': 'wg-mgmt',
      ...(to ? { 'to-addresses': to } : {}),
      comment: comment(' - gateway para equipamentos (origem de suporte)'),
    },
  });
  return out;
}
function peerObjects(d: ReconcileDesired) {
  return (d.peers ?? []).filter((p) => p.protocol === 'wireguard' && p.publicKey).map((p) => ({
    path: '/interface/wireguard/peers',
    fields: {
      interface: 'wg-mgmt',
      'public-key': p.publicKey!,
      'allowed-address': p.allowedAddresses.join(','),
      comment: `${PEER}${p.address} ${p.ownerLabel}`,
    },
  }));
}
export function renderDesired(
  d: ReconcileDesired,
  snapshot: Record<string, Array<Record<string, unknown>>> = {},
): Array<{ path: string; fields: Record<string, unknown> }> {
  return [...peerObjects(d), ...tenantObjects(d, snapshot)];
}
function identity(
  item: { path: string; fields: Record<string, unknown> },
  row: Record<string, unknown>,
): boolean {
  if (item.path === '/interface/wireguard/peers') {
    return row['public-key'] === item.fields['public-key'] && row.interface === 'wg-mgmt';
  }
  if (item.path === '/ip/firewall/address-list') {
    return row.comment === item.fields.comment && row.list === item.fields.list &&
      row.address === item.fields.address;
  }
  if (item.path === '/ip/firewall/filter') {
    const drop = item.fields.action === 'drop';
    return row.comment === item.fields.comment && row.chain === item.fields.chain &&
      row.action === item.fields.action && (drop
        ? row['src-address-list'] === item.fields['src-address-list']
        : row.protocol === item.fields.protocol &&
          row['src-address'] === item.fields['src-address'] &&
          row['dst-address-list'] === item.fields['dst-address-list']);
  }
  return row.comment === item.fields.comment && row.chain === item.fields.chain &&
    row.action === item.fields.action &&
    row['src-address-list'] === item.fields['src-address-list'];
}
function writable(fields: Record<string, unknown>, row?: Record<string, unknown>) {
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(fields)) out[key] = fields[key];
  for (const key of ['disabled', 'to-addresses', 'comment', 'interface']) {
    if (row && key in row && !(key in out)) out[key] = row[key];
  }
  return out;
}
function writableRow(path: string, row: Record<string, unknown>) {
  const keys = path === '/interface/wireguard/peers'
    ? ['interface', 'public-key', 'allowed-address', 'comment', 'disabled']
    : path === '/ip/firewall/address-list'
    ? ['list', 'address', 'comment', 'disabled']
    : path === '/ip/firewall/filter'
    ? [
      'chain',
      'action',
      'src-address',
      'dst-address-list',
      'protocol',
      'dst-port',
      'comment',
      'disabled',
    ]
    : [
      'chain',
      'action',
      'src-address-list',
      'out-interface',
      'to-addresses',
      'comment',
      'disabled',
    ];
  const out: Record<string, unknown> = {};
  for (const key of keys) if (key in row) out[key] = row[key];
  return out;
}
function unregisteredPeers(
  snapshot: Record<string, Array<Record<string, unknown>>>,
  desired: ReconcileDesired,
): unknown[] {
  const keys = new Set((desired.peers ?? []).map((p) => p.publicKey).filter(Boolean));
  return (snapshot['/interface/wireguard/peers'] ?? []).filter((row) =>
    row.interface === 'wg-mgmt' &&
    (row.disabled === true ||
      (!String(row.comment ?? '').startsWith(PEER) && !keys.has(String(row['public-key'] ?? ''))))
  ).map((row) => ({
    id: idOf(row),
    publicKey: String(row['public-key'] ?? ''),
    comment: String(row.comment ?? ''),
    disabled: row.disabled === true,
  }));
}

export function planReconcile(
  d: ReconcileDesired,
  snapshot: Record<string, Array<Record<string, unknown>>>,
  excludedNets: string[] = [],
): ReconcileOperation[] {
  const wanted = renderDesired(d, snapshot);
  const operations: ReconcileOperation[] = [];
  const peers = (snapshot['/interface/wireguard/peers'] ?? []).filter((r) =>
    r.interface === 'wg-mgmt'
  );
  for (const item of wanted) {
    const rows = item.path === '/interface/wireguard/peers'
      ? peers.filter((r) => r.disabled !== true)
      : (snapshot[item.path] ?? []);
    const found = rows.find((r) => identity(item, r));
    if (!found) operations.push({ path: item.path, action: 'add', fields: item.fields });
    else {
      const fields = { ...item.fields };
      if (item.path === '/interface/wireguard/peers') {
        const preserved = String(found['allowed-address'] ?? '').split(',').filter((raw) => {
          const p = parseAddress(raw.split('/')[0]);
          return p?.family === 4 && excludedNets.some((net) => {
            const c = parseCidr(net);
            return !!c && cidrContains(c, p);
          });
        });
        fields['allowed-address'] = [
          ...new Set(`${fields['allowed-address']}`.split(',').concat(preserved)),
        ].join(',');
      }
      if (Object.entries(fields).some(([k, v]) => !same(found[k], v, k))) {
        operations.push({
          path: item.path,
          action: 'set',
          id: idOf(found),
          fields: writable(fields, found),
        });
      }
    }
  }
  for (const [path, rows] of Object.entries(snapshot)) {
    for (const row of rows) {
      if (path === '/interface/wireguard/peers' && row.interface !== 'wg-mgmt') continue;
      if (
        !path.startsWith('/interface/wireguard/peers') && !path.startsWith('/ip/firewall/')
      ) continue;
      const comment = String(row.comment ?? '');
      if (!comment.startsWith(TENANT) && !comment.startsWith(PEER)) continue;
      const wantedRow = wanted.some((item) => item.path === path && identity(item, row));
      if (
        !wantedRow && row.disabled !== true &&
        !(path === '/interface/wireguard/peers' && (d.peers ?? []).length === 0)
      ) operations.push({ path, action: 'remove', id: idOf(row) });
    }
  }
  for (const path of ['/ip/firewall/filter', '/ip/firewall/nat']) {
    const rows = snapshot[path] ?? [];
    const groups = path === '/ip/firewall/filter'
      ? [['forward', rows.find((r) => r.comment === BASE_TCP_RULE)?.['.id']], [
        'input',
        rows.find((r) => r.comment === INPUT_ANCHOR)?.['.id'],
      ]]
      : [['nat', rows[0]?.['.id']]];
    for (const [chain, anchor] of groups) {
      const items = wanted.filter((x) =>
        x.path === path && (path !== '/ip/firewall/filter' || x.fields.chain === chain)
      );
      const ids = items.map((i) => idOf(rows.find((r) => identity(i, r)) ?? {})).filter(Boolean);
      for (let i = 0; i < ids.length; i++) {
        const current = rows.findIndex((r) => idOf(r) === ids[i]);
        const next = ids[i + 1] ?? anchor;
        const destination = next ? rows.findIndex((r) => idOf(r) === String(next)) : -1;
        if (current >= 0 && destination >= 0 && current > destination) {
          operations.push({
            path,
            action: 'move',
            id: ids[i],
            fields: { destination: String(next) },
          });
        }
      }
    }
  }
  return operations;
}

class RestNetworkError extends Error {}
function requestOnPinnedSocket(
  host: string,
  auth: string,
  pin: string,
  path: string,
  method: string,
  body?: unknown,
): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const url = new URL(`https://${host}`);
    const socket = tls.connect({
      host: url.hostname,
      port: Number(url.port || 443),
      rejectUnauthorized: false,
      servername: undefined,
      minVersion: 'TLSv1.2',
    });
    let settled = false;
    const fail = (e: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      reject(e);
    };
    const timer = setTimeout(
      () => fail(new RestNetworkError('RouterOS REST request timed out')),
      15000,
    );
    socket.once('error', (e) => fail(new RestNetworkError(e.message)));
    socket.once('secureConnect', () => {
      const actual = String(socket.getPeerCertificate()?.fingerprint256 ?? '').replaceAll(':', '')
        .toLowerCase();
      if (actual !== pin.toLowerCase()) return fail(new Error('tls pin mismatch'));
      const payload = body === undefined ? '' : JSON.stringify(body);
      const headers = [
        `${method} /rest${path} HTTP/1.1`,
        `Host: ${url.hostname}`,
        `Authorization: Basic ${auth}`,
        'Accept: application/json',
        ...(body === undefined
          ? []
          : ['Content-Type: application/json', `Content-Length: ${Buffer.byteLength(payload)}`]),
        'Connection: close',
        '',
        payload,
      ];
      socket.write(headers.join('\r\n'));
    });
    let data = '';
    socket.on('data', (chunk) => {
      data += new TextDecoder().decode(chunk);
      const split = data.indexOf('\r\n\r\n');
      if (split < 0) return;
      const head = data.slice(0, split);
      const status = Number(/^HTTP\/\d\.\d (\d+)/.exec(head)?.[1] ?? 0);
      const text = data.slice(split + 4);
      if (!status) return;
      if (status >= 300) return fail(new Error(`RouterOS REST HTTP ${status}`));
      if (
        head.toLowerCase().includes('transfer-encoding: chunked') && !text.endsWith('\r\n0\r\n\r\n')
      ) return;
      clearTimeout(timer);
      settled = true;
      socket.destroy();
      if (status === 204 || !text.trim()) return resolve(null);
      try {
        resolve(JSON.parse(text.replace(/\r\n0\r\n\r\n$/, '')));
      } catch {
        fail(new RestNetworkError('Invalid RouterOS REST response'));
      }
    });
  });
}
export interface RestClient {
  list(path: string): Promise<Array<Record<string, unknown>>>;
  add(path: string, fields: Record<string, unknown>): Promise<string | null>;
  set(path: string, id: string, fields: Record<string, unknown>): Promise<void>;
  remove(path: string, id: string): Promise<void>;
  move(path: string, id: string, before: string): Promise<void>;
  backup(name: string): Promise<void>;
}
export class RouterOsRest implements RestClient {
  constructor(
    private readonly host: string,
    private readonly auth: string,
    private readonly pin: string,
  ) {}
  request(path: string, method = 'GET', body?: unknown) {
    return requestOnPinnedSocket(this.host, this.auth, this.pin, path, method, body);
  }
  async list(path: string) {
    const v = await this.request(path);
    return Array.isArray(v) ? v as Array<Record<string, unknown>> : [];
  }
  async add(path: string, fields: Record<string, unknown>) {
    const v = await this.request(path, 'PUT', fields) as Record<string, unknown> | null;
    return v ? String(v['.id'] ?? v.id ?? '') || null : null;
  }
  async set(path: string, id: string, fields: Record<string, unknown>) {
    await this.request(`${path}/${encodeURIComponent(id)}`, 'PATCH', fields);
  }
  async remove(path: string, id: string) {
    await this.request(`${path}/${encodeURIComponent(id)}`, 'DELETE');
  }
  async move(path: string, id: string, before: string) {
    await this.request(`${path}/move`, 'POST', { '.id': id, destination: before });
  }
  async backup(name: string) {
    await this.request('/system/backup/save', 'POST', { name });
  }
}
export function pinnedRouterOsRest(
  hub: ReconcileHub,
  credential: ReconcileCredential,
): Promise<RestClient> {
  if (!credential.username || !credential.password || !HEX64.test(hub.apiTlsSha256)) {
    throw new Error('Invalid RouterOS reconcile TLS or credential settings');
  }
  return Promise.resolve(
    new RouterOsRest(
      hub.apiAddress,
      btoa(`${credential.username}:${credential.password}`),
      hub.apiTlsSha256,
    ),
  );
}

export interface ReconcileOptions {
  api: ReconcileApi;
  unwrap: Unwrap;
  rest: (hub: ReconcileHub, credential: ReconcileCredential) => Promise<RestClient>;
  log: (message: string) => void;
  now?: () => Date;
}
export class MgmtVpnReconciler {
  #lastDigest = '';
  #lastRun = 0;
  #running = false;
  constructor(private readonly options: ReconcileOptions) {}
  async sync(force = false): Promise<void> {
    if (this.#running) return;
    this.#running = true;
    try {
      await this.#run(force);
    } finally {
      this.#running = false;
    }
  }
  async #run(force: boolean) {
    let raw: unknown;
    try {
      raw = await this.options.api.mgmtVpnReconcile();
    } catch (e) {
      this.options.log(
        `management VPN reconcile API failed: ${(e as Error).message.slice(0, 200)}`,
      );
      return;
    }
    const hub = (raw as { hub?: ReconcileHub } | null)?.hub;
    if (!hub) return;
    const now = (this.options.now ?? (() => new Date()))().getTime();
    if (!force && hub.desiredDigest === this.#lastDigest && now - this.#lastRun < 600000) return;
    const report = async (
      result: ReconcileResult,
      plan: ReconcileOperation[],
      error: string | null = null,
      unregistered: unknown[] = [],
    ) => {
      try {
        await this.options.api.mgmtVpnReconcileReport({
          hubUuid: hub.uuid,
          mode: hub.mode,
          desiredDigest: hub.desiredDigest,
          planDigest: await digest(plan),
          result,
          plan,
          unregistered,
          error,
        });
      } catch (e) {
        this.options.log(
          `management VPN reconcile report failed: ${(e as Error).message.slice(0, 200)}`,
        );
      }
    };
    this.#lastDigest = hub.desiredDigest;
    this.#lastRun = now;
    if (hub.mode === 'off') return;
    if (!HEX64.test(hub.apiTlsSha256)) {
      await report('blocked', [], 'Reconcile TLS pin is invalid');
      return;
    }
    let rest: RestClient;
    const snapshot: Record<string, Array<Record<string, unknown>>> = {};
    let unregistered: unknown[] = [];
    let issued: { wrapToken: string };
    try {
      issued = await this.options.api.mgmtVpnReconcileCredential();
    } catch (e) {
      this.options.log(
        `management VPN credential API failed: ${(e as Error).message.slice(0, 200)}`,
      );
      return;
    }
    try {
      const credential = await this.options.unwrap(issued.wrapToken);
      if (!credential.username || !credential.password) {
        throw new Error('Reconcile credential has no username/password');
      }
      rest = await this.options.rest(hub, credential);
      for (
        const path of [
          '/interface/wireguard/peers',
          '/ip/firewall/address-list',
          '/ip/firewall/filter',
          '/ip/firewall/nat',
          '/file',
        ]
      ) snapshot[path] = await rest.list(path);
      unregistered = unregisteredPeers(snapshot, hub.desired);
    } catch (e) {
      const message = (e as Error).message.slice(0, 500);
      await report(
        message === 'tls pin mismatch' ? 'blocked' : 'unreachable',
        [],
        message,
        unregistered,
      );
      this.options.log(`management VPN reconcile failed: ${message.slice(0, 200)}`);
      return;
    }
    if ((hub.desired.peers ?? []).length === 0) {
      const prefixed = (snapshot['/interface/wireguard/peers'] ?? []).some((row) =>
        row.interface === 'wg-mgmt' && String(row.comment ?? '').startsWith(PEER)
      );
      if (prefixed) {
        await report('blocked', [], 'desired.peers is empty; refusing peer removal', unregistered);
        return;
      }
    }
    const plan = planReconcile(hub.desired, snapshot, hub.excludedNets ?? []);
    if (!plan.length) {
      await report('in_sync', [], null, unregistered);
      return;
    }
    if (hub.mode === 'report') {
      await report('drift', plan, null, unregistered);
      return;
    }
    const undo: Array<() => Promise<void>> = [];
    try {
      const date = (this.options.now ?? (() => new Date()))().toISOString().slice(0, 10);
      const backup = `mns-mgmt-vpn-${date}`;
      if (!(snapshot['/file'] ?? []).some((r) => r.name === backup || r.filename === backup)) {
        await rest.backup(backup);
      }
      for (const op of plan) {
        if (op.action === 'add') {
          const id = await rest.add(op.path, op.fields ?? {});
          if (id) undo.unshift(() => rest.remove(op.path, id));
        } else if (op.action === 'set') {
          const old = (snapshot[op.path] ?? []).find((r) => idOf(r) === op.id);
          await rest.set(op.path, op.id!, op.fields ?? {});
          if (old) undo.unshift(() => rest.set(op.path, op.id!, writable(op.fields ?? {}, old)));
        } else if (op.action === 'remove') {
          const old = (snapshot[op.path] ?? []).find((r) => idOf(r) === op.id);
          await rest.remove(op.path, op.id!);
          if (old) {
            const restore = writableRow(op.path, old);
            delete restore['.id'];
            delete restore.id;
            undo.unshift(() => rest.add(op.path, restore).then(() => {}));
          }
        } else {
          const before = snapshot[op.path] ?? [];
          const index = before.findIndex((row) => idOf(row) === op.id);
          const restoreBefore = before[index + 1] ? idOf(before[index + 1]) : '';
          await rest.move(op.path, op.id!, String(op.fields?.destination));
          if (restoreBefore) undo.unshift(() => rest.move(op.path, op.id!, restoreBefore));
        }
      }
      const after: Record<string, Array<Record<string, unknown>>> = {};
      for (
        const path of [
          '/interface/wireguard/peers',
          '/ip/firewall/address-list',
          '/ip/firewall/filter',
          '/ip/firewall/nat',
          '/file',
        ]
      ) after[path] = await rest.list(path);
      const remaining = planReconcile(hub.desired, after, hub.excludedNets ?? []);
      if (remaining.length) throw new Error('reconciliation remained non-empty after apply');
      try {
        const scripts = await rest.list('/system/script?name=mnscloud-changelog');
        const script = scripts.find((r) => r.name === 'mnscloud-changelog');
        if (script) {
          await rest.set('/system/script', idOf(script), {
            source: `${
              String(script.source ?? '')
            }# ${date} Isolamento por tenant do gateway de acesso sincronizado\n`,
          });
        }
      } catch (e) {
        this.options.log(`management VPN changelog failed: ${(e as Error).message.slice(0, 200)}`);
      }
      await report('applied', plan, null, unregistered);
    } catch (e) {
      const errors: string[] = [];
      for (const restore of undo) {
        try {
          await restore();
        } catch (x) {
          errors.push((x as Error).message);
        }
      }
      await report(
        'failed',
        plan,
        `${(e as Error).message}${errors.length ? `; rollback: ${errors.join('; ')}` : ''}`.slice(
          0,
          500,
        ),
        unregistered,
      );
    }
  }
}
