// RouterOS 7 REST reconciliation for the management-VPN hub. Only MNSCloud-tagged objects are
// writable. TLS is pinned on the socket before the first HTTP byte is written.
import { createHash } from 'node:crypto';
import http from 'node:http';
import tls from 'node:tls';
import { cidrContains, cidrOffset, formatAddress, parseAddress, parseCidr } from '../shared/ip.ts';
import { probeSshBanners, type SshProbeResult } from './mgmt_vpn_probe.ts';

const TENANT = 'MNSCloud: VPN de gerencia - tenant';
const PEER = 'MNSCloud: VPN de gestao - ';
const BASE_TCP_RULE = 'MNSCloud: VPN de gerencia - suporte para equipamentos (tcp)';
const INPUT_ANCHOR = 'MNSCloud: VPN de gerencia - gerencia do concentrador pelo tunel';
const HEX64 = /^[a-f0-9]{64}$/i;
/** Plain code-unit order (the default sort order), stated explicitly. */
const byCodeUnit = (a: string, b: string) => (a < b ? -1 : Number(a > b));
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
  placeBefore?: string;
}
export interface ReconcilePeer {
  addressUUID?: string;
  address: string;
  ownerLabel: string;
  protocol: string;
  publicKey?: string | null;
  name?: string | null;
  secretVersion?: number;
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
  mgmtVpnReconcile(hubUuid?: string): Promise<unknown>;
  mgmtVpn?(): Promise<unknown>;
  mgmtVpnReconcileCredential(
    hubUuid?: string,
  ): Promise<{ wrapToken: string; username?: string | null }>;
  mgmtVpnReconcilePeerSecret(addressUuid: string): Promise<{ wrapToken: string }>;
  mgmtVpnReconcileReport(body: Record<string, unknown>): Promise<void>;
  mgmtVpnReconcileState?(body: Record<string, unknown>): Promise<void>;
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
      Object.keys(value as Record<string, unknown>).sort(byCodeUnit).map((k) =>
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
  String(v ?? '').split(',').map((x) => x.trim()).filter(Boolean).sort(byCodeUnit).join(',');
const same = (a: unknown, b: unknown, key: string) =>
  ['allowed-address', 'dst-port', 'to-addresses'].includes(key)
    ? csv(a) === csv(b)
    : String(a ?? '') === String(b ?? '');
const isTrue = (v: unknown) => String(v) === 'true';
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
    const addresses = [...(owner.addresses ?? owner.devices ?? [])].sort(byCodeUnit);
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
const pppPrefix = PEER;
function pppObjects(d: ReconcileDesired) {
  return (d.peers ?? []).filter((p) =>
    p.protocol === 'sstp' && p.name && (p.secretVersion ?? 0) > 0
  )
    .map((p) => ({
      path: '/ppp/secret',
      fields: {
        name: p.name!,
        service: 'sstp',
        profile: 'mns-mgmt-sstp',
        'remote-address': p.address,
        comment: `${pppPrefix}${p.address} ${p.ownerLabel} v${p.secretVersion}`,
        password: '<vault v' + String(p.secretVersion) + '>',
      },
      addressUUID: p.addressUUID,
      secretVersion: p.secretVersion,
    }));
}
export function renderDesired(
  d: ReconcileDesired,
  snapshot: Record<string, Array<Record<string, unknown>>> = {},
): Array<{ path: string; fields: Record<string, unknown> }> {
  return [...peerObjects(d), ...pppObjects(d), ...tenantObjects(d, snapshot)];
}
function identity(
  item: { path: string; fields: Record<string, unknown> },
  row: Record<string, unknown>,
): boolean {
  if (item.path === '/interface/wireguard/peers') {
    return row['public-key'] === item.fields['public-key'] && row.interface === 'wg-mgmt';
  }
  if (item.path === '/ppp/secret') {
    // A PPP name alone is not ownership. Only an explicitly managed secret may
    // be adopted; unprefixed same-name rows are handled by pppNameConflict().
    return row.name === item.fields.name && String(row.comment ?? '').startsWith(pppPrefix);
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
    : path === '/ppp/secret'
    ? [
      'name',
      'service',
      'profile',
      'remote-address',
      'password',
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
  const peers = (snapshot['/interface/wireguard/peers'] ?? []).filter((row) =>
    row.interface === 'wg-mgmt' &&
    (isTrue(row.disabled) ||
      (!String(row.comment ?? '').startsWith(PEER) && !keys.has(String(row['public-key'] ?? ''))))
  ).map((row) => ({
    id: idOf(row),
    publicKey: String(row['public-key'] ?? ''),
    comment: String(row.comment ?? ''),
    disabled: isTrue(row.disabled),
  }));
  const secrets = (snapshot['/ppp/secret'] ?? []).filter((row) =>
    (String(row.service ?? '') === 'sstp' || String(row.service ?? '') === 'any') &&
    (isTrue(row.disabled) || !String(row.comment ?? '').startsWith(pppPrefix))
  ).map((row) => ({
    id: idOf(row),
    name: String(row.name ?? ''),
    service: String(row.service ?? ''),
    comment: String(row.comment ?? ''),
    disabled: isTrue(row.disabled),
  }));
  return [...peers, ...secrets];
}

const isTenantRow = (r: Record<string, unknown>) => String(r.comment ?? '').startsWith(TENANT);
function firstForeignNat(snapshot: Record<string, Array<Record<string, unknown>>>) {
  return (snapshot['/ip/firewall/nat'] ?? []).find((r) => !isTrue(r.dynamic) && !isTenantRow(r));
}
function filterAnchor(snapshot: Record<string, Array<Record<string, unknown>>>, chain: unknown) {
  const comment = chain === 'input' ? INPUT_ANCHOR : BASE_TCP_RULE;
  const row = (snapshot['/ip/firewall/filter'] ?? []).find((r) => r.comment === comment);
  return row ? idOf(row) : undefined;
}
function addAnchor(
  item: { path: string; fields: Record<string, unknown> },
  snapshot: Record<string, Array<Record<string, unknown>>>,
): string | undefined {
  if (item.path === '/ip/firewall/filter') return filterAnchor(snapshot, item.fields.chain);
  if (item.path === '/ip/firewall/nat') {
    const row = firstForeignNat(snapshot);
    return row ? idOf(row) : undefined;
  }
}
/** Moves of existing tenant rows so that they keep the desired order before their anchor. */
export function planMoves(
  wanted: Array<{ path: string; fields: Record<string, unknown> }>,
  snapshot: Record<string, Array<Record<string, unknown>>>,
): ReconcileOperation[] {
  const ops: ReconcileOperation[] = [];
  const groups: Array<{ path: string; chain?: string; anchor?: string }> = [
    { path: '/ip/firewall/filter', chain: 'forward', anchor: filterAnchor(snapshot, 'forward') },
    { path: '/ip/firewall/filter', chain: 'input', anchor: filterAnchor(snapshot, 'input') },
    {
      path: '/ip/firewall/nat',
      anchor: (() => {
        const row = firstForeignNat(snapshot);
        return row ? idOf(row) : undefined;
      })(),
    },
  ];
  for (const group of groups) {
    const sim = (snapshot[group.path] ?? []).map(idOf);
    const ids = wanted.filter((x) =>
      x.path === group.path && (group.chain === undefined || x.fields.chain === group.chain)
    ).map((i) => (snapshot[group.path] ?? []).find((r) => identity(i, r))).filter(Boolean)
      .map((r) => idOf(r!));
    for (let i = ids.length - 1; i >= 0; i--) {
      const next = i + 1 < ids.length ? ids[i + 1] : group.anchor;
      if (!next) continue;
      const from = sim.indexOf(ids[i]);
      const to = sim.indexOf(next);
      if (from > to && to >= 0) {
        ops.push({ path: group.path, action: 'move', id: ids[i], fields: { destination: next } });
        sim.splice(from, 1);
        sim.splice(to, 0, ids[i]);
      }
    }
  }
  return ops;
}
/** Values that cannot be derived are never planned as a rule without them. */
export function reconcileBlocker(
  d: ReconcileDesired,
  snapshot: Record<string, Array<Record<string, unknown>>>,
): string | null {
  if (!(snapshot['/ip/firewall/filter'] ?? []).some((r) => r.comment === BASE_TCP_RULE)) {
    return 'base hub rules missing (support tcp rule not found)';
  }
  if (!natAddress(snapshot)) return 'mgmt-support address list missing; NAT address unknown';
  if ((d.deviceTcpPorts ?? basePorts(snapshot)).length === 0) return 'device tcp ports unknown';
  // Keep this criterion in lockstep with pppObjects(): an incomplete desired
  // peer must not make a missing profile block unrelated reconciliation.
  const managedSstp = pppObjects(d).length > 0;
  if (managedSstp && !(snapshot['/ppp/profile'] ?? []).some((r) => r.name === 'mns-mgmt-sstp')) {
    return 'mns-mgmt-sstp profile missing';
  }
  return null;
}

function pppNameConflict(
  d: ReconcileDesired,
  snapshot: Record<string, Array<Record<string, unknown>>>,
): boolean {
  const names = new Set(pppObjects(d).map((p) => String(p.fields.name)));
  return (snapshot['/ppp/secret'] ?? []).some((row) =>
    names.has(String(row.name ?? '')) && !String(row.comment ?? '').startsWith(pppPrefix)
  );
}

function removalRollbackBlocker(
  plan: ReconcileOperation[],
  snapshot: Record<string, Array<Record<string, unknown>>>,
): string | null {
  for (const op of plan) {
    if (op.action !== 'remove' || op.path !== '/ppp/secret') continue;
    const row = (snapshot[op.path] ?? []).find((r) => idOf(r) === op.id);
    if (row && !String(row.password ?? '')) {
      return 'refusing SSTP secret removal because its password is unavailable for rollback';
    }
  }
  return null;
}

export function planReconcile(
  d: ReconcileDesired,
  snapshot: Record<string, Array<Record<string, unknown>>>,
  excludedNets: string[] = [],
): ReconcileOperation[] {
  const conflictingNames = new Set(
    (snapshot['/ppp/secret'] ?? []).filter((row) =>
      !String(row.comment ?? '').startsWith(pppPrefix)
    ).map((row) => String(row.name ?? '')),
  );
  const wanted = renderDesired(d, snapshot).filter((item) =>
    item.path !== '/ppp/secret' || !conflictingNames.has(String(item.fields.name))
  );
  const operations: ReconcileOperation[] = [];
  const peers = (snapshot['/interface/wireguard/peers'] ?? []).filter((r) =>
    r.interface === 'wg-mgmt'
  );
  for (const item of wanted) {
    const rows = item.path === '/interface/wireguard/peers'
      ? peers.filter((r) => !isTrue(r.disabled))
      : (snapshot[item.path] ?? []);
    const found = rows.find((r) => identity(item, r));
    if (!found) {
      const placeBefore = addAnchor(item, snapshot);
      operations.push({
        path: item.path,
        action: 'add',
        fields: item.fields,
        ...(placeBefore ? { placeBefore } : {}),
      });
    } else {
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
      if (item.path === '/ppp/secret') {
        // The password is deliberately a report-only placeholder. A same-version secret is
        // already present and must not be rewritten with the placeholder.
        // A manually disabled managed secret is also left disabled; disabling it
        // is an operator choice, not drift for the reconciler to undo.
        delete fields.password;
        const currentVersion = String(found.comment ?? '').match(/ v(\d+)$/)?.[1];
        const wantedVersion = String(item.fields.comment).match(/ v(\d+)$/)?.[1];
        if (currentVersion !== wantedVersion) fields.password = item.fields.password;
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
        !path.startsWith('/interface/wireguard/peers') && path !== '/ppp/secret' &&
        !path.startsWith('/ip/firewall/')
      ) continue;
      const comment = String(row.comment ?? '');
      const managed = path === '/ppp/secret'
        ? comment.startsWith(PEER)
        : comment.startsWith(TENANT) || comment.startsWith(PEER);
      if (!managed) continue;
      if (
        path === '/ppp/secret' &&
        (d.peers ?? []).some((p) =>
          p.protocol === 'sstp' && (p.secretVersion ?? 0) <= 0 && p.name === row.name
        )
      ) continue;
      const wantedRow = wanted.some((item) => item.path === path && identity(item, row));
      if (
        !wantedRow && !isTrue(row.disabled) &&
        !(path === '/interface/wireguard/peers' && (d.peers ?? []).length === 0)
      ) operations.push({ path, action: 'remove', id: idOf(row) });
    }
  }
  operations.push(...planMoves(wanted, snapshot));
  return operations;
}

class RestNetworkError extends Error {}
class RestBlockedError extends Error {}
function errorDetail(text: string): string {
  try {
    const v = JSON.parse(text) as Record<string, unknown>;
    return String(v.detail ?? v.message ?? '').slice(0, 200);
  } catch {
    return '';
  }
}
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
    let req: http.ClientRequest | undefined;
    const finish = (run: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      run();
      socket.destroy();
      req?.destroy();
    };
    const fail = (e: Error) => finish(() => reject(e));
    const timer = setTimeout(
      () => fail(new RestNetworkError('RouterOS REST request timed out')),
      15000,
    );
    socket.on('error', (e) => fail(new RestNetworkError(e.message)));
    socket.once('secureConnect', () => {
      const actual = peerPin(socket);
      if (!actual) return fail(new Error('tls certificate unavailable'));
      if (actual !== pin.toLowerCase()) return fail(new Error('tls pin mismatch'));
      const payload = body === undefined ? undefined : JSON.stringify(body);
      try {
        req = http.request({
          agent: Object.assign(new http.Agent({ keepAlive: false }), {
            createConnection: () => socket,
          }),
          method,
          path: `/rest${path}`,
          headers: {
            Host: url.host,
            Authorization: `Basic ${auth}`,
            Accept: 'application/json',
            Connection: 'close',
            ...(payload === undefined ? {} : {
              'Content-Type': 'application/json',
              'Content-Length': String(Buffer.byteLength(payload)),
            }),
          },
        }, (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(Buffer.from(c)));
          res.on('error', (e) => fail(new RestNetworkError(e.message)));
          res.on('end', () => {
            const status = res.statusCode ?? 0;
            const text = Buffer.concat(chunks).toString('utf8');
            if (status === 401 || status === 403) {
              return fail(new RestBlockedError('credential refused'));
            }
            if (status < 200 || status >= 300) {
              const detail = errorDetail(text);
              return fail(new Error(`RouterOS REST HTTP ${status}${detail ? `: ${detail}` : ''}`));
            }
            if (status === 204 || !text.trim()) return finish(() => resolve(null));
            let parsed: unknown;
            try {
              parsed = JSON.parse(text);
            } catch {
              return fail(new RestNetworkError('Invalid RouterOS REST response'));
            }
            finish(() => resolve(parsed));
          });
        });
        req.on('error', (e) => fail(new RestNetworkError(e.message)));
        req.end(payload);
      } catch (e) {
        fail(new RestNetworkError((e as Error).message));
      }
    });
  });
}
export interface RestClient {
  list(path: string): Promise<Array<Record<string, unknown>>>;
  add(
    path: string,
    fields: Record<string, unknown>,
    placeBefore?: string,
  ): Promise<string | null>;
  set(path: string, id: string, fields: Record<string, unknown>): Promise<void>;
  remove(path: string, id: string): Promise<void>;
  move(path: string, id: string, before?: string): Promise<void>;
  backup(name: string): Promise<void>;
  exportConfig(name: string): Promise<void>;
}
export const isCredentialRefused = (e: unknown) => e instanceof RestBlockedError;
/** SHA-256 of the peer leaf certificate of this very connection (lowercase hex), or '' when absent. */
export function peerPin(socket: tls.TLSSocket): string {
  const cert = socket.getPeerCertificate();
  const raw = cert?.raw as Uint8Array | undefined;
  if (raw && raw.length > 0) return createHash('sha256').update(raw).digest('hex');
  return String(cert?.fingerprint256 ?? '').replace(/:/g, '').toLowerCase();
}

// RouterOS refuses /system/backup/save over REST to a user without the 'policy' policy, which the
// reconcile user never gets (it could edit users). The export keeps the same rollback copy
// (/export needs only read and ftp); when both are refused nothing is applied.
const PERMISSION_DENIED = /not enough permissions|not allowed/i;
async function saveDailyBackup(rest: RestClient, name: string): Promise<void> {
  try {
    await rest.backup(name);
  } catch (e) {
    if (!PERMISSION_DENIED.test((e as Error).message)) throw e;
    await rest.exportConfig(name);
  }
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
  async add(path: string, fields: Record<string, unknown>, placeBefore?: string) {
    const body = placeBefore ? { ...fields, 'place-before': placeBefore } : fields;
    const v = await this.request(path, 'PUT', body) as Record<string, unknown> | null;
    return v ? String(v['.id'] ?? v.id ?? '') || null : null;
  }
  async set(path: string, id: string, fields: Record<string, unknown>) {
    await this.request(`${path}/${encodeURIComponent(id)}`, 'PATCH', fields);
  }
  async remove(path: string, id: string) {
    await this.request(`${path}/${encodeURIComponent(id)}`, 'DELETE');
  }
  async move(path: string, id: string, before?: string) {
    await this.request(
      `${path}/move`,
      'POST',
      before ? { '.id': id, destination: before } : { '.id': id },
    );
  }
  async backup(name: string) {
    await this.request('/system/backup/save', 'POST', { name });
  }
  async exportConfig(name: string) {
    await this.request('/export', 'POST', { file: name });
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

export interface ReconcileStateTarget {
  addressUuid: string;
  address: string;
  protocol: 'wireguard' | 'sstp' | 'proxied';
  publicKey?: string | null;
  peerName?: string | null;
  viaUuid?: string | null;
  sshPort: number;
}

const STATE_INTERVAL_MS = 120000;
const HANDSHAKE_MAX_AGE_MS = 180000;
const SSH_RECHECK_MS = 600000;

function durationMs(value: unknown): number | null {
  if (typeof value !== 'string' || !value) return null;
  const parts = /^(?:(\d+)w)?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m(?!s))?(?:(\d+)s)?(?:(\d+)ms)?$/.exec(
    value,
  );
  if (!parts?.slice(1).some(Boolean)) return null;
  return (Number(parts[1] ?? 0) * 604800000) + (Number(parts[2] ?? 0) * 86400000) +
    (Number(parts[3] ?? 0) * 3600000) + (Number(parts[4] ?? 0) * 60000) +
    (Number(parts[5] ?? 0) * 1000) + Number(parts[6] ?? 0);
}

export function handshakeAt(value: unknown, now: Date): string | null {
  const age = durationMs(value);
  return age === null ? null : new Date(now.getTime() - age).toISOString();
}

type StateMemory = { checkedAt: number; result: SshProbeResult; identity: string };

function nonNegativeInteger(value: unknown): number | null {
  const number = typeof value === 'number' ? value : Number(value);
  return Number.isSafeInteger(number) && number >= 0 ? number : null;
}

function stateIdentity(target: ReconcileStateTarget): string {
  return `${target.protocol}:${target.publicKey ?? target.peerName ?? target.viaUuid ?? ''}`;
}
function text(value: unknown): string {
  return typeof value === 'string' || typeof value === 'number' ? String(value) : '';
}

function peerEndpoint(
  peer: Record<string, unknown> | undefined,
  session: Record<string, unknown> | undefined,
): string | null {
  const address = text(peer?.['current-endpoint-address']);
  if (address) {
    const port = text(peer?.['current-endpoint-port']);
    return port ? `${address}:${port}` : address;
  }
  return text(session?.['caller-id']) || null;
}

function observeTarget(
  target: ReconcileStateTarget,
  wireguard: Array<Record<string, unknown>>,
  active: Array<Record<string, unknown>>,
  now: Date,
) {
  const peer = target.protocol === 'wireguard'
    ? wireguard.find((row) => row['public-key'] === target.publicKey)
    : undefined;
  const session = target.protocol === 'sstp'
    ? active.find((row) => row.service === 'sstp' && row.name === target.peerName)
    : undefined;
  const handshake = peer ? handshakeAt(peer['last-handshake'], now) : null;
  let isUp = false;
  if (target.protocol === 'wireguard' && handshake !== null) {
    isUp = now.getTime() - Date.parse(handshake) <= HANDSHAKE_MAX_AGE_MS;
  } else if (target.protocol === 'sstp') {
    isUp = !!session;
  }
  return {
    target,
    handshake,
    active: target.protocol === 'sstp' ? !!session : null,
    isUp,
    rxBytes: peer ? nonNegativeInteger(peer.rx) : null,
    txBytes: peer ? nonNegativeInteger(peer.tx) : null,
    endpoint: peerEndpoint(peer, session),
  };
}

function noTunnelState(target: ReconcileStateTarget) {
  return {
    addressUuid: target.addressUuid,
    lastHandshakeAt: null,
    active: target.protocol === 'sstp' ? false : null,
    rxBytes: null,
    txBytes: null,
    endpoint: null,
    sshState: null,
    sshError: null,
  };
}

async function configuredHubIds(api: ReconcileApi): Promise<string[] | null> {
  if (!api.mgmtVpn) return null;
  const raw = await api.mgmtVpn();
  if (!raw || typeof raw !== 'object') return [];
  const value = raw as {
    hubs?: Array<{ hub?: { uuid?: unknown } }>;
    hub?: { uuid?: unknown } | null;
  };
  if (Array.isArray(value.hubs)) {
    return value.hubs.map((item) => item.hub?.uuid).filter((id): id is string =>
      typeof id === 'string'
    );
  }
  return value.hub?.uuid && typeof value.hub.uuid === 'string' ? [value.hub.uuid] : [];
}

export class MgmtVpnReconciler {
  /** Cadence per hub: one hub's digest/run never silences another. */
  readonly #cadence = new Map<string, { digest: string; run: number }>();
  #running = false;
  #stateTimer: ReturnType<typeof setInterval> | null = null;
  readonly #stateMemory = new Map<string, StateMemory>();
  constructor(private readonly options: ReconcileOptions) {}
  start(intervalMs = STATE_INTERVAL_MS) {
    void this.stateSync();
    this.#stateTimer = setInterval(() => void this.stateSync(), intervalMs);
  }
  stop() {
    if (this.#stateTimer) clearInterval(this.#stateTimer);
    this.#stateTimer = null;
  }
  async sync(force = false): Promise<void> {
    if (this.#running) return;
    this.#running = true;
    try {
      await this.#run(force);
    } finally {
      this.#running = false;
    }
  }

  async stateSync(): Promise<void> {
    if (this.#running) return;
    this.#running = true;
    try {
      await this.#runState();
    } finally {
      this.#running = false;
    }
  }

  async #runState() {
    const api = this.options.api;
    if (!api.mgmtVpnReconcileState) return;
    let ids: string[] | null;
    try {
      ids = await configuredHubIds(api);
    } catch (e) {
      this.options.log(`management VPN state API failed: ${(e as Error).message.slice(0, 200)}`);
      return;
    }
    if (ids && ids.length > 1) {
      for (const id of ids) await this.#runStateForHub(id);
      return;
    }
    await this.#runStateForHub(ids?.[0]);
  }

  async #runStateForHub(hubUuid?: string) {
    const api = this.options.api;
    if (!api.mgmtVpnReconcileState) return;
    let raw: unknown;
    try {
      raw = await api.mgmtVpnReconcile(hubUuid);
    } catch (e) {
      this.options.log(`management VPN state API failed: ${(e as Error).message.slice(0, 200)}`);
      return;
    }
    const hub = (raw as { hub?: ReconcileHub & { stateTargets?: ReconcileStateTarget[] } } | null)
      ?.hub;
    if (!hub || hub.mode === 'off' || !Array.isArray(hub.stateTargets)) return;
    const now = (this.options.now ?? (() => new Date()))();
    const reportNoTunnel = async () => {
      try {
        await api.mgmtVpnReconcileState!({
          hubUuid: hub.uuid,
          observedAt: now.toISOString(),
          peers: hub.stateTargets!.map(noTunnelState),
        });
      } catch (e) {
        this.options.log(
          `management VPN state report failed: ${(e as Error).message.slice(0, 200)}`,
        );
      }
    };
    let rest: RestClient;
    let issued: { wrapToken: string; username?: string | null };
    try {
      issued = await this.options.api.mgmtVpnReconcileCredential(hub.uuid);
    } catch (e) {
      this.options.log(
        `management VPN state credential failed: ${(e as Error).message.slice(0, 200)}`,
      );
      return;
    }
    try {
      const unwrapped = await this.options.unwrap(issued.wrapToken);
      const credential = {
        ...unwrapped,
        username: unwrapped.username || issued.username || undefined,
      };
      if (!credential.username || !credential.password) throw new Error('Invalid state credential');
      rest = await this.options.rest(hub, credential);
    } catch (e) {
      this.options.log(`management VPN state read failed: ${(e as Error).message.slice(0, 200)}`);
      await reportNoTunnel();
      return;
    }
    let wireguard: Array<Record<string, unknown>>;
    let active: Array<Record<string, unknown>>;
    try {
      wireguard = await rest.list('/interface/wireguard/peers');
      active = await rest.list('/ppp/active');
    } catch (e) {
      this.options.log(`management VPN state read failed: ${(e as Error).message.slice(0, 200)}`);
      await reportNoTunnel();
      return;
    }
    const targets = hub.stateTargets;
    const known = new Set(targets.map((target) => target.addressUuid));
    for (const id of this.#stateMemory.keys()) {
      if (!known.has(id)) this.#stateMemory.delete(id);
    }
    const observations = targets.map((target) => observeTarget(target, wireguard, active, now));
    const upById = new Map(observations.map((item) => [item.target.addressUuid, item.isUp]));
    for (const item of observations) {
      if (item.target.protocol === 'proxied') {
        item.isUp = !!item.target.viaUuid && upById.get(item.target.viaUuid) === true;
      }
    }
    const probes = observations.filter((item) => item.isUp)
      .filter((item) => {
        const identity = stateIdentity(item.target);
        const prior = this.#stateMemory.get(item.target.addressUuid);
        return !prior || prior.identity !== identity ||
          now.getTime() - prior.checkedAt >= SSH_RECHECK_MS;
      });
    const probeResults = await probeSshBanners(
      probes.map((item) => ({ address: item.target.address, port: item.target.sshPort })),
    );
    probes.forEach((item, index) => {
      this.#stateMemory.set(item.target.addressUuid, {
        checkedAt: now.getTime(),
        result: probeResults[index],
        identity: stateIdentity(item.target),
      });
    });
    const peers = observations.map((item) => {
      const memory = this.#stateMemory.get(item.target.addressUuid);
      const ssh = item.isUp && memory?.identity === stateIdentity(item.target)
        ? memory.result
        : null;
      return {
        addressUuid: item.target.addressUuid,
        lastHandshakeAt: item.handshake,
        active: item.active,
        rxBytes: item.rxBytes,
        txBytes: item.txBytes,
        endpoint: item.endpoint,
        sshState: ssh?.state ?? null,
        sshError: ssh?.error ?? null,
      };
    });
    try {
      await api.mgmtVpnReconcileState({ hubUuid: hub.uuid, observedAt: now.toISOString(), peers });
    } catch (e) {
      this.options.log(`management VPN state report failed: ${(e as Error).message.slice(0, 200)}`);
    }
  }
  async #run(force: boolean) {
    let ids: string[] | null;
    try {
      ids = await configuredHubIds(this.options.api);
    } catch (e) {
      this.options.log(
        `management VPN reconcile API failed: ${(e as Error).message.slice(0, 200)}`,
      );
      return;
    }
    if (ids && ids.length > 1) {
      for (const id of ids) await this.#runHub(force, id);
      return;
    }
    await this.#runHub(force, ids?.[0]);
  }

  #now(): Date {
    return (this.options.now ?? (() => new Date()))();
  }

  /** Reads the desired state of one hub; null when the API failed or there is no hub. */
  async #fetchHub(hubUuid?: string): Promise<ReconcileHub | null> {
    let raw: unknown;
    try {
      raw = await this.options.api.mgmtVpnReconcile(hubUuid);
    } catch (e) {
      this.options.log(
        `management VPN reconcile API failed: ${(e as Error).message.slice(0, 200)}`,
      );
      return null;
    }
    return (raw as { hub?: ReconcileHub } | null)?.hub ?? null;
  }

  /** True when the same desired state already ran less than ten minutes ago (and is not forced). */
  #cadenceFresh(hub: ReconcileHub, force: boolean, now: number): boolean {
    if (force) return false;
    const last = this.#cadence.get(hub.uuid);
    if (!last) return false;
    return hub.desiredDigest === last.digest && now - last.run < 600000;
  }

  #reporter(hub: ReconcileHub): ReconcileReporter {
    return async (result, plan, error = null, unregistered = []) => {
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
  }

  /** Issues the credential, opens the REST client and reads the snapshot; null after reporting. */
  async #connect(hub: ReconcileHub, report: ReconcileReporter): Promise<Connection | null> {
    let issued: { wrapToken: string; username?: string | null };
    try {
      issued = await this.options.api.mgmtVpnReconcileCredential(hub.uuid);
    } catch (e) {
      this.options.log(
        `management VPN credential API failed: ${(e as Error).message.slice(0, 200)}`,
      );
      // 409: the hub has no platform device or primary password credential. Report it so the
      // master sees why nothing happens; other failures are transient and retried silently.
      if ((e as { status?: unknown }).status === 409) {
        await report('blocked', [], 'Reconcile credential is not configured');
      }
      return null;
    }
    try {
      const unwrapped = await this.options.unwrap(issued.wrapToken);
      // The vault keeps the password; the login comes with the wrap (credential username).
      const credential = {
        ...unwrapped,
        username: unwrapped.username || issued.username || undefined,
      };
      if (!credential.username || !credential.password) {
        throw new Error('Reconcile credential has no username/password');
      }
      const rest = await this.options.rest(hub, credential);
      const snapshot = await readSnapshot(rest);
      return { rest, snapshot, unregistered: unregisteredPeers(snapshot, hub.desired) };
    } catch (e) {
      const message = (e as Error).message.slice(0, 500);
      await report(
        message === 'tls pin mismatch' || isCredentialRefused(e) ? 'blocked' : 'unreachable',
        [],
        message,
        [],
      );
      this.options.log(`management VPN reconcile failed: ${message.slice(0, 200)}`);
      return null;
    }
  }

  async #runHub(force: boolean, hubUuid?: string) {
    const hub = await this.#fetchHub(hubUuid);
    if (!hub) return;
    const now = this.#now().getTime();
    if (this.#cadenceFresh(hub, force, now)) return;
    const report = this.#reporter(hub);
    this.#cadence.set(hub.uuid, { digest: hub.desiredDigest, run: now });
    if (hub.mode === 'off') return;
    if (!HEX64.test(hub.apiTlsSha256)) {
      await report('blocked', [], 'Reconcile TLS pin is invalid');
      return;
    }
    const connection = await this.#connect(hub, report);
    if (!connection) return;
    const { rest, snapshot, unregistered } = connection;
    const blocker = preflightBlocker(hub, snapshot);
    if (blocker) {
      await report('blocked', [], blocker, unregistered);
      return;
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
    const removalBlocker = removalRollbackBlocker(plan, snapshot);
    if (removalBlocker) {
      await report('blocked', [], removalBlocker, unregistered);
      return;
    }
    await this.#apply(hub, rest, snapshot, plan, report, unregistered);
  }

  /** Applies the plan; any failure rolls the executed operations back and is reported. */
  async #apply(
    hub: ReconcileHub,
    rest: RestClient,
    snapshot: Snapshot,
    plan: ReconcileOperation[],
    report: ReconcileReporter,
    unregistered: unknown[],
  ) {
    const undo: Array<() => Promise<void>> = [];
    try {
      const passwords = await this.#sstpPasswords(hub, plan);
      const date = this.#now().toISOString().slice(0, 10);
      const backup = `mns-mgmt-vpn-${date}`;
      const files = snapshot['/file'] ?? [];
      const hasBackup = files.some((r) =>
        [backup, `${backup}.backup`, `${backup}.rsc`].includes(String(r.name ?? r.filename ?? ''))
      );
      if (!hasBackup) await saveDailyBackup(rest, backup);
      for (const op of plan) await applyOperation(rest, snapshot, op, passwords, undo);
      await applyMoves(rest, hub, undo);
      const after = await readSnapshot(rest);
      const remaining = planReconcile(hub.desired, after, hub.excludedNets ?? []);
      if (remaining.length) throw new Error('reconciliation remained non-empty after apply');
      await this.#appendChangelog(rest, date);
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
      const rollback = errors.length ? `; rollback: ${errors.join('; ')}` : '';
      await report(
        'failed',
        plan,
        `${(e as Error).message}${rollback}`.slice(0, 500),
        unregistered,
      );
    }
  }

  /** Fetches the secret of every SSTP peer whose PPP secret the plan writes. */
  async #sstpPasswords(
    hub: ReconcileHub,
    plan: ReconcileOperation[],
  ): Promise<Map<string, string>> {
    const passwords = new Map<string, string>();
    for (const op of plan) {
      if (op.path !== '/ppp/secret' || !op.fields?.password) continue;
      const peer = (hub.desired.peers ?? []).find((p) =>
        p.protocol === 'sstp' && p.name === op.fields?.name
      );
      if (!peer?.addressUUID || peer.secretVersion === undefined) {
        throw new Error('SSTP peer secret is not configured');
      }
      const issuedSecret = await this.options.api.mgmtVpnReconcilePeerSecret(peer.addressUUID);
      const secret = await this.options.unwrap(issuedSecret.wrapToken);
      if (!secret.password) throw new Error('SSTP peer secret has no password');
      passwords.set(String(op.fields.name), secret.password);
    }
    return passwords;
  }

  async #appendChangelog(rest: RestClient, date: string) {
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
  }
}

type Snapshot = Record<string, Array<Record<string, unknown>>>;
type ReconcileReporter = (
  result: ReconcileResult,
  plan: ReconcileOperation[],
  error?: string | null,
  unregistered?: unknown[],
) => Promise<void>;
interface Connection {
  rest: RestClient;
  snapshot: Snapshot;
  unregistered: unknown[];
}

const SNAPSHOT_PATHS = [
  '/interface/wireguard/peers',
  '/ppp/secret',
  '/ppp/profile',
  '/ip/firewall/address-list',
  '/ip/firewall/filter',
  '/ip/firewall/nat',
  '/file',
];

async function readSnapshot(rest: RestClient): Promise<Snapshot> {
  const snapshot: Snapshot = {};
  for (const path of SNAPSHOT_PATHS) snapshot[path] = await rest.list(path);
  return snapshot;
}

/** The reason the plan must not run on this snapshot, or null. */
function preflightBlocker(hub: ReconcileHub, snapshot: Snapshot): string | null {
  if ((hub.desired.peers ?? []).length === 0) {
    const prefixed = (snapshot['/interface/wireguard/peers'] ?? []).some((row) =>
      row.interface === 'wg-mgmt' && String(row.comment ?? '').startsWith(PEER)
    );
    const prefixedPpp = (snapshot['/ppp/secret'] ?? []).some((row) =>
      String(row.comment ?? '').startsWith(PEER)
    );
    if (prefixed || prefixedPpp) return 'desired.peers is empty; refusing peer removal';
  }
  if (pppNameConflict(hub.desired, snapshot)) {
    return 'conflicting PPP secret name without MNSCloud prefix';
  }
  return reconcileBlocker(hub.desired, snapshot);
}

function withPassword(
  op: ReconcileOperation,
  passwords: Map<string, string>,
): Record<string, unknown> {
  const fields = { ...(op.fields ?? {}) };
  if (op.path === '/ppp/secret' && 'password' in fields) {
    fields.password = passwords.get(String(fields.name));
  }
  return fields;
}

/** Executes one plan operation and queues its undo (most recent first). */
async function applyOperation(
  rest: RestClient,
  snapshot: Snapshot,
  op: ReconcileOperation,
  passwords: Map<string, string>,
  undo: Array<() => Promise<void>>,
) {
  if (op.action === 'add') {
    const id = await rest.add(op.path, withPassword(op, passwords), op.placeBefore);
    if (id) undo.unshift(() => rest.remove(op.path, id));
  } else if (op.action === 'set') {
    const old = (snapshot[op.path] ?? []).find((r) => idOf(r) === op.id);
    const fields = withPassword(op, passwords);
    await rest.set(op.path, op.id!, fields);
    if (old) {
      const restore: Record<string, unknown> = {};
      for (const key of Object.keys(fields)) {
        // RouterOS may omit password from a read; never turn that omission into an
        // explicit empty password during rollback.
        if (key === 'password' && !(key in old)) continue;
        restore[key] = old[key] ?? '';
      }
      undo.unshift(() => rest.set(op.path, op.id!, restore));
    }
  } else if (op.action === 'remove') {
    const old = (snapshot[op.path] ?? []).find((r) => idOf(r) === op.id);
    await rest.remove(op.path, op.id!);
    if (old) {
      const restore = writableRow(op.path, old);
      undo.unshift(() => rest.add(op.path, restore).then(() => {}));
    }
  }
}

/** Reorders firewall rules until the live order matches the desired one (three passes at most). */
async function applyMoves(
  rest: RestClient,
  hub: ReconcileHub,
  undo: Array<() => Promise<void>>,
) {
  for (let pass = 0; pass < 3; pass++) {
    const fresh: Snapshot = {};
    for (const path of ['/ip/firewall/filter', '/ip/firewall/nat']) {
      fresh[path] = await rest.list(path);
    }
    const moves = planMoves(renderDesired(hub.desired, fresh), fresh);
    if (!moves.length) break;
    for (const move of moves) {
      const rows = await rest.list(move.path);
      const index = rows.findIndex((row) => idOf(row) === move.id);
      const next = index >= 0 && rows[index + 1] ? idOf(rows[index + 1]) : undefined;
      await rest.move(move.path, move.id!, String(move.fields?.destination));
      undo.unshift(() => rest.move(move.path, move.id!, next));
    }
  }
}
