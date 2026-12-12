// RouterOS 7 REST reconciliation for the management-VPN hub.  This module deliberately owns
// only objects carrying the MNSCloud management comments; everything else is left untouched.

import { cidrContains, parseAddress, parseCidr } from '../shared/ip.ts';

const TENANT = 'MNSCloud: VPN de gerencia - tenant';
const PEER = 'MNSCloud: VPN de gestao - ';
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
  deviceUuid?: string;
  credentialUuid?: string;
}
export interface ReconcileApi {
  mgmtVpnReconcile(): Promise<unknown>;
  mgmtVpnReconcileCredential(
    body: { deviceUuid: string; credentialUuid: string },
  ): Promise<{ wrapToken: string }>;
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

function tenantObjects(
  d: ReconcileDesired,
): Array<{ path: string; fields: Record<string, unknown> }> {
  const out: Array<{ path: string; fields: Record<string, unknown> }> = [];
  const comment = (suffix: string) => `${TENANT}${suffix}`;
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
    const addresses = owner.addresses ?? owner.devices ?? [];
    for (const address of [...addresses].sort()) {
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
      const ports = (d.deviceTcpPorts ?? []).join(',');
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
  out.push({
    path: '/ip/firewall/nat',
    fields: {
      chain: 'srcnat',
      action: 'src-nat',
      'src-address-list': 'mgmt-gateway',
      'out-interface': 'wg-mgmt',
      comment: comment(' - gateway para equipamentos (origem de suporte)'),
    },
  });
  return out;
}

function peerObjects(d: ReconcileDesired) {
  return (d.peers ?? []).filter((p) => p.protocol === 'wireguard' && p.publicKey).map((p) => ({
    path: '/interface/wireguard/peers',
    fields: {
      'public-key': p.publicKey,
      'allowed-address': p.allowedAddresses.join(','),
      comment: `${PEER}${p.address} ${p.ownerLabel}`,
    },
  }));
}
function sameFields(actual: Record<string, unknown>, fields: Record<string, unknown>) {
  return Object.entries(fields).every(([key, value]) =>
    String(actual[key] ?? '') === String(value)
  );
}

function unregisteredPeers(
  snapshot: Record<string, Array<Record<string, unknown>>>,
  desired: ReconcileDesired,
): unknown[] {
  const keys = new Set((desired.peers ?? []).map((peer) => peer.publicKey).filter(Boolean));
  return (snapshot['/interface/wireguard/peers'] ?? []).filter((row) => {
    const key = String(row['public-key'] ?? '');
    const comment = String(row.comment ?? '');
    return row.disabled === true || (comment.startsWith(PEER) && !keys.has(key));
  }).map((row) => ({
    id: String(row['.id'] ?? row.id ?? ''),
    publicKey: String(row['public-key'] ?? ''),
    comment: String(row.comment ?? ''),
    disabled: row.disabled === true,
  }));
}

export function renderDesired(
  d: ReconcileDesired,
): Array<{ path: string; fields: Record<string, unknown> }> {
  return [...peerObjects(d), ...tenantObjects(d)];
}

export interface RestClient {
  list(path: string): Promise<Array<Record<string, unknown>>>;
  add(path: string, fields: Record<string, unknown>): Promise<string | null>;
  set(path: string, id: string, fields: Record<string, unknown>): Promise<void>;
  remove(path: string, id: string): Promise<void>;
  move(path: string, id: string, before: string): Promise<void>;
  backup(name: string): Promise<void>;
}

/** Builds a plan against a RouterOS REST snapshot.  `snapshot` is grouped by REST path. */
export function planReconcile(
  d: ReconcileDesired,
  snapshot: Record<string, Array<Record<string, unknown>>>,
  excludedNets: string[] = [],
): ReconcileOperation[] {
  const wanted = renderDesired(d);
  const operations: ReconcileOperation[] = [];
  for (const item of wanted) {
    const rows = snapshot[item.path] ?? [];
    const found = rows.find((row) =>
      item.fields['public-key']
        ? row['public-key'] === item.fields['public-key']
        : row.comment === item.fields.comment
    );
    if (!found) operations.push({ path: item.path, action: 'add', fields: item.fields });
    else {
      const fields = { ...item.fields };
      if (item.path === '/interface/wireguard/peers' && fields['allowed-address']) {
        const preserved = String(found['allowed-address'] ?? '').split(',').filter((raw) => {
          const parsed = parseAddress(raw.split('/')[0]);
          return parsed?.family === 4 && excludedNets.some((net) => {
            const cidr = parseCidr(net);
            return !!cidr && cidrContains(cidr, parsed);
          });
        });
        fields['allowed-address'] = [
          ...new Set(`${fields['allowed-address']}`.split(',').concat(preserved)),
        ].join(',');
      }
      if (!sameFields(found, fields)) {
        operations.push({
          path: item.path,
          action: 'set',
          id: String(found['.id'] ?? found.id),
          fields,
        });
      }
    }
  }
  const wantedKeys = new Set(
    wanted.map((item) =>
      item.fields['public-key'] ? `k:${item.fields['public-key']}` : `c:${item.fields.comment}`
    ),
  );
  for (const [path, rows] of Object.entries(snapshot)) {
    if (!path.startsWith('/interface/wireguard/peers') && !path.startsWith('/ip/firewall/')) {
      continue;
    }
    for (const row of rows) {
      const comment = String(row.comment ?? '');
      if (!comment.startsWith(TENANT) && !comment.startsWith(PEER)) continue;
      const key = row['public-key'] ? `k:${row['public-key']}` : `c:${comment}`;
      if (!wantedKeys.has(key)) {
        operations.push({ path, action: 'remove', id: String(row['.id'] ?? row.id) });
      }
    }
  }
  return operations;
}

export class RouterOsRest {
  constructor(
    private readonly base: string,
    private readonly auth: string,
    private readonly fetcher: typeof fetch = fetch,
  ) {}
  async request(path: string, method = 'GET', body?: unknown): Promise<unknown> {
    const response = await this.fetcher(`${this.base}/rest${path}`, {
      method,
      redirect: 'manual',
      headers: {
        Authorization: `Basic ${this.auth}`,
        Accept: 'application/json',
        ...(body ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(15000),
    });
    if (response.status >= 300 && response.status < 400) {
      throw new Error('RouterOS REST redirect refused');
    }
    if (!response.ok) throw new Error(`RouterOS REST HTTP ${response.status}`);
    return response.status === 204 ? null : await response.json();
  }
  async list(path: string) {
    const value = await this.request(path);
    return Array.isArray(value) ? value as Array<Record<string, unknown>> : [];
  }
  add(path: string, fields: Record<string, unknown>) {
    return this.request(path, 'POST', fields).then((value) =>
      typeof value === 'object' && value
        ? String(
          (value as Record<string, unknown>)['.id'] ?? (value as Record<string, unknown>).id ?? '',
        ) || null
        : null
    );
  }
  set(path: string, id: string, fields: Record<string, unknown>) {
    return this.request(`${path}/${encodeURIComponent(id)}`, 'PUT', fields).then(() => {});
  }
  remove(path: string, id: string) {
    return this.request(`${path}/${encodeURIComponent(id)}`, 'DELETE').then(() => {});
  }
  move(path: string, id: string, before: string) {
    return this.set(path, id, { '.nextid': before });
  }
  backup(name: string) {
    return this.request('/system/backup/save', 'POST', { name }).then(() => {});
  }
}

/**
 * Deno's fetch API does not expose the peer certificate.  The controller therefore performs a
 * short `openssl s_client` handshake, hashes the leaf DER, and only then creates a fetch client
 * whose CA is that exact leaf.  The check is repeated for every client (the client is per sync),
 * so an unpinned/self-signed RouterOS certificate can never be accepted.
 */
export async function pinnedRouterOsRest(
  hub: ReconcileHub,
  credential: ReconcileCredential,
): Promise<RestClient> {
  if (!credential.username || !credential.password || !/^[0-9a-f]{64}$/i.test(hub.apiTlsSha256)) {
    throw new Error('Invalid RouterOS reconcile TLS or credential settings');
  }
  const host = hub.apiAddress;
  const probe = await new Deno.Command('openssl', {
    args: ['s_client', '-connect', `${host}:443`, '-servername', host, '-showcerts'],
    stdin: 'null',
    stdout: 'piped',
    stderr: 'null',
  }).output();
  const text = new TextDecoder().decode(probe.stdout);
  const pem = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/.exec(text)?.[0];
  if (!pem) throw new Error('RouterOS TLS certificate unavailable');
  const der = Uint8Array.from(
    atob(pem.replace(/-----(BEGIN|END) CERTIFICATE-----/g, '').replace(/\s+/g, '')),
    (c) => c.charCodeAt(0),
  );
  const hash = await crypto.subtle.digest('SHA-256', der);
  const actual = [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, '0')).join('');
  if (actual.toLowerCase() !== hub.apiTlsSha256.toLowerCase()) {
    throw new Error('RouterOS TLS certificate pin mismatch');
  }
  const client = Deno.createHttpClient({ caCerts: [pem] });
  const auth = btoa(`${credential.username}:${credential.password}`);
  const fetcher: typeof fetch = (input, init) => fetch(input, { ...init, client });
  return new RouterOsRest(`https://${host}`, auth, fetcher);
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
  constructor(private readonly options: ReconcileOptions) {}
  async sync(force = false): Promise<void> {
    const raw = await this.options.api.mgmtVpnReconcile();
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
      const planDigest = await digest(plan);
      await this.options.api.mgmtVpnReconcileReport({
        hubUuid: hub.uuid,
        mode: hub.mode,
        desiredDigest: hub.desiredDigest,
        planDigest,
        result,
        plan,
        unregistered,
        error,
      });
    };
    if (hub.mode === 'off') return;
    if (!HEX64.test(hub.apiTlsSha256) || !hub.deviceUuid || !hub.credentialUuid) {
      await report('blocked', [], 'Reconcile credential is not configured');
      return;
    }
    try {
      const issued = await this.options.api.mgmtVpnReconcileCredential({
        deviceUuid: hub.deviceUuid,
        credentialUuid: hub.credentialUuid,
      });
      const credential = await this.options.unwrap(issued.wrapToken);
      if (!credential.username || !credential.password) {
        throw new Error('Reconcile credential has no username/password');
      }
      const rest = await this.options.rest(hub, credential);
      const paths = [
        '/interface/wireguard/peers',
        '/ip/firewall/address-list',
        '/ip/firewall/filter',
        '/ip/firewall/nat',
      ];
      const snapshot: Record<string, Array<Record<string, unknown>>> = {};
      for (const path of paths) snapshot[path] = await rest.list(path);
      const plan = planReconcile(hub.desired, snapshot, hub.excludedNets ?? []);
      const unregistered = unregisteredPeers(snapshot, hub.desired);
      if (!plan.length) await report('in_sync', [], null, unregistered);
      else if (hub.mode === 'report') await report('drift', plan, null, unregistered);
      else {
        await rest.backup(`mns-mgmt-vpn-${new Date().toISOString().slice(0, 10)}`);
        const undo: Array<() => Promise<void>> = [];
        try {
          for (const op of plan) {
            if (op.action === 'add') {
              const id = await rest.add(op.path, op.fields!);
              if (id) undo.unshift(() => rest.remove(op.path, id));
            } else if (op.action === 'set') {
              const old = (snapshot[op.path] ?? []).find((row) =>
                String(row['.id'] ?? row.id) === op.id
              );
              await rest.set(op.path, op.id!, op.fields!);
              if (old) undo.unshift(() => rest.set(op.path, op.id!, old));
            } else if (op.action === 'remove') {
              const old = (snapshot[op.path] ?? []).find((row) =>
                String(row['.id'] ?? row.id) === op.id
              );
              await rest.remove(op.path, op.id!);
              if (old) {
                const restored = { ...old };
                delete restored['.id'];
                delete restored.id;
                undo.unshift(() => rest.add(op.path, restored).then(() => {}));
              }
            }
          }
          await report('applied', plan, null, unregistered);
        } catch (error) {
          for (const restore of undo) {
            try {
              await restore();
            } catch { /* best effort; the failure is reported */ }
          }
          await report('failed', plan, (error as Error).message.slice(0, 500), unregistered);
        }
      }
      this.#lastDigest = hub.desiredDigest;
      this.#lastRun = now;
    } catch (error) {
      await report('unreachable', [], (error as Error).message.slice(0, 500));
      this.options.log(
        `management VPN reconcile failed: ${(error as Error).message.slice(0, 200)}`,
      );
    }
  }
}
