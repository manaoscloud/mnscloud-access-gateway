import tls from 'node:tls';
import { X509Certificate } from 'node:crypto';
import { assert, assertEquals, assertNotIncludes } from './assert.ts';
import { makeCertificate } from './routeros_mock.ts';
import {
  digest,
  MgmtVpnReconciler,
  planReconcile,
  type ReconcileDesired,
  type ReconcileHub,
  renderDesired,
  type RestClient,
  RouterOsRest,
} from '../src/controller/mgmt_vpn_reconcile.ts';

const MEMORY_SECRET = crypto.randomUUID(); // generated per run, never a fixed credential

const desired: ReconcileDesired = {
  gatewayNet: '10.98.200.0/24',
  gatewayPublicKey: 'A'.repeat(43) + '=',
  deviceTcpPorts: [22, 443],
  owners: [{ label: 'platform', source: '10.98.200.2', addresses: ['10.98.1.2'] }],
  peers: [{
    address: '10.98.1.2',
    ownerLabel: 'platform',
    protocol: 'wireguard',
    publicKey: 'B'.repeat(43) + '=',
    allowedAddresses: ['10.98.1.2/32'],
  }],
};

function sstpDesired(): ReconcileDesired {
  return {
    ...desired,
    peers: [{
      addressUUID: '11111111-1111-4111-8111-111111111111',
      address: '10.98.1.2',
      ownerLabel: 'platform',
      protocol: 'sstp',
      name: 'mns-10-98-1-2',
      secretVersion: 7,
      allowedAddresses: [],
    }],
  } satisfies ReconcileDesired;
}

Deno.test('mgmt reconcile renders the tenant objects in workspace order', () => {
  const rendered = renderDesired(desired);
  assertEquals(rendered.map((x) => `${x.path}:${x.fields.comment ?? x.fields['public-key']}`), [
    '/interface/wireguard/peers:MNSCloud: VPN de gestao - 10.98.1.2 platform',
    '/interface/wireguard/peers:MNSCloud: VPN de gerencia - tenant - gateway de acesso',
    '/ip/firewall/address-list:MNSCloud: VPN de gerencia - tenant - origens do gateway de acesso',
    '/ip/firewall/address-list:MNSCloud: VPN de gerencia - tenant - platform',
    '/ip/firewall/filter:MNSCloud: VPN de gerencia - tenant - platform (tcp)',
    '/ip/firewall/filter:MNSCloud: VPN de gerencia - tenant - platform (icmp)',
    '/ip/firewall/filter:MNSCloud: VPN de gerencia - tenant - gateway drop resto (tenant nunca alcanca outro tenant)',
    '/ip/firewall/filter:MNSCloud: VPN de gerencia - tenant - gateway nao gerencia o concentrador',
    '/ip/firewall/nat:MNSCloud: VPN de gerencia - tenant - gateway para equipamentos (origem de suporte)',
  ]);
});

Deno.test('mgmt reconcile adopts a matching untagged peer and removes only tagged drift', () => {
  const snapshot = {
    '/interface/wireguard/peers': [
      {
        '.id': '*1',
        interface: 'wg-mgmt',
        'public-key': 'B'.repeat(43) + '=',
        'allowed-address': '10.98.1.2/32,10.98.1.9/32',
        comment: '',
      },
      {
        '.id': '*2',
        interface: 'wg-mgmt',
        'public-key': 'C'.repeat(43) + '=',
        comment: 'MNSCloud: VPN de gestao - 10.98.1.3 platform',
      },
      { '.id': '*3', 'public-key': 'D'.repeat(43) + '=', comment: 'operator peer' },
    ],
    '/ip/firewall/address-list': [],
    '/ip/firewall/filter': [],
    '/ip/firewall/nat': [],
  };
  const plan = planReconcile(desired, snapshot, ['10.98.1.0/24']);
  assert(plan.some((op) => op.action === 'set' && op.id === '*1'));
  const adopted = plan.find((op) => op.action === 'set' && op.id === '*1');
  assertEquals(adopted?.fields?.['allowed-address'], '10.98.1.2/32,10.98.1.9/32');
  assert(plan.some((op) => op.action === 'remove' && op.id === '*2'));
  assert(!plan.some((op) => op.id === '*3'));
});

const BASE = 'MNSCloud: VPN de gerencia - suporte para equipamentos (tcp)';
const ANCHOR = 'MNSCloud: VPN de gerencia - gerencia do concentrador pelo tunel';
const TENANT = 'MNSCloud: VPN de gerencia - tenant';
type Row = Record<string, unknown>;

/** Simulated CHR: the REST semantics the reconciler uses (list, PUT add, PATCH, DELETE, POST move). */
class FakeChr {
  tables: Record<string, Row[]> = {};
  writes: string[] = [];
  requests: Array<{ method: string; path: string; body: Row }> = [];
  seq = 100;
  failOn?: (method: string, path: string) => boolean;
  failMessage = 'simulated failure';
  dropAdds?: (path: string, body: Row) => boolean;
  constructor() {
    this.tables['/interface/wireguard/peers'] = [];
    this.tables['/ppp/secret'] = [];
    this.tables['/ppp/profile'] = [{ name: 'mns-mgmt-sstp' }];
    this.tables['/ip/firewall/address-list'] = [
      { '.id': '*A1', list: 'mgmt-support', address: '10.98.0.0/24', comment: 'base' },
    ];
    this.tables['/ip/firewall/filter'] = [
      { '.id': '*F1', chain: 'forward', action: 'accept', comment: 'established' },
      {
        '.id': '*F2',
        chain: 'forward',
        action: 'accept',
        protocol: 'tcp',
        'dst-port': '22,443',
        comment: BASE,
      },
      { '.id': '*F3', chain: 'input', action: 'accept', comment: ANCHOR },
      { '.id': '*F4', chain: 'input', action: 'drop', comment: 'operator' },
    ];
    this.tables['/ip/firewall/nat'] = [
      { '.id': '*N1', chain: 'srcnat', action: 'masquerade', comment: 'foreign 1' },
      { '.id': '*N2', chain: 'srcnat', action: 'masquerade', comment: 'foreign 2' },
    ];
    this.tables['/file'] = [];
    this.tables['/system/script'] = [{ '.id': '*S1', name: 'mnscloud-changelog', source: '' }];
  }
  order(path: string) {
    return this.tables[path].map((r) => String(r.comment ?? r.name));
  }
  handle(method: string, rawPath: string, body: Row = {}): { status: number; json: unknown } {
    const [path, query] = rawPath.split('?');
    if (method !== 'GET') this.requests.push({ method, path, body: structuredClone(body) });
    if (method !== 'GET') this.writes.push(`${method} ${path}`);
    if (method !== 'GET' && this.failOn?.(method, path)) {
      return { status: 500, json: { message: this.failMessage } };
    }
    if (method === 'POST' && path === '/export') {
      this.tables['/file'].push({ name: `${body.file}.rsc` });
      return { status: 200, json: [] };
    }
    if (method === 'POST' && path === '/system/backup/save') {
      this.tables['/file'].push({ name: `${body.name}.backup` });
      return { status: 200, json: [] };
    }
    if (method === 'GET') {
      let rows = this.tables[path] ?? [];
      if (query?.startsWith('name=')) rows = rows.filter((r) => r.name === query.slice(5));
      return { status: 200, json: structuredClone(rows) };
    }
    if (method === 'POST' && path.endsWith('/move')) {
      const table = this.tables[path.slice(0, -5)];
      const from = table.findIndex((r) => r['.id'] === body['.id']);
      const [row] = table.splice(from, 1);
      const to = body.destination ? table.findIndex((r) => r['.id'] === body.destination) : -1;
      if (to < 0) table.push(row);
      else table.splice(to, 0, row);
      return { status: 200, json: [] };
    }
    if (method === 'PUT') {
      if (this.dropAdds?.(path, body)) return { status: 200, json: { '.id': '*GHOST' } };
      const table = this.tables[path];
      const { 'place-before': before, ...fields } = body;
      const row: Row = { '.id': `*${(this.seq++).toString(16)}`, disabled: 'false', ...fields };
      const at = before ? table.findIndex((r) => r['.id'] === before) : -1;
      if (at < 0) table.push(row);
      else table.splice(at, 0, row);
      return { status: 201, json: row };
    }
    const slash = path.lastIndexOf('/');
    const table = this.tables[path.slice(0, slash)];
    const id = decodeURIComponent(path.slice(slash + 1));
    const at = table?.findIndex((r) => r['.id'] === id) ?? -1;
    if (at < 0) return { status: 404, json: { message: 'no such item' } };
    if (method === 'PATCH') Object.assign(table[at], body);
    else if (method === 'DELETE') table.splice(at, 1);
    return { status: 200, json: {} };
  }
  client(): RestClient {
    const call = (m: string, p: string, b?: Row) => {
      const r = this.handle(m, p, b);
      if (r.status >= 300) {
        throw new Error(`HTTP ${r.status}: ${(r.json as { message?: string }).message ?? ''}`);
      }
      return r.json;
    };
    return {
      list: (p) => Promise.resolve(call('GET', p) as Row[]),
      add: (p, f, before) =>
        Promise.resolve(
          String((call('PUT', p, before ? { ...f, 'place-before': before } : f) as Row)['.id']),
        ),
      set: (p, id, f) => Promise.resolve(void call('PATCH', `${p}/${id}`, f)),
      remove: (p, id) => Promise.resolve(void call('DELETE', `${p}/${id}`)),
      move: (p, id, before) =>
        Promise.resolve(void call('POST', `${p}/move`, { '.id': id, destination: before })),
      backup: (name) => Promise.resolve(void call('POST', '/system/backup/save', { name })),
      exportConfig: (name) => Promise.resolve(void call('POST', '/export', { file: name })),
    };
  }
}

async function runHub(
  chr: FakeChr,
  mode: 'report' | 'apply',
  extra: Partial<ReconcileHub> = {},
  rest: RestClient = chr.client(),
  credential: () => Promise<{ wrapToken: string }> = () => Promise.resolve({ wrapToken: 'wrap' }),
  unwrap: (token: string) => Promise<{ username?: string; password: string }> = (token) =>
    Promise.resolve({
      username: token === 'wrap' ? 'mns-platform' : undefined,
      password: MEMORY_SECRET,
    }),
) {
  const reports: Record<string, unknown>[] = [];
  const logs: string[] = [];
  const peerSecretAddresses: string[] = [];
  const hub = {
    uuid: '5d1c1c1e-2b1e-4a53-8f3a-6a4f9c0a1b22',
    mode,
    apiAddress: '10.98.0.1',
    apiTlsSha256: 'a'.repeat(64),
    excludedNets: ['10.98.1.0/24'],
    desired,
    desiredDigest: await digest(desired),
    ...extra,
  };
  await new MgmtVpnReconciler({
    api: {
      mgmtVpnReconcile: () => Promise.resolve({ hub }),
      mgmtVpnReconcileCredential: credential,
      mgmtVpnReconcilePeerSecret: (addressUuid) => {
        peerSecretAddresses.push(addressUuid);
        return Promise.resolve({ wrapToken: `peer-${addressUuid}` });
      },
      mgmtVpnReconcileReport: (body) => {
        reports.push(body);
        return Promise.resolve();
      },
    },
    unwrap,
    rest: () => Promise.resolve(rest),
    log: (m) => logs.push(m),
    now: () => new Date('2026-12-12T10:00:00Z'),
  }).sync(true);
  return { reports, logs, peerSecretAddresses };
}

Deno.test('mgmt reconcile takes the login from the wrap when the secret holds only the password', async () => {
  const chr = new FakeChr();
  const reports: Record<string, unknown>[] = [];
  let login = '';
  const hub = {
    uuid: '5d1c1c1e-2b1e-4a53-8f3a-6a4f9c0a1b22',
    mode: 'report',
    apiAddress: '10.98.0.1',
    apiTlsSha256: 'a'.repeat(64),
    excludedNets: ['10.98.1.0/24'],
    desired,
    desiredDigest: await digest(desired),
  };
  await new MgmtVpnReconciler({
    api: {
      mgmtVpnReconcile: () => Promise.resolve({ hub }),
      mgmtVpnReconcileCredential: () =>
        Promise.resolve({ wrapToken: 'wrap', username: 'mns-platform' }),
      mgmtVpnReconcilePeerSecret: () => Promise.resolve({ wrapToken: 'peer-wrap' }),
      mgmtVpnReconcileReport: (body) => {
        reports.push(body);
        return Promise.resolve();
      },
    },
    unwrap: () => Promise.resolve({ password: MEMORY_SECRET }),
    rest: (_hub, credential) => {
      login = String(credential.username);
      return Promise.resolve(chr.client());
    },
    log: () => {},
    now: () => new Date('2026-12-12T10:00:00Z'),
  }).sync(true);
  assertEquals(login, 'mns-platform');
  assert(reports[0].result !== 'unreachable', JSON.stringify(reports[0]));
});

Deno.test('mgmt reconcile manages SSTP PPP secrets without exposing the password', async () => {
  const chr = new FakeChr();
  const sstp: ReconcileDesired = {
    ...desired,
    peers: [{
      addressUUID: '11111111-1111-4111-8111-111111111111',
      address: '10.98.1.2',
      ownerLabel: 'platform',
      protocol: 'sstp',
      name: 'mns-10-98-1-2',
      secretVersion: 7,
      allowedAddresses: ['10.98.1.2/32'],
    }],
  };
  const { reports, peerSecretAddresses } = await runHub(chr, 'apply', { desired: sstp });
  const secret = chr.tables['/ppp/secret'][0];
  assertEquals(secret.name, 'mns-10-98-1-2');
  assertEquals(secret.password, MEMORY_SECRET);
  const serialized = JSON.stringify(reports);
  assertNotIncludes(serialized, MEMORY_SECRET);
  assert(
    chr.requests.some((request) => request.body.password === MEMORY_SECRET),
    'the password is allowed only in the RouterOS request body',
  );
  assert(serialized.includes('<vault v7>'));
  assertEquals(peerSecretAddresses, ['11111111-1111-4111-8111-111111111111']);
  assertEquals(secret.comment, 'MNSCloud: VPN de gestao - 10.98.1.2 platform v7');
});

Deno.test('mgmt reconcile ignores SSTP version zero and protects legacy PPP names', async () => {
  const chr = new FakeChr();
  chr.tables['/ppp/secret'] = [
    {
      '.id': '*P0',
      name: 'mns-10-98-1-2',
      service: 'sstp',
      profile: 'mns-mgmt-sstp',
      'remote-address': '10.98.1.2',
      comment: 'MNSCloud: VPN de gestao - 10.98.1.2 platform v0',
    },
    {
      '.id': '*P1',
      name: 'old-sstp',
      service: 'sstp',
      comment: 'MNSCloud: VPN de gerencia - 10.98.1.3 platform',
    },
    {
      '.id': '*P2',
      name: 'tenant-sstp',
      service: 'sstp',
      comment: 'MNSCloud: VPN de gerencia - tenant - old',
    },
  ];
  const d = {
    ...desired,
    peers: [{
      address: '10.98.1.2',
      ownerLabel: 'platform',
      protocol: 'sstp',
      name: 'mns-10-98-1-2',
      secretVersion: 0,
      allowedAddresses: [],
    }],
  } satisfies ReconcileDesired;
  const plan = planReconcile(d, chr.tables);
  assert(!plan.some((op) => op.path === '/ppp/secret'));
  const result = await runHub(chr, 'report', { desired: d });
  assertEquals(result.reports[0].result, 'drift');
  assertEquals((result.reports[0].unregistered as Row[]).map((r) => r.name), [
    'old-sstp',
    'tenant-sstp',
  ]);
});

for (const service of ['any', 'sstp', 'pppoe', 'l2tp']) {
  Deno.test(`mgmt reconcile blocks a same-name unprefixed PPP secret (service ${service})`, async () => {
    const chr = new FakeChr();
    chr.tables['/ppp/secret'] = [{
      '.id': '*P1',
      name: 'mns-10-98-1-2',
      service,
      comment: 'operator-owned',
    }];
    const result = await runHub(chr, 'apply', { desired: sstpDesired() });
    assertEquals(result.reports[0].result, 'blocked');
    assertEquals(result.reports[0].error, 'conflicting PPP secret name without MNSCloud prefix');
    assert(!chr.writes.some((w) => w.includes('/ppp/secret')));
    if (service === 'any' || service === 'sstp') {
      assertEquals((result.reports[0].unregistered as Row[])[0].name, 'mns-10-98-1-2');
    }
  });
}

Deno.test('mgmt reconcile keeps distinct SSTP passwords paired with their address UUIDs', async () => {
  const chr = new FakeChr();
  const peers = [
    {
      addressUUID: '11111111-1111-4111-8111-111111111111',
      address: '10.98.1.2',
      ownerLabel: 'platform',
      protocol: 'sstp',
      name: 'mns-10-98-1-2',
      secretVersion: 7,
      allowedAddresses: [],
    },
    {
      addressUUID: '22222222-2222-4222-8222-222222222222',
      address: '10.98.1.3',
      ownerLabel: 'platform',
      protocol: 'sstp',
      name: 'mns-10-98-1-3',
      secretVersion: 8,
      allowedAddresses: [],
    },
  ];
  const passwords = new Map([
    ['peer-11111111-1111-4111-8111-111111111111', 'secret-one'],
    ['peer-22222222-2222-4222-8222-222222222222', 'secret-two'],
  ]);
  const result = await runHub(
    chr,
    'apply',
    { desired: { ...desired, peers } },
    chr.client(),
    undefined,
    (token) =>
      Promise.resolve({
        username: token === 'wrap' ? 'mns-platform' : undefined,
        password: passwords.get(token) ?? 'router-password',
      }),
  );
  const requests = chr.requests.filter((r) => r.path === '/ppp/secret' && r.method === 'PUT');
  assertEquals(requests.map((r) => [r.body.name, r.body.password]), [
    ['mns-10-98-1-2', 'secret-one'],
    ['mns-10-98-1-3', 'secret-two'],
  ]);
  assertEquals(result.peerSecretAddresses, [
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
  ]);
  assertNotIncludes(JSON.stringify([result.reports, result.logs]), 'secret-one');
  assertNotIncludes(JSON.stringify([result.reports, result.logs]), 'secret-two');
});

Deno.test('mgmt reconcile does not unwrap a same-version SSTP secret for profile drift', async () => {
  const chr = new FakeChr();
  chr.tables['/ppp/secret'] = [{
    '.id': '*P1',
    name: 'mns-10-98-1-2',
    service: 'sstp',
    profile: 'wrong-profile',
    'remote-address': '10.98.1.2',
    password: 'old-secret',
    comment: 'MNSCloud: VPN de gestao - 10.98.1.2 platform v7',
  }];
  const sstp = sstpDesired();
  const result = await runHub(chr, 'apply', { desired: sstp });
  assertEquals(result.peerSecretAddresses, []);
  const patch = chr.requests.find((r) => r.method === 'PATCH' && r.path === '/ppp/secret/*P1');
  assert(patch);
  assertEquals(Object.hasOwn(patch.body, 'password'), false);
});

Deno.test('mgmt reconcile respects a manual disable on a managed SSTP secret', () => {
  const d = {
    ...desired,
    peers: [{
      address: '10.98.1.2',
      ownerLabel: 'platform',
      protocol: 'sstp',
      name: 'mns-10-98-1-2',
      secretVersion: 7,
      allowedAddresses: [],
    }],
  } satisfies ReconcileDesired;
  const snapshot = {
    '/ppp/secret': [{
      '.id': '*P1',
      name: 'mns-10-98-1-2',
      service: 'sstp',
      profile: 'mns-mgmt-sstp',
      'remote-address': '10.98.1.2',
      comment: 'MNSCloud: VPN de gestao - 10.98.1.2 platform v7',
      disabled: 'true',
    }],
  };
  assert(!planReconcile(d, snapshot).some((op) => op.path === '/ppp/secret'));
});

Deno.test('mgmt reconcile rolls back PPP removal with its snapshot password', async () => {
  const chr = new FakeChr();
  chr.tables['/ppp/secret'] = [{
    '.id': '*P1',
    name: 'stale',
    service: 'sstp',
    password: 'rollback-secret',
    comment: 'MNSCloud: VPN de gestao - 10.98.1.99 platform v4',
  }];
  chr.failOn = (method, path) => method === 'PUT' && path === '/ip/firewall/nat';
  const result = await runHub(chr, 'apply');
  assertEquals(result.reports[0].result, 'failed');
  const restored = chr.tables['/ppp/secret'].find((r) => r.name === 'stale');
  assertEquals(restored?.password, 'rollback-secret');
});

Deno.test('mgmt reconcile rolls back PPP set with the old comment and password', async () => {
  const chr = new FakeChr();
  chr.tables['/ppp/secret'] = [{
    '.id': '*P1',
    name: 'mns-10-98-1-2',
    service: 'sstp',
    profile: 'mns-mgmt-sstp',
    'remote-address': '10.98.1.2',
    password: 'old-secret',
    comment: 'MNSCloud: VPN de gestao - 10.98.1.2 platform v6',
  }];
  const sstp = sstpDesired();
  chr.failOn = (method, path) => method === 'PUT' && path === '/ip/firewall/nat';
  const result = await runHub(chr, 'apply', { desired: sstp });
  assertEquals(result.reports[0].result, 'failed');
  const restored = chr.tables['/ppp/secret'][0];
  assertEquals(restored.comment, 'MNSCloud: VPN de gestao - 10.98.1.2 platform v6');
  assertEquals(restored.password, 'old-secret');
});

Deno.test('mgmt reconcile blocks tagged PPP removal when rollback password is unavailable', async () => {
  const chr = new FakeChr();
  chr.tables['/ppp/secret'] = [{
    '.id': '*P1',
    name: 'stale',
    service: 'sstp',
    comment: 'MNSCloud: VPN de gestao - 10.98.1.99 platform v4',
  }];
  const result = await runHub(chr, 'apply');
  assertEquals(result.reports[0].result, 'blocked');
  assertEquals(
    result.reports[0].error,
    'refusing SSTP secret removal because its password is unavailable for rollback',
  );
  assert(!chr.writes.some((w) => w.includes('/ppp/secret')));
});

Deno.test('mgmt reconcile blocks managed SSTP peers when the profile is missing', async () => {
  const chr = new FakeChr();
  chr.tables['/ppp/profile'] = [];
  const sstp = sstpDesired();
  const result = await runHub(chr, 'apply', { desired: sstp });
  assertEquals(result.reports[0].result, 'blocked');
  assertEquals(result.reports[0].error, 'mns-mgmt-sstp profile missing');
  assertEquals(result.peerSecretAddresses, []);
});

Deno.test('mgmt reconcile refuses empty desired peers before removing prefixed PPP secrets', async () => {
  const chr = new FakeChr();
  chr.tables['/ppp/secret'] = [{
    '.id': '*P1',
    name: 'stale',
    service: 'sstp',
    password: 'old-secret',
    comment: 'MNSCloud: VPN de gestao - 10.98.1.2 platform v7',
  }];
  const result = await runHub(chr, 'apply', { desired: { ...desired, peers: [] } });
  assertEquals(result.reports[0].result, 'blocked');
  assertEquals(result.reports[0].error, 'desired.peers is empty; refusing peer removal');
  assertEquals(chr.tables['/ppp/secret'].length, 1);
});

Deno.test('mgmt reconcile refreshes an SSTP secret only when its vault version changes', async () => {
  const chr = new FakeChr();
  chr.tables['/ppp/secret'] = [{
    '.id': '*P1',
    name: 'mns-10-98-1-2',
    service: 'sstp',
    profile: 'mns-mgmt-sstp',
    'remote-address': '10.98.1.2',
    password: 'old-secret',
    comment: 'MNSCloud: VPN de gestao - 10.98.1.2 platform v6',
    disabled: 'false',
  }];
  const sstp: ReconcileDesired = {
    ...desired,
    peers: [{
      addressUUID: '11111111-1111-4111-8111-111111111111',
      address: '10.98.1.2',
      ownerLabel: 'platform',
      protocol: 'sstp',
      name: 'mns-10-98-1-2',
      secretVersion: 7,
      allowedAddresses: ['10.98.1.2/32'],
    }],
  };
  await runHub(chr, 'apply', { desired: sstp });
  assertEquals(chr.tables['/ppp/secret'][0].password, MEMORY_SECRET);
  assertNotIncludes(JSON.stringify(chr.writes), MEMORY_SECRET);
});

Deno.test('mgmt reconcile reports blocked when the credential is not configured (409)', async () => {
  const chr = new FakeChr();
  const rejected = (status: number) => () =>
    Promise.reject(Object.assign(new Error(`HTTP ${status}`), { status }));
  const missing = await runHub(chr, 'report', {}, chr.client(), rejected(409));
  assertEquals(missing.reports.length, 1);
  assertEquals(missing.reports[0].result, 'blocked');
  assertEquals(missing.reports[0].error, 'Reconcile credential is not configured');
  const transient = await runHub(chr, 'report', {}, chr.client(), rejected(503));
  assertEquals(transient.reports.length, 0, 'a transient failure is retried, not reported');
  assertEquals(chr.writes.length, 0);
});

Deno.test('mgmt reconcile apply orders new rules before the anchors and converges', async () => {
  const chr = new FakeChr();
  const { reports, logs } = await runHub(chr, 'apply');
  assertEquals(reports[0].result, 'applied', JSON.stringify(reports[0]));
  const filter = chr.order('/ip/firewall/filter');
  const idx = (c: string) => filter.findIndex((x) => x.includes(c));
  assert(idx('platform (tcp)') < idx('platform (icmp)'));
  assert(idx('platform (icmp)') < idx('gateway drop resto'));
  assert(idx('gateway drop resto') < idx(BASE), 'forward tenant rules before the base rule');
  assert(idx('gateway nao gerencia') < idx(ANCHOR), 'input drop before the anchor');
  assertEquals(chr.order('/ip/firewall/nat')[0].startsWith(TENANT), true);
  assertEquals(
    chr.tables['/ip/firewall/nat'][0]['to-addresses'],
    '10.98.0.254',
  );
  assert(chr.writes.some((w) => w.includes('backup')));
  assertNotIncludes(JSON.stringify([reports, logs]), MEMORY_SECRET);
  // second run: nothing to do
  const again = await runHub(chr, 'apply');
  assertEquals(again.reports[0].result, 'in_sync');
});

Deno.test('mgmt reconcile moves misplaced tenant rows until the re-read plan is empty', async () => {
  const chr = new FakeChr();
  await runHub(chr, 'apply');
  // push the tenant rules after the anchors, reversed
  const table = chr.tables['/ip/firewall/filter'];
  const tenant = table.filter((r) => String(r.comment).startsWith(TENANT)).reverse();
  chr.tables['/ip/firewall/filter'] = [
    ...table.filter((r) => !String(r.comment).startsWith(TENANT)),
    ...tenant,
  ];
  chr.tables['/ip/firewall/nat'].push(chr.tables['/ip/firewall/nat'].shift()!);
  chr.writes.length = 0;
  const { reports } = await runHub(chr, 'apply');
  assertEquals(reports[0].result, 'applied', JSON.stringify(reports[0]));
  assert(
    chr.writes.every((w) => w.endsWith('/move') || w.includes('/system/script/')),
    chr.writes.join(),
  );
  assertEquals((await runHub(chr, 'report')).reports[0].result, 'in_sync');
});

Deno.test('mgmt reconcile report mode never writes', async () => {
  const chr = new FakeChr();
  const { reports } = await runHub(chr, 'report');
  assertEquals(reports[0].result, 'drift');
  assertEquals(chr.writes.length, 0);
  assert((reports[0].plan as unknown[]).length > 0);
});

Deno.test('mgmt reconcile blocks when the NAT address or base rule cannot be derived', async () => {
  const chr = new FakeChr();
  chr.tables['/ip/firewall/address-list'] = [];
  const { reports } = await runHub(chr, 'apply');
  assertEquals(reports[0].result, 'blocked');
  assertEquals(chr.writes.length, 0);
  const noBase = new FakeChr();
  noBase.tables['/ip/firewall/filter'] = [];
  assertEquals((await runHub(noBase, 'apply')).reports[0].result, 'blocked');
  const noPorts = new FakeChr();
  noPorts.tables['/ip/firewall/filter'][1]['dst-port'] = '';
  assertEquals(
    (await runHub(noPorts, 'apply', { desired: { ...desired, deviceTcpPorts: undefined } }))
      .reports[0].result,
    'blocked',
  );
});

Deno.test('mgmt reconcile rolls back and fails when the re-read plan is not empty', async () => {
  const chr = new FakeChr();
  const before = JSON.stringify(chr.tables);
  chr.dropAdds = (path) => path === '/ip/firewall/nat';
  const { reports } = await runHub(chr, 'apply');
  assertEquals(reports[0].result, 'failed');
  assertEquals(JSON.stringify({ ...chr.tables, '/file': [] }), before);
});

Deno.test('mgmt reconcile rollback of a set restores old values and removes adds', async () => {
  const chr = new FakeChr();
  chr.tables['/interface/wireguard/peers'] = [{
    '.id': '*P1',
    interface: 'wg-mgmt',
    'public-key': 'B'.repeat(43) + '=',
    'allowed-address': '10.98.1.2/32,10.98.1.9/32',
    disabled: 'false',
  }];
  chr.failOn = (method, path) => method === 'PUT' && path === '/ip/firewall/nat';
  const { reports } = await runHub(chr, 'apply');
  assertEquals(reports[0].result, 'failed');
  const peer = chr.tables['/interface/wireguard/peers'].find((r) => r['.id'] === '*P1')!;
  assertEquals(peer.comment, '');
  assertEquals(peer['allowed-address'], '10.98.1.2/32,10.98.1.9/32');
  assertEquals(chr.tables['/interface/wireguard/peers'].length, 1);
  assertEquals(chr.tables['/ip/firewall/filter'].length, 4);
});

Deno.test('mgmt reconcile only reports peers disabled with the string true', async () => {
  const chr = new FakeChr();
  chr.tables['/interface/wireguard/peers'] = [{
    '.id': '*P9',
    interface: 'wg-mgmt',
    'public-key': 'Z'.repeat(43) + '=',
    comment: 'MNSCloud: VPN de gestao - 10.98.1.50 old',
    disabled: 'true',
  }];
  const { reports } = await runHub(chr, 'apply');
  assertEquals(reports[0].result, 'applied');
  assertEquals(chr.tables['/interface/wireguard/peers'].some((r) => r['.id'] === '*P9'), true);
  assertEquals((reports[0].unregistered as Row[])[0].disabled, true);
});

Deno.test('mgmt reconcile skips the daily backup when the .backup file exists', async () => {
  const chr = new FakeChr();
  chr.tables['/file'] = [{ name: 'mns-mgmt-vpn-2026-12-12.backup' }];
  await runHub(chr, 'apply');
  assert(!chr.writes.some((w) => w.includes('backup')));
});

Deno.test('mgmt reconcile exports the config when RouterOS refuses the backup', async () => {
  const chr = new FakeChr();
  chr.failOn = (method, path) => method === 'POST' && path === '/system/backup/save';
  chr.failMessage = 'not enough permissions (9)';
  const { reports } = await runHub(chr, 'apply');
  assertEquals(reports[0].result, 'applied');
  assert(chr.writes.includes('POST /export'));
  assert(chr.tables['/file'].some((r) => r.name === 'mns-mgmt-vpn-2026-12-12.rsc'));
});

Deno.test('mgmt reconcile applies nothing when backup and export are refused', async () => {
  const chr = new FakeChr();
  chr.failOn = (method, path) =>
    method === 'POST' && (path === '/system/backup/save' || path === '/export');
  chr.failMessage = 'not enough permissions (9)';
  const { reports } = await runHub(chr, 'apply');
  assertEquals(reports[0].result, 'failed');
  assert(!chr.writes.some((w) => w.startsWith('PATCH') || w.startsWith('PUT')));
});

Deno.test('mgmt reconcile does not export after a backup failure other than permissions', async () => {
  const chr = new FakeChr();
  chr.failOn = (method, path) => method === 'POST' && path === '/system/backup/save';
  const { reports } = await runHub(chr, 'apply');
  assertEquals(reports[0].result, 'failed');
  assert(!chr.writes.includes('POST /export'));
});

Deno.test('mgmt reconcile skips the daily backup when the .rsc export exists', async () => {
  const chr = new FakeChr();
  chr.tables['/file'] = [{ name: 'mns-mgmt-vpn-2026-12-12.rsc' }];
  await runHub(chr, 'apply');
  assert(!chr.writes.some((w) => w.includes('backup') || w.includes('export')));
});

Deno.test('mgmt reconcile preserves allowed addresses inside excluded nets', () => {
  const snapshot = {
    '/interface/wireguard/peers': [{
      '.id': '*1',
      interface: 'wg-mgmt',
      'public-key': 'B'.repeat(43) + '=',
      'allowed-address': '10.98.1.2/32,10.98.1.77/32,192.0.2.1/32',
      comment: 'MNSCloud: VPN de gestao - 10.98.1.2 platform',
    }],
  };
  const op = planReconcile(desired, snapshot, ['10.98.1.0/24'])
    .find((x) => x.action === 'set' && x.id === '*1');
  assertEquals(op?.fields?.['allowed-address'], '10.98.1.2/32,10.98.1.77/32');
});

// --- real TLS + HTTP exchange against a local server -------------------------------------------

// One certificate for every test server: Deno servers of one process share session ticket keys,
// so a session resumed against another test server reports the certificate of the first handshake.
let sharedCertificate: ReturnType<typeof makeCertificate> | undefined;
async function tlsServer(
  handler: (socket: tls.TLSSocket, request: string) => void,
) {
  const host = '127.0.0.1';
  const cert = await (sharedCertificate ??= makeCertificate());
  const pin = new X509Certificate(cert.cert).fingerprint256.replaceAll(':', '').toLowerCase();
  const received: string[] = [];
  const server = tls.createServer({ cert: cert.cert, key: cert.key }, (socket) => {
    let buffer = '';
    socket.on('error', () => {});
    socket.on('data', (chunk: Uint8Array) => {
      buffer += new TextDecoder().decode(chunk);
      received.push(buffer);
      if (buffer.includes('\r\n\r\n')) handler(socket, buffer);
    });
  });
  await new Promise<void>((r) => server.listen(0, host, r));
  const port = (server.address() as { port: number }).port;
  return {
    address: `${host}:${(server.address() as { port: number }).port}`,
    pin,
    port,
    received,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

Deno.test('mgmt reconcile refuses a wrong TLS pin before any request byte', async () => {
  const srv = await tlsServer((socket) => socket.end());
  try {
    const rest = new RouterOsRest(srv.address, btoa('u:secret'), 'b'.repeat(64));
    let error = '';
    try {
      await rest.list('/ip/firewall/filter');
    } catch (e) {
      error = (e as Error).message;
    }
    assertEquals(error, 'tls pin mismatch');
    await pause(100);
    assertEquals(srv.received.length, 0);
  } finally {
    await srv.close();
  }
});

Deno.test('mgmt reconcile parses a split content-length body', async () => {
  const srv = await tlsServer(async (socket) => {
    const body = JSON.stringify([{ '.id': '*1', comment: 'one' }, { '.id': '*2' }]);
    socket.write(
      `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\n`,
    );
    await pause(20);
    socket.write(`\r\n${body.slice(0, 7)}`);
    await pause(20);
    socket.write(body.slice(7));
    socket.end();
  });
  try {
    const rest = new RouterOsRest(srv.address, btoa('u:secret'), srv.pin);
    const rows = await rest.list('/ip/firewall/filter');
    assertEquals(rows.length, 2);
    assertMatchRequest(srv.received[0], 'GET /rest/ip/firewall/filter HTTP/1.1');
    assertNotIncludes(srv.received[0], 'secret');
  } finally {
    await srv.close();
  }
});

function assertMatchRequest(request: string, line: string) {
  assert(request.startsWith(line), `request line: ${request.split('\r\n')[0]}`);
}

Deno.test('mgmt reconcile parses a chunked body split across writes', async () => {
  const srv = await tlsServer(async (socket) => {
    const body = JSON.stringify([{ '.id': '*1', comment: 'chunked' }]);
    socket.write('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n');
    await pause(20);
    socket.write(`${(5).toString(16)}\r\n${body.slice(0, 5)}\r\n`);
    await pause(20);
    socket.write(`${(body.length - 5).toString(16)}\r\n${body.slice(5, 12)}`);
    await pause(20);
    socket.write(`${body.slice(12)}\r\n0\r\n\r\n`);
    socket.end();
  });
  try {
    const rest = new RouterOsRest(srv.address, btoa('u:p'), srv.pin);
    const rows = await rest.list('/x');
    assertEquals(rows[0].comment, 'chunked');
  } finally {
    await srv.close();
  }
});

Deno.test('mgmt reconcile maps HTTP 401 to blocked and keeps errors short', async () => {
  const srv = await tlsServer((socket) => {
    const body = JSON.stringify({ message: 'invalid user name or password' });
    socket.write(
      `HTTP/1.1 401 Unauthorized\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`,
    );
    socket.end();
  });
  try {
    const chr = new FakeChr();
    const hub = { apiAddress: srv.address, apiTlsSha256: srv.pin };
    const { pinnedRouterOsRest } = await import('../src/controller/mgmt_vpn_reconcile.ts');
    const rest = await pinnedRouterOsRest(
      { ...hub } as ReconcileHub,
      { username: 'u', password: MEMORY_SECRET },
    );
    const { reports, logs } = await runHub(chr, 'apply', hub, rest);
    assertEquals(reports[0].result, 'blocked');
    assertEquals(reports[0].error, 'credential refused');
    assertNotIncludes(JSON.stringify([reports, logs]), MEMORY_SECRET);
    assertNotIncludes(srv.received.join(''), MEMORY_SECRET);
  } finally {
    await srv.close();
  }
});

Deno.test('mgmt reconcile surfaces a short RouterOS error message', async () => {
  const srv = await tlsServer((socket) => {
    const body = JSON.stringify({ message: 'x'.repeat(500) });
    socket.write(`HTTP/1.1 400 Bad Request\r\nContent-Length: ${body.length}\r\n\r\n${body}`);
    socket.end();
  });
  try {
    const rest = new RouterOsRest(srv.address, btoa('u:p'), srv.pin);
    let error = '';
    try {
      await rest.list('/x');
    } catch (e) {
      error = (e as Error).message;
    }
    assert(error.startsWith('RouterOS REST HTTP 400: ') && error.length <= 240, error);
  } finally {
    await srv.close();
  }
});

Deno.test('mgmt reconcile runs once per hub with its own credential, digest and failures', async () => {
  const hubIds = ['5d1c1c1e-2b1e-4a53-8f3a-6a4f9c0a1b22', '6e2d2d2f-3c2f-5b64-9a4b-7b5a0d1b2c33'];
  const digests = new Map<string, string>();
  const credentialFor: Array<string | undefined> = [];
  const asked: Array<string | undefined> = [];
  const reports: Record<string, unknown>[] = [];
  let failSecond = true;
  const reconciler = new MgmtVpnReconciler({
    api: {
      mgmtVpn: () => Promise.resolve({ hubs: hubIds.map((uuid) => ({ hub: { uuid } })) }),
      mgmtVpnReconcile: (hubUuid) => {
        asked.push(hubUuid);
        return Promise.resolve({
          hub: {
            uuid: hubUuid,
            mode: 'report',
            apiAddress: '10.98.0.1',
            apiTlsSha256: 'a'.repeat(64),
            desired,
            desiredDigest: digests.get(hubUuid!) ?? `${hubUuid}`,
          },
        });
      },
      mgmtVpnReconcileCredential: (hubUuid) => {
        credentialFor.push(hubUuid);
        if (hubUuid === hubIds[1] && failSecond) return Promise.reject(new Error('vault down'));
        return Promise.resolve({ wrapToken: 'wrap', username: 'mns-platform' });
      },
      mgmtVpnReconcilePeerSecret: () => Promise.resolve({ wrapToken: 'peer' }),
      mgmtVpnReconcileReport: (body) => {
        reports.push(body);
        return Promise.resolve();
      },
    },
    unwrap: () => Promise.resolve({ password: MEMORY_SECRET }),
    rest: () => Promise.resolve(new FakeChr().client()),
    log: () => {},
    now: () => new Date('2026-12-12T10:00:00Z'),
  });
  await reconciler.sync();
  assertEquals(asked, hubIds);
  assertEquals(credentialFor, hubIds); // each hub asks its own credential
  assertEquals(reports.map((r) => r.hubUuid), [hubIds[0]]); // the failing hub did not stop the first
  // unchanged digests inside the window: nothing runs again
  await reconciler.sync();
  assertEquals(credentialFor.length, 2);
  // only the first hub's digest changes: only it runs again (the cadence is per hub)
  digests.set(hubIds[0], 'c'.repeat(64));
  failSecond = false;
  await reconciler.sync();
  assertEquals(credentialFor, [...hubIds, hubIds[0]]);
});
