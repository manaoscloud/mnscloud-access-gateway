import { parseAssignment } from '../src/controller/contract.ts';
import {
  type Capture,
  type KeyStore,
  MgmtVpn,
  type MgmtVpnApi,
  parseAddresses,
  parseMgmtVpn,
  parsePeers,
  renderMgmtVpnApply,
} from '../src/controller/mgmt_vpn.ts';
import { buildDenylist } from '../src/controller/denylist.ts';
import {
  MgmtVpnUnavailable,
  renderHostNft,
  renderMgmtNetNft,
  renderMgmtSessionElement,
  type Runner,
  sessionNetwork,
  SessionNetworks,
} from '../src/controller/netns.ts';
import { assert, assertEquals, assertRejects, assertThrows } from './assert.ts';
import { ASSIGNMENT } from './fixtures.ts';

// Private test ranges, built from their first two octets (fixtures only, never real networks).
const NET = ['10', '98'].join('.');
const OTHER = ['10', '99'].join('.');
const OUTSIDE = ['10', '97'].join('.');
const FOREIGN = ['10', '77'].join('.');
const WIDE = ['10', '0'].join('.');

const UUID = '0b793486-b265-4564-9bfd-df227704d8f9';
const HUB = '5d1c1c1e-2b1e-4a53-8f3a-6a4f9c0a1b22';
const HUB_KEY = 'A'.repeat(43) + '=';
const GW_PRIV = 'B'.repeat(43) + '=';
const GW_PUB = 'C'.repeat(43) + '=';

const MGMT_ASSIGNMENT = {
  ...ASSIGNMENT,
  path: 'mgmt_vpn',
  transport: 'mgmt_vpn',
  mgmtVpn: { hubUUID: HUB, source: `${OTHER}.0.5` },
  target: { address: `${NET}.1.20`, port: 22 },
};

const hubAnswer = (sources: string[], extra: Record<string, unknown> = {}) => ({
  hub: {
    uuid: HUB,
    endpoint: 'hub.example.net:51820',
    publicKey: HUB_KEY,
    mgmtNet: `${NET}.0.0/16`,
    gatewayNet: `${NET}.200.0/24`,
    ...extra,
  },
  sources,
});

Deno.test('contract: mgmt_vpn assignment', () => {
  const a = parseAssignment(MGMT_ASSIGNMENT);
  assertEquals([a.path, a.transport], ['mgmt_vpn', 'mgmt_vpn']);
  assertEquals(a.mgmtVpn, { hubUUID: HUB, source: `${OTHER}.0.5` });
  assertEquals(parseAssignment(ASSIGNMENT).mgmtVpn, null);
  // path and transport must agree
  assertThrows(
    () => parseAssignment({ ...MGMT_ASSIGNMENT, transport: 'direct' }),
    /path_unsupported/,
  );
  assertThrows(() => parseAssignment({ ...MGMT_ASSIGNMENT, path: 'public' }), /path_unsupported/);
  assertThrows(
    () => parseAssignment({ ...ASSIGNMENT, transport: 'mgmt_vpn' }),
    /path_unsupported/,
  );
  // source and hub
  for (
    const source of [undefined, '', 'host.example', `${OTHER}.0.5/32`, '2001:db8::1', '010.1.1.1']
  ) {
    assertThrows(
      () => parseAssignment({ ...MGMT_ASSIGNMENT, mgmtVpn: { hubUUID: HUB, source } }),
      /source/,
    );
  }
  assertThrows(
    () =>
      parseAssignment({ ...MGMT_ASSIGNMENT, mgmtVpn: { hubUUID: 'nope', source: `${OTHER}.0.5` } }),
    /hubUUID/,
  );
  assertThrows(() => parseAssignment({ ...MGMT_ASSIGNMENT, mgmtVpn: null }), /hubUUID/);
  assertThrows(
    () => parseAssignment({ ...MGMT_ASSIGNMENT, target: { address: '2001:db8::1', port: 22 } }),
    /target address/,
  );
});

Deno.test('mgmt vpn: API answer validation', () => {
  assertEquals(parseMgmtVpn({ hub: null }), null);
  const ok = parseMgmtVpn(hubAnswer([`${NET}.200.9`, `${NET}.200.2`, `${NET}.200.9`]))!;
  assertEquals(ok.sources, [`${NET}.200.2`, `${NET}.200.9`]);
  const bad: [Record<string, unknown>, string[]][] = [
    [{ uuid: 'x' }, []],
    [{ endpoint: 'hub.example.net' }, []],
    [{ endpoint: 'hub.example.net:0' }, []],
    [{ endpoint: '-bad.example:51820' }, []],
    [{ endpoint: 'a b:1' }, []],
    [{ publicKey: 'short' }, []],
    [{ mgmtNet: '0.0.0.0/0' }, []],
    [{ mgmtNet: `${NET}.0.1/16` }, []],
    [{ mgmtNet: '2001:db8::/32' }, []],
    [{ gatewayNet: `${FOREIGN}.0.0/24` }, []],
    [{ gatewayNet: `${WIDE}.0.0/8` }, []],
    [{}, [`${FOREIGN}.0.5`]],
    [{}, ['not-an-ip']],
    [{}, [`${NET}.200.0/32`]],
  ];
  for (const [extra, sources] of bad) {
    assertThrows(() => parseMgmtVpn(hubAnswer(sources, extra)), undefined);
  }
  assertEquals(
    parseMgmtVpn(hubAnswer([], { endpoint: '192.0.2.4:51820' }))!.hub.endpoint,
    '192.0.2.4:51820',
  );
  assertEquals(
    parseMgmtVpn(hubAnswer([], { endpoint: '[2001:db8::1]:51820' }))!.hub.endpoint,
    '[2001:db8::1]:51820',
  );
});

Deno.test('mgmt vpn: V2 hubs keep legacy fields and render isolated interfaces', () => {
  const second = {
    ...hubAnswer([`${NET}.201.2`]).hub,
    uuid: '6e2d2d2f-3c2f-5b64-9a4b-7b5a0d1b2c33',
    publicKey: 'D'.repeat(43) + '=',
    mgmtNet: `${OTHER}.0.0/16`,
    gatewayNet: `${OTHER}.201.0/24`,
  };
  const desired = parseMgmtVpn({
    hubs: [{ hub: hubAnswer([]).hub, sources: [`${NET}.200.2`] }, {
      hub: second,
      sources: [`${OTHER}.201.2`],
    }],
    hub: hubAnswer([]).hub,
    sources: [],
  })!;
  assertEquals(desired.hub.uuid, HUB);
  assertEquals(desired.hubs?.length, 2);
  const commands = renderMgmtVpnApply(
    desired.hubs![1],
    { exists: false, addresses: [], peers: [] },
    '/k',
    'mnsagw-mgmt1',
  );
  assert(commands[0].includes('mnsagw-mgmt1'));
  const nft = renderHostNft({
    denylist: buildDenylist({ environment: 'production' }),
    edgeSources: [],
    listenPort: 7443,
    mgmtNets: [`${NET}.0.0/16`, `${OTHER}.0.0/16`],
    mgmtInterfaces: ['mnsagw-mgmt', 'mnsagw-mgmt1'],
  });
  assert(nft.includes(`ip daddr ${NET}.0.0/16 oifname "mnsagw-mgmt" accept`));
  assert(nft.includes(`ip daddr ${OTHER}.0.0/16 oifname "mnsagw-mgmt1" accept`));
  assert(nft.includes('oifname { "mnsagw-mgmt", "mnsagw-mgmt1" } drop'));
  assert(nft.includes('oifname != { "mnsagw-mgmt", "mnsagw-mgmt1" } masquerade'));
});

Deno.test('mgmt vpn: renderers produce the wg/ip argv', () => {
  const desired = parseMgmtVpn(hubAnswer([`${NET}.200.2`, `${NET}.200.3`]))!;
  const argv = renderMgmtVpnApply(desired, {
    exists: false,
    addresses: [],
    peers: [],
  }, '/k').map((a) => a.join(' '));
  assertEquals(argv, [
    'ip link add mnsagw-mgmt type wireguard',
    `wg set mnsagw-mgmt private-key /k peer ${HUB_KEY} endpoint hub.example.net:51820 allowed-ips ${NET}.0.0/16 persistent-keepalive 25`,
    'ip link set dev mnsagw-mgmt mtu 1380',
    `ip addr add ${NET}.200.2/32 dev mnsagw-mgmt`,
    `ip addr add ${NET}.200.3/32 dev mnsagw-mgmt`,
    'ip link set dev mnsagw-mgmt up',
    `ip route replace ${NET}.0.0/16 dev mnsagw-mgmt`,
  ]);
  const diff = renderMgmtVpnApply(desired, {
    exists: true,
    addresses: [`${NET}.200.2/32`, `${NET}.200.77/32`],
    peers: [HUB_KEY, 'D'.repeat(43) + '='],
  }, '/k').map((a) => a.join(' '));
  assert(!diff.some((c) => c.startsWith('ip link add')));
  assert(diff.includes(`wg set mnsagw-mgmt peer ${'D'.repeat(43)}= remove`));
  assert(diff.includes(`ip addr del ${NET}.200.77/32 dev mnsagw-mgmt`));
  assert(diff.includes(`ip addr add ${NET}.200.3/32 dev mnsagw-mgmt`));
  assert(!diff.includes(`ip addr add ${NET}.200.2/32 dev mnsagw-mgmt`));
  assertEquals(
    parseAddresses(
      `7: mnsagw-mgmt    inet ${NET}.200.2/32 scope global mnsagw-mgmt\\ valid_lft forever\n`,
    ),
    [`${NET}.200.2/32`],
  );
  assertEquals(parsePeers(`${HUB_KEY}\ngarbage\n`), [HUB_KEY]);
});

Deno.test('mgmt vpn: host nft sets, accept before the denylist, snat map, no masquerade', () => {
  const nft = renderHostNft({
    denylist: buildDenylist({ environment: 'production' }),
    edgeSources: [],
    listenPort: 7443,
    mgmtNet: `${NET}.0.0/16`,
  });
  const lines = nft.split('\n').map((l) => l.trim());
  assert(
    nft.includes(
      `set mgmtnet4 { type ipv4_addr; flags interval; auto-merge; elements = { ${NET}.0.0/16 }; }`,
    ),
  );
  assert(nft.includes('set mgmtsessions4 { type ifname . ipv4_addr . inet_service; }'));
  assert(nft.includes('map mgmtsnat4 { type ifname : ipv4_addr; }'));
  const accept = lines.indexOf(
    'iifname . ip daddr . tcp dport @mgmtsessions4 ip daddr @mgmtnet4 oifname "mnsagw-mgmt" accept',
  );
  const drop = lines.indexOf('oifname "mnsagw-mgmt" drop');
  const deny = lines.indexOf('ip daddr @deny4 drop');
  const proto = lines.indexOf('meta l4proto != tcp drop');
  const established = lines.indexOf('ct state established,related accept');
  assert(established < proto && proto < accept && accept < drop && drop < deny, 'order');
  // direct sessions never get a mgmt element and the direct allow rule is unchanged
  assert(lines.includes('iifname . ip daddr . tcp dport @sessions4 accept'));
  const snat = lines.indexOf('oifname "mnsagw-mgmt" snat ip to iifname map @mgmtsnat4');
  const masq = lines.findIndex((l) => l.endsWith('masquerade'));
  assert(snat >= 0 && snat < masq, 'snat before masquerade');
  for (const line of lines.filter((l) => l.endsWith('masquerade'))) {
    assert(line.includes('oifname != "mnsagw-mgmt"'), line);
  }
  const empty = renderHostNft({
    denylist: buildDenylist({ environment: 'production' }),
    edgeSources: [],
    listenPort: 7443,
  });
  assert(empty.includes('set mgmtnet4 { type ipv4_addr; flags interval; auto-merge; }'));
  assertEquals(
    renderMgmtNetNft(`${NET}.0.0/16`),
    `flush set inet mnscloud_access_gateway mgmtnet4\nadd element inet mnscloud_access_gateway mgmtnet4 { ${NET}.0.0/16 }\n`,
  );
  assertEquals(renderMgmtNetNft(null), 'flush set inet mnscloud_access_gateway mgmtnet4\n');
  assertThrows(() => renderMgmtNetNft('2001:db8::/32'));
});

Deno.test('mgmt vpn: session elements go to the mgmt set and map only', async () => {
  const net = sessionNetwork(UUID, 0);
  const target = { address: `${NET}.1.20`, port: 22 };
  const mgmt = { hubUUID: HUB, source: `${NET}.200.2` };
  assertEquals(
    renderMgmtSessionElement(net, target, mgmt, 'add'),
    `add element inet mnscloud_access_gateway mgmtsessions4 { "agwh0b793486" . ${NET}.1.20 . 22 }\n` +
      `add element inet mnscloud_access_gateway mgmtsnat4 { "agwh0b793486" : ${NET}.200.2 }\n`,
  );
  assertEquals(
    renderMgmtSessionElement(net, target, mgmt, 'delete'),
    `delete element inet mnscloud_access_gateway mgmtsessions4 { "agwh0b793486" . ${NET}.1.20 . 22 }\n` +
      'delete element inet mnscloud_access_gateway mgmtsnat4 { "agwh0b793486" }\n',
  );
  const scripts: string[] = [];
  const runner: Runner = (argv, stdin) => {
    if (argv[0] === 'nft' && stdin) scripts.push(stdin);
    return Promise.resolve({ code: 0, stderr: '' });
  };
  const gate = { require: () => Promise.resolve() };
  const networks = new SessionNetworks(runner, 4, undefined, undefined, gate);
  const made = await networks.create(UUID, target, mgmt);
  assert(scripts.some((s) => s.includes('mgmtsessions4') && !s.includes(' sessions4 ')));
  await networks.destroy(made, target, mgmt);
  assert(scripts.at(-1)!.startsWith('delete element'));
  const direct = await networks.create(UUID, { address: '203.0.113.10', port: 22 });
  assert(scripts.at(-1)!.includes(' sessions4 ') && !scripts.at(-1)!.includes('mgmt'));
  await networks.destroy(direct, { address: '203.0.113.10', port: 22 });
  // no gate / gate refusal: no netns is touched
  const calls: string[] = [];
  const spy: Runner = (argv) => {
    calls.push(argv.join(' '));
    return Promise.resolve({ code: 0, stderr: '' });
  };
  await assertRejects(
    () => new SessionNetworks(spy, 4).create(UUID, target, mgmt),
    /mgmt_vpn_unavailable/,
  );
  const refusing = {
    require: () => Promise.reject(new MgmtVpnUnavailable()),
  };
  await assertRejects(
    () => new SessionNetworks(spy, 4, undefined, undefined, refusing).create(UUID, target, mgmt),
    /mgmt_vpn_unavailable/,
  );
  assertEquals(calls, []);
});

// --- MgmtVpn sync against a fake host and fake API -------------------------------------------

class FakeHost {
  /** WireGuard links by name (the host as the controller sees it). */
  links = new Map<string, { addresses: string[]; peers: string[] }>();
  commands: string[] = [];
  nft: string[] = [];
  genkeys = 0;
  fail: string | null = null;
  get link() {
    return this.links.has('mnsagw-mgmt');
  }
  get addresses() {
    return this.links.get('mnsagw-mgmt')?.addresses ?? [];
  }
  get peers() {
    return this.links.get('mnsagw-mgmt')?.peers ?? [];
  }
  run: Runner = (argv, stdin) => {
    const line = argv.join(' ');
    this.commands.push(line);
    if (this.fail && line.startsWith(this.fail)) {
      return Promise.resolve({ code: 1, stderr: 'boom' });
    }
    if (argv[0] === 'nft') this.nft.push(stdin ?? '');
    if (line.startsWith('ip link add')) this.links.set(argv[3], { addresses: [], peers: [] });
    if (line.startsWith('ip link delete')) this.links.delete(argv[4]);
    const state = this.links.get(argv[line.startsWith('ip addr') ? 5 : 2]);
    if (state && line.startsWith('ip addr add')) state.addresses.push(argv[3]);
    if (state && line.startsWith('ip addr del')) {
      state.addresses = state.addresses.filter((a) => a !== argv[3]);
    }
    if (state && line.startsWith('wg set') && argv.includes('remove')) {
      state.peers = state.peers.filter((p) => p !== argv[4]);
    } else if (state && line.startsWith('wg set')) state.peers = [argv[6]];
    return Promise.resolve({ code: 0, stderr: '' });
  };
  capture: Capture = (argv) => {
    const line = argv.join(' ');
    this.commands.push(line);
    const ok = (stdout = '') => Promise.resolve({ code: 0, stdout, stderr: '' });
    if (line === 'wg genkey') {
      this.genkeys++;
      return ok(GW_PRIV + '\n');
    }
    if (line === 'wg pubkey') return ok(GW_PUB + '\n');
    if (line === 'ip -o link show type wireguard') {
      return ok(
        [...this.links.keys()].map((n, i) => `${i + 5}: ${n}: <POINTOPOINT> mtu 1380`).join('\n'),
      );
    }
    const name = argv.at(-1) ?? '';
    const state = this.links.get(argv.includes('peers') ? argv[2] : name);
    if (line.startsWith('ip link show')) {
      return Promise.resolve({ code: state ? 0 : 1, stdout: '', stderr: '' });
    }
    if (line.startsWith('ip -o -4 addr show')) {
      return ok(
        (state?.addresses ?? []).map((a) => `7: ${name}    inet ${a} scope global ${name}\\`).join(
          '\n',
        ),
      );
    }
    if (line.startsWith('wg show')) return ok((state?.peers ?? []).join('\n'));
    return ok();
  };
}

function setup(withFirewall = false) {
  const host = new FakeHost();
  const logs: string[] = [];
  let answer: unknown = { hub: null };
  let notFound = false;
  const reported: string[] = [];
  let stored: string | null = null;
  const keys: KeyStore = {
    path: '/k',
    read: () => Promise.resolve(stored),
    create: (key) => {
      stored = key;
      return Promise.resolve();
    },
  };
  const api: MgmtVpnApi = {
    mgmtVpn: () => Promise.resolve(notFound ? { hub: null } : answer),
    mgmtVpnKey: (key) => {
      reported.push(key);
      return Promise.resolve();
    },
  };
  const firewall: Array<{ nets: string[]; names: string[] }> = [];
  const vpn: MgmtVpn = new MgmtVpn({
    api,
    run: host.run,
    capture: host.capture,
    keys,
    log: (m) => logs.push(m),
    applyFirewall: withFirewall
      ? () => {
        firewall.push({ nets: vpn.mgmtNets, names: vpn.interfaceNames });
        vpn.markNftApplied(vpn.mgmtNets.length ? vpn.mgmtNets.join(',') : null);
        return Promise.resolve();
      }
      : undefined,
  });
  return {
    firewall,
    host,
    logs,
    reported,
    vpn,
    set: (value: unknown) => {
      notFound = false;
      answer = value;
    },
    notFound: () => {
      notFound = true;
    },
    stored: () => stored,
  };
}

Deno.test('mgmt vpn sync: key generated once and reported once; hub, sources, removal', async () => {
  const t = setup();
  assert(await t.vpn.sync());
  assertEquals(t.host.genkeys, 1);
  assertEquals(t.reported, [GW_PUB]);
  assertEquals(t.stored(), GW_PRIV);
  assertEquals(t.host.link, false); // no hub, no interface
  t.set(hubAnswer([`${NET}.200.2`]));
  assert(await t.vpn.sync());
  assertEquals(t.host.genkeys, 1);
  assertEquals(t.reported.length, 1);
  assertEquals(t.host.addresses, [`${NET}.200.2/32`]);
  assertEquals(t.vpn.mgmtNet, `${NET}.0.0/16`);
  assertEquals(t.host.nft.at(-1), renderMgmtNetNft(`${NET}.0.0/16`));
  assert(t.host.commands.includes(`ip route replace ${NET}.0.0/16 dev mnsagw-mgmt`));
  // the key never appears in any argv or log
  assert(![...t.host.commands, ...t.logs].some((c) => c.includes(GW_PRIV)));
  // source added and removed
  t.set(hubAnswer([`${NET}.200.3`]));
  await t.vpn.sync();
  assertEquals(t.host.addresses, [`${NET}.200.3/32`]);
  const nftCount = t.host.nft.length;
  await t.vpn.sync();
  assertEquals(t.host.nft.length, nftCount); // unchanged range: no nft rewrite
  // hub removed: range closed first, then the interface is deleted
  t.set({ hub: null });
  await t.vpn.sync();
  assertEquals(t.host.link, false);
  assertEquals(t.vpn.mgmtNet, null);
  const flush = t.host.commands.lastIndexOf('nft -f -');
  const del = t.host.commands.lastIndexOf('ip link delete dev mnsagw-mgmt');
  assert(flush >= 0 && del > flush);
  assertEquals(t.host.nft.at(-1), renderMgmtNetNft(null));
});

Deno.test('mgmt vpn sync: 404 means no hub, failures are reported and retried', async () => {
  const t = setup();
  t.set(hubAnswer([`${NET}.200.2`]));
  await t.vpn.sync();
  assert(t.host.link);
  t.notFound();
  await t.vpn.sync();
  assertEquals(t.host.link, false);
  // failing command: sync returns false, error recorded, logged once, then it recovers
  t.set(hubAnswer([`${NET}.200.2`]));
  t.host.fail = 'ip link add';
  assertEquals(await t.vpn.sync(), false);
  assertEquals(await t.vpn.sync(), false);
  assert(t.vpn.error?.includes('ip link add'));
  assertEquals(t.logs.filter((l) => l.includes('sync failed')).length, 1);
  t.host.fail = null;
  assert(await t.vpn.sync());
  assertEquals(t.vpn.error, null);
  // malformed answer leaves the interface untouched
  t.set(hubAnswer(['192.0.2.1']));
  assertEquals(await t.vpn.sync(), false);
  assert(t.host.link);
});

Deno.test('mgmt vpn: require checks hub, range and source, syncing when the source is new', async () => {
  const t = setup();
  t.set(hubAnswer([`${NET}.200.2`]));
  await t.vpn.sync();
  await t.vpn.require(HUB, `${NET}.1.20`, `${NET}.200.2`);
  await assertRejects(
    () => t.vpn.require(HUB, `${OUTSIDE}.1.20`, `${NET}.200.2`),
    /mgmt_vpn_unavailable/,
  );
  await assertRejects(
    () => t.vpn.require(HUB.replace('5', '6'), `${NET}.1.20`, `${NET}.200.2`),
    /unavailable/,
  );
  // a new source appears in the API: the assignment triggers the sync
  t.set(hubAnswer([`${NET}.200.2`, `${NET}.200.4`]));
  await t.vpn.require(HUB, `${NET}.1.20`, `${NET}.200.4`);
  assert(t.host.addresses.includes(`${NET}.200.4/32`));
  // unknown source: still refused
  await assertRejects(() => t.vpn.require(HUB, `${NET}.1.20`, `${NET}.200.9`), /unavailable/);
  // no hub at all
  const none = setup();
  await assertRejects(() => none.vpn.require(HUB, `${NET}.1.20`, `${NET}.200.2`), /unavailable/);
});

// --- several hubs ----------------------------------------------------------------------------

const HUB2 = '6e2d2d2f-3c2f-5b64-9a4b-7b5a0d1b2c33';
const HUB3 = '7f3e3e30-4d30-4c75-8b5c-8c6b1e2c3d44';
const hubEntry = (uuid: string, net: string, key: string, sources: string[]) => ({
  hub: {
    uuid,
    endpoint: 'hub.example.net:51820',
    publicKey: key,
    mgmtNet: `${net}.0.0/16`,
    gatewayNet: `${net}.200.0/24`,
  },
  sources,
});
const HUB2_KEY = 'D'.repeat(43) + '=';
const HUB3_KEY = 'E'.repeat(43) + '=';
const one = () => hubEntry(HUB, NET, HUB_KEY, [`${NET}.200.2`]);
const two = () => hubEntry(HUB2, OTHER, HUB2_KEY, [`${OTHER}.200.2`]);
const multi = (...entries: ReturnType<typeof one>[]) => ({
  hubs: entries,
  hub: entries[0].hub,
  sources: entries[0].sources,
});

Deno.test('mgmt vpn hubs: adding a hub leaves the first interface alone and re-applies the firewall', async () => {
  const t = setup(true);
  t.set(hubAnswer([`${NET}.200.2`])); // legacy answer
  assert(await t.vpn.sync());
  assertEquals([...t.host.links.keys()], ['mnsagw-mgmt']);
  assertEquals(t.firewall.length, 1);
  const before = t.host.commands.length;
  t.set(multi(one(), two()));
  assert(await t.vpn.sync());
  assertEquals([...t.host.links.keys()], ['mnsagw-mgmt', 'mnsagw-mgmt1']);
  const added = t.host.commands.slice(before);
  assert(!added.some((c) => c.startsWith('ip link delete')));
  assert(!added.some((c) => c.startsWith('ip link add mnsagw-mgmt ')));
  assert(!added.some((c) => c.startsWith('ip addr') && c.endsWith('dev mnsagw-mgmt')));
  assert(added.includes(`ip route replace ${OTHER}.0.0/16 dev mnsagw-mgmt1`));
  // firewall re-applied with both ranges and both interfaces before the hub is usable
  assertEquals(t.firewall.length, 2);
  assertEquals(t.firewall[1], {
    nets: [`${NET}.0.0/16`, `${OTHER}.0.0/16`],
    names: ['mnsagw-mgmt', 'mnsagw-mgmt1'],
  });
  await t.vpn.require(HUB, `${NET}.1.20`, `${NET}.200.2`);
  await t.vpn.require(HUB2, `${OTHER}.1.20`, `${OTHER}.200.2`);
  assertEquals(t.vpn.interfaceFor(HUB), 'mnsagw-mgmt');
  assertEquals(t.vpn.interfaceFor(HUB2), 'mnsagw-mgmt1');
  // a destination of one hub is not accepted for the other
  await assertRejects(() => t.vpn.require(HUB2, `${NET}.1.20`, `${OTHER}.200.2`), /unavailable/);
  // an unchanged answer rewrites nothing
  const count = t.host.commands.filter((c) => c.startsWith('ip link')).length;
  await t.vpn.sync();
  assertEquals(t.firewall.length, 2);
  assert(t.host.commands.filter((c) => c.startsWith('ip link delete')).length === 0);
  assert(count > 0);
});

Deno.test('mgmt vpn hubs: removing a hub removes only its interface; reorder keeps names', async () => {
  const t = setup(true);
  t.set(multi(one(), two()));
  await t.vpn.sync();
  // reorder: nothing is deleted or renamed
  t.set(multi(two(), one()));
  await t.vpn.sync();
  assert(!t.host.commands.some((c) => c.startsWith('ip link delete')));
  assertEquals(t.vpn.interfaceFor(HUB), 'mnsagw-mgmt');
  assertEquals(t.vpn.interfaceFor(HUB2), 'mnsagw-mgmt1');
  assertEquals(t.vpn.interfaceNames, ['mnsagw-mgmt1', 'mnsagw-mgmt']);
  assertEquals(t.vpn.mgmtNets, [`${OTHER}.0.0/16`, `${NET}.0.0/16`]);
  // the first hub goes away: its interface is removed after the firewall, the second stays
  t.set(multi(two()));
  await t.vpn.sync();
  assertEquals([...t.host.links.keys()], ['mnsagw-mgmt1']);
  assertThrows(() => t.vpn.interfaceFor(HUB), /mgmt_vpn_unavailable/);
  assertEquals(t.firewall.at(-1), { nets: [`${OTHER}.0.0/16`], names: ['mnsagw-mgmt1'] });
  // a new hub takes the free legacy name; the survivor is untouched
  t.set(multi(two(), hubEntry(HUB3, FOREIGN, HUB3_KEY, [`${FOREIGN}.200.2`])));
  await t.vpn.sync();
  assertEquals(t.vpn.interfaceFor(HUB3), 'mnsagw-mgmt');
  assertEquals(t.vpn.interfaceFor(HUB2), 'mnsagw-mgmt1');
  // all gone: firewall closed first, every interface removed
  t.set({ hub: null });
  await t.vpn.sync();
  assertEquals(t.host.links.size, 0);
  assertEquals(t.vpn.interfaceNames, []);
});

Deno.test('mgmt vpn hubs: a restart re-maps interfaces from the existing links', async () => {
  const t = setup(true);
  t.set(multi(one(), two()));
  await t.vpn.sync();
  // swap which link carries which hub on the host, then a "restarted" controller reads it back
  const links = t.host.links;
  const fresh = setup(true);
  for (const [name, state] of links) fresh.host.links.set(name, structuredClone(state));
  fresh.set(multi(two(), one()));
  await fresh.vpn.sync();
  assertEquals(fresh.vpn.interfaceFor(HUB), 'mnsagw-mgmt');
  assertEquals(fresh.vpn.interfaceFor(HUB2), 'mnsagw-mgmt1');
  assert(!fresh.host.commands.some((c) => c.startsWith('ip link delete')));
  assert(!fresh.host.commands.some((c) => c.startsWith('ip link add')));
});

Deno.test('mgmt vpn hubs: orphan links are removed, desired ones never', async () => {
  const t = setup(true);
  t.host.links.set('mnsagw-mgmt3', { addresses: [], peers: [HUB3_KEY] });
  t.host.links.set('other0', { addresses: [], peers: [] });
  t.set(hubAnswer([`${NET}.200.2`]));
  await t.vpn.sync();
  assertEquals([...t.host.links.keys()].sort((a, b) => a.localeCompare(b)), [
    'mnsagw-mgmt',
    'other0',
  ]);
  assert(!t.host.commands.includes('ip link delete dev mnsagw-mgmt'));
  t.host.links.set('mnsagw-mgmt7', { addresses: [], peers: [] });
  t.set({ hub: null });
  await t.vpn.sync();
  assertEquals([...t.host.links.keys()], ['other0']);
});

Deno.test('mgmt vpn hubs: legacy hub answer after hubs[] keeps the first interface', async () => {
  const t = setup(true);
  t.set(multi(one(), two()));
  await t.vpn.sync();
  t.set(hubAnswer([`${NET}.200.2`])); // downgrade to the legacy shape
  await t.vpn.sync();
  assertEquals([...t.host.links.keys()], ['mnsagw-mgmt']);
  assert(!t.host.commands.includes('ip link delete dev mnsagw-mgmt'));
  assertEquals(t.firewall.at(-1), { nets: [`${NET}.0.0/16`], names: ['mnsagw-mgmt'] });
  // empty hubs[] falls back to hub
  t.set({ hubs: [], ...hubAnswer([`${NET}.200.2`]) });
  assert(await t.vpn.sync());
  assertEquals(t.vpn.interfaceNames, ['mnsagw-mgmt']);
});

Deno.test('mgmt vpn hubs: require compares the exact firewall ranges, validation is strict', async () => {
  const t = setup(true);
  t.set(multi(one(), two()));
  await t.vpn.sync();
  // the host table holds an older (non-null) range list: the hub is not ready
  t.vpn.markNftApplied(`${NET}.0.0/16`);
  await t.vpn.require(HUB, `${NET}.1.20`, `${NET}.200.2`); // re-sync re-applies it
  assertEquals(t.firewall.length, 2);
  assertThrows(() => setup().vpn.interfaceFor(HUB), /mgmt_vpn_unavailable/);
  assertThrows(
    () => parseMgmtVpn(multi(one(), hubEntry(HUB2, NET, HUB2_KEY, [`${NET}.200.3`]))),
    /overlap/,
  );
});

Deno.test('mgmt vpn: a host table rebuild (hub added) puts the live sessions back in the same script', async () => {
  const runner: Runner = () => Promise.resolve({ code: 0, stderr: '' });
  const gate = { require: () => Promise.resolve() };
  const networks = new SessionNetworks(runner, 4, undefined, undefined, gate);
  const target = { address: `${NET}.1.20`, port: 22 };
  const mgmt = { hubUUID: HUB, source: `${NET}.200.2` };
  const live = await networks.create(UUID, target, mgmt);
  const direct = await networks.create(UUID.replace('0', '1'), {
    address: '203.0.113.10',
    port: 22,
  });
  const gone = await networks.create(UUID.replace('0', '2'), { address: '203.0.113.11', port: 22 });
  await networks.destroy(gone, { address: '203.0.113.11', port: 22 });
  const script = renderHostNft({
    denylist: buildDenylist({ environment: 'production' }),
    edgeSources: [],
    listenPort: 7443,
    mgmtNets: [`${NET}.0.0/16`, `${OTHER}.0.0/16`],
    mgmtInterfaces: ['mnsagw-mgmt', 'mnsagw-mgmt1'],
    liveElements: networks.liveElements(),
  });
  const rebuilt = script.indexOf('delete table');
  assert(rebuilt >= 0);
  assert(
    script.indexOf(renderMgmtSessionElement(live, target, mgmt, 'add')) > script.indexOf('\n}\n'),
  );
  assert(script.includes(`mgmtsessions4 { "${live.hostIf}" . ${NET}.1.20 . 22 }`));
  assert(script.includes(`mgmtsnat4 { "${live.hostIf}" : ${NET}.200.2 }`));
  assert(script.includes(`sessions4 { "${direct.hostIf}" . 203.0.113.10 . 22 }`));
  assert(!script.includes('203.0.113.11'));
});
