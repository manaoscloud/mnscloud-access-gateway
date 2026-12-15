import { assert, assertEquals } from './assert.ts';
import {
  handshakeAt,
  MgmtVpnReconciler,
  type ReconcileHub,
  type ReconcileStateTarget,
  type RestClient,
} from '../src/controller/mgmt_vpn_reconcile.ts';
import { probeSshBanner, probeSshBanners } from '../src/controller/mgmt_vpn_probe.ts';

// Documentation range (RFC 5737), never routed.
const GATEWAY_NET = '192.0.2.0/24';

const noWrites: RestClient = {
  list: () => Promise.resolve([]),
  add: () => Promise.resolve(null),
  set: () => Promise.resolve(),
  remove: () => Promise.resolve(),
  move: () => Promise.resolve(),
  backup: () => Promise.resolve(),
  exportConfig: () => Promise.resolve(),
};

Deno.test('management VPN parses RouterOS handshake ages', () => {
  const now = new Date('2026-12-13T00:00:00.000Z');
  assertEquals(handshakeAt('1m23s', now), '2026-12-12T23:58:37.000Z');
  assertEquals(handshakeAt('2h3m', now), '2026-12-12T21:57:00.000Z');
  assertEquals(handshakeAt('1d2h', now), '2026-12-11T22:00:00.000Z');
  assertEquals(handshakeAt('1w2d3h', now), '2026-12-03T21:00:00.000Z');
  assertEquals(handshakeAt('5s250ms', now), '2026-12-12T23:59:54.750Z');
  assertEquals(handshakeAt('', now), null);
});

Deno.test('management VPN probes an SSH banner and rejects non-SSH text', async () => {
  const listener = Deno.listen({ hostname: '127.0.0.1', port: 0 });
  const port = (listener.addr as Deno.NetAddr).port;
  let connections = 0;
  const server = (async () => {
    for await (const connection of listener) {
      connections++;
      await connection.write(
        new TextEncoder().encode(connections === 1 ? 'SSH-2.0-test\r\n' : 'hello\r\n'),
      );
      connection.close();
    }
  })();
  try {
    assertEquals(await probeSshBanner({ address: '127.0.0.1', port }), {
      state: 'ok',
      error: null,
    });
    assertEquals(await probeSshBanner({ address: '127.0.0.1', port }), {
      state: 'failed',
      error: 'no-banner',
    });
  } finally {
    listener.close();
    await server.catch(() => {});
  }
});

Deno.test('management VPN probe pool caps parallel work', async () => {
  let running = 0;
  let maximum = 0;
  const results = await probeSshBanners(
    Array.from({ length: 17 }, () => ({ address: 'x', port: 22 })),
    8,
    async () => {
      running++;
      maximum = Math.max(maximum, running);
      await new Promise((resolve) => setTimeout(resolve, 1));
      running--;
      return { state: 'ok', error: null };
    },
  );
  assertEquals(results.length, 17);
  assertEquals(maximum, 8);
});

Deno.test('management VPN reports WireGuard and active SSTP state', async () => {
  const reports: Record<string, unknown>[] = [];
  const target: ReconcileStateTarget = {
    addressUuid: '11111111-1111-4111-8111-111111111111',
    address: '127.0.0.1',
    protocol: 'wireguard' as const,
    publicKey: 'A'.repeat(43) + '=',
    peerName: null,
    sshPort: 22,
  };
  const sstp = {
    ...target,
    addressUuid: '22222222-2222-4222-8222-222222222222',
    protocol: 'sstp' as const,
    publicKey: null,
    peerName: 'mns-device',
  };
  const proxied = {
    ...target,
    addressUuid: '55555555-5555-4555-8555-555555555555',
    protocol: 'proxied' as const,
    publicKey: null,
    viaUuid: target.addressUuid,
    sshPort: 1,
  };
  const orphan = { ...proxied, addressUuid: '66666666-6666-4666-8666-666666666666', viaUuid: null };
  const hub = {
    uuid: '33333333-3333-4333-8333-333333333333',
    mode: 'report',
    apiAddress: '127.0.0.1',
    apiTlsSha256: 'a'.repeat(64),
    desired: { gatewayNet: GATEWAY_NET },
    desiredDigest: 'b'.repeat(64),
    stateTargets: [target, sstp, proxied, orphan],
  } satisfies ReconcileHub & { stateTargets: ReconcileStateTarget[] };
  const rows: Record<string, Array<Record<string, unknown>>> = {
    '/interface/wireguard/peers': [{
      'public-key': target.publicKey,
      'last-handshake': '1m23s',
      rx: '12',
      tx: '34',
      'current-endpoint-address': '198.51.100.10',
      'current-endpoint-port': '51820',
    }],
    '/ppp/active': [{ name: 'mns-device', service: 'sstp', 'caller-id': '198.51.100.11' }],
  };
  const rest: RestClient = { ...noWrites, list: (path) => Promise.resolve(rows[path] ?? []) };
  const reconciler = new MgmtVpnReconciler({
    api: new (class {
      readonly sink = reports;
      mgmtVpnReconcile() {
        return Promise.resolve({ hub });
      }
      mgmtVpnReconcileCredential() {
        return Promise.resolve({ wrapToken: 'wrap' });
      }
      mgmtVpnReconcilePeerSecret() {
        return Promise.resolve({ wrapToken: 'peer' });
      }
      mgmtVpnReconcileReport() {
        return Promise.resolve();
      }
      mgmtVpnReconcileState(body: Record<string, unknown>) {
        this.sink.push(body);
        return Promise.resolve();
      }
    })(),
    unwrap: () => Promise.resolve({ username: 'mns-platform', password: 'not-stored' }),
    rest: () => Promise.resolve(rest),
    log: () => {},
    now: () => new Date('2026-12-13T00:00:00.000Z'),
  });
  await reconciler.stateSync();
  assertEquals(reports.length, 1);
  const peers = reports[0].peers as Array<Record<string, unknown>>;
  assertEquals(peers[0].lastHandshakeAt, '2026-12-12T23:58:37.000Z');
  assertEquals(peers[0].endpoint, '198.51.100.10:51820');
  assertEquals(peers[1].active, true);
  assertEquals(peers[2].sshState, 'failed');
  assertEquals(peers[2].lastHandshakeAt, null);
  assertEquals(peers[3].sshState, null);
  assert(peers.every((peer) => peer.addressUuid));
});

Deno.test('management VPN state skips RouterOS reads when the hub is off', async () => {
  let credentials = 0;
  let reports = 0;
  const hub = {
    uuid: '44444444-4444-4444-8444-444444444444',
    mode: 'off' as const,
    apiAddress: '127.0.0.1',
    apiTlsSha256: 'a'.repeat(64),
    desired: { gatewayNet: GATEWAY_NET },
    desiredDigest: 'b'.repeat(64),
    stateTargets: [],
  };
  const reconciler = new MgmtVpnReconciler({
    api: {
      mgmtVpnReconcile: () => Promise.resolve({ hub }),
      mgmtVpnReconcileCredential: () => {
        credentials++;
        return Promise.resolve({ wrapToken: 'wrap' });
      },
      mgmtVpnReconcilePeerSecret: () => Promise.resolve({ wrapToken: 'peer' }),
      mgmtVpnReconcileReport: () => Promise.resolve(),
      mgmtVpnReconcileState: () => {
        reports++;
        return Promise.resolve();
      },
    },
    unwrap: () => Promise.resolve({ password: 'unused' }),
    rest: () => Promise.resolve(noWrites),
    log: () => {},
  });
  await reconciler.stateSync();
  assertEquals(credentials, 0);
  assertEquals(reports, 0);
});

Deno.test('management VPN probe reports a silent server as timeout and a closed port as refused', async () => {
  const listener = Deno.listen({ hostname: '127.0.0.1', port: 0 });
  const port = (listener.addr as Deno.NetAddr).port;
  const held: Deno.Conn[] = [];
  const server = (async () => {
    for await (const connection of listener) held.push(connection);
  })();
  try {
    assertEquals(await probeSshBanner({ address: '127.0.0.1', port }, 100), {
      state: 'failed',
      error: 'timeout',
    });
  } finally {
    held.forEach((connection) => connection.close());
    listener.close();
    await server.catch(() => {});
  }
  assertEquals((await probeSshBanner({ address: '127.0.0.1', port }, 1000)).error, 'refused');
});

Deno.test('management VPN state is read per hub with its credential; one failing hub does not stop the other', async () => {
  const ids = ['44444444-4444-4444-8444-444444444444', '55555555-5555-4555-8555-555555555555'];
  const credentialFor: Array<string | undefined> = [];
  const states: Array<Record<string, unknown>> = [];
  const reconciler = new MgmtVpnReconciler({
    api: {
      mgmtVpn: () => Promise.resolve({ hubs: ids.map((uuid) => ({ hub: { uuid } })) }),
      mgmtVpnReconcile: (hubUuid) =>
        Promise.resolve({
          hub: {
            uuid: hubUuid,
            mode: 'report',
            apiAddress: '127.0.0.1',
            apiTlsSha256: 'a'.repeat(64),
            desired: { gatewayNet: GATEWAY_NET },
            desiredDigest: 'b'.repeat(64),
            stateTargets: [],
          },
        }),
      mgmtVpnReconcileCredential: (hubUuid) => {
        credentialFor.push(hubUuid);
        return hubUuid === ids[0]
          ? Promise.reject(new Error('vault down'))
          : Promise.resolve({ wrapToken: 'wrap' });
      },
      mgmtVpnReconcilePeerSecret: () => Promise.resolve({ wrapToken: 'peer' }),
      mgmtVpnReconcileReport: () => Promise.resolve(),
      mgmtVpnReconcileState: (body) => {
        states.push(body);
        return Promise.resolve();
      },
    },
    unwrap: () => Promise.resolve({ username: 'mns-platform', password: 'unused' }),
    rest: () => Promise.resolve(noWrites),
    log: () => {},
  });
  await reconciler.stateSync();
  assertEquals(credentialFor, ids);
  assertEquals(states.map((s) => s.hubUuid), [ids[1]]);
});

Deno.test('management VPN state reports every target down when RouterOS is unreachable', async () => {
  const target: ReconcileStateTarget = {
    addressUuid: '77777777-7777-4777-8777-777777777777',
    address: '192.0.2.77',
    protocol: 'wireguard',
    publicKey: 'B'.repeat(43) + '=',
    peerName: null,
    sshPort: 22,
  };
  const sstp = {
    ...target,
    addressUuid: '88888888-8888-4888-8888-888888888888',
    protocol: 'sstp' as const,
    publicKey: null,
    peerName: 'offline-device',
  };
  const hub = {
    uuid: '99999999-9999-4999-8999-999999999999',
    mode: 'report' as const,
    apiAddress: '192.0.2.1',
    apiTlsSha256: 'a'.repeat(64),
    desired: { gatewayNet: GATEWAY_NET },
    desiredDigest: 'b'.repeat(64),
    stateTargets: [target, sstp],
  } satisfies ReconcileHub & { stateTargets: ReconcileStateTarget[] };
  const reports: Record<string, unknown>[] = [];
  const reconciler = new MgmtVpnReconciler({
    api: {
      mgmtVpnReconcile: () => Promise.resolve({ hub }),
      mgmtVpnReconcileCredential: () => Promise.resolve({ wrapToken: 'wrap' }),
      mgmtVpnReconcilePeerSecret: () => Promise.resolve({ wrapToken: 'peer' }),
      mgmtVpnReconcileReport: () => Promise.resolve(),
      mgmtVpnReconcileState: (body) => {
        reports.push(body);
        return Promise.resolve();
      },
    },
    unwrap: () => Promise.resolve({ username: 'mns-platform', password: 'unused' }),
    rest: () =>
      Promise.resolve({
        ...noWrites,
        list: () => Promise.reject(new Error('connection refused')),
      }),
    log: () => {},
  });
  await reconciler.stateSync();
  assertEquals(reports.length, 1);
  assertEquals(reports[0].peers, [
    {
      addressUuid: target.addressUuid,
      lastHandshakeAt: null,
      active: null,
      rxBytes: null,
      txBytes: null,
      endpoint: null,
      sshState: null,
      sshError: null,
    },
    {
      addressUuid: sstp.addressUuid,
      lastHandshakeAt: null,
      active: false,
      rxBytes: null,
      txBytes: null,
      endpoint: null,
      sshState: null,
      sshError: null,
    },
  ]);
});
