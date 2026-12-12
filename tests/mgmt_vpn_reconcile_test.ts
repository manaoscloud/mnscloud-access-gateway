import { assert, assertEquals } from './assert.ts';
import {
  digest,
  MgmtVpnReconciler,
  planReconcile,
  type ReconcileDesired,
  renderDesired,
  type RestClient,
} from '../src/controller/mgmt_vpn_reconcile.ts';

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

Deno.test('mgmt reconcile reports and rolls back a simulated REST failure', async () => {
  const calls: string[] = [];
  const client: RestClient = {
    list: () => Promise.resolve([]),
    add: (path) => {
      calls.push(`add:${path}`);
      if (calls.length > 2) return Promise.reject(new Error('simulated REST failure'));
      return Promise.resolve('*new');
    },
    set: async () => {},
    remove: (_path, id) => {
      calls.push(`remove:${id}`);
      return Promise.resolve();
    },
    move: async () => {},
    backup: () => {
      calls.push('backup');
      return Promise.resolve();
    },
  };
  const reports: Record<string, unknown>[] = [];
  const hub = {
    uuid: '5d1c1c1e-2b1e-4a53-8f3a-6a4f9c0a1b22',
    mode: 'apply' as const,
    apiAddress: '10.98.0.1',
    apiTlsSha256: 'a'.repeat(64),
    desired,
    desiredDigest: await digest(desired),
    deviceUuid: '5d1c1c1e-2b1e-4a53-8f3a-6a4f9c0a1b22',
    credentialUuid: '5d1c1c1e-2b1e-4a53-8f3a-6a4f9c0a1b22',
  };
  await new MgmtVpnReconciler({
    api: {
      mgmtVpnReconcile: () => Promise.resolve({ hub }),
      mgmtVpnReconcileCredential: () => Promise.resolve({ wrapToken: 'wrap' }),
      mgmtVpnReconcileReport: (body) => {
        reports.push(body);
        return Promise.resolve();
      },
    },
    unwrap: () => Promise.resolve({ username: 'mns-platform', password: 'memory-only' }),
    rest: () => Promise.resolve(client),
    log: () => {},
  }).sync(true);
  assertEquals(reports[0].result, 'failed');
  assert(calls.includes('backup'));
});
