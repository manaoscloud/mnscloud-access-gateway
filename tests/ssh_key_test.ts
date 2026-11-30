// deno-lint-ignore-file no-explicit-any
import ssh2 from 'ssh2';
import { assert, assertEquals } from './assert.ts';
import { ecdsaOpenSshToSec1, sshSigningKey } from '../src/worker/ssh_key.ts';

const { utils } = ssh2 as any;

const CURVES = {
  nistp256: { webcrypto: 'P-256', size: 32 },
  nistp384: { webcrypto: 'P-384', size: 48 },
  nistp521: { webcrypto: 'P-521', size: 66 },
} as const;
type CurveName = keyof typeof CURVES;

const enc = new TextEncoder();
const u32 = (n: number) => Uint8Array.of(n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};
const str = (v: string | Uint8Array) => {
  const b = typeof v === 'string' ? enc.encode(v) : v;
  return concat(u32(b.length), b);
};
const mpint = (v: Uint8Array) => {
  let i = 0;
  while (i < v.length && v[i] === 0) i++;
  let b = v.subarray(i);
  if (b.length && b[0] & 0x80) b = concat(Uint8Array.of(0), b);
  return str(b);
};
const b64url = (s: string) =>
  Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));

/** OpenSSH (openssh-key-v1) ECDSA key, the format the API generates (mpint private scalar). */
async function openSshEcdsa(curve: CurveName) {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: CURVES[curve].webcrypto },
    true,
    ['sign', 'verify'],
  ) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const d = b64url(String(jwk.d));
  const point = concat(Uint8Array.of(4), b64url(String(jwk.x)), b64url(String(jwk.y)));
  const type = `ecdsa-sha2-${curve}`;
  const pub = concat(str(type), str(curve), str(point));
  let priv = concat(u32(7), u32(7), str(type), str(curve), str(point), mpint(d), str('test'));
  const pad = (8 - (priv.length % 8)) % 8;
  priv = concat(priv, Uint8Array.from({ length: pad }, (_, i) => i + 1));
  const body = concat(
    enc.encode('openssh-key-v1\0'),
    str('none'),
    str('none'),
    str(''),
    u32(1),
    str(pub),
    str(priv),
  );
  const lines = b64(body).match(/.{1,70}/g)!;
  return {
    key: `-----BEGIN OPENSSH PRIVATE KEY-----\n${
      lines.join('\n')
    }\n-----END OPENSSH PRIVATE KEY-----\n`,
    pub,
    d,
  };
}

function signsAndMatches(key: string, pub: Uint8Array) {
  const parsed = utils.parseKey(key);
  assert(!(parsed instanceof Error), `parse: ${parsed}`);
  assertEquals(b64(new Uint8Array(parsed.getPublicSSH())), b64(pub));
  const data = enc.encode('mnscloud signing check');
  const signature = parsed.sign(data);
  assert(!(signature instanceof Error), `sign: ${signature}`);
  assertEquals(parsed.verify(data, signature), true);
}

Deno.test('ssh_key: OpenSSH ECDSA P-256 and P-384 keys sign after normalization', async () => {
  let highBit = 0;
  for (const curve of ['nistp256', 'nistp384'] as CurveName[]) {
    const rounds = curve === 'nistp256' ? 48 : 12;
    for (let i = 0; i < rounds; i++) {
      const { key, pub, d } = await openSshEcdsa(curve);
      if (d[0] & 0x80) highBit++;
      const sec1 = ecdsaOpenSshToSec1(key);
      assert(sec1?.startsWith('-----BEGIN EC PRIVATE KEY-----'), 'SEC1 PEM');
      signsAndMatches(sec1!, pub);
    }
  }
  assert(highBit > 0, 'the high-bit (mpint sign byte) case was exercised');
});

Deno.test('ssh_key: a short scalar (leading zero byte) is left-padded to the curve size', async () => {
  for (let tries = 0; tries < 4096; tries++) {
    const { key, pub, d } = await openSshEcdsa('nistp256');
    if (d[0] !== 0) continue;
    signsAndMatches(sshSigningKey(key), pub);
    return;
  }
  throw new Error('no short scalar generated');
});

Deno.test('ssh_key: other keys are returned untouched', async () => {
  const ed = utils.generateKeyPairSync('ed25519').private as string;
  assertEquals(sshSigningKey(ed), ed);
  assertEquals(ecdsaOpenSshToSec1(ed), null);
  const garbage = '-----BEGIN OPENSSH PRIVATE KEY-----\n!!!\n-----END OPENSSH PRIVATE KEY-----';
  assertEquals(sshSigningKey(garbage), garbage);
  const p521 = await openSshEcdsa('nistp521');
  assertEquals(sshSigningKey(p521.key), p521.key);
  const pemRsa = '-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n';
  assertEquals(sshSigningKey(pemRsa), pemRsa);
});
