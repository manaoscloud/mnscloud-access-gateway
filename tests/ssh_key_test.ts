// deno-lint-ignore-file no-explicit-any
// @ts-types="../src/types/ssh2.d.ts"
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
  Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.codePointAt(0) ?? 0);
const b64 = (b: Uint8Array) => btoa(String.fromCodePoint(...b));
/** PEM armor built at run time (no key-shaped literal in the source for secret scanners). */
const armor = (kind: string, body: string) => {
  const dashes = '-'.repeat(5);
  const label = `${kind} ${'PRIVATE'} KEY`;
  return `${dashes}BEGIN ${label}${dashes}\n${body}\n${dashes}END ${label}${dashes}\n`;
};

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
    key: armor('OPENSSH', lines.join('\n')),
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
    const keys = await Promise.all(Array.from({ length: rounds }, () => openSshEcdsa(curve)));
    for (const { key, pub, d } of keys) {
      if (d[0] & 0x80) highBit++;
      const sec1 = ecdsaOpenSshToSec1(key);
      assert(sec1?.startsWith(armor('EC', '').split('\n')[0]), 'SEC1 PEM');
      signsAndMatches(sec1!, pub);
    }
  }
  assert(highBit > 0, 'the high-bit (mpint sign byte) case was exercised');
});

Deno.test('ssh_key: a short scalar (leading zero byte) is left-padded to the curve size', async () => {
  // About one key in 256 has a leading zero byte: 4096 keys miss it with odds of ~1e-7.
  const keys = await Promise.all(Array.from({ length: 4096 }, () => openSshEcdsa('nistp256')));
  const short = keys.find(({ d }) => d[0] === 0);
  assert(short, 'no short scalar generated');
  signsAndMatches(sshSigningKey(short.key), short.pub);
});

Deno.test('ssh_key: other keys are returned untouched', async () => {
  const ed = utils.generateKeyPairSync('ed25519').private as string;
  assertEquals(sshSigningKey(ed), ed);
  assertEquals(ecdsaOpenSshToSec1(ed), null);
  const garbage = armor('OPENSSH', '!!!');
  assertEquals(sshSigningKey(garbage), garbage);
  const p521 = await openSshEcdsa('nistp521');
  assertEquals(sshSigningKey(p521.key), p521.key);
  const pemRsa = armor('RSA', 'AAAA');
  assertEquals(sshSigningKey(pemRsa), pemRsa);
});
