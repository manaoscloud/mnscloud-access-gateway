// SSH private key normalization before ssh2 signs with it.
//
// ssh2 turns an OpenSSH (openssh-key-v1) ECDSA key into a SEC1 key by copying the private scalar
// as it is stored: an SSH mpint, which carries a leading zero byte when the high bit is set and
// drops leading zero bytes. OpenSSL (Node) tolerates that, the Deno runtime does not ("invalid SEC1
// private key"), so about three keys out of four were refused before the device was even asked and
// the connection ended as auth_failed. Here the scalar is padded or trimmed to the curve size and the
// key is handed to ssh2 as a SEC1 PEM ("EC PRIVATE KEY"), which ssh2 passes to the runtime unchanged.
// Every other key (Ed25519, RSA, PEM, PPK, encrypted, malformed) is returned untouched.

const OPENSSH_BEGIN = '-----BEGIN OPENSSH PRIVATE KEY-----';
const OPENSSH_END = '-----END OPENSSH PRIVATE KEY-----';
const MAGIC = 'openssh-key-v1\0';

type Curve = { size: number; oid: number[] };

/**
 * Curve size in bytes and DER-encoded OID (06 len ...) per SSH curve name. nistp521 is left out on
 * purpose: ssh2 derives the public key of a SEC1 key with createECDH, which the Deno runtime does not
 * offer for secp521r1, so such keys keep their original form.
 */
const CURVES: Record<string, Curve> = {
  nistp256: { size: 32, oid: [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] },
  nistp384: { size: 48, oid: [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22] },
};

class Reader {
  #offset = 0;
  constructor(private readonly buf: Uint8Array) {}
  u32(): number {
    if (this.#offset + 4 > this.buf.length) throw new RangeError('short');
    const b = this.buf;
    const o = this.#offset;
    this.#offset += 4;
    return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
  }
  bytes(): Uint8Array {
    const length = this.u32();
    if (this.#offset + length > this.buf.length) throw new RangeError('short');
    const out = this.buf.subarray(this.#offset, this.#offset + length);
    this.#offset += length;
    return out;
  }
  text(): string {
    return new TextDecoder().decode(this.bytes());
  }
}

function derLength(length: number): number[] {
  if (length < 0x80) return [length];
  const bytes: number[] = [];
  for (let n = length; n > 0; n >>= 8) bytes.unshift(n & 0xff);
  return [0x80 | bytes.length, ...bytes];
}

function der(tag: number, content: number[] | Uint8Array): number[] {
  return [tag, ...derLength(content.length), ...content];
}

/** Big-endian scalar at exactly `size` bytes (mpint sign byte dropped, short values left-padded). */
function fixedScalar(mpint: Uint8Array, size: number): Uint8Array | null {
  let start = 0;
  while (start < mpint.length - 1 && mpint[start] === 0 && mpint.length - start > size) start++;
  const value = mpint.subarray(start);
  if (value.length > size) return null;
  const out = new Uint8Array(size);
  out.set(value, size - value.length);
  return out;
}

function pem(label: string, body: Uint8Array): string {
  let binary = '';
  for (const byte of body) binary += String.fromCodePoint(byte);
  const lines = btoa(binary).match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

/** SEC1 PEM of an unencrypted OpenSSH ECDSA key, or null when the key is anything else. */
export function ecdsaOpenSshToSec1(key: string): string | null {
  const text = key.trim();
  if (!text.startsWith(OPENSSH_BEGIN) || !text.endsWith(OPENSSH_END)) return null;
  let blob: Uint8Array;
  try {
    const b64 = text.slice(OPENSSH_BEGIN.length, text.length - OPENSSH_END.length).replace(
      /\s+/g,
      '',
    );
    blob = Uint8Array.from(atob(b64), (c) => c.codePointAt(0) ?? 0);
  } catch {
    return null;
  }
  try {
    const head = new TextDecoder().decode(blob.subarray(0, MAGIC.length));
    if (head !== MAGIC) return null;
    const r = new Reader(blob.subarray(MAGIC.length));
    const cipher = r.text();
    const kdf = r.text();
    if (cipher !== 'none' || kdf !== 'none') return null; // encrypted keys stay as they are
    r.bytes(); // kdf options
    if (r.u32() !== 1) return null;
    r.bytes(); // public key blob
    const p = new Reader(r.bytes());
    const check1 = p.u32();
    const check2 = p.u32();
    if (check1 !== check2) return null; // equal check ints = decrypted correctly
    const type = p.text();
    if (!type.startsWith('ecdsa-sha2-')) return null;
    const curveName = p.text();
    const curve = Object.hasOwn(CURVES, curveName) ? CURVES[curveName] : undefined;
    if (!curve || type !== `ecdsa-sha2-${curveName}`) return null;
    const point = p.bytes();
    if (point.length !== 1 + 2 * curve.size || point[0] !== 0x04) return null;
    const scalar = fixedScalar(p.bytes(), curve.size);
    if (!scalar) return null;
    const body = der(0x30, [
      ...der(0x02, [0x01]),
      ...der(0x04, scalar),
      ...der(0xa0, curve.oid),
      ...der(0xa1, der(0x03, [0x00, ...point])),
    ]);
    scalar.fill(0);
    return pem('EC PRIVATE KEY', Uint8Array.from(body));
  } catch {
    return null;
  }
}

/** The key ssh2 should sign with: SEC1 for OpenSSH ECDSA keys, the original key otherwise. */
export function sshSigningKey(key: string): string {
  return ecdsaOpenSshToSec1(key) ?? key;
}
