// Seal / open. Everything here runs in the browser (and in Node for tests).
//
// Keys:
//   timeKey  32 random bytes, timelock-encrypted to a drand round ("capsule").
//            Nobody can recover it until the League of Entropy publishes that round.
//   linkKey  optional, 32 random bytes that live only in the share link #fragment.
//   passKey  optional, PBKDF2-SHA256(passphrase, salt, 600k).
//   fileKey = HKDF-SHA256(timeKey || linkKey || passKey, info = version|chain|round|flags)
// The file is encrypted once with AES-256-GCM under fileKey, with the container
// header as additional data.

import { FormatError, PBKDF2_ITERATIONS, QUICKNET, b64u, decodeContainer, encodeContainer, unb64u, type Header } from './format';

export interface Timelock {
  encrypt(round: number, secret: Uint8Array): Promise<string>;
  decrypt(capsule: string): Promise<Uint8Array>; // throws TooEarlyError before the round
}

export class TooEarlyError extends Error {
  constructor(public round: number) {
    super('too_early');
  }
}

export class OpenError extends Error {
  constructor(public code: 'need_link_key' | 'need_passphrase' | 'wrong_key' | 'corrupt') {
    super(code);
  }
}

export interface Payload {
  kind: 'text' | 'file';
  name: string;
  type: string;
  data: Uint8Array;
}

export interface SealOptions {
  round: number;
  link: boolean;
  passphrase?: string;
}

export interface Sealed {
  blob: Uint8Array;
  header: Header;
  linkKey?: string; // base64url, goes after # in the share link
}

const te = new TextEncoder();
const td = new TextDecoder();

function rand(n: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(n));
}

export function paddedSize(n: number): number {
  // Hide the exact size: powers of two from 4 KiB to 1 MiB, then whole MiB.
  const MiB = 1024 * 1024;
  if (n <= 4096) return 4096;
  if (n <= MiB) return 2 ** Math.ceil(Math.log2(n));
  return Math.ceil(n / MiB) * MiB;
}

function packPayload(p: Payload): Uint8Array {
  const meta = te.encode(JSON.stringify({ kind: p.kind, name: p.name.slice(0, 255), type: p.type.slice(0, 127), size: p.data.length }));
  const used = 4 + meta.length + p.data.length;
  const out = new Uint8Array(paddedSize(used));
  new DataView(out.buffer).setUint32(0, meta.length, false);
  out.set(meta, 4);
  out.set(p.data, 4 + meta.length);
  return out;
}

function unpackPayload(buf: Uint8Array): Payload {
  if (buf.length < 4) throw new OpenError('corrupt');
  const metaLen = new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint32(0, false);
  if (metaLen > 1024 || 4 + metaLen > buf.length) throw new OpenError('corrupt');
  let meta: { kind?: unknown; name?: unknown; type?: unknown; size?: unknown };
  try {
    meta = JSON.parse(td.decode(buf.subarray(4, 4 + metaLen)));
  } catch {
    throw new OpenError('corrupt');
  }
  const size = meta.size;
  if (typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0 || 4 + metaLen + size > buf.length) throw new OpenError('corrupt');
  return {
    kind: meta.kind === 'file' ? 'file' : 'text',
    name: sanitizeName(typeof meta.name === 'string' ? meta.name : ''),
    type: typeof meta.type === 'string' && /^[\w.+-]+\/[\w.+-]+$/.test(meta.type) ? meta.type : 'application/octet-stream',
    data: buf.slice(4 + metaLen, 4 + metaLen + size),
  };
}

export function sanitizeName(name: string): string {
  const clean = name
    .replace(/[\u0000-\u001f\u007f<>:"/\\|?*\u202a-\u202e\u2066-\u2069]/g, '_')
    .replace(/^\.+/, '_')
    .trim()
    .slice(0, 120);
  return clean || 'roundlock-file';
}

async function passKey(passphrase: string, salt: Uint8Array): Promise<Uint8Array> {
  const base = await crypto.subtle.importKey('raw', te.encode(passphrase.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: salt as BufferSource, iterations: PBKDF2_ITERATIONS }, base, 256);
  return new Uint8Array(bits);
}

async function fileKey(header: Header, timeKey: Uint8Array, linkKey?: Uint8Array, pass?: Uint8Array): Promise<CryptoKey> {
  const parts = [timeKey, linkKey ?? new Uint8Array(0), pass ?? new Uint8Array(0)];
  const ikm = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    ikm.set(p, o);
    o += p.length;
  }
  const base = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  const info = te.encode(`roundlock/v1|${header.chain}|${header.round}|link=${header.link}|pass=${header.pass}`);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function seal(payload: Payload, opts: SealOptions, tl: Timelock): Promise<Sealed> {
  if (opts.passphrase !== undefined && opts.passphrase.length < 8) throw new Error('passphrase_too_short');
  const timeKey = rand(32);
  const linkKey = opts.link ? rand(32) : undefined;
  const salt = opts.passphrase ? rand(16) : undefined;
  const capsule = await tl.encrypt(opts.round, timeKey);
  const header: Header = {
    v: 1,
    chain: QUICKNET.hash,
    round: opts.round,
    link: opts.link,
    pass: !!opts.passphrase,
    ...(salt ? { salt: b64u(salt), iter: PBKDF2_ITERATIONS } : {}),
    iv: b64u(rand(12)),
    capsule,
  };
  const pk = salt && opts.passphrase ? await passKey(opts.passphrase, salt) : undefined;
  const key = await fileKey(header, timeKey, linkKey, pk);
  const headerBytes = te.encode(JSON.stringify(header));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv: unb64u(header.iv) as BufferSource, additionalData: headerBytes }, key, packPayload(payload) as BufferSource),
  );
  timeKey.fill(0);
  const { blob } = encodeContainer(header, ct);
  return { blob, header, ...(linkKey ? { linkKey: b64u(linkKey) } : {}) };
}

export function inspect(blob: Uint8Array): Header {
  return decodeContainer(blob).header;
}

export async function open(blob: Uint8Array, tl: Timelock, keys: { linkKey?: string; passphrase?: string } = {}): Promise<Payload> {
  let parsed;
  try {
    parsed = decodeContainer(blob);
  } catch (e) {
    if (e instanceof FormatError) throw new OpenError('corrupt');
    throw e;
  }
  const { header, headerBytes, ciphertext } = parsed;
  if (header.link && !keys.linkKey) throw new OpenError('need_link_key');
  if (header.pass && !keys.passphrase) throw new OpenError('need_passphrase');
  let lk: Uint8Array | undefined;
  if (header.link) {
    try {
      lk = unb64u(keys.linkKey!);
    } catch {
      throw new OpenError('wrong_key');
    }
    if (lk.length !== 32) throw new OpenError('wrong_key');
  }
  const timeKey = await tl.decrypt(header.capsule); // TooEarlyError before the round
  if (timeKey.length !== 32) throw new OpenError('corrupt');
  const pk = header.pass ? await passKey(keys.passphrase!, unb64u(header.salt!)) : undefined;
  const key = await fileKey(header, timeKey, lk, pk);
  let plain: Uint8Array;
  try {
    plain = new Uint8Array(
      await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(header.iv) as BufferSource, additionalData: headerBytes as BufferSource }, key, ciphertext as BufferSource),
    );
  } catch {
    throw new OpenError('wrong_key'); // wrong link key, wrong passphrase, or tampered data
  }
  return unpackPayload(plain);
}
