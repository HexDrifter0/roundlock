// Roundlock container format (shared by the browser and the server).
//
//   "RLK1" | u32 big-endian header length | header JSON (UTF-8) | AES-GCM ciphertext
//
// The header bytes are used as AES-GCM additional data, so changing any header
// field (round, chain, flags, salt, capsule...) makes decryption fail.

export const MAGIC = 'RLK1';
export const VERSION = 1;
export const MAX_BLOB = 20 * 1024 * 1024; // KV values are capped at 25 MiB; stay well below
export const MAX_HEADER = 8 * 1024;
export const PBKDF2_ITERATIONS = 600_000;

// drand "quicknet" (League of Entropy mainnet, 3 s rounds, RFC 9380 BLS on G1)
export const QUICKNET = {
  hash: '52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971',
  genesis: 1692803367,
  period: 3,
} as const;

export interface Header {
  v: 1;
  chain: string; // drand chain hash
  round: number; // drand round that unlocks the time key
  link: boolean; // a second key lives only in the share link #fragment
  pass: boolean; // a passphrase is also required
  salt?: string; // base64url, present when pass = true
  iter?: number; // PBKDF2 iterations, present when pass = true
  iv: string; // base64url, 12 bytes
  capsule: string; // age-armored tlock ciphertext of the 32-byte time key
}

export function roundTime(round: number): number {
  return (QUICKNET.genesis + (round - 1) * QUICKNET.period) * 1000;
}

export function roundAt(ms: number): number {
  const elapsed = Math.floor(ms / 1000) - QUICKNET.genesis;
  return Math.max(1, Math.floor(elapsed / QUICKNET.period) + 1);
}

export function b64u(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function unb64u(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new FormatError('bad_base64');
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export class FormatError extends Error {
  constructor(public code: string) {
    super(code);
  }
}

export function encodeContainer(header: Header, ciphertext: Uint8Array): { blob: Uint8Array; headerBytes: Uint8Array } {
  const headerBytes = new TextEncoder().encode(JSON.stringify(header));
  if (headerBytes.length > MAX_HEADER) throw new FormatError('header_too_big');
  const blob = new Uint8Array(8 + headerBytes.length + ciphertext.length);
  blob.set(new TextEncoder().encode(MAGIC), 0);
  new DataView(blob.buffer).setUint32(4, headerBytes.length, false);
  blob.set(headerBytes, 8);
  blob.set(ciphertext, 8 + headerBytes.length);
  return { blob, headerBytes };
}

export function decodeContainer(blob: Uint8Array): { header: Header; headerBytes: Uint8Array; ciphertext: Uint8Array } {
  if (blob.length < 8 + 2 + 16) throw new FormatError('too_short');
  if (new TextDecoder().decode(blob.subarray(0, 4)) !== MAGIC) throw new FormatError('bad_magic');
  const len = new DataView(blob.buffer, blob.byteOffset, blob.byteLength).getUint32(4, false);
  if (len < 2 || len > MAX_HEADER || 8 + len + 16 > blob.length) throw new FormatError('bad_header_length');
  const headerBytes = blob.subarray(8, 8 + len);
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(headerBytes));
  } catch {
    throw new FormatError('bad_header_json');
  }
  const header = validateHeader(raw);
  return { header, headerBytes, ciphertext: blob.subarray(8 + len) };
}

const B64U = /^[A-Za-z0-9_-]+$/;

export function validateHeader(raw: unknown): Header {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new FormatError('bad_header');
  const h = raw as Record<string, unknown>;
  const allowed = new Set(['v', 'chain', 'round', 'link', 'pass', 'salt', 'iter', 'iv', 'capsule']);
  for (const k of Object.keys(h)) if (!allowed.has(k)) throw new FormatError('unknown_field');
  if (h.v !== VERSION) throw new FormatError('bad_version');
  if (h.chain !== QUICKNET.hash) throw new FormatError('bad_chain');
  if (typeof h.round !== 'number' || !Number.isSafeInteger(h.round) || h.round < 1) throw new FormatError('bad_round');
  if (typeof h.link !== 'boolean' || typeof h.pass !== 'boolean') throw new FormatError('bad_flags');
  if (typeof h.iv !== 'string' || !B64U.test(h.iv) || h.iv.length !== 16) throw new FormatError('bad_iv');
  if (typeof h.capsule !== 'string' || h.capsule.length > 4096 || !h.capsule.startsWith('-----BEGIN AGE ENCRYPTED FILE-----'))
    throw new FormatError('bad_capsule');
  if (h.pass) {
    if (typeof h.salt !== 'string' || !B64U.test(h.salt) || h.salt.length !== 22) throw new FormatError('bad_salt');
    if (h.iter !== PBKDF2_ITERATIONS) throw new FormatError('bad_iter');
  } else if (h.salt !== undefined || h.iter !== undefined) {
    throw new FormatError('bad_salt');
  }
  const target = capsuleTarget(h.capsule);
  if (target.round !== h.round || target.chain !== h.chain) throw new FormatError('capsule_mismatch');
  return h as unknown as Header;
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes as BufferSource));
  return [...d].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// The tlock stanza inside the capsule names its own round and chain:
//   "-> tlock <round> <chainhash>". It must match the header.
export function capsuleTarget(capsule: string): { round: number; chain: string } {
  // Parse the whole age header and require exactly one recipient stanza, a tlock one.
  // A capsule with an extra (e.g. earlier-round) stanza could otherwise unlock early.
  const m0 = /^-----BEGIN AGE ENCRYPTED FILE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END AGE ENCRYPTED FILE-----\s*$/.exec(capsule);
  if (!m0) throw new FormatError('bad_capsule');
  let text: string;
  try {
    text = atob(m0[1]!.replace(/\s+/g, ''));
  } catch {
    throw new FormatError('bad_capsule');
  }
  const end = text.indexOf('\n--- ');
  if (!text.startsWith('age-encryption.org/v1\n') || end < 0) throw new FormatError('bad_capsule');
  const lines = text.slice(0, end).split('\n');
  const stanzas = lines.filter((l) => l.startsWith('-> '));
  if (stanzas.length !== 1) throw new FormatError('bad_capsule');
  const m = /^-> tlock (\d{1,15}) ([0-9a-f]{64})$/.exec(stanzas[0]!);
  if (!m) throw new FormatError('bad_capsule');
  return { round: Number(m[1]), chain: m[2]! };
}
