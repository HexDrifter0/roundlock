import { FormatError, b64u, decodeContainer, roundTime, sha256Hex } from '../src/format';
import { LIMITS, type Env } from './env';

const JSON_HEADERS = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' };

export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: JSON_HEADERS });
}

const ID_RE = /^[A-Za-z0-9_-]{22}$/;

export interface CapsuleRow {
  id: string;
  round: number;
  unlock_at: number;
  sha256: string;
  size: number;
  created_at: number;
  expires_at: number;
  public: number;
  title: string | null;
  delete_hash: string;
}

function publicMeta(r: CapsuleRow) {
  return {
    id: r.id,
    round: r.round,
    unlockAt: r.unlock_at,
    sha256: r.sha256,
    size: r.size,
    createdAt: r.created_at,
    expiresAt: r.expires_at,
    public: r.public === 1,
    title: r.title,
  };
}

/** Read the body as a stream and stop as soon as it passes `max` bytes. */
async function readCapped(req: Request, max: number): Promise<Uint8Array | null> {
  if (!req.body) return new Uint8Array(0);
  const reader = req.body.getReader();
  const parts: Uint8Array[] = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.byteLength;
    if (n > max) {
      await reader.cancel();
      return null;
    }
    parts.push(value);
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.byteLength;
  }
  return out;
}

async function rateLimited(env: Env, req: Request, now: number): Promise<boolean> {
  const ip = req.headers.get('CF-Connecting-IP') ?? 'unknown';
  const hour = Math.floor(now / 3600);
  const bucket = await sha256Hex(new TextEncoder().encode(`${env.RATE_SALT ?? 'roundlock'}|${ip}|${hour}`));
  const row = await env.DB.prepare(
    'INSERT INTO rate (bucket, n, expires_at) VALUES (?, 1, ?) ON CONFLICT(bucket) DO UPDATE SET n = n + 1 RETURNING n',
  )
    .bind(bucket, (hour + 2) * 3600)
    .first<{ n: number }>();
  return (row?.n ?? 0) > LIMITS.uploadsPerHour;
}

async function cleanup(env: Env, now: number): Promise<void> {
  await env.DB.batch([
    env.DB.prepare('DELETE FROM capsules WHERE expires_at < ?').bind(now),
    env.DB.prepare('DELETE FROM rate WHERE expires_at < ?').bind(now),
  ]);
}

export async function createCapsule(env: Env, req: Request, now = Math.floor(Date.now() / 1000)): Promise<Response> {
  const cl = req.headers.get('Content-Length');
  if (cl !== null && (!/^\d{1,10}$/.test(cl) || Number(cl) > LIMITS.maxBlob)) return json({ error: 'too_big' }, 413);
  const isPublic = req.headers.get('X-Roundlock-Public') === '1';
  const rawTitle = req.headers.get('X-Roundlock-Title');
  let title: string | null = null;
  if (rawTitle) {
    try {
      title = decodeURIComponent(rawTitle).replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, '').trim().slice(0, LIMITS.titleMax) || null;
    } catch {
      return json({ error: 'bad_title' }, 400);
    }
  }
  if (title && !isPublic) return json({ error: 'title_needs_public' }, 400);

  if (await rateLimited(env, req, now)) return json({ error: 'rate_limited' }, 429);

  const blob = await readCapped(req, LIMITS.maxBlob);
  if (!blob) return json({ error: 'too_big' }, 413);
  let header;
  try {
    header = decodeContainer(blob).header;
  } catch (e) {
    return json({ error: e instanceof FormatError ? e.code : 'bad_blob' }, 400);
  }
  if (isPublic && (header.link || header.pass)) return json({ error: 'public_must_be_timelock_only' }, 400);
  const unlockAt = Math.floor(roundTime(header.round) / 1000);
  if (unlockAt <= now) return json({ error: 'round_in_past' }, 400);
  if (unlockAt - now > LIMITS.maxLockSeconds) return json({ error: 'lock_too_long' }, 400);

  const id = b64u(crypto.getRandomValues(new Uint8Array(16)));
  const deleteToken = b64u(crypto.getRandomValues(new Uint8Array(24)));
  const expiresAt = unlockAt + LIMITS.keepAfterUnlock;
  const sha = await sha256Hex(blob);

  await env.BLOBS.put(`c:${id}`, blob, { expiration: expiresAt });
  await env.DB.prepare(
    'INSERT INTO capsules (id, round, unlock_at, sha256, size, created_at, expires_at, public, title, delete_hash) VALUES (?,?,?,?,?,?,?,?,?,?)',
  )
    .bind(id, header.round, unlockAt, sha, blob.length, now, expiresAt, isPublic ? 1 : 0, title, await sha256Hex(new TextEncoder().encode(deleteToken)))
    .run();
  if (Math.random() < 0.05) await cleanup(env, now);

  return json({ id, ...(isPublic ? {} : { deleteToken }), round: header.round, unlockAt, sha256: sha, expiresAt }, 201);
}

async function find(env: Env, id: string, now: number): Promise<CapsuleRow | null> {
  if (!ID_RE.test(id)) return null;
  const row = await env.DB.prepare('SELECT * FROM capsules WHERE id = ?').bind(id).first<CapsuleRow>();
  if (!row || row.expires_at < now) return null;
  return row;
}

export async function getMeta(env: Env, id: string, now = Math.floor(Date.now() / 1000)): Promise<Response> {
  const row = await find(env, id, now);
  if (!row) return json({ error: 'not_found' }, 404);
  return json(publicMeta(row));
}

export async function getBlob(env: Env, id: string, now = Math.floor(Date.now() / 1000)): Promise<Response> {
  const row = await find(env, id, now);
  if (!row) return json({ error: 'not_found' }, 404);
  const data = await env.BLOBS.get(`c:${id}`, 'arrayBuffer');
  if (!data) return json({ error: 'not_found' }, 404);
  // Ciphertext only. Handing it out early is harmless: it can't be opened before the round.
  return new Response(data, {
    headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': `attachment; filename="roundlock-${id}.rlk"`,
      // Private capsules are never cached, so delete and expiry take effect at once.
      'Cache-Control': row.public === 1 ? `public, max-age=${Math.max(0, Math.min(300, row.expires_at - now))}` : 'no-store',
      'X-Roundlock-SHA256': row.sha256,
    },
  });
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

export async function deleteCapsule(env: Env, req: Request, id: string, now = Math.floor(Date.now() / 1000)): Promise<Response> {
  const row = await find(env, id, now);
  const token = req.headers.get('X-Roundlock-Delete') ?? '';
  if (!row || !/^[A-Za-z0-9_-]{32}$/.test(token)) return json({ error: 'not_found' }, 404);
  if (!timingSafeEqualHex(row.delete_hash, await sha256Hex(new TextEncoder().encode(token)))) return json({ error: 'not_found' }, 404);
  // A public commitment is a promise to reveal. Its author can't quietly pull it.
  if (row.public === 1) return json({ error: 'commitments_cannot_be_deleted' }, 403);
  await env.BLOBS.delete(`c:${id}`);
  await env.DB.prepare('DELETE FROM capsules WHERE id = ?').bind(id).run();
  return json({ deleted: true });
}
