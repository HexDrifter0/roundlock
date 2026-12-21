import { beforeEach, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { createCapsule, deleteCapsule, getBlob, getMeta } from '../server/core';
import type { Env } from '../server/env';
import { seal } from '../src/crypto';
import { roundAt, roundTime, sha256Hex } from '../src/format';
import { fakeD1, fakeKV } from './fakes';
import { mockTimelock } from './mock-timelock';

const NOW = 1_800_000_000;
let env: Env & { BLOBS: ReturnType<typeof fakeKV> };

beforeEach(() => {
  const db = fakeD1();
  (db as unknown as { exec(s: string): void }).exec(readFileSync('schema.sql', 'utf8'));
  env = { DB: db, BLOBS: fakeKV(), RATE_SALT: 'test' };
});

async function blobFor(secondsAhead: number, opts: { link?: boolean; passphrase?: string } = {}) {
  const round = roundAt(NOW * 1000) + Math.ceil(secondsAhead / 3);
  const s = await seal({ kind: 'text', name: 'n', type: 'text/plain', data: new TextEncoder().encode('hi') }, { round, link: !!opts.link, ...(opts.passphrase ? { passphrase: opts.passphrase } : {}) }, mockTimelock());
  return s;
}

function post(blob: Uint8Array, headers: Record<string, string> = {}, ip = '1.2.3.4') {
  return new Request('https://x/api/capsules', { method: 'POST', body: blob as unknown as BodyInit, headers: { 'CF-Connecting-IP': ip, ...headers } });
}

describe('capsule API', () => {
  it('stores a sealed blob and serves it back unchanged', async () => {
    const s = await blobFor(3600, { link: true });
    const r = await createCapsule(env, post(s.blob), NOW);
    expect(r.status).toBe(201);
    const body = (await r.json()) as { id: string; deleteToken: string; sha256: string; unlockAt: number; round: number };
    expect(body.sha256).toBe(await sha256Hex(s.blob));
    expect(body.unlockAt).toBe(roundTime(s.header.round) / 1000);
    const b = await getBlob(env, body.id, NOW);
    expect(new Uint8Array(await b.arrayBuffer())).toEqual(s.blob);
    const m = (await (await getMeta(env, body.id, NOW)).json()) as { public: boolean; round: number };
    expect(m.public).toBe(false);
    expect(m.round).toBe(s.header.round);
    // KV TTL: kept 30 days past unlock
    expect(env.BLOBS.store.get(`c:${body.id}`)!.exp).toBe(body.unlockAt + 30 * 86400);
  });

  it('never stores keys: the link key is not in the request', async () => {
    const s = await blobFor(600, { link: true });
    const r = (await (await createCapsule(env, post(s.blob), NOW)).json()) as { id: string };
    const stored = new TextDecoder().decode(env.BLOBS.store.get(`c:${r.id}`)!.v);
    expect(stored.includes(s.linkKey!)).toBe(false);
  });

  it('rejects garbage, past rounds and too-long locks', async () => {
    expect((await createCapsule(env, post(new Uint8Array(200)), NOW)).status).toBe(400);
    const past = await blobFor(-60);
    expect(await (await createCapsule(env, post(past.blob), NOW)).json()).toEqual({ error: 'round_in_past' });
    const far = await blobFor(500 * 86400);
    expect(await (await createCapsule(env, post(far.blob), NOW)).json()).toEqual({ error: 'lock_too_long' });
  });

  it('public commitments must be timelock-only and cannot be deleted', async () => {
    const withLink = await blobFor(600, { link: true });
    expect((await createCapsule(env, post(withLink.blob, { 'X-Roundlock-Public': '1' }), NOW)).status).toBe(400);
    const s = await blobFor(600);
    const r = await createCapsule(env, post(s.blob, { 'X-Roundlock-Public': '1', 'X-Roundlock-Title': encodeURIComponent('Fix for CVE <x>') }), NOW);
    const body = (await r.json()) as { id: string; deleteToken?: string };
    expect(body.deleteToken).toBeUndefined();
    const m = (await (await getMeta(env, body.id, NOW)).json()) as { public: boolean; title: string };
    expect(m.public).toBe(true);
    expect(m.title).toBe('Fix for CVE <x>');
  });

  it('title only for public capsules', async () => {
    const s = await blobFor(600);
    expect((await createCapsule(env, post(s.blob, { 'X-Roundlock-Title': 'x' }), NOW)).status).toBe(400);
  });

  it('delete needs the right token', async () => {
    const s = await blobFor(600);
    const { id, deleteToken } = (await (await createCapsule(env, post(s.blob), NOW)).json()) as { id: string; deleteToken: string };
    const del = (t: string) => deleteCapsule(env, new Request('https://x', { method: 'DELETE', headers: { 'X-Roundlock-Delete': t } }), id, NOW);
    expect((await del('A'.repeat(32))).status).toBe(404);
    expect((await del(deleteToken)).status).toBe(200);
    expect((await getMeta(env, id, NOW)).status).toBe(404);
    expect(env.BLOBS.store.size).toBe(0);
  });

  it('expired capsules disappear', async () => {
    const s = await blobFor(600);
    const { id, expiresAt } = (await (await createCapsule(env, post(s.blob), NOW)).json()) as { id: string; expiresAt: number };
    expect((await getMeta(env, id, expiresAt + 1)).status).toBe(404);
  });

  it('rate limits uploads per IP per hour', async () => {
    const s = await blobFor(600);
    for (let i = 0; i < 20; i++) expect((await createCapsule(env, post(s.blob), NOW)).status).toBe(201);
    expect((await createCapsule(env, post(s.blob), NOW)).status).toBe(429);
    expect((await createCapsule(env, post(s.blob, {}, '5.6.7.8'), NOW)).status).toBe(201);
  });

  it('bad ids are 404', async () => {
    expect((await getMeta(env, "' OR 1=1 --", NOW)).status).toBe(404);
    expect((await getBlob(env, 'x', NOW)).status).toBe(404);
  });
});

describe('review fixes', () => {
  it('stops reading a body without Content-Length once it is too big', async () => {
    let pulled = 0;
    const chunk = new Uint8Array(1024 * 1024);
    const body = new ReadableStream<Uint8Array>({ pull(c) { pulled++; if (pulled > 40) c.close(); else c.enqueue(chunk); } });
    const req = new Request('https://x/api/capsules', { method: 'POST', body, duplex: 'half', headers: { 'CF-Connecting-IP': '9.9.9.9' } } as RequestInit);
    expect((await createCapsule(env, req, NOW)).status).toBe(413);
    expect(pulled).toBeLessThan(25);
  });
  it('rejects bogus Content-Length', async () => {
    const s = await blobFor(600);
    expect((await createCapsule(env, post(s.blob, { 'Content-Length': '-5' }), NOW)).status).toBe(413);
  });
  it('private blobs are not cacheable', async () => {
    const s = await blobFor(600);
    const { id } = (await (await createCapsule(env, post(s.blob), NOW)).json()) as { id: string };
    expect((await getBlob(env, id, NOW)).headers.get('Cache-Control')).toBe('no-store');
  });
});
