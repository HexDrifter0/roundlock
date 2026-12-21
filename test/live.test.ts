// Real drand quicknet, real tlock. Runs when LIVE=1 (CI sets it).
import { describe, expect, it } from 'vitest';
import { TooEarlyError, open, seal } from '../src/crypto';
import { roundAt, roundTime } from '../src/format';
import { drandTimelock, verifiedBeacon } from '../src/timelock';

describe.skipIf(process.env.LIVE !== '1')('live drand quicknet', () => {
  it('cannot open before the round, opens after, beacon verifies', async () => {
    const round = roundAt(Date.now()) + 4; // ~12 s ahead
    const s = await seal({ kind: 'text', name: 'n', type: 'text/plain', data: new TextEncoder().encode('live secret') }, { round, link: true, passphrase: 'live-pass-123' }, drandTimelock);
    await expect(open(s.blob, drandTimelock, { linkKey: s.linkKey, passphrase: 'live-pass-123' })).rejects.toBeInstanceOf(TooEarlyError);
    await new Promise((r) => setTimeout(r, Math.max(0, roundTime(round) - Date.now()) + 4000));
    const p = await open(s.blob, drandTimelock, { linkKey: s.linkKey, passphrase: 'live-pass-123' });
    expect(new TextDecoder().decode(p.data)).toBe('live secret');
    const b = await verifiedBeacon(round);
    expect(b.round).toBe(round);
    expect(b.signature).toMatch(/^[0-9a-f]{96}$/);
  }, 60_000);
});
