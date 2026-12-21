import { describe, expect, it } from 'vitest';
import { OpenError, TooEarlyError, open, paddedSize, sanitizeName, seal, type Payload } from '../src/crypto';
import { FormatError, decodeContainer, encodeContainer, sha256Hex, capsuleTarget } from '../src/format';
import { mockTimelock } from './mock-timelock';

const te = new TextEncoder();
const text = (s: string): Payload => ({ kind: 'text', name: 'note.txt', type: 'text/plain', data: te.encode(s) });

describe('seal/open', () => {
  it('cannot be opened before the round, opens after', async () => {
    const tl = mockTimelock(1000);
    const s = await seal(text('secreto'), { round: 1005, link: false }, tl);
    await expect(open(s.blob, tl)).rejects.toBeInstanceOf(TooEarlyError);
    tl.setRound(1005);
    const p = await open(s.blob, tl);
    expect(new TextDecoder().decode(p.data)).toBe('secreto');
    expect(p.name).toBe('note.txt');
  });

  it('round in the header matches the capsule', async () => {
    const tl = mockTimelock();
    const s = await seal(text('x'), { round: 4242, link: false }, tl);
    expect(s.header.round).toBe(4242);
    expect(capsuleTarget(s.header.capsule).round).toBe(4242);
  });

  it('link mode needs the fragment key', async () => {
    const tl = mockTimelock(2000);
    const s = await seal(text('privado'), { round: 1, link: true }, tl);
    expect(s.linkKey).toMatch(/^[A-Za-z0-9_-]{43}$/);
    await expect(open(s.blob, tl)).rejects.toMatchObject({ code: 'need_link_key' });
    const other = await seal(text('y'), { round: 1, link: true }, tl);
    await expect(open(s.blob, tl, { linkKey: other.linkKey })).rejects.toMatchObject({ code: 'wrong_key' });
    await expect(open(s.blob, tl, { linkKey: 'short' })).rejects.toMatchObject({ code: 'wrong_key' });
    const p = await open(s.blob, tl, { linkKey: s.linkKey });
    expect(new TextDecoder().decode(p.data)).toBe('privado');
  });

  it('passphrase mode (dual lock)', async () => {
    const tl = mockTimelock(10);
    const s = await seal(text('doble'), { round: 20, link: false, passphrase: 'correct horse' }, tl);
    await expect(open(s.blob, tl, { passphrase: 'correct horse' })).rejects.toBeInstanceOf(TooEarlyError);
    tl.setRound(20);
    await expect(open(s.blob, tl)).rejects.toMatchObject({ code: 'need_passphrase' });
    await expect(open(s.blob, tl, { passphrase: 'wrong horse!' })).rejects.toMatchObject({ code: 'wrong_key' });
    expect(new TextDecoder().decode((await open(s.blob, tl, { passphrase: 'correct horse' })).data)).toBe('doble');
  }, 60_000);

  it('link + passphrase together', async () => {
    const tl = mockTimelock(10);
    const s = await seal(text('triple'), { round: 5, link: true, passphrase: 'abcdefgh' }, tl);
    await expect(open(s.blob, tl, { passphrase: 'abcdefgh' })).rejects.toMatchObject({ code: 'need_link_key' });
    expect(new TextDecoder().decode((await open(s.blob, tl, { linkKey: s.linkKey, passphrase: 'abcdefgh' })).data)).toBe('triple');
  }, 60_000);

  it('rejects short passphrases', async () => {
    await expect(seal(text('x'), { round: 1, link: false, passphrase: 'short' }, mockTimelock())).rejects.toThrow('passphrase_too_short');
  });

  it('files round-trip byte for byte', async () => {
    const tl = mockTimelock(10);
    const data = new Uint8Array(300_000);
    for (let i = 0; i < data.length; i += 65536) crypto.getRandomValues(data.subarray(i, i + 65536)); // 64 KiB cap per call
    const s = await seal({ kind: 'file', name: 'report.pdf', type: 'application/pdf', data }, { round: 1, link: false }, tl);
    const p = await open(s.blob, tl);
    expect(p.kind).toBe('file');
    expect(p.type).toBe('application/pdf');
    expect(await sha256Hex(p.data)).toBe(await sha256Hex(data));
  });

  it('pads sizes into buckets', async () => {
    const tl = mockTimelock();
    const a = await seal(text('a'), { round: 1, link: false }, tl);
    const b = await seal(text('a'.repeat(3000)), { round: 1, link: false }, tl);
    expect(decodeContainer(a.blob).ciphertext.length).toBe(decodeContainer(b.blob).ciphertext.length);
    expect(paddedSize(5000)).toBe(8192);
    expect(paddedSize(3 * 1024 * 1024 + 1)).toBe(4 * 1024 * 1024);
  });
});

describe('tamper resistance', () => {
  async function sealed() {
    const tl = mockTimelock(100);
    const s = await seal(text('original'), { round: 50, link: false }, tl);
    return { tl, s };
  }

  it('flipped ciphertext bit fails', async () => {
    const { tl, s } = await sealed();
    const b = s.blob.slice();
    b[b.length - 5]! ^= 1;
    await expect(open(b, tl)).rejects.toMatchObject({ code: 'wrong_key' });
  });

  it('truncated blob fails', async () => {
    const { tl, s } = await sealed();
    await expect(open(s.blob.slice(0, s.blob.length - 10), tl)).rejects.toBeInstanceOf(OpenError);
    await expect(open(s.blob.slice(0, 12), tl)).rejects.toMatchObject({ code: 'corrupt' });
  });

  it('changing the round in the header is detected', async () => {
    const { s } = await sealed();
    const { header, ciphertext } = decodeContainer(s.blob);
    expect(() => encodeContainer({ ...header, round: 49 }, ciphertext)).not.toThrow();
    const forged = encodeContainer({ ...header, round: 49 }, ciphertext).blob;
    expect(() => decodeContainer(forged)).toThrow(FormatError); // capsule says 50
  });

  it('swapping in a capsule for an earlier round does not open the file', async () => {
    const tl = mockTimelock(100);
    const s = await seal(text('original'), { round: 90, link: false }, tl);
    const { header, ciphertext } = decodeContainer(s.blob);
    const fake = await tl.encrypt(10, crypto.getRandomValues(new Uint8Array(32)));
    const forged = encodeContainer({ ...header, round: 10, capsule: fake }, ciphertext).blob;
    await expect(open(forged, tl)).rejects.toMatchObject({ code: 'wrong_key' });
  });

  it('removing the passphrase flag does not bypass it', async () => {
    const tl = mockTimelock(100);
    const s = await seal(text('p'), { round: 1, link: false, passphrase: 'abcdefgh' }, tl);
    const { header, ciphertext } = decodeContainer(s.blob);
    const { salt, iter, ...rest } = header;
    void salt; void iter;
    const forged = encodeContainer({ ...rest, pass: false }, ciphertext).blob;
    await expect(open(forged, tl)).rejects.toMatchObject({ code: 'wrong_key' });
  }, 60_000);

  it('removing the link flag does not bypass it', async () => {
    const tl = mockTimelock(100);
    const s = await seal(text('p'), { round: 1, link: true }, tl);
    const { header, ciphertext } = decodeContainer(s.blob);
    const forged = encodeContainer({ ...header, link: false }, ciphertext).blob;
    await expect(open(forged, tl)).rejects.toMatchObject({ code: 'wrong_key' });
  });

  it('rejects unknown header fields and other chains', async () => {
    const { s } = await sealed();
    const { header, ciphertext } = decodeContainer(s.blob);
    expect(() => decodeContainer(encodeContainer({ ...header, extra: 1 } as never, ciphertext).blob)).toThrow('unknown_field');
    expect(() => decodeContainer(encodeContainer({ ...header, chain: 'ab'.repeat(32) }, ciphertext).blob)).toThrow('bad_chain');
  });

  it('rejects garbage', () => {
    expect(() => decodeContainer(new Uint8Array(100))).toThrow(FormatError);
    const g = new Uint8Array(100);
    g.set(te.encode('RLK1'));
    new DataView(g.buffer).setUint32(4, 99999);
    expect(() => decodeContainer(g)).toThrow('bad_header_length');
  });
});

describe('names', () => {
  it('sanitizes file names', () => {
    expect(sanitizeName('../../etc/passwd')).toBe('__.._etc_passwd');
    expect(sanitizeName('../../etc/passwd')).not.toMatch(/[\/]/);
    expect(sanitizeName('evil\u202Etxt.exe')).toBe('evil_txt.exe');
    expect(sanitizeName('')).toBe('roundlock-file');
  });
});

describe('capsule parsing (review fix)', () => {
  const armor = (body: string) => `-----BEGIN AGE ENCRYPTED FILE-----\n${btoa(body).match(/.{1,64}/g)!.join('\n')}\n-----END AGE ENCRYPTED FILE-----\n`;
  const H = '52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971';
  it('rejects a capsule with a decoy stanza plus an earlier-round stanza', () => {
    const pad = 'A'.repeat(400);
    const two = armor(`age-encryption.org/v1\n-> tlock 900 ${H}\n${pad}\n-> tlock 10 ${H}\nxyz\n--- mac\n`);
    expect(() => capsuleTarget(two)).toThrow('bad_capsule');
  });
  it('rejects a non-tlock stanza and junk outside the armor', () => {
    expect(() => capsuleTarget(armor(`age-encryption.org/v1\n-> X25519 abc\nxyz\n--- mac\n`))).toThrow('bad_capsule');
    expect(() => capsuleTarget('junk' + armor(`age-encryption.org/v1\n-> tlock 5 ${H}\nx\n--- m\n`))).toThrow('bad_capsule');
  });
  it('accepts a single tlock stanza', () => {
    expect(capsuleTarget(armor(`age-encryption.org/v1\n-> tlock 5 ${H}\nx\n--- m\n`)).round).toBe(5);
  });
});
