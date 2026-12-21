import { QUICKNET, b64u, unb64u } from '../src/format';
import { TooEarlyError, type Timelock } from '../src/crypto';

// Fake drand: the "current round" is whatever the test sets. Produces capsules
// with the same armor and tlock stanza layout as tlock-js, but the secret is
// only base64 (no real crypto), so tests run offline.
export function mockTimelock(start = 1000) {
  let current = start;
  const tl: Timelock & { setRound(n: number): void } = {
    setRound(n) {
      current = n;
    },
    async encrypt(round, secret) {
      const body = `age-encryption.org/v1\n-> tlock ${round} ${QUICKNET.hash}\n${b64u(secret)}\n--- x\n`;
      const b64 = btoa(body);
      return `-----BEGIN AGE ENCRYPTED FILE-----\n${b64.match(/.{1,64}/g)!.join('\n')}\n-----END AGE ENCRYPTED FILE-----\n`;
    },
    async decrypt(capsule) {
      const text = atob(capsule.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, ''));
      const m = /-> tlock (\d+) [0-9a-f]{64}\n([A-Za-z0-9_-]+)\n/.exec(text)!;
      const round = Number(m[1]);
      if (current < round) throw new TooEarlyError(round);
      return unb64u(m[2]!);
    },
  };
  return tl;
}
