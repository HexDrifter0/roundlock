// Real timelock backend: drand quicknet through tlock-js, with relay fallback.
// Every relay is checked against the pinned chain hash and public key, and every
// beacon's BLS signature is verified in the browser, so a relay cannot lie.

import { timelockDecrypt, timelockEncrypt, Buffer } from 'tlock-js';
import { HttpCachingChain, HttpChainClient, fetchBeacon, defaultChainOptions, type ChainClient } from 'drand-client';
import { QUICKNET } from './format';
import { TooEarlyError, type Timelock } from './crypto';

export const QUICKNET_PUBLIC_KEY =
  '83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a';

export const RELAYS = ['https://api.drand.sh', 'https://drand.cloudflare.com', 'https://api2.drand.sh', 'https://api3.drand.sh'];

function client(base: string): ChainClient {
  const opts = {
    ...defaultChainOptions,
    disableBeaconVerification: false,
    chainVerificationParams: { chainHash: QUICKNET.hash, publicKey: QUICKNET_PUBLIC_KEY },
  };
  return new HttpChainClient(new HttpCachingChain(`${base}/${QUICKNET.hash}`, opts), opts);
}

const clients = RELAYS.map(client);

async function withFallback<T>(fn: (c: ChainClient) => Promise<T>): Promise<T> {
  let last: unknown;
  for (const c of clients) {
    try {
      return await fn(c);
    } catch (e) {
      if (e instanceof TooEarlyError) throw e;
      last = e;
    }
  }
  throw last instanceof Error ? last : new Error('drand_unreachable');
}

function isTooEarly(e: unknown): boolean {
  return e instanceof Error && /too early/i.test(e.message);
}

export const drandTimelock: Timelock = {
  async encrypt(round, secret) {
    // Encryption needs only the chain info (public key), which is pinned and verified.
    return withFallback((c) => timelockEncrypt(round, Buffer.from(secret), c));
  },
  async decrypt(capsule) {
    return withFallback(async (c) => {
      try {
        return new Uint8Array(await timelockDecrypt(capsule, c));
      } catch (e) {
        if (isTooEarly(e)) {
          const m = /round (\d+)/.exec((e as Error).message);
          throw new TooEarlyError(m ? Number(m[1]) : 0);
        }
        throw e;
      }
    });
  },
};

export interface VerifiedBeacon {
  round: number;
  signature: string;
  randomness: string;
  relay: string;
}

// Fetch a beacon and verify its BLS signature against the pinned quicknet key.
export async function verifiedBeacon(round: number): Promise<VerifiedBeacon> {
  let last: unknown;
  for (let i = 0; i < clients.length; i++) {
    try {
      const b = await fetchBeacon(clients[i]!, round);
      return { round: b.round, signature: b.signature, randomness: b.randomness, relay: RELAYS[i]! };
    } catch (e) {
      last = e;
    }
  }
  throw last instanceof Error ? last : new Error('drand_unreachable');
}
