# Roundlock

Seal a message or a file so nobody can open it before a set time. Not the person you send it to, not the server, and not you.

**Live:** https://roundlock.pages.dev

Roundlock uses timelock encryption on [drand](https://drand.love) quicknet, the public randomness beacon run by the League of Entropy. Your browser encrypts to a future drand round. The key that opens it does not exist anywhere until that round is published. Then the capsule opens on its own.

All encryption runs in the browser. The server stores ciphertext and a hash, never keys.

## What it does

- **Messages and files** up to about 20 MB, padded to size buckets so the exact length doesn't leak.
- **Three ways to share**
  - *Link:* a second random key lives only after the `#` in the share link. Browsers never send that part to servers.
  - *Public commitment:* the SHA-256 and unlock time are visible right away, the content opens for everyone at the time, and it cannot be deleted early. Useful for coordinated vulnerability disclosure, predictions and sealed bids.
  - *File only:* nothing is uploaded. You download a `.rlk` file that opens at the time.
- **Optional second lock:** a passphrase (PBKDF2-SHA256, 600k iterations) that is needed even after the time comes.
- **Verified in the browser:** when a capsule opens, the drand beacon's BLS signature is checked against the pinned quicknet public key, and the ciphertext hash is recomputed and compared with what the server recorded.
- **Auto-open:** the capsule page counts down and opens by itself when the round lands.

## Prior art

This is not a new idea. The drand team's [Timevault](https://timevault.drand.love) and [timelock.dev](https://timelock.dev) already do drand timelock encryption in the browser, and the cryptography is theirs ([tlock](https://eprint.iacr.org/2023/189), [tlock-js](https://github.com/drand/tlock-js)). Roundlock is built on tlock-js and adds files, public commitments with fixed hashes, a second lock, beacon verification in the UI, and a tamper-tested container format.

## How a capsule is built

```
timeKey  = random 32 bytes   → tlock-encrypted to round N  (the "capsule", an age file)
linkKey  = random 32 bytes   (link mode only, lives in the URL #fragment)
passKey  = PBKDF2-SHA256(passphrase, salt, 600 000)   (optional)
fileKey  = HKDF-SHA256(timeKey ‖ linkKey ‖ passKey, info = "roundlock/v1|chain|round|flags")

.rlk = "RLK1" ‖ u32 header length ‖ header JSON ‖ AES-256-GCM(fileKey, padded payload, aad = header)
```

The header (round, chain, flags, salt, IV, capsule) is authenticated, and the round inside the capsule must match the header. Changing the round, swapping in an earlier capsule, or dropping the link or passphrase flag all make decryption fail. These cases have tests.

## Threat model

**You trust**

- **The League of Entropy threshold.** drand quicknet signatures are made jointly by independent organisations with threshold BLS. If enough of them colluded, they could compute a future round's signature early and open capsules ahead of time. This is the core assumption of any drand timelock.
- **drand staying alive.** If the network stopped for good, rounds that were never published could never be opened.
- **The code your browser loads.** A tampered build could leak your plaintext while you seal it. The source is public, but any web app carries this risk. For high stakes, host your own copy.
- **Your device.** Malware on it can see what you type.

**You don't need to trust**

- **The Roundlock server or its Cloudflare account.** It never holds a key. Someone who takes over the server, the database or the account still cannot open anything early. The worst they can do is delete or withhold ciphertext. Public commitments are also protected by their hash: a swapped file would not match.
- **drand relays.** Every beacon is BLS-verified in the browser against the pinned public key, so a relay can't fake a round. It can only refuse to answer, and there are four fallbacks.

**Limits**

- **Quantum computers.** tlock relies on BLS12-381 pairings. A large quantum computer could break them and open capsules early. Don't use this for secrets that must last decades against that threat. AES-256 itself is fine.
- **Metadata.** The server sees the unlock round, the padded size, when it was uploaded, and your IP at upload time. The IP is only used, hashed with a secret salt per hour, for rate limiting, and the raw IP is never stored. Public commitments show their label and hash to everyone.
- **After the round it's not secret.** Anyone with the ciphertext and the other keys can open it. A public commitment opens for everyone, by design.
- **Retention.** Stored capsules are kept until 30 days after they open, then deleted. Locks are capped at 400 days on the server. File-only mode has no cap. Keep the `.rlk` if you need it longer.
- **Lost keys are lost.** There is no recovery for a link key or passphrase.
- **Clock and round granularity.** Rounds are every 3 seconds. Unlock time is when drand publishes the round, not your device clock.

## Stack

TypeScript, Vite, no framework. Cloudflare Pages + Pages Functions, D1 (metadata) and KV (ciphertext, with TTL). [tlock-js](https://github.com/drand/tlock-js) and [drand-client](https://github.com/drand/drand-client) (both MIT/Apache-2.0) for the timelock and beacon verification. WebCrypto for AES-GCM, HKDF, PBKDF2 and SHA-256. Free tier only.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the module map and data flow.

## Run it

```bash
npm ci
npm run dev          # frontend only
npm test             # unit + API tests (offline, mocked drand)
LIVE=1 npm test      # also seals and opens against real drand quicknet (~15 s)
npm run typecheck
npm run build
```

Deploy your own on Cloudflare Pages: create a D1 database and run `schema.sql`, create a KV namespace, bind them as `DB` and `BLOBS`, set a random `RATE_SALT` secret, build command `npm run build`, output `dist`.

## Security

Found a problem? Please open a private security advisory on this repo instead of a public issue.

## License

MIT
