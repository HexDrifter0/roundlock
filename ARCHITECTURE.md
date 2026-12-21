# Architecture

## Purpose

Roundlock seals data to a future time using drand timelock encryption. The browser does all the cryptography. The backend is a dumb, size-limited store for ciphertext with a public hash.

## Repo map

| Path | What it is |
|---|---|
| `src/format.ts` | `.rlk` container: encode/decode, strict header validation, round↔time math, base64url, SHA-256. Shared by browser and server. |
| `src/crypto.ts` | `seal()` / `open()`: key generation, HKDF/PBKDF2, AES-256-GCM, padding, payload packing, file-name sanitising. Takes a `Timelock` interface so tests can mock drand. |
| `src/timelock.ts` | Real `Timelock` on drand quicknet via tlock-js, with pinned chain hash + public key, four relays, and `verifiedBeacon()` (BLS check). |
| `src/main.ts` | UI and client-side router: seal page, capsule page `/c/:id`, open-a-file `/open`, threat model `/how`. |
| `src/dom.ts` | Small DOM helpers. Text is always inserted as text nodes, never HTML. |
| `src/style.css` | Styles, mobile layout, reduced-motion. |
| `server/core.ts` | API logic: create, meta, blob, delete, rate limit, cleanup. Plain functions taking `Env`, so they're testable outside Workers. |
| `server/env.ts` | Bindings (`DB`, `BLOBS`, `RATE_SALT`) and limits. |
| `functions/api/**` | Cloudflare Pages Functions routes that call `server/core.ts`. |
| `schema.sql` | D1 tables: `capsules`, `rate`. |
| `public/_headers` | CSP and security headers. |
| `test/` | Vitest: crypto + tamper tests, API tests on real SQL (node:sqlite as D1), live drand test. |

## Data flow

**Seal (link mode)**

1. Browser makes `timeKey`, `linkKey` (and `passKey` if a passphrase is set).
2. `timeKey` → tlock-js → capsule for round N (needs only the pinned public key).
3. HKDF → `fileKey`; AES-GCM encrypts the padded payload with the header as AAD.
4. `POST /api/capsules` with the `.rlk` bytes. Server validates the header, checks the round is in the future and ≤ 400 days, stores bytes in KV (TTL = unlock + 30 d) and a row in D1 with the SHA-256. It returns `id` and a delete token (not for public commitments).
5. Share link: `/c/<id>#k=<linkKey>`. The fragment never reaches the server.

**Open**

1. `/c/<id>` fetches meta and blob, recomputes SHA-256, and checks it matches the stored hash and the header round.
2. Waits for round N. tlock-js fetches the beacon from a relay, drand-client verifies the BLS signature, and the capsule decrypts to `timeKey`.
3. HKDF with `linkKey`/`passKey` → AES-GCM decrypt. Any mismatch fails closed.

**File-only mode** skips steps 4–5. `/open` reads a local `.rlk`.

## Security boundaries

| Boundary | Holds | Doesn't hold |
|---|---|---|
| Browser tab | all keys, plaintext | — |
| Roundlock server (Pages Functions, D1, KV) | ciphertext, SHA-256, round, size, timestamps, public label, hashed delete token, hourly hashed IP counters | any key, plaintext, raw IPs |
| drand relays | nothing about you except that some client asked for a round | — |
| League of Entropy | the threshold signing key (the trust anchor) | — |

Server-side checks: strict header schema (no unknown fields, pinned chain, capsule round = header round), size cap, lock-length cap, public = timelock-only, per-IP hourly rate limit, constant-time delete-token check, public commitments can't be deleted, JSON errors without stack traces. CSP allows scripts only from `self` and network only to `self` + the four drand relays.

## Run / test / deploy

- `npm ci && npm run check` (typecheck, tests, build). `LIVE=1 npm test` adds the real drand round-trip.
- CI (`.github/workflows/ci.yml`): typecheck, tests with `LIVE=1`, build, `npm audit`, gitleaks. CodeQL runs separately.
- Deploy: Cloudflare Pages linked to GitHub, build `npm run build`, output `dist`, bindings `DB` (D1) and `BLOBS` (KV), secret `RATE_SALT`. Run `schema.sql` once in the D1 console.

## Risks and trade-offs

- **Trust in drand's threshold and liveness.** Inherent to the approach. See README threat model.
- **Not post-quantum.** BLS12-381 pairings.
- **Web app delivery.** A compromised deploy could ship code that leaks plaintext at seal time. Mitigation: public source, strict CSP, self-hosting.
- **Free-tier limits.** KV allows about 1,000 writes a day and 1 GB of storage on the free plan, so uploads are rate limited and sizes capped. When limits are hit, file-only mode still works.
- **Whole file in memory.** Files are encrypted in one AES-GCM pass, so the 20 MB cap also protects low-end phones. Streaming (chunked STREAM construction) would be the next step for big files.
- **Lazy cleanup.** KV deletes blobs by TTL. D1 rows are cleaned up on about 5% of writes and are hidden once expired.
