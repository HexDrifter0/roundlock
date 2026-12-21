export interface Env {
  DB: D1Database;
  BLOBS: KVNamespace;
  /** Random secret that salts the hashed IPs used for rate limiting. */
  RATE_SALT?: string;
}

export const LIMITS = {
  maxBlob: 20 * 1024 * 1024,
  /** Longest lock: 400 days. Longer locks are possible offline (download the .rlk file). */
  maxLockSeconds: 400 * 86400,
  /** How long a capsule stays downloadable after it unlocks. */
  keepAfterUnlock: 30 * 86400,
  uploadsPerHour: 20,
  titleMax: 120,
};
