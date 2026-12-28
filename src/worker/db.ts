/**
 * Transactional SQLite + ObjectBucket layer for Takos Drop.
 * Supports BOTH Takoform Edge 1.0.0 bindings and Cloudflare D1/R2.
 *
 * Implements:
 * - Atomic claim & completion lifecycle for burn-after-read / download-limited drops (P1-1):
 *   active claims (`claimed_until`) prevent concurrent readers or sweepers from deleting an
 *   in-flight read, and transient bucket read errors release the claim cleanly.
 * - Durable `pending_object_deletes` reconciliation queue (P1-2):
 *   SQLite rows are never removed without recording pending bucket deletion, and queue entries
 *   are removed ONLY after confirmed `bucket.delete(r2_key)` success — zero orphaned blobs.
 */

import {
  MAX_CIPHERTEXT_BYTES,
  MAX_PLAINTEXT_BYTES,
  TTL_SECONDS,
  normalizeKind,
  normalizeTtl,
  type DropKind,
  type DropTtl,
} from "../shared/crypto";
import { timingSafeEqual } from "@takos-inc/edge-kit/auth";
import { createEdgeBucketClient, type AnyBucketBinding } from "@takos-inc/edge-kit/bucket";
import {
  createEdgeSqliteClient,
  type AnySqliteBinding,
  type EdgeSqlValue,
  type SqlStatement,
} from "@takos-inc/edge-kit/sqlite";
import { randomToken, sha256Hex } from "./security";

const CLAIM_LEASE_MS = 30_000;

export interface DropMetadata {
  id: string;
  kind: DropKind;
  encrypted: boolean;
  cipher: string;
  language: string;
  filename: string;
  content_type: string;
  byte_size: number;
  burn_after_read: boolean;
  max_downloads: number | null;
  downloads: number;
  remaining_downloads: number | null;
  created_at: string;
  expires_at: string;
}

interface RawDropRow {
  id: string;
  r2_key: string;
  kind: string;
  encrypted: number;
  cipher: string;
  language: string;
  filename: string;
  content_type: string;
  byte_size: number;
  burn_after_read: number;
  max_downloads: number | null;
  downloads: number;
  claimed_until: string | null;
  delete_token_hash?: string;
  created_at: string;
  expires_at: string;
}

function rowToMetadata(row: RawDropRow): DropMetadata {
  const maxDownloads = row.max_downloads === null ? null : Number(row.max_downloads);
  const downloads = Number(row.downloads);
  return {
    id: row.id,
    kind: normalizeKind(row.kind),
    encrypted: Number(row.encrypted) === 1,
    cipher: row.cipher,
    language: row.language,
    filename: row.filename,
    content_type: row.content_type,
    byte_size: Number(row.byte_size),
    burn_after_read: Number(row.burn_after_read) === 1,
    max_downloads: maxDownloads,
    downloads,
    remaining_downloads: maxDownloads === null ? null : Math.max(0, maxDownloads - downloads),
    created_at: row.created_at,
    expires_at: row.expires_at,
  };
}

export function validateDropId(raw: string): string | null {
  const trimmed = raw.trim();
  if (!/^[A-Za-z0-9_-]{12,64}$/u.test(trimmed)) return null;
  return trimmed;
}

export function clampLimit(raw: unknown, fallback = 50, max = 90): number {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw) : NaN;
  if (!Number.isFinite(n)) return fallback;
  return Math.max(1, Math.min(max, Math.floor(n)));
}

export function clampOffset(raw: unknown): number {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw) : NaN;
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.min(100_000, Math.floor(n));
}

function truncateUtf16(value: string, maxUnits: number): string {
  if (value.length <= maxUnits) return value;
  const sliced = value.slice(0, maxUnits);
  const last = sliced.charCodeAt(sliced.length - 1);
  return last >= 0xd800 && last <= 0xdbff ? sliced.slice(0, -1) : sliced;
}

function sanitizeLabel(raw: string | undefined, maxLen: number): string {
  if (!raw) return "";
  return truncateUtf16(raw.replace(/[\u0000-\u001f\u007f/\\]/gu, "").trim(), maxLen);
}

/**
 * Dedicated MIME type validator preserving `type/subtype` and optional `; charset=...`.
 */
export function sanitizeMimeType(raw: string | undefined, fallback: string): string {
  if (!raw) return fallback;
  const trimmed = raw.replace(/[\u0000-\u001f\u007f]/gu, "").trim().slice(0, 120);
  if (/^[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]{0,63}\/[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]{0,63}(?:\s*;\s*charset=[a-zA-Z0-9_-]{1,32})?$/u.test(trimmed)) {
    return trimmed;
  }
  return fallback;
}

/**
 * Drains durable pending object deletions; only removes queue entries after confirmed bucket deletion.
 */
async function drainPendingDeletes(
  dbBinding: AnySqliteBinding,
  bucketBinding: AnyBucketBinding,
  limit = 25,
): Promise<number> {
  const db = createEdgeSqliteClient(dbBinding);
  const bucket = createEdgeBucketClient(bucketBinding);
  const rows = await db.query<{ r2_key: string }>(
    "SELECT r2_key FROM pending_object_deletes ORDER BY created_at ASC LIMIT ?",
    [Math.max(1, Math.min(50, limit))],
  );
  if (rows.length === 0) return 0;

  const confirmed: string[] = [];
  for (const row of rows) {
    try {
      await bucket.delete(row.r2_key);
      confirmed.push(row.r2_key);
    } catch {
      // Leave in pending_object_deletes for automatic retry on next sweep!
    }
  }
  if (confirmed.length > 0) {
    const placeholders = confirmed.map(() => "?").join(", ");
    await db.execute(
      `DELETE FROM pending_object_deletes WHERE r2_key IN (${placeholders})`,
      confirmed,
    );
  }
  return confirmed.length;
}

/**
 * Lazily sweeps expired or exhausted drops (skipping active in-flight claims!),
 * atomically enqueues their keys in `pending_object_deletes`, and drains bucket deletes.
 * Uses bounded batched SQL statements (<= 4 queries per sweep).
 */
export async function sweepExpiredDrops(
  dbBinding: AnySqliteBinding,
  bucketBinding: AnyBucketBinding,
  nowIso = new Date().toISOString(),
  limit = 50,
): Promise<number> {
  const db = createEdgeSqliteClient(dbBinding);
  const safeLimit = Math.max(1, Math.min(50, limit));

  const expired = await db.query<{ id: string; r2_key: string }>(
    `SELECT id, r2_key
     FROM drops
     WHERE (expires_at <= ? OR (max_downloads IS NOT NULL AND downloads >= max_downloads))
       AND (claimed_until IS NULL OR claimed_until <= ?)
     ORDER BY expires_at ASC
     LIMIT ?`,
    [nowIso, nowIso, safeLimit],
  );

  if (expired.length > 0) {
    const insertPlaceholders = expired.map(() => "(?, ?)").join(", ");
    const insertParams: EdgeSqlValue[] = [];
    for (const r of expired) insertParams.push(r.r2_key, nowIso);

    const idPlaceholders = expired.map(() => "?").join(", ");
    const idParams: EdgeSqlValue[] = expired.map((r) => r.id);

    await db.transaction([
      {
        sql: `INSERT OR IGNORE INTO pending_object_deletes (r2_key, created_at) VALUES ${insertPlaceholders}`,
        params: insertParams,
      },
      {
        sql: `DELETE FROM drops WHERE id IN (${idPlaceholders})`,
        params: idParams,
      },
    ]);
  }

  await drainPendingDeletes(dbBinding, bucketBinding, safeLimit);
  return expired.length;
}

export interface CreateDropInput {
  bytes: Uint8Array;
  kind?: DropKind;
  encrypted?: boolean;
  ttl?: DropTtl;
  burn_after_read?: boolean;
  max_downloads?: number | null;
  language?: string;
  filename?: string;
  content_type?: string;
  nowMs?: number;
}

export async function createDrop(
  dbBinding: AnySqliteBinding,
  bucketBinding: AnyBucketBinding,
  input: CreateDropInput,
): Promise<{ drop: DropMetadata; delete_token: string }> {
  const db = createEdgeSqliteClient(dbBinding);
  const bucket = createEdgeBucketClient(bucketBinding);

  const encrypted = input.encrypted !== false;
  const maxAllowed = encrypted ? MAX_CIPHERTEXT_BYTES : MAX_PLAINTEXT_BYTES;
  if (input.bytes.byteLength === 0) {
    throw new Error("Drop payload must not be empty");
  }
  if (input.bytes.byteLength > maxAllowed) {
    throw new Error("Drop payload exceeds 10 MiB limit");
  }

  const kind = normalizeKind(input.kind);
  const ttl = normalizeTtl(input.ttl);
  const burnAfterRead = Boolean(input.burn_after_read);
  let maxDownloads: number | null = null;
  if (burnAfterRead) {
    maxDownloads = 1;
  } else if (
    typeof input.max_downloads === "number" &&
    Number.isFinite(input.max_downloads) &&
    input.max_downloads >= 1
  ) {
    maxDownloads = Math.min(1000, Math.floor(input.max_downloads));
  }

  const nowMs = input.nowMs ?? Date.now();
  const createdAt = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + TTL_SECONDS[ttl] * 1000).toISOString();

  await sweepExpiredDrops(dbBinding, bucketBinding, createdAt, 20);

  const id = randomToken(18);
  const r2Key = `drops/${id}`;
  const deleteToken = randomToken(24);
  const deleteTokenHash = await sha256Hex(deleteToken);

  const cipher = encrypted ? "AES-256-GCM" : "none";
  const language = sanitizeLabel(input.language, 32).toLowerCase();
  const filename = encrypted ? "" : sanitizeLabel(input.filename, 180);
  const defaultMime = kind === "text" ? "text/plain; charset=utf-8" : "application/octet-stream";
  const contentType = encrypted
    ? "application/octet-stream"
    : sanitizeMimeType(input.content_type, defaultMime);

  await bucket.put(r2Key, input.bytes, { contentType: "application/octet-stream" });

  try {
    await db.execute(
      `INSERT INTO drops (
         id, r2_key, kind, encrypted, cipher, language, filename, content_type,
         byte_size, burn_after_read, max_downloads, downloads, claimed_until, delete_token_hash,
         created_at, expires_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, ?)`,
      [
        id,
        r2Key,
        kind,
        encrypted ? 1 : 0,
        cipher,
        language,
        filename,
        contentType,
        input.bytes.byteLength,
        burnAfterRead ? 1 : 0,
        maxDownloads,
        deleteTokenHash,
        createdAt,
        expiresAt,
      ],
    );
  } catch (err) {
    try {
      await bucket.delete(r2Key);
    } catch {
      await db
        .execute("INSERT OR IGNORE INTO pending_object_deletes (r2_key, created_at) VALUES (?, ?)", [
          r2Key,
          createdAt,
        ])
        .catch(() => {});
    }
    throw err;
  }

  return {
    drop: {
      id,
      kind,
      encrypted,
      cipher,
      language,
      filename,
      content_type: contentType,
      byte_size: input.bytes.byteLength,
      burn_after_read: burnAfterRead,
      max_downloads: maxDownloads,
      downloads: 0,
      remaining_downloads: maxDownloads,
      created_at: createdAt,
      expires_at: expiresAt,
    },
    delete_token: deleteToken,
  };
}

export async function getDropMetadata(
  dbBinding: AnySqliteBinding,
  bucketBinding: AnyBucketBinding,
  id: string,
  nowIso = new Date().toISOString(),
): Promise<{ status: "ok"; drop: DropMetadata } | { status: "expired" } | { status: "not_found" }> {
  const validId = validateDropId(id);
  if (!validId) return { status: "not_found" };
  const db = createEdgeSqliteClient(dbBinding);

  const row = await db.queryFirst<RawDropRow>(
    `SELECT id, r2_key, kind, encrypted, cipher, language, filename, content_type,
            byte_size, burn_after_read, max_downloads, downloads, claimed_until, created_at, expires_at
     FROM drops
     WHERE id = ?
     LIMIT 1`,
    [validId],
  );

  if (!row) return { status: "not_found" };

  const isExpired = row.expires_at <= nowIso;
  const isExhausted =
    row.max_downloads !== null && Number(row.downloads) >= Number(row.max_downloads);
  const isActivelyClaimed = row.claimed_until !== null && row.claimed_until > nowIso;

  if (isExpired || isExhausted) {
    // Do NOT delete the R2 object if another reader currently holds an active download claim!
    if (!isActivelyClaimed) {
      await db.transaction([
        {
          sql: "INSERT OR IGNORE INTO pending_object_deletes (r2_key, created_at) VALUES (?, ?)",
          params: [row.r2_key, nowIso],
        },
        {
          sql: "DELETE FROM drops WHERE id = ? AND (claimed_until IS NULL OR claimed_until <= ?)",
          params: [row.id, nowIso],
        },
      ]);
      await drainPendingDeletes(dbBinding, bucketBinding, 10);
    }
    return { status: "expired" };
  }

  return { status: "ok", drop: rowToMetadata(row) };
}

export type ConsumeDropResult =
  | { status: "ok"; drop: DropMetadata; bytes: ArrayBuffer; burned: boolean }
  | { status: "unauthorized" }
  | { status: "method_not_allowed" }
  | { status: "expired" }
  | { status: "not_found" };

/**
 * Atomically claims & delivers a drop payload with safe burn-after-read lifecycle:
 * - Enforces auth on unencrypted agent drops BEFORE touching download counters.
 * - Rejects GET requests on download-limited / burn-after-read drops (require POST per RFC 9110).
 * - Protects the winning reader's object retrieval via `claimed_until` lease.
 * - Releases the claim on transient object-read error before delivery.
 * - Durably queues object deletion in `pending_object_deletes` before deleting the `drops` row.
 */
export async function consumeDropPayload(
  dbBinding: AnySqliteBinding,
  bucketBinding: AnyBucketBinding,
  id: string,
  options: { isAuthenticated: boolean; method: string; nowMs?: number },
): Promise<ConsumeDropResult> {
  const validId = validateDropId(id);
  if (!validId) return { status: "not_found" };

  const db = createEdgeSqliteClient(dbBinding);
  const bucket = createEdgeBucketClient(bucketBinding);
  const nowMs = options.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const claimUntilIso = new Date(nowMs + CLAIM_LEASE_MS).toISOString();

  // Pre-check auth (for plaintext drops) and safe-method requirement (for limited drops) BEFORE claiming
  const peek = await db.queryFirst<{
    id: string;
    encrypted: number;
    max_downloads: number | null;
    burn_after_read: number;
  }>(
    "SELECT id, encrypted, max_downloads, burn_after_read FROM drops WHERE id = ? LIMIT 1",
    [validId],
  );
  if (!peek) return { status: "not_found" };
  if (Number(peek.encrypted) !== 1 && !options.isAuthenticated) {
    return { status: "unauthorized" };
  }
  const isLimited = peek.max_downloads !== null || Number(peek.burn_after_read) === 1;
  if (isLimited && options.method !== "POST") {
    return { status: "method_not_allowed" };
  }

  // Single atomic conditional claim via execute() (commits on Edge SQLite 1.0.0)
  const updateRes = await db.execute<RawDropRow>(
    `UPDATE drops
     SET downloads = downloads + 1,
         claimed_until = CASE
           WHEN max_downloads IS NOT NULL AND downloads + 1 >= max_downloads THEN ?
           ELSE claimed_until
         END
     WHERE id = ?
       AND expires_at > ?
       AND (max_downloads IS NULL OR downloads < max_downloads)
     RETURNING id, r2_key, kind, encrypted, cipher, language, filename, content_type,
               byte_size, burn_after_read, max_downloads, downloads, claimed_until, created_at, expires_at`,
    [claimUntilIso, validId, nowIso],
  );

  const row = updateRes.rows[0];
  if (!row) {
    // Only sweep if not actively claimed by a concurrent winning reader!
    const stale = await db.queryFirst<{
      id: string;
      r2_key: string;
      claimed_until: string | null;
    }>("SELECT id, r2_key, claimed_until FROM drops WHERE id = ? LIMIT 1", [validId]);
    if (stale) {
      if (!stale.claimed_until || stale.claimed_until <= nowIso) {
        await db.transaction([
          {
            sql: "INSERT OR IGNORE INTO pending_object_deletes (r2_key, created_at) VALUES (?, ?)",
            params: [stale.r2_key, nowIso],
          },
          {
            sql: "DELETE FROM drops WHERE id = ? AND (claimed_until IS NULL OR claimed_until <= ?)",
            params: [stale.id, nowIso],
          },
        ]);
        await drainPendingDeletes(dbBinding, bucketBinding, 10);
      }
      return { status: "expired" };
    }
    return { status: "not_found" };
  }

  let bytes: ArrayBuffer | null;
  try {
    const obj = await bucket.get(row.r2_key);
    bytes = obj ? await obj.arrayBuffer() : null;
  } catch (err) {
    // Transient bucket retrieval failure: roll back our claim so recipient can retry cleanly
    await db
      .execute(
        `UPDATE drops
         SET downloads = CASE WHEN downloads > 0 THEN downloads - 1 ELSE 0 END,
             claimed_until = NULL
         WHERE id = ?`,
        [row.id],
      )
      .catch(() => {});
    throw err;
  }

  if (!bytes) {
    await db.execute("DELETE FROM drops WHERE id = ?", [row.id]);
    return { status: "expired" };
  }

  const burned = row.max_downloads !== null && Number(row.downloads) >= Number(row.max_downloads);
  if (burned) {
    await db.transaction([
      {
        sql: "INSERT OR IGNORE INTO pending_object_deletes (r2_key, created_at) VALUES (?, ?)",
        params: [row.r2_key, nowIso],
      },
      { sql: "DELETE FROM drops WHERE id = ?", params: [row.id] },
    ]);
    await drainPendingDeletes(dbBinding, bucketBinding, 10);
  }

  return {
    status: "ok",
    drop: rowToMetadata(row),
    bytes,
    burned,
  };
}

export async function listDrops(
  dbBinding: AnySqliteBinding,
  bucketBinding: AnyBucketBinding,
  options: { limit?: number; offset?: number; nowIso?: string } = {},
): Promise<{ drops: DropMetadata[]; total: number; limit: number; offset: number }> {
  const nowIso = options.nowIso ?? new Date().toISOString();
  await sweepExpiredDrops(dbBinding, bucketBinding, nowIso, 50);

  const db = createEdgeSqliteClient(dbBinding);
  const limit = clampLimit(options.limit, 50, 90);
  const offset = clampOffset(options.offset);

  const countRow = await db.queryFirst<{ cnt: number }>(
    `SELECT COUNT(*) AS cnt
     FROM drops
     WHERE expires_at > ? AND (max_downloads IS NULL OR downloads < max_downloads)`,
    [nowIso],
  );

  const rows = await db.query<RawDropRow>(
    `SELECT id, r2_key, kind, encrypted, cipher, language, filename, content_type,
            byte_size, burn_after_read, max_downloads, downloads, claimed_until, created_at, expires_at
     FROM drops
     WHERE expires_at > ? AND (max_downloads IS NULL OR downloads < max_downloads)
     ORDER BY created_at DESC
     LIMIT ? OFFSET ?`,
    [nowIso, limit, offset],
  );

  return {
    drops: rows.map(rowToMetadata),
    total: Number(countRow?.cnt ?? 0),
    limit,
    offset,
  };
}

export async function deleteDrop(
  dbBinding: AnySqliteBinding,
  bucketBinding: AnyBucketBinding,
  id: string,
  options: { isAuthenticated: boolean; deleteToken?: string | null },
): Promise<{ status: "deleted"; id: string } | { status: "unauthorized" } | { status: "not_found" }> {
  const validId = validateDropId(id);
  if (!validId) return { status: "not_found" };
  const db = createEdgeSqliteClient(dbBinding);

  const row = await db.queryFirst<{ id: string; r2_key: string; delete_token_hash: string }>(
    "SELECT id, r2_key, delete_token_hash FROM drops WHERE id = ? LIMIT 1",
    [validId],
  );

  if (!row) return { status: "not_found" };

  if (!options.isAuthenticated) {
    const provided = options.deleteToken?.trim() ?? "";
    if (!provided) return { status: "unauthorized" };
    const providedHash = await sha256Hex(provided);
    if (!(await timingSafeEqual(providedHash, row.delete_token_hash))) {
      return { status: "unauthorized" };
    }
  }

  const nowIso = new Date().toISOString();
  const stmts: SqlStatement[] = [
    {
      sql: "INSERT OR IGNORE INTO pending_object_deletes (r2_key, created_at) VALUES (?, ?)",
      params: [row.r2_key, nowIso],
    },
    { sql: "DELETE FROM drops WHERE id = ?", params: [row.id] },
  ];
  await db.transaction(stmts);
  await drainPendingDeletes(dbBinding, bucketBinding, 10);

  return { status: "deleted", id: row.id };
}
