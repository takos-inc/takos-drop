import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { decryptDropPayload, encryptDropPayload, toBase64 } from "../src/shared/crypto";
import { createDrop, sanitizeMimeType, sweepExpiredDrops } from "../src/worker/db";
import { handleFetch } from "../src/worker/index";
import type { DropEnv } from "../src/worker/types";
import { createTestD1Database } from "./d1-adapter";
import { createTestEdgeObjectBucket } from "./edge-bucket-adapter";
import { createTestEdgeSQLiteDatabase } from "./edge-sqlite-adapter";
import { createTestR2Bucket } from "./r2-adapter";

const root = resolve(import.meta.dir, "..");
const schemaSql = readFileSync(join(root, "migrations", "0001_init.sql"), "utf8");

let cleanups: (() => void)[] = [];

afterEach(() => {
  for (const fn of cleanups) fn();
  cleanups = [];
});

function createEnv(
  overrides: Partial<DropEnv> = {},
  runtime: "edge-v1" | "d1-r2" = "edge-v1",
) {
  if (runtime === "edge-v1") {
    const { db, close } = createTestEdgeSQLiteDatabase(schemaSql);
    const { bucket, store, hooks } = createTestEdgeObjectBucket();
    cleanups.push(close);
    return {
      env: {
        DB: db,
        BUCKET: bucket,
        ALLOW_UNAUTHENTICATED_ACCESS: "1",
        MCP_AUTH_TOKEN: "drop-mcp-secret-token-246813579",
        ...overrides,
      } satisfies DropEnv,
      hasObject: (k: string) => store.has(k),
      getBytes: (k: string) => store.get(k)?.bytes,
      hooks,
    };
  }
  const { db, close } = createTestD1Database(schemaSql);
  const { bucket, store } = createTestR2Bucket();
  cleanups.push(close);
  return {
    env: {
      DB: db,
      BUCKET: bucket,
      ALLOW_UNAUTHENTICATED_ACCESS: "1",
      MCP_AUTH_TOKEN: "drop-mcp-secret-token-246813579",
      ...overrides,
    } satisfies DropEnv,
    hasObject: (k: string) => store.has(k),
    getBytes: (k: string) => store.get(k),
    hooks: null,
  };
}

async function req(env: DropEnv, path: string, init?: RequestInit): Promise<Response> {
  return handleFetch(new Request(`https://drop.example.com${path}`, init), env);
}

describe("Zero-Knowledge WebCrypto AES-256-GCM & MIME Validation", () => {
  test("encrypts & decrypts text and binary file drops and rejects tampered ciphertext", async () => {
    const secretText = "TOP_SECRET_API_KEY=sk-live-0123456789";
    const { keyBase64Url, ciphertext } = await encryptDropPayload(
      new TextEncoder().encode(secretText),
      { kind: "text", language: "bash" },
    );

    expect(new TextDecoder().decode(ciphertext)).not.toContain("TOP_SECRET_API_KEY");
    expect(keyBase64Url.length).toBe(43);

    const decrypted = await decryptDropPayload(ciphertext, keyBase64Url);
    expect(decrypted.meta).toEqual({ kind: "text", language: "bash" });
    expect(decrypted.text).toBe(secretText);

    const tampered = ciphertext.slice();
    tampered[tampered.byteLength - 1]! ^= 0x01;
    await expect(decryptDropPayload(tampered, keyBase64Url)).rejects.toThrow();

    const binary = crypto.getRandomValues(new Uint8Array(4096));
    const fileEnc = await encryptDropPayload(binary, {
      kind: "file",
      filename: "diagram.png",
      mimeType: "image/png",
    });
    const fileDec = await decryptDropPayload(fileEnc.ciphertext, fileEnc.keyBase64Url);
    expect(fileDec.meta.filename).toBe("diagram.png");
    expect(fileDec.bytes).toEqual(binary);
  });

  test("preserves valid MIME types including slashes and rejects header injection (P2)", () => {
    expect(sanitizeMimeType("image/png", "application/octet-stream")).toBe("image/png");
    expect(sanitizeMimeType("text/plain; charset=utf-8", "application/octet-stream")).toBe(
      "text/plain; charset=utf-8",
    );
    expect(sanitizeMimeType("text/plain\r\nX-Evil: 1", "application/octet-stream")).toBe(
      "application/octet-stream",
    );
  });
});

for (const runtime of ["edge-v1", "d1-r2"] as const) {
  describe(`Zero-Knowledge Upload, Claim Lifecycle & Durable Cleanup (${runtime})`, () => {
    test("enforces POST on burn-after-read (P1-11), handles concurrent delayed reads safely (P1-1), and deletes from bucket + SQLite", async () => {
      const { env, hasObject, getBytes, hooks } = createEnv({}, runtime);
      const secret = "one-time-launch-code-9999";
      const { keyBase64Url, ciphertext } = await encryptDropPayload(
        new TextEncoder().encode(secret),
        { kind: "text", language: "plain" },
      );

      // Upload opaque ciphertext
      const createRes = await req(env, "/api/drops", {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Drop-Kind": "text",
          "X-Drop-TTL": "1h",
          "X-Drop-Burn": "1",
          "X-Drop-Encrypted": "1",
        },
        body: ciphertext as unknown as BodyInit,
      });
      expect(createRes.status).toBe(201);
      const created = (await createRes.json()) as {
        drop: { id: string; encrypted: boolean; burn_after_read: boolean; max_downloads: number };
        delete_token: string;
      };

      // /d/:id serves SPA shell with strict CSP; /api/drops/missing returns JSON 404
      const uiRes = await req(env, `/d/${created.drop.id}`);
      expect(uiRes.status).toBe(200);
      expect(uiRes.headers.get("Content-Type")).toContain("text/html");
      expect(uiRes.headers.get("Content-Security-Policy")).toContain("default-src 'self'");

      const missingRes = await req(env, "/api/drops/missing-drop-id-000");
      expect(missingRes.status).toBe(404);
      expect(missingRes.headers.get("Content-Type")).toContain("application/json");

      // Stored object does NOT contain plaintext
      const storedBlob = getBytes(`drops/${created.drop.id}`)!;
      expect(new TextDecoder().decode(storedBlob)).not.toContain("one-time-launch-code");

      // GET on burn-after-read drop MUST return 405 Method Not Allowed (P1-11) and NOT burn it!
      const getRejected = await req(env, `/api/drops/${created.drop.id}/payload`, {
        method: "GET",
      });
      expect(getRejected.status).toBe(405);
      expect(getRejected.headers.get("Allow")).toBe("POST");

      // Introduce artificial retrieval delay on Edge ObjectBucket to prove concurrent reader does NOT delete winning reader's object (P1-1)!
      if (hooks) hooks.getDelayMs = 25;

      const [p1, p2] = await Promise.all([
        req(env, `/api/drops/${created.drop.id}/payload`, { method: "POST" }),
        req(env, `/api/drops/${created.drop.id}/payload`, { method: "POST" }),
      ]);
      if (hooks) hooks.getDelayMs = 0;

      const statuses = [p1.status, p2.status].sort((a, b) => a - b);
      expect(statuses[0]).toBe(200);
      expect([404, 410]).toContain(statuses[1]!);

      const winner = p1.status === 200 ? p1 : p2;
      expect(winner.headers.get("X-Drop-Burned")).toBe("1");
      const decrypted = await decryptDropPayload(
        new Uint8Array(await winner.arrayBuffer()),
        keyBase64Url,
      );
      expect(decrypted.text).toBe(secret);

      // After burn completion, object and row are gone
      expect(hasObject(`drops/${created.drop.id}`)).toBe(false);
    });
  });
}

describe("Durable Deletion Recovery, Transient Read Recovery & Lazy Sweep (edge-v1)", () => {
  test("recovers from transient bucket read failure (P1-1) and failed bucket deletion via pending_object_deletes (P1-2)", async () => {
    const { env, hasObject, hooks } = createEnv({}, "edge-v1");
    const { drop } = await createDrop(env.DB, env.BUCKET, {
      bytes: new Uint8Array([10, 20, 30, 40]),
      encrypted: true,
      ttl: "1h",
      burn_after_read: true,
    });

    // Simulate transient bucket GET error -> claim MUST roll back so retry succeeds!
    hooks!.failNextGet = true;
    await expect(
      req(env, `/api/drops/${drop.id}/payload`, { method: "POST" }),
    ).rejects.toThrow();

    // Retry succeeds AND simulate transient bucket DELETE failure -> object queued in pending_object_deletes!
    hooks!.failNextDelete = true;
    const retryRes = await req(env, `/api/drops/${drop.id}/payload`, { method: "POST" });
    expect(retryRes.status).toBe(200);
    // Bucket delete failed transiently so blob still exists right now, queued durably in SQLite
    expect(hasObject(`drops/${drop.id}`)).toBe(true);

    // Subsequent sweep retries pending_object_deletes and cleanly deletes the blob (zero orphan)!
    await sweepExpiredDrops(env.DB, env.BUCKET);
    expect(hasObject(`drops/${drop.id}`)).toBe(false);
  });

  test("plaintext agent drops require auth and preserve MIME types", async () => {
    const { env, hasObject } = createEnv(
      {
        ALLOW_UNAUTHENTICATED_ACCESS: undefined,
        APP_ACCESS_TOKEN: "drop-admin-secret",
      },
      "edge-v1",
    );

    const agentCreate = await req(env, "/api/drops", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer drop-admin-secret",
      },
      body: JSON.stringify({
        content: "agent-generated report",
        encrypted: false,
        kind: "file",
        filename: "report.csv",
        content_type: "text/csv; charset=utf-8",
        ttl: "1h",
        burn_after_read: true,
      }),
    });
    expect(agentCreate.status).toBe(201);
    const { drop, delete_token } = (await agentCreate.json()) as {
      drop: { id: string; content_type: string };
      delete_token: string;
    };
    expect(drop.content_type).toBe("text/csv; charset=utf-8");

    // Unauthenticated read MUST return 401 and NOT burn it
    expect((await req(env, `/api/drops/${drop.id}`)).status).toBe(401);
    expect((await req(env, `/api/drops/${drop.id}/payload`, { method: "POST" })).status).toBe(401);

    // Valid delete token succeeds
    expect(
      (
        await req(env, `/api/drops/${drop.id}`, {
          method: "DELETE",
          headers: { "X-Delete-Token": delete_token },
        })
      ).status,
    ).toBe(200);
    expect(hasObject(`drops/${drop.id}`)).toBe(false);
  });
});

describe("MCP /mcp Streamable-HTTP (2025-11-25) & All 4 Tools", () => {
  test("enforces Bearer auth, schema validation, and executes create_drop, get_drop_metadata, list_drops, delete_drop", async () => {
    const { env } = createEnv({}, "edge-v1");

    expect(
      (
        await req(env, "/mcp", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
        })
      ).status,
    ).toBe(401);

    const mcp = (body: unknown) =>
      req(env, "/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${env.MCP_AUTH_TOKEN}`,
          "MCP-Protocol-Version": "2025-11-25",
        },
        body: JSON.stringify(body),
      });

    // Missing required payload rejected with -32602
    const badArgs = (await (
      await mcp({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "create_drop", arguments: { ttl: "1h" } },
      })
    ).json()) as { error: { code: number } };
    expect(badArgs.error.code).toBe(-32602);

    const toolsRes = (await (await mcp({ jsonrpc: "2.0", id: 2, method: "tools/list" })).json()) as {
      result: { tools: { name: string }[] };
    };
    expect(toolsRes.result.tools.map((t) => t.name).sort()).toEqual([
      "create_drop",
      "delete_drop",
      "get_drop_metadata",
      "list_drops",
    ]);

    const { ciphertext } = await encryptDropPayload(new TextEncoder().encode("cipher-test"), {
      kind: "text",
    });
    const encCreate = (await (
      await mcp({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "create_drop",
          arguments: {
            payload: toBase64(ciphertext),
            encrypted: true,
            ttl: "24h",
            burn_after_read: true,
          },
        },
      })
    ).json()) as {
      result: { structuredContent: { drop: { id: string; encrypted: boolean }; security_note: string } };
    };
    expect(encCreate.result.structuredContent.drop.encrypted).toBe(true);
    expect(encCreate.result.structuredContent.security_note).toContain("#k=");

    const plainCreate = (await (
      await mcp({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "create_drop",
          arguments: {
            payload: "build log summary",
            encrypted: false,
            ttl: "1h",
            language: "plain",
          },
        },
      })
    ).json()) as {
      result: { structuredContent: { drop: { id: string; encrypted: boolean } } };
    };
    expect(plainCreate.result.structuredContent.drop.encrypted).toBe(false);

    const metaRes = (await (
      await mcp({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "get_drop_metadata",
          arguments: { id: encCreate.result.structuredContent.drop.id },
        },
      })
    ).json()) as { result: { structuredContent: { drop: { burn_after_read: boolean } } } };
    expect(metaRes.result.structuredContent.drop.burn_after_read).toBe(true);

    const listRes = (await (
      await mcp({
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "list_drops", arguments: {} },
      })
    ).json()) as { result: { structuredContent: { drops: unknown[] } } };
    expect(listRes.result.structuredContent.drops).toHaveLength(2);

    const delRes = (await (
      await mcp({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: {
          name: "delete_drop",
          arguments: { id: plainCreate.result.structuredContent.drop.id },
        },
      })
    ).json()) as { result: { structuredContent: { deleted: boolean } } };
    expect(delRes.result.structuredContent.deleted).toBe(true);
  });
});
