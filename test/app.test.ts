import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { createInterfaceTokenCache } from "@takos-inc/edge-kit/auth";
import {
  createMockD1Database,
  createMockEdgeBucket,
  createMockEdgeSqlite,
  createMockInterfaceOAuthFetch,
  createMockR2Bucket,
} from "@takos-inc/edge-kit/testing";
import { createEdgeSqliteClient } from "@takos-inc/edge-kit/sqlite";
import { decryptDropPayload, encryptDropPayload, toBase64 } from "../src/shared/crypto";
import { createDrop, sanitizeMimeType, sweepExpiredDrops } from "../src/worker/db";
import { handleFetch } from "../src/worker/index";
import type { DropEnv } from "../src/worker/types";

const root = resolve(import.meta.dir, "..");
const schemaSql = readFileSync(join(root, "migrations", "0001_init.sql"), "utf8");

let cleanups: (() => void)[] = [];

afterEach(() => {
  for (const fn of cleanups) fn();
  cleanups = [];
});

async function createEnv(
  overrides: Partial<DropEnv> = {},
  runtime: "edge-v1" | "d1-r2" = "edge-v1",
) {
  if (runtime === "edge-v1") {
    const { db, close } = await createMockEdgeSqlite({ schemaSql });
    const { bucket, store, hooks } = createMockEdgeBucket();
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
  const { db, close } = await createMockD1Database({ schemaSql });
  const { bucket, store } = createMockR2Bucket();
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
      const { env, hasObject, getBytes, hooks } = await createEnv({}, runtime);
      const health = await req(env, "/healthz");
      expect(health.status).toBe(200);
      expect(await health.json()).toEqual({ ok: true, service: "takos-drop", version: "0.2.0" });
      expect(health.headers.get("Content-Security-Policy")).toContain("img-src 'self' data:");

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

      // Non-object JSON body rejected with 400
      expect(
        (
          await req(env, "/api/drops", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(null),
          })
        ).status,
      ).toBe(400);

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

      // Unicode surrogate-pair truncation boundary for filename (179 ASCII + 📄) & language (31 ASCII + 📄)
      const unicodeDrop = await req(env, "/api/drops", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          content: "unicode-test",
          encrypted: false,
          kind: "file",
          filename: `${"a".repeat(179)}📄`,
          language: `${"l".repeat(31)}📄`,
          ttl: "1h",
        }),
      });
      expect(unicodeDrop.status).toBe(201);
    });
  });
}

describe("Durable Deletion Recovery, Transient Read Recovery & Lazy Sweep (edge-v1)", () => {
  test("recovers from transient bucket read failure (P1-1) and failed bucket deletion via pending_object_deletes (P1-2)", async () => {
    const { env, hasObject, hooks } = await createEnv({}, "edge-v1");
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
    const db = createEdgeSqliteClient(env.DB);
    expect((await db.queryFirst<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM drops"))?.cnt).toBe(0);
    expect(
      (await db.queryFirst<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM pending_object_deletes"))
        ?.cnt,
    ).toBe(1);

    // Subsequent sweep retries pending_object_deletes and cleanly deletes the blob (zero orphan)!
    await sweepExpiredDrops(env.DB, env.BUCKET);
    expect(hasObject(`drops/${drop.id}`)).toBe(false);
    expect(
      (await db.queryFirst<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM pending_object_deletes"))
        ?.cnt,
    ).toBe(0);
  });

  test("plaintext agent drops require auth and preserve MIME types", async () => {
    const { env, hasObject } = await createEnv(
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

describe("MCP /mcp Streamable-HTTP (2025-11-25), Takosumi Interface OAuth & All 4 Tools", () => {
  test("verifies Takosumi Interface OAuth (taksrv_*) + RFC 9728 metadata + positive cache", async () => {
    const oauthMock = createMockInterfaceOAuthFetch({
      issuerUrl: "https://accounts.takosumi.test",
      tokens: {
        taksrv_drop_ok: {
          sub: "owner-drop",
          aud: "https://drop.example.com/mcp",
          scope: "mcp.invoke",
          takosumi: {
            workspace_id: "ws_drop",
            capsule_id: "cap_drop",
            interface_id: "if_mcp",
            interface_binding_id: "bind_drop",
            interface_resolved_revision: 3,
          },
        },
      },
    });
    const { env } = await createEnv(
      {
        MCP_AUTH_TOKEN: undefined,
        APP_WORKSPACE_ID: "ws_drop",
        APP_CAPSULE_ID: "cap_drop",
        OIDC_ISSUER_URL: "https://accounts.takosumi.test",
        __OIDC_FETCH__: oauthMock.fetch,
        __INTERFACE_TOKEN_CACHE__: createInterfaceTokenCache({ ttlMs: 30_000 }),
      },
      "edge-v1",
    );

    const prm = await req(env, "/.well-known/oauth-protected-resource");
    expect(prm.status).toBe(200);
    const prmJson = (await prm.json()) as { resource: string; authorization_servers: string[] };
    expect(prmJson.resource).toBe("https://drop.example.com/mcp");
    expect(prmJson.authorization_servers).toEqual(["https://accounts.takosumi.test"]);

    for (let i = 0; i < 2; i++) {
      const ok = await req(env, "/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer taksrv_drop_ok",
          "MCP-Protocol-Version": "2025-11-25",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: i + 1, method: "ping" }),
      });
      expect(ok.status).toBe(200);
    }
    expect(oauthMock.calls).toHaveLength(1);

    const bad = await req(env, "/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer taksrv_bad",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "ping" }),
    });
    expect(bad.status).toBe(401);
    expect(bad.headers.get("WWW-Authenticate")).toContain("resource_metadata=");
  });

  for (const runtime of ["edge-v1", "d1-r2"] as const) {
    test(`enforces Bearer auth, Origin guard, SEP-1303 schema validation, and executes all 4 MCP tools (${runtime})`, async () => {
      const { env } = await createEnv({}, runtime);

      expect(
        (
          await req(env, "/mcp", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
          })
        ).status,
      ).toBe(401);

      expect(
        (
          await req(env, "/mcp", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Origin: "https://evil.example",
              Authorization: `Bearer ${env.MCP_AUTH_TOKEN}`,
            },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
          })
        ).status,
      ).toBe(403);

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

      // Unknown tool -> JSON-RPC -32602
      const unknownTool = (await (
        await mcp({
          jsonrpc: "2.0",
          id: 99,
          method: "tools/call",
          params: { name: "nonexistent_tool", arguments: {} },
        })
      ).json()) as { error: { code: number } };
      expect(unknownTool.error.code).toBe(-32602);

      // Missing required payload -> MCP 2025-11-25 SEP-1303 CallToolResult isError: true
      const badArgs = (await (
        await mcp({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "create_drop", arguments: { ttl: "1h" } },
        })
      ).json()) as { result: { isError: boolean; content: { text: string }[] } };
      expect(badArgs.result.isError).toBe(true);
      expect(badArgs.result.content[0]!.text).toContain("payload");

      const init = (await (
        await mcp({ jsonrpc: "2.0", id: 9, method: "initialize", params: {} })
      ).json()) as {
        result: { serverInfo: { name: string; version: string } };
      };
      expect(init.result.serverInfo).toEqual({ name: "takos-drop", version: "0.2.0" });

      const toolsRes = (await (
        await mcp({ jsonrpc: "2.0", id: 2, method: "tools/list" })
      ).json()) as {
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
        result: {
          structuredContent: { drop: { id: string; encrypted: boolean }; security_note: string };
        };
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
  }
});
