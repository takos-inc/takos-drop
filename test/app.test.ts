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
import { authorizeMcpRequest } from "../src/worker/auth";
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
    const binding = {
      workspace_id: "ws_drop",
      capsule_id: "cap_drop",
      interface_id: "if_mcp",
      interface_binding_id: "bind_drop",
      interface_resolved_revision: 3,
    };
    const oauthMock = createMockInterfaceOAuthFetch({
      issuerUrl: "https://accounts.takosumi.test",
      tokens: {
        taksrv_drop_ok: {
          sub: "owner-drop",
          aud: "https://drop.example.com/mcp",
          scope: "mcp.invoke",
          takosumi: binding,
        },
        taksrv_wrong_type: {
          token_use: "oauth_access",
          sub: "owner-drop",
          aud: "https://drop.example.com/mcp",
          scope: "mcp.invoke",
          takosumi: binding,
        },
        taksrv_wrong_scope: {
          sub: "owner-drop",
          aud: "https://drop.example.com/mcp",
          scope: "openid",
          takosumi: binding,
        },
        taksrv_wrong_audience: {
          sub: "owner-drop",
          aud: "https://drop.example.com",
          scope: "mcp.invoke",
          takosumi: binding,
        },
        taksrv_wrong_capsule: {
          sub: "owner-drop",
          aud: "https://drop.example.com/mcp",
          scope: "mcp.invoke",
          takosumi: { ...binding, capsule_id: "cap_other" },
        },
        taksrv_wrong_owner: {
          sub: "other-owner",
          aud: "https://drop.example.com/mcp",
          scope: "mcp.invoke",
          takosumi: binding,
        },
      },
    });
    const { env } = await createEnv(
      {
        MCP_AUTH_TOKEN: undefined,
        APP_WORKSPACE_ID: "ws_drop",
        APP_CAPSULE_ID: "cap_drop",
        OIDC_OWNER_SUB: "owner-drop",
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

    for (const token of [
      "taksrv_wrong_type",
      "taksrv_wrong_scope",
      "taksrv_wrong_audience",
      "taksrv_wrong_capsule",
      "taksrv_wrong_owner",
    ]) {
      const denied = await req(env, "/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ jsonrpc: "2.0", id: 20, method: "ping" }),
      });
      expect(denied.status).toBe(401);
    }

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

  test("rejects a signed OIDC ID token at MCP even when its audience matches the app", async () => {
    const issuer = "https://accounts.takosumi.test";
    const clientId = "drop-client";
    const keys = await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
    const publicJwk = await crypto.subtle.exportKey("jwk", keys.publicKey);
    const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const signingInput = `${encode({ alg: "RS256", kid: "id-token-key" })}.${encode({
      iss: issuer,
      sub: "owner-drop",
      aud: clientId,
      exp: Math.floor(Date.now() / 1000) + 600,
    })}`;
    const signature = await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      keys.privateKey,
      new TextEncoder().encode(signingInput),
    );
    const idToken = `${signingInput}.${Buffer.from(signature).toString("base64url")}`;
    const oidcFetch = (async (input: RequestInfo | URL): Promise<Response> => {
      const url = String(input);
      if (url === `${issuer}/.well-known/openid-configuration`) {
        return Response.json({
          issuer,
          authorization_endpoint: `${issuer}/oauth/authorize`,
          token_endpoint: `${issuer}/oauth/token`,
          jwks_uri: `${issuer}/oauth/jwks`,
        });
      }
      if (url === `${issuer}/oauth/jwks`) {
        return Response.json({ keys: [{ ...publicJwk, kid: "id-token-key", use: "sig" }] });
      }
      return new Response(null, { status: 404 });
    }) as typeof fetch;
    const result = await authorizeMcpRequest(
      new Request("https://drop.example.com/mcp", {
        headers: { Authorization: `Bearer ${idToken}` },
      }),
      {
        OIDC_ISSUER_URL: issuer,
        OIDC_CLIENT_ID: clientId,
        APP_WORKSPACE_ID: "ws_drop",
        APP_CAPSULE_ID: "cap_drop",
        OIDC_OWNER_SUB: "owner-drop",
        __OIDC_FETCH__: oidcFetch,
      },
    );
    expect(result).toMatchObject({ ok: false, status: 401 });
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

describe("Security Remediation: Stored XSS Prevention on /api/drops/:id/payload", () => {
  test("never serves active/executable Content-Type inline or with script-src 'self' for MCP or HTTP drops", async () => {
    const { env } = await createEnv(
      {
        ALLOW_UNAUTHENTICATED_ACCESS: undefined,
        APP_ACCESS_TOKEN: "drop-admin-secret-987654",
        MCP_AUTH_TOKEN: "drop-mcp-secret-token-246813579",
      },
      "edge-v1",
    );

    // 1. Browser user authenticates and obtains a SameSite=Lax takos_session cookie
    const loginRes = await req(env, "/api/auth/token-login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://drop.example.com",
      },
      body: JSON.stringify({ token: "drop-admin-secret-987654" }),
    });
    expect(loginRes.status).toBe(200);
    const setCookie = loginRes.headers.get("Set-Cookie") ?? "";
    const sessionCookie = setCookie.split(";")[0]!;
    expect(sessionCookie).toStartWith("takos_session=");

    // 2. MCP-only client creates paired HTML (kind=text) and JS (kind=text & kind=file) drops
    const mcpCall = async (id: number, argumentsObj: Record<string, unknown>) => {
      const res = await req(env, "/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${env.MCP_AUTH_TOKEN}`,
          "MCP-Protocol-Version": "2025-11-25",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id,
          method: "tools/call",
          params: { name: "create_drop", arguments: argumentsObj },
        }),
      });
      expect(res.status).toBe(200);
      return (await res.json()) as {
        result: { structuredContent: { drop: { id: string; content_type: string } } };
      };
    };

    const jsTextDrop = await mcpCall(1, {
      payload: "window.__xss = document.cookie;",
      encrypted: false,
      kind: "text",
      content_type: "text/javascript",
      ttl: "1h",
    });
    const jsTextId = jsTextDrop.result.structuredContent.drop.id;

    const htmlTextDrop = await mcpCall(2, {
      payload: `<!doctype html><script src="/api/drops/${jsTextId}/payload"></script>`,
      encrypted: false,
      kind: "text",
      content_type: "text/html; charset=utf-8",
      filename: "...evil.html",
      ttl: "1h",
    });
    const htmlTextId = htmlTextDrop.result.structuredContent.drop.id;

    const svgTextDrop = await mcpCall(3, {
      payload: `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`,
      encrypted: false,
      kind: "text",
      content_type: "image/svg+xml",
      ttl: "1h",
    });
    const svgTextId = svgTextDrop.result.structuredContent.drop.id;

    const xhtmlTextDrop = await mcpCall(4, {
      payload: `<html xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></html>`,
      encrypted: false,
      kind: "text",
      content_type: "application/xhtml+xml",
      ttl: "1h",
    });
    const xhtmlTextId = xhtmlTextDrop.result.structuredContent.drop.id;

    // 3. HTTP POST /api/drops (octet-stream) creates file drops with JS and SVG MIME types
    const jsFileRes = await req(env, "/api/drops", {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        Authorization: "Bearer drop-admin-secret-987654",
        "X-Drop-Encrypted": "0",
        "X-Drop-Kind": "file",
        "X-Drop-Filename": "..",
        "X-Drop-Content-Type": "application/javascript",
        "X-Drop-TTL": "1h",
      },
      body: new TextEncoder().encode("console.log('pwn')"),
    });
    expect(jsFileRes.status).toBe(201);
    const jsFileId = ((await jsFileRes.json()) as { drop: { id: string } }).drop.id;

    // 4. Verify top-level browser GET with session cookie & POST for every active text drop
    for (const [dropId, expectedFilename, expectedSnippet] of [
      [htmlTextId, "evil.html", "<script src="],
      [jsTextId, `drop-${jsTextId}.txt`, "window.__xss"],
      [svgTextId, `drop-${svgTextId}.txt`, "<svg"],
      [xhtmlTextId, `drop-${xhtmlTextId}.txt`, "<html"],
    ] as const) {
      for (const method of ["GET", "POST"] as const) {
        const payloadRes = await req(env, `/api/drops/${dropId}/payload`, {
          method,
          headers: {
            Cookie: sessionCookie,
            ...(method === "POST" ? { Origin: "https://drop.example.com" } : {}),
          },
        });
        expect(payloadRes.status).toBe(200);
        expect(payloadRes.headers.get("Content-Type")).toBe("text/plain; charset=utf-8");
        expect(payloadRes.headers.get("Content-Disposition")).toBe(
          `attachment; filename="${expectedFilename}"`,
        );
        expect(payloadRes.headers.get("Content-Security-Policy")).toBe(
          "default-src 'none'; frame-ancestors 'none'; sandbox",
        );
        expect(payloadRes.headers.get("Content-Security-Policy")).not.toContain("script-src");
        expect(payloadRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
        expect(payloadRes.headers.get("X-Frame-Options")).toBe("DENY");
        expect(await payloadRes.text()).toContain(expectedSnippet);
      }
    }

    // 5. Verify file drop with application/javascript is forced to application/octet-stream + attachment + sandbox CSP
    for (const method of ["GET", "POST"] as const) {
      const filePayloadRes = await req(env, `/api/drops/${jsFileId}/payload`, {
        method,
        headers: {
          Cookie: sessionCookie,
          ...(method === "POST" ? { Origin: "https://drop.example.com" } : {}),
        },
      });
      expect(filePayloadRes.status).toBe(200);
      expect(filePayloadRes.headers.get("Content-Type")).toBe("application/octet-stream");
      expect(filePayloadRes.headers.get("Content-Disposition")).toBe(
        `attachment; filename="drop-${jsFileId}.bin"`,
      );
      expect(filePayloadRes.headers.get("Content-Security-Policy")).toBe(
        "default-src 'none'; frame-ancestors 'none'; sandbox",
      );
      expect(filePayloadRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(await filePayloadRes.text()).toBe("console.log('pwn')");
    }

    // 6. Positive control: normal encrypted drop still delivers intact ciphertext with safe attachment + sandbox headers
    const { keyBase64Url, ciphertext } = await encryptDropPayload(
      new TextEncoder().encode("safe-encrypted-payload"),
      { kind: "text", language: "plain" },
    );
    const encCreateRes = await req(env, "/api/drops", {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        Authorization: "Bearer drop-admin-secret-987654",
        "X-Drop-Encrypted": "1",
        "X-Drop-Kind": "text",
        "X-Drop-TTL": "1h",
      },
      body: ciphertext as unknown as BodyInit,
    });
    expect(encCreateRes.status).toBe(201);
    const encId = ((await encCreateRes.json()) as { drop: { id: string } }).drop.id;

    const encPayloadRes = await req(env, `/api/drops/${encId}/payload`, { method: "GET" });
    expect(encPayloadRes.status).toBe(200);
    expect(encPayloadRes.headers.get("Content-Type")).toBe("application/octet-stream");
    expect(encPayloadRes.headers.get("Content-Disposition")).toBe(
      `attachment; filename="drop-${encId}.bin"`,
    );
    expect(encPayloadRes.headers.get("Content-Security-Policy")).toBe(
      "default-src 'none'; frame-ancestors 'none'; sandbox",
    );
    expect(encPayloadRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    const decrypted = await decryptDropPayload(
      new Uint8Array(await encPayloadRes.arrayBuffer()),
      keyBase64Url,
    );
    expect(decrypted.text).toBe("safe-encrypted-payload");
  });
});
