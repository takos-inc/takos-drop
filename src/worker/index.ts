/**
 * Takos Drop — Pure Web-Standard Edge Worker entrypoint.
 */

import {
  getCanonicalOrigin,
  jsonResponse,
  readBoundedBytes,
  safeDecodePathParam,
  withSecurityHeaders,
} from "@takos-inc/edge-kit/http";
import { createMcpHandler, toolJson, type McpToolDefinition } from "@takos-inc/edge-kit/mcp";
import {
  MAX_CIPHERTEXT_BYTES,
  fromBase64,
  normalizeKind,
  normalizeTtl,
} from "../shared/crypto";
import {
  authorizeMcpRequest,
  checkAppAuth,
  handleAuthRoute,
  handleProtectedResourceMetadata,
} from "./auth";
import {
  consumeDropPayload,
  createDrop,
  deleteDrop,
  getDropMetadata,
  listDrops,
} from "./db";
import { readBoundedJsonObject, verifySameOriginCsrf } from "./security";
import type { DropEnv, ExecutionContextLike } from "./types";

const APP_VERSION = "0.2.0";
const textEncoder = new TextEncoder();

const SPA_SHELL_HTML = `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Takos Drop — Zero-Knowledge Encrypted Paste &amp; File Drop</title>
    <link rel="icon" type="image/svg+xml" href="/icon.svg" />
    <link rel="stylesheet" href="/styles.css" />
  </head>
  <body>
    <div id="app" class="app-root"></div>
    <script type="module" src="/app.js"></script>
  </body>
</html>
`;

function buildMcpTools(env: DropEnv): McpToolDefinition[] {
  return [
    {
      name: "create_drop",
      description:
        "Create a temporary paste or file drop with TTL (1h|24h|7d|30d) and optional burn-after-read. " +
        "By default (encrypted: true), `payload` MUST be base64-encoded client-side AES-256-GCM ciphertext so the server never sees plaintext. " +
        "If an agent does not hold a client-side encryption key and wants to store a plaintext agent drop, pass `encrypted: false` explicitly (plaintext drops require authentication to read).",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          payload: {
            type: "string",
            minLength: 1,
            description:
              "Base64-encoded ciphertext when encrypted=true (default), or UTF-8 text when encrypted=false.",
          },
          encrypted: {
            type: "boolean",
            description:
              "True (default) for zero-knowledge client-encrypted base64 ciphertext; set false explicitly for unencrypted agent drops.",
          },
          kind: {
            type: "string",
            enum: ["text", "file"],
            description: "Drop kind (default text).",
          },
          ttl: {
            type: "string",
            enum: ["1h", "24h", "7d", "30d"],
            description: "Expiration TTL (default 24h).",
          },
          burn_after_read: {
            type: "boolean",
            description: "Atomically destroy drop after the first read (default false).",
          },
          max_downloads: {
            type: "integer",
            minimum: 1,
            maximum: 1000,
            description: "Optional download cap (overridden to 1 when burn_after_read=true).",
          },
          language: {
            type: "string",
            description: "Optional language hint (e.g. typescript, json, markdown, plain).",
          },
          filename: {
            type: "string",
            description: "Optional filename (stored only for encrypted=false agent drops).",
          },
          content_type: {
            type: "string",
            description: "Optional MIME type (stored only for encrypted=false agent drops).",
          },
        },
        required: ["payload"],
      },
      handler: async (args, { origin }) => {
        const encrypted = args.encrypted !== false;
        const rawPayload = args.payload as string;

        let bytes: Uint8Array;
        if (encrypted) {
          try {
            bytes = fromBase64(rawPayload);
          } catch {
            throw new Error(
              "Invalid base64 ciphertext payload. For plaintext agent drops, pass encrypted: false explicitly.",
            );
          }
        } else {
          bytes = textEncoder.encode(rawPayload);
        }

        const { drop, delete_token } = await createDrop(env.DB, env.BUCKET, {
          bytes,
          kind: normalizeKind(args.kind),
          encrypted,
          ttl: normalizeTtl(args.ttl),
          burn_after_read: args.burn_after_read === true,
          max_downloads: typeof args.max_downloads === "number" ? args.max_downloads : null,
          language: args.language as string | undefined,
          filename: args.filename as string | undefined,
          content_type: args.content_type as string | undefined,
        });

        return toolJson({
          drop,
          url: `${origin}/d/${drop.id}`,
          delete_token,
          security_note: encrypted
            ? "Stored as opaque ciphertext. Append your client-side key in #k=<base64url-key> so the server never sees the key."
            : "Stored as an explicit unencrypted agent drop (encrypted: false). Authentication is required to read when auth is enabled.",
        });
      },
    },
    {
      name: "get_drop_metadata",
      description:
        "Inspect non-sensitive drop metadata (TTL, size, burn-after-read state, download count). Does NOT consume or burn the drop.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          id: { type: "string", minLength: 1, description: "Drop ID." },
        },
        required: ["id"],
      },
      handler: async (args, { origin }) => {
        const id = args.id as string;
        const res = await getDropMetadata(env.DB, env.BUCKET, id);
        if (res.status !== "ok") {
          throw new Error(res.status === "expired" ? "Drop expired or burned" : "Drop not found");
        }
        return toolJson({ drop: res.drop, url: `${origin}/d/${res.drop.id}` });
      },
    },
    {
      name: "list_drops",
      description: "List active drops metadata (automatically sweeps expired drops first).",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          limit: { type: "integer", minimum: 1, maximum: 90 },
          offset: { type: "integer", minimum: 0 },
        },
      },
      handler: async (args) => {
        return toolJson(
          await listDrops(env.DB, env.BUCKET, {
            limit: args.limit as number | undefined,
            offset: args.offset as number | undefined,
          }),
        );
      },
    },
    {
      name: "delete_drop",
      description: "Permanently delete a drop from both Edge ObjectBucket and Edge SQLite.",
      annotations: { destructiveHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          id: { type: "string", minLength: 1, description: "Drop ID to delete." },
        },
        required: ["id"],
      },
      handler: async (args) => {
        const id = args.id as string;
        const res = await deleteDrop(env.DB, env.BUCKET, id, { isAuthenticated: true });
        if (res.status !== "deleted") throw new Error("Drop not found");
        return toolJson({ deleted: true, id: res.id });
      },
    },
  ];
}

export async function handleFetch(
  request: Request,
  env: DropEnv,
  _ctx?: ExecutionContextLike,
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/healthz" && request.method === "GET") {
    return jsonResponse({ ok: true, service: "takos-drop", version: APP_VERSION });
  }

  const prm = handleProtectedResourceMetadata(request, url, env);
  if (prm) return prm;

  // Streamable-HTTP MCP endpoint (allow up to 15 MiB for base64-encoded 10 MiB drops)
  if (path === "/mcp") {
    const handleMcp = createMcpHandler({
      serverInfo: { name: "takos-drop", version: APP_VERSION },
      ...(env.APP_URL ? { canonicalAppUrl: env.APP_URL } : {}),
      maxBodyBytes: 15 * 1024 * 1024,
      validationErrorMode: "tool-error",
      authorize: (req) => authorizeMcpRequest(req, env),
      tools: buildMcpTools(env),
    });
    return handleMcp(request);
  }

  // Auth routes
  if (path.startsWith("/api/auth/")) {
    const authRes = await handleAuthRoute(request, url, env);
    if (authRes) return authRes;
    return jsonResponse({ error: "Not Found" }, 404);
  }

  // API routes
  if (path.startsWith("/api/")) {
    const auth = await checkAppAuth(request, env);
    const origin = getCanonicalOrigin(request, env.APP_URL);

    // GET /api/drops/:id (metadata only — never burns)
    const metaMatch = /^\/api\/drops\/([^/]+)$/u.exec(path);
    if (metaMatch && request.method === "GET") {
      const decoded = safeDecodePathParam(metaMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: "Malformed drop ID" }, 400);
      const res = await getDropMetadata(env.DB, env.BUCKET, decoded.value);
      if (res.status === "not_found") return jsonResponse({ error: "Drop not found" }, 404);
      if (res.status === "expired") {
        return jsonResponse({ error: "Drop has expired or burned" }, 410);
      }
      if (!res.drop.encrypted && !auth.authenticated) {
        return jsonResponse({ error: "Unauthorized: plaintext drop requires sign-in" }, 401);
      }
      return jsonResponse({ drop: res.drop });
    }

    // POST (and GET for non-limited drops) /api/drops/:id/payload
    const payloadMatch = /^\/api\/drops\/([^/]+)\/payload$/u.exec(path);
    if (payloadMatch && (request.method === "POST" || request.method === "GET")) {
      const decoded = safeDecodePathParam(payloadMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: "Malformed drop ID" }, 400);

      if (
        request.method === "POST" &&
        auth.viaCookie &&
        !verifySameOriginCsrf(request, env.APP_URL)
      ) {
        return jsonResponse({ error: "Cross-origin payload consumption rejected" }, 403);
      }

      const res = await consumeDropPayload(env.DB, env.BUCKET, decoded.value, {
        isAuthenticated: auth.authenticated,
        method: request.method,
      });
      if (res.status === "not_found") return jsonResponse({ error: "Drop not found" }, 404);
      if (res.status === "unauthorized") {
        return jsonResponse({ error: "Unauthorized: plaintext drop requires sign-in" }, 401);
      }
      if (res.status === "method_not_allowed") {
        return jsonResponse(
          { error: "Download-limited drops must be consumed with POST /api/drops/:id/payload" },
          405,
          { Allow: "POST" },
        );
      }
      if (res.status === "expired") {
        return jsonResponse({ error: "Drop has expired or been burned" }, 410);
      }

      const responseContentType =
        !res.drop.encrypted && res.drop.kind === "text"
          ? "text/plain; charset=utf-8"
          : "application/octet-stream";
      const defaultFilename =
        !res.drop.encrypted && res.drop.kind === "text"
          ? `drop-${res.drop.id}.txt`
          : `drop-${res.drop.id}.bin`;
      const sanitizedFilename = !res.drop.encrypted
        ? res.drop.filename.replace(/[^a-zA-Z0-9._-]/gu, "_").replace(/^\.+/u, "")
        : "";
      const safeName = sanitizedFilename || defaultFilename;

      const headers = new Headers({
        "Content-Type": responseContentType,
        "Content-Disposition": `attachment; filename="${safeName}"`,
        "Cache-Control": "no-store",
        "X-Drop-Encrypted": res.drop.encrypted ? "1" : "0",
        "X-Drop-Burned": res.burned ? "1" : "0",
        "X-Drop-Downloads": String(res.drop.downloads),
      });
      return withSecurityHeaders(new Response(res.bytes, { status: 200, headers }), {
        contentSecurityPolicy: "default-src 'none'; frame-ancestors 'none'; sandbox",
      });
    }

    // DELETE /api/drops/:id (workspace auth OR valid X-Delete-Token)
    if (metaMatch && request.method === "DELETE") {
      if (auth.authenticated && auth.viaCookie && !verifySameOriginCsrf(request, env.APP_URL)) {
        return jsonResponse({ error: "Cross-origin mutation rejected" }, 403);
      }
      const decoded = safeDecodePathParam(metaMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: "Malformed drop ID" }, 400);
      const deleteToken = request.headers.get("X-Delete-Token");
      const res = await deleteDrop(env.DB, env.BUCKET, decoded.value, {
        isAuthenticated: auth.authenticated,
        deleteToken,
      });
      if (res.status === "not_found") return jsonResponse({ error: "Drop not found" }, 404);
      if (res.status === "unauthorized") return jsonResponse({ error: "Unauthorized" }, 401);
      return jsonResponse({ deleted: true, id: res.id });
    }

    // Remaining /api/* routes require workspace auth
    if (!auth.authenticated) {
      return jsonResponse({ error: "Unauthorized", authMode: auth.authMode }, 401);
    }
    const isMutation =
      request.method === "POST" ||
      request.method === "PUT" ||
      request.method === "PATCH" ||
      request.method === "DELETE";
    if (isMutation && auth.viaCookie && !verifySameOriginCsrf(request, env.APP_URL)) {
      return jsonResponse({ error: "Cross-origin mutation rejected" }, 403);
    }

    if (path === "/api/drops" && request.method === "GET") {
      const limit = url.searchParams.get("limit")
        ? Number(url.searchParams.get("limit"))
        : undefined;
      const offset = url.searchParams.get("offset")
        ? Number(url.searchParams.get("offset"))
        : undefined;
      const listed = await listDrops(env.DB, env.BUCKET, { limit, offset });
      return jsonResponse({
        ...listed,
        drops: listed.drops.map((d) => ({ ...d, share_path: `/d/${d.id}` })),
      });
    }

    if (path === "/api/drops" && request.method === "POST") {
      const contentType = (request.headers.get("Content-Type") ?? "").toLowerCase();

      if (contentType.includes("application/json")) {
        const parsed = await readBoundedJsonObject<{
          payload_base64?: unknown;
          content?: unknown;
          kind?: unknown;
          encrypted?: unknown;
          ttl?: unknown;
          burn_after_read?: unknown;
          max_downloads?: unknown;
          language?: unknown;
          filename?: unknown;
          content_type?: unknown;
        }>(request, 15 * 1024 * 1024);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);

        const encrypted = parsed.data.encrypted !== false;
        let bytes: Uint8Array;
        if (typeof parsed.data.payload_base64 === "string" && parsed.data.payload_base64) {
          try {
            bytes = fromBase64(parsed.data.payload_base64);
          } catch {
            return jsonResponse({ error: "Invalid payload_base64" }, 400);
          }
        } else if (
          !encrypted &&
          typeof parsed.data.content === "string" &&
          parsed.data.content
        ) {
          bytes = textEncoder.encode(parsed.data.content);
        } else {
          return jsonResponse(
            {
              error:
                "Provide payload_base64 (for encrypted drops) or content with encrypted: false",
            },
            400,
          );
        }

        try {
          const { drop, delete_token } = await createDrop(env.DB, env.BUCKET, {
            bytes,
            kind: normalizeKind(parsed.data.kind),
            encrypted,
            ttl: normalizeTtl(parsed.data.ttl),
            burn_after_read: parsed.data.burn_after_read === true,
            max_downloads:
              typeof parsed.data.max_downloads === "number" ? parsed.data.max_downloads : null,
            language: typeof parsed.data.language === "string" ? parsed.data.language : undefined,
            filename: typeof parsed.data.filename === "string" ? parsed.data.filename : undefined,
            content_type:
              typeof parsed.data.content_type === "string" ? parsed.data.content_type : undefined,
          });
          return jsonResponse(
            { drop, delete_token, share_path: `/d/${drop.id}`, url: `${origin}/d/${drop.id}` },
            201,
          );
        } catch (err) {
          const msg = err instanceof Error ? err.message : "Failed to create drop";
          return jsonResponse({ error: msg }, msg.includes("10 MiB") ? 413 : 400);
        }
      }

      if (!contentType.includes("application/octet-stream")) {
        return jsonResponse(
          { error: "Content-Type must be application/octet-stream or application/json" },
          415,
        );
      }

      const bounded = await readBoundedBytes(request, MAX_CIPHERTEXT_BYTES);
      if (!bounded.ok) return jsonResponse({ error: bounded.error }, bounded.status);

      const encrypted = request.headers.get("X-Drop-Encrypted") !== "0";
      const burnAfterRead = request.headers.get("X-Drop-Burn") === "1";
      const maxDlRaw = request.headers.get("X-Drop-Max-Downloads");
      const maxDownloads = maxDlRaw ? Number(maxDlRaw) : null;

      try {
        const { drop, delete_token } = await createDrop(env.DB, env.BUCKET, {
          bytes: bounded.bytes,
          kind: normalizeKind(request.headers.get("X-Drop-Kind")),
          encrypted,
          ttl: normalizeTtl(request.headers.get("X-Drop-TTL")),
          burn_after_read: burnAfterRead,
          max_downloads: maxDownloads,
          language: request.headers.get("X-Drop-Language") ?? undefined,
          filename: request.headers.get("X-Drop-Filename") ?? undefined,
          content_type: request.headers.get("X-Drop-Content-Type") ?? undefined,
        });
        return jsonResponse(
          { drop, delete_token, share_path: `/d/${drop.id}`, url: `${origin}/d/${drop.id}` },
          201,
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Failed to create drop";
        return jsonResponse({ error: msg }, msg.includes("10 MiB") ? 413 : 400);
      }
    }

    return jsonResponse({ error: "Not Found" }, 404);
  }

  // Serve UI shell directly for /, /index.html, and /d/:id with guaranteed strict CSP headers
  if (
    (path === "/" || path === "/index.html" || /^\/d\/[A-Za-z0-9_-]{12,64}$/u.test(path)) &&
    (request.method === "GET" || request.method === "HEAD")
  ) {
    return withSecurityHeaders(
      new Response(request.method === "HEAD" ? null : SPA_SHELL_HTML, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-cache",
        },
      }),
    );
  }

  // Exact static assets (app.js, styles.css, icon.svg)
  if (env.ASSETS) {
    const assetRes = await env.ASSETS.fetch(request);
    return withSecurityHeaders(assetRes);
  }

  return withSecurityHeaders(new Response("Not Found", { status: 404 }));
}

export default {
  fetch: handleFetch,
};
