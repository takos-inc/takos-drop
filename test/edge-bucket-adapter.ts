/**
 * Strict Takoform Edge ObjectBucket/1.0.0 contract test adapter.
 * Enforces:
 * - Closed PutOptions (rejects unknown properties like `httpMetadata`!)
 * - Rejects Uint8Array/TypedArray views (requires ArrayBuffer, string, or ReadableStream)
 * - `get()` returns `{ body: ReadableStream<Uint8Array>, etag, size, contentType }` with NO `arrayBuffer()`
 * - Supports optional `getDelayMs` and `failNextDelete` hooks for concurrency & durability tests.
 */
import type { EdgeObjectBucketV1Binding } from "../src/worker/bucket";

const ALLOWED_PUT_OPTIONS = new Set(["contentLength", "contentType", "ifMatch", "ifNoneMatch"]);

export function createTestEdgeObjectBucket(): {
  bucket: EdgeObjectBucketV1Binding;
  store: Map<string, { bytes: Uint8Array; contentType: string }>;
  hooks: { getDelayMs: number; failNextDelete: boolean; failNextGet: boolean };
} {
  const store = new Map<string, { bytes: Uint8Array; contentType: string }>();
  const hooks = { getDelayMs: 0, failNextDelete: false, failNextGet: false };
  let rev = 0;

  const bucket: EdgeObjectBucketV1Binding = {
    async put(key, body, options) {
      if (options) {
        for (const k of Object.keys(options)) {
          if (!ALLOWED_PUT_OPTIONS.has(k)) {
            throw new TypeError(`Edge ObjectBucket/1.0.0 rejects unknown put option "${k}"`);
          }
        }
      }
      let bytes: Uint8Array;
      if (typeof body === "string") {
        bytes = new TextEncoder().encode(body);
      } else if (body instanceof ArrayBuffer) {
        bytes = new Uint8Array(body.slice(0));
      } else if (body instanceof ReadableStream) {
        bytes = new Uint8Array(await new Response(body).arrayBuffer());
      } else {
        throw new TypeError(
          "Edge ObjectBucket/1.0.0 put() body must be string, ArrayBuffer, or ReadableStream",
        );
      }
      store.set(key, { bytes, contentType: options?.contentType ?? "application/octet-stream" });
      return { etag: `"e-${++rev}"`, size: bytes.byteLength };
    },
    async get(key) {
      if (hooks.getDelayMs > 0) {
        await new Promise((r) => setTimeout(r, hooks.getDelayMs));
      }
      if (hooks.failNextGet) {
        hooks.failNextGet = false;
        throw new Error("Transient bucket read error");
      }
      const entry = store.get(key);
      if (!entry) return null;
      return {
        body: new Response(entry.bytes.slice()).body as ReadableStream<Uint8Array>,
        etag: `"e-${rev}"`,
        size: entry.bytes.byteLength,
        contentType: entry.contentType,
      };
    },
    async delete(key) {
      if (typeof key !== "string") {
        throw new TypeError("Edge ObjectBucket/1.0.0 delete() accepts a single string key");
      }
      if (hooks.failNextDelete) {
        hooks.failNextDelete = false;
        throw new Error("Transient bucket delete failure");
      }
      store.delete(key);
    },
    async uploadPart(_key, _uploadId, partNumber) {
      return { etag: `"p-${partNumber}"`, partNumber };
    },
  };

  return { bucket, store, hooks };
}
