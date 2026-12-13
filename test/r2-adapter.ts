/**
 * In-memory Cloudflare R2 test adapter implementing R2BucketLike.
 */
import type { R2BucketLike } from "../src/worker/bucket";

export function createTestR2Bucket(): {
  bucket: R2BucketLike;
  store: Map<string, Uint8Array>;
} {
  const store = new Map<string, Uint8Array>();

  const bucket: R2BucketLike = {
    async put(key, value): Promise<void> {
      let bytes: Uint8Array;
      if (typeof value === "string") {
        bytes = new TextEncoder().encode(value);
      } else if (value instanceof ArrayBuffer) {
        bytes = new Uint8Array(value.slice(0));
      } else if (ArrayBuffer.isView(value)) {
        bytes = new Uint8Array(
          value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength),
        );
      } else if (value instanceof Blob) {
        bytes = new Uint8Array(await value.arrayBuffer());
      } else {
        bytes = new Uint8Array(await new Response(value).arrayBuffer());
      }
      store.set(key, bytes);
    },
    async get(key) {
      const bytes = store.get(key);
      if (!bytes) return null;
      return {
        size: bytes.byteLength,
        body: new Response(bytes.slice()).body as ReadableStream<Uint8Array>,
        async arrayBuffer() {
          return bytes.buffer.slice(
            bytes.byteOffset,
            bytes.byteOffset + bytes.byteLength,
          ) as ArrayBuffer;
        },
      };
    },
    async delete(keys): Promise<void> {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) store.delete(k);
    },
  };

  return { bucket, store };
}
