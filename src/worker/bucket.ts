/**
 * Dual-runtime ObjectBucket binding adapter supporting BOTH:
 * 1. Takoform Edge ObjectBucket/1.0.0 (ArrayBuffer body, closed PutOptions `{ contentType, contentLength }`,
 *    `obj.body` ReadableStream, single-key `delete(key)`)
 * 2. Cloudflare R2 (`httpMetadata: { contentType }`, `obj.arrayBuffer()` or `obj.body`)
 */

export interface EdgeObjectBucketV1Binding {
  put(
    key: string,
    body: string | ArrayBuffer | ReadableStream<Uint8Array>,
    options?: { contentLength?: number; contentType?: string },
  ): Promise<{ etag: string; size: number }>;
  get(key: string): Promise<{
    body: ReadableStream<Uint8Array>;
    etag: string;
    size: number;
    contentType?: string;
  } | null>;
  delete(key: string): Promise<void>;
  uploadPart(
    key: string,
    uploadId: string,
    partNumber: number,
    body: string | ArrayBuffer | ReadableStream<Uint8Array>,
  ): Promise<{ etag: string; partNumber: number }>;
}

export interface R2BucketLike {
  put(
    key: string,
    value: ArrayBuffer | ArrayBufferView | ReadableStream | string | Blob,
    options?: { httpMetadata?: { contentType?: string } },
  ): Promise<unknown>;
  get(key: string): Promise<{
    body?: ReadableStream<Uint8Array>;
    arrayBuffer?: () => Promise<ArrayBuffer>;
    size?: number;
  } | null>;
  delete(keys: string | string[]): Promise<void>;
}

export type AnyObjectBucketBinding = EdgeObjectBucketV1Binding | R2BucketLike;

export interface ObjectBucketClient {
  readonly runtime: "edge-v1" | "r2";
  put(key: string, bytes: Uint8Array, contentType: string): Promise<void>;
  get(key: string): Promise<ArrayBuffer | null>;
  delete(key: string): Promise<void>;
}

function toExactArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  if (bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength) {
    return bytes.buffer.slice(0) as ArrayBuffer;
  }
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function isEdgeObjectBucketV1(binding: AnyObjectBucketBinding): binding is EdgeObjectBucketV1Binding {
  return typeof (binding as Partial<EdgeObjectBucketV1Binding>).uploadPart === "function";
}

export function wrapObjectBucket(binding: AnyObjectBucketBinding): ObjectBucketClient {
  if (isEdgeObjectBucketV1(binding)) {
    return {
      runtime: "edge-v1",
      async put(key: string, bytes: Uint8Array, contentType: string): Promise<void> {
        const ab = toExactArrayBuffer(bytes);
        await binding.put(key, ab, {
          contentType,
          contentLength: ab.byteLength,
        });
      },
      async get(key: string): Promise<ArrayBuffer | null> {
        const obj = await binding.get(key);
        if (!obj) return null;
        return new Response(obj.body).arrayBuffer();
      },
      async delete(key: string): Promise<void> {
        await binding.delete(key);
      },
    };
  }

  const r2 = binding as R2BucketLike;
  return {
    runtime: "r2",
    async put(key: string, bytes: Uint8Array, contentType: string): Promise<void> {
      const ab = toExactArrayBuffer(bytes);
      await r2.put(key, ab, { httpMetadata: { contentType } });
    },
    async get(key: string): Promise<ArrayBuffer | null> {
      const obj = await r2.get(key);
      if (!obj) return null;
      if (typeof obj.arrayBuffer === "function") {
        return obj.arrayBuffer();
      }
      if (obj.body) {
        return new Response(obj.body).arrayBuffer();
      }
      return null;
    },
    async delete(key: string): Promise<void> {
      await r2.delete(key);
    },
  };
}
