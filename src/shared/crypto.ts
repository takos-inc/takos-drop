/**
 * Pure WebCrypto zero-knowledge AES-256-GCM envelope encryption/decryption
 * for Takos Drop. Keys are generated client-side and stored ONLY in the URL #fragment.
 *
 * Wire format:
 *   Plaintext envelope: [magic "TD01" (4B)] [metaLen u32be (4B)] [meta UTF-8 JSON] [raw payload bytes]
 *   Ciphertext blob:    [iv (12B)] [AES-256-GCM ciphertext + 16B auth tag]
 */

export type DropTtl = "1h" | "24h" | "7d" | "30d";
export type DropKind = "text" | "file";

export const MAX_PLAINTEXT_BYTES = 10 * 1024 * 1024; // 10 MiB
export const MAX_CIPHERTEXT_BYTES = MAX_PLAINTEXT_BYTES + 64 * 1024; // 10 MiB + envelope/GCM overhead

const MAGIC = new Uint8Array([0x54, 0x44, 0x30, 0x31]); // "TD01"
const IV_LENGTH = 12;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const TTL_SECONDS: Record<DropTtl, number> = {
  "1h": 3600,
  "24h": 86_400,
  "7d": 7 * 86_400,
  "30d": 30 * 86_400,
};

export function normalizeTtl(raw: unknown): DropTtl {
  if (raw === "1h" || raw === "24h" || raw === "7d" || raw === "30d") return raw;
  return "24h";
}

export function normalizeKind(raw: unknown): DropKind {
  return raw === "file" ? "file" : "text";
}

export interface DropEnvelopeMeta {
  kind: DropKind;
  filename?: string;
  mimeType?: string;
  language?: string;
}

export interface DecryptedDropEnvelope {
  meta: DropEnvelopeMeta;
  bytes: Uint8Array;
  text: string | null;
}

export function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

export function fromBase64Url(str: string): Uint8Array {
  const cleaned = str.trim().replace(/-/gu, "+").replace(/_/gu, "/");
  const padded = cleaned + "===".slice((cleaned.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function toBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function fromBase64(str: string): Uint8Array {
  const cleaned = str.replace(/\s+/gu, "");
  const binary = atob(cleaned);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Generates a fresh 256-bit AES-GCM key and encrypts the metadata + payload envelope.
 * Returns { keyBase64Url, ciphertext } — keyBase64Url must stay ONLY in the URL #fragment.
 */
export async function encryptDropPayload(
  payloadBytes: Uint8Array,
  meta: DropEnvelopeMeta,
): Promise<{ keyBase64Url: string; ciphertext: Uint8Array }> {
  if (payloadBytes.byteLength > MAX_PLAINTEXT_BYTES) {
    throw new Error("Payload exceeds 10 MiB limit");
  }

  const metaBytes = textEncoder.encode(JSON.stringify(meta));
  const plaintext = new Uint8Array(4 + 4 + metaBytes.byteLength + payloadBytes.byteLength);
  plaintext.set(MAGIC, 0);
  const view = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
  view.setUint32(4, metaBytes.byteLength, false);
  plaintext.set(metaBytes, 8);
  plaintext.set(payloadBytes, 8 + metaBytes.byteLength);

  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, [
    "encrypt",
    "decrypt",
  ]);
  const rawKey = new Uint8Array(await crypto.subtle.exportKey("raw", key));
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));

  const encrypted = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext),
  );

  const ciphertext = new Uint8Array(IV_LENGTH + encrypted.byteLength);
  ciphertext.set(iv, 0);
  ciphertext.set(encrypted, IV_LENGTH);

  return {
    keyBase64Url: toBase64Url(rawKey),
    ciphertext,
  };
}

/**
 * Decrypts a ciphertext blob using the 256-bit key from the URL #fragment.
 * Throws if the key is invalid or the AES-GCM authentication tag fails (tampering).
 */
export async function decryptDropPayload(
  ciphertext: Uint8Array,
  keyBase64Url: string,
): Promise<DecryptedDropEnvelope> {
  if (ciphertext.byteLength < IV_LENGTH + 16) {
    throw new Error("Ciphertext payload is truncated or corrupted");
  }
  const rawKey = fromBase64Url(keyBase64Url);
  if (rawKey.byteLength !== 32) {
    throw new Error("Decryption key must be 256 bits (32 bytes)");
  }
  const key = await crypto.subtle.importKey(
    "raw",
    rawKey as BufferSource,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  const iv = ciphertext.subarray(0, IV_LENGTH);
  const body = ciphertext.subarray(IV_LENGTH);

  const decryptedBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv as BufferSource },
    key,
    body as BufferSource,
  );
  const plain = new Uint8Array(decryptedBuf);

  if (
    plain.byteLength < 8 ||
    plain[0] !== MAGIC[0] ||
    plain[1] !== MAGIC[1] ||
    plain[2] !== MAGIC[2] ||
    plain[3] !== MAGIC[3]
  ) {
    throw new Error("Decrypted payload has invalid envelope header");
  }
  const view = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
  const metaLen = view.getUint32(4, false);
  if (8 + metaLen > plain.byteLength) {
    throw new Error("Decrypted payload metadata length out of bounds");
  }
  const meta = JSON.parse(textDecoder.decode(plain.subarray(8, 8 + metaLen))) as DropEnvelopeMeta;
  const bytes = plain.subarray(8 + metaLen);
  const text = meta.kind === "text" ? textDecoder.decode(bytes) : null;
  return { meta, bytes, text };
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}
