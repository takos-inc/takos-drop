import {
  MAX_PLAINTEXT_BYTES,
  decryptDropPayload,
  encryptDropPayload,
  formatBytes,
  fromBase64Url,
  type DecryptedDropEnvelope,
  type DropTtl,
} from "../shared/crypto";

interface DropMetadata {
  id: string;
  kind: "text" | "file";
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

interface AuthStatus {
  authenticated: boolean;
  authMode: "oidc" | "token" | "open" | "locked";
}

const LANGUAGES = [
  "plain",
  "markdown",
  "typescript",
  "javascript",
  "python",
  "go",
  "rust",
  "json",
  "sql",
  "bash",
  "yaml",
  "html",
  "css",
];

const PAGE_SIZE = 50;

const savedTheme =
  (typeof localStorage !== "undefined" && localStorage.getItem("takos-drop-theme")) ||
  (typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light");

const state = {
  auth: null as AuthStatus | null,
  theme: savedTheme === "dark" ? ("dark" as const) : ("light" as const),
  tab: "paste" as "paste" | "file" | "recent",
  mcpModal: false,
  toast: "",
  textContent: "",
  language: "plain",
  selectedFile: null as File | null,
  ttl: "24h" as DropTtl,
  burnAfterRead: false,
  busy: false,
  createdShareUrl: null as string | null,
  createdDeleteToken: null as string | null,
  createdDrop: null as DropMetadata | null,
  recentDrops: [] as DropMetadata[],
  recentTotal: 0,
  recentOffset: 0,
  viewDropId: null as string | null,
  viewKey: "" as string,
  viewMeta: null as DropMetadata | null,
  viewError: null as string | null,
  /** Retained locally after download so wrong-key decrypt errors can be retried without re-fetching. */
  viewCiphertext: null as Uint8Array | null,
  viewDecrypted: null as DecryptedDropEnvelope | null,
  viewPlaintextText: null as string | null,
  viewPlaintextBytes: null as Uint8Array | null,
  viewBurned: false,
};

let toastTimer: number | null = null;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function notify(msg: string): void {
  state.toast = msg;
  render();
  if (toastTimer !== null) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    state.toast = "";
    render();
  }, 2600);
}

function applyTheme(): void {
  document.documentElement.dataset.theme = state.theme;
  try {
    localStorage.setItem("takos-drop-theme", state.theme);
  } catch {
    // ignore
  }
}

async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    notify("Copied to clipboard");
  } catch {
    notify("Select and copy manually");
  }
}

async function apiJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, { credentials: "same-origin", ...init });
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const err = (await res.json()) as { error?: string };
      if (err.error) msg = err.error;
    } catch {
      // ignore
    }
    throw new Error(msg);
  }
  return (await res.json()) as T;
}

function parseRoute(): { dropId: string | null; key: string } {
  const match = /^\/d\/([A-Za-z0-9_-]{12,64})$/u.exec(window.location.pathname);
  const hash = window.location.hash.replace(/^#/u, "");
  const params = new URLSearchParams(hash);
  const key = params.get("k") ?? (hash && !hash.includes("=") ? hash : "");
  return { dropId: match?.[1] ?? null, key };
}

function isValidKeyFormat(key: string): boolean {
  const trimmed = key.trim();
  if (!trimmed) return false;
  try {
    return fromBase64Url(trimmed).byteLength === 32;
  } catch {
    return false;
  }
}

function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string | boolean | (() => void) | ((e: Event) => void)>,
  ...children: (Node | string | null | undefined)[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k.startsWith("on") && typeof v === "function") {
        el.addEventListener(k.slice(2).toLowerCase(), v as EventListener);
      } else if (typeof v === "boolean") {
        if (v) el.setAttribute(k, "");
      } else if (typeof v === "string") {
        el.setAttribute(k, v);
      }
    }
  }
  for (const child of children) {
    if (child == null) continue;
    el.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return el;
}

async function loadRecentDrops(append = false): Promise<void> {
  if (!state.auth?.authenticated) return;
  const offset = append ? state.recentOffset + PAGE_SIZE : 0;
  try {
    const res = await apiJson<{ drops: DropMetadata[]; total: number }>(
      `/api/drops?limit=${PAGE_SIZE}&offset=${offset}`,
    );
    state.recentDrops = append ? [...state.recentDrops, ...res.drops] : res.drops;
    state.recentTotal = res.total;
    state.recentOffset = offset;
  } catch {
    if (!append) state.recentDrops = [];
  }
}

async function createEncryptedDrop(): Promise<void> {
  if (state.busy) return;
  state.busy = true;
  render();
  try {
    let rawBytes: Uint8Array;
    let kind: "text" | "file";
    let meta: { kind: "text" | "file"; filename?: string; mimeType?: string; language?: string };

    if (state.tab === "file") {
      const file = state.selectedFile;
      if (!file) throw new Error("Choose a file first");
      if (file.size > MAX_PLAINTEXT_BYTES) throw new Error("File exceeds 10 MiB limit");
      rawBytes = new Uint8Array(await file.arrayBuffer());
      kind = "file";
      meta = {
        kind: "file",
        filename: file.name,
        mimeType: file.type || "application/octet-stream",
      };
    } else {
      if (!state.textContent.trim()) throw new Error("Enter text or code to encrypt");
      rawBytes = textEncoder.encode(state.textContent);
      if (rawBytes.byteLength > MAX_PLAINTEXT_BYTES) throw new Error("Paste exceeds 10 MiB limit");
      kind = "text";
      meta = { kind: "text", language: state.language };
    }

    const { keyBase64Url, ciphertext } = await encryptDropPayload(rawBytes, meta);

    const res = await fetch("/api/drops", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Drop-Kind": kind,
        "X-Drop-TTL": state.ttl,
        "X-Drop-Burn": state.burnAfterRead ? "1" : "0",
        "X-Drop-Encrypted": "1",
        "X-Drop-Language": kind === "text" ? state.language : "",
      },
      body: ciphertext as unknown as BodyInit,
    });
    if (!res.ok) {
      let msg = `Upload failed (HTTP ${res.status})`;
      try {
        const err = (await res.json()) as { error?: string };
        if (err.error) msg = err.error;
      } catch {
        // ignore
      }
      throw new Error(msg);
    }
    const data = (await res.json()) as { drop: DropMetadata; delete_token: string };
    state.createdDrop = data.drop;
    state.createdDeleteToken = data.delete_token;
    state.createdShareUrl = `${window.location.origin}/d/${data.drop.id}#k=${keyBase64Url}`;
    state.textContent = "";
    state.selectedFile = null;
    await loadRecentDrops(false);
    notify("Encrypted in browser & uploaded");
  } catch (err) {
    notify(err instanceof Error ? err.message : "Encryption failed");
  } finally {
    state.busy = false;
    render();
  }
}

async function fetchAndDecryptView(): Promise<void> {
  if (!state.viewDropId || !state.viewMeta) return;
  if (state.viewMeta.encrypted && !isValidKeyFormat(state.viewKey)) {
    state.viewError =
      "Invalid or missing 256-bit base64url decryption key (#k=...). Enter a valid key before revealing.";
    render();
    return;
  }

  state.busy = true;
  state.viewError = null;
  render();
  try {
    // Reuse already-downloaded ciphertext if user is retrying decryption with a corrected key
    let buf = state.viewCiphertext;
    if (!buf) {
      const res = await fetch(`/api/drops/${encodeURIComponent(state.viewDropId)}/payload`, {
        method: "POST",
        credentials: "same-origin",
      });
      if (!res.ok) {
        let msg = `HTTP ${res.status}`;
        try {
          const err = (await res.json()) as { error?: string };
          if (err.error) msg = err.error;
        } catch {
          // ignore
        }
        throw new Error(msg);
      }
      state.viewBurned = res.headers.get("X-Drop-Burned") === "1";
      buf = new Uint8Array(await res.arrayBuffer());
      if (state.viewMeta.encrypted) {
        state.viewCiphertext = buf;
      }
    }

    if (state.viewMeta.encrypted) {
      state.viewDecrypted = await decryptDropPayload(buf, state.viewKey.trim());
    } else if (state.viewMeta.kind === "file") {
      // Preserve raw binary bytes for unencrypted file drops without UTF-8 decoding
      state.viewPlaintextBytes = buf;
    } else {
      state.viewPlaintextText = textDecoder.decode(buf);
    }
  } catch (err) {
    state.viewError =
      state.viewCiphertext && state.viewMeta.encrypted
        ? "Decryption failed with this key. The ciphertext is kept locally — check the key and retry."
        : err instanceof Error
          ? err.message
          : "Decryption failed";
  } finally {
    state.busy = false;
    render();
  }
}

function triggerBlobDownload(bytes: Uint8Array, filename: string, mimeType: string): void {
  const blob = new Blob([bytes as unknown as BlobPart], {
    type: mimeType || "application/octet-stream",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename || "drop.bin";
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function renderTopbar(): HTMLElement {
  return h(
    "header",
    { class: "topbar" },
    h(
      "div",
      { class: "row" },
      h(
        "a",
        { class: "brand-id", href: "/" },
        h("img", { src: "/icon.svg", alt: "Takos Drop" }),
        h("span", {}, "Takos Drop"),
      ),
      h("span", { class: "zk-pill" }, "AES-256-GCM in browser · Key stays in #fragment"),
    ),
    h(
      "div",
      { class: "row" },
      h(
        "button",
        {
          class: "btn btn-sm",
          type: "button",
          onClick: () => {
            state.mcpModal = true;
            render();
          },
        },
        "MCP",
      ),
      h(
        "button",
        {
          class: "btn btn-sm",
          type: "button",
          onClick: () => {
            state.theme = state.theme === "dark" ? "light" : "dark";
            render();
          },
        },
        state.theme === "dark" ? "☀ Light" : "☾ Dark",
      ),
      state.auth?.authenticated && state.auth.authMode !== "open"
        ? h(
            "button",
            {
              class: "btn btn-sm",
              type: "button",
              onClick: () => {
                void apiJson("/api/auth/logout", { method: "POST" }).then(() => boot());
              },
            },
            "Sign out",
          )
        : null,
    ),
  );
}

function renderDropViewer(): HTMLElement {
  if (state.viewError && !state.viewMeta) {
    return h(
      "div",
      { class: "card" },
      h("h2", { class: "m-0" }, "Drop Unavailable"),
      h("p", { class: "muted" }, state.viewError),
      h("a", { class: "btn btn-primary no-underline fit-content", href: "/" }, "Create New Drop"),
    );
  }

  const meta = state.viewMeta;
  if (!meta) {
    return h("div", { class: "card" }, h("div", { class: "muted" }, "Loading drop metadata..."));
  }

  if (state.viewDecrypted) {
    const dec = state.viewDecrypted;
    return h(
      "div",
      { class: "card" },
      h(
        "div",
        { class: "row between" },
        h(
          "div",
          { class: "row" },
          h("span", { class: "zk-pill" }, "Decrypted locally (AES-256-GCM)"),
          dec.meta.language ? h("span", { class: "muted mono" }, dec.meta.language) : null,
          state.viewBurned ? h("span", { class: "danger-pill" }, "Burned on server") : null,
        ),
        h(
          "div",
          { class: "row" },
          dec.text !== null
            ? h(
                "button",
                {
                  class: "btn btn-sm btn-primary",
                  type: "button",
                  onClick: () => void copyText(dec.text!),
                },
                "Copy Text",
              )
            : h(
                "button",
                {
                  class: "btn btn-sm btn-accent",
                  type: "button",
                  onClick: () =>
                    triggerBlobDownload(
                      dec.bytes,
                      dec.meta.filename || `drop-${meta.id}.bin`,
                      dec.meta.mimeType || "application/octet-stream",
                    ),
                },
                `Download ${dec.meta.filename || "file"} (${formatBytes(dec.bytes.byteLength)})`,
              ),
          h("a", { class: "btn btn-sm no-underline", href: "/" }, "New Drop"),
        ),
      ),
      dec.text !== null
        ? h("pre", { class: "code-view" }, dec.text)
        : h(
            "div",
            { class: "dropzone" },
            h("div", { class: "fw-600" }, dec.meta.filename || "Encrypted File"),
            h(
              "div",
              { class: "muted" },
              `${dec.meta.mimeType || "application/octet-stream"} · ${formatBytes(dec.bytes.byteLength)}`,
            ),
          ),
    );
  }

  if (state.viewPlaintextBytes !== null) {
    const fname = meta.filename || `drop-${meta.id}.bin`;
    return h(
      "div",
      { class: "card" },
      h(
        "div",
        { class: "row between" },
        h(
          "div",
          { class: "row" },
          h("span", { class: "amber-pill" }, "Unencrypted Agent File Drop"),
          state.viewBurned ? h("span", { class: "danger-pill" }, "Burned on server") : null,
        ),
        h(
          "button",
          {
            class: "btn btn-sm btn-accent",
            type: "button",
            onClick: () => triggerBlobDownload(state.viewPlaintextBytes!, fname, meta.content_type),
          },
          `Download ${fname} (${formatBytes(state.viewPlaintextBytes.byteLength)})`,
        ),
      ),
      h(
        "div",
        { class: "dropzone" },
        h("div", { class: "fw-600" }, fname),
        h("div", { class: "muted" }, `${meta.content_type} · ${formatBytes(state.viewPlaintextBytes.byteLength)}`),
      ),
    );
  }

  if (state.viewPlaintextText !== null) {
    return h(
      "div",
      { class: "card" },
      h(
        "div",
        { class: "row between" },
        h(
          "div",
          { class: "row" },
          h("span", { class: "amber-pill" }, "Unencrypted Agent Drop"),
          state.viewBurned ? h("span", { class: "danger-pill" }, "Burned on server") : null,
        ),
        h(
          "button",
          {
            class: "btn btn-sm btn-primary",
            type: "button",
            onClick: () => void copyText(state.viewPlaintextText!),
          },
          "Copy",
        ),
      ),
      h("pre", { class: "code-view" }, state.viewPlaintextText),
    );
  }

  const isLimited = meta.burn_after_read || meta.max_downloads !== null;
  const keyInput = h("input", {
    class: "input mono key-input",
    placeholder: "Paste 256-bit base64url decryption key (normally in #k=...)",
    value: state.viewKey,
  });
  keyInput.addEventListener("input", () => {
    state.viewKey = keyInput.value;
  });

  return h(
    "div",
    { class: "card" },
    h(
      "div",
      { class: "row between" },
      h("h2", { class: "m-0" }, meta.kind === "file" ? "Encrypted File Drop" : "Encrypted Paste"),
      meta.burn_after_read
        ? h("span", { class: "danger-pill" }, "Burn after read · Self-destructs on reveal")
        : isLimited
          ? h(
              "span",
              { class: "amber-pill" },
              `Download limit: ${meta.remaining_downloads} remaining`,
            )
          : h("span", { class: "zk-pill" }, meta.encrypted ? "Zero-Knowledge" : "Agent Drop"),
    ),
    h(
      "div",
      { class: "muted" },
      `Size: ${formatBytes(meta.byte_size)} · Expires: ${new Date(meta.expires_at).toLocaleString()} · Downloads: ${meta.downloads}${meta.max_downloads ? ` / ${meta.max_downloads}` : ""}`,
    ),
    meta.encrypted && (!isValidKeyFormat(state.viewKey) || state.viewCiphertext !== null)
      ? keyInput
      : null,
    state.viewError ? h("div", { class: "text-danger" }, state.viewError) : null,
    h(
      "div",
      { class: "row" },
      h(
        "button",
        {
          class: "btn btn-accent",
          type: "button",
          disabled: state.busy,
          onClick: () => void fetchAndDecryptView(),
        },
        state.busy
          ? "Decrypting..."
          : state.viewCiphertext
            ? "Retry Local Decryption"
            : meta.burn_after_read
              ? "Decrypt & Reveal (Burns Drop)"
              : isLimited
                ? "Decrypt & Consume 1 Download"
                : meta.encrypted
                  ? "Decrypt & Open"
                  : "Open Drop",
      ),
    ),
  );
}

function renderAuthGate(): HTMLElement {
  const mode = state.auth?.authMode ?? "locked";
  let tokenVal = "";
  const errEl = h("div", { class: "text-danger" });
  return h(
    "div",
    { class: "auth-gate" },
    h(
      "div",
      { class: "brand-id" },
      h("img", { src: "/icon.svg", alt: "Takos Drop" }),
      h("span", {}, "Takos Drop"),
    ),
    h(
      "p",
      { class: "muted" },
      mode === "oidc"
        ? "Sign in with Takosumi Accounts to create and manage encrypted drops."
        : mode === "token"
          ? "Enter your workspace access token to create drops."
          : "Authentication is required to create drops on this instance.",
    ),
    mode === "oidc"
      ? h("a", { class: "btn btn-primary no-underline", href: "/api/auth/login" }, "Sign in with Takosumi Accounts")
      : mode === "token"
        ? h(
            "form",
            {
              class: "stack-sm",
              onSubmit: (e: Event) => {
                e.preventDefault();
                void apiJson("/api/auth/token-login", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ token: tokenVal }),
                })
                  .then(() => boot())
                  .catch((err) => {
                    errEl.textContent = err instanceof Error ? err.message : "Failed";
                  });
              },
            },
            (() => {
              const inp = h("input", {
                class: "input",
                type: "password",
                placeholder: "Access token",
              });
              inp.addEventListener("input", () => {
                tokenVal = inp.value;
              });
              return inp;
            })(),
            h("button", { class: "btn btn-primary", type: "submit" }, "Unlock"),
            errEl,
          )
        : null,
  );
}

function renderMcpModal(): HTMLElement {
  const mcpUrl = `${window.location.origin}/mcp`;
  return h(
    "div",
    {
      class: "modal-backdrop",
      onClick: (e: Event) => {
        if (e.target === e.currentTarget) {
          state.mcpModal = false;
          render();
        }
      },
    },
    h(
      "div",
      { class: "modal" },
      h(
        "div",
        { class: "modal-header" },
        h("span", {}, "MCP Server (Streamable HTTP 2025-11-25)"),
        h(
          "button",
          {
            class: "btn btn-sm",
            type: "button",
            onClick: () => {
              state.mcpModal = false;
              render();
            },
          },
          "Close",
        ),
      ),
      h(
        "div",
        { class: "modal-body" },
        h("div", { class: "muted" }, "Endpoint URL:"),
        h("div", { class: "mono-box" }, mcpUrl),
        h(
          "div",
          { class: "muted" },
          "Tools: create_drop, get_drop_metadata, list_drops, delete_drop. By default create_drop expects client-encrypted base64 ciphertext (encrypted: true); agents without client-side keys can explicitly pass encrypted: false.",
        ),
      ),
    ),
  );
}

function render(): void {
  applyTheme();
  const root = document.getElementById("app");
  if (!root) return;

  const nodes: HTMLElement[] = [renderTopbar()];

  if (state.viewDropId) {
    nodes.push(h("main", { class: "container" }, renderDropViewer()));
  } else if (!state.auth) {
    nodes.push(h("div", { class: "muted center-auto" }, "Loading..."));
  } else if (!state.auth.authenticated) {
    nodes.push(renderAuthGate());
  } else {
    const containerChildren: HTMLElement[] = [];

    if (state.createdShareUrl && state.createdDrop) {
      containerChildren.push(
        h(
          "div",
          { class: "share-box" },
          h(
            "div",
            { class: "row between" },
            h("strong", {}, "Zero-Knowledge Share Link Ready"),
            h(
              "button",
              {
                class: "btn btn-sm btn-accent",
                type: "button",
                onClick: () => void copyText(state.createdShareUrl!),
              },
              "Copy Share Link",
            ),
          ),
          h("div", { class: "mono-box" }, state.createdShareUrl),
          h(
            "div",
            { class: "muted" },
            `The decryption key lives exclusively after #k= and is never transmitted to the server. Expires ${new Date(state.createdDrop.expires_at).toLocaleString()}.`,
          ),
          state.createdDeleteToken
            ? h(
                "div",
                { class: "row between" },
                h("span", { class: "muted mono" }, `Delete token: ${state.createdDeleteToken}`),
                h(
                  "button",
                  {
                    class: "btn btn-sm",
                    type: "button",
                    onClick: () => void copyText(state.createdDeleteToken!),
                  },
                  "Copy Delete Token",
                ),
              )
            : null,
        ),
      );
    }

    const tabs = h(
      "div",
      { class: "tabs" },
      h(
        "button",
        {
          class: `btn${state.tab === "paste" ? " btn-active" : ""}`,
          type: "button",
          onClick: () => {
            state.tab = "paste";
            render();
          },
        },
        "Encrypted Paste",
      ),
      h(
        "button",
        {
          class: `btn${state.tab === "file" ? " btn-active" : ""}`,
          type: "button",
          onClick: () => {
            state.tab = "file";
            render();
          },
        },
        "Encrypted File Drop (<= 10 MiB)",
      ),
      h(
        "button",
        {
          class: `btn${state.tab === "recent" ? " btn-active" : ""}`,
          type: "button",
          onClick: () => {
            state.tab = "recent";
            void loadRecentDrops(false).then(render);
          },
        },
        `Active Drops (${state.recentTotal})`,
      ),
    );

    if (state.tab === "recent") {
      const recentCardChildren: (HTMLElement | null)[] = [
        tabs,
        state.recentDrops.length === 0
          ? h("div", { class: "muted" }, "No active drops.")
          : h(
              "table",
              { class: "drops-table" },
              h(
                "thead",
                {},
                h(
                  "tr",
                  {},
                  h("th", {}, "ID"),
                  h("th", {}, "Type"),
                  h("th", {}, "Size"),
                  h("th", {}, "Policy"),
                  h("th", {}, "Expires"),
                  h("th", {}, "Actions"),
                ),
              ),
              h(
                "tbody",
                {},
                ...state.recentDrops.map((d) =>
                  h(
                    "tr",
                    {},
                    h("td", { class: "mono" }, d.id),
                    h("td", {}, d.encrypted ? `${d.kind} (E2E)` : `${d.kind} (Agent)`),
                    h("td", {}, formatBytes(d.byte_size)),
                    h(
                      "td",
                      {},
                      d.burn_after_read
                        ? "Burn after read"
                        : d.max_downloads
                          ? `${d.downloads} / ${d.max_downloads}`
                          : `${d.downloads} views`,
                    ),
                    h("td", { class: "muted" }, new Date(d.expires_at).toLocaleString()),
                    h(
                      "td",
                      {},
                      h(
                        "button",
                        {
                          class: "btn btn-sm btn-danger",
                          type: "button",
                          onClick: () => {
                            void apiJson(`/api/drops/${encodeURIComponent(d.id)}`, {
                              method: "DELETE",
                            }).then(async () => {
                              await loadRecentDrops(false);
                              notify("Deleted drop");
                            });
                          },
                        },
                        "Delete",
                      ),
                    ),
                  ),
                ),
              ),
            ),
        state.recentDrops.length < state.recentTotal
          ? h(
              "div",
              { class: "load-more-row" },
              h(
                "button",
                {
                  class: "btn btn-sm",
                  type: "button",
                  onClick: () => void loadRecentDrops(true).then(render),
                },
                `Load more (${state.recentDrops.length} / ${state.recentTotal})`,
              ),
            )
          : null,
      ];
      containerChildren.push(h("div", { class: "card" }, ...recentCardChildren));
    } else {
      const ttlSelect = h(
        "select",
        { class: "select" },
        ...(["1h", "24h", "7d", "30d"] as DropTtl[]).map((opt) =>
          h("option", { value: opt, selected: state.ttl === opt }, `TTL: ${opt}`),
        ),
      );
      ttlSelect.addEventListener("change", () => {
        state.ttl = ttlSelect.value as DropTtl;
      });

      const langSelect = h(
        "select",
        { class: "select" },
        ...LANGUAGES.map((lang) =>
          h("option", { value: lang, selected: state.language === lang }, `Syntax: ${lang}`),
        ),
      );
      langSelect.addEventListener("change", () => {
        state.language = langSelect.value;
      });

      const burnCheckbox = h("input", { type: "checkbox", checked: state.burnAfterRead });
      burnCheckbox.addEventListener("change", () => {
        state.burnAfterRead = burnCheckbox.checked;
      });

      let bodyControl: HTMLElement;
      if (state.tab === "paste") {
        const textarea = h("textarea", {
          class: "textarea paste-editor",
          placeholder:
            "Paste code, secrets, or notes here. Encrypted with AES-256-GCM inside your browser before upload...",
        });
        textarea.value = state.textContent;
        textarea.addEventListener("input", () => {
          state.textContent = textarea.value;
        });
        bodyControl = textarea;
      } else {
        const fileInput = h("input", { type: "file" });
        fileInput.addEventListener("change", () => {
          state.selectedFile = fileInput.files?.[0] ?? null;
          render();
        });
        bodyControl = h(
          "div",
          { class: "dropzone" },
          h(
            "div",
            { class: "fw-600" },
            state.selectedFile
              ? `${state.selectedFile.name} (${formatBytes(state.selectedFile.size)})`
              : "Choose a file up to 10 MiB",
          ),
          h("div", { class: "muted" }, "File bytes and filename are encrypted locally before upload."),
          fileInput,
        );
      }

      containerChildren.push(
        h(
          "div",
          { class: "card" },
          tabs,
          bodyControl,
          h(
            "div",
            { class: "row between" },
            h(
              "div",
              { class: "row" },
              ttlSelect,
              state.tab === "paste" ? langSelect : null,
              h("label", { class: "row burn-label" }, burnCheckbox, "Burn after read"),
            ),
            h(
              "button",
              {
                class: "btn btn-accent",
                type: "button",
                disabled: state.busy,
                onClick: () => void createEncryptedDrop(),
              },
              state.busy ? "Encrypting & Uploading..." : "Encrypt & Create Drop",
            ),
          ),
        ),
      );
    }

    nodes.push(h("main", { class: "container" }, ...containerChildren));
  }

  if (state.mcpModal) nodes.push(renderMcpModal());
  if (state.toast) nodes.push(h("div", { class: "toast" }, state.toast));
  root.replaceChildren(...nodes);
}

async function boot(): Promise<void> {
  applyTheme();
  const route = parseRoute();
  state.viewDropId = route.dropId;
  state.viewKey = route.key;
  state.auth = await apiJson<AuthStatus>("/api/auth/status");

  if (state.viewDropId) {
    try {
      const metaRes = await apiJson<{ drop: DropMetadata }>(
        `/api/drops/${encodeURIComponent(state.viewDropId)}`,
      );
      state.viewMeta = metaRes.drop;
      render();
      // Auto-fetch ONLY when NOT download-limited AND key (if encrypted) passes 32-byte pre-validation (P1-11)!
      const isLimited = metaRes.drop.burn_after_read || metaRes.drop.max_downloads !== null;
      if (!isLimited && (!metaRes.drop.encrypted || isValidKeyFormat(state.viewKey))) {
        await fetchAndDecryptView();
      }
    } catch (err) {
      state.viewError = err instanceof Error ? err.message : "Drop not found or expired";
      render();
    }
    return;
  }

  if (state.auth.authenticated) {
    await loadRecentDrops(false);
  }
  render();
}

void boot();
