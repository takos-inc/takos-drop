# Takos Drop

Self-hostable, zero-knowledge encrypted pastebin and temporary file drop (up to 10 MiB) running purely on Takoform Edge v1 (`edge_module_worker`, `edge_sqlite_database`, `edge_object_bucket`, `edge_static_asset_bundle`) with a built-in Streamable-HTTP MCP server (`2025-11-25`).

## Zero-Knowledge Security Model

- **Client-side WebCrypto `AES-256-GCM`**: A fresh 256-bit key and 96-bit random IV are generated inside the browser before upload. Both the payload and envelope metadata (filename, MIME type, language) are encrypted locally.
- **Key stays in the URL `#fragment`**: Share links take the form `https://<host>/d/<id>#k=<base64url-key>`. Browsers never send URL fragments in HTTP requests, so the server never sees the plaintext or decryption key.
- **Atomic burn-after-read**: Downloading a burn-after-read drop uses a single conditional SQLite `UPDATE ... WHERE (max_downloads IS NULL OR downloads < max_downloads) RETURNING ...` statement so concurrent requests can never read a one-time drop twice, followed by immediate deletion from both Edge ObjectBucket and Edge SQLite.
- **Link-preview safe**: Viewing `/d/<id>` fetches non-sensitive metadata first and waits for an explicit **Decrypt & Reveal** click on burn-after-read drops so chat unfurlers cannot accidentally destroy secrets.
- **Lazy expiration cleanup**: Expired drops (`1h`, `24h`, `7d`, `30d`) are rejected on read (`410 Gone`) and swept from both R2 and SQLite in bounded batches.

## MCP Tools (`/mcp`)

Authenticate with `Authorization: Bearer <MCP_AUTH_TOKEN>` (auto-generated via write-only `private_inputs_wo` unless `mcp_allow_unauthenticated = true`), or a Takosumi Interface OAuth access token (`taksrv_*` in the bundled Accounts host, verified via `/oauth/userinfo` for `mcp.invoke`, the exact MCP resource, and Workspace/Capsule binding evidence). OIDC ID tokens only sign in to the browser and cannot invoke MCP. Supports MCP protocol revisions `2025-11-25` and `2025-06-18`.

| Tool | Description |
| --- | --- |
| `create_drop` | Store a drop with `ttl` (`1h`\|`24h`\|`7d`\|`30d`) and optional `burn_after_read`. Defaults to `encrypted: true` expecting base64 client-encrypted ciphertext; agents without a client-side key may explicitly pass `encrypted: false` for a plaintext agent drop (which requires workspace authentication to read). |
| `get_drop_metadata` | Inspect TTL, size, and burn-after-read state without consuming the drop. |
| `list_drops` | List active drops metadata (sweeps expired rows first). |
| `delete_drop` | Permanently delete a drop from both Edge ObjectBucket and Edge SQLite. |

## Deploy with OpenTofu (Takoform Edge v1)

```bash
cd deploy/takoform-edge-v1
tofu init
tofu apply
```

Outputs: `launch_url`, `app_url`, `mcp_url`, `worker_name`, `worker_version_name`, `edge_resource_ids`.

## Local Development & Verification

```bash
env -u NODE_ENV bun install
env -u NODE_ENV bun run check
```

## License

MIT — see [LICENSE](LICENSE).
