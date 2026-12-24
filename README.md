<h1 align="center"><img src="web/public/favicon.svg" width="40" alt="" align="top"> repass</h1>

repass is a self-hosted service for sharing secrets and files. The browser or the CLI encrypts everything (AES-256-GCM) before upload, and the key travels only in the link's `#fragment`, so the server stores ciphertext it can't decrypt.

Demo: <https://pass.jarvis.lt>

<p align="center"><img src="docs/screenshot.png" width="900" alt="repass: a secret typed into the share form, and the one-time link and private status link it creates"></p>

- Text and files up to 100 MB, one-time or readable until expiry (1 hour, 1 day, 1 week, or a custom expiry up to 30 days).
- An optional extra password (Argon2id). After 10 wrong passwords the secret is burned.
- An optional link/key split, so the link and the key can travel over different channels.
- A status page for the creator, with a burn button.
- Secret requests: you send someone a link, they encrypt the answer to your key.
- Optional OIDC login and API tokens, email notifications, a signed webhook, a JSON audit log, Prometheus metrics, rate limits, built-in TLS.
- Web UI in English and German, following the browser's language.
- A single binary with no external services: SQLite and local disk.

## Why repass

How repass compares with similar self-hosted tools, based on each project's own documentation as of December 2026. Corrections are welcome.

| | repass | Yopass | PrivateBin | OneTimeSecret |
|---|---|---|---|---|
| Encrypted before it leaves the browser | Yes | Yes | Yes | No, the server encrypts |
| Files | Up to 100 MB (configurable) | Up to 1 MB; larger with a paid license | Off by default; 10 MB per paste by default | No, text only |
| Secret requests (someone sends you a secret encrypted to your key) | Yes | Paid license | No | No |
| Key can travel apart from the link | Yes | Yes | No (optional password) | No (optional passphrase) |
| What you run | One Go binary; SQLite and local disk | Go server plus Memcached or Redis | PHP app on a web server | Ruby app plus Redis |
| OIDC login | Yes | Paid license | No | Yes |
| Audit log | Yes (JSON lines) | Paid license | No | Not documented |

## Running

### Docker

```sh
docker run -d --name repass -p 8080:8080 -v repass-data:/data --stop-timeout 30 \
  -e REPASS_PUBLIC_URL=https://secrets.example.com \
  ghcr.io/evici/repass
```

Each release publishes the image to GitHub Container Registry for linux/amd64 and linux/arm64, tagged `latest`, the full version (e.g. `0.1.4`), and the minor version (e.g. `0.1`). Use a version tag such as `ghcr.io/evici/repass:0.1` to choose when to upgrade.

To build the image from source instead, run `docker build -t repass .` and use `repass` as the image name.

The image is distroless, runs as `nonroot` (uid 65532), and keeps all state in the `/data` volume. If you bind-mount a host directory instead of a named volume, make it writable by uid 65532.

On SIGTERM the server stops accepting connections and gives in-flight requests up to 25 seconds to finish. `docker stop` waits only 10 seconds by default, which is why the command above sets `--stop-timeout 30`: it lets large uploads finish.

### Binaries

Release archives contain `repass-server` and the `repass` CLI for Linux, macOS, and Windows on amd64 and arm64.

```sh
repass-server --data-dir /var/lib/repass --public-url https://secrets.example.com
```

### Building from source

Needs Go 1.27, Node 26, and pnpm 12.

```sh
make build     # web app + bin/repass-server + bin/repass
make test      # Go and web unit tests
make lint
make e2e       # Playwright, against the built server
```

## Configuration

Every flag can also be set with an environment variable: `REPASS_` plus the flag name in upper case, with `-` replaced by `_` (for example `--rate-limit-create` is `REPASS_RATE_LIMIT_CREATE`). A flag on the command line wins over the environment. Pass secrets (`--api-token`, `--oidc-client-secret`, `--webhook-secret`, `--smtp-password`) through the environment: command-line flags are visible to other users in `ps`.

| Flag | Default | Meaning |
|---|---|---|
| `--address` | all interfaces | Listen address. |
| `--port` | `8080` | Listen port. |
| `--public-url` | | External base URL, e.g. `https://secrets.example.com`. Needed for OIDC and for the cross-origin check behind a proxy. |
| `--data-dir` | `data` (`/data` in Docker) | Database and encrypted files. |
| `--max-text-bytes` | `65536` | Largest text envelope, in bytes. |
| `--max-file-bytes` | `104857600` | Largest file, in bytes. |
| `--allow-custom-expiry` | `true` | Accept expiry values other than the presets. |
| `--max-expiry` | `30d` | Longest custom expiry, e.g. `30d` or `12h`. |
| `--require-auth` | `false` | Creating secrets and requests needs a login or an API token. Opening never does. |
| `--oidc-issuer` | | OIDC issuer URL. Enables login. |
| `--oidc-client-id` | | OIDC client ID. |
| `--oidc-client-secret` | | OIDC client secret. |
| `--oidc-allowed-domains` | any | Comma-separated email domains allowed to log in. With `--require-auth` and none set, any account at the identity provider can create secrets; the server warns at startup. |
| `--oidc-email-claim` | `email` | ID token claim holding the email. `email_verified` is checked only for `email`; for another claim (e.g. `preferred_username` on Entra ID), use one users can't edit. |
| `--api-token` | | Comma-separated API tokens as `name:secret`. The name is recorded as the actor. Each secret must be unique and at least 32 characters (e.g. `openssl rand -hex 32`). |
| `--audit-log` | stdout | File to append the JSON audit log to. |
| `--webhook-url` | | URL to POST every event to (auth denials capped per client IP). Needs `--webhook-secret`. |
| `--webhook-secret` | | HMAC-SHA256 key for the `Repass-Signature` header. |
| `--smtp-host` | | SMTP relay. Enables the "notify me" option for logged-in users. |
| `--smtp-port` | `587` | SMTP port. STARTTLS is used when the relay offers it. |
| `--smtp-username` | | SMTP username (AUTH PLAIN, sent only over TLS or to localhost). |
| `--smtp-password` | | SMTP password. |
| `--smtp-from` | | Sender address, e.g. `repass <repass@example.com>`. Required with `--smtp-host`. |
| `--trusted-proxies` | | Comma-separated proxy IPs or CIDRs whose `X-Forwarded-For` is trusted. |
| `--rate-limit-create` | `30` | Creates (secrets, requests, answers) per client IP per minute; `0` disables. |
| `--rate-limit-open` | `60` | Opens per client IP per minute; `0` disables. |
| `--tls-cert`, `--tls-key` | | PEM certificate and key. Serves HTTPS (TLS 1.2+). |
| `--acme-domain` | | Comma-separated domains to get Let's Encrypt certificates for. Cached in `<data-dir>/acme`. |
| `--acme-email` | | Contact email for the ACME account. |
| `--metrics-address` | off | Address to serve `/metrics` on, e.g. `127.0.0.1:9090`. It has no auth, so bind it to loopback or a private network. |

`GET /healthz` returns 200 when the server is up.

## TLS and reverse proxies

Pick one:

- **Behind a reverse proxy** (nginx, Caddy, Traefik). Terminate TLS at the proxy, set `--public-url` to the external URL, and set `--trusted-proxies` to the proxy's address so rate limits and the audit log see the real client IP. Without it, every client shares the proxy's rate-limit bucket and its cap on logged auth denials. The proxy must accept request bodies of at least 5 MB (file uploads are sent in parts of about 4 MB); nginx's default `client_max_body_size` of 1 MB is too small:

  ```nginx
  location / {
      proxy_pass http://127.0.0.1:8080;
      proxy_set_header Host $host;
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      client_max_body_size 8m;
  }
  ```

- **Your own certificate:** `--tls-cert` and `--tls-key`.
- **Let's Encrypt:** `--acme-domain secrets.example.com --acme-email you@example.com --port 443`. It uses the TLS-ALPN-01 challenge, so the server must be reachable from the internet on port 443. There is no port-80 listener. In Docker, leave out `--port 443` and publish the container's port 8080 as 443: `-p 443:8080`.

## Notifications, webhook, audit log

- **Email:** logged-in creators can opt in to an email when their secret is first opened or their request is answered. The email holds only the secret's id hash and the time.
- **Webhook:** every event is POSTed as JSON to `--webhook-url` with `Repass-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, t + "." + body)>`. Failed deliveries are retried 3 times with backoff.
- **Audit log:** one JSON line per create, open, burn, expiry, request event, login, logout, and auth denial, with `ts, event, id_hash, actor, ip, one_time, has_file, expires_at` (and `reason` for burns and denials). No raw ids, tokens, or ciphertext. Auth denials are capped per client IP (a burst of 10, then 10 a minute); metrics still count them all. The webhook gets the same events.
- **Metrics:** `repass_events_total{event=…}` and the `repass_http_request_duration_seconds` histogram.

The webhook and email queues live in memory: deliveries still pending when the server stops are lost.

## Security model

The server never sees the key, so it can't read secrets, but you still trust it in two ways. It serves the web app, so a compromised server could serve code that leaks secrets; the CLI avoids this. And the 10-wrong-password limit holds only while the server is honest: whoever holds both the link and the server's data can guess passwords offline. The server also sees file sizes, whether a secret has a password, and client IPs. See "Security properties and limits" in [SPEC.md](SPEC.md).

## Limits

- **Single instance only.** State is in SQLite and on local disk. Don't run two servers on the same data directory or behind one load balancer.
- No resumable uploads.

## CLI

```sh
export REPASS_URL=https://secrets.example.com
export REPASS_TOKEN=...            # only if the server needs auth to create

echo 'hunter2' | repass send                     # prints the link
repass send report.pdf --expiry 1w --keep        # readable until expiry
repass send key.pem --password --split           # asks for a password; prints link and key apart
repass get 'https://secrets.example.com/s/…#…'   # prints the text or saves the file
repass get LINK --key KEY -o out.pdf
```

Links made by the CLI open in the browser and the other way round.

On Windows, password prompts need a console: Command Prompt, PowerShell, or Windows Terminal. In Git Bash's mintty, run the CLI through `winpty` (`winpty repass get …`).

## Contributing

Bug reports and pull requests are welcome. Small fixes can go straight to a pull request; for a new feature, a new dependency or a change to the cryptography or API, please open an issue first. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to build, test and submit changes.

Found a vulnerability? Please report it privately, as described in [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
