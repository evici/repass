# Operations

How to try repass locally and run it for one organization. All flags are in the [README](../README.md#configuration); what each state and event means is in [lifecycle.md](lifecycle.md).

## Local demo

This page describes the current source, so build it from this checkout. The CLI in v0.1.7-rc.1 and earlier lacks options used here.

```sh
make build
./bin/repass-server --address 127.0.0.1 --data-dir "$(mktemp -d)"
```

In a second terminal, in the same directory:

```sh
export REPASS_URL=http://127.0.0.1:8080
link=$(echo 'demo only' | ./bin/repass send --no-status) &&
  printf '%s\n' "$link" | ./bin/repass get -
```

This prints `demo only`. The web UI is at <http://127.0.0.1:8080>. Browsers allow the encryption it needs only over HTTPS or on the local machine, so don't share this address over plain HTTP.

## Production

The example runs one server behind nginx on the same host. Replace the host names and paths.

### Server

Put the settings in `/etc/repass/env`:

```ini
REPASS_ADDRESS=127.0.0.1
REPASS_PUBLIC_URL=https://secrets.example.com
REPASS_TRUSTED_PROXIES=127.0.0.1
REPASS_DATA_DIR=/var/lib/repass
REPASS_AUDIT_LOG=/var/log/repass/audit.jsonl
REPASS_METRICS_ADDRESS=127.0.0.1:9090
REPASS_REQUIRE_AUTH=true
REPASS_OIDC_ISSUER=https://idp.example.com
REPASS_OIDC_CLIENT_ID=repass
REPASS_OIDC_ALLOWED_DOMAINS=example.com
```

Have your secret manager write `REPASS_OIDC_CLIENT_SECRET` and any other secrets to `/run/repass-secrets/env`, readable only by root, before the service starts. Keep them out of the unit, command line, image, and deployment logs.

```ini
[Unit]
Wants=network-online.target
After=network-online.target

[Service]
User=repass
EnvironmentFile=/etc/repass/env
EnvironmentFile=/run/repass-secrets/env
ExecStart=/usr/local/bin/repass-server
StateDirectory=repass
StateDirectoryMode=0700
LogsDirectory=repass
LogsDirectoryMode=0700
TimeoutStopSec=30
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

At startup the server logs one `policy:` line with switches and counts, and a `warning:` line for each risky combination. Resolve every warning before you let users in. The absence of warnings doesn't prove that the proxy or identity provider is set up correctly.

**Only one running server may own the data directory.** Stop the old process before starting its replacement; don't do rolling deployments. An upgrade may migrate the database, and there is no downgrade: the server refuses to start on a database from a newer version, but v0.1.7-rc.1 and earlier start without this check. Test the upgrade on synthetic data first.

### Who can create and open

- Use your own tenant's issuer URL, not a shared multi-tenant one. Register `https://secrets.example.com/auth/callback` as the redirect URL.
- `--oidc-allowed-domains` matches the email's exact domain. To allow only some people in that domain, assign them to the application at the identity provider.
- The default `email` claim must come with `email_verified`. If you change `--oidc-email-claim`, choose a claim users can't edit, because repass doesn't check whether it is verified.
- Login restricts who can create. **Anyone with a complete link can open it, and anyone with a request link can answer it.** Confirm who the other person is through a separate, trusted channel.

### HTTPS proxy

```nginx
server {
    listen 80;
    server_name secrets.example.com;
    access_log off;
    error_log /dev/null emerg;
    return 301 https://secrets.example.com$request_uri;
}

server {
    listen 443 ssl;
    server_name secrets.example.com;
    ssl_certificate     /etc/ssl/repass/fullchain.pem;
    ssl_certificate_key /etc/ssl/repass/key.pem;

    access_log off;
    error_log /dev/null emerg;
    gzip off;

    client_max_body_size 8m;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;

    location / {
        proxy_pass http://127.0.0.1:8080;
    }
    location /assets/ {
        proxy_pass http://127.0.0.1:8080;
        gzip on;
        gzip_types text/css text/javascript application/javascript;
    }
}
```

- **Client IP:** the proxy replaces `X-Forwarded-For` with the address it sees, so a client can't forge it. repass reads no other forwarding header. Trust only the proxy's exact address. With another proxy or a CDN in front, set up its real client address first.
- **Logs:** request paths contain raw secret ids, the OIDC callback's query contains a login code, and headers contain tokens. nginx error logs repeat the request line, so both logs are off here. Check the same for CDNs, load balancers, tracing, and error reporting.
- **Redirects:** browsers keep the `#fragment`, which holds the key, across redirects. Never redirect repass links to another host. A redirect from HTTP protects only the next request; the first one already exposed the path.
- **Compression:** compress only `/assets/`, never API or login responses.
- **Buffering:** a one-time file is deleted once the server has sent its last byte. With `proxy_buffering on`, that can be before the recipient has it.

Before opening the service, check from another machine that:

- the certificate is valid,
- an anonymous create is refused, and an account outside your domain can't log in,
- the audit log shows the real client IP, even when the client sends its own `X-Forwarded-For`,
- ports 8080 and 9090 are unreachable,
- a test link's id appears in no proxy log, including after a failed request.

### Monitoring

`/metrics` has no login, so keep it on loopback or a private network.

| Signal | Meaning |
|---|---|
| `repass_cleanup_oldest_overdue_seconds` keeps rising | Encrypted files aren't being deleted. Check the disk and permissions. The series is missing from a scrape that couldn't read it. |
| `repass_cleanup_errors_total` rises | A sweep, backlog cleanup, or age read failed. `operation` says which. |
| `repass_notify_dropped_total` or `repass_notify_failed_total` rises | Webhook events or emails are lost. `queue` says which. |
| `repass_notify_oldest_pending_seconds` keeps rising | The webhook receiver or mail relay is slow or down. |
| `audit:` in the server log | An audit line couldn't be written. The user's action still went through. |

Webhook and email delivery is best effort. Each has its own in-memory queue, with room for 1,000 waiting items plus one being delivered; new items are dropped while it is full. A delivery gets up to four attempts, then is given up. A stop or crash loses what is pending, and these losses aren't in the counters, which restart at 0. Use the audit log, not the webhook, as the record.

### Audit log

It contains login emails, token names, and client IPs. Decide who may read it and how long you keep it, and apply that to every copy.

repass neither rotates nor deletes the file, and keeps it open. After renaming it, restart the server. `copytruncate` avoids the restart but can lose lines written during the copy. Burning a secret doesn't remove its audit lines.

## Backup and restore

**After losing data, prefer a new, empty data directory.** Old links stop working, users log in again, and senders share again what is still needed.

A restored snapshot doesn't know what happened after it was taken. **A one-time secret opened or burned since then can be opened again.** Wrong-password counts go back too, which allows more guesses. repass has no command to reconcile this, and editing the database is unsupported.

Put a snapshot back in service only if you can prove that the server was stopped before the snapshot and never ran on that data again. Otherwise start empty. A quiet audit log is not proof: lines can be lost, and wrong passwords aren't logged individually.

If you still need backups:

1. Stop the server, then copy the whole data directory: `repass.db`, any `repass.db-wal` and `repass.db-shm`, and `files/`. Copying a running server's files can give an inconsistent snapshot. Once you start the server again, this copy is only for isolated inspection and rehearsal.
2. Protect the copy like the original. It holds ciphertext, emails, and, with `--acme-domain`, the certificate's private key. Deleting a secret doesn't delete it from backups.
3. Restore into an empty directory on an isolated host that users and the proxy can't reach, without the webhook or SMTP settings.
4. Invalidate old sessions by keeping it isolated for at least 12 hours after the snapshot was taken. By then every login session in it has expired, including those that were logged out later. No command ends all sessions.

Rehearse with synthetic data. Before the snapshot, create secrets in each state: pending, available, opened, burned, and expired. Add a one-time secret that you open only after the snapshot. In the isolated copy:

- the first five must have the right state, or have expired in the meantime (a status link stops working 24 hours after expiry),
- the last one opens again. This is the failure your procedure must keep away from users: the rehearsal passes only if this copy never goes into service.

## Verify a release

Check the archive and the image before deploying them. This example uses `v0.1.7-rc.1` only to show the provenance check; that release lacks some of the behavior described on this page. Replace the tag with the release you chose, and the commit with the one you reviewed for it.

```sh
(
  set -eu # stop at the first failure
  TAG=v0.1.7-rc.1
  COMMIT=1cffd8e1be297c50aba7a0c3be7835b0fd8eb643
  IMAGE=ghcr.io/evici/repass

  verify() {
    gh attestation verify "$1" --repo evici/repass \
      --signer-workflow evici/repass/.github/workflows/release.yml \
      --source-ref "refs/tags/$TAG" --source-digest "$COMMIT" \
      --deny-self-hosted-runners
  }

  DIR=$(mktemp -d) # a fresh directory, so no old file is checked by mistake
  cd "$DIR"
  gh release download "$TAG" --repo evici/repass \
    --pattern checksums.txt --pattern 'repass_*_linux_amd64.tar.gz'
  sha256sum --check --ignore-missing checksums.txt
  verify "repass_${TAG#v}_linux_amd64.tar.gz"

  DIGEST=$(docker buildx imagetools inspect "$IMAGE:${TAG#v}" --format '{{.Manifest.Digest}}')
  verify "oci://$IMAGE@$DIGEST"

  printf 'Verified:\n%s\n%s\n' "$DIR/repass_${TAG#v}_linux_amd64.tar.gz" "$IMAGE@$DIGEST"
)
```

Use the archive and image only if the block exits with status 0 and lists both under `Verified:`. Deploy the image by the printed digest, because a tag can move. The checksum only shows that the download matches the release. The attestation ties it to the repository, workflow, tag, commit, and a GitHub-hosted runner; it doesn't show that the code is safe.

## Evidence before a release

Record the commit, environment, and result for each. A build for a platform shows only that it compiles.

| Requirement | Evidence |
|---|---|
| Server and web logic | `make lint` and `make test`. CI runs them on Linux only. |
| Browsers | `make e2e` in Chromium, Firefox, and WebKit. CI runs all three on Linux. |
| CLI on Linux, macOS, and Windows | Run the release binary on each: text, file, `-o -`, name conflict, password prompt, and interrupt. CI only cross-compiles for macOS and Windows. |
| File cleanup on each server OS | On staging: burn, expiry, and one-time download remove the files, and a deletion that failed is retried. |
| Compatibility | Previous CLI with the new server, new CLI with the previous server, and an upgrade of a copied synthetic data directory. |
| Sweep speed | `BenchmarkDueSecrets` measures only finding due secrets. `BenchmarkSweep*` measures whole sweeps. Don't use one as evidence for the other. |
| 32 MiB worker memory (SPEC R8.7) | Unknown until peak worker memory is measured in a browser. The unit tests limit read-ahead, not memory. |
