# Contributing

Thanks for helping with repass.

**Security issues:** don't open a public issue or pull request. Use **Report a vulnerability** on the repository's **Security** tab.

## Before you start

Small fixes can go straight to a pull request. Open an issue first for:

- a new feature,
- a new dependency,
- any change to the cryptography or the HTTP API.

[SPEC.md](SPEC.md) defines the scope and behaviour, including what is deliberately left out. A change in behaviour updates it in the same pull request.

## Checks

You need Go (the version in `go.mod`), Node.js 26, pnpm 12 and [staticcheck](https://staticcheck.dev).

```sh
make lint   # go vet, staticcheck, oxlint, Prettier, type check
make test   # Go and web unit tests
```

For changes to the web UI, also run the end-to-end tests:

```sh
pnpm -C web exec playwright install
make e2e
```

Playwright's Firefox doesn't start on macOS 27; use `E2E_BROWSERS=chromium,webkit make e2e` there. CI covers Firefox.

To fix formatting, run `pnpm -C web format`.

## Pull requests

- One change per pull request.
- Add or update tests when behaviour changes.
- Use a [Conventional Commits](https://www.conventionalcommits.org) title, such as `fix: reject empty keys`. Pull requests are squash-merged, so the title becomes the commit subject.
- UI text goes through `web/src/i18n`, not into components.

Contributions are accepted under the project's [Apache-2.0 license](LICENSE).
