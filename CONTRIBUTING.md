# Contributing

Contributions are welcome. Before starting a substantial change, open an issue
to discuss its scope. For a confirmed security vulnerability, follow
[SECURITY.md](.github/SECURITY.md) instead of opening a public issue.

## Development setup

Requirements: Go 1.27 or later, Node.js 22 or later, and pnpm 10.6.3.

```sh
git clone https://github.com/ranajahanzaib/post-quantum-readiness-scanner.git
cd post-quantum-readiness-scanner
pnpm setup
pnpm dev
```

The setup command installs JavaScript dependencies, creates a unique local API
token in the ignored `apps/api/.dev.vars` file, and initializes the local D1
database. The development command starts the dashboard and local Worker API.

## Before submitting a change

Run the checks relevant to the files you changed:

```sh
gofmt -w cmd/pqscan/*.go internal/analyzers/*.go internal/models/*.go internal/reporting/*.go internal/risk/*.go internal/standards/*.go internal/tlsprobe/*.go fixtures/go/*.go
go test ./...
go vet ./...
pnpm install --frozen-lockfile
pnpm test
pnpm build
```

Do not include generated local credentials, private keys, production data, or
scan output from systems you do not own or have permission to assess. TLS
integration checks use local test certificates and may skip named groups that
are unavailable in the installed OpenSSL provider.

## Pull requests

Describe the user-visible or operational change, the reason for it, and the
checks you ran. Include screenshots for dashboard changes when useful. Keep
changes focused and update the relevant documentation when behavior changes.
