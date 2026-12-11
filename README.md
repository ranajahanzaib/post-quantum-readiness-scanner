# Post-Quantum Readiness Scanner

Evidence-based cryptographic inventory and post-quantum migration planning for Go repositories and TLS 1.3 endpoints.

![Readiness overview dashboard](docs/screenshots/overview.png)

**Post-Quantum Readiness Scanner** combines a native Go CLI (`pqscan`), a browser-local React planning dashboard, and a Cloudflare Worker API. It inspects Go source code via AST analysis, probes explicitly authorized TLS endpoints for hybrid key-exchange negotiation (such as `X25519MLKEM768`), and helps engineering teams track migration tasks against NIST post-quantum standards.

> **Assessment boundary:** This is an inventory and planning tool, not a cryptographic implementation or compliance certification. Findings describe observed source calls or endpoint handshakes; they do not prove runtime execution or full-application coverage.

---

## Key Features

- **Go AST Static Analysis (`pqscan repo`)** — Scans Go source files without executing scanned code, detecting standard-library RSA, ECDSA, EdDSA, DSA, ECDH, ML-KEM, ML-DSA, and `crypto/tls.Config` usage with import-alias support and exact source locations.
- **Multiple Export Formats** — Outputs deterministic, versioned reports in JSON (default), CSV, SARIF 2.1.0, and CycloneDX CBOM 1.7, with CI-friendly exit codes (`0` clean, `1` findings observed, `2` usage/scanner error).
- **Verified TLS 1.3 Probing (`pqscan tls`)** — Probes explicitly authorized `host:port` endpoints using either Go's `crypto/tls` or OpenSSL 3.x (`s_client`) to observe negotiated TLS 1.3 named groups (e.g., `X25519MLKEM768`) while keeping certificate authentication separate.
- **Interactive Readiness Dashboard (`apps/dashboard`)** — Imports `pqscan` JSON and TLS observation reports locally in the browser for inventory filtering, source excerpt inspection, confidentiality-risk scoring, and migration task tracking.
- **Standards Registry (`pqscan standards`)** — Includes a versioned reference registry covering NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST IR 8547, and RFC 10024.
- **Cloudflare Worker API (`apps/api`)** — Hono + Drizzle ORM + D1 backend with bearer-token authentication and OpenAPI schema (`/openapi.json`).

---

## Dashboard Gallery

| Cryptographic Inventory                                                                | TLS Endpoint Observations                                                                          |
| -------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| ![Cryptographic assets inventory](docs/screenshots/inventory.png)                      | ![TLS endpoint observations](docs/screenshots/tls-endpoints.png)                                   |
| _Filterable inventory of observed Go API calls, classifications, and source excerpts._ | _TLS 1.3 handshake observation showing `X25519MLKEM768` hybrid negotiation and certificate trust._ |

| Migration Queue                                                                                                  | Standards Registry                                                               |
| ---------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| ![Migration queue](docs/screenshots/migration-queue.png)                                                         | ![Standards registry](docs/screenshots/standards.png)                            |
| _Derived migration verdicts (`PLAN`, `UPGRADE TO HYBRID`, `KEEP`) with status, owner, and target date tracking._ | _Reference cards linking to NIST FIPS 203/204/205, NIST IR 8547, and RFC 10024._ |

---

## Requirements

- **Go** 1.27 or later
- **Node.js** 22 or later
- **pnpm** 10.6.3
- **OpenSSL 3.x** (optional, required for `--provider openssl` TLS 1.3 named-group observations)

---

## Quick Start

```sh
pnpm setup
pnpm dev
```

`pnpm setup` installs workspace dependencies, creates a unique local API token in the git-ignored `apps/api/.dev.vars` file, and applies local D1 migrations. `pnpm dev` starts:

- **Dashboard:** `http://127.0.0.1:3000` (or the next available port)
- **Worker API:** `http://127.0.0.1:8788`

Local development does not require a Cloudflare account.

> **Note:** The dashboard and Worker API currently operate independently. Dashboard imports, risk profiles, and migration assignments are stored in browser `localStorage` and are not synchronized to the API.

---

## CLI Usage (`pqscan`)

### Check Scanner Capabilities

```sh
go run ./cmd/pqscan doctor
```

Example output:

```text
pqscan 0.1.0 · Go AST repository analysis · verified Go TLS probing (negotiated group unavailable)
```

### Scan a Go Repository

The repository scanner reads Go source without executing it. By default it outputs JSON; `--format` also supports `csv`, `sarif`, and `cbom`:

```sh
go run ./cmd/pqscan repo ./fixtures/go --format json > scan.json
go run ./cmd/pqscan repo ./fixtures/go --format sarif > scan.sarif
go run ./cmd/pqscan repo ./fixtures/go --format cbom > bom.json
```

You can also run the included demo against the synthetic Go fixture:

```sh
pnpm demo
```

Sample output (`--format json` on `./fixtures/go`):

```json
{
  "schema_version": "1.0.0",
  "scanner_version": "0.1.0",
  "target": "./fixtures/go",
  "files_scanned": 1,
  "findings": [
    {
      "id": "go-c790703612ed",
      "rule_id": "GO-CRYPTO-RSA-GENERATEKEY",
      "asset": "traditional.go",
      "path": "traditional.go",
      "line": 12,
      "language": "Go",
      "library": "crypto/rsa",
      "api": "rsa.GenerateKey",
      "algorithm": "RSA",
      "purpose": "key generation",
      "classification": "quantum-vulnerable",
      "confidence": "high",
      "evidence": "rsa.GenerateKey(rand.Reader, 2048)"
    }
  ]
}
```

A scan that finds cryptographic API calls exits with status `1` for CI gating. Invalid arguments and scanner errors exit with status `2`. Import the generated JSON report into the dashboard via **Import report** to inspect findings.

### Probe an Authorized TLS Endpoint

Only probe systems for which you have explicit authorization. Certificate and hostname verification are required.

```sh
go run ./cmd/pqscan tls service.example.org:443
go run ./cmd/pqscan tls service.example.org:443 \
  --provider openssl --group X25519MLKEM768
```

For a private CA, pass a trusted CA bundle with `--ca-file`. The Go TLS provider reports the negotiated TLS 1.3 group as unknown because Go's `crypto/tls` API does not expose that value; the OpenSSL provider reports the group observed in the `ServerHello` when supported by the installed OpenSSL build. TLS key agreement and certificate authentication are reported separately.

---

## Architecture

```text
cmd/pqscan/          CLI entrypoint (doctor, repo, tls, standards, version)
internal/
  analyzers/         Go AST static analyzer and rule matching
  models/            Versioned scan, finding, and TLS observation schemas
  reporting/         JSON, CSV, SARIF 2.1.0, and CycloneDX CBOM 1.7 exporters
  risk/              Weighted confidentiality exposure scoring
  standards/         Embedded NIST / RFC standards registry
  tlsprobe/          Verified Go and OpenSSL TLS 1.3 probing
apps/
  dashboard/         React 19 + Vite + TypeScript local planning UI
  api/               Cloudflare Worker API (Hono + Drizzle ORM + D1)
rules/go/            Go cryptographic detection rules
fixtures/go/         Synthetic Go fixture for local demos
```

---

## Current Capabilities and Boundaries

- **Static analysis** covers selected Go standard-library RSA, ECDSA, EdDSA, DSA, ECDH, ML-KEM, ML-DSA, and `crypto/tls.Config` calls. It supports import aliases and reports source locations, but does not resolve wrappers or prove runtime execution.
- **TLS probing** supports a verified Go handshake and OpenSSL TLS 1.3 named-group probes. A full TLS 1.2/TLS 1.3 probe matrix, certificate-chain inventory, and origin-versus-edge attribution are outside current scope.
- **Dashboard** supports local report imports, evidence review, TLS observations, confidentiality-risk inputs, migration task fields, and a starter standards registry. It does not synchronize with the Worker API.
- **Worker API** uses one configured workspace and one bearer token. User sign-in, role management, scanner-agent registration, job execution, and scan-result ingestion are not available.
- **Risk scores** are weighted planning inputs, not estimates of attack probability, and depend on operator-supplied business assumptions.
- **Standards registry** is a starter reference set rather than a complete policy-applicability or transition-deadline engine.

---

## Development and Deployment

```sh
pnpm test
pnpm build
go vet ./...
```

The local Worker configuration is in `apps/api/wrangler.jsonc`. Hosted deployment requires Cloudflare account credentials, a real D1 database ID, an R2 bucket, and an `API_BEARER_TOKEN` configured as a Wrangler secret. Replace the local D1 identifier and confirm production bindings and `CORS_ORIGIN` before deploying with `pnpm deploy`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and pull-request guidance, [SECURITY.md](.github/SECURITY.md) for vulnerability reporting, and [AGENTS.md](AGENTS.md) for repository engineering and security boundaries.

---

## License & Custom Work

[![Hire me](https://img.shields.io/badge/Open%20to%20work-work%40withrana.com-brightgreen)](mailto:work@withrana.com) [![LinkedIn](https://img.shields.io/badge/LinkedIn-workwithrana-0A66C2?style=flat&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/workwithrana)
[![Upwork](https://img.shields.io/badge/Upwork-Hire%20Me-14A800?style=flat&logo=upwork&logoColor=white)](https://www.upwork.com/freelancers/~01bbcf6edb91a8df5f)
[![Contra](https://img.shields.io/badge/Contra-Hire%20Me-000000?style=flat)](https://contra.com/ranajahanzaib/)

**License:** MIT, see [LICENSE](LICENSE). Free for personal, academic, and commercial use.

**Author:** Rana Jahanzaib

**Need this built for your stack?** Email me what you're working on: work@withrana.com
