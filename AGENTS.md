# Repository engineering guidelines

## Boundaries

- Keep repository inspection, evidence normalization, policy, TLS probing, persistence, API, and presentation in separate packages.
- The native scanner is authoritative for repository and TLS evidence. Never imply a browser or edge runtime can negotiate unsupported TLS groups.
- Keep algorithm classification separate from business priority and migration verdicts.

## Security

- Treat every scanned file, certificate, endpoint, and API payload as untrusted.
- Never execute scanned code, package hooks, generators, or configuration expressions.
- Never extract, emit, or transmit private keys, credentials, or secret values. Do not follow symlinks outside the scan root.
- TLS probes require an explicit hostname:port supplied by the operator. Bound timeouts and use normal certificate verification.
- Evidence excerpts must be sanitized and small. Findings must point to observed source or runtime facts.

## Development

- Go code uses the standard library where practical and context-aware bounded work.
- Keep schemas deterministic and versioned. Add tests for detection, evidence locations, scoring, and failure cases.
- Unknown business inputs stay unknown; do not silently substitute scores.
- Format Go changes and run the relevant Go tests, API type check, and production build before submitting changes.
- Document supported behavior and limitations in user-facing documentation. Do not describe planned capabilities as implemented.
