# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately by emailing **info@freefora.org**.

**Do not open public GitHub issues** for undisclosed security vulnerabilities.

When reporting an issue, please include:

- The affected component(s) (e.g., Freenet contract crate, delegate, cryptographic layer, or web UI)
- A clear description of the vulnerability and its potential security impact
- Step-by-step reproduction instructions, a proof-of-concept test, or relevant logs

## Supported Versions

Security fixes are applied to the active `trunk` branch of [HostFat/Fora](https://github.com/HostFat/Fora).

## Scope

Security reports are especially welcome for:

- **Freenet WASM contracts** (`*-contract`, `fora-blob`): signature/authorization bypass, CRDT merge/validation flaws, CBOR deserialization panics, state bloat or retention-cap bypasses, and denial-of-service vectors against untrusted peer states/deltas.
- **Local delegates** (`fora-delegate`, `fora-dm-delegate`): origin attestation checks, key custody/vault isolation, and secret leakage.
- **Cryptography & backups**: Ed25519 / ML-DSA / X25519 / ML-KEM-1024 / ECIES / Argon2id implementations, key sealing, and encrypted backup handling.
- **Web UI** (`ui/`): XSS or unsafe rendering of untrusted remote forum/DM content, and origin/message validation bugs.
