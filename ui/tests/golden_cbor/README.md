# Golden CBOR Compatibility Fixtures

Frozen binary `.cbor` snapshots for all 13 Fora contract families (14 state/parameter pairs: `board`, `section`, `topic_head`, `topic_page`, `member`, `profile`, `secret`, `moderation`, `activity`, `dm`, `dm_inbox`, `directory`, `vault`, `blob`).

## Baseline: `v1_0/`
Frozen pre-launch v1.0 baseline (`freenet-stdlib 0.12.3`, `freenet-crypto 0.1.1`, hybrid `Ed25519 + ML-DSA-65` signatures, `SLH-DSA-SHA2-128s` governance, strict PQ-only `X25519 + ML-KEM-1024` board/category/DM secrets).

## Rules
- **NEVER overwrite `v1_0/` (or any later shipped version directory) in place** once communities are live on Freenet.
- When adding a future compatible schema version (e.g. `v1_1`), generate a new sibling directory:
  ```pwsh
  $env:FORA_GENERATE_GOLDEN_DIR = "v1_1"
  cargo test --locked -p fora-ui --bin fora-ui generate_golden_cbor_snapshots -- --ignored --nocapture
  ```
- Every run of `cargo test --locked -p fora-ui --bin fora-ui` verifies that all frozen fixtures still decode, pass `verify_carry_forward_state()` / `validate()`, fail closed under tampering, and round-trip cleanly.
