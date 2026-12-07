# Golden CBOR Compatibility Fixtures

Frozen, cryptographically signed CBOR snapshots (`*.params.cbor` and `*.state.cbor`) for all 13 Fora contract families (14 state/parameter pairs: `board`, `section`, `topic_head`, `topic_page`, `member`, `profile`, `secret`, `moderation`, `activity`, `dm`, `dm_inbox`, `directory`, `vault`, `blob`).

## Purpose

Fora's automatic carry-forward migration (`ui/src/components/app/contract_migration.rs`) relies on historical contract states remaining decodable and passing `verify()` under newer contract code.

These frozen snapshots are loaded at test time by `ui/src/components/app/contract_migration/golden_cbor_tests.rs` on every `cargo test --locked --workspace` and `cargo test --locked -p fora-ui --bin fora-ui`. If a schema edit, serde change, or verification rule accidentally breaks backward compatibility with existing live forums, these tests fail immediately before any WASM is rebuilt.

## Rules

1. **Never overwrite an existing snapshot directory** (e.g., `v864/`). Those bytes represent real historical states already deployed on Freenet.
2. **To snapshot a new compatible milestone**, generate into a **new** versioned directory (e.g., `v900/`) and keep verifying all previous directories alongside it:
   ```sh
   FORA_GENERATE_GOLDEN_DIR=v900 cargo test --locked -p fora-ui --bin fora-ui generate_golden_cbor_snapshots -- --ignored --nocapture
   ```
3. **Always use additive serde fields** (`#[serde(default, skip_serializing_if = "...")]`) on signed structs so existing signatures continue to verify byte for byte.
