pub mod board_state;
pub mod chat_delegate;
pub mod crypto;
pub mod crypto_values;
pub mod dm_inbox;
pub mod util;

/// Contract revision marker. Bump it when the board contract changes: the
/// wasm (and therefore the contract key) changes, and clients exercise the
/// migration/upgrade-pointer path.
pub const CONTRACT_REVISION: u32 = 2;
pub mod web_container;

#[cfg(all(target_arch = "wasm32", feature = "contract-wasm"))]
fn contract_getrandom_unsupported(_buf: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

#[cfg(all(target_arch = "wasm32", feature = "contract-wasm"))]
getrandom::register_custom_getrandom!(contract_getrandom_unsupported);

pub use board_state::ChatBoardStateV1;
pub use web_container::WebContainerMetadata;
