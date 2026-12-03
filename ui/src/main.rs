#![allow(non_snake_case)]

use dioxus::prelude::*;
use std::rc::Rc;

mod board_data;
mod components;
mod constants;
#[cfg(feature = "example-data")]
mod example_data;
pub mod i18n;
#[cfg(all(feature = "example-data", target_arch = "wasm32"))]
mod test_hooks;
mod invites;
pub mod signing;
mod util;

use components::app::App;

// Custom implementation for getrandom when targeting wasm32-unknown-unknown
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#[no_mangle]
unsafe extern "Rust" fn __getrandom_v02_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    use std::num::NonZeroU32;
    use web_sys::window;

    // Get the window object
    let window = window().ok_or_else(|| getrandom::Error::from(NonZeroU32::new(1).unwrap()))?;

    // Get the crypto object directly from window
    let crypto = window
        .crypto()
        .map_err(|_| getrandom::Error::from(NonZeroU32::new(1).unwrap()))?;

    // Create a buffer to hold the random bytes
    let mut buffer = vec![0u8; len];

    // Fill the buffer with random values
    match crypto.get_random_values_with_u8_array(&mut buffer) {
        Ok(_) => {
            // Copy the random bytes to the destination buffer
            let dest_slice = core::slice::from_raw_parts_mut(dest, len);
            dest_slice.copy_from_slice(&buffer);
            Ok(())
        }
        Err(_) => Err(getrandom::Error::from(NonZeroU32::new(1).unwrap())),
    }
}

fn main() {
    dioxus::logger::initialize_default();

    // Register the notification test function on the window object only in debug/example builds
    #[cfg(all(target_arch = "wasm32", any(debug_assertions, feature = "example-data")))]
    {
        use wasm_bindgen::prelude::*;

        if let Some(window) = web_sys::window() {
            let test_fn = Closure::wrap(Box::new(|| {
                components::app::notifications::river_test_notification();
            }) as Box<dyn Fn()>);

            js_sys::Reflect::set(
                &window,
                &JsValue::from_str("riverTestNotification"),
                test_fn.as_ref(),
            )
            .ok();

            test_fn.forget();
        }
    }

    util::viso::capture_viso_callback_early();
    util::apply_search_route_to_hash();
    i18n::apply_locale_to_dom(i18n::load_language_pref_from_local_storage().resolve());

    LaunchBuilder::new()
        .with_cfg(dioxus::web::Config::new().history(Rc::new(dioxus::web::HashHistory::default())))
        .launch(App);
}
