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
#[cfg_attr(feature = "no-sync", allow(dead_code))]
mod invites;
pub mod signing;
mod util;

use components::app::App;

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
