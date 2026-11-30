//! Unified Lucide icon helpers colored dynamically by the active theme.
//!
//! All icons use `stroke="currentColor"` (via `dioxus-free-icons` Lucide shapes)
//! so CSS theme utilities (`text-accent`, `text-text-muted`, `text-icon-warn`,
//! `text-icon-danger`, `text-icon-success`, or inherited `currentColor` on
//! `bg-accent` buttons) adapt automatically to every dark & light theme.

use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::*;
use dioxus_free_icons::{Icon, IconShape};

/// Generic Lucide icon wrapper with consistent inline alignment and theme class.
#[component]
pub fn Ld<T: IconShape + Clone + PartialEq + 'static>(
    icon: T,
    #[props(default = 15)] size: u32,
    #[props(default = "".to_string())] class: String,
    #[props(default = None)] title: Option<String>,
) -> Element {
    let svg_class = if class.is_empty() {
        "inline-block shrink-0".to_string()
    } else {
        format!("inline-block shrink-0 {class}")
    };
    rsx! {
        Icon {
            width: size,
            height: size,
            icon,
            class: svg_class,
            title,
        }
    }
}

/// Filled Lucide star (matching `LdStar`'s exact 24x24 path) for active favorites.
#[component]
pub fn StarFilledIcon(
    #[props(default = 14)] size: u32,
    #[props(default = "text-accent".to_string())] class: String,
    #[props(default = None)] title: Option<String>,
) -> Element {
    rsx! {
        svg {
            class: "inline-block shrink-0 {class}",
            width: "{size}",
            height: "{size}",
            view_box: "0 0 24 24",
            xmlns: "http://www.w3.org/2000/svg",
            fill: "currentColor",
            stroke: "currentColor",
            stroke_width: "2",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            if let Some(t) = title {
                title { "{t}" }
            }
            polygon { points: "12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" }
        }
    }
}

/// Compact `← Home` icon pair used on mobile back-to-board buttons.
#[component]
pub fn BackHomeIcons(
    #[props(default = 14)] size: u32,
    #[props(default = "text-accent".to_string())] home_class: String,
) -> Element {
    rsx! {
        Ld { icon: LdArrowLeft, size }
        Ld { icon: LdHome, size, class: home_class }
    }
}
