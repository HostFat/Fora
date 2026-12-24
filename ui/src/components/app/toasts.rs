//! Small transient messages shown after an action.

use dioxus::prelude::*;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, PartialEq)]
pub enum ToastKind {
    Info,
    Error,
}

#[derive(Clone, PartialEq)]
pub struct Toast {
    pub id: u64,
    pub text: String,
    pub kind: ToastKind,
    pub route_hash: Option<String>,
}

pub static TOASTS: GlobalSignal<Vec<Toast>> = Global::new(Vec::new);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Show a toast for a few seconds.
pub fn show(text: impl Into<String>) {
    push(text.into(), ToastKind::Info, None);
}

/// Show a clickable notification toast that navigates to `route_hash` on click.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub fn show_link(text: impl Into<String>, route_hash: impl Into<String>) {
    push(text.into(), ToastKind::Info, Some(route_hash.into()));
}

/// Show an error toast for a few seconds.
pub fn show_error(text: impl Into<String>) {
    push(text.into(), ToastKind::Error, None);
}

fn push(text: String, kind: ToastKind, route_hash: Option<String>) {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let ttl_secs = if route_hash.is_some() { 7 } else { 6 };
    crate::util::with_runtime(|| {
        TOASTS.with_mut(|toasts| {
            toasts.push(Toast {
                id,
                text,
                kind,
                route_hash,
            });
        });
    });
    crate::util::safe_spawn_local(async move {
        crate::util::sleep(std::time::Duration::from_secs(ttl_secs)).await;
        crate::util::defer(move || {
            TOASTS.with_mut(|toasts| toasts.retain(|toast| toast.id != id));
        });
    });
}

#[component]
pub fn ToastContainer() -> Element {
    rsx! {
        div { class: "fixed bottom-4 right-4 z-[100] flex flex-col gap-2 max-w-sm",
            for toast in TOASTS.read().iter() {
                if let Some(route) = toast.route_hash.clone() {
                    {
                        let id = toast.id;
                        rsx! {
                            button {
                                key: "{id}",
                                r#type: "button",
                                class: "text-left px-4 py-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-accent/60 text-sm text-text shadow-lg transition-colors cursor-pointer",
                                onclick: move |_| {
                                    TOASTS.with_mut(|toasts| toasts.retain(|t| t.id != id));
                                    crate::components::app::navigate_hash(&route);
                                },
                                "{toast.text}"
                            }
                        }
                    }
                } else {
                    div {
                        key: "{toast.id}",
                        class: match toast.kind {
                            ToastKind::Info => "px-4 py-2 rounded-lg bg-surface border border-border text-sm text-text shadow-lg",
                            ToastKind::Error => "px-4 py-2 rounded-lg bg-red-950 border border-red-500 text-sm text-red-200 shadow-lg",
                        },
                        "{toast.text}"
                    }
                }
            }
        }
    }
}
