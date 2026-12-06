//! In-app confirmation dialog for destructive and high-impact actions.
//!
//! Replaces immediate destructive clicks and native `window.confirm` /
//! `window.prompt` popups (which behave inconsistently inside Freenet's
//! sandboxed iframe and on mobile browsers) with a single accessible dialog
//! mounted at the app root.

use dioxus::prelude::*;
use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};

/// Visual and textual configuration of an active confirmation modal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmDialogState {
    pub id: u64,
    pub title: String,
    pub message: String,
    pub confirm_label: String,
    pub cancel_label: String,
    pub input_label: Option<String>,
    pub input_placeholder: Option<String>,
}

pub static CONFIRM_DIALOG: GlobalSignal<Option<ConfirmDialogState>> = Global::new(|| None);

static NEXT_DIALOG_ID: AtomicU64 = AtomicU64::new(1);

type ConfirmCallback = Box<dyn FnOnce(String)>;

struct ActionSlot {
    pending: Option<(u64, Option<dioxus::dioxus_core::ScopeId>, ConfirmCallback)>,
}

impl ActionSlot {
    fn new() -> Self {
        Self { pending: None }
    }

    fn set(
        &mut self,
        id: u64,
        origin_scope: Option<dioxus::dioxus_core::ScopeId>,
        cb: ConfirmCallback,
    ) {
        self.pending = Some((id, origin_scope, cb));
    }

    fn take_matching(
        &mut self,
        expected_id: Option<u64>,
    ) -> Option<(Option<dioxus::dioxus_core::ScopeId>, ConfirmCallback)> {
        let (stored_id, origin_scope, cb) = self.pending.take()?;
        match expected_id {
            Some(id) if id != stored_id => None,
            _ => Some((origin_scope, cb)),
        }
    }

    fn clear(&mut self) {
        self.pending = None;
    }
}

fn current_scope_id() -> Option<dioxus::dioxus_core::ScopeId> {
    dioxus::dioxus_core::Runtime::try_current().and_then(|rt| rt.try_current_scope_id())
}

thread_local! {
    static CONFIRM_ACTION: RefCell<ActionSlot> = RefCell::new(ActionSlot::new());
}

fn next_id() -> u64 {
    NEXT_DIALOG_ID.fetch_add(1, Ordering::Relaxed)
}

/// Open a confirmation dialog for a destructive action.
///
/// The `on_confirm` callback runs at most once, only if the user explicitly
/// clicks the confirm button. Clicking Cancel, pressing Escape, or clicking
/// the backdrop drops the callback without running it.
pub fn ask_confirm(
    title: impl Into<String>,
    message: impl Into<String>,
    confirm_label: impl Into<String>,
    on_confirm: impl FnOnce() + 'static,
) {
    let id = next_id();
    let origin_scope = current_scope_id();
    CONFIRM_ACTION.with(|slot| {
        slot.borrow_mut().set(
            id,
            origin_scope,
            Box::new(move |_| {
                on_confirm();
            }),
        );
    });
    *CONFIRM_DIALOG.write() = Some(ConfirmDialogState {
        id,
        title: title.into(),
        message: message.into(),
        confirm_label: confirm_label.into(),
        cancel_label: crate::i18n::t("Cancel"),
        input_label: None,
        input_placeholder: None,
    });
}

/// Open a confirmation dialog with an optional single-line text input (for
/// example, a moderation reason).
///
/// Unlike `window.prompt`, cancelling drops the callback and never executes
/// the underlying action.
pub fn ask_confirm_with_input(
    title: impl Into<String>,
    message: impl Into<String>,
    confirm_label: impl Into<String>,
    input_label: impl Into<String>,
    input_placeholder: impl Into<String>,
    on_confirm: impl FnOnce(String) + 'static,
) {
    let id = next_id();
    let origin_scope = current_scope_id();
    CONFIRM_ACTION.with(|slot| {
        slot.borrow_mut().set(id, origin_scope, Box::new(on_confirm));
    });
    *CONFIRM_DIALOG.write() = Some(ConfirmDialogState {
        id,
        title: title.into(),
        message: message.into(),
        confirm_label: confirm_label.into(),
        cancel_label: crate::i18n::t("Cancel"),
        input_label: Some(input_label.into()),
        input_placeholder: Some(input_placeholder.into()),
    });
}

/// Confirm the currently active dialog, passing the input field value (empty
/// when no input field is shown) and closing the modal before invoking the
/// callback.
pub fn confirm_active(input_value: String) {
    let active_id = CONFIRM_DIALOG.write().take().map(|d| d.id);
    let pending = CONFIRM_ACTION.with(|slot| slot.borrow_mut().take_matching(active_id));
    if let Some((origin_scope, cb)) = pending {
        if let (Some(scope), Some(rt)) = (origin_scope, dioxus::dioxus_core::Runtime::try_current())
        {
            if scope == dioxus::dioxus_core::ScopeId::ROOT || rt.parent_scope(scope).is_some() {
                rt.in_scope(scope, move || cb(input_value));
                return;
            }
        }
        cb(input_value);
    }
}

/// Cancel the currently active dialog and discard its pending callback.
pub fn cancel_active() {
    *CONFIRM_DIALOG.write() = None;
    CONFIRM_ACTION.with(|slot| slot.borrow_mut().clear());
}

#[component]
pub fn ConfirmModal() -> Element {
    let mut input_value = use_signal(String::new);
    let mut last_dialog_id = use_signal(|| 0u64);
    let mut last_hash = use_signal(|| crate::components::app::CURRENT_HASH.peek().clone());

    use_effect(move || {
        let next_id = CONFIRM_DIALOG.read().as_ref().map(|d| d.id).unwrap_or(0);
        if *last_dialog_id.peek() != next_id {
            last_dialog_id.set(next_id);
            input_value.set(String::new());
        }
    });

    use_effect(move || {
        let current_hash = crate::components::app::CURRENT_HASH.read().clone();
        if *last_hash.peek() != current_hash {
            last_hash.set(current_hash);
            if CONFIRM_DIALOG.peek().is_some() {
                input_value.set(String::new());
                cancel_active();
            }
        }
    });

    let Some(state) = CONFIRM_DIALOG.read().clone() else {
        return rsx! {};
    };

    let has_input = state.input_label.is_some();
    let confirm_btn_class = "px-4 py-2 text-sm font-medium rounded-lg bg-red-600 hover:bg-red-700 text-white transition-colors";

    rsx! {
        div {
            key: "{state.id}",
            class: "fixed inset-0 z-[120] flex items-center justify-center p-4",
            tabindex: "0",
            onmounted: move |evt| {
                if !has_input {
                    let el = evt.data();
                    spawn(async move {
                        let _ = el.set_focus(true).await;
                    });
                }
            },
            onkeydown: move |evt: KeyboardEvent| {
                if evt.key() == Key::Escape {
                    evt.prevent_default();
                    input_value.set(String::new());
                    cancel_active();
                }
            },
            div {
                class: "absolute inset-0 bg-black/60 backdrop-blur-[1px]",
                onclick: move |_| {
                    input_value.set(String::new());
                    cancel_active();
                },
            }
            div {
                class: "confirm-modal relative bg-panel border border-border rounded-xl shadow-2xl max-w-md w-full overflow-hidden",
                role: "alertdialog",
                aria_modal: "true",
                aria_label: "{state.title}",
                onclick: move |evt| evt.stop_propagation(),

                div { class: "px-5 pt-5 pb-4 space-y-3",
                    h2 { class: "text-base font-semibold text-text", "{state.title}" }
                    p { class: "text-sm text-text-muted leading-relaxed whitespace-pre-line",
                        "{state.message}"
                    }
                    if let Some(ref label) = state.input_label {
                        div { class: "pt-1 space-y-1.5",
                            label {
                                class: "block text-xs font-medium text-text-muted",
                                r#for: "confirm-modal-input",
                                "{label}"
                            }
                            input {
                                id: "confirm-modal-input",
                                r#type: "text",
                                class: "w-full px-3 py-2 text-sm bg-surface border border-border rounded-lg text-text placeholder-text-muted focus:outline-none focus:border-accent",
                                placeholder: state.input_placeholder.as_deref().unwrap_or(""),
                                value: "{input_value}",
                                onmounted: move |evt| {
                                    let el = evt.data();
                                    spawn(async move {
                                        let _ = el.set_focus(true).await;
                                    });
                                },
                                oninput: move |evt| input_value.set(evt.value()),
                                onkeydown: move |evt: KeyboardEvent| {
                                    if evt.key() == Key::Enter {
                                        evt.prevent_default();
                                        let val = input_value.read().clone();
                                        input_value.set(String::new());
                                        confirm_active(val);
                                    }
                                },
                            }
                        }
                    }
                }

                div { class: "flex items-center justify-end gap-2 px-5 py-3.5 bg-surface/50 border-t border-border",
                    button {
                        r#type: "button",
                        class: "px-4 py-2 text-sm rounded-lg bg-panel hover:bg-surface-hover border border-border text-text transition-colors",
                        onclick: move |_| {
                            input_value.set(String::new());
                            cancel_active();
                        },
                        "{state.cancel_label}"
                    }
                    button {
                        r#type: "button",
                        class: "{confirm_btn_class}",
                        onclick: move |_| {
                            let val = input_value.read().clone();
                            input_value.set(String::new());
                            confirm_active(val);
                        },
                        "{state.confirm_label}"
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::rc::Rc;

    #[test]
    fn action_slot_runs_callback_at_most_once_with_input() {
        let mut slot = ActionSlot::new();
        let captured = Rc::new(RefCell::new(Vec::<String>::new()));
        let captured_cb = captured.clone();

        slot.set(
            7,
            None,
            Box::new(move |val| {
                captured_cb.borrow_mut().push(val);
            }),
        );

        let (_, cb) = slot.take_matching(Some(7)).expect("matching callback");
        cb("spam".to_string());
        assert_eq!(*captured.borrow(), vec!["spam".to_string()]);
        assert!(slot.take_matching(Some(7)).is_none());
    }

    #[test]
    fn action_slot_cancel_drops_callback_without_invoking() {
        let mut slot = ActionSlot::new();
        let fired = Rc::new(RefCell::new(false));
        let fired_cb = fired.clone();

        slot.set(
            11,
            None,
            Box::new(move |_| {
                *fired_cb.borrow_mut() = true;
            }),
        );

        slot.clear();
        assert!(slot.take_matching(Some(11)).is_none());
        assert!(!*fired.borrow());
    }

    #[test]
    fn action_slot_rejects_stale_dialog_id() {
        let mut slot = ActionSlot::new();
        slot.set(2, None, Box::new(|_| {}));
        assert!(slot.take_matching(Some(1)).is_none());
    }
}
