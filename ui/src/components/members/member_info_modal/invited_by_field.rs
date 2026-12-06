use crate::components::app::MEMBER_INFO_MODAL;
use crate::i18n::t;
use dioxus::prelude::*;
use fora_core::board_state::member::MemberId;

#[component]
pub fn InvitedByField(invited_by: String, inviter_id: Option<MemberId>) -> Element {
    rsx! {
        div {
            class: "mb-4",
            label { class: "block text-sm font-medium text-text-muted mb-2", {t("Invited by")} }
            div {
                class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text flex items-center min-h-[2.5rem]",
                {
                    if inviter_id.is_some() {
                        rsx! {
                            button {
                                r#type: "button",
                                class: "text-accent hover:text-accent-hover cursor-pointer transition-colors text-left bg-transparent border-0 p-0",
                                onclick: move |_event| {
                                    MEMBER_INFO_MODAL.with_mut(|uim| {
                                        uim.member = inviter_id;
                                    })
                                },
                                "{invited_by}"
                            }
                        }
                    } else {
                        rsx! {
                            span {
                                "{invited_by}"
                            }
                        }
                    }
                }
            }
        }
    }
}
