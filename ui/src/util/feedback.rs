//! One place for action feedback: a toast on success, a red toast on error.

use crate::components::app::toasts;

/// Report the outcome of a local state change. Returns the value on success.
pub fn submit<T>(result: Result<T, String>, label: &str) -> Option<T> {
    match result {
        Ok(value) => {
            toasts::show(format!("{label}. Syncing with the network…"));
            Some(value)
        }
        Err(error) => {
            toasts::show_error(format!("{label}: {error}"));
            None
        }
    }
}
