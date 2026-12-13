//! Lightweight, zero-WASM-bloat internationalization (i18n) for Fora.
//!
//! - English (`en`) strings live inline at call sites via [`t`] and [`tf`], so
//!   first paint is instant and English never needs a network fetch.
//! - All 13 additional locales (Tier 1 + Tier 2) live as static JSON maps under
//!   `ui/public/i18n/<code >.json` and are fetched lazily on demand, cached in
//!   memory, and never embedded into `fora-ui_bg.wasm`.
//! - RTL locales (`ar`, `fa`) automatically set `dir="rtl"` and `lang` on
//!   `<html>`.

use dioxus::prelude::{Global, GlobalSignal, ReadableExt};
use std::collections::HashMap;
#[cfg(target_arch = "wasm32")]
use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

#[cfg(target_arch = "wasm32")]
const LANGUAGE_STORAGE_KEY: &str = "fora-language";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Locale {
    En,
    It,
    ZhCn,
    ZhTw,
    Ru,
    Ar,
    Fa,
    Es,
    PtBr,
    De,
    Fr,
    Tr,
    Uk,
    Ja,
}

impl Locale {
    /// All supported locales in display order (English first, then Tier 1 + Tier 2).
    pub const ALL: [Locale; 14] = [
        Self::En,
        Self::It,
        Self::ZhCn,
        Self::ZhTw,
        Self::Ru,
        Self::Ar,
        Self::Fa,
        Self::Es,
        Self::PtBr,
        Self::De,
        Self::Fr,
        Self::Tr,
        Self::Uk,
        Self::Ja,
    ];

    /// Non-English locales served as lazy JSON catalogs under `public/i18n/`.
    pub const EXTERNAL: [Locale; 13] = [
        Self::It,
        Self::ZhCn,
        Self::ZhTw,
        Self::Ru,
        Self::Ar,
        Self::Fa,
        Self::Es,
        Self::PtBr,
        Self::De,
        Self::Fr,
        Self::Tr,
        Self::Uk,
        Self::Ja,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::It => "it",
            Self::ZhCn => "zh-CN",
            Self::ZhTw => "zh-TW",
            Self::Ru => "ru",
            Self::Ar => "ar",
            Self::Fa => "fa",
            Self::Es => "es",
            Self::PtBr => "pt-BR",
            Self::De => "de",
            Self::Fr => "fr",
            Self::Tr => "tr",
            Self::Uk => "uk",
            Self::Ja => "ja",
        }
    }

    pub const fn native_name(self) -> &'static str {
        match self {
            Self::En => "English",
            Self::It => "Italiano",
            Self::ZhCn => "中文 (简体)",
            Self::ZhTw => "中文 (繁體)",
            Self::Ru => "Русский",
            Self::Ar => "العربية",
            Self::Fa => "فارسی",
            Self::Es => "Español",
            Self::PtBr => "Português (Brasil)",
            Self::De => "Deutsch",
            Self::Fr => "Français",
            Self::Tr => "Türkçe",
            Self::Uk => "Українська",
            Self::Ja => "日本語",
        }
    }

    pub const fn is_rtl(self) -> bool {
        matches!(self, Self::Ar | Self::Fa)
    }

    /// Match an exact locale code or BCP-47 browser language tag (e.g. `zh-HK`, `pt-PT`, `ar-SA`).
    pub fn from_tag(tag: &str) -> Option<Self> {
        let norm = tag.trim().replace('_', "-").to_ascii_lowercase();
        if norm.is_empty() {
            return None;
        }
        match norm.as_str() {
            "en" => return Some(Self::En),
            "it" => return Some(Self::It),
            "zh-cn" | "zh-sg" | "zh-hans" | "zh-hans-cn" | "zh-hans-sg" => return Some(Self::ZhCn),
            "zh-tw" | "zh-hk" | "zh-mo" | "zh-hant" | "zh-hant-tw" | "zh-hant-hk" => {
                return Some(Self::ZhTw)
            }
            "ru" => return Some(Self::Ru),
            "ar" => return Some(Self::Ar),
            "fa" | "prs" => return Some(Self::Fa),
            "es" => return Some(Self::Es),
            "pt" | "pt-br" | "pt-pt" => return Some(Self::PtBr),
            "de" => return Some(Self::De),
            "fr" => return Some(Self::Fr),
            "tr" => return Some(Self::Tr),
            "uk" => return Some(Self::Uk),
            "ja" => return Some(Self::Ja),
            _ => {}
        }
        let primary = norm.split('-').next().unwrap_or("");
        match primary {
            "en" => Some(Self::En),
            "it" => Some(Self::It),
            "zh" => {
                if norm.contains("hant") || norm.contains("-tw") || norm.contains("-hk") || norm.contains("-mo") {
                    Some(Self::ZhTw)
                } else {
                    Some(Self::ZhCn)
                }
            }
            "ru" => Some(Self::Ru),
            "ar" => Some(Self::Ar),
            "fa" => Some(Self::Fa),
            "es" => Some(Self::Es),
            "pt" => Some(Self::PtBr),
            "de" => Some(Self::De),
            "fr" => Some(Self::Fr),
            "tr" => Some(Self::Tr),
            "uk" => Some(Self::Uk),
            "ja" => Some(Self::Ja),
            _ => None,
        }
    }
}

/// User language preference stored in `ui_prefs_v1` and `localStorage["fora-language"]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LanguagePref {
    #[default]
    Auto,
    Explicit(Locale),
}

impl LanguagePref {
    pub const fn storage_value(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Explicit(locale) => locale.code(),
        }
    }

    pub fn from_storage_value(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
            return Self::Auto;
        }
        Locale::from_tag(trimmed)
            .map(Self::Explicit)
            .unwrap_or(Self::Auto)
    }

    pub fn resolve(self) -> Locale {
        match self {
            Self::Explicit(locale) => locale,
            Self::Auto => detect_browser_locale(),
        }
    }
}

static CACHED_BROWSER_LOCALE: std::sync::OnceLock<Locale> = std::sync::OnceLock::new();

/// Detect the best matching locale from the browser's `navigator.languages` / `navigator.language`.
/// Cached in a `OnceLock` so `t()` / `tf()` never cross the WASM-JS boundary on every string lookup.
/// In `example-data` builds (used by Playwright E2E), defaults to `Locale::En` so test selectors
/// stay deterministic across host OS locales unless the user explicitly switches language.
pub fn detect_browser_locale() -> Locale {
    *CACHED_BROWSER_LOCALE.get_or_init(|| {
        #[cfg(all(target_arch = "wasm32", not(feature = "example-data")))]
        {
            if let Some(win) = web_sys::window() {
                let nav = win.navigator();
                let langs = nav.languages();
                for idx in 0..langs.length() {
                    if let Some(tag) = langs.get(idx).as_string() {
                        if let Some(loc) = Locale::from_tag(&tag) {
                            return loc;
                        }
                    }
                }
                if let Some(tag) = nav.language() {
                    if let Some(loc) = Locale::from_tag(&tag) {
                        return loc;
                    }
                }
            }
        }
        Locale::En
    })
}

pub fn load_language_pref_from_local_storage() -> LanguagePref {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(val) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item(LANGUAGE_STORAGE_KEY).ok().flatten())
        {
            return LanguagePref::from_storage_value(&val);
        }
    }
    LanguagePref::Auto
}

pub fn save_language_pref_to_local_storage(pref: LanguagePref) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item(LANGUAGE_STORAGE_KEY, pref.storage_value());
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = pref;
    }
}

pub static LANGUAGE_PREF: GlobalSignal<LanguagePref> =
    Global::new(load_language_pref_from_local_storage);

/// Monotonic counter bumped whenever a locale catalog finishes loading or the
/// active language changes, causing all components calling [`t`]/[`tf`] to re-render.
pub static I18N_REVISION: GlobalSignal<u64> = Global::new(|| 0);

static CATALOGS: LazyLock<Mutex<HashMap<Locale, HashMap<String, String>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(target_arch = "wasm32")]
static IN_FLIGHT_LOCALES: LazyLock<Mutex<HashSet<Locale>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

pub fn active_locale() -> Locale {
    LANGUAGE_PREF.read().resolve()
}

/// Apply `lang` and `dir` (`rtl` / `ltr`) on `<html>`.
pub fn apply_locale_to_dom(locale: Locale) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(el) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.document_element())
        {
            let _ = el.set_attribute("lang", locale.code());
            let _ = el.set_attribute("dir", if locale.is_rtl() { "rtl" } else { "ltr" });
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = locale;
    }
}

/// Resolve the fetch URL for `i18n/<code>.json`, mirroring `constants::wasm_asset_url_from_pathname`.
pub fn i18n_asset_url_from_pathname(pathname: &str, code: &str) -> String {
    for prefix in ["/v1/contract/web/", "/v2/contract/web/"] {
        if let Some(pos) = pathname.find(prefix) {
            let base_prefix = &pathname[..pos + prefix.len()];
            let after = &pathname[pos + prefix.len()..];
            if let Some(id) = after.split('/').next().filter(|s| !s.is_empty()) {
                return format!("{base_prefix}{id}/i18n/{code}.json");
            }
        }
    }
    format!("i18n/{code}.json")
}

/// Ensure the active locale's DOM attributes are applied and its JSON catalog
/// (if non-English) is fetched and cached asynchronously.
pub fn activate_locale(locale: Locale) {
    apply_locale_to_dom(locale);
    if locale == Locale::En {
        let next = I18N_REVISION.peek().wrapping_add(1);
        *I18N_REVISION.write() = next;
        return;
    }
    let already_loaded = CATALOGS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(&locale);
    if already_loaded {
        let next = I18N_REVISION.peek().wrapping_add(1);
        *I18N_REVISION.write() = next;
    } else {
        #[cfg(target_arch = "wasm32")]
        {
            {
                let mut in_flight = IN_FLIGHT_LOCALES
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !in_flight.insert(locale) {
                    return;
                }
            }
            crate::util::safe_spawn_local(async move {
                let fetched = fetch_locale_json(locale).await;
                IN_FLIGHT_LOCALES
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&locale);
                match fetched {
                    Ok(map) => {
                        CATALOGS
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(locale, map);
                        let next = I18N_REVISION.peek().wrapping_add(1);
                        *I18N_REVISION.write() = next;
                    }
                    Err(err) => {
                        dioxus::logger::tracing::warn!(
                            "Failed to load i18n catalog for {}: {err}",
                            locale.code()
                        );
                    }
                }
            });
        }
    }
}

#[cfg(target_arch = "wasm32")]
async fn fetch_locale_json(locale: Locale) -> Result<HashMap<String, String>, String> {
    use wasm_bindgen::JsCast;
    use wasm_bindgen_futures::JsFuture;

    let window = web_sys::window().ok_or_else(|| "window is unavailable".to_string())?;
    let pathname = window.location().pathname().unwrap_or_default();
    let url = i18n_asset_url_from_pathname(&pathname, locale.code());

    let resp_val = JsFuture::from(window.fetch_with_str(&url))
        .await
        .map_err(|err| format!("fetch {url} failed: {err:?}"))?;
    let resp: web_sys::Response = resp_val
        .dyn_into()
        .map_err(|_| format!("fetch {url} returned non-Response"))?;
    if !resp.ok() {
        return Err(format!("fetch {url} returned HTTP {}", resp.status()));
    }
    let text_promise = resp
        .text()
        .map_err(|err| format!("read text of {url} failed: {err:?}"))?;
    let text_val = JsFuture::from(text_promise)
        .await
        .map_err(|err| format!("await text of {url} failed: {err:?}"))?;
    let text = text_val
        .as_string()
        .ok_or_else(|| format!("response body of {url} was not a string"))?;
    freenet_stdlib::prelude::serde_json::from_str::<HashMap<String, String>>(&text)
        .map_err(|err| format!("invalid JSON in {url}: {err}"))
}

/// Translate a static UI string using the active locale (falling back cleanly to
/// the English source string if English is active or the catalog is still loading).
pub fn t(english: &str) -> String {
    let _rev = *I18N_REVISION.read();
    let locale = LANGUAGE_PREF.read().resolve();
    if locale == Locale::En {
        return english.to_string();
    }
    let catalogs = CATALOGS.lock().unwrap_or_else(|e| e.into_inner());
    catalogs
        .get(&locale)
        .and_then(|map| map.get(english))
        .filter(|val| !val.is_empty())
        .cloned()
        .unwrap_or_else(|| english.to_string())
}

fn format_template(template: &str, args: &[(&str, &str)]) -> String {
    if args.is_empty() || !template.contains('{') {
        return template.to_string();
    }
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find('}') {
            let key = &after_open[..close];
            if !key.contains('{') {
                if let Some((_, value)) = args.iter().find(|(name, _)| *name == key) {
                    out.push_str(value);
                    rest = &after_open[close + 1..];
                    continue;
                }
            }
        }
        out.push('{');
        rest = after_open;
    }
    out.push_str(rest);
    out
}

/// Translate a template string containing `{name}` placeholders and substitute `args`
/// in a single pass so user-supplied values containing `{other}` are never re-expanded.
pub fn tf(english: &str, args: &[(&str, &str)]) -> String {
    let template = t(english);
    format_template(&template, args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn extract_placeholders(s: &str) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'{' {
                if let Some(end) = s[i + 1..].find('}') {
                    let name = &s[i + 1..i + 1 + end];
                    if !name.is_empty()
                        && name
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        set.insert(name.to_string());
                        i += end + 2;
                        continue;
                    }
                }
            }
            i += 1;
        }
        set
    }

    #[test]
    fn bcp47_tags_map_to_expected_locales() {
        assert_eq!(Locale::from_tag("en-US"), Some(Locale::En));
        assert_eq!(Locale::from_tag("it-IT"), Some(Locale::It));
        assert_eq!(Locale::from_tag("zh"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_tag("zh-CN"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_tag("zh-Hans"), Some(Locale::ZhCn));
        assert_eq!(Locale::from_tag("zh-TW"), Some(Locale::ZhTw));
        assert_eq!(Locale::from_tag("zh-HK"), Some(Locale::ZhTw));
        assert_eq!(Locale::from_tag("zh-Hant-TW"), Some(Locale::ZhTw));
        assert_eq!(Locale::from_tag("ru-RU"), Some(Locale::Ru));
        assert_eq!(Locale::from_tag("ar-SA"), Some(Locale::Ar));
        assert_eq!(Locale::from_tag("fa-IR"), Some(Locale::Fa));
        assert_eq!(Locale::from_tag("es-MX"), Some(Locale::Es));
        assert_eq!(Locale::from_tag("pt-BR"), Some(Locale::PtBr));
        assert_eq!(Locale::from_tag("pt-PT"), Some(Locale::PtBr));
        assert_eq!(Locale::from_tag("de-AT"), Some(Locale::De));
        assert_eq!(Locale::from_tag("fr-CA"), Some(Locale::Fr));
        assert_eq!(Locale::from_tag("tr-TR"), Some(Locale::Tr));
        assert_eq!(Locale::from_tag("uk-UA"), Some(Locale::Uk));
        assert_eq!(Locale::from_tag("ja-JP"), Some(Locale::Ja));
        assert_eq!(Locale::from_tag("xx-UNKNOWN"), None);
    }

    #[test]
    fn rtl_locales_are_arabic_and_persian_only() {
        for loc in Locale::ALL {
            assert_eq!(
                loc.is_rtl(),
                matches!(loc, Locale::Ar | Locale::Fa),
                "unexpected RTL flag for {loc:?}"
            );
        }
    }

    #[test]
    fn i18n_asset_url_resolves_web_container_and_custom_domain() {
        assert_eq!(
            i18n_asset_url_from_pathname("/v1/contract/web/AbCd1234/", "it"),
            "/v1/contract/web/AbCd1234/i18n/it.json"
        );
        assert_eq!(
            i18n_asset_url_from_pathname("/v2/contract/web/XyZ987/index.html", "zh-CN"),
            "/v2/contract/web/XyZ987/i18n/zh-CN.json"
        );
        assert_eq!(i18n_asset_url_from_pathname("/", "ar"), "i18n/ar.json");
        assert_eq!(i18n_asset_url_from_pathname("", "ja"), "i18n/ja.json");
    }

    #[test]
    fn language_pref_roundtrips() {
        assert_eq!(LanguagePref::from_storage_value("auto"), LanguagePref::Auto);
        assert_eq!(LanguagePref::from_storage_value(""), LanguagePref::Auto);
        for loc in Locale::ALL {
            let pref = LanguagePref::Explicit(loc);
            assert_eq!(LanguagePref::from_storage_value(pref.storage_value()), pref);
        }
    }

    #[test]
    fn all_external_locale_catalogs_are_valid_complete_and_preserve_placeholders() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let i18n_dir = manifest_dir.join("public").join("i18n");
        let en_path = manifest_dir.join("i18n").join("en.json");
        let en_raw = std::fs::read_to_string(&en_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", en_path.display()));
        let en_map: HashMap<String, String> =
            freenet_stdlib::prelude::serde_json::from_str(&en_raw)
                .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", en_path.display()));
        assert!(!en_map.is_empty(), "en.json must not be empty");
        assert!(
            !i18n_dir.join("en.json").exists(),
            "en.json should live in ui/i18n/, not ui/public/i18n/ (avoids bundling 125 KB unused file)"
        );

        for loc in Locale::EXTERNAL {
            let path = i18n_dir.join(format!("{}.json", loc.code()));
            let raw = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("missing locale file {}: {e}", path.display()));
            let map: HashMap<String, String> =
                freenet_stdlib::prelude::serde_json::from_str(&raw)
                    .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", path.display()));
            for key in map.keys() {
                assert!(
                    en_map.contains_key(key),
                    "locale {} contains stale/extra key {:?}",
                    loc.code(),
                    key
                );
            }
            for key in en_map.keys() {
                let val = map.get(key).unwrap_or_else(|| {
                    panic!("locale {} is missing key {:?}", loc.code(), key)
                });
                assert!(
                    !val.trim().is_empty(),
                    "locale {} has empty translation for {:?}",
                    loc.code(),
                    key
                );
                let expected_ph = extract_placeholders(key);
                let actual_ph = extract_placeholders(val);
                assert_eq!(
                    actual_ph,
                    expected_ph,
                    "locale {} placeholder mismatch for {:?}: got {:?}",
                    loc.code(),
                    key,
                    val
                );
            }
        }
    }

    #[test]
    fn non_latin_locale_catalogs_have_no_untranslated_english_fallbacks() {
        const TECHNICAL_ALLOWLIST: &[&str] = &[
            "GK ${usd}",
            "GhostKey: ${usd}",
            "Hive (Freenet)",
            "NSFW",
            "PoW {bits}b",
            "PoW {r}/{t}b",
            "PoW: Argon2id",
            "PoW: {label}",
            "Re: {title}",
            "rev {rev}",
            "{bits}b PoW",
            "≥ $1",
            "≥ $5",
            "≥ $10",
            "≥ $25",
            "≥ $50",
        ];
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let i18n_dir = manifest_dir.join("public").join("i18n");
        let en_path = manifest_dir.join("i18n").join("en.json");
        let en_raw = std::fs::read_to_string(&en_path).expect("read en.json");
        let en_map: HashMap<String, String> =
            freenet_stdlib::prelude::serde_json::from_str(&en_raw).expect("parse en.json");

        let non_latin = [
            Locale::Ar,
            Locale::Fa,
            Locale::Ja,
            Locale::Ru,
            Locale::Uk,
            Locale::ZhCn,
            Locale::ZhTw,
        ];
        let mut violations: Vec<String> = Vec::new();
        for loc in non_latin {
            let path = i18n_dir.join(format!("{}.json", loc.code()));
            let raw = std::fs::read_to_string(&path).expect("read locale json");
            let map: HashMap<String, String> =
                freenet_stdlib::prelude::serde_json::from_str(&raw).expect("parse locale json");
            for (key, en_val) in &en_map {
                if en_val.len() <= 3 || TECHNICAL_ALLOWLIST.contains(&key.as_str()) {
                    continue;
                }
                if map.get(key).is_some_and(|v| v == en_val) {
                    violations.push(format!("{}: {:?}", loc.code(), key));
                }
            }
        }
        assert!(
            violations.is_empty(),
            "Found untranslated English fallbacks in non-Latin catalogs ({}):\n{}",
            violations.len(),
            violations.join("\n")
        );
    }

    #[test]
    fn tf_substitutes_in_single_pass_without_reexpanding_user_values() {
        let rendered = format_template(
            "{actor} invited {target}",
            &[("actor", "Alice {target}"), ("target", "Bob")],
        );
        assert_eq!(rendered, "Alice {target} invited Bob");
    }
}
