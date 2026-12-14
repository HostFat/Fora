(() => {
  // === Single-line configuration ===
  const CONTRACT_ID = "BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW";
  // Paste the official Support Forum base58 board ID here once created
  // (e.g. "9ukSZUdajpgnstuUa7ChfRTCy5fKeokbme3tRh3XZ2qU"). When empty, the
  // Support Forum button opens Explore on web.freenet.org.
  const SUPPORT_BOARD_ID = "FBoNXa93Gus8utvZ4Fu15XFZNe9oF5A12LdLJuSeLP5U";
  const GATEWAY_ORIGIN = "https://web.freenet.org";
  const LOCAL_NODE_ORIGIN = "http://127.0.0.1:7509";
  const FREENET_SITE_URL = "https://freenet.org/";
  const GHOSTKEY_URL = "https://freenet.org/ghostkey/";
  const FREENET_BITCOIN_URL = "https://github.com/freenet/freenet-bitcoin";
  const STORAGE_KEY = "freefora_site_lang_v1";
  const RTL_LOCALES = new Set(["ar", "fa"]);

  const localNodeBase = `${LOCAL_NODE_ORIGIN}/v1/contract/web/${CONTRACT_ID}/`;
  const gatewayBase = `${GATEWAY_ORIGIN}/v1/contract/web/${CONTRACT_ID}/`;
  const supportUrl = SUPPORT_BOARD_ID
    ? `${localNodeBase}?route=/view/${SUPPORT_BOARD_ID}`
    : `${gatewayBase}#/explore`;

  const ctaLocal = document.getElementById("cta-local");
  const ctaGateway = document.getElementById("cta-gateway");
  const ctaSupport = document.getElementById("cta-support");
  const cardGateway = document.getElementById("card-gateway-link");
  const cardLocal = document.getElementById("card-local-link");
  const cardDirectUri = document.getElementById("card-direct-uri");
  const footerGateway = document.getElementById("footer-gateway-link");
  const supportNote = document.getElementById("support-note");
  const contractCode = document.getElementById("contract-id-code");

  if (ctaLocal) ctaLocal.href = localNodeBase;
  if (cardLocal) cardLocal.href = localNodeBase;
  if (cardDirectUri) {
    cardDirectUri.href = localNodeBase;
    cardDirectUri.textContent = localNodeBase;
  }
  if (ctaGateway) ctaGateway.href = `${gatewayBase}#/explore`;
  if (cardGateway) cardGateway.href = `${gatewayBase}#/explore`;
  if (footerGateway) footerGateway.href = `${gatewayBase}#/explore`;
  if (ctaSupport) ctaSupport.href = supportUrl;
  if (contractCode) contractCode.textContent = CONTRACT_ID;
  if (supportNote && SUPPORT_BOARD_ID) {
    supportNote.style.display = "none";
  }

  const catalogs = window.FREEFORA_I18N || {};
  const supported = Object.keys(catalogs);

  function hasCatalog(code) {
    return typeof code === "string" && Object.hasOwn(catalogs, code);
  }

  function resolveLocale(raw) {
    if (!raw) return null;
    const norm = String(raw).trim().toLowerCase().replace("_", "-");
    if (norm === "pt-br" || norm.startsWith("pt")) return hasCatalog("pt-BR") ? "pt-BR" : null;
    if (norm === "zh-tw" || norm === "zh-hk" || norm === "zh-mo" || norm.includes("hant")) {
      return hasCatalog("zh-TW") ? "zh-TW" : null;
    }
    if (norm.startsWith("zh")) return hasCatalog("zh-CN") ? "zh-CN" : null;
    const exact = supported.find((code) => code.toLowerCase() === norm);
    if (exact) return exact;
    const base = norm.split("-")[0];
    return supported.find((code) => code.toLowerCase() === base) || null;
  }

  function detectInitialLocale() {
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (hasCatalog(saved)) return saved;
    } catch {}
    const langs = navigator.languages && navigator.languages.length
      ? navigator.languages
      : [navigator.language || "en"];
    for (const lang of langs) {
      const match = resolveLocale(lang);
      if (hasCatalog(match)) return match;
    }
    return "en";
  }

  let activeLocale = "en";

  function setTextWithInlineLinks(el, text) {
    if (el.tagName === "A" || el.tagName === "BUTTON") {
      el.textContent = text;
      return;
    }
    const tokenRe = /(GhostKey|freenet-bitcoin|(?<![A-Za-z0-9.-])freenet\.org(?!\/open))/g;
    if (!tokenRe.test(text)) {
      el.textContent = text;
      return;
    }
    tokenRe.lastIndex = 0;
    el.textContent = "";
    let last = 0;
    let match;
    while ((match = tokenRe.exec(text)) !== null) {
      if (match.index > last) {
        el.appendChild(document.createTextNode(text.slice(last, match.index)));
      }
      const token = match[0];
      const a = document.createElement("a");
      a.href = token === "GhostKey"
        ? GHOSTKEY_URL
        : token === "freenet-bitcoin"
          ? FREENET_BITCOIN_URL
          : FREENET_SITE_URL;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.className = "inline-link";
      a.textContent = token;
      el.appendChild(a);
      last = match.index + token.length;
    }
    if (last < text.length) {
      el.appendChild(document.createTextNode(text.slice(last)));
    }
  }

  function applyLocale(locale) {
    const code = hasCatalog(locale) ? locale : "en";
    activeLocale = code;
    const dict = catalogs[code] || catalogs.en || {};
    const fallback = catalogs.en || {};

    document.documentElement.lang = code;
    document.documentElement.dir = RTL_LOCALES.has(code) ? "rtl" : "ltr";

    const pageTitle = dict.page_title ?? fallback.page_title;
    if (typeof pageTitle === "string" && pageTitle) {
      document.title = pageTitle;
    }

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      const text = dict[key] ?? fallback[key];
      if (typeof text === "string") {
        setTextWithInlineLinks(el, text);
      }
    });

    const select = document.getElementById("lang-select");
    if (select) {
      select.value = code;
      const chooseLabel = dict.choose_language ?? fallback.choose_language;
      if (typeof chooseLabel === "string" && chooseLabel) {
        select.setAttribute("aria-label", chooseLabel);
      }
    }
  }

  const select = document.getElementById("lang-select");
  if (select) {
    select.addEventListener("change", (evt) => {
      const next = evt.target.value;
      try {
        window.localStorage.setItem(STORAGE_KEY, next);
      } catch {}
      applyLocale(next);
    });
  }

  const copyBtn = document.getElementById("copy-contract-btn");
  if (copyBtn) {
    let resetTimer = null;
    copyBtn.addEventListener("click", async () => {
      let copied = false;
      try {
        await navigator.clipboard.writeText(CONTRACT_ID);
        copied = true;
      } catch {
        const ta = document.createElement("textarea");
        ta.value = CONTRACT_ID;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        try { copied = Boolean(document.execCommand("copy")); } catch {}
        document.body.removeChild(ta);
      }
      if (!copied) return;
      const dict = catalogs[activeLocale] || catalogs.en || {};
      const fallback = catalogs.en || {};
      copyBtn.textContent = dict.copied_btn || fallback.copied_btn || "Copied!";
      if (resetTimer) clearTimeout(resetTimer);
      resetTimer = setTimeout(() => {
        const cur = catalogs[activeLocale] || catalogs.en || {};
        const fb = catalogs.en || {};
        copyBtn.textContent = cur.copy_btn || fb.copy_btn || "Copy";
      }, 2000);
    });
  }

  applyLocale(detectInitialLocale());
})();
