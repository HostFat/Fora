(() => {
  const STORAGE_KEY = "freefora_site_lang_v1";

  const I18N = {
    en: {
      page_title: "Fora — Mirrors, Local Builds & Immutable Releases",
      nav_home: "Home",
      nav_how: "Architecture",
      nav_local: "Local Build",
      nav_mirror: "Mirror",
      nav_immutable: "Immutable",
      hero_pill: "Zero Single Point of Failure · Reproducible WASM · Burn-Key Snapshots",
      hero_title: "Run Fora independently — local builds, mirrors & immutable releases.",
      hero_sub:
        "Forums on Fora live in Freenet contracts, never inside a single web container. Even if the main UI container disappeared or its signing key were compromised, every forum, Explore listing, and Personal Vault remains accessible from any mirror, local build, or frozen immutable snapshot.",
      cta_immutable: "Publish an Immutable Release",
      cta_local: "Run Locally from Source",
      cta_cli: "Headless CLI (fora-cli)",
      how_title: "Why your forums survive any UI outage",
      how_sub:
        "The UI web container is just a replaceable frontend. All forum data and identities live on deterministic Freenet contracts.",
      c1_title: "Same forums & Explore directory",
      c1_desc:
        "Every forum contract, section, topic, DM, and the global Explore directory depends only on the committed contract WASM hashes and forum keys — never on the UI web-container ID. Any mirror built from the same contracts sees the exact same live forums.",
      c2_title: "Delegate origin isolation",
      c2_desc:
        "Freenet isolates delegate storage by WebApp origin. A new mirror starts with a clean slate and cannot read secrets stored under another UI container — protecting users against rogue third-party mirrors.",
      c3_title: "24-word Personal Vault restore",
      c3_desc:
        "Enter your 24-word HD Master Seed on any mirror or local build and your encrypted Personal Vault automatically syncs back your identities and forum memberships — with zero data loss.",
      rule_title: "Golden rule for mirrors: never rebuild contract WASMs",
      rule_desc:
        "Contract keys on Freenet are derived from BLAKE3(BLAKE3(wasm) || params). Always use the committed binaries in ui/public/contracts/ (passing -SkipContractBuild) so your mirror connects to the exact same live forums, Explore directory, and vaults as every other Fora user.",
      local_title: "1. Run a local UI build directly from GitHub source",
      local_sub:
        "The highest-trust way to use Fora: inspect or audit the Rust source yourself, compile locally, and connect directly to your own Freenet node (ws://127.0.0.1:7509) without relying on any published web container.",
      local_req:
        "Prerequisites: Rust 1.94.0 (auto-selected by rust-toolchain.toml), Node.js 22+, dioxus-cli (dx), and a running local Freenet node.",
      local_note:
        "Then open the local URL printed by dx serve in your browser and restore your 24-word Master Seed (or paste any forum ID / invite link).",
      mirror_title: "2. Host an updatable community mirror on Freenet",
      mirror_sub:
        "Publish your own Freenet web container signed with your own keypair so your community always has an independent fallback URL.",
      mirror_desc:
        "Generate a dedicated state directory with your own web-container keypair (never reuse someone else's key) and publish using -SkipContractBuild so all forum contracts remain compatible:",
      mirror_note:
        "Users can open any existing forum directly on your mirror via https://freenet.org/open/#<YOUR_MIRROR_ID>/?route=/view/<FORUM_ID> and browse the exact same Explore directory.",
      imm_title: "3. Publish a frozen Immutable Release (burn-key snapshot)",
      imm_sub:
        "Eliminate supply-chain update risk completely: deploy-fast.ps1 -ImmutableRelease generates single-use Ed25519 keys for the UI (and contracts container), publishes version 1, and permanently destroys all ephemeral private keys immediately after publishing.",
      imm_badge_1: "Recommended · Chunked & Fast",
      imm_opt1_title: "Standard Immutable Snapshot",
      imm_opt1_desc:
        "Publishes an immutable burn-key UI shell, immutable UI WASM chunks, and an immutable burn-key contracts container. Leaves your rolling keys and version file completely untouched.",
      imm_badge_2: "Single Contracts Bundle",
      imm_opt2_title: "Self-Contained Inline Contracts",
      imm_opt2_desc:
        "Bundles all 15 contract & delegate WASMs directly inside the immutable UI container (slightly larger initial download, zero separate contracts container dependency).",
      imm_note:
        "Once published, nobody — not even the original publisher — can ever push an update or backdoor to that Contract ID. For maximum operational security, forum owners can verify the printed UI WASM SHA-256 against a clean GitHub build and use the immutable URL (or fora-cli) for sensitive admin operations.",
      copy_btn: "Copy",
      copied_btn: "Copied!",
      footer_tagline: "— Decentralized forums on Freenet",
      footer_security: "Security"
    },
    it: {
      page_title: "Fora — Mirror, build locali e release immutabili",
      nav_home: "Home",
      nav_how: "Architettura",
      nav_local: "Build locale",
      nav_mirror: "Mirror",
      nav_immutable: "Immutabile",
      hero_pill: "Nessun punto singolo di guasto · WASM riproducibili · Snapshot burn-key",
      hero_title: "Usa Fora in autonomia — build locali, mirror e release immutabili.",
      hero_sub:
        "I forum su Fora vivono nei contratti Freenet, mai dentro un singolo web container. Anche se il container UI principale sparisse o la sua chiave venisse compromessa, ogni forum, la directory Esplora e il Personal Vault restano accessibili da qualsiasi mirror, build locale o snapshot immutabile.",
      cta_immutable: "Pubblica una release immutabile",
      cta_local: "Avvia in locale da sorgente",
      cta_cli: "CLI headless (fora-cli)",
      how_title: "Perché i tuoi forum sopravvivono a qualsiasi problema della UI",
      how_sub:
        "Il web container UI è solo un frontend sostituibile. Tutti i dati dei forum e le identità vivono su contratti Freenet deterministici.",
      c1_title: "Stessi forum e stessa directory Esplora",
      c1_desc:
        "Ogni contratto forum, sezione, discussione, DM e la directory globale Esplora dipendono solo dagli hash WASM dei contratti e dalle chiavi del forum — mai dall'ID del web container UI. Qualsiasi mirror compilato con gli stessi contratti vede gli stessi identici forum live.",
      c2_title: "Isolamento per origine dei delegate",
      c2_desc:
        "Freenet isola lo storage dei delegate per origine WebApp. Un nuovo mirror parte pulito e non può leggere i segreti salvati sotto un altro container UI — proteggendo gli utenti da mirror malevoli.",
      c3_title: "Ripristino istantaneo via 24 parole e Personal Vault",
      c3_desc:
        "Inserisci il tuo Master Seed HD da 24 parole su qualunque mirror o build locale e il tuo Personal Vault cifrato risincronizza automaticamente identità e forum — senza perdere nulla.",
      rule_title: "Regola d'oro per i mirror: mai ricompilare i contratti WASM",
      rule_desc:
        "Le chiavi dei contratti su Freenet derivano da BLAKE3(BLAKE3(wasm) || params). Usa sempre i binari committati in ui/public/contracts/ (passando -SkipContractBuild) così il tuo mirror si collega esattamente agli stessi forum, Esplora e vault di tutti gli altri utenti.",
      local_title: "1. Avvia una build UI locale direttamente dai sorgenti GitHub",
      local_sub:
        "Il livello massimo di fiducia: puoi verificare il codice Rust, compilare in locale e collegarti direttamente al tuo nodo Freenet (ws://127.0.0.1:7509) senza dipendere da alcun web container pubblicato.",
      local_req:
        "Prerequisiti: Rust 1.94.0 (selezionato automaticamente da rust-toolchain.toml), Node.js 22+, dioxus-cli (dx) e un nodo Freenet locale avviato.",
      local_note:
        "Poi apri nel browser l'URL locale stampato da dx serve e ripristina il tuo Master Seed da 24 parole (oppure incolla un Forum ID o un link di invito).",
      mirror_title: "2. Pubblica un mirror comunitario aggiornabile su Freenet",
      mirror_sub:
        "Pubblica il tuo web container Freenet firmato con la tua coppia di chiavi così la community dispone sempre di un URL alternativo indipendente.",
      mirror_desc:
        "Crea una cartella di stato dedicata con la tua coppia di chiavi (senza riutilizzare chiavi altrui) e pubblica usando -SkipContractBuild per mantenere tutti i contratti compatibili:",
      mirror_note:
        "Gli utenti possono aprire qualunque forum esistente direttamente dal tuo mirror tramite https://freenet.org/open/#<TUO_MIRROR_ID>/?route=/view/<FORUM_ID> e sfogliare la stessa directory Esplora.",
      imm_title: "3. Pubblica una release immutabile congelata (burn-key)",
      imm_sub:
        "Elimina alla radice il rischio di aggiornamenti supply-chain: deploy-fast.ps1 -ImmutableRelease genera chiavi Ed25519 usa-e-getta per la UI (e il contracts container), pubblica la versione 1 e distrugge definitivamente tutte le chiavi private effimere subito dopo.",
      imm_badge_1: "Consigliato · Chunked e veloce",
      imm_opt1_title: "Snapshot immutabile standard",
      imm_opt1_desc:
        "Pubblica una shell UI immutabile burn-key, chunk WASM UI immutabili e un contracts container immutabile burn-key. Non tocca minimamente le tue chiavi rolling né il contatore versione.",
      imm_badge_2: "Unico bundle contratti",
      imm_opt2_title: "Contratti inline auto-contenuti",
      imm_opt2_desc:
        "Include tutti i 15 WASM (contratti e delegate) direttamente nel container UI immutabile (download iniziale leggermente più grande, zero dipendenze da un contracts container separato).",
      imm_note:
        "Una volta pubblicata, nessuno al mondo — nemmeno chi l'ha pubblicata — può più spingere aggiornamenti o backdoor su quel Contract ID. Per la massima sicurezza operativa, gli Owner possono verificare lo SHA-256 del WASM UI contro GitHub e usare l'URL immutabile (oppure fora-cli) per le operazioni critiche.",
      copy_btn: "Copia",
      copied_btn: "Copiato!",
      footer_tagline: "— Forum decentralizzati su Freenet",
      footer_security: "Sicurezza"
    }
  };

  function detectLang() {
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved === "it") return "it";
      if (saved && saved !== "it") return "en";
    } catch {}
    const langs = navigator.languages && navigator.languages.length
      ? navigator.languages
      : [navigator.language || "en"];
    for (const lang of langs) {
      if (String(lang).toLowerCase().startsWith("it")) return "it";
    }
    return "en";
  }

  let activeLang = "en";

  function applyLang(code) {
    activeLang = code === "it" ? "it" : "en";
    const dict = I18N[activeLang];
    document.documentElement.lang = activeLang;
    document.title = dict.page_title;
    document.querySelectorAll("[data-m-i18n]").forEach((el) => {
      const key = el.getAttribute("data-m-i18n");
      if (dict[key]) {
        el.textContent = dict[key];
      }
    });
    const sel = document.getElementById("mirror-lang-select");
    if (sel) sel.value = activeLang;
  }

  const sel = document.getElementById("mirror-lang-select");
  if (sel) {
    sel.addEventListener("change", (evt) => {
      const next = evt.target.value;
      try {
        window.localStorage.setItem(STORAGE_KEY, next);
      } catch {}
      applyLang(next);
    });
  }

  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    let timer = null;
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-copy-target");
      const target = id ? document.getElementById(id) : null;
      if (!target) return;
      const text = target.textContent || "";
      let ok = false;
      try {
        await navigator.clipboard.writeText(text);
        ok = true;
      } catch {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        try { ok = Boolean(document.execCommand("copy")); } catch {}
        document.body.removeChild(ta);
      }
      if (!ok) return;
      btn.textContent = I18N[activeLang].copied_btn;
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        btn.textContent = I18N[activeLang].copy_btn;
      }, 2000);
    });
  });

  applyLang(detectLang());
})();
