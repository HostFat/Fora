(() => {
  const STORAGE_KEY = "freefora_site_lang_v1";

  const I18N = {
    en: {
      page_title: "fora-cli — Headless Admin & AI-Agent CLI for Fora",
      nav_home: "Home",
      nav_downloads: "Downloads",
      nav_security: "Security",
      nav_quickstart: "Quick Start",
      nav_commands: "Commands",
      hero_pill: "Standalone Binary · Post-Quantum · Local Freenet Node",
      hero_title: "fora-cli — Headless admin & AI-agent CLI for Fora.",
      hero_sub:
        "Provision categories, sections, roles, topics, replies, news banners, and member moderation straight from your terminal or AI assistant — talking natively to your local Freenet node with zero browser automation and an instant Owner kill-switch.",
      cta_releases: "Download from GitHub Releases",
      cta_quickstart: "Quick Start Guide",
      cta_readme: "Full README on GitHub",
      ws_label: "Default local Freenet WebSocket API:",
      dl_title: "Prebuilt Binaries (Linux, macOS, Windows)",
      dl_sub:
        "Every release archive contains a single self-contained binary with Fora's contract WASMs embedded inside — no repository clone or extra files required.",
      dl_btn: "Download latest",
      dl_verify_title: "Checksums & All Releases",
      dl_all_btn: "All releases",
      dl_note:
        "macOS tip: if Gatekeeper warns about an unsigned binary on first launch, run xattr -d com.apple.quarantine ./fora-cli. To compile from source instead, run cargo build --release --manifest-path tools/fora-cli/Cargo.toml inside the Fora repository.",
      sec_head_title: "Security Model & Instant Owner Kill-Switch",
      sec_head_sub:
        "Delegate day-to-day forum administration to a script or AI agent without ever sharing your 24-word Owner Master Seed.",
      sec_box_title: "No Owner powers — enforced cryptographically by Freenet contracts",
      sec_box_desc:
        "fora-cli joins your board as a separate identity and only gains authority when you promote it to Admin from the Fora UI. It can never change board privacy/Open Join/PoW settings, appoint or revoke other admins, or transfer ownership. Clicking Revoke Admin (or Ban) in the UI cuts off all CLI writes immediately.",
      sec_c1_title: "Local-only key store",
      sec_c1_desc:
        "Hybrid Ed25519 + ML-DSA-65 keys are generated and stored strictly on local disk (%APPDATA%\\fora-cli\\store.cbor on Windows, ~/.config/fora-cli/store.cbor on Linux, or ~/Library/Application Support/fora-cli/store.cbor on macOS). Private keys are never printed to stdout or stderr.",
      sec_c2_title: "Granular news permission",
      sec_c2_desc:
        "Editing the board-wide top News banner is disabled by default even for admins. Enable \"Can edit news\" on the CLI account in the Fora UI only if you want automated announcements.",
      sec_c3_title: "Pause & resume anytime",
      sec_c3_desc:
        "Revoke Admin to pause the CLI at any moment, and click Make Admin later to resume with zero re-setup — all earlier groups, sections, roles, and topics stay cryptographically valid via AuthorityProof.",
      qs_title: "Quick Start (4 Steps)",
      qs_sub:
        "Make sure your local Freenet node is running, then initialize an agent identity and grant it Admin rights on your board.",
      qs_1_title: "Create a dedicated local identity",
      qs_1_desc: "Generates a post-quantum signing keypair stored strictly on local disk.",
      qs_2_title: "Join your board",
      qs_2_desc:
        "Use --open-join for public boards, or --invite-file for private/invite-only boards so invite links never appear in shell history.",
      qs_3_title: "Approve as Admin in the Fora UI",
      qs_3_desc:
        "Open your forum in Fora as Owner → Members → locate \"ForaAssistant\" → click Promote to full member (if joined via Open Join) → click Make Admin. Optionally toggle \"Can edit news\".",
      qs_4_title: "Verify live status & start managing",
      qs_4_desc: "Export FORA_BOARD once so you don't need to pass --board on every command.",
      cmd_title: "Command Reference",
      cmd_sub:
        "Every command supports --json for structured automation output and reads FORA_BOARD and FORA_WS_URL from the environment.",
      cmd_g1_title: "Board Status & Top News Banner",
      cmd_g1_desc:
        "Check active admin / kill-switch status, list members, and publish or hide the board-wide news bar.",
      cmd_g2_title: "Groups & Sections",
      cmd_g2_desc:
        "Organize your forum structure with emoji icons, colors, descriptions, sort order, and role-restricted access.",
      cmd_g3_title: "Topics, Icons & Replies",
      cmd_g3_desc:
        "Publish starter threads with BitcoinTalk-style message icons (--icon), multi-line --body-file Markdown, pins, and topic flags.",
      cmd_g4_title: "Roles & Member Moderation",
      cmd_g4_desc:
        "Define custom moderator roles, generate invites, promote open-join members, or apply temporary/permanent bans.",
      flags_title: "Global Flags & Environment Variables",
      tbl_flag: "Flag",
      tbl_env: "Env Variable",
      tbl_desc: "Description",
      flag_ws:
        "Local Freenet node WebSocket API URL (default: ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native).",
      flag_state:
        "Directory holding local store.cbor keys & joined board metadata (never commit to git).",
      flag_contracts:
        "Optional override directory for contract .wasm files (defaults to embedded WASMs or repo ui/public/contracts).",
      flag_board:
        "Base58 Board ID or #/forum/<ID> URL used by board, group, section, role, topic, member, and news commands.",
      flag_json: "Emit machine-readable JSON output for shell scripts and AI agents.",
      copy_btn: "Copy",
      copied_btn: "Copied!",
      footer_tagline: "— Decentralized forums on Freenet",
      footer_releases: "Releases",
      footer_security: "Security"
    },
    it: {
      page_title: "fora-cli — CLI headless per amministrazione e agenti AI su Fora",
      nav_home: "Home",
      nav_downloads: "Download",
      nav_security: "Sicurezza",
      nav_quickstart: "Avvio rapido",
      nav_commands: "Comandi",
      hero_pill: "Binario autonomo · Post-quantistico · Nodo Freenet locale",
      hero_title: "fora-cli — CLI headless per amministrazione e agenti AI su Fora.",
      hero_sub:
        "Crea gruppi, sezioni, ruoli, discussioni, risposte, barra news e moderazione membri direttamente dal terminale o da un assistente AI — collegato nativamente al tuo nodo Freenet locale, senza automazione browser e con kill-switch istantaneo dell'Owner.",
      cta_releases: "Scarica da GitHub Releases",
      cta_quickstart: "Guida di avvio rapido",
      cta_readme: "README completo su GitHub",
      ws_label: "API WebSocket predefinita del nodo Freenet locale:",
      dl_title: "Binari precompilati (Linux, macOS, Windows)",
      dl_sub:
        "Ogni archivio contiene un singolo binario autonomo con i contratti WASM di Fora già integrati — non serve clonare il repository né scaricare altri file.",
      dl_btn: "Scarica ultima versione",
      dl_verify_title: "Checksum e tutte le release",
      dl_all_btn: "Tutte le release",
      dl_note:
        "Nota macOS: se Gatekeeper blocca il binario non firmato al primo avvio, esegui xattr -d com.apple.quarantine ./fora-cli. Per compilare da sorgente, esegui cargo build --release --manifest-path tools/fora-cli/Cargo.toml nella repository Fora.",
      sec_head_title: "Modello di sicurezza e kill-switch istantaneo dell'Owner",
      sec_head_sub:
        "Delega la gestione quotidiana del forum a uno script o agente AI senza mai condividere il tuo Master Seed da 24 parole.",
      sec_box_title: "Nessun potere da Owner — verificato crittograficamente dai contratti Freenet",
      sec_box_desc:
        "fora-cli entra nel forum con una propria identità separata e ottiene permessi solo quando lo promuovi ad Admin dalla UI di Fora. Non può mai modificare privacy/Open Join/PoW, nominare o revocare altri admin o trasferire la proprietà. Cliccare Revoca Admin (o Ban) dalla UI blocca all'istante ogni scrittura della CLI.",
      sec_c1_title: "Chiavi solo su disco locale",
      sec_c1_desc:
        "Le chiavi ibride Ed25519 + ML-DSA-65 sono generate e salvate solo localmente (%APPDATA%\\fora-cli\\store.cbor su Windows, ~/.config/fora-cli/store.cbor su Linux, ~/Library/Application Support/fora-cli/store.cbor su macOS). Le chiavi private non vengono mai stampate su stdout o stderr.",
      sec_c2_title: "Permesso news separato",
      sec_c2_desc:
        "La modifica della barra News in alto è disattivata di default anche per gli admin. Attiva «Può modificare news» sull'account CLI dalla UI di Fora solo se desideri gestire annunci automatici.",
      sec_c3_title: "Pausa e riattivazione istantanee",
      sec_c3_desc:
        "Revoca Admin per mettere in pausa la CLI in qualsiasi momento e clicca Rendi Admin per riattivarla senza riconfigurare nulla — tutti i gruppi, sezioni, ruoli e topic precedenti restano validi tramite AuthorityProof.",
      qs_title: "Avvio rapido (4 passaggi)",
      qs_sub:
        "Assicurati che il tuo nodo Freenet locale sia avviato, poi crea un'identità locale e assegnale i permessi Admin sul tuo forum.",
      qs_1_title: "Crea un'identità locale dedicata",
      qs_1_desc: "Genera una coppia di chiavi post-quantistiche salvata esclusivamente sul disco locale.",
      qs_2_title: "Entra nel tuo forum",
      qs_2_desc:
        "Usa --open-join per forum pubblici aperti, oppure --invite-file per forum privati/su invito evitando di lasciare codici nella cronologia della shell.",
      qs_3_title: "Approva come Admin nella UI di Fora",
      qs_3_desc:
        "Apri il forum in Fora come Owner → Membri → trova «ForaAssistant» → clicca Promuovi a membro completo (se entrato con Open Join) → clicca Rendi Admin. Facoltativamente attiva «Può modificare news».",
      qs_4_title: "Verifica lo stato live e inizia",
      qs_4_desc: "Esporta FORA_BOARD una volta sola per non ripetere --board in ogni comando.",
      cmd_title: "Riferimento comandi",
      cmd_sub:
        "Ogni comando supporta --json per output strutturato in script/agenti AI e legge FORA_BOARD e FORA_WS_URL dall'ambiente.",
      cmd_g1_title: "Stato forum e barra News",
      cmd_g1_desc:
        "Verifica stato admin / kill-switch, elenca i membri e pubblica o nascondi la barra news in alto.",
      cmd_g2_title: "Gruppi e sezioni",
      cmd_g2_desc:
        "Organizza la struttura del forum con icone emoji, colori, descrizioni, ordine e restrizioni per ruolo.",
      cmd_g3_title: "Discussioni, icone e risposte",
      cmd_g3_desc:
        "Pubblica discussioni con icone stile BitcoinTalk (--icon), file Markdown multi-riga (--body-file), pin e chiusura.",
      cmd_g4_title: "Ruoli e moderazione membri",
      cmd_g4_desc:
        "Crea ruoli di moderazione personalizzati, genera inviti, promuovi membri open-join o applica ban temporanei/permanenti.",
      flags_title: "Flag globali e variabili d'ambiente",
      tbl_flag: "Flag",
      tbl_env: "Variabile",
      tbl_desc: "Descrizione",
      flag_ws:
        "URL WebSocket del nodo Freenet locale (default: ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native).",
      flag_state:
        "Cartella contenente store.cbor con chiavi locali e forum salvati (non committare mai su git).",
      flag_contracts:
        "Cartella opzionale di override per i contratti .wasm (default: WASM incorporati nel binario o ui/public/contracts).",
      flag_board:
        "Board ID base58 o URL #/forum/<ID> usato da board, group, section, role, topic, member e news.",
      flag_json: "Emette output JSON strutturato per script shell e agenti AI.",
      copy_btn: "Copia",
      copied_btn: "Copiato!",
      footer_tagline: "— Forum decentralizzati su Freenet",
      footer_releases: "Release",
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
    document.querySelectorAll("[data-cli-i18n]").forEach((el) => {
      const key = el.getAttribute("data-cli-i18n");
      if (dict[key]) {
        el.textContent = dict[key];
      }
    });
    const sel = document.getElementById("cli-lang-select");
    if (sel) sel.value = activeLang;
  }

  const sel = document.getElementById("cli-lang-select");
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
