//! Canonical content-addressed Freenet media page format, deterministic HTML renderer,
//! uncompressed-LZMA2 `.tar.xz` packager, and streaming zero-copy WASM verifier.
//!
//! Security properties enforced on-contract (zero squatting, zero XSS, zero phishing):
//! - Contract `Parameters` are raw 33 bytes: `[sha256: [u8; 32], flags: u8]` (`0 = SFW`, `1 = NSFW`).
//! - Contract state uses Freenet's native `WebApp` framing (`[meta_len=0][web_len][tar_xz]`),
//!   so `/v1/contract/web/<ID>/` serves it directly in any browser without extra proxies.
//! - `validate_state` streams the single-block uncompressed-LZMA2 `.tar.xz` without duplicating
//!   the media payload in RAM, verifies CRC64-XZ + XZ Index/Footer + exact EOF, ensures the TAR
//!   contains ONLY `index.html` and `i.<ext>`, verifies `ext` matches magic bytes of a whitelisted
//!   safe raster image or video format (never HTML/SVG/JS), verifies `SHA-256(i.<ext>) == params.sha256`,
//!   and verifies `index.html` byte-for-byte against `render_canonical_media_html`.
//! - Optional title/back-link context (`?t=&r=&l=`) is read strictly client-side via `textContent`
//!   and strict `/ib/` or `/forum/` route validation, always pinned to the official Fora container ID
//!   (never accepting an arbitrary container ID from the URL).

use sha2::{Digest, Sha256};

/// Exact byte length of `MediaPageParamsV1` wire encoding (`32`-byte SHA-256 + `1`-byte flags).
pub const PARAMS_LEN: usize = 33;
/// Maximum allowed media payload size inside a canonical media page (20 MiB).
pub const MAX_MEDIA_BYTES: usize = 20 * 1024 * 1024;
/// Maximum allowed canonical `index.html` size (16 KiB).
pub const MAX_HTML_BYTES: usize = 16 * 1024;
/// Maximum allowed serialized contract state size (21 MiB — covers 20 MiB media + HTML + TAR/XZ overhead).
pub const MAX_STATE_BYTES: usize = 21 * 1024 * 1024;
/// Official Fora web-container contract ID pinned for validated `Open in Fora` back-links.
pub const OFFICIAL_FORA_CONTAINER_ID: &str = "BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW";

const FLAG_SFW: u8 = 0x00;
const FLAG_NSFW: u8 = 0x01;

/// Raw 33-byte parameters identifying a canonical media page contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MediaPageParamsV1 {
    pub sha256: [u8; 32],
    pub nsfw: bool,
}

impl MediaPageParamsV1 {
    pub const fn new(sha256: [u8; 32], nsfw: bool) -> Self {
        Self { sha256, nsfw }
    }

    pub fn to_bytes(self) -> [u8; PARAMS_LEN] {
        let mut out = [0u8; PARAMS_LEN];
        out[..32].copy_from_slice(&self.sha256);
        out[32] = if self.nsfw { FLAG_NSFW } else { FLAG_SFW };
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != PARAMS_LEN {
            return Err(format!(
                "Invalid media page parameters length: expected {PARAMS_LEN}, got {}",
                bytes.len()
            ));
        }
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&bytes[..32]);
        let nsfw = match bytes[32] {
            FLAG_SFW => false,
            FLAG_NSFW => true,
            other => {
                return Err(format!("Invalid media page flags byte: 0x{other:02x}"));
            }
        };
        Ok(Self { sha256, nsfw })
    }
}

/// Whitelisted safe media format detected strictly from file magic bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanonicalMediaFormat {
    pub ext: &'static str,
    pub asset_name: &'static str,
    pub mime: &'static str,
    pub badge: &'static str,
    pub is_video: bool,
}

const FMT_PNG: CanonicalMediaFormat = CanonicalMediaFormat {
    ext: "png",
    asset_name: "i.png",
    mime: "image/png",
    badge: "PNG",
    is_video: false,
};
const FMT_JPG: CanonicalMediaFormat = CanonicalMediaFormat {
    ext: "jpg",
    asset_name: "i.jpg",
    mime: "image/jpeg",
    badge: "JPEG",
    is_video: false,
};
const FMT_GIF: CanonicalMediaFormat = CanonicalMediaFormat {
    ext: "gif",
    asset_name: "i.gif",
    mime: "image/gif",
    badge: "GIF",
    is_video: false,
};
const FMT_WEBP: CanonicalMediaFormat = CanonicalMediaFormat {
    ext: "webp",
    asset_name: "i.webp",
    mime: "image/webp",
    badge: "WEBP",
    is_video: false,
};
const FMT_AVIF: CanonicalMediaFormat = CanonicalMediaFormat {
    ext: "avif",
    asset_name: "i.avif",
    mime: "image/avif",
    badge: "AVIF",
    is_video: false,
};
const FMT_WEBM: CanonicalMediaFormat = CanonicalMediaFormat {
    ext: "webm",
    asset_name: "i.webm",
    mime: "video/webm",
    badge: "WEBM",
    is_video: true,
};
const FMT_MP4: CanonicalMediaFormat = CanonicalMediaFormat {
    ext: "mp4",
    asset_name: "i.mp4",
    mime: "video/mp4",
    badge: "MP4",
    is_video: true,
};
const FMT_MOV: CanonicalMediaFormat = CanonicalMediaFormat {
    ext: "mov",
    asset_name: "i.mov",
    mime: "video/quicktime",
    badge: "MOV",
    is_video: true,
};
const FMT_OGV: CanonicalMediaFormat = CanonicalMediaFormat {
    ext: "ogv",
    asset_name: "i.ogv",
    mime: "video/ogg",
    badge: "OGV",
    is_video: true,
};

/// Detect a whitelisted safe raster image or inline video strictly from its leading bytes.
/// Requires at least 12 bytes for container formats (WebP, AVIF, MP4, MOV).
pub fn detect_canonical_media_format(head: &[u8]) -> Option<CanonicalMediaFormat> {
    if head.len() >= 8 && head[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some(FMT_PNG);
    }
    if head.len() >= 3 && head[..3] == [0xFF, 0xD8, 0xFF] {
        return Some(FMT_JPG);
    }
    if head.len() >= 6 && (&head[..6] == b"GIF87a" || &head[..6] == b"GIF89a") {
        return Some(FMT_GIF);
    }
    if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return Some(FMT_WEBP);
    }
    if head.len() >= 4 && head[..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        return Some(FMT_WEBM);
    }
    if head.len() >= 4 && &head[..4] == b"OggS" {
        return Some(FMT_OGV);
    }
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        let brand = &head[8..12];
        if brand == b"avif" || brand == b"avis" {
            return Some(FMT_AVIF);
        }
        if brand == b"qt  " {
            return Some(FMT_MOV);
        }
        if matches!(
            brand,
            b"isom"
                | b"iso2"
                | b"iso3"
                | b"iso4"
                | b"iso5"
                | b"iso6"
                | b"mp41"
                | b"mp42"
                | b"M4V "
                | b"avc1"
                | b"mp71"
                | b"dash"
                | b"MSNV"
                | b"f4v "
        ) {
            return Some(FMT_MP4);
        }
    }
    None
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn format_human_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Deterministically render the canonical self-contained `index.html` for a media page.
///
/// The contract's `validate_state` reproduces this exact HTML byte-for-byte from
/// `(params, format, media_bytes_len)` and rejects any state whose `index.html` differs.
pub fn render_canonical_media_html(
    params: &MediaPageParamsV1,
    format: CanonicalMediaFormat,
    media_bytes_len: u64,
) -> String {
    let sha_hex = hex_encode_32(&params.sha256);
    let short_sha = &sha_hex[..12];
    let dl_name = format!("fora-{}.{}", &sha_hex[..8], format.ext);
    let size_label = format_human_bytes(media_bytes_len);
    let asset = format.asset_name;
    let badge = format.badge;

    let media_tag_html = if format.is_video {
        format!(
            r#"<video id="media-el" class="media vid{nsfw_cls}" src="{asset}" controls playsinline preload="metadata"></video>"#,
            nsfw_cls = if params.nsfw { " blurred" } else { "" }
        )
    } else {
        format!(
            r#"<img id="media-el" class="media img{nsfw_cls}" src="{asset}" alt="{dl_name}" title="Click to toggle 100% zoom">"#,
            nsfw_cls = if params.nsfw { " blurred" } else { "" }
        )
    };

    let nsfw_curtain_html = if params.nsfw {
        r#"<div id="nsfw-curtain" class="nsfw-curtain"><span class="nsfw-pill">NSFW</span><p>This media is marked sensitive (NSFW).</p><button type="button" id="nsfw-reveal" class="btn accent">Show media</button></div>"#
    } else {
        ""
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>{dl_name} — Fora on Freenet</title>
<style>
:root{{--bg:#0d0e11;--panel:#15171c;--border:#272a33;--text:#eceff4;--muted:#9aa1b0;--accent:#4da3ff;--accent-h:#6bb4ff;--green:#22c55e;--btn:#1c1f26;--btn-h:#262a34}}
@media(prefers-color-scheme:light){{:root{{--bg:#f4f5f7;--panel:#ffffff;--border:#dcdfe6;--text:#181a1f;--muted:#5c6370;--accent:#006be6;--accent-h:#0057bd;--green:#16a34a;--btn:#eef0f4;--btn-h:#e2e5ec}}}}
*{{box-sizing:border-box}}
html,body{{margin:0;padding:0;min-height:100%;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}}
body{{display:flex;flex-direction:column;align-items:center;justify-content:center;padding:18px 14px 28px;gap:14px}}
.caption{{margin:0;font-size:15px;font-weight:600;max-width:92vw;text-align:center;word-break:break-word;color:var(--text);display:none}}
.stage{{position:relative;display:flex;align-items:center;justify-content:center;max-width:96vw;border-radius:10px;overflow:hidden;background:#000;box-shadow:0 12px 36px rgba(0,0,0,.35)}}
.stage.zoomed{{overflow:auto;max-width:98vw;max-height:86vh;display:block}}
.media{{display:block;max-width:96vw;max-height:80vh;width:auto;height:auto;object-fit:contain}}
.media.img{{cursor:zoom-in}}
.stage.zoomed .media.img{{max-width:none;max-height:none;cursor:zoom-out}}
.media.blurred{{filter:blur(28px);transform:scale(1.06);pointer-events:none;user-select:none}}
.nsfw-curtain{{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;background:rgba(10,11,14,.72);color:#fff;padding:20px;text-align:center}}
.nsfw-curtain p{{margin:0;font-size:13px;opacity:.9}}
.nsfw-pill{{padding:3px 10px;border-radius:999px;background:#dc2626;color:#fff;font-size:11px;font-weight:700;letter-spacing:.05em}}
.bar{{display:flex;flex-wrap:wrap;align-items:center;justify-content:center;gap:8px 12px;padding:8px 12px;border-radius:10px;background:var(--panel);border:1px solid var(--border);font-size:12px;color:var(--muted);max-width:96vw}}
.live{{display:inline-flex;align-items:center;gap:6px;color:var(--text);font-weight:500}}
.dot{{width:8px;height:8px;border-radius:50%;background:var(--green);box-shadow:0 0 0 3px rgba(34,197,94,.2)}}
.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px}}
.pill{{padding:2px 7px;border-radius:6px;background:var(--btn);border:1px solid var(--border);color:var(--text);font-size:11px;font-weight:600}}
.id-btn{{cursor:pointer;padding:3px 8px;border-radius:6px;background:var(--btn);border:1px solid var(--border);color:var(--muted);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;transition:background .15s,color .15s}}
.id-btn:hover{{background:var(--btn-h);color:var(--text)}}
.actions{{display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap}}
.btn{{cursor:pointer;display:inline-flex;align-items:center;gap:5px;padding:5px 11px;border-radius:7px;background:var(--btn);border:1px solid var(--border);color:var(--text);font-size:12px;font-weight:500;text-decoration:none;transition:background .15s,border-color .15s}}
.btn:hover{{background:var(--btn-h);border-color:var(--accent)}}
.btn.accent{{background:var(--accent);border-color:var(--accent);color:#fff}}
.btn.accent:hover{{background:var(--accent-h)}}
.fora-links{{display:flex;flex-wrap:wrap;align-items:center;justify-content:center;gap:8px;font-size:12.5px}}
.brand{{color:var(--accent);text-decoration:underline;text-underline-offset:4px}}
.brand:hover{{color:var(--accent-h)}}
.brand-sub{{color:var(--muted);text-decoration:none}}
.brand-sub:hover{{color:var(--text);text-decoration:underline}}
.sep{{color:var(--muted);opacity:.6}}
</style>
</head>
<body>
<h1 id="caption" class="caption"></h1>
<div id="stage" class="stage">
{media_tag_html}
{nsfw_curtain_html}
</div>
<div class="bar">
  <span class="live"><span class="dot"></span>Served from Freenet</span>
  <span id="dims" class="mono"></span>
  <span class="mono">{size_label}</span>
  <span class="pill">{badge}</span>
  <button type="button" id="cid-btn" class="id-btn" style="display:none"></button>
  <button type="button" id="sha-btn" class="id-btn" title="SHA-256: {sha_hex} (click to copy)">SHA-256 {short_sha}…</button>
  <span class="actions">
    <button type="button" id="copy-link" class="btn">Copy link</button>
    <a class="btn" href="{asset}" download="{dl_name}">Save</a>
    <a class="btn" href="{asset}" target="_blank" rel="noopener">Raw</a>
  </span>
</div>
<div id="fora-links" class="fora-links"><a class="brand" href="/v1/contract/web/{OFFICIAL_FORA_CONTAINER_ID}/#/" target="_top" rel="noopener">Fora — decentralized forums &amp; imageboards on Freenet</a></div>
<script>
(function(){{
  var SHA="{sha_hex}",FORA_ID="{OFFICIAL_FORA_CONTAINER_ID}",DEF_TITLE="{dl_name} — Fora on Freenet";
  function extractCid(s){{
    if(!s)return"";
    var m=s.match(/\/v[12]\/contract\/web\/([1-9A-HJ-NP-Za-km-z]{{32,50}})/);
    return m?m[1]:"";
  }}
  var CID=extractCid(location.pathname)||extractCid(document.referrer)||"";
  function shortCid(c){{return c.length>18?c.slice(0,10)+"…"+c.slice(-6):c;}}
  var cidBtn=document.getElementById("cid-btn");
  if(cidBtn&&CID){{
    cidBtn.textContent=shortCid(CID);
    cidBtn.title="Contract ID: "+CID+" (click to copy)";
    cidBtn.style.display="";
  }}
  function readCtx(){{
    var p=new URLSearchParams(location.search||"");
    var t=p.get("t")||"",r=p.get("r")||"",l=p.get("l")||"";
    if(!t&&!r&&location.hash){{
      var h=location.hash.replace(/^#\/?\??/,"");
      var hp=new URLSearchParams(h);
      t=hp.get("t")||"";r=hp.get("r")||"";l=hp.get("l")||"";
    }}
    t=t.trim().slice(0,120);
    l=l.trim().slice(0,80);
    r=r.trim();
    if(!/^\/(ib\/[1-9A-HJ-NP-Za-km-z]{{32,50}}(\/thread\/[1-9A-HJ-NP-Za-km-z]{{32,50}})?|forum\/[1-9A-HJ-NP-Za-km-z]{{32,50}}(\/topic\/[1-9A-HJ-NP-Za-km-z]{{32,50}})?)$/.test(r))r="";
    return{{t:t,r:r,l:l}};
  }}
  var ctx=readCtx();
  var docTitle=ctx.t?(ctx.t+" — Fora on Freenet"):DEF_TITLE;
  document.title=docTitle;
  try{{if(window.parent&&window.parent!==window){{window.parent.postMessage({{__freenet_shell__:true,type:"title",title:docTitle}},"*");}}}}catch(_){{}}
  if(ctx.t){{
    var cap=document.getElementById("caption");
    if(cap){{cap.textContent=ctx.t;cap.style.display="block";}}
  }}
  if(ctx.r){{
    var fl=document.getElementById("fora-links");
    if(fl){{
      fl.textContent="";
      var a1=document.createElement("a");
      a1.className="brand";a1.href="/v1/contract/web/"+FORA_ID+"/#"+ctx.r;a1.target="_top";a1.rel="noopener";
      a1.textContent="Open in Fora · "+(ctx.l||"Discussion");
      var sep=document.createElement("span");sep.className="sep";sep.textContent="·";
      var a2=document.createElement("a");
      a2.className="brand-sub";a2.href="/v1/contract/web/"+FORA_ID+"/#/";a2.target="_top";a2.rel="noopener";
      a2.textContent="Fora on Freenet";
      fl.appendChild(a1);fl.appendChild(sep);fl.appendChild(a2);
    }}
  }}
  function cleanQuery(){{
    var q=new URLSearchParams();
    if(ctx.t)q.set("t",ctx.t);
    if(ctx.r)q.set("r",ctx.r);
    if(ctx.l&&ctx.r)q.set("l",ctx.l);
    var s=q.toString();
    return s?("?"+s):"";
  }}
  function pageUrl(){{
    var qs=cleanQuery();
    try{{
      if(location.origin&&location.origin!=="null"){{
        var p=location.pathname||(CID?("/v1/contract/web/"+CID+"/"):"/");
        return location.origin+p+qs;
      }}
      if(document.referrer){{
        var m=document.referrer.match(/^(https?:\/\/[^\/]+)/i);
        if(m&&CID)return m[1]+"/v1/contract/web/"+CID+"/"+qs;
      }}
    }}catch(_){{}}
    return CID?("https://freenet.org/open/#"+CID+"/"+qs):location.href;
  }}
  function fallbackCopy(txt,cb){{
    try{{
      var ta=document.createElement("textarea");
      ta.value=txt;ta.style.position="fixed";ta.style.opacity="0";
      document.body.appendChild(ta);ta.focus();ta.select();
      document.execCommand("copy");document.body.removeChild(ta);cb();
    }}catch(_){{}}
  }}
  function copyText(txt,btn,doneLabel){{
    var prev=btn.textContent;
    function flash(){{btn.textContent=doneLabel||"Copied";setTimeout(function(){{btn.textContent=prev;}},1400);}}
    if(navigator.clipboard&&navigator.clipboard.writeText){{
      navigator.clipboard.writeText(txt).then(flash,function(){{fallbackCopy(txt,flash);}});
    }}else{{fallbackCopy(txt,flash);}}
  }}
  var copyBtn=document.getElementById("copy-link");
  if(copyBtn)copyBtn.addEventListener("click",function(){{copyText(pageUrl(),copyBtn,"Copied!");}});
  if(cidBtn)cidBtn.addEventListener("click",function(){{if(CID)copyText(CID,cidBtn,"ID copied!");}});
  var shaBtn=document.getElementById("sha-btn");
  if(shaBtn)shaBtn.addEventListener("click",function(){{copyText(SHA,shaBtn,"SHA-256 copied!");}});
  var stage=document.getElementById("stage");
  var el=document.getElementById("media-el");
  var dims=document.getElementById("dims");
  if(el&&el.tagName==="IMG"){{
    el.addEventListener("load",function(){{
      if(dims&&el.naturalWidth&&el.naturalHeight)dims.textContent=el.naturalWidth+"×"+el.naturalHeight;
    }});
    if(el.complete&&el.naturalWidth&&dims)dims.textContent=el.naturalWidth+"×"+el.naturalHeight;
    el.addEventListener("click",function(){{
      if(el.classList.contains("blurred"))return;
      if(stage)stage.classList.toggle("zoomed");
    }});
  }}
  if(el&&el.tagName==="VIDEO"){{
    el.addEventListener("loadedmetadata",function(){{
      if(!dims)return;
      var parts=[];
      if(el.videoWidth&&el.videoHeight)parts.push(el.videoWidth+"×"+el.videoHeight);
      if(isFinite(el.duration)&&el.duration>0){{
        var s=Math.round(el.duration),m=Math.floor(s/60),r=s%60;
        parts.push(m+":"+(r<10?"0":"")+r);
      }}
      if(parts.length)dims.textContent=parts.join(" · ");
    }});
  }}
  var rev=document.getElementById("nsfw-reveal");
  if(rev)rev.addEventListener("click",function(){{
    var c=document.getElementById("nsfw-curtain");
    if(c)c.remove();
    if(el)el.classList.remove("blurred");
  }});
}})();
</script>
</body>
</html>
"#
    )
}

// ---------------------------------------------------------------------------
// Pure-Rust CRC32-IEEE, CRC64-XZ, XZ VLQ, USTAR, and 1-block uncompressed-LZMA2
// builder + streaming zero-copy verifier
// ---------------------------------------------------------------------------

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

struct Crc64Xz {
    crc: u64,
}

impl Crc64Xz {
    const fn new() -> Self {
        Self {
            crc: 0xFFFF_FFFF_FFFF_FFFF,
        }
    }

    fn update(&mut self, data: &[u8]) {
        const POLY: u64 = 0xC96C_5795_D787_0F42;
        let mut crc = self.crc;
        for &b in data {
            crc ^= b as u64;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (POLY & mask);
            }
        }
        self.crc = crc;
    }

    const fn finalize(self) -> u64 {
        !self.crc
    }
}

fn encode_xz_vlq(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn decode_xz_vlq(data: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut val: u64 = 0;
    for shift in (0..63).step_by(7) {
        if *pos >= data.len() {
            return Err("Truncated XZ VLQ integer".to_string());
        }
        let b = data[*pos];
        *pos += 1;
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
    }
    Err("XZ VLQ integer exceeds 9 bytes".to_string())
}

fn append_ustar_entry(name: &str, data: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
    if name.len() > 99 || !name.is_ascii() {
        return Err(format!("TAR entry name invalid: {name:?}"));
    }
    let mut hdr = [0u8; 512];
    hdr[..name.len()].copy_from_slice(name.as_bytes());
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{:011o}\0", data.len());
    hdr[124..136].copy_from_slice(size_oct.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let chksum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let chksum_str = format!("{chksum:06o}\0 ");
    hdr[148..156].copy_from_slice(chksum_str.as_bytes());

    out.extend_from_slice(&hdr);
    out.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
    Ok(())
}

fn encode_uncompressed_xz_block(raw: &[u8]) -> (Vec<u8>, u64, u64) {
    let mut block_hdr = Vec::with_capacity(12);
    block_hdr.push(0x02); // encoded header size = (2+1)*4 = 12 bytes
    block_hdr.push(0x00); // flags: 1 filter, no compressed/uncompressed size fields
    block_hdr.push(0x21); // Filter ID: LZMA2
    block_hdr.push(0x01); // Properties size: 1 byte
    block_hdr.push(0x00); // Dictionary size prop (4 KiB)
    while block_hdr.len() < 8 {
        block_hdr.push(0x00);
    }
    let hdr_crc = crc32_ieee(&block_hdr);
    block_hdr.extend_from_slice(&hdr_crc.to_le_bytes());

    let mut body = Vec::with_capacity(raw.len() + (raw.len() / 65536 + 2) * 3 + 1);
    let mut first = true;
    for chunk in raw.chunks(65536) {
        let ctrl = if first { 0x01u8 } else { 0x02u8 };
        first = false;
        let len_m1 = (chunk.len() - 1) as u16;
        body.push(ctrl);
        body.extend_from_slice(&len_m1.to_be_bytes());
        body.extend_from_slice(chunk);
    }
    body.push(0x00); // LZMA2 end-of-payload marker

    let mut block = Vec::with_capacity(block_hdr.len() + body.len() + 12);
    block.extend_from_slice(&block_hdr);
    block.extend_from_slice(&body);
    let pad = (4 - (block.len() % 4)) % 4;
    block.resize(block.len() + pad, 0);

    let mut crc64 = Crc64Xz::new();
    crc64.update(raw);
    block.extend_from_slice(&crc64.finalize().to_le_bytes());

    let unpadded_size = (block_hdr.len() + body.len() + 8) as u64;
    (block, unpadded_size, raw.len() as u64)
}

fn assemble_single_block_tar_xz(files: &[(&str, &[u8])]) -> Result<Vec<u8>, String> {
    let total_payload: usize = files.iter().map(|(_, b)| b.len() + 1024).sum();
    let mut tar_bytes = Vec::with_capacity(total_payload + 1024);
    for &(name, bytes) in files {
        append_ustar_entry(name, bytes, &mut tar_bytes)?;
    }
    tar_bytes.resize(tar_bytes.len() + 1024, 0);

    let (block1, b1_unpadded, b1_uncompressed) = encode_uncompressed_xz_block(&tar_bytes);
    let mut out = Vec::with_capacity(12 + block1.len() + 48);

    let stream_flags: [u8; 2] = [0x00, 0x04];
    out.extend_from_slice(b"\xfd7zXZ\x00");
    out.extend_from_slice(&stream_flags);
    out.extend_from_slice(&crc32_ieee(&stream_flags).to_le_bytes());
    out.extend_from_slice(&block1);

    let mut index = Vec::with_capacity(24);
    index.push(0x00);
    encode_xz_vlq(1, &mut index);
    encode_xz_vlq(b1_unpadded, &mut index);
    encode_xz_vlq(b1_uncompressed, &mut index);
    let idx_pad = (4 - (index.len() % 4)) % 4;
    index.resize(index.len() + idx_pad, 0);
    let idx_crc = crc32_ieee(&index);
    index.extend_from_slice(&idx_crc.to_le_bytes());
    out.extend_from_slice(&index);

    let backward_size: u32 = ((index.len() / 4) - 1) as u32;
    let mut footer_body = [0u8; 6];
    footer_body[0..4].copy_from_slice(&backward_size.to_le_bytes());
    footer_body[4..6].copy_from_slice(&stream_flags);
    let footer_crc = crc32_ieee(&footer_body);
    out.extend_from_slice(&footer_crc.to_le_bytes());
    out.extend_from_slice(&footer_body);
    out.extend_from_slice(b"YZ");
    Ok(out)
}

/// Build the canonical `MediaPageParamsV1` and WebApp-framed contract state for a media file.
pub fn build_canonical_media_page_state(
    media_bytes: &[u8],
    nsfw: bool,
) -> Result<(MediaPageParamsV1, Vec<u8>, CanonicalMediaFormat), String> {
    if media_bytes.is_empty() {
        return Err("Cannot publish an empty media file.".to_string());
    }
    if media_bytes.len() > MAX_MEDIA_BYTES {
        return Err(format!(
            "Media file ({} bytes) exceeds maximum limit of {MAX_MEDIA_BYTES} bytes.",
            media_bytes.len()
        ));
    }
    let fmt = detect_canonical_media_format(media_bytes)
        .ok_or_else(|| "Unsupported media format magic bytes.".to_string())?;
    let sha256 = sha256_bytes(media_bytes);
    let params = MediaPageParamsV1::new(sha256, nsfw);
    let html = render_canonical_media_html(&params, fmt, media_bytes.len() as u64);
    let tar_xz = assemble_single_block_tar_xz(&[("index.html", html.as_bytes()), (fmt.asset_name, media_bytes)])?;

    // Native Freenet WebApp framing: [meta_len = 0: u64 BE][web_len: u64 BE][tar_xz]
    let mut state = Vec::with_capacity(16 + tar_xz.len());
    state.extend_from_slice(&0u64.to_be_bytes());
    state.extend_from_slice(&(tar_xz.len() as u64).to_be_bytes());
    state.extend_from_slice(&tar_xz);
    if state.len() > MAX_STATE_BYTES {
        return Err(format!(
            "Encoded canonical media page state ({} bytes) exceeds {MAX_STATE_BYTES} bytes.",
            state.len()
        ));
    }
    Ok((params, state, fmt))
}

// ---------------------------------------------------------------------------
// Streaming zero-copy TAR+XZ verifier (runs inside WASM `validate_state`)
// ---------------------------------------------------------------------------

enum TarPhase {
    ReadHtmlHeader,
    ReadHtmlBody { remaining: usize, pad: usize },
    ReadMediaHeader,
    ReadMediaBody { remaining: usize, pad: usize },
    ReadTrailer { remaining: usize },
    Done,
}

struct StreamingTarVerifier {
    phase: TarPhase,
    hdr_buf: [u8; 512],
    hdr_pos: usize,
    html_bytes: Vec<u8>,
    media_name: String,
    media_size: usize,
    media_head: [u8; 16],
    media_head_len: usize,
    media_sha: Sha256,
}

impl StreamingTarVerifier {
    fn new() -> Self {
        Self {
            phase: TarPhase::ReadHtmlHeader,
            hdr_buf: [0u8; 512],
            hdr_pos: 0,
            html_bytes: Vec::with_capacity(4096),
            media_name: String::new(),
            media_size: 0,
            media_head: [0u8; 16],
            media_head_len: 0,
            media_sha: Sha256::new(),
        }
    }

    fn parse_ustar_header(hdr: &[u8; 512]) -> Result<(String, usize), String> {
        // Verify USTAR checksum
        let stored_chk_str = core::str::from_utf8(&hdr[148..156])
            .map_err(|_| "TAR header checksum not UTF-8".to_string())?
            .trim_matches(|c: char| c == '\0' || c == ' ');
        let stored_chk = u32::from_str_radix(stored_chk_str, 8)
            .map_err(|_| "Invalid octal TAR header checksum".to_string())?;
        let mut calc: u32 = 0;
        for (i, &b) in hdr.iter().enumerate() {
            calc += if (148..156).contains(&i) { b' ' as u32 } else { b as u32 };
        }
        if calc != stored_chk {
            return Err("TAR header checksum mismatch".to_string());
        }
        // Regular file only ('0' or '\0')
        let typeflag = hdr[156];
        if typeflag != b'0' && typeflag != 0 {
            return Err(format!("Disallowed TAR entry typeflag: 0x{typeflag:02x}"));
        }
        // Prefix must be empty (flat archive: no subdirectories)
        if hdr[345..500].iter().any(|&b| b != 0) {
            return Err("Disallowed TAR prefix path".to_string());
        }
        let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = core::str::from_utf8(&hdr[..name_end])
            .map_err(|_| "TAR entry name not UTF-8".to_string())?;
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(format!("Disallowed TAR entry name: {name:?}"));
        }
        let size_str = core::str::from_utf8(&hdr[124..136])
            .map_err(|_| "TAR size field not UTF-8".to_string())?
            .trim_matches(|c: char| c == '\0' || c == ' ');
        let size = usize::from_str_radix(size_str, 8)
            .map_err(|_| "Invalid octal TAR entry size".to_string())?;
        Ok((name.to_string(), size))
    }

    fn feed(&mut self, mut chunk: &[u8]) -> Result<(), String> {
        while !chunk.is_empty() {
            match self.phase {
                TarPhase::ReadHtmlHeader | TarPhase::ReadMediaHeader => {
                    let take = (512 - self.hdr_pos).min(chunk.len());
                    self.hdr_buf[self.hdr_pos..self.hdr_pos + take].copy_from_slice(&chunk[..take]);
                    self.hdr_pos += take;
                    chunk = &chunk[take..];
                    if self.hdr_pos == 512 {
                        self.hdr_pos = 0;
                        let (name, size) = Self::parse_ustar_header(&self.hdr_buf)?;
                        let pad = (512 - (size % 512)) % 512;
                        if matches!(self.phase, TarPhase::ReadHtmlHeader) {
                            if name != "index.html" {
                                return Err(format!(
                                    "First TAR entry must be index.html, got {name:?}"
                                ));
                            }
                            if size == 0 || size > MAX_HTML_BYTES {
                                return Err(format!("index.html size {size} out of bounds"));
                            }
                            self.html_bytes.clear();
                            self.html_bytes.reserve(size);
                            self.phase = TarPhase::ReadHtmlBody {
                                remaining: size,
                                pad,
                            };
                        } else {
                            if !name.starts_with("i.") || name.len() < 4 || name.len() > 8 {
                                return Err(format!(
                                    "Second TAR entry must be i.<ext>, got {name:?}"
                                ));
                            }
                            if size == 0 || size > MAX_MEDIA_BYTES {
                                return Err(format!("Media entry size {size} out of bounds"));
                            }
                            self.media_name = name;
                            self.media_size = size;
                            self.phase = TarPhase::ReadMediaBody {
                                remaining: size,
                                pad,
                            };
                        }
                    }
                }
                TarPhase::ReadHtmlBody { remaining, pad } => {
                    if remaining > 0 {
                        let take = remaining.min(chunk.len());
                        self.html_bytes.extend_from_slice(&chunk[..take]);
                        chunk = &chunk[take..];
                        self.phase = TarPhase::ReadHtmlBody {
                            remaining: remaining - take,
                            pad,
                        };
                    } else if pad > 0 {
                        let take = pad.min(chunk.len());
                        if chunk[..take].iter().any(|&b| b != 0) {
                            return Err("Non-zero TAR padding after index.html".to_string());
                        }
                        chunk = &chunk[take..];
                        let next_pad = pad - take;
                        self.phase = if next_pad == 0 {
                            TarPhase::ReadMediaHeader
                        } else {
                            TarPhase::ReadHtmlBody {
                                remaining: 0,
                                pad: next_pad,
                            }
                        };
                    } else {
                        self.phase = TarPhase::ReadMediaHeader;
                    }
                }
                TarPhase::ReadMediaBody { remaining, pad } => {
                    if remaining > 0 {
                        let take = remaining.min(chunk.len());
                        let slice = &chunk[..take];
                        if self.media_head_len < 16 {
                            let htake = (16 - self.media_head_len).min(slice.len());
                            self.media_head[self.media_head_len..self.media_head_len + htake]
                                .copy_from_slice(&slice[..htake]);
                            self.media_head_len += htake;
                        }
                        self.media_sha.update(slice);
                        chunk = &chunk[take..];
                        let next_rem = remaining - take;
                        self.phase = if next_rem == 0 && pad == 0 {
                            TarPhase::ReadTrailer { remaining: 1024 }
                        } else {
                            TarPhase::ReadMediaBody {
                                remaining: next_rem,
                                pad,
                            }
                        };
                    } else if pad > 0 {
                        let take = pad.min(chunk.len());
                        if chunk[..take].iter().any(|&b| b != 0) {
                            return Err("Non-zero TAR padding after media entry".to_string());
                        }
                        chunk = &chunk[take..];
                        let next_pad = pad - take;
                        self.phase = if next_pad == 0 {
                            TarPhase::ReadTrailer { remaining: 1024 }
                        } else {
                            TarPhase::ReadMediaBody {
                                remaining: 0,
                                pad: next_pad,
                            }
                        };
                    } else {
                        self.phase = TarPhase::ReadTrailer { remaining: 1024 };
                    }
                }
                TarPhase::ReadTrailer { remaining } => {
                    let take = remaining.min(chunk.len());
                    if chunk[..take].iter().any(|&b| b != 0) {
                        return Err("Unexpected extra TAR entries or non-zero trailer".to_string());
                    }
                    chunk = &chunk[take..];
                    let next_rem = remaining - take;
                    self.phase = if next_rem == 0 {
                        TarPhase::Done
                    } else {
                        TarPhase::ReadTrailer {
                            remaining: next_rem,
                        }
                    };
                }
                TarPhase::Done => {
                    return Err("Trailing uncompressed bytes after TAR end-of-archive".to_string());
                }
            }
        }
        Ok(())
    }

    fn finish(self, params: &MediaPageParamsV1) -> Result<(), String> {
        if !matches!(self.phase, TarPhase::Done) {
            return Err("Incomplete TAR archive".to_string());
        }
        let digest = self.media_sha.finalize();
        if digest.as_slice() != params.sha256 {
            return Err("Media SHA-256 does not match contract parameters".to_string());
        }
        let fmt = detect_canonical_media_format(&self.media_head[..self.media_head_len])
            .ok_or_else(|| "Media payload does not match any whitelisted format".to_string())?;
        if self.media_name != fmt.asset_name {
            return Err(format!(
                "Media filename {:?} does not match detected format {:?}",
                self.media_name, fmt.asset_name
            ));
        }
        let expected_html = render_canonical_media_html(params, fmt, self.media_size as u64);
        if self.html_bytes.as_slice() != expected_html.as_bytes() {
            return Err("index.html does not match canonical verified template".to_string());
        }
        Ok(())
    }
}

/// Strictly verify a WebApp-framed canonical media page contract state against `params`.
/// Runs in streaming O(1) extra memory inside the WASM contract's `validate_state`.
pub fn verify_canonical_media_page_state(
    params: &MediaPageParamsV1,
    state: &[u8],
) -> Result<(), String> {
    if state.len() < 16 {
        return Err("State shorter than WebApp framing header".to_string());
    }
    if state.len() > MAX_STATE_BYTES {
        return Err(format!(
            "State ({} bytes) exceeds maximum limit ({MAX_STATE_BYTES} bytes)",
            state.len()
        ));
    }
    let meta_len = u64::from_be_bytes(state[0..8].try_into().unwrap());
    if meta_len != 0 {
        return Err(format!(
            "Canonical media page must have empty WebApp metadata (got {meta_len} bytes)"
        ));
    }
    let web_len = u64::from_be_bytes(state[8..16].try_into().unwrap()) as usize;
    let xz = &state[16..];
    if web_len != xz.len() {
        return Err(format!(
            "WebApp web_len ({web_len}) does not match remaining state ({})",
            xz.len()
        ));
    }

    // 1. XZ Stream Header (12 bytes): magic + CRC64 flags [0x00, 0x04] + CRC32
    if xz.len() < 12 + 12 + 8 + 8 + 12 {
        return Err("XZ stream too short".to_string());
    }
    if &xz[0..6] != b"\xfd7zXZ\x00" {
        return Err("Invalid XZ stream magic".to_string());
    }
    let stream_flags = &xz[6..8];
    if stream_flags != [0x00, 0x04] {
        return Err("XZ stream must use CRC64 check flags".to_string());
    }
    let hdr_crc = u32::from_le_bytes(xz[8..12].try_into().unwrap());
    if hdr_crc != crc32_ieee(stream_flags) {
        return Err("XZ stream header CRC32 mismatch".to_string());
    }

    // 2. Single XZ Block Header (must be 12 bytes, 1 LZMA2 filter, no extra size fields)
    let mut pos = 12usize;
    let encoded_bh_size = xz[pos];
    if encoded_bh_size == 0 {
        return Err("Empty XZ stream (no blocks)".to_string());
    }
    let bh_len = (encoded_bh_size as usize + 1) * 4;
    if bh_len != 12 || pos + bh_len > xz.len() {
        return Err("Unexpected XZ block header length".to_string());
    }
    let bh = &xz[pos..pos + bh_len];
    let bh_crc = u32::from_le_bytes(bh[8..12].try_into().unwrap());
    if bh_crc != crc32_ieee(&bh[..8]) {
        return Err("XZ block header CRC32 mismatch".to_string());
    }
    // flags=0x00 (1 filter), filter_id=0x21 (LZMA2), props_len=0x01
    if bh[1] != 0x00 || bh[2] != 0x21 || bh[3] != 0x01 {
        return Err("XZ block must use single LZMA2 filter with 1-byte properties".to_string());
    }
    pos += bh_len;

    // 3. Stream uncompressed LZMA2 chunks (0x01 / 0x02) -> CRC64-XZ + StreamingTarVerifier
    let body_start = pos;
    let mut crc64 = Crc64Xz::new();
    let mut tar = StreamingTarVerifier::new();
    let mut uncompressed_len: u64 = 0;
    let mut saw_end = false;
    while pos < xz.len() {
        let ctrl = xz[pos];
        pos += 1;
        if ctrl == 0x00 {
            saw_end = true;
            break;
        }
        if ctrl != 0x01 && ctrl != 0x02 {
            return Err(format!(
                "Canonical media page XZ must use uncompressed LZMA2 chunks only (got 0x{ctrl:02x})"
            ));
        }
        if pos + 2 > xz.len() {
            return Err("Truncated LZMA2 chunk length".to_string());
        }
        let chunk_len = u16::from_be_bytes([xz[pos], xz[pos + 1]]) as usize + 1;
        pos += 2;
        if pos + chunk_len > xz.len() {
            return Err("Truncated LZMA2 chunk payload".to_string());
        }
        let payload = &xz[pos..pos + chunk_len];
        pos += chunk_len;
        crc64.update(payload);
        tar.feed(payload)?;
        uncompressed_len += chunk_len as u64;
    }
    if !saw_end {
        return Err("Missing LZMA2 end-of-payload marker".to_string());
    }
    let body_len = pos - body_start;

    // 4. Block padding to 4-byte boundary + 8-byte CRC64-XZ check
    let block_pad = (4 - ((bh_len + body_len) % 4)) % 4;
    if pos + block_pad + 8 > xz.len() {
        return Err("Truncated XZ block padding/CRC64".to_string());
    }
    if xz[pos..pos + block_pad].iter().any(|&b| b != 0) {
        return Err("Non-zero XZ block padding".to_string());
    }
    pos += block_pad;
    let stored_crc64 = u64::from_le_bytes(xz[pos..pos + 8].try_into().unwrap());
    pos += 8;
    if stored_crc64 != crc64.finalize() {
        return Err("XZ block CRC64-XZ mismatch".to_string());
    }
    let expected_unpadded = (bh_len + body_len + 8) as u64;

    // 5. XZ Index (must have exactly 1 record matching expected_unpadded & uncompressed_len)
    let index_start = pos;
    if pos >= xz.len() || xz[pos] != 0x00 {
        return Err("Expected XZ Index indicator (multiple blocks not allowed)".to_string());
    }
    pos += 1;
    let num_records = decode_xz_vlq(xz, &mut pos)?;
    if num_records != 1 {
        return Err(format!("XZ Index must have 1 record, got {num_records}"));
    }
    let idx_unpadded = decode_xz_vlq(xz, &mut pos)?;
    let idx_uncompressed = decode_xz_vlq(xz, &mut pos)?;
    if idx_unpadded != expected_unpadded || idx_uncompressed != uncompressed_len {
        return Err("XZ Index record sizes do not match block".to_string());
    }
    let idx_body_len = pos - index_start;
    let idx_pad = (4 - (idx_body_len % 4)) % 4;
    if pos + idx_pad + 4 > xz.len() {
        return Err("Truncated XZ Index padding/CRC32".to_string());
    }
    if xz[pos..pos + idx_pad].iter().any(|&b| b != 0) {
        return Err("Non-zero XZ Index padding".to_string());
    }
    pos += idx_pad;
    let stored_idx_crc = u32::from_le_bytes(xz[pos..pos + 4].try_into().unwrap());
    let calc_idx_crc = crc32_ieee(&xz[index_start..pos]);
    pos += 4;
    if stored_idx_crc != calc_idx_crc {
        return Err("XZ Index CRC32 mismatch".to_string());
    }
    let index_total_len = pos - index_start;

    // 6. XZ Stream Footer (12 bytes) + exact EOF
    if xz.len() - pos != 12 {
        return Err("Trailing bytes or truncated XZ stream footer".to_string());
    }
    let footer = &xz[pos..pos + 12];
    if &footer[10..12] != b"YZ" {
        return Err("Invalid XZ stream footer magic".to_string());
    }
    let stored_footer_crc = u32::from_le_bytes(footer[0..4].try_into().unwrap());
    if stored_footer_crc != crc32_ieee(&footer[4..10]) {
        return Err("XZ stream footer CRC32 mismatch".to_string());
    }
    let backward_size = u32::from_le_bytes(footer[4..8].try_into().unwrap()) as usize;
    if (backward_size + 1) * 4 != index_total_len {
        return Err("XZ stream footer backward size mismatch".to_string());
    }
    if &footer[8..10] != stream_flags {
        return Err("XZ stream footer flags mismatch".to_string());
    }

    // 7. Final TAR content, SHA-256, magic-byte extension, and canonical index.html verification
    tar.finish(params)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_png() -> Vec<u8> {
        let mut v = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        v.extend_from_slice(&[0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R', 1, 2, 3, 4]);
        v
    }

    fn sample_webm() -> Vec<u8> {
        let mut v = vec![0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81, 0x01];
        v.extend(std::iter::repeat_n(0xAB, 70_000)); // > 64 KiB to test multi-chunk LZMA2!
        v
    }

    #[test]
    fn roundtrip_png_and_multi_chunk_webm_validate_cleanly() {
        for (bytes, nsfw, expected_ext) in [
            (sample_png(), false, "png"),
            (sample_png(), true, "png"),
            (sample_webm(), false, "webm"),
        ] {
            let (params, state, fmt) = build_canonical_media_page_state(&bytes, nsfw).unwrap();
            assert_eq!(fmt.ext, expected_ext);
            assert_eq!(params.nsfw, nsfw);
            verify_canonical_media_page_state(&params, &state).expect("must validate");

            // Params wire roundtrip
            let raw = params.to_bytes();
            assert_eq!(MediaPageParamsV1::from_bytes(&raw).unwrap(), params);
        }
    }

    #[test]
    fn rejects_squatting_wrong_sha256_tampered_html_and_svg() {
        let png = sample_png();
        let (params, state, _) = build_canonical_media_page_state(&png, false).unwrap();

        // Wrong SHA-256 param rejected
        let mut bad_params = params;
        bad_params.sha256[0] ^= 0xFF;
        assert!(verify_canonical_media_page_state(&bad_params, &state).is_err());

        // Wrong NSFW flag rejected (index.html mismatch)
        let flipped_nsfw = MediaPageParamsV1::new(params.sha256, true);
        assert!(verify_canonical_media_page_state(&flipped_nsfw, &state).is_err());

        // Tampered index.html inside valid TAR+XZ rejected
        let rogue_html = b"<html><script>alert(1)</script></html>";
        let rogue_xz = assemble_single_block_tar_xz(&[("index.html", rogue_html), ("i.png", &png)]).unwrap();
        let mut rogue_state = Vec::new();
        rogue_state.extend_from_slice(&0u64.to_be_bytes());
        rogue_state.extend_from_slice(&(rogue_xz.len() as u64).to_be_bytes());
        rogue_state.extend_from_slice(&rogue_xz);
        assert!(verify_canonical_media_page_state(&params, &rogue_state).is_err());

        // SVG rejected outright
        assert!(build_canonical_media_page_state(b"<svg xmlns='http://www.w3.org/2000/svg'/>", false).is_err());

        // Fake extension mismatch rejected (PNG bytes named i.jpg)
        let html_for_png = render_canonical_media_html(&params, FMT_PNG, png.len() as u64);
        let mismatch_xz = assemble_single_block_tar_xz(&[("index.html", html_for_png.as_bytes()), ("i.jpg", &png)]).unwrap();
        let mut mismatch_state = Vec::new();
        mismatch_state.extend_from_slice(&0u64.to_be_bytes());
        mismatch_state.extend_from_slice(&(mismatch_xz.len() as u64).to_be_bytes());
        mismatch_state.extend_from_slice(&mismatch_xz);
        assert!(verify_canonical_media_page_state(&params, &mismatch_state).is_err());
    }

    #[test]
    fn canonical_state_unpacks_with_python_lzma_and_tarfile() {
        let png = sample_png();
        let (params, state, _) = build_canonical_media_page_state(&png, true).unwrap();
        let meta_len = u64::from_be_bytes(state[0..8].try_into().unwrap());
        assert_eq!(meta_len, 0);
        let xz = &state[16..];

        let mut cmd = std::process::Command::new("python");
        cmd.args([
            "-c",
            "import sys, io, lzma, tarfile; raw = lzma.decompress(sys.stdin.buffer.read()); tf = tarfile.open(fileobj=io.BytesIO(raw)); names = tf.getnames(); assert names == ['index.html', 'i.png'], names; html = tf.extractfile('index.html').read().decode('utf-8'); assert 'nsfw-curtain' in html; assert 'Served from Freenet' in html; assert len(tf.extractfile('i.png').read()) == 20",
        ]);
        cmd.stdin(std::process::Stdio::piped());
        if let Ok(mut child) = cmd.spawn() {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(xz).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "python check failed: {:?}", out);
        }
        verify_canonical_media_page_state(&params, &state).unwrap();
    }
}
