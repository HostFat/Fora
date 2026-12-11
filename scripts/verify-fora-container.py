#!/usr/bin/env python3
"""Verify any live Fora Freenet web container (official, immutable release, or
community mirror) against GitHub source / release manifests.

Zero external dependencies (Python 3 standard library only).

Examples:
  # Verify the official container on your local Freenet node against this repo:
  python3 scripts/verify-fora-container.py BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW

  # Verify a community mirror or immutable release against a GitHub Release manifest:
  python3 scripts/verify-fora-container.py <MIRROR_OR_IMMUTABLE_ID> --manifest fora-release-manifest.json

  # Verify over the public web gateway (no local node required):
  python3 scripts/verify-fora-container.py <CONTRACT_ID> --node https://web.freenet.org
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
import urllib.error
import urllib.request
from typing import Any

DELEGATE_WASMS = [
    "fora_delegate.wasm",
    "fora_dm_delegate.wasm",
]

CONTRACT_WASMS = [
    "fora_contract.wasm",
    "fora_blob.wasm",
    "fora_dm_contract.wasm",
    "fora_dm_inbox_contract.wasm",
    "fora_topic_contract.wasm",
    "fora_section_contract.wasm",
    "fora_activity_contract.wasm",
    "fora_moderation_contract.wasm",
    "fora_profile_contract.wasm",
    "fora_member_contract.wasm",
    "fora_secret_contract.wasm",
    "fora_directory_contract.wasm",
    "fora_vault_contract.wasm",
    "fora_fork_contract.wasm",
    "fora_topic_meta_contract.wasm",
    "fora_file_contract.wasm",
    "fora_attestation_contract.wasm",
    "fora_ephemeral_contract.wasm",
    "fora_canary_contract.wasm",
    "fora_mod_overlay_contract.wasm",
    "fora_media_v2_contract.wasm",
    "fora_imageboard_contract.wasm",
    "fora_pow_signal_contract.wasm",
    "fora_pow_signal_argon2_contract.wasm",
    "fora_media_page_contract.wasm",
]

EXT_CONTRACT_WASMS = {
    "fora_blob.wasm",
    "fora_dm_contract.wasm",
    "fora_dm_inbox_contract.wasm",
    "fora_vault_contract.wasm",
    "fora_fork_contract.wasm",
    "fora_topic_meta_contract.wasm",
    "fora_file_contract.wasm",
    "fora_attestation_contract.wasm",
    "fora_ephemeral_contract.wasm",
    "fora_canary_contract.wasm",
    "fora_mod_overlay_contract.wasm",
    "fora_media_v2_contract.wasm",
    "fora_imageboard_contract.wasm",
    "fora_pow_signal_contract.wasm",
    "fora_pow_signal_argon2_contract.wasm",
    "fora_media_page_contract.wasm",
}

ALL_WASMS = DELEGATE_WASMS + CONTRACT_WASMS
BASE58_CONTRACT_RE = re.compile(rb"[1-9A-HJ-NP-Za-km-z]{43,44}")
CHUNK_LOADER_RE = re.compile(
    r'__foraLoadChunkedWasm\(\s*(\[.*?\])\s*,\s*(\d+)\s*,\s*"([0-9a-f]{64})"\s*\)',
    re.DOTALL,
)
INLINE_WASM_RE = re.compile(r'module_or_path\s*:\s*"([^"]*fora-ui_bg-[A-Za-z0-9]+\.wasm)"')
SCRIPT_SRC_RE = re.compile(r'<script\b[^>]*\bsrc="([^"]+)"', re.IGNORECASE)
EXTERNAL_ORIGIN_RE = re.compile(r"https?://", re.IGNORECASE)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def http_get(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "fora-verify/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def http_get_optional(url: str, timeout: int = 20) -> bytes | None:
    try:
        return http_get(url, timeout=timeout)
    except urllib.error.HTTPError as err:
        if err.code == 404:
            return None
        raise


def load_expected_contracts(
    manifest_path: str | None,
    contracts_dir: pathlib.Path,
) -> tuple[dict[str, str], str | None, dict[str, Any]]:
    """Return (expected_wasm_sha256_by_name, expected_ui_sha256, raw_manifest)."""
    if manifest_path:
        if manifest_path.startswith(("http://", "https://")):
            raw = http_get(manifest_path)
            manifest = json.loads(raw.decode("utf-8"))
        else:
            manifest = json.loads(pathlib.Path(manifest_path).read_text("utf-8"))
        contracts = dict(manifest.get("contracts", {}))
        ui_sha = manifest.get("ui_wasm_sha256")
        return contracts, ui_sha, manifest

    expected: dict[str, str] = {}
    if contracts_dir.is_dir():
        for name in ALL_WASMS:
            p = contracts_dir / name
            if p.is_file():
                expected[name] = sha256_hex(p.read_bytes())
    return expected, None, {}


def generate_manifest(
    out_path: pathlib.Path,
    contracts_dir: pathlib.Path,
    ui_wasm_path: pathlib.Path | None,
    git_commit: str,
    git_ref: str,
) -> None:
    contracts: dict[str, str] = {}
    for name in ALL_WASMS:
        p = contracts_dir / name
        if not p.is_file():
            raise SystemExit(f"ERROR: missing contract WASM: {p}")
        contracts[name] = sha256_hex(p.read_bytes())

    manifest: dict[str, Any] = {
        "schema": "fora-release-manifest-v1",
        "git_commit": git_commit,
        "git_ref": git_ref,
        "contracts": contracts,
    }
    if ui_wasm_path is not None:
        if not ui_wasm_path.is_file():
            raise SystemExit(f"ERROR: missing UI WASM: {ui_wasm_path}")
        ui_bytes = ui_wasm_path.read_bytes()
        manifest["ui_wasm_filename"] = ui_wasm_path.name
        manifest["ui_wasm_size"] = len(ui_bytes)
        manifest["ui_wasm_sha256"] = sha256_hex(ui_bytes)

    out_path.write_text(json.dumps(manifest, indent=2) + "\n", "utf-8")
    print(f"Wrote {out_path} ({len(contracts)} contracts" + (", + ui_wasm_sha256" if ui_wasm_path else "") + ")")


def resolve_asset_url(node: str, container_id: str, path: str) -> str:
    node = node.rstrip("/")
    if path.startswith("/v1/contract/web/") or path.startswith("/v2/contract/web/"):
        return f"{node}{path}"
    clean = path.lstrip("./")
    return f"{node}/v1/contract/web/{container_id}/{clean}"


def detect_contracts_container_from_wasm(wasm_bytes: bytes, ui_container_id: str) -> str | None:
    """Detect the embedded CONTRACTS_WEB_CONTAINER_ID inside fora-ui_bg.wasm if hybrid."""
    # Look for the known fallback / custom base58 container IDs embedded near
    # `/contracts/fora_contract.wasm` or known default 9no92L...
    default_id = b"9no92L2cndyjvRVBvo5TDpHberktjLbayb1krSXu5zGP"
    if default_id in wasm_bytes:
        return default_id.decode("ascii")
    # Also scan right next to `CONTRACTS_WEB_CONTAINER_ID` usage patterns if customized
    # by a mirror with its own contracts container.
    marker = b"/v1/contract/web/"
    start = 0
    while True:
        idx = wasm_bytes.find(marker, start)
        if idx == -1:
            break
        window = wasm_bytes[idx + len(marker) : idx + len(marker) + 80]
        m = BASE58_CONTRACT_RE.match(window)
        if m:
            cand = m.group(0).decode("ascii")
            if cand != ui_container_id and b"/contracts/" in window:
                return cand
        start = idx + len(marker)
    return None


def verify_container(args: argparse.Namespace) -> int:
    node = args.node.rstrip("/")
    cid = args.contract_id.strip()
    base = f"{node}/v1/contract/web/{cid}"

    expected_contracts, manifest_ui_sha, manifest_meta = load_expected_contracts(
        args.manifest, pathlib.Path(args.contracts_dir)
    )
    expected_ui_sha = (args.expected_ui_sha256 or manifest_ui_sha or "").strip().lower() or None

    report: dict[str, Any] = {
        "contract_id": cid,
        "node": node,
        "passed": True,
        "checks": [],
        "errors": [],
        "warnings": [],
    }

    def fail(msg: str) -> None:
        report["passed"] = False
        report["errors"].append(msg)

    def ok(name: str, detail: str) -> None:
        report["checks"].append({"check": name, "status": "ok", "detail": detail})

    # 1. Fetch inner sandboxed index.html (?__sandbox=1 bypasses Freenet's outer
    #    shell iframe wrapper) & version.txt
    try:
        index_bytes = http_get(f"{base}/?__sandbox=1")
    except Exception:
        try:
            index_bytes = http_get(f"{base}/")
        except Exception as exc:
            fail(f"Failed to fetch index.html from {base}/: {exc}")
            return emit_report(report, args.json)
    index_html = index_bytes.decode("utf-8", errors="replace")
    ok("index.html", f"{len(index_bytes)} bytes, sha256={sha256_hex(index_bytes)[:16]}...")

    ver_bytes = http_get_optional(f"{base}/version.txt")
    version_str = ver_bytes.decode("utf-8", errors="replace").strip() if ver_bytes else None
    report["version_txt"] = version_str

    # 2. Check scripts in index.html (must not load external origins)
    script_srcs = SCRIPT_SRC_RE.findall(index_html)
    external_scripts = [s for s in script_srcs if EXTERNAL_ORIGIN_RE.match(s)]
    if external_scripts:
        fail(f"index.html loads unexpected external scripts: {external_scripts}")
    else:
        ok("index_scripts", f"{len(script_srcs)} local script(s), zero external origins")

    ui_js_src = next((s for s in script_srcs if "fora-ui-" in s and s.endswith(".js")), None)
    if not ui_js_src:
        # Dioxus 0.7 also uses inline module import: import("/v1/contract/web/.../assets/fora-ui-....js")
        m_import = re.search(r'["\']([^"\']*fora-ui-[A-Za-z0-9]+\.js)["\']', index_html)
        if m_import:
            ui_js_src = m_import.group(1)
    if not ui_js_src:
        fail("Could not locate fora-ui-*.js bootstrap script in index.html")
        return emit_report(report, args.json)

    # 3. Fetch bootstrap JS & reassemble / verify fora-ui_bg.wasm
    js_url = resolve_asset_url(node, cid, ui_js_src)
    try:
        js_bytes = http_get(js_url)
    except Exception as exc:
        fail(f"Failed to fetch bootstrap JS {js_url}: {exc}")
        return emit_report(report, args.json)
    js_text = js_bytes.decode("utf-8", errors="replace")
    ok("bootstrap_js", f"{pathlib.PurePosixPath(ui_js_src).name} ({len(js_bytes)} bytes)")

    chunk_match = CHUNK_LOADER_RE.search(js_text)
    ui_wasm_bytes: bytes | None = None
    if chunk_match:
        chunks = json.loads(chunk_match.group(1))
        total_bytes = int(chunk_match.group(2))
        declared_sha = chunk_match.group(3).lower()
        reassembled = bytearray()
        for idx, ch in enumerate(chunks):
            ch_id = ch["id"]
            ch_size = int(ch["size"])
            ch_sha = str(ch["sha256"]).lower()
            part_url = f"{node}/v1/contract/web/{ch_id}/part.bin"
            try:
                part = http_get(part_url, timeout=60)
            except Exception as exc:
                fail(f"Failed to fetch UI WASM chunk {idx + 1}/{len(chunks)} ({ch_id}): {exc}")
                return emit_report(report, args.json)
            if len(part) != ch_size:
                fail(f"Chunk {idx + 1} ({ch_id}) size mismatch: got {len(part)}, expected {ch_size}")
                return emit_report(report, args.json)
            actual_ch_sha = sha256_hex(part)
            if actual_ch_sha != ch_sha:
                fail(f"Chunk {idx + 1} ({ch_id}) SHA-256 mismatch: got {actual_ch_sha}, expected {ch_sha}")
                return emit_report(report, args.json)
            reassembled.extend(part)
        if len(reassembled) != total_bytes:
            fail(f"Reassembled UI WASM size mismatch: got {len(reassembled)}, expected {total_bytes}")
            return emit_report(report, args.json)
        ui_wasm_bytes = bytes(reassembled)
        actual_ui_sha = sha256_hex(ui_wasm_bytes)
        if actual_ui_sha != declared_sha:
            fail(f"UI WASM SHA-256 mismatch vs loader: got {actual_ui_sha}, declared {declared_sha}")
            return emit_report(report, args.json)
        ok("ui_wasm_chunks", f"{len(chunks)} chunks verified ({len(ui_wasm_bytes)} bytes)")
    else:
        inline_match = INLINE_WASM_RE.search(js_text)
        if not inline_match:
            fail("Could not find chunked or inline fora-ui_bg-*.wasm reference in bootstrap JS")
            return emit_report(report, args.json)
        wasm_url = resolve_asset_url(node, cid, inline_match.group(1))
        try:
            ui_wasm_bytes = http_get(wasm_url, timeout=60)
        except Exception as exc:
            fail(f"Failed to fetch inline UI WASM {wasm_url}: {exc}")
            return emit_report(report, args.json)
        actual_ui_sha = sha256_hex(ui_wasm_bytes)
        ok("ui_wasm_inline", f"{len(ui_wasm_bytes)} bytes")

    if ui_wasm_bytes[:4] != b"\x00asm":
        fail("UI WASM missing \\0asm header")
        return emit_report(report, args.json)

    report["ui_wasm_sha256"] = actual_ui_sha
    report["ui_wasm_size"] = len(ui_wasm_bytes)

    if expected_ui_sha:
        if actual_ui_sha == expected_ui_sha:
            ok("ui_wasm_source_match", f"EXACT SHA-256 match: {actual_ui_sha}")
        else:
            fail(
                f"UI WASM SHA-256 mismatch vs expected source build: live={actual_ui_sha}, expected={expected_ui_sha}"
            )
    else:
        report["warnings"].append(
            "No --expected-ui-sha256 or --manifest ui_wasm_sha256 supplied; verified UI chunk integrity & contract WASMs only."
        )

    # 4. Verify all 15 contract & delegate WASMs
    if not expected_contracts:
        fail(
            f"No expected contract hashes available (pass --manifest or run from a Fora repo with {args.contracts_dir})."
        )
        return emit_report(report, args.json)

    contracts_container = args.contracts_container
    contracts_ext_container = None
    if not contracts_container:
        # Check if non-delegate contracts are inline in this container first.
        probe_inline = http_get_optional(f"{base}/contracts/fora_contract.wasm")
        if probe_inline is not None:
            contracts_container = cid
            report["contracts_mode"] = "inline"
        else:
            # Prefer mirror-manifest.json when present (cross-checked against the
            # actual embedded CONTRACTS_WEB_CONTAINER_ID inside fora-ui_bg.wasm).
            manifest_bytes = http_get_optional(f"{base}/mirror-manifest.json")
            if manifest_bytes is not None:
                try:
                    mm = json.loads(manifest_bytes.decode("utf-8"))
                    mm_cid = str(mm.get("contracts_container_id", "")).strip()
                    if mm_cid and mm_cid.encode("ascii") in ui_wasm_bytes:
                        contracts_container = mm_cid
                        report["contracts_mode"] = "hybrid-immutable"
                    mm_ext_cid = str(mm.get("contracts_ext_container_id") or "").strip()
                    if mm_ext_cid and mm_ext_cid.encode("ascii") in ui_wasm_bytes:
                        contracts_ext_container = mm_ext_cid
                        report["contracts_mode"] = "hybrid-split-immutable"
                except Exception:
                    pass
            if not contracts_container:
                contracts_container = detect_contracts_container_from_wasm(ui_wasm_bytes, cid)
                report["contracts_mode"] = "hybrid"
    else:
        report["contracts_mode"] = "explicit"
    report["contracts_container_id"] = contracts_container
    if contracts_ext_container:
        report["contracts_ext_container_id"] = contracts_ext_container

    verified_wasms = 0
    for name in ALL_WASMS:
        exp_sha = expected_contracts.get(name)
        if not exp_sha:
            fail(f"Expected SHA-256 missing for {name}")
            continue
        is_delegate = name in DELEGATE_WASMS
        if is_delegate:
            target_cid = cid
        elif name in EXT_CONTRACT_WASMS and contracts_ext_container:
            target_cid = contracts_ext_container
        else:
            target_cid = contracts_container or cid
        url = f"{node}/v1/contract/web/{target_cid}/contracts/{name}"
        try:
            data = http_get(url, timeout=45)
        except Exception as exc:
            fail(f"Failed to fetch {name} from {url}: {exc}")
            continue
        got_sha = sha256_hex(data)
        if got_sha != exp_sha.lower():
            fail(f"WASM MISMATCH for {name}: live={got_sha}, expected={exp_sha}")
        else:
            verified_wasms += 1

    if verified_wasms == len(ALL_WASMS):
        ok(
            "contracts_and_delegates",
            f"All {verified_wasms}/{len(ALL_WASMS)} contract & delegate WASMs match source byte-for-byte",
        )

    if manifest_meta.get("git_commit"):
        report["manifest_git_commit"] = manifest_meta["git_commit"]

    return emit_report(report, args.json)


def emit_report(report: dict[str, Any], as_json: bool) -> int:
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        status = "PASS" if report["passed"] else "FAIL"
        print(f"=== Fora Container Verification: {status} ===")
        print(f"  Container ID: {report['contract_id']}")
        print(f"  Node:         {report['node']}")
        if report.get("version_txt"):
            print(f"  version.txt:  {report['version_txt']}")
        if report.get("contracts_container_id"):
            print(
                f"  Contracts ID: {report['contracts_container_id']} ({report.get('contracts_mode', '')})"
            )
        if report.get("contracts_ext_container_id"):
            print(
                f"  Ext Contracts:{report['contracts_ext_container_id']} (extensions)"
            )
        if report.get("ui_wasm_sha256"):
            print(f"  UI WASM:      {report['ui_wasm_sha256']} ({report.get('ui_wasm_size', 0)} bytes)")
        for item in report["checks"]:
            print(f"  [OK]   {item['check']}: {item['detail']}")
        for warn in report["warnings"]:
            print(f"  [WARN] {warn}")
        for err in report["errors"]:
            print(f"  [FAIL] {err}")
    return 0 if report["passed"] else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify any live Fora web container (official, immutable release, or mirror) against source."
    )
    parser.add_argument(
        "contract_id",
        nargs="?",
        help="Base58 Freenet web-container ID to verify (e.g. BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW)",
    )
    parser.add_argument(
        "--node",
        default="http://127.0.0.1:7509",
        help="Freenet node or gateway origin (default: http://127.0.0.1:7509)",
    )
    parser.add_argument(
        "--contracts-dir",
        default="ui/public/contracts",
        help="Path to local committed contract/delegate WASMs (default: ui/public/contracts)",
    )
    parser.add_argument(
        "--contracts-container",
        default=None,
        help="Explicit contracts web-container ID (auto-detected if omitted)",
    )
    parser.add_argument(
        "--manifest",
        default=None,
        help="Path or HTTPS URL to fora-release-manifest.json (from GitHub Releases)",
    )
    parser.add_argument(
        "--expected-ui-sha256",
        default=None,
        help="Expected SHA-256 of fora-ui_bg.wasm to assert exact UI match",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output",
    )
    parser.add_argument(
        "--generate-manifest",
        default=None,
        help="Generate fora-release-manifest.json at this path instead of verifying",
    )
    parser.add_argument("--ui-wasm", default=None, help="Path to built fora-ui_bg.wasm (for --generate-manifest)")
    parser.add_argument("--git-commit", default="", help="Git commit SHA (for --generate-manifest)")
    parser.add_argument("--git-ref", default="", help="Git ref/tag (for --generate-manifest)")

    args = parser.parse_args()
    if args.generate_manifest:
        generate_manifest(
            pathlib.Path(args.generate_manifest),
            pathlib.Path(args.contracts_dir),
            pathlib.Path(args.ui_wasm) if args.ui_wasm else None,
            args.git_commit,
            args.git_ref,
        )
        return 0
    if not args.contract_id:
        parser.error("contract_id is required unless --generate-manifest is specified")
    return verify_container(args)


if __name__ == "__main__":
    sys.exit(main())
