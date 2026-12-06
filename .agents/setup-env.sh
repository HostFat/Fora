#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Ensure non-interactive bash shells execute ~/.bashrc exports and have tool paths on PATH.
touch "$HOME/.bashrc"
sed -i '/case \$- in/,/esac/d' "$HOME/.bashrc" 2>/dev/null || true
PATH_LINE='export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$HOME/.local/opt/binaryen-125/bin:$HOME/.local/bin:$PATH"'
grep -qxF "$PATH_LINE" "$HOME/.bashrc" || echo "$PATH_LINE" >> "$HOME/.bashrc"
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$HOME/.local/opt/binaryen-125/bin:$HOME/.local/bin:$PATH"

if ! command -v rustup >/dev/null 2>&1; then
  echo "rustup is required but was not found on PATH." >&2
  exit 1
fi

# Resolve rust-toolchain.toml inside the repo root and ensure the wasm32 target is installed.
(cd "$REPO_DIR" && rustc --version)
(cd "$REPO_DIR" && (rustup target list --installed | grep -qx wasm32-unknown-unknown || rustup target add wasm32-unknown-unknown))

BIN_DIR="${CARGO_HOME:-$HOME/.cargo}/bin"
mkdir -p "$BIN_DIR" "$HOME/.local/opt"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|aarch64) ;;
  *)
    echo "Unsupported Linux architecture: $ARCH" >&2
    exit 1
    ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# 1. Binaryen version_125 (wasm-opt) pinned to match flake.lock and tools/wasm-tool.
if ! wasm-opt --version 2>/dev/null | grep -q '^wasm-opt version 125'; then
  echo "Installing binaryen version_125..."
  curl -fsSL "https://github.com/WebAssembly/binaryen/releases/download/version_125/binaryen-version_125-${ARCH}-linux.tar.gz" -o "$tmp/binaryen.tar.gz"
  rm -rf "$HOME/.local/opt/binaryen-125"
  mkdir -p "$HOME/.local/opt/binaryen-125"
  tar -xzf "$tmp/binaryen.tar.gz" --strip-components=1 -C "$HOME/.local/opt/binaryen-125"
  ln -sfn "$HOME/.local/opt/binaryen-125/bin/wasm-opt" "$BIN_DIR/wasm-opt"
fi

# 2. wasm-bindgen 0.2.114 pinned to Cargo.toml / flake.nix (and cached for dx).
if ! wasm-bindgen --version 2>/dev/null | grep -q '^wasm-bindgen 0\.2\.114$'; then
  echo "Installing wasm-bindgen 0.2.114..."
  curl -fsSL "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/0.2.114/wasm-bindgen-0.2.114-${ARCH}-unknown-linux-musl.tar.gz" -o "$tmp/wasm-bindgen.tar.gz"
  mkdir -p "$tmp/wasm-bindgen"
  tar -xzf "$tmp/wasm-bindgen.tar.gz" -C "$tmp/wasm-bindgen"
  wb_bin="$(find "$tmp/wasm-bindgen" -type f -name wasm-bindgen | head -n 1)"
  install -m 755 "$wb_bin" "$BIN_DIR/wasm-bindgen"
  wb_runner="$(find "$tmp/wasm-bindgen" -type f -name wasm-bindgen-test-runner | head -n 1 || true)"
  if [ -n "$wb_runner" ]; then
    install -m 755 "$wb_runner" "$BIN_DIR/wasm-bindgen-test-runner"
  fi
fi

DX_WB_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/.dx/tools/wasm-bindgen-0.2.114"
mkdir -p "$DX_WB_DIR"
ln -sfn "$BIN_DIR/wasm-bindgen" "$DX_WB_DIR/wasm-bindgen"

# 3. Dioxus CLI (dx) v0.7.10 matching ui/Cargo.toml.
if ! dx --version 2>/dev/null | grep -q '^dioxus 0\.7\.10'; then
  echo "Installing dx v0.7.10..."
  curl -fsSL "https://github.com/DioxusLabs/dioxus/releases/download/v0.7.10/dx-${ARCH}-unknown-linux-gnu.tar.gz" -o "$tmp/dx.tar.gz"
  mkdir -p "$tmp/dx"
  tar -xzf "$tmp/dx.tar.gz" -C "$tmp/dx"
  dx_bin="$(find "$tmp/dx" -type f -name dx | head -n 1)"
  install -m 755 "$dx_bin" "$BIN_DIR/dx"
fi

# 4. cargo-make 0.37.24 for Makefile.toml workflows.
if ! command -v cargo-make >/dev/null 2>&1; then
  echo "Installing cargo-make 0.37.24..."
  if [ "$ARCH" = "x86_64" ]; then
    curl -fsSL "https://github.com/sagiegurari/cargo-make/releases/download/0.37.24/cargo-make-v0.37.24-x86_64-unknown-linux-musl.zip" -o "$tmp/cargo-make.zip"
    mkdir -p "$tmp/cargo-make"
    unzip -q "$tmp/cargo-make.zip" -d "$tmp/cargo-make"
    cm_bin="$(find "$tmp/cargo-make" -type f -name cargo-make | head -n 1)"
    install -m 755 "$cm_bin" "$BIN_DIR/cargo-make"
  else
    cargo install --locked cargo-make --version 0.37.24
  fi
fi

# 5. cargo-nextest 0.9.152 used in CI and test-fast.ps1.
if ! command -v cargo-nextest >/dev/null 2>&1; then
  echo "Installing cargo-nextest 0.9.152..."
  curl -fsSL "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-0.9.152/cargo-nextest-0.9.152-${ARCH}-unknown-linux-musl.tar.gz" -o "$tmp/cargo-nextest.tar.gz"
  mkdir -p "$tmp/cargo-nextest"
  tar -xzf "$tmp/cargo-nextest.tar.gz" -C "$tmp/cargo-nextest"
  cn_bin="$(find "$tmp/cargo-nextest" -type f -name cargo-nextest | head -n 1)"
  install -m 755 "$cn_bin" "$BIN_DIR/cargo-nextest"
fi

# 6. UI Tailwind CSS build and Playwright test dependencies.
npm --prefix "$REPO_DIR/ui" ci --no-audit --no-fund
npm --prefix "$REPO_DIR/ui" run build:css
npm --prefix "$REPO_DIR/ui/tests" ci --no-audit --no-fund
npx --prefix "$REPO_DIR/ui/tests" playwright install chromium

# 7. Enable repo git hooks protecting committed contract/delegate WASMs.
git -C "$REPO_DIR" config core.hooksPath .githooks
