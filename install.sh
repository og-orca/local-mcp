#!/usr/bin/env sh
set -eu

REPO="kaventro/local-mcp"
BIN_DIR="${LOCAL_MCP_BIN_DIR:-$HOME/.local/bin}"
TUNNEL_VERSION="v0.0.21"

say() { printf '%s\n' "$*"; }
err() { printf 'Error: %s\n' "$*" >&2; exit 1; }

detect_platform() {
  OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
  ARCH="$(uname -m)"
  case "$OS" in
    darwin) UPSTREAM_OS="darwin" ;;
    linux)  UPSTREAM_OS="linux" ;;
    *)      err "Unsupported OS: $OS (macOS and Linux are supported)" ;;
  esac
  case "$ARCH" in
    arm64|aarch64) UPSTREAM_ARCH="arm64" ;;
    x86_64|amd64)  UPSTREAM_ARCH="amd64" ;;
    *)             err "Unsupported architecture: $ARCH" ;;
  esac
}

verify_sha256() {
  file="$1"
  expected="$2"
  if command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  elif command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  else
    say "Warning: neither shasum nor sha256sum found; skipping checksum verification"
    return 0
  fi
  if [ "$actual" != "$expected" ]; then
    err "SHA-256 mismatch for $file (expected $expected, got $actual)"
  fi
}

install_tunnel_client() {
  if [ -x "$BIN_DIR/tunnel-client" ]; then
    say "✓ tunnel-client already installed at $BIN_DIR/tunnel-client"
    return 0
  fi

  case "${UPSTREAM_OS}-${UPSTREAM_ARCH}" in
    darwin-arm64) EXPECTED_SHA="353a535d2513f599f9fe7897606e89b3248611453b30203ebddfb6e62fd4f58b" ;;
    darwin-amd64) EXPECTED_SHA="4aff53fb903374b83284657c39cf940e7cb9cfebfb7b2eb8c2e85da94c583770" ;;
    linux-amd64)  EXPECTED_SHA="9e91a539e3ae1c436d499f216a1d7514b3c86cc7779032f41b2a05821d74b03a" ;;
    linux-arm64)  EXPECTED_SHA="78a5202e0737199208a0c3e8f7c123805634546b0a587b83303b973b7f56aca6" ;;
    *) err "No tunnel-client checksum for ${UPSTREAM_OS}-${UPSTREAM_ARCH}" ;;
  esac

  ASSET="tunnel-client-${TUNNEL_VERSION}-${UPSTREAM_OS}-${UPSTREAM_ARCH}.zip"
  URL="https://github.com/openai/tunnel-client/releases/download/${TUNNEL_VERSION}/${ASSET}"
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT

  say "→ Downloading OpenAI tunnel-client ${TUNNEL_VERSION} (${UPSTREAM_OS}/${UPSTREAM_ARCH})..."
  curl -fsSL "$URL" -o "$TMP/$ASSET"
  verify_sha256 "$TMP/$ASSET" "$EXPECTED_SHA"
  unzip -q "$TMP/$ASSET" -d "$TMP/out"
  BIN_FOUND="$(find "$TMP/out" -type f -name tunnel-client | head -n 1)"
  [ -n "$BIN_FOUND" ] || err "tunnel-client binary not found in archive"
  cp "$BIN_FOUND" "$BIN_DIR/tunnel-client"
  chmod +x "$BIN_DIR/tunnel-client"
  rm -rf "$TMP"
  trap - EXIT
  say "✓ Installed tunnel-client -> $BIN_DIR/tunnel-client"
}

install_local_mcp() {
  ASSET="local-mcp-${UPSTREAM_OS}-${UPSTREAM_ARCH}"
  URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT

  say "→ Installing local-mcp (${UPSTREAM_OS}/${UPSTREAM_ARCH})..."
  if curl -fsSL "$URL" -o "$TMP/local-mcp" 2>/dev/null; then
    cp "$TMP/local-mcp" "$BIN_DIR/local-mcp"
    chmod +x "$BIN_DIR/local-mcp"
    rm -rf "$TMP"
    trap - EXIT
    say "✓ Downloaded prebuilt local-mcp -> $BIN_DIR/local-mcp"
    return 0
  fi

  say "→ No prebuilt release found for ${UPSTREAM_OS}/${UPSTREAM_ARCH}; building from source with cargo..."
  command -v cargo >/dev/null 2>&1 || err "Rust (cargo) is required to build from source. Install from https://rustup.rs"
  command -v git >/dev/null 2>&1 || err "git is required to build from source."

  git clone --depth 1 "https://github.com/${REPO}.git" "$TMP/src"
  (cd "$TMP/src" && cargo build --release)
  cp "$TMP/src/target/release/local-mcp" "$BIN_DIR/local-mcp"
  chmod +x "$BIN_DIR/local-mcp"
  rm -rf "$TMP"
  trap - EXIT
  say "✓ Built and installed local-mcp -> $BIN_DIR/local-mcp"
}

ensure_path() {
  case ":${PATH}:" in
    *":${BIN_DIR}:"*) return 0 ;;
  esac
  SHELL_NAME="$(basename "${SHELL:-zsh}")"
  if [ "$SHELL_NAME" = "zsh" ]; then
    RC="$HOME/.zshrc"
  else
    RC="$HOME/.bashrc"
  fi
  LINE="export PATH=\"$BIN_DIR:\$PATH\""
  if ! grep -Fq "$BIN_DIR" "$RC" 2>/dev/null; then
    printf '\n# local-mcp\n%s\n' "$LINE" >> "$RC"
    say "→ Added $BIN_DIR to PATH in $RC (restart your shell or run: $LINE)"
  fi
}

main() {
  detect_platform
  mkdir -p "$BIN_DIR"
  install_tunnel_client
  install_local_mcp
  ensure_path

  say ""
  say "Installation complete!"
  say ""
  say "Next steps:"
  say "  1. Create a tunnel & Restricted API key (Tunnels: Read + Use):"
  say "     https://platform.openai.com/settings/organization/tunnels"
  say "     https://platform.openai.com/settings/organization/api-keys"
  say "  2. Run interactive setup:"
  say "     local-mcp setup"
  say "  3. Start the bridge:"
  say "     local-mcp start"
  say "  4. Add the plugin in ChatGPT (Plugins -> Add -> Add custom MCP server -> Tunnel):"
  say "     https://chatgpt.com/plugins"
  if [ "$UPSTREAM_OS" = "darwin" ]; then
    say ""
    say "Optional (background auto-start on macOS):"
    say "     local-mcp install-service"
  fi
}

main "$@"
