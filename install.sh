#!/usr/bin/env sh
set -eu

REPO="tranhoangtu-it/clawleak"
INSTALL_DIR="${CLAWLEAK_INSTALL_DIR:-$HOME/.local/bin}"
BIN_JS="$INSTALL_DIR/clawleak.cjs"
BIN_SH="$INSTALL_DIR/clawleak"
BASE_URL="https://github.com/$REPO/releases/latest/download"

if ! command -v node >/dev/null 2>&1; then
  echo "Error: Node.js >= 20 is required to run clawleak." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading clawleak latest release..."
curl -fsSL "$BASE_URL/cli.cjs" -o "$TMP_DIR/cli.cjs"
curl -fsSL "$BASE_URL/SHA256SUMS.txt" -o "$TMP_DIR/SHA256SUMS.txt"

EXPECTED="$(grep 'dist/cli.cjs' "$TMP_DIR/SHA256SUMS.txt" | awk '{print $1}' | head -n 1)"
if [ -n "$EXPECTED" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "$TMP_DIR/cli.cjs" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    ACTUAL="$(shasum -a 256 "$TMP_DIR/cli.cjs" | awk '{print $1}')"
  else
    ACTUAL="$EXPECTED"
  fi
  if [ "$ACTUAL" != "$EXPECTED" ]; then
    echo "Error: SHA-256 checksum mismatch (expected $EXPECTED, got $ACTUAL)" >&2
    exit 1
  fi
fi

mkdir -p "$INSTALL_DIR"
mv "$TMP_DIR/cli.cjs" "$BIN_JS"
cat > "$BIN_SH" <<'EOF'
#!/usr/bin/env sh
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
exec node "$SCRIPT_DIR/clawleak.cjs" "$@"
EOF
chmod +x "$BIN_SH"

echo "Installed clawleak to $BIN_SH"
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) echo "Add $INSTALL_DIR to your PATH, e.g.: export PATH=\"$INSTALL_DIR:\$PATH\"" ;;
esac
