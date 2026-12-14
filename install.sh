#!/usr/bin/env bash
# clone-guard installer — zero dependencies, Python 3.9+ stdlib only.
set -euo pipefail

REPO_RAW="https://raw.githubusercontent.com/scorpioboyznex/clone-guard/main"
INSTALL_DIR="${CLONE_GUARD_HOME:-$HOME/.local/share/clone-guard}"
BIN_DIR="${CLONE_GUARD_BIN:-$HOME/.local/bin}"

command -v python3 >/dev/null 2>&1 || {
  echo "clone-guard needs python3 (3.9+). Install Python first." >&2
  exit 1
}

mkdir -p "$INSTALL_DIR" "$BIN_DIR"
curl -fsSL "$REPO_RAW/clone_guard.py" -o "$INSTALL_DIR/clone_guard.py"
chmod +x "$INSTALL_DIR/clone_guard.py"

cat > "$BIN_DIR/clone-guard" <<EOF
#!/usr/bin/env bash
exec python3 "$INSTALL_DIR/clone_guard.py" "\$@"
EOF
chmod +x "$BIN_DIR/clone-guard"

echo "✅ clone-guard installed: $BIN_DIR/clone-guard"
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) echo "⚠️  $BIN_DIR is not on your PATH. Add it, or run: $BIN_DIR/clone-guard" ;;
esac
echo "Try it:  clone-guard --demo              (synthetic trap, executes nothing)"
echo "Then:    clone-guard github.com/user/repo (scan before you clone)"
