#!/usr/bin/env bash
# Generic Linux fetch, patch, Wayland/Qt6 repair, and install/repack script for Bluzyrino.
# Works on Arch, Fedora, Ubuntu, Debian, openSUSE, SteamOS, etc. (NixOS users should use flake.nix).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PATCHER="$REPO_ROOT/patcher/patch-bluzyrino.py"

BLUZYRINO_VERSION="3.0.1"
BLUZYRINO_URL="https://bluzyrino.com/downloads/linux"
BLUZYRINO_APPIMAGE_SHA256="3797d643c8d98a839ae9e9f5c67f796d34e0a0bd13eac4a448730791d1208ccf"

INSTALL_ROOT="$HOME/.local/opt/bluzyrino"
BIN_DIR="$HOME/.local/bin"
APPS_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
ICONS_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/256x256/apps"

PRESET="badgeless"
DISABLE_BADGES=()
DISABLE_FEATURES=()
ALLOW_UNPINNED=0
LOCAL_APPIMAGE=""
REPACK_OUT=""
USE_SYSTEM_QT=0
FORCE_X11=0
UNINSTALL=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Fetch, verify, patch, and install or repack Bluzyrino for Linux.

Options:
  --preset <name>             Badge preset: badgeless (default), twitch-only, no-badges, full
  --disable-badge <name>      Disable a specific badge provider (repeatable; overrides preset if --preset not given)
  --disable-feature <name>    Disable privacy/network feature:
                              settings-sharing, cyex-logs, kick, seventv-presence,
                              link-resolver, usercard-lookups, pronouns, client-nonce
  --appimage <path>           Use an already-downloaded local Bluzyrino AppImage instead of fetching
  --allow-unpinned            Allow unpinned Bluzyrino releases via structural signature matching
  --use-system-qt             Strip bundled Qt6 libs and link against host distro Qt6 (best native Wayland)
  --force-x11                 Force XWayland/X11 (QT_QPA_PLATFORM=xcb) in launcher wrapper
  --repack-appimage <out>     Output a patched AppImage (requires appimagetool) instead of local install
  --install-dir <dir>         Local install directory (default: $INSTALL_ROOT)
  --uninstall                 Remove local install from ~/.local/{opt,bin,share}
  -h, --help                  Show this help
EOF
}

EXPLICIT_PRESET=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --preset)
      PRESET="$2"; EXPLICIT_PRESET=1; shift 2 ;;
    --disable-badge)
      DISABLE_BADGES+=("$2"); shift 2 ;;
    --disable-feature)
      DISABLE_FEATURES+=("$2"); shift 2 ;;
    --appimage)
      LOCAL_APPIMAGE="$2"; shift 2 ;;
    --allow-unpinned)
      ALLOW_UNPINNED=1; shift ;;
    --use-system-qt)
      USE_SYSTEM_QT=1; shift ;;
    --force-x11)
      FORCE_X11=1; shift ;;
    --repack-appimage)
      REPACK_OUT="$2"; shift 2 ;;
    --install-dir)
      INSTALL_ROOT="$2"; shift 2 ;;
    --uninstall)
      UNINSTALL=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "$UNINSTALL" -eq 1 ]]; then
  rm -rf "$INSTALL_ROOT"
  rm -f "$BIN_DIR/bluzyrino" \
        "$APPS_DIR/app.bluzyrino.private.desktop" \
        "$APPS_DIR/bluzyrino.desktop" \
        "$ICONS_DIR/bluzyrino.png" \
        "$ICONS_DIR/app.bluzyrino.private.png"
  echo "Removed local Bluzyrino installation."
  exit 0
fi

command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required." >&2; exit 1; }

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/bluzyrino-linux.XXXXXX")"
trap 'rm -rf "$WORKDIR"' EXIT

APPIMAGE="$WORKDIR/Bluzyrino.AppImage"
if [[ -n "$LOCAL_APPIMAGE" ]]; then
  cp "$LOCAL_APPIMAGE" "$APPIMAGE"
else
  echo "[1/4] Fetching official Bluzyrino Linux AppImage..."
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$BLUZYRINO_URL" -o "$APPIMAGE"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$APPIMAGE" "$BLUZYRINO_URL"
  else
    echo "ERROR: curl or wget is required to download Bluzyrino." >&2
    exit 1
  fi
fi

ACTUAL_SHA="$(sha256sum "$APPIMAGE" | awk '{print $1}')"
if [[ "$ACTUAL_SHA" != "$BLUZYRINO_APPIMAGE_SHA256" ]]; then
  if [[ "$ALLOW_UNPINNED" -eq 1 ]]; then
    echo "[warn] AppImage SHA-256 ($ACTUAL_SHA) differs from pinned $BLUZYRINO_VERSION; continuing with --allow-unpinned."
  else
    echo "ERROR: AppImage SHA-256 mismatch!" >&2
    echo "  Expected ($BLUZYRINO_VERSION): $BLUZYRINO_APPIMAGE_SHA256" >&2
    echo "  Actual:                 $ACTUAL_SHA" >&2
    echo "Pass --allow-unpinned to attempt structural signature patching on a newer release." >&2
    exit 2
  fi
fi

chmod +x "$APPIMAGE"
echo "[2/4] Extracting AppImage..."
(
  cd "$WORKDIR"
  "$APPIMAGE" --appimage-extract >/dev/null
)

APPDIR="$WORKDIR/squashfs-root"
ELF="$APPDIR/usr/bin/Bluzyrino"
if [[ ! -f "$ELF" ]]; then
  echo "ERROR: Extracted AppImage missing usr/bin/Bluzyrino" >&2
  exit 1
fi

echo "[3/4] Patching Bluzyrino ELF..."
PATCH_ARGS=()
if [[ "$EXPLICIT_PRESET" -eq 1 || "${#DISABLE_BADGES[@]}" -eq 0 ]]; then
  PATCH_ARGS+=(--preset "$PRESET")
fi
for b in "${DISABLE_BADGES[@]}"; do
  PATCH_ARGS+=(--disable-badge "$b")
done
for f in "${DISABLE_FEATURES[@]}"; do
  PATCH_ARGS+=(--disable-feature "$f")
done
if [[ "$ALLOW_UNPINNED" -eq 1 ]]; then
  PATCH_ARGS+=(--allow-unpinned)
fi

python3 "$PATCHER" "$ELF" "${PATCH_ARGS[@]}"

# Check host Qt6 Wayland shell integration plugin (missing in the official AppImage)
find_host_qt6_plugins() {
  local candidates=(
    "/usr/lib/qt6/plugins"
    "/usr/lib64/qt6/plugins"
    "/usr/lib/x86_64-linux-gnu/qt6/plugins"
  )
  for d in "${candidates[@]}"; do
    if [[ -f "$d/wayland-shell-integration/libxdg-shell.so" ]]; then
      echo "$d"
      return 0
    fi
  done
  return 1
}

HOST_QT6_PLUGINS=""
if HOST_QT6_PLUGINS="$(find_host_qt6_plugins)"; then
  echo "[info] Detected host Qt6 Wayland plugins at: $HOST_QT6_PLUGINS"
fi

if [[ "$USE_SYSTEM_QT" -eq 1 ]]; then
  echo "[info] Stripping bundled Qt6 libs/plugins to use host system Qt6..."
  rm -rf "$APPDIR/usr/plugins" "$APPDIR/usr/lib"/libQt6*.so* "$APPDIR/usr/lib"/libicu*.so*
fi

if [[ -n "$REPACK_OUT" ]]; then
  command -v appimagetool >/dev/null 2>&1 || {
    echo "ERROR: appimagetool is required for --repack-appimage." >&2
    exit 1
  }
  echo "[4/4] Repacking patched AppImage -> $REPACK_OUT ..."
  ARCH=x86_64 appimagetool "$APPDIR" "$REPACK_OUT"
  chmod +x "$REPACK_OUT"
  echo "Done: $REPACK_OUT"
  exit 0
fi

echo "[4/4] Installing locally to $INSTALL_ROOT ..."
rm -rf "$INSTALL_ROOT"
mkdir -p "$INSTALL_ROOT" "$BIN_DIR" "$APPS_DIR" "$ICONS_DIR"
cp -a "$APPDIR/." "$INSTALL_ROOT/"

cat > "$BIN_DIR/bluzyrino" <<EOF
#!/usr/bin/env bash
set -euo pipefail
APPDIR="$INSTALL_ROOT"
export APPIMAGE=""
export QT_PLUGIN_PATH="\$APPDIR/usr/plugins\${QT_PLUGIN_PATH:+:\$QT_PLUGIN_PATH}"
export LD_LIBRARY_PATH="\$APPDIR/usr/lib\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"

FORCE_X11="$FORCE_X11"
USE_SYSTEM_QT="$USE_SYSTEM_QT"

if [[ "\$USE_SYSTEM_QT" -eq 1 ]]; then
  unset QT_PLUGIN_PATH
elif [[ "\$FORCE_X11" -eq 1 ]]; then
  export QT_QPA_PLATFORM="xcb"
elif [[ -n "\${WAYLAND_DISPLAY:-}" && ! -f "\$APPDIR/usr/plugins/wayland-shell-integration/libxdg-shell.so" ]]; then
  # Official AppImage omits wayland-shell-integration/libxdg-shell.so (Qt 6.9.3).
  # Fall back cleanly to XWayland unless the user explicitly installed with --use-system-qt.
  export QT_QPA_PLATFORM="\${QT_QPA_PLATFORM:-xcb}"
fi

exec "\$APPDIR/usr/bin/Bluzyrino" "\$@"
EOF
chmod +x "$BIN_DIR/bluzyrino"

if [[ -f "$APPDIR/app.bluzyrino.private.png" ]]; then
  cp "$APPDIR/app.bluzyrino.private.png" "$ICONS_DIR/app.bluzyrino.private.png"
  cp "$APPDIR/app.bluzyrino.private.png" "$ICONS_DIR/bluzyrino.png"
fi

rm -f "$APPS_DIR/bluzyrino.desktop"
cat > "$APPS_DIR/app.bluzyrino.private.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Bluzyrino
Comment=Twitch chat client (Bluzyrino, patched for Linux)
Exec=$BIN_DIR/bluzyrino %U
Icon=app.bluzyrino.private
Terminal=false
Categories=Network;Chat;InstantMessaging;
StartupWMClass=Bluzyrino
EOF

echo ""
echo "Installed Bluzyrino to $INSTALL_ROOT"
echo "Run: $BIN_DIR/bluzyrino"
if [[ "$USE_SYSTEM_QT" -eq 0 && -n "${WAYLAND_DISPLAY:-}" ]]; then
  echo "Tip: The official AppImage omits Qt's wayland-shell-integration plugin, so the wrapper"
  echo "     defaults to XWayland (QT_QPA_PLATFORM=xcb). For native Wayland on Arch/Fedora/etc."
  echo "     with qt6-wayland installed, re-run with --use-system-qt."
fi
