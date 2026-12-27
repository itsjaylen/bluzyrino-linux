# bluzyrino-linux

Linux & NixOS support, runtime fixes, security patches, privacy hardening, and granular badgeless presets for **Bluzyrino** (closed-source Moltorino/Chatterino fork).

> **Fetch-and-patch only:** This repository contains no Bluzyrino binaries. It downloads the official upstream AppImage (pinned by exact SHA-256) at build/install time and applies verified byte-level patches locally.

## Why This Exists
1. **Fixes broken Linux Wayland & NixOS runtime:** The official `Bluzyrino-3.0.1.AppImage` omits `wayland-shell-integration/libxdg-shell.so` (causing immediate abort on Wayland) and lacks GSettings schemas on NixOS (`GLib-GIO-ERROR` crash on file dialogs/GTK3 theme). Also installs `app.bluzyrino.private.desktop` so Wayland compositors match the window's `app_id` icon and taskbar pinning properly.
2. **Fixes real security & read-only issues:**
   - Blocks `BluzyrinoBadges` from sending your Twitch OAuth token to `bluzyrino-badge-registry.blu901-55.workers.dev` on badge/appearance writes.
   - Disables the AppImage self-swap auto-updater (unusable on read-only `/nix/store`).
   - Neutralizes Moltorino's legacy remote-eval clipboard script (`https://auth.molto.lol` + `(0,eval)`), keeping Twitch TV Device Login intact.
3. **Granular badgeless (`badgeless` is default) + opt-in privacy hardening:** Toggle any of all 11 badge providers and 8 optional privacy/network features individually via Nix or CLI (37 verified patches total).
4. **Hybrid signature patcher:** Pinned by SHA-256 by default; supports `--allow-unpinned` to structurally resolve every patch via ELF64 RTTI, string xrefs, and opcode signatures (strictly requiring `== 1` unique match or aborting without writing).

---

## Quick Start — Nix / NixOS

```bash
# Run from a local checkout (or replace . with github:<owner>/bluzyrino-linux)
nix run .                # default (= badgeless)
nix run .#twitch-only    # official Twitch badges only
nix run .#no-badges      # zero badges at all
nix run .#full           # all badges (still security-patched)
```

### Home Manager Module (`programs.bluzyrino`)
```nix
# flake.nix
inputs.bluzyrino-linux.url = "path:/path/to/bluzyrino-linux"; # or "github:<owner>/bluzyrino-linux"

# home.nix
imports = [ inputs.bluzyrino-linux.homeManagerModules.default ];

programs.bluzyrino = {
  enable = true;
  preset = "badgeless"; # badgeless (default) | twitch-only | no-badges | full
  # Optional: override exact badge list instead of preset:
  # disableBadges = inputs.bluzyrino-linux.lib.badgePresets.badgeless ++ [ "ffz" "bttv" ];
  # Optional privacy/network hardening:
  disableFeatures = [
    # "settings-sharing"  # block buh.bluzyrino.com
    # "cyex-logs"         # block logs.cyex.app
    # "kick"              # disable Kick token refresh & Kick 7TV presence
    # "seventv-presence"  # disable 7TV presence heartbeats
    # "link-resolver"     # block braize.pajlada.com hover link previews
    # "usercard-lookups"  # block api.ivr.fi & roles.tv usercard lookups
    # "pronouns"          # block api.pronouns.alejo.io pronoun lookups
    # "client-nonce"      # disable outgoing random 32-hex client-nonce tags
  ];
  extraEnv = { }; # never touches Bluzyrino's own live settings.json
};
```

### NixOS Overlay (`overlays.default`)
```nix
nixpkgs.overlays = [ inputs.bluzyrino-linux.overlays.default ];

# Packages exposed: pkgs.bluzyrino (badgeless), pkgs.bluzyrino-twitch-only,
# pkgs.bluzyrino-no-badges, pkgs.bluzyrino-full
# Or customize any combination:
environment.systemPackages = [
  (pkgs.bluzyrino.override {
    disableBadges = [ "bluzyrino" "moltorino" "limerino" "badgehq" "streamnook" "chatterino" "homies" "ffz" ];
    disableFeatures = [ "settings-sharing" ];
  })
];
```

---

## Quick Start — Generic Linux (Arch / Fedora / Ubuntu / SteamOS)

```bash
# Local install to ~/.local/{opt,bin,share} (badgeless default + Wayland/XWayland wrapper)
./scripts/install-linux.sh

# Native Wayland using your distro's Qt6 packages (e.g. Arch qt6-wayland + qt6-svg + qt6-imageformats)
./scripts/install-linux.sh --use-system-qt

# Custom badge + privacy flags
./scripts/install-linux.sh --preset twitch-only --disable-feature settings-sharing --disable-feature cyex-logs

# Repack as a standalone patched AppImage (requires appimagetool)
./scripts/install-linux.sh --repack-appimage ./Bluzyrino-patched.AppImage

# Uninstall local install
./scripts/install-linux.sh --uninstall
```

---

## Patch Reference (`patcher/patch-bluzyrino.py`)

### Always-On Security & NixOS Fixes
| Target | 3.0.1 Offset | Patch | Effect |
| :--- | :--- | :--- | :--- |
| `setOwnDonorBadge` | `0x98d8fa` | `74 44` → `90 90` | Blocks sending Twitch OAuth token to `bluzyrino-badge-registry` |
| `setOwnBadgeVisibility` | `0x98de9c` | `74 42` → `90 90` | Blocks sending Twitch OAuth token to `bluzyrino-badge-registry` |
| `saveOwnAppearance` | `0x98e721` | `74 75` → `90 90` | Blocks sending Twitch OAuth token to `bluzyrino-badge-registry` |
| `Updater::checkForUpdates` | `0xbea992` | `75 2c` → `90 90` | Disables update checks & popups (`/nix/store` is read-only) |
| `Updater::downloadAndInstall` | `0xbec44e` | `74 28` → `90 90` | Disables AppImage self-swap path |
| `MoltorinoAuthDialog` legacy script | `0x1231e88` | UTF-16LE replace | Neutralizes `https://auth.molto.lol` + `(0,eval)` (Device Login intact) |

### Badge Providers (`--disable-badge <name>`)
| Key | Included in `badgeless`? | Targets patched | Emotes / paints |
| :--- | :---: | :--- | :--- |
| `bluzyrino` | Yes | `loadBadges`, `loadFromCache`, `founderBadge` | Unaffected |
| `moltorino` | Yes | `refreshInternal`, `loadFromCache` | Unaffected |
| `limerino` | Yes | `LimerinoBadges::loadBadges` | Unaffected |
| `badgehq` | Yes | `BadgeHQBadges::parsePayload` (+ shared poller if `streamnook` off) | Unaffected |
| `streamnook` | Yes | `StreamNookBadges::parsePayload` (+ shared poller if `badgehq` off) | Unaffected |
| `chatterino` | Yes | `ChatterinoBadges::loadBadges` | Unaffected |
| `homies` | Yes | `HomiesBadges::loadHomiesBadges` | Unaffected |
| `ffz` | No (`twitch-only`) | `FfzBadges::load` | FFZ emotes stay enabled |
| `bttv` | No (`twitch-only`) | `BttvBadges::createBadge` → null `EmotePtr` | BTTV emotes stay enabled |
| `seventv` | No (`twitch-only`) | `SeventvBadges::createBadge` → null `EmotePtr` | 7TV emotes & paints stay enabled |
| `twitch` | No (`no-badges`) | `TwitchBadges::loadTwitchBadges`, `TwitchChannel::refreshBadges` | Official Twitch badges off |

### Opt-In Privacy / Network Hardening (`--disable-feature <name>`)
| Key | Targets patched | Effect |
| :--- | :--- | :--- |
| `settings-sharing` | `Share_postBuh` (`0xefb18e`) | Blocks all GET/POST/DELETE traffic to `https://buh.bluzyrino.com` |
| `cyex-logs` | `CyexLogs::fetchMonths` (`0xb1ae64`), `fetchMonth` (`0xb1b794`) | Blocks `https://logs.cyex.app` requests |
| `kick` | `KickAccount::refreshIfNeeded` (`0x9179d0`), `SeventvAPI::updateKickPresence` (`0x9bddd4`) | Disables Kick token refresh & Kick 7TV presence |
| `seventv-presence` | `SeventvAPI::updatePresence` (`0x9bd5b4`), `updateKickPresence` (`0x9bddd4`) | Disables 7TV presence heartbeat POSTs |
| `link-resolver` | `LinkResolver::resolve` (`0x95a534`) | Hard-blocks `https://braize.pajlada.com/chatterino/link_resolver/%1` hover previews |
| `usercard-lookups` | 4x `IvrApi::get*` (`0x8d2654`..`0x8d3644`), `Roles.tv` (`0xdd2bcf`) | Hard-blocks `https://api.ivr.fi/v2/` and `https://roles.tv/api/stats/user/` |
| `pronouns` | `Pronouns::load` (`0x9ad612`), `Pronouns::fetch` (`0x9ada54`) | Hard-blocks `https://api.pronouns.alejo.io/v1/pronouns` lookups |
| `client-nonce` | Outgoing nonce generator (`0xb03778`) | Strips outgoing random 32-hex `client-nonce=` IRC tags |

### Checking & Testing New Upstream Releases
```bash
# Verify signed Ed25519 manifest & check if a new Bluzyrino version is out
python3 scripts/check-upstream.py

# Download upstream release & dry-run all 37 structural signatures against it
python3 scripts/check-upstream.py --test-signatures

# Run Nix flake signature verification check locally
nix flake check
```

### GitHub Actions Workflows
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml): Runs ShellCheck + Python lint, `nix flake check` (all 37 signatures), headless `--check-tls` smoke tests on all 4 Nix presets + hardened override, and a generic Ubuntu `install-linux.sh` + `--uninstall` smoke test.
- [`.github/workflows/check-upstream.yml`](.github/workflows/check-upstream.yml): Checks daily for new upstream Bluzyrino Linux releases, runs `--test-signatures` automatically when an update drops, and opens/updates a single tracking GitHub Issue with the new SHA-256, Nix SRI hash, and signature status.
