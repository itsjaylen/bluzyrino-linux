self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.programs.bluzyrino;
  pkgLib = import ./package.nix {
    patcherScript = "${self}/patcher/patch-bluzyrino.py";
  };

  effectiveBadges =
    if cfg.disableBadges != null then
      cfg.disableBadges
    else
      pkgLib.badgePresets.${cfg.preset};

  resolvedPkg =
    if cfg.package != null then
      cfg.package
    else
      (pkgLib.mkBluzyrinoFor pkgs) {
        disableBadges = effectiveBadges;
        disableFeatures = cfg.disableFeatures;
        extraEnv = cfg.extraEnv;
      };
in
{
  options.programs.bluzyrino = {
    enable = lib.mkEnableOption "Bluzyrino (patched native Qt6 build for NixOS/Linux)";

    preset = lib.mkOption {
      type = lib.types.enum (builtins.attrNames pkgLib.badgePresets);
      default = "badgeless";
      description = ''
        Named badge-stripping preset when `disableBadges` is not explicitly set.
        Defaults to `badgeless` (keeps official Twitch, 7TV, BTTV, and FFZ badges).
      '';
    };

    disableBadges = lib.mkOption {
      type = lib.types.nullOr (lib.types.listOf (lib.types.enum pkgLib.allBadges));
      default = null;
      example = [
        "bluzyrino"
        "moltorino"
        "limerino"
        "badgehq"
        "streamnook"
        "chatterino"
        "homies"
        "ffz"
      ];
      description = ''
        Explicit list of badge providers to patch out. When non-null, overrides `preset`.
      '';
    };

    disableFeatures = lib.mkOption {
      type = lib.types.listOf (lib.types.enum pkgLib.allFeatures);
      default = [ ];
      example = [
        "settings-sharing"
        "cyex-logs"
        "kick"
        "seventv-presence"
        "link-resolver"
        "usercard-lookups"
        "pronouns"
        "client-nonce"
      ];
      description = ''
        Optional privacy/network features to patch out (always-on security fixes
        for OAuth badge writes, auto-updater, and remote-eval auth are always applied).
      '';
    };

    extraEnv = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = {
        QT_SCALE_FACTOR = "1.0";
      };
      description = ''
        Extra environment variables baked into the `bluzyrino` wrapper.
        Never touches Bluzyrino's own live `settings.json`.
      '';
    };

    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = ''
        Optional pre-built Bluzyrino package override. When set, ignores
        `preset`, `disableBadges`, `disableFeatures`, and `extraEnv`.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    home.packages = [ resolvedPkg ];
  };
}
