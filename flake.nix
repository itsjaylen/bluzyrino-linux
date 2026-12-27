{
  description = "Bluzyrino for Linux & NixOS — Wayland/Qt6/GSettings fixes, security patches, privacy hardening, and granular badgeless presets";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };

      pkgLib = import ./nix/package.nix {
        patcherScript = ./patcher/patch-bluzyrino.py;
      };

      inherit (pkgLib)
        badgePresets
        allBadges
        allFeatures
        mkBluzyrinoFor
        mkSignatureCheckFor
        ;

      mkBluzyrino = mkBluzyrinoFor pkgs;

      badgelessPkg = mkBluzyrino { disableBadges = badgePresets.badgeless; };
      fullPkg = mkBluzyrino {
        disableBadges = badgePresets.full;
        pnameSuffix = "full";
      };
      twitchOnlyPkg = mkBluzyrino {
        disableBadges = badgePresets.twitch-only;
        pnameSuffix = "twitch-only";
      };
      noBadgesPkg = mkBluzyrino {
        disableBadges = badgePresets.no-badges;
        pnameSuffix = "no-badges";
      };
    in
    {
      lib = {
        inherit
          badgePresets
          allBadges
          allFeatures
          mkBluzyrinoFor
          ;
      };

      packages.${system} = {
        default = badgelessPkg;
        bluzyrino = badgelessPkg;
        badgeless = badgelessPkg;
        full = fullPkg;
        twitch-only = twitchOnlyPkg;
        no-badges = noBadgesPkg;
      };

      apps.${system} = {
        default = {
          type = "app";
          program = "${badgelessPkg}/bin/bluzyrino";
          meta.description = "Bluzyrino (badgeless default, patched for Linux/NixOS)";
        };
        badgeless = {
          type = "app";
          program = "${badgelessPkg}/bin/bluzyrino";
          meta.description = "Bluzyrino (non-emote-provider 3rd-party badges disabled)";
        };
        full = {
          type = "app";
          program = "${fullPkg}/bin/bluzyrino";
          meta.description = "Bluzyrino (all badges enabled, security/NixOS patched)";
        };
        twitch-only = {
          type = "app";
          program = "${twitchOnlyPkg}/bin/bluzyrino";
          meta.description = "Bluzyrino (official Twitch badges only)";
        };
        no-badges = {
          type = "app";
          program = "${noBadgesPkg}/bin/bluzyrino";
          meta.description = "Bluzyrino (all 11 badge providers disabled)";
        };
      };

      checks.${system} = {
        signatures = mkSignatureCheckFor pkgs;
      };

      overlays.default =
        final: _prev:
        let
          mk = mkBluzyrinoFor final;
        in
        {
          bluzyrino = mk { disableBadges = badgePresets.badgeless; };
          bluzyrino-full = mk {
            disableBadges = badgePresets.full;
            pnameSuffix = "full";
          };
          bluzyrino-twitch-only = mk {
            disableBadges = badgePresets.twitch-only;
            pnameSuffix = "twitch-only";
          };
          bluzyrino-no-badges = mk {
            disableBadges = badgePresets.no-badges;
            pnameSuffix = "no-badges";
          };
        };

      homeManagerModules = {
        default = import ./nix/hm-module.nix self;
        bluzyrino = import ./nix/hm-module.nix self;
      };
    };
}
