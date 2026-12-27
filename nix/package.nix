{
  patcherScript ? ../patcher/patch-bluzyrino.py,
}:
let
  version = "3.0.1";
  appimageUrl = "https://bluzyrino.com/downloads/linux";
  appimageHash = "sha256-N5fWQ8jZioOa6en1xn95bTTgoL0T6sSkSHMHkdEgjM8=";

  allBadges = [
    "bluzyrino"
    "moltorino"
    "limerino"
    "badgehq"
    "streamnook"
    "chatterino"
    "homies"
    "ffz"
    "bttv"
    "seventv"
    "twitch"
  ];

  allFeatures = [
    "settings-sharing"
    "cyex-logs"
    "kick"
    "seventv-presence"
    "link-resolver"
    "usercard-lookups"
    "pronouns"
    "client-nonce"
  ];

  badgePresets = {
    full = [ ];
    badgeless = [
      "bluzyrino"
      "moltorino"
      "limerino"
      "badgehq"
      "streamnook"
      "chatterino"
      "homies"
    ];
    twitch-only = [
      "bluzyrino"
      "moltorino"
      "limerino"
      "badgehq"
      "streamnook"
      "chatterino"
      "homies"
      "ffz"
      "bttv"
      "seventv"
    ];
    no-badges = allBadges;
  };

  mkBluzyrinoFor =
    pkgsFor:
    pkgsFor.lib.makeOverridable (
      {
        disableBadges ? badgePresets.badgeless,
        disableFeatures ? [ ],
        extraEnv ? { },
        pnameSuffix ? "",
      }:
      let
        inherit (pkgsFor) lib;
        pname = if pnameSuffix == "" then "bluzyrino" else "bluzyrino-${pnameSuffix}";
        desktopName = if pnameSuffix == "" then "Bluzyrino" else "Bluzyrino (${pnameSuffix})";

        # Pinned by exact SHA-256 of Bluzyrino-3.0.1.AppImage so upstream swaps cannot slip in silently.
        appimageSrc = pkgsFor.fetchurl {
          url = appimageUrl;
          name = "Bluzyrino-${version}-linux-x86_64.AppImage";
          hash = appimageHash;
        };

        appimageContents = pkgsFor.appimageTools.extract {
          pname = "bluzyrino";
          inherit version;
          src = appimageSrc;
        };

        badgeFlags = lib.concatMapStringsSep " " (
          b: "--disable-badge ${lib.escapeShellArg b}"
        ) disableBadges;

        featureFlags = lib.concatMapStringsSep " " (
          f: "--disable-feature ${lib.escapeShellArg f}"
        ) disableFeatures;

        extraEnvArgs = lib.concatLists (
          lib.mapAttrsToList (k: v: [
            "--set"
            k
            (toString v)
          ]) extraEnv
        );
      in
      pkgsFor.stdenv.mkDerivation {
        inherit pname version;
        dontUnpack = true;
        dontStrip = true;

        nativeBuildInputs = [
          pkgsFor.autoPatchelfHook
          pkgsFor.qt6.wrapQtAppsHook
          pkgsFor.python3
        ];

        # Link directly against Nixpkgs' Qt6 (including qtwayland's xdg-shell plugin and
        # qtimageformats for WebP/GIF/AVIF) instead of the AppImage's incomplete linuxdeployqt bundle.
        buildInputs = [
          pkgsFor.qt6.qtbase
          pkgsFor.qt6.qtsvg
          pkgsFor.qt6.qtwayland
          pkgsFor.qt6.qtimageformats
          pkgsFor.libavif
          pkgsFor.libnotify
          pkgsFor.gdk-pixbuf
          pkgsFor.glib
          pkgsFor.openssl
          pkgsFor.libGL
          pkgsFor.libglvnd
          pkgsFor.stdenv.cc.cc.lib
        ];

        # Runtime helpers:
        # - xdg-utils for OAuth browser flows & clicking links
        # - GSettings schemas (gsettings-desktop-schemas + gtk3) so GTK3 theme / QFileDialog never SIGABRT
        # - PulseAudio / PipeWire / ALSA dlopen'd by miniaudio for notification sounds
        qtWrapperArgs = [
          "--prefix"
          "PATH"
          ":"
          "${lib.makeBinPath [ pkgsFor.xdg-utils ]}"
          "--prefix"
          "XDG_DATA_DIRS"
          ":"
          "${pkgsFor.gsettings-desktop-schemas}/share/gsettings-schemas/${pkgsFor.gsettings-desktop-schemas.name}:${pkgsFor.gtk3}/share/gsettings-schemas/${pkgsFor.gtk3.name}"
          "--prefix"
          "LD_LIBRARY_PATH"
          ":"
          "${lib.makeLibraryPath [
            pkgsFor.libpulseaudio
            pkgsFor.pipewire
            pkgsFor.alsa-lib
          ]}"
        ]
        ++ extraEnvArgs;

        installPhase = ''
          runHook preInstall

          install -m 755 -D ${appimageContents}/usr/bin/Bluzyrino $out/bin/bluzyrino
          python3 ${patcherScript} $out/bin/bluzyrino ${badgeFlags} ${featureFlags}

          install -m 444 -D ${appimageContents}/app.bluzyrino.private.png \
            $out/share/icons/hicolor/256x256/apps/app.bluzyrino.private.png
          install -m 444 -D ${appimageContents}/app.bluzyrino.private.png \
            $out/share/icons/hicolor/256x256/apps/bluzyrino.png

          mkdir -p $out/share/applications
          cat > $out/share/applications/app.bluzyrino.private.desktop <<EOF
          [Desktop Entry]
          Type=Application
          Name=${desktopName}
          Comment=Twitch chat client (Bluzyrino ${version}, patched for Linux/NixOS)
          Exec=bluzyrino %U
          Icon=app.bluzyrino.private
          Terminal=false
          Categories=Network;Chat;InstantMessaging;
          StartupWMClass=Bluzyrino
          EOF

          runHook postInstall
        '';

        passthru = {
          inherit
            disableBadges
            disableFeatures
            extraEnv
            badgePresets
            allBadges
            allFeatures
            ;
        };

        meta = with lib; {
          description =
            "Bluzyrino ${version} for Linux/NixOS (native Qt6 + GSettings + OAuth/updater/eval patched"
            + optionalString (disableBadges != [ ]) (
              "; disabled badges: " + concatStringsSep ", " disableBadges
            )
            + optionalString (disableFeatures != [ ]) (
              "; disabled features: " + concatStringsSep ", " disableFeatures
            )
            + ")";
          homepage = "https://bluzyrino.com";
          platforms = [ "x86_64-linux" ];
          mainProgram = "bluzyrino";
        };
      }
    );
  mkSignatureCheckFor =
    pkgsFor:
    let
      inherit (pkgsFor) lib;
      appimageSrc = pkgsFor.fetchurl {
        url = appimageUrl;
        name = "Bluzyrino-${version}-linux-x86_64.AppImage";
        hash = appimageHash;
      };
      appimageContents = pkgsFor.appimageTools.extract {
        pname = "bluzyrino";
        inherit version;
        src = appimageSrc;
      };
      featureFlags = lib.concatMapStringsSep " " (
        f: "--disable-feature ${lib.escapeShellArg f}"
      ) allFeatures;
    in
    pkgsFor.runCommand "bluzyrino-signature-check-${version}"
      {
        nativeBuildInputs = [ pkgsFor.python3 ];
      }
      ''
        python3 ${patcherScript} ${appimageContents}/usr/bin/Bluzyrino \
          --verify-signatures --dry-run --preset no-badges ${featureFlags} | tee "$out"
      '';
in
{
  inherit
    version
    allBadges
    allFeatures
    badgePresets
    mkBluzyrinoFor
    mkSignatureCheckFor
    ;
}
