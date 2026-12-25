{
  description = "Dictation broker, Rust SDK, and generated language bindings";
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nixpkgs-darwin-intel.url = "github:NixOS/nixpkgs/nixpkgs-26.05-darwin";
    unit2nix = {
      url = "github:brittonr/unit2nix/bf5ab90a9e596247e42c4ef32aefc94b80ff095e";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };
  outputs =
    {
      self,
      nixpkgs,
      nixpkgs-darwin-intel,
      unit2nix,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      each = nixpkgs.lib.genAttrs systems;
      pkgsFor =
        system:
        import (if system == "x86_64-darwin" then nixpkgs-darwin-intel else nixpkgs) { inherit system; };
      workspaceFor =
        system:
        let
          pkgs = pkgsFor system;
        in
        pkgs.callPackage ./nix/workspace.nix {
          inherit unit2nix;
          src = ./.;
        };
    in
    {
      overlays.default = final: prev: {
        dictation-broker = self.packages.${prev.stdenv.hostPlatform.system}.default;
      };
      homeManagerModules.default =
        { pkgs, lib, ... }:
        {
          imports = [ ./nix/home-manager.nix ];
          services.dictation-api.package =
            lib.mkDefault
              self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        };
      nixosModules.default =
        { pkgs, lib, ... }:
        {
          imports = [ ./nix/nixos.nix ];
          services.dictation-api.package =
            lib.mkDefault
              self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        };
      packages = each (
        system:
        let
          pkgs = pkgsFor system;
          ws = workspaceFor system;
          broker = pkgs.callPackage ./nix/broker.nix {
            dictation-workspace = ws;
          };
          node-addon = pkgs.callPackage ./nix/node.nix {
            dictation-workspace = ws;
          };
        in
        {
          inherit node-addon;
          dictation-broker = broker;
          default = broker;
        }
        // pkgs.lib.optionalAttrs (ws != null) {
          all = ws.allWorkspaceMembers;
        }
      );
      legacyPackages = each (
        system:
        let
          ws = workspaceFor system;
        in
        nixpkgs.lib.optionalAttrs (ws != null) {
          inherit (ws) workspaceMembers test clippy;
        }
      );
      devShells = each (
        system:
        let
          pkgs = pkgsFor system;
        in
        {
          default = pkgs.mkShell {
            packages =
              (with pkgs; [
                cargo
                rustc
                rustfmt
                clippy
                rust-analyzer
                pkg-config
                gcc
                python3
                maturin
                rust-cbindgen
                nodejs_26
                typescript
                nixfmt
                ripgrep
                jq
                uv
                just
                cargo-xwin
                clang
                lld
                llvmPackages.llvm
                rustup
                nix-prefetch-git
              ])
              ++ [ unit2nix.packages.${system}.default ];
            buildInputs = pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.dbus ];
          };
        }
        // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          linux-test = pkgs.mkShell {
            inputsFrom = [ self.devShells.${system}.default ];
            packages = [
              (pkgs.python3.withPackages (ps: [ ps.pygobject3 ]))
              pkgs.sway
              pkgs.wayvnc
              pkgs.dbus
            ];
            buildInputs = [
              pkgs.gtk4
              pkgs.gobject-introspection
              pkgs.at-spi2-core
            ];
            DICTATION_TEST_ATSPI = "${pkgs.at-spi2-core}";
          };
        }
      );
      checks = each (
        system:
        let
          pkgs = pkgsFor system;
          ws = workspaceFor system;
        in
        pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (
          {
            service-modules = import ./nix/module-check.nix { inherit self pkgs nixpkgs; };
          }
          // pkgs.lib.optionalAttrs (ws != null) {
            broker-tests = ws.test.check."dictation-broker";
            clippy = ws.clippy.allWorkspaceMembers;
          }
        )
      );
      formatter = each (system: (pkgsFor system).nixfmt);
    };
}
