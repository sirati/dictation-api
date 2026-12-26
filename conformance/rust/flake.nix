{
  description = "Independent black-box Rust conformance suite for Desktop Dictation Protocol (DDP) 0.1";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    unit2nix = {
      url = "github:brittonr/unit2nix/bf5ab90a9e596247e42c4ef32aefc94b80ff095e";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    { nixpkgs, unit2nix, ... }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      ws = unit2nix.lib.${system}.buildFromUnitGraph {
        inherit pkgs;
        src = ./.;
        resolvedJson = ./build-plan.json;
      };
    in
    {
      packages.${system}.default = ws.workspaceMembers."ddp-conformance".build;
      legacyPackages.${system} = {
        inherit (ws) workspaceMembers test clippy;
      };
    };
}
