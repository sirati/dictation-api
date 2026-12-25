{
  pkgs,
  lib ? pkgs.lib,
  stdenv ? pkgs.stdenv,
  unit2nix,
  src,
  resolvedJson ? null,
  rustToolchain ? null,
  extraEnv ? { },
  extraCrateOverrides ? { },
}:
let
  targetTriple = stdenv.hostPlatform.rust.rustcTarget;
  defaultPlans = {
    "x86_64-unknown-linux-gnu" = ../build-plan.json;
    "aarch64-apple-darwin" = ../build-plan-aarch64-apple-darwin.json;
  };
  planPath = if resolvedJson != null then resolvedJson else defaultPlans.${targetTriple} or null;

  workspaceSrc = lib.cleanSourceWith {
    inherit src;
    filter =
      path: type:
      let
        base = baseNameOf path;
      in
      !(builtins.elem base [
        "target"
        ".git"
        "result"
        "node_modules"
      ])
      && lib.cleanSourceFilter path type;
  };

  isCross = stdenv.hostPlatform != stdenv.buildPlatform;
  buildPkgs = pkgs.buildPackages;
  targetPkgs =
    if isCross then
      pkgs
      // {
        inherit stdenv;
        buildPackages = buildPkgs;
      }
    else
      pkgs;

  buildFromUnitGraph = import "${unit2nix}/lib/build-from-unit-graph.nix";

  mkBuildRustCrate =
    p:
    let
      isTargetCross = p.stdenv.hostPlatform != p.stdenv.buildPlatform;
      overrideArgs = {
        stdenv = p.stdenv;
      }
      // lib.optionalAttrs (rustToolchain != null) {
        rustc = rustToolchain;
        cargo = rustToolchain;
      }
      // lib.optionalAttrs (isTargetCross && p.stdenv.hostPlatform.isDarwin) {
        # On Linux-to-Darwin cross builds, pkgs.libiconv is Linux glibc; the
        # Apple SDK in stdenv.cc already supplies libiconv.
        libiconv = null;
      };
    in
    if isTargetCross then
      lib.makeOverridable (
        args:
        let
          b = p.buildRustCrate.override (overrideArgs // args);
        in
        crate:
        b (
          crate
          // extraEnv
          // {
            dontStrip = true;
            dontPatchShebangs = true;
          }
        )
      ) { }
    else
      p.buildRustCrate.override overrideArgs;

  defaultExtraCrateOverrides = {
    dictation-broker = _attrs: {
      # Expose CARGO_BIN_EXE_dictation-broker for integration tests built with
      # buildTests = true; buildRustCrate installs bin/dictation-broker into $out.
      # Passed as a derivation env attribute because bash export rejects hyphens.
      "CARGO_BIN_EXE_dictation-broker" = "${placeholder "out"}/bin/dictation-broker";
    };
    pyo3-build-config = _attrs: {
      nativeBuildInputs = [ buildPkgs.python3 ];
      PYO3_USE_ABI3_FORWARD_COMPATIBILITY = "1";
    };
    pyo3-ffi =
      _attrs:
      lib.optionalAttrs (!isCross) {
        nativeBuildInputs = [ buildPkgs.python3 ];
        PYO3_USE_ABI3_FORWARD_COMPATIBILITY = "1";
      };
    dictation-api-python =
      _attrs:
      lib.optionalAttrs (!isCross) {
        nativeBuildInputs = [ buildPkgs.python3 ];
        PYO3_USE_ABI3_FORWARD_COMPATIBILITY = "1";
      };
  };

  ws = buildFromUnitGraph {
    pkgs = targetPkgs;
    src = workspaceSrc;
    resolvedJson = planPath;
    buildRustCrateForPkgs = mkBuildRustCrate;
    extraCrateOverrides = defaultExtraCrateOverrides // extraCrateOverrides;
    inherit rustToolchain;
    # Cargo uses aarch64-apple-darwin while nixpkgs sets arm64-apple-darwin
    # in hostPlatform.config; targetTriple selection above validates the plan.
    skipTargetCheck = true;
  };

  wrappedTestCheck =
    ws.test.check
    // lib.optionalAttrs (ws.test.check ? "dictation-broker" && stdenv.hostPlatform.isLinux) {
      "dictation-broker" = ws.test.check."dictation-broker".overrideAttrs (old: {
        nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ pkgs.dbus ];
      });
    };
in
if planPath == null then
  null
else
  ws
  // {
    test = ws.test // {
      check = wrappedTestCheck;
    };
  }
