{
  lib,
  rustPlatform,
  stdenv,
  dbus ? null,
  dictation-workspace ? null,
}:
let
  meta.mainProgram = "dictation-broker";
in
if dictation-workspace != null then
  let
    built = dictation-workspace.workspaceMembers."dictation-broker".build;
  in
  stdenv.mkDerivation {
    pname = "dictation-broker";
    version = "0.1.0";
    inherit meta;
    dontUnpack = true;
    dontConfigure = true;
    dontBuild = true;
    installPhase = ''
      runHook preInstall
      install -Dm755 "${built}/bin/dictation-broker" "$out/bin/dictation-broker"
      runHook postInstall
    '';
    passthru = {
      workspace = dictation-workspace;
      tests = {
        broker = dictation-workspace.test.check."dictation-broker";
      };
    };
  }
else
  rustPlatform.buildRustPackage {
    pname = "dictation-broker";
    version = "0.1.0";
    src = lib.cleanSource ../.;
    cargoLock.lockFile = ../Cargo.lock;
    nativeCheckInputs = lib.optionals (stdenv.hostPlatform.isLinux && dbus != null) [ dbus ];
    cargoBuildFlags = [
      "-p"
      "dictation-broker"
    ];
    cargoTestFlags = [
      "-p"
      "dictation-broker"
      "-p"
      "dictation-api"
      "-p"
      "dictation-protocol"
    ];
    inherit meta;
  }
