{
  self,
  pkgs,
  nixpkgs,
}:
let
  lib = pkgs.lib;
  stub = {
    options = {
      home.packages = lib.mkOption {
        type = lib.types.listOf lib.types.package;
        default = [ ];
      };
      assertions = lib.mkOption {
        type = lib.types.listOf lib.types.unspecified;
        default = [ ];
      };
      systemd.user.services = lib.mkOption {
        type = lib.types.attrsOf lib.types.unspecified;
        default = { };
      };
      launchd.agents = lib.mkOption {
        type = lib.types.attrsOf lib.types.unspecified;
        default = { };
      };
    };
  };
  hm = lib.evalModules {
    specialArgs = { inherit pkgs; };
    modules = [
      stub
      self.homeManagerModules.default
      { services.dictation-api.enable = true; }
    ];
  };
  unit = hm.config.systemd.user.services.dictation-api;
  mac = lib.evalModules {
    specialArgs.pkgs = import nixpkgs { system = "aarch64-darwin"; };
    modules = [
      stub
      self.homeManagerModules.default
      { services.dictation-api.enable = true; }
    ];
  };
  agent = mac.config.launchd.agents.dictation-api.config;
  nixos = nixpkgs.lib.nixosSystem {
    system = pkgs.stdenv.hostPlatform.system;
    modules = [
      self.nixosModules.default
      {
        services.dictation-api.enable = true;
        system.stateVersion = "26.05";
      }
    ];
  };
  systemUnit = nixos.config.systemd.user.services.dictation-api;

  samplePolicy = {
    security_levels = [
      "online"
      "self_hosted"
      "offline"
    ];
    default_provider_security = "online";
    provider_security = [
      {
        name = "Local Whisper";
        security = "offline";
      }
    ];
    app_security = [
      {
        executable_name = "keepassxc";
        min_security = "offline";
      }
    ];
  };
  hmPolicy = lib.evalModules {
    specialArgs = { inherit pkgs; };
    modules = [
      stub
      self.homeManagerModules.default
      {
        services.dictation-api = {
          enable = true;
          policy = samplePolicy;
        };
      }
    ];
  };
  hmPolicyUnit = hmPolicy.config.systemd.user.services.dictation-api;
  hmPolicyOverride = lib.evalModules {
    specialArgs = { inherit pkgs; };
    modules = [
      stub
      self.homeManagerModules.default
      {
        services.dictation-api = {
          enable = true;
          policy = samplePolicy;
          environment.DICTATION_BROKER_POLICY = "/etc/dictation-api/custom-policy.json";
        };
      }
    ];
  };
  hmPolicyOverrideUnit = hmPolicyOverride.config.systemd.user.services.dictation-api;
  macPolicy = lib.evalModules {
    specialArgs.pkgs = import nixpkgs { system = "aarch64-darwin"; };
    modules = [
      stub
      self.homeManagerModules.default
      {
        services.dictation-api = {
          enable = true;
          policy = samplePolicy;
        };
      }
    ];
  };
  macPolicyAgent = macPolicy.config.launchd.agents.dictation-api.config;
  nixosPolicy = nixpkgs.lib.nixosSystem {
    system = pkgs.stdenv.hostPlatform.system;
    modules = [
      self.nixosModules.default
      {
        services.dictation-api = {
          enable = true;
          policy = samplePolicy;
        };
        system.stateVersion = "26.05";
      }
    ];
  };
  nixosPolicyUnit = nixosPolicy.config.systemd.user.services.dictation-api;
  nixosPolicyOverride = nixpkgs.lib.nixosSystem {
    system = pkgs.stdenv.hostPlatform.system;
    modules = [
      self.nixosModules.default
      {
        services.dictation-api = {
          enable = true;
          policy = samplePolicy;
          environment.DICTATION_BROKER_POLICY = "/etc/dictation-api/custom-policy.json";
        };
        system.stateVersion = "26.05";
      }
    ];
  };
  nixosPolicyOverrideUnit = nixosPolicyOverride.config.systemd.user.services.dictation-api;
in
assert unit.Install.WantedBy == [ "graphical-session.target" ];
assert
  unit.Service.ExecStart
  == "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/dictation-broker run";
assert unit.Service.UMask == "0077";
assert systemUnit.wantedBy == [ "graphical-session.target" ];
assert systemUnit.serviceConfig.ExecStart == unit.Service.ExecStart;
assert
  agent.ProgramArguments == [
    "${self.packages.aarch64-darwin.default}/bin/dictation-broker"
    "run"
  ];
assert agent.RunAtLoad && agent.Umask == 63;
assert agent.ProcessType == "Interactive";
assert !(systemUnit.environment ? DICTATION_BROKER_POLICY);
assert !(agent.EnvironmentVariables ? DICTATION_BROKER_POLICY);
assert nixosPolicyUnit.environment ? DICTATION_BROKER_POLICY;
assert lib.hasSuffix "-dictation-broker-policy.json" nixosPolicyUnit.environment.DICTATION_BROKER_POLICY;
assert
  nixosPolicyOverrideUnit.environment.DICTATION_BROKER_POLICY
  == "/etc/dictation-api/custom-policy.json";
assert builtins.any (
  entry:
  lib.hasPrefix "\"DICTATION_BROKER_POLICY=" entry
  && lib.hasSuffix "-dictation-broker-policy.json\"" entry
) hmPolicyUnit.Service.Environment;
assert builtins.any (
  entry: entry == "\"DICTATION_BROKER_POLICY=/etc/dictation-api/custom-policy.json\""
) hmPolicyOverrideUnit.Service.Environment;
assert macPolicyAgent.EnvironmentVariables ? DICTATION_BROKER_POLICY;
assert
  lib.hasSuffix "-dictation-broker-policy.json"
    macPolicyAgent.EnvironmentVariables.DICTATION_BROKER_POLICY;
pkgs.runCommand "dictation-service-module-check" { } ''
  mkdir -p "$out"
  cat > "$out/home-manager-unit.json" <<'JSON'
  ${builtins.toJSON unit}
  JSON
  cp ${nixosPolicyUnit.environment.DICTATION_BROKER_POLICY} "$out/policy.json"
''
