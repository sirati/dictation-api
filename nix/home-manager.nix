{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.dictation-api;
  policyFile =
    if cfg.policy != null then
      pkgs.writeText "dictation-broker-policy.json" (builtins.toJSON cfg.policy)
    else
      null;
  serviceEnvironment =
    lib.optionalAttrs (policyFile != null) {
      DICTATION_BROKER_POLICY = "${policyFile}";
    }
    // cfg.environment;
in
{
  options.services.dictation-api = {
    enable = lib.mkEnableOption "the per-user dictation broker";
    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.dictation-broker;
      description = "Dictation broker package.";
    };
    environment = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      description = "Additional broker environment variables.";
    };
    policy = lib.mkOption {
      type = lib.types.nullOr (lib.types.attrsOf lib.types.anything);
      default = null;
      description = ''
        Optional broker security policy serialized to JSON and passed via
        `DICTATION_BROKER_POLICY`. Supports `security_levels`,
        `default_provider_security`, `provider_security`, and `app_security`.
      '';
    };
  };
  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        assertions = [
          {
            assertion = pkgs.stdenv.hostPlatform.isLinux || pkgs.stdenv.hostPlatform.isDarwin;
            message = "services.dictation-api requires Linux or macOS.";
          }
        ];
        home.packages = [ cfg.package ];
      }
      (lib.mkIf pkgs.stdenv.hostPlatform.isLinux {
        systemd.user.services.dictation-api = {
          Unit = {
            Description = "Application dictation broker";
            After = [ "graphical-session.target" ];
            PartOf = [ "graphical-session.target" ];
          };
          Install.WantedBy = [ "graphical-session.target" ];
          Service = {
            ExecStart = "${cfg.package}/bin/dictation-broker run";
            Restart = "on-failure";
            RestartSec = 2;
            UMask = "0077";
            Environment = lib.mapAttrsToList (
              name: value: builtins.toJSON (lib.replaceStrings [ "%" ] [ "%%" ] "${name}=${value}")
            ) serviceEnvironment;
          };
        };
      })
      (lib.mkIf pkgs.stdenv.hostPlatform.isDarwin {
        launchd.agents.dictation-api = {
          enable = true;
          config = {
            ProgramArguments = [
              "${cfg.package}/bin/dictation-broker"
              "run"
            ];
            RunAtLoad = true;
            KeepAlive.SuccessfulExit = false;
            ProcessType = "Interactive";
            EnvironmentVariables = serviceEnvironment;
            Umask = 63;
          };
        };
      })
    ]
  );
}
