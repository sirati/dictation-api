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
    enable = lib.mkEnableOption "the dictation broker in each graphical user session";
    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.dictation-broker;
    };
    environment = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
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
  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];
    services.dbus.enable = true;
    systemd.user.services.dictation-api = {
      description = "Application dictation broker";
      after = [ "graphical-session.target" ];
      partOf = [ "graphical-session.target" ];
      wantedBy = [ "graphical-session.target" ];
      environment = serviceEnvironment;
      serviceConfig = {
        ExecStart = "${cfg.package}/bin/dictation-broker run";
        Restart = "on-failure";
        RestartSec = 2;
        UMask = "0077";
      };
    };
  };
}
