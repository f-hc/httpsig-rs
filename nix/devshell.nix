{ pkgs, rustPkg }:
let
  useLld = pkgs.stdenv.hostPlatform.system == "x86_64-linux";
in
pkgs.mkShell (
  {
    packages =
      with pkgs;
      [
        bash-language-server
        cargo-audit
        cargo-auditable
        cargo-crev
        cargo-cyclonedx
        cargo-deny
        cargo-expand
        cargo-nextest
        cargo-outdated
        cargo-sonar
        marksman
        rustPkg
        taplo
      ]
      ++ pkgs.lib.optional useLld llvmPackages.bintools;
  }
  // pkgs.lib.optionalAttrs useLld {
    RUSTFLAGS = "-C link-arg=-fuse-ld=lld";
  }
)
