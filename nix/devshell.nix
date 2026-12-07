{ pkgs, rustPkg }:
pkgs.mkShell {
  packages = with pkgs; [
    cargo-audit
    cargo-auditable
    cargo-crev
    cargo-cyclonedx
    cargo-deny
    cargo-expand
    cargo-nextest
    cargo-outdated
    cargo-sonar
    llvmPackages.bintools
    marksman
    rustPkg
    taplo
  ];
  RUSTFLAGS = "-C link-arg=-fuse-ld=lld";
}
