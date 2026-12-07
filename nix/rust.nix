{ pkgs }:
let
  version = "1.100.1";
in
pkgs.rust-bin.stable.${version}.minimal.override {
  extensions = [
    "clippy"
    "rust-analyzer"
    "rust-src"
    "rustfmt"
  ];
}
