{
  description = "Email authentication report collector";

  inputs.nixpkgs.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.xz";

  outputs =
    { nixpkgs, ... }:
    let
      systems = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forEachSystem =
        output: nixpkgs.lib.genAttrs systems (system: output nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forEachSystem (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            actionlint
            bun
            cargo-deny
            cargo-machete
            # Installs the toolchain rust-toolchain.toml names.
            rustup
            sqlfluff
            taplo
            typos
            worker-build
            zizmor
          ];
        };
      });

      formatter = forEachSystem (pkgs: pkgs.nixfmt-tree);
    };
}
