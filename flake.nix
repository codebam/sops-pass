{
  description = "A pass-like wrapper using SOPS";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
      nixpkgsFor = forAllSystems (system: import nixpkgs { inherit system; });
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgsFor.${system};
          python = pkgs.python3.withPackages (ps: [ ps.pyyaml ps.pyotp ]);
        in
        {
          default = pkgs.stdenvNoCC.mkDerivation {
            pname = "sops-pass";
            version = "0.1.0";
            src = ./pass.py;
            dontUnpack = true;
            nativeBuildInputs = [ pkgs.makeWrapper ];
            installPhase = ''
              mkdir -p $out/bin
              printf '#!%s/bin/python3\n' "${python}" > $out/bin/pass
              cat "$src" >> $out/bin/pass
              chmod +x $out/bin/pass
              wrapProgram $out/bin/pass \
                --prefix PATH : "${pkgs.lib.makeBinPath [ pkgs.sops pkgs.age ]}"
            '';
          };
        });

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgsFor.${system};
        in
        {
          default = pkgs.mkShell {
            packages = [
              (pkgs.python3.withPackages (ps: [ ps.pyyaml ps.pyotp ]))
              pkgs.sops
              pkgs.age
            ];
          };
        });
    };
}
