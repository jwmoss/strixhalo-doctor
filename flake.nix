{
  description = "Local diagnostics for AMD Strix Halo";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs = { nixpkgs, ... }: {
    packages.x86_64-linux.default = nixpkgs.legacyPackages.x86_64-linux.buildGoModule {
      pname = "strixhalo-doctor";
      version = "0.1.0";
      src = ./.;
      vendorHash = "sha256-DCp9LMbw8It+HtwVdcUkEV/zQGEzPjOaqSAUMRhKvEg=";
      subPackages = [ "cmd/strixhalo-doctor" ];
      env.CGO_ENABLED = "0";
      ldflags = [ "-s" "-w" ];

      doInstallCheck = true;
      installCheckPhase = ''
        $out/bin/strixhalo-doctor self-test
      '';
      meta.mainProgram = "strixhalo-doctor";
    };
  };
}
