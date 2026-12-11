{
  description = "haskoin-core built with Nix, for its tests and documentation";

  # The binary cache of the project, named in every flake of jprupp's
  # Haskell packages. Nix takes these settings only from a user that the
  # machine trusts and who accepts them, or from nix.conf (README,
  # "Development"). haskoin-core's own libraries are not in it yet: those
  # of the overlay below are compiled the first time.
  nixConfig = {
    extra-substituters = [ "https://packages.haskoin.com/nix" ];
    extra-trusted-public-keys = [ "packages.haskoin.com-1:CAHD+6SfMfX9ecXXerqQDPUqBn/xLzjcTqecq9eI/eg=" ];
  };

  inputs = {
    # the nixpkgs of haskoin-store's flake, so that both share their builds
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    # The owner's libraries at the commits that stack.yaml pins.
    secp256k1-haskell = {
      url = "github:jprupp/secp256k1-haskell/4a8910257e40e1b371964a7c82ce0c4e7bfe8da4";
      flake = false;
    };
    warpy = {
      url = "git+file:///home/jprupp/Source/warpy?ref=block-streaming&rev=a48276c34a756c407033685fddf6e9e5395f4b8f";
      flake = false;
    };
    # for the test suite only
    warpy-server = {
      url = "git+file:///home/jprupp/Source/warpy-server?ref=block-streaming&rev=607698728c740031659bf6f4fdf63697986c0973";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, secp256k1-haskell, warpy, warpy-server }:
    let
      inherit (nixpkgs) lib;
      # x86_64-linux is the one built and tested; aarch64-linux evaluates
      systems = [ "x86_64-linux" "aarch64-linux" ];
      perSystem = lib.genAttrs systems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          hl = pkgs.haskell.lib.compose;
          # The versions that stack.yaml names and nixpkgs lacks or has
          # older, as haskoin-store's flake has them: from Hackage by the
          # hash of the release archive, since the copy of Hackage's index
          # in nixpkgs 26.11 is older than some of them.
          overlay = final: prev:
            let
              hackage = pkg: ver: sha256: final.callHackageDirect { inherit pkg ver sha256; } { };
              # a revision of Hackage: the hash of the revised .cabal
              revised = revision: cabal: hl.overrideCabal { inherit revision; editedCabalFile = cabal; };
              # cabal2nix takes the C library libsecp256k1 for the old
              # Haskell binding of that name: name the C library
              c = { secp256k1 = pkgs.secp256k1; };
            in {
              secp256k1-haskell = final.callCabal2nix "secp256k1-haskell" secp256k1-haskell c;
              warpy = final.callCabal2nix "warpy" warpy { };
              warpy-server = final.callCabal2nix "warpy-server" warpy-server { };
              podman-test = revised "1" "0075c74eb912f2a2b93a8bd7271f0cab39d2381108f1b8582e20acc7e9f343b0"
                (hackage "podman-test" "0.1.0" "sha256-UNzVNvu2ZKYcMIIPhlsnADZHV4PdLmAkl3uxRxJJqg0=");
              time-manager = hackage "time-manager" "0.4.2"
                "sha256-tbSqIQWrhEh6rYaKqyRugRNpaBlDkE5xq1/QRLEfIo8=";
              # three tests of warp call curl, which its build lacks
              warp = hl.dontCheck (hackage "warp" "3.4.17"
                "sha256-J6uZtwoJ25G9aJ6IRKu1+Z/m5+4EoI/ZMEtLOScwaCs=");
              # rebuilt because network is: three tests of TLS 1.3 session
              # resumption failed in one of two runs, randomised
              tls = hl.dontCheck prev.tls;
              fast-logger = hackage "fast-logger" "3.2.9"
                "sha256-hLjBona2BHNQnUZfp/+QZvB5EwCw3HyAXtV9FcYRsZ0=";
              network-run = revised "2" "7ab437ee06b989bd8f1db52d8f8d0364001c26d6cfee047c9ac42664964b64ff"
                (hackage "network-run" "0.6.0" "sha256-1XUy8niuPIdjgoEyx7r9ruAE0EKK9GfjSVygLwUsOP8=");
              http2 = hackage "http2" "5.4.9"
                "sha256-mwfT7tLhlLccNe3MRKn/6sJ2MmGogf+7GpT1ntFGAZg=";
              http-semantics = hackage "http-semantics" "0.4.2"
                "sha256-S/14+gi+H4KTZEAKrx8TJgZgZHgsnFvDbYLG97J1xXs=";
              network = hackage "network" "3.2.12.0"
                "sha256-OLWecRLDgqq9CmlS8XVnNtx/7bU0XWKIVRG8hJFunyQ=";
              # Tests off: they run outside Nix (haskell-dev). The source
              # is only what the build reads, so that a change of the
              # README or the scripts builds nothing.
              haskoin-core = hl.dontCheck (final.callCabal2nix "haskoin-core" coreSource { });
            };
          coreSource = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./haskoin-core.cabal
              ./LICENSE
              ./src
              ./cbits
            ];
          };
          # and the Haskell modules of the tests; their data is read at run
          # time, from the checkout
          testSource = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              (lib.fileset.fromSource coreSource)
              (lib.fileset.fileFilter (file: file.hasExt "hs") ./test)
            ];
          };
          hs = pkgs.haskellPackages.extend overlay;

          # The outputs of haskell-dev's Nix mode (nix/haskell-dev.nix).
          # nixpkgs 26.11 has hspec and QuickCheck below the bounds of
          # package.yaml, which name the versions of Stack's snapshot:
          # jailbreak drops the upper bounds of the tests.
          dev = import ./nix/haskell-dev.nix { inherit lib; inherit (pkgs) haskell; } {
            package = hs.haskoin-core;
            source = testSource;
            jailbreak = true;
          };
        in {
          packages = {
            haskoin-core = hs.haskoin-core;
            default = hs.haskoin-core;
            inherit (dev) dev-tests release-tests docs;
          };
        });
    in {
      packages = lib.mapAttrs (_: s: s.packages) perSystem;
    };
}
