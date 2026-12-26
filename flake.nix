{
  description = "haskoin-core built with Nix, for its tests and documentation";

  # The binary cache of the project (README, "Development"). Nix reads it
  # only from the flake itself. haskoin-core's own libraries are not in it
  # yet: those of the overlay below are compiled the first time.
  nixConfig = {
    extra-substituters = [ "https://packages.haskoin.com/nix" ];
    extra-trusted-public-keys = [ "packages.haskoin.com-1:CAHD+6SfMfX9ecXXerqQDPUqBn/xLzjcTqecq9eI/eg=" ];
  };

  inputs = {
    # the nixpkgs of haskoin-store's flake, so that both share their builds
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    # lib.haskellFlake, which makes the outputs
    tools.url = "github:jprupp/tools";
    # TEMPORARY: the owner's libraries at their master commits (see stack.yaml).
    murmur3 = {
      url = "github:jprupp/murmur3/3d74585a828e3591ceac3085e7be143c2b9950c7";
      flake = false;
    };
    secp256k1-haskell = {
      url = "github:jprupp/secp256k1-haskell/da72bd2700a07d8a3e2f3bf43ca09d993c97059f";
      flake = false;
    };
    warpy = {
      url = "github:jprupp/warpy/40e9c7b329ac0dc53554bead99d2dfa6b09ffff8";
      flake = false;
    };
    # the serializer, from its master until its release
    bytewise = {
      url = "github:jprupp/bytewise/e518fdffb3053295a377c18b9ac3fce8ae4ff25d";
      flake = false;
    };
    # the test suite only
    testbed = {
      url = "github:jprupp/testbed/72d4463689d405a73a798aadb05620a32197803d";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, tools, murmur3, secp256k1-haskell, warpy, bytewise, testbed }: tools.lib.haskellFlake {
    inherit nixpkgs;
    name = "haskoin-core";
    root = ./.;
    library = [ ./src ./cbits ];
    # and the data of the tests, which they read at run time, from the
    # folder they run in
    tests = [ ./test ./data ];
    perSystem = pkgs:
      let
        # The nodes that the tests run: Bitcoin Core and Bitcoin Cash Node,
        # built with what a test needs of a node. Each file is a plain
        # function of nixpkgs, which haskoin-store imports from its pinned
        # copy of this repository, so that both packages run one build.
        bitcoind = pkgs.callPackage ./nix/bitcoind.nix { };
        bitcoin-cash-node = pkgs.callPackage ./nix/bitcoin-cash-node.nix { };
      in {
        # Our own libraries, which nixpkgs lacks; no Hackage overrides.
        overlay = final: prev: {
          # nixpkgs has 1.5.0; needs >= 3.3.0. cabal2nix takes the C library
          # libsecp256k1 for the old Haskell binding of that name: name it.
          secp256k1-haskell = final.callCabal2nix "secp256k1-haskell" secp256k1-haskell { secp256k1 = pkgs.secp256k1; };
          warpy = final.callCabal2nix "warpy" warpy { };
          murmur3 = final.callCabal2nix "murmur3" murmur3 { };
          bytewise = final.callCabal2nix "bytewise" bytewise { };
          testbed = final.callCabal2nix "testbed" testbed { };
        };
        cabalTools = hs: [ hs.hspec-discover ];
        # The programs that the tests run (testbed's Testbed.Process;
        # test/Nodes.hs), each by its full path in the store. With none of
        # them set, the tests run the same programs in Podman, fetched from
        # this flake.
        testEnv = {
          HASKOIN_TEST_BITCOIND = "${bitcoind}/bin/bitcoind";
          HASKOIN_TEST_BCHN = "${bitcoin-cash-node}/bin/bitcoind";
        };
        # The nodes as plain processes of the build sandbox, whose loopback
        # is its own: a node may take its default port
        checkEnv.HASKOIN_TEST_PRIVATE_LOOPBACK = "1";
        packages = { inherit bitcoind bitcoin-cash-node; };
      };
  };
}
