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
      url = "github:jprupp/murmur3/3efcd8219160793aa229c207e7e624809df1a8da";
      flake = false;
    };
    secp256k1-haskell = {
      url = "github:jprupp/secp256k1-haskell/1a9ccad67f91fb8dd04171ad297a79c71558ad36";
      flake = false;
    };
    warpy = {
      url = "github:jprupp/warpy/f689ee577f699272eba37474fb4be48b81acc625";
      flake = false;
    };
    # the serializer, from its master until its release
    bytewise = {
      url = "github:jprupp/bytewise/cd07ecdc6c05714a00aa9627bf8fa719561c0c48";
      flake = false;
    };
    # the test suite only
    testbed = {
      url = "github:jprupp/testbed/90997e00be94abf22e39493ec875cdff1e096160";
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
