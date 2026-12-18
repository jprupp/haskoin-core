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
    # The owner's libraries at the release tags that stack.yaml names (not in
    # nixpkgs' Haskell set).
    secp256k1-haskell = {
      url = "github:jprupp/secp256k1-haskell/v3.2.0";
      flake = false;
    };
    warpy = {
      url = "github:jprupp/warpy/v0.1.0";
      flake = false;
    };
    # the test suite only
    testbed = {
      url = "github:jprupp/testbed/v0.3.1";
      flake = false;
    };
    # for the test suite only
    warpy-server = {
      url = "github:jprupp/warpy-server/v0.1.0";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, tools, secp256k1-haskell, warpy, warpy-server, testbed }: tools.lib.haskellFlake {
    inherit nixpkgs;
    name = "haskoin-core";
    root = ./.;
    library = [ ./src ./cbits ];
    # and the data of the tests, which they read at run time, from the
    # folder they run in
    tests = [ ./test ./data ];
    perSystem = pkgs:
      let
        inherit (pkgs) lib;
        # The nodes that the tests run: Bitcoin Core and Bitcoin Cash Node,
        # built with what a test needs of a node. Each file is a plain
        # function of nixpkgs, which haskoin-store imports from its pinned
        # copy of this repository, so that both packages run one build.
        bitcoind = pkgs.callPackage ./nix/bitcoind.nix { };
        bitcoin-cash-node = pkgs.callPackage ./nix/bitcoin-cash-node.nix { };

        # The validator of the OpenAPI file of the store, which the tests run
        # once on each file (testbed's Testbed.Tool): the script and the
        # schemas that it reads, at the paths it expects of one another,
        # run by a Python with the three packages it imports. Everything of
        # it but this wrapper is in the binary cache of nixpkgs.
        openapiSource = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./scripts/validate-openapi.py
            ./test/data/oas-3.1-dialect-base.json
            ./test/data/oas-3.1-meta-base.json
            ./test/data/oas-3.1-schema-base.json
            ./test/data/oas-3.1-schema.json
          ];
        };
        openapi-validator =
          let python = pkgs.python3.withPackages (ps: [ ps.jsonschema ps.referencing ps.pyyaml ]);
          in pkgs.runCommand "openapi-validator" { } ''
            mkdir -p "$out/bin" "$out/share/openapi"
            cp -r ${openapiSource}/scripts ${openapiSource}/test "$out/share/openapi"
            cat > "$out/bin/openapi-validator" <<EOF
            #!${pkgs.runtimeShell}
            exec ${python}/bin/python3 -I "$out/share/openapi/scripts/validate-openapi.py" "\$@"
            EOF
            chmod +x "$out/bin/openapi-validator"
          '';
      in {
        # Our own libraries, which nixpkgs lacks; no Hackage overrides.
        overlay = final: prev: {
          # nixpkgs has 1.5.0; needs >= 3.2.0. cabal2nix takes the C library
          # libsecp256k1 for the old Haskell binding of that name: name it.
          secp256k1-haskell = final.callCabal2nix "secp256k1-haskell" secp256k1-haskell { secp256k1 = pkgs.secp256k1; };
          warpy = final.callCabal2nix "warpy" warpy { };
          # the test suite only
          warpy-server = final.callCabal2nix "warpy-server" warpy-server { };
          testbed = final.callCabal2nix "testbed" testbed { };
        };
        cabalTools = hs: [ hs.hspec-discover ];
        # The programs that the tests run (testbed's Testbed.Process and
        # Testbed.Tool; test/Nodes.hs, test/Haskoin/Store/ApiSpec.hs), each
        # by its full path in the store. With none of them set, the tests
        # run the same programs in Podman, fetched from this flake.
        testEnv = {
          HASKOIN_TEST_BITCOIND = "${bitcoind}/bin/bitcoind";
          HASKOIN_TEST_BCHN = "${bitcoin-cash-node}/bin/bitcoind";
          HASKOIN_TEST_OPENAPI_VALIDATOR = "${openapi-validator}/bin/openapi-validator";
        };
        # The nodes as plain processes of the build sandbox, whose loopback
        # is its own: a node may take its default port
        checkEnv.HASKOIN_TEST_PRIVATE_LOOPBACK = "1";
        packages = { inherit bitcoind bitcoin-cash-node openapi-validator; };
      };
  };
}
