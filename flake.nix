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
      url = "github:jprupp/warpy/a48276c34a756c407033685fddf6e9e5395f4b8f";
      flake = false;
    };
    # podman-test 0.3.1 is not on Hackage yet: this commit, which
    # stack.yaml pins too, stands in for it (the test suite only)
    # LOCAL: the commit is in the local clone, not pushed; re-pin to GitHub
    podman-test = {
      url = "git+file:///home/jprupp/Source/podman-test?ref=tool&rev=e1047c41d2023daf542b007b739a8754cf3601c1";
      flake = false;
    };
    # for the test suite only
    warpy-server = {
      url = "github:jprupp/warpy-server/b8ecab1ccf80ff9f6f09134130bd103f9ac6928a";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, secp256k1-haskell, warpy, warpy-server, podman-test }:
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
              # its own tests run in its own flake's check
              podman-test = hl.dontCheck (final.callCabal2nix "podman-test" podman-test { });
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
              # Nix runs the tests of the package in its build (doCheck, the
              # default of nixpkgs). The source is only what the build and the
              # tests read, so that a change of the README builds nothing.
              haskoin-core = hl.overrideCabal (old: {
                # the nodes of the tests, as plain processes of the sandbox,
                # whose loopback is its own: a node may take its default port
                preCheck = (old.preCheck or "") + testProgramsExport + ''
                  export HASKOIN_TEST_PRIVATE_LOOPBACK=1
                '';
              }) (final.callCabal2nix "haskoin-core" testSource { });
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
          # and the tests with their data, which they read at run time, from
          # the folder they run in
          testSource = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              (lib.fileset.fromSource coreSource)
              ./test
              ./data
            ];
          };
          hs = pkgs.haskellPackages.extend overlay;

          # The nodes that the tests run: Bitcoin Core and Bitcoin Cash Node,
          # built with what a test needs of a node. Each file is a plain
          # function of nixpkgs, which haskoin-store imports from its pinned
          # copy of this repository, so that both packages run one build.
          bitcoind = pkgs.callPackage ./nix/bitcoind.nix { };
          bitcoin-cash-node = pkgs.callPackage ./nix/bitcoin-cash-node.nix { };

          # The validator of the OpenAPI file of the store, which the tests run
          # once on each file (podman-test's Test.Tool): the script and the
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

          # The programs that the tests run (podman-test's Test.Process and
          # Test.Tool; test/Nodes.hs, test/Haskoin/Store/ApiSpec.hs): one
          # environment variable for each, holding its full path in the
          # store. Set in the check phase and in the development shell; with
          # none of them set, the tests run the same programs in Podman,
          # fetched from this flake.
          testPrograms = {
            HASKOIN_TEST_BITCOIND = "${bitcoind}/bin/bitcoind";
            HASKOIN_TEST_BCHN = "${bitcoin-cash-node}/bin/bitcoind";
            HASKOIN_TEST_OPENAPI_VALIDATOR = "${openapi-validator}/bin/openapi-validator";
          };
          testProgramsExport = lib.concatStrings
            (lib.mapAttrsToList (name: value: "export ${name}=${value}\n") testPrograms);

          # The development shell, for Cabal and `haskell-dev --nix`: GHC
          # with the dependencies of the package and of its tests from the
          # package set above. Cabal's configuration there names no
          # Hackage, so Cabal downloads nothing: its one repository is a
          # folder of the Nix store with the source of each tool of
          # build-tool-depends, which Cabal builds itself.
          cabalTools = [ hs.hspec-discover ];
          cabalRepository = pkgs.runCommand "cabal-repository" { nativeBuildInputs = [ pkgs.cabal-install ]; } ''
            mkdir "$out"
            ${lib.concatMapStrings (tool: ''
              cp ${tool.src} "$out/${tool.pname}-${tool.version}.tar.gz"
            '') cabalTools}
            # Cabal writes the cache of the folder at its first use: here, while it can
            export HOME="$TMPDIR"
            printf 'repository nix-store\n  url: file+noindex://%s\n' "$out" > "$HOME/config"
            cabal --config-file="$HOME/config" list --simple-output > /dev/null
            test -e "$out/noindex.cache"
          '';
          shell = hs.shellFor {
            packages = p: [ p.haskoin-core ];
            nativeBuildInputs = [ pkgs.cabal-install pkgs.hpack ];
            shellHook = testProgramsExport + ''
              export CABAL_CONFIG=${pkgs.writeText "cabal.config" ''
                repository nix-store
                  url: file+noindex://${cabalRepository}
              ''}
            '';
          };
        in {
          packages = {
            haskoin-core = hs.haskoin-core;
            default = hs.haskoin-core;
            inherit bitcoind bitcoin-cash-node openapi-validator;
          };
          # `nix flake check` builds the package, so it runs the tests
          checks.default = hs.haskoin-core;
          devShells.default = shell;
        });
    in {
      packages = lib.mapAttrs (_: s: s.packages) perSystem;
      checks = lib.mapAttrs (_: s: s.checks) perSystem;
      devShells = lib.mapAttrs (_: s: s.devShells) perSystem;
    };
}
