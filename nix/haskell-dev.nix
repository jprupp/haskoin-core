# The outputs that `haskell-dev` (https://github.com/jprupp/tools) builds
# in its Nix mode, `builder = "nix"` in haskell-dev.toml. Every package of
# jprupp has the same three, under the same names, so that one script
# serves them all:
#
#   dev-tests      the test suites, compiled and not run, without
#                  optimisation: what `haskell-dev build` and `test` build
#   release-tests  the same at the optimisation of the release, for
#                  `haskell-dev test --release`
#   docs           the Haddock pages of the library, for `haskell-dev docs`
#
# The tests are built here and run outside Nix: most need Podman, the
# network or a node, which the build sandbox has not. Each output is one
# derivation whose inputs are the package's dependencies alone, so that a
# release can put those in the binary cache (scripts/publish-nix-cache).
#
# This file is copied as it is into each repository, so that each flake
# stands alone; a change to it is made in all of them.
#
# Layout of dev-tests and release-tests:
#
#   $out/libexec/NAME/NAME   each test suite, and each program of `programs`,
#                            as Cabal's dist/build has them, so that a test
#                            that finds a program beside its suite finds it
#   $out/bin/SUITE           a link to each test suite
#
# Layout of docs:
#
#   $out/share/doc/html/PACKAGE/  the pages, as Cabal's dist/doc has them
#                            (Nix moves a $out/doc there in any case)
#   $out/haddock.log         what Haddock printed, which haskell-dev checks
#   $out/ghc-pkg-fields.txt  the name and exposed modules of every package
#                            the library was built against
{ lib, haskell }:

let
  hl = haskell.lib.compose;

  # Without optimisation, whatever flags the package of the release has:
  # GHC takes the last -O that it is given.
  unoptimised = old: {
    configureFlags = (old.configureFlags or [ ]) ++ [ "--disable-optimization" "--ghc-option=-O0" ];
    # one kind of object only, and no sections to drop at the link: both
    # cost compile time that a test run never gets back
    enableSharedLibraries = false;
    enableDeadCodeElimination = false;
    dontStrip = true;
  };

  # The name of an output, after the package's, so that a log of Nix says
  # which output it builds
  named = output: drv: drv.overrideAttrs (old: { pname = "${old.pname}-${output}"; });
in

{
  # the package as released, from the package set of the release, whose
  # dependencies are the ones the outputs are built against
  package,
  # the source of the package with its tests
  source,
  # the test suites to keep
  suites ? [ "spec" ],
  # the programs of the package to keep beside the suites
  programs ? [ ],
  # drop the upper bounds of the test suites' dependencies
  jailbreak ? false,
}:

let
  names = lib.escapeShellArgs (suites ++ programs);

  # The package with its test suites compiled. Nix runs no test, builds no
  # documentation and no profiling library, and keeps only the programs, which
  # refer to C libraries and not to GHC.
  tests =
    output: extra:
    named output (hl.overrideCabal (
      old:
      {
        src = source;
        doCheck = true;
        checkPhase = ":";
        jailbreak = (old.jailbreak or false) || jailbreak;
        doHaddock = false;
        doBenchmark = false;
        enableLibraryProfiling = false;
        installPhase = ''
          runHook preInstall
          for name in ${names}; do
            install -D "dist/build/$name/$name" "$out/libexec/$name/$name"
          done
          mkdir -p "$out/bin"
          for suite in ${lib.escapeShellArgs suites}; do
            ln -s "../libexec/$suite/$suite" "$out/bin/$suite"
          done
          runHook postInstall
        '';
      }
      // extra old
    ) package);

  # The library compiled at -O0, then Haddock. Haddock alone type-checks
  # the modules of a library, but not those of an internal library that
  # imports the main one (haskoin-store's integration): that needs the
  # library built. What Haddock prints is kept, for the check of
  # haskell-dev, and a warning fails nothing here.
  docs =
    (named "docs" (hl.overrideCabal (
      old:
      unoptimised old
      // {
        # Haddock loads the modules of the library through GHC's dynamic
        # interfaces (.dyn_hi), which only a shared build writes
        enableSharedLibraries = true;
        doCheck = false;
        doBenchmark = false;
        doHaddock = true;
        doHoogle = false;
        enableSeparateDocOutput = false;
        enableLibraryProfiling = false;
        installPhase = ''
          runHook preInstall
          mkdir -p "$out/share"
          cp -r dist/doc "$out/share/doc"
          cp haddock.log "$out/haddock.log"
          ghc-pkg --global --package-db="$packageConfDir" field '*' name,exposed-modules \
            > "$out/ghc-pkg-fields.txt"
          runHook postInstall
        '';
      }
    ) package)).overrideAttrs
      {
        haddockPhase = ''
          runHook preHaddock
          ./Setup haddock --html --hyperlink-source \
            --haddock-option=-j"$NIX_BUILD_CORES" --haddock-option=--no-tmp-comp-dir \
            2>&1 | tee haddock.log
          code=''${PIPESTATUS[0]}
          [ "$code" = 0 ] || exit "$code"
          runHook postHaddock
        '';
      };
in
{
  dev-tests = tests "dev-tests" unoptimised;
  release-tests = tests "release-tests" (_: { });
  inherit docs;
}
