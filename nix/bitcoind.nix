# Bitcoin Core: nixpkgs' package, built from source with only what the tests
# of haskoin-core and haskoin-store need of a node compiled in: bitcoind with
# its RPC server and ZeroMQ, and bitcoin-cli, which the store's pods call in
# their health checks. The options are those of CMakeLists.txt at 32.1.
#
# Another version than nixpkgs' comes from the source archive of
# bitcoincore.org, pinned by its SHA-256 as SHA256SUMS of that release gives
# it; nixpkgs' own check of SHA256SUMS against the builders' signatures names
# its one release, so it is dropped for another.
#
# The wallet stays: the tests call wallet RPCs of the node. At 32.1 it needs
# SQLite alone (no Berkeley DB), which nixpkgs adds.
#
# A plain function of nixpkgs for `callPackage`: haskoin-core's flake
# exposes it as `packages.<system>.bitcoind`, and haskoin-store imports this
# file from its pinned copy of haskoin-core. The same nixpkgs gives the same
# path in the store either way.
{ lib, fetchurl, bitcoind }:

let
  version = "32.1";
  sha256 = "a5f2f61e32cf7f790641c9ec306a3c88ca7b5a556946956b1f35ffd7e27813f9";
  base = bitcoind.override { enableTracing = false; };
  pinned = if version == base.version then base else base.overrideAttrs {
    inherit version;
    src = fetchurl {
      url = "https://bitcoincore.org/bin/bitcoin-core-${version}/bitcoin-${version}.tar.gz";
      inherit sha256;
    };
    preUnpack = "";
  };
in pinned.overrideAttrs (old: {
  # capnproto serves the multiprocess build only, turned off below
  buildInputs = builtins.filter (p: (p.pname or "") != "capnproto") old.buildInputs;
  # nixpkgs runs the unit tests, which need the test binaries
  doCheck = false;
  cmakeFlags = old.cmakeFlags ++ map (f: lib.cmakeBool f false) ([
    "BUILD_TESTS" "BUILD_BENCH" "BUILD_FUZZ_BINARY" "BUILD_GUI" "BUILD_GUI_TESTS"
    # the tools: transactions, util, the wallet's, the kernel's, and the
    # `bitcoin` wrapper that starts the others (no test calls any of them)
    "BUILD_TX" "BUILD_UTIL" "BUILD_WALLET_TOOL" "BUILD_UTIL_CHAINSTATE" "BUILD_BITCOIN_BIN"
    # the multiprocess executables (bitcoin-node) and their IPC
    "ENABLE_IPC"
    # signing through an outside program, a wallet feature
    "ENABLE_EXTERNAL_SIGNER"
    # tracepoints (USDT) for eBPF
    "WITH_USDT"
    # the map of addresses to networks, used only with -asmap
    "WITH_EMBEDDED_ASMAP"
    "WITH_CCACHE"
  ]) ++ [
    # the tests read the node's ZeroMQ messages
    (lib.cmakeBool "WITH_ZMQ" true)
  ];
})
