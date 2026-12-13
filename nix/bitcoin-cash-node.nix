# Bitcoin Cash Node, which nixpkgs lacks, built from the source of its
# release tag with only what the tests of haskoin-core and haskoin-store
# need of a node compiled in (docs/nix.md of haskoin-store lists it): the
# daemon, its RPC server, ZeroMQ, and bitcoin-cli, which the pod's health
# checks call. The options are those of src/CMakeLists.txt and
# doc/CMakeLists.txt at the tag.
#
# The wallet stays: the store's tests call wallet RPCs of the node
# (createwallet, getnewaddress, sendtoaddress, fundrawtransaction and
# others). At 29.2.0 it needs Berkeley DB 5.3 (src/wallet/CMakeLists.txt).
#
# The tag v29.2.0 is a lightweight tag on the commit below, unsigned, the
# same on GitHub and on the project's GitLab (the archives of both give the
# hash below). The SHA-256 sums that the maintainers sign name a source
# archive, src/bitcoin-cash-node-29.2.0.tar.gz, that neither GitHub's
# release nor the project's site publishes: the source could not be
# checked against a signed hash.
{ lib, stdenv, fetchFromGitHub, cmake, ninja, pkg-config, python3, boost, libevent, openssl, gmp, zeromq
, db53, zlib }:

stdenv.mkDerivation {
  pname = "bitcoin-cash-node";
  version = "29.2.0";

  src = fetchFromGitHub {
    owner = "bitcoin-cash-node";
    repo = "bitcoin-cash-node";
    rev = "07576013c91ff4a3a74acd85f189c69121cdad1b";
    hash = "sha256-93LR6jGjHi08iesfMTTlsk3Ero8bsTQu7JDMhe1Xz60=";
  };

  # The build runs its own scripts, which name /usr/bin/env, absent from
  # the sandbox (the native sub-build failed on cmake/utils/gen-ninja-deps.py).
  postPatch = "patchShebangs .";

  # python3: the build runs scripts that generate sources
  nativeBuildInputs = [ cmake ninja pkg-config python3 ];
  # No miniupnpc and no libnatpmp: port mapping is compiled out below.
  # zlib: the build configures a second, "native" tree for its code
  # generators with the tests on whatever the flags below say
  # (native_add_cmake_flags of src/CMakeLists.txt), and their CMake file
  # wants zlib; nothing that is installed links it.
  buildInputs = [ boost libevent openssl gmp zeromq db53 zlib ];

  cmakeFlags = [
    # the version is printed as 29.2.0, as the official build does
    # (contrib/gitian-descriptors/gitian-linux.yml)
    (lib.cmakeBool "CLIENT_VERSION_IS_RELEASE" true)
    (lib.cmakeBool "BUILD_BITCOIN_WALLET" true)
    # the store reads the node's ZeroMQ messages
    (lib.cmakeBool "BUILD_BITCOIN_ZMQ" true)
    # bitcoind and bitcoin-cli stay, the default; the rest goes (no test,
    # unit or script of the store calls bitcoin-tx or the seeder)
    (lib.cmakeBool "BUILD_BITCOIN_TX" false)
    (lib.cmakeBool "BUILD_BITCOIN_QT" false)
    (lib.cmakeBool "BUILD_BITCOIN_SEEDER" false)
    (lib.cmakeBool "BUILD_LIBBITCOINCONSENSUS" false)
    # the unit tests and the benchmarks, which a build here does not run
    (lib.cmakeBool "ENABLE_TEST" false)
    # no node of the owner asks the gateway to map its port. The options
    # -upnp and -natpmp stay known, hidden (init.cpp), so the tests' and
    # the pod's -upnp=0 -natpmp=0 still start the node
    (lib.cmakeBool "ENABLE_UPNP" false)
    (lib.cmakeBool "ENABLE_NATPMP" false)
    # parts of the GUI
    (lib.cmakeBool "ENABLE_QRCODE" false)
    (lib.cmakeBool "ENABLE_DBUS_NOTIFICATIONS" false)
    # the manual pages need help2man, which runs the programs
    (lib.cmakeBool "ENABLE_MAN" false)
  ];

  # The wallet's tool, which no option leaves out once the wallet is on
  # (src/CMakeLists.txt), and the static libsecp256k1 with its headers,
  # which its own CMake file installs: compiled, but not kept.
  #
  # Its programs keep their upstream names, bitcoind and bitcoin-cli, as
  # Bitcoin Core's: the image of a pod holds one node, and nothing installs
  # both nodes on one PATH.
  postInstall = ''
    rm $out/bin/bitcoin-wallet
    rm -r $out/include $out/lib
  '';

  meta = {
    description = "Bitcoin Cash Node: a full node of Bitcoin Cash";
    homepage = "https://bitcoincashnode.org";
    license = lib.licenses.mit;
    mainProgram = "bitcoind";
    platforms = lib.platforms.linux;
  };
}
