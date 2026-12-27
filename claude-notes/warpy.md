# The node's JSON-RPC client on warpy

The client `Haskoin.Bitcoind.Rpc` and the dependency on warpy. The store's endpoints, codecs and client moved to
the package haskoin-client.

## The dependency

- jprupp/haskoin builds this package against warpy as it is in `repos/warpy`, beside this one: a change of both is
  tried at once. Merge warpy's first, since CI builds with its newest `master`.

## JSON-RPC (`Haskoin.Bitcoind.Rpc` on `Warpy.Rpc`)

- A call of Haskoin (`Method a`, arguments given) becomes a `W.Method ()
  Value` when sent (`asWarpy`); warpy's own `RpcFailure` and `RpcError`
  clash with ours by name: import `Warpy.Rpc` qualified.
- `RpcSpec` checks the client against the recorded bytes of both nodes
  (`data/bitcoind/http/`) through `withHttpServer`; the raw HTTP that the
  Podman helpers send is `test/RpcHttp.hs`.

- A warpy `Transport` is an http-client `Manager`, whose reaper thread
  outlives the manager (`Data.KeyedPool.reap`): never make one per call. Count them with `GHC.Conc.Sync.listThreads`, as
  the "holds no thread" example of `RpcSpec` does.

## Tests

- "pokeSockAddr: path is too long" in the specs of the clients (RPC,
  ZeroMQ): their Unix sockets live in `TMPDIR`, under 108 bytes in all.
  Keep `TMPDIR` to about 25 characters; a symlink does not help, since
  `withSystemTempDirectory` resolves it.
- `haskell-dev test` refuses `--qc-max-success`. For more cases, build, then
  run the built `spec` of the Nix shell's `dist-haskell-dev-nix*` folder with
  `--match "/Haskoin.Bitcoind" --qc-max-success=2000`.
