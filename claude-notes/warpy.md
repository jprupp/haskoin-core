# The node's JSON-RPC client on warpy

The client `Haskoin.Bitcoind.Rpc` and the dependency on warpy. The store's endpoints, codecs and client moved to
the package haskoin-client.

## The dependency

- warpy is pinned by git commit in the `url` of its input in `flake.nix` (the development shell and
  `haskell-dev`) and in an `extra-deps` entry of `stack.yaml` (the release build). Move both together;
  `nix flake update warpy` rewrites `flake.lock`, and `stack build --dry-run` rewrites `stack.yaml.lock`.
- A pin to a commit not yet on GitHub: write the local clone's path as the source of the entry, build and
  test, then put the GitHub URL back in `flake.nix`, `stack.yaml` and both places of the lock: the
  `pantry-tree` hash is the same for either source.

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
