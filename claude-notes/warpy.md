# The store's API on warpy

The codecs (`Haskoin.Store.Api.Params`, `Haskoin.Store.Api.Json`, `Haskoin.Store.Api.Json.Binfo`), the clients
(`Haskoin.Store.Api.Client`, `Haskoin.Bitcoind.Rpc`), their specs (`test/Haskoin/Store/Api/`) and the dependency
on warpy. The OpenAPI documents are in `api-endpoints.md`.

## The dependency

- warpy is pinned by git commit in the `url` of its input in `flake.nix` (the development shell and
  `haskell-dev`) and in an `extra-deps` entry of `stack.yaml` (the release build). Move both together;
  `nix flake update warpy` rewrites `flake.lock`, and `stack build --dry-run` rewrites `stack.yaml.lock`.
- A pin to a commit not yet on GitHub: write the local clone's path as the source of the entry, build and
  test, then put the GitHub URL back in `flake.nix`, `stack.yaml` and both places of the lock: the
  `pantry-tree` hash is the same for either source.

## Parameters

- The text a codec must read is what the store's server gives `parseParam`:
  `parseParam net . T.splitOn ","` (`paramOptional`, `paramCapture` in
  haskoin-store's `Web.hs`); the client joins `encodeParam` with commas. So
  an empty list goes out as `""` and is refused: a round trip of a list must
  go through the joined text, not `encodeParam >>= parseParam`.
- Where `encodeParam` is `Nothing` a codec's `refuse` gives the reason, and
  `render` must still be total. `commaList` also refuses `[]`, which
  `encodeParam` writes as `""`: `renders` of `ParamsSpec.hs` allows that.

## JSON

- The `total` of `/dbstats` adds a `text` that its type's own JSON lacks:
  `withText` (warpy's `withFields`) in `Json.hs`. The data of a check of
  `/health` is warpy's `openObject`: a newer store adds fields.
- `matching` stops the program on a schema with a charset (`decimalString`,
  `hexString`): give a pattern to `string` and say the digits in it.
- Integer schemas take exact type bounds (`boundedSchema Word64`, with
  `RequiredTypeArguments`): warpy writes the OpenAPI format only for them.
- `codecLaws` and `codecMarshalLaws` of `test/Haskoin/Store/Laws.hs` check a
  codec: `conforms`, and the bytes against the store's encoder.

## Clients

- `test/Haskoin/Store/Api/ClientSpec.hs` serves every endpoint with
  warpy-server on a Unix socket under `/bch` (`underNetwork` drops the
  segment): two cases of one endpoint fail `application` as "two routes have
  the method and path". Warp needs the threaded runtime: the suite has
  `-threaded`, without which every call is "Connection reset by peer".
- A 429 or a `ServerBusy` from the test server: a handler can throw only an
  `Except` (`caught` of `storeErrors`), so wrap the application instead, as
  `busyFirst` of `ClientSpec` does through `withServerOf`.
- `storeEvents` stopping early: the server may have closed already, and
  `close` throws "Broken pipe"; it is caught there, not a failure.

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

- "pokeSockAddr: path is too long" in the specs of the clients (Store,
  ZeroMQ): their Unix sockets live in `TMPDIR`, under 108 bytes in all.
  Keep `TMPDIR` to about 25 characters; a symlink does not help, since
  `withSystemTempDirectory` resolves it.
- `haskell-dev test` refuses `--qc-max-success`. For more cases, build, then
  run the built `spec` of the Nix shell's `dist-haskell-dev-nix*` folder with
  `--match "/Haskoin.Store.Api" --qc-max-success=2000`.
