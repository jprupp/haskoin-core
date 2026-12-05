# The move of the store's API onto warpy

The codecs of warpy (`Haskoin.Store.Api.Params`, `Haskoin.Store.Api.Json`,
`Haskoin.Store.Api.Json.Binfo`), their specs (`test/Haskoin/Store/Api/`),
and the dependency on warpy. The plan of the move is section 13 of warpy's
`DESIGN.md`.

## The dependency

- warpy is an `extra-deps` entry by git commit in `stack.yaml`. To move the
  pin, change the commit and run `stack build --dry-run`, which rewrites
  `stack.yaml.lock`; then `haskell-dev build` builds warpy in the snapshot.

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

- The checks of `/health` and the `total` of `/dbstats` add a `text` that the
  type's own JSON lacks: `withText` (warpy's `withFields`) in `Json.hs`.
- `matching` stops the program on a schema with a charset (`decimalString`,
  `hexString`): give a pattern to `string` and say the digits in it.
- Integer schemas take exact type bounds (`boundedSchema Word64`, with
  `RequiredTypeArguments`): warpy writes the OpenAPI format only for them.
- `codecLaws` and `codecMarshalLaws` of `test/Haskoin/Store/Laws.hs` check a
  codec: `conforms`, and the bytes against the store's encoder.

## Endpoints

- `Docs/Native.hs` and `Docs/Binfo.hs` are generated from the store's
  `swagger.yaml` (one `OpDoc` per operation, one `ParamText` per parameter);
  a change of its words is made there by hand, and `ApiSpec` checks that every
  example answer of it decodes (`answerProblems`) on some network.
- `ApiSpec` compares each endpoint with the old client through
  `ApiResource` (`queryPath`, `queryParams`, `encodeParam`); the request
  types of `WebCommon.hs` derive `Eq` and `Show` for it and for
  `requestRoundTrips`.
- `openApi` writes a second operation `<id>_post` for `alsoPost`; the store's
  `swagger.yaml` lists none, so `onlyHere` of `ApiSpec` names them. Never
  `alsoPost` on `GET /transactions`: `POST /transactions` is the publication.
- Two schemas of one name (an answer's schema reused under `described`) fail
  `openApi` with "two schemas are named X": reuse the `Json`'s schema as is.
- `test/data/store-swagger.yaml` is read by the package yaml, which takes a
  bare `name: n` for false (YAML 1.1): `operationsOf` of `ApiSpec` maps it.
- An example of `Docs/*.hs` is written once, with addresses of any network;
  `answerOf` and `explained` of `Docs.hs` rewrite them for the other networks,
  and drop one that still fails. `undocumented` of `ApiSpec` names an
  operation, parameter or 2xx answer left bare (and the one listed exception).
- An error that an operation answers goes in its `OpDoc` (`errors`: status,
  words, body as JSON text); the shared ones are `walletNotReady`,
  `walletFailed`, `deriveRefused` and `indexConflict` of `Docs.hs`.
- Examples of `swagger.yaml` that the store's encoder no longer writes (a
  coinbase's `prev_out: null`) fail `answerProblems`: fix them in `Docs/*.hs`.
- The OpenAPI validation is warpy's `scripts/validate-openapi.py` and its
  `test/data/oas-3.1-*.json`, copied; it needs python3 and `jsonschema`.

- A parameter refused in the store's own words: `refusedWith` around its
  piece (`Events.hs`, `invalidAddress` of `Binfo.hs`); `paramExcept` of
  `Errors.hs` turns `Worded` into `UserError`. warpy refuses the first wrong
  piece in the order of the request: list them in the order the handler read.

## Clients

- `test/Haskoin/Store/Api/ClientSpec.hs` serves every endpoint with
  warpy-server on a Unix socket under `/bch` (`underNetwork` drops the
  segment): two cases of one endpoint fail `application` as "two routes have
  the method and path". Warp needs the threaded runtime: the suite has
  `-threaded`, without which every call is "Connection reset by peer".
- `storeEvents` stopping early: the server may have closed already, and
  `close` throws "Broken pipe"; it is caught there, not a failure.

## JSON-RPC (`Haskoin.Bitcoind.Rpc` on `Warpy.Rpc`)

- A call of Haskoin (`Method a`, arguments given) becomes a `W.Method ()
  Value` when sent (`asWarpy`); warpy's own `RpcFailure` and `RpcError`
  clash with ours by name: import `Warpy.Rpc` qualified.
- `RpcSpec` checks the client against the recorded bytes of both nodes
  (`data/bitcoind/http/`) through `withHttpServer`; the raw HTTP that the
  Podman helpers send is `test/RpcHttp.hs`, no longer the library's.

- A warpy `Transport` is an http-client `Manager`, whose reaper thread
  lives five seconds after the manager is dropped (`Data.KeyedPool.reap`):
  never make one per call. Count them with `GHC.Conc.Sync.listThreads`, as
  the "holds no thread" example of `RpcSpec` does.

## Tests

- `haskell-dev test` refuses `--qc-max-success`. For more cases, build, then
  run `.stack-work/dist/x86_64-linux/ghc-9.12.4/build/spec/spec --match
  "/Haskoin.Store.Api" --qc-max-success=2000`.
