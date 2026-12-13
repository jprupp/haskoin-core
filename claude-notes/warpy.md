# The move of the store's API onto warpy

The codecs of warpy (`Haskoin.Store.Api.Params`, `Haskoin.Store.Api.Json`,
`Haskoin.Store.Api.Json.Binfo`), their specs (`test/Haskoin/Store/Api/`),
and the dependency on warpy. The plan of the move is section 13 of warpy's
`DESIGN.md`.

## The dependency

- warpy is an `extra-deps` entry by git commit in `stack.yaml`. To move the
  pin, change the commit and run `stack build --dry-run`, which rewrites
  `stack.yaml.lock`; then `haskell-dev build` builds warpy in the snapshot.
- A pin to a commit not yet on GitHub: write the local clone's path as the
  `git:` of the entry, build and test, then put the GitHub URL back in
  `stack.yaml` and both places of the lock: the `pantry-tree` hash is the
  same for either source.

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

## Endpoints

- `Docs/Native.hs` and `Docs/Binfo.hs` are generated from the store's
  `swagger.yaml` (one `OpDoc` per operation, one `ParamText` per parameter);
  a change of its words is made there by hand, and `ApiSpec` checks that every
  example answer of it decodes (`answerOf`) on some network.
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
- An example answer of `Docs/*.hs` is written once, with addresses of any
  network; `answerOf` of `Docs.hs` rewrites them for the other networks.
  `undocumented` of `ApiSpec` names an operation, parameter or 2xx answer
  left bare (and the one listed exception).
- An example of a parameter is a value of the network on its codec (the
  `...WithExample` codecs of `Common.hs` and `Binfo/Params.hs`); warpy drops
  one its codec does not read back. `ExamplesSpec` lists the blank trials of
  `trialRequests`: a new required parameter without an example fails it.
- To see what Swagger UI sends for the store's file: write `storeOpenApi`
  to JSON, then warpy's `scripts/swagger-trials.js` with warpy-server's
  `data/swagger-ui`; compare with `trialRequests` (83 operations agree).
- An error that an operation answers goes in its `OpDoc` (`errors`: status,
  words, body as JSON text); the shared ones are `walletNotReady`,
  `walletFailed`, `deriveRefused` and `indexConflict` of `Docs.hs`.
- A description, summary or tag text of `Docs.hs`, `Docs/*.hs` or `Common.hs`
  is written with `prose [lines]`, never `T.unlines` (a viewer must wrap, so no
  newline inside a paragraph or at the end): it keeps blank lines, list items,
  table rows, headings, fences. `DescriptionsSpec` fails on any other text.
- Examples of `swagger.yaml` that the store's encoder no longer writes (a
  coinbase's `prev_out: null`) are not read by `answerOf`: fix them in `Docs/*.hs`.
- The OpenAPI validation is warpy's `scripts/validate-openapi.py` and its
  `test/data/oas-3.1-*.json`, copied. The flake's package `openapi-validator`
  wraps them with a Python that has `jsonschema`, `referencing` and `pyyaml`;
  the test runs it with podman-test's `runTool` (`HASKOIN_TEST_OPENAPI_VALIDATOR`
  as a plain process, the flake's program in Podman). A new file the
  validator needs goes in `openapiSource` of `flake.nix` and in `flakeFiles`
  of `test/TestFlake.hs`.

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
  Podman helpers send is `test/RpcHttp.hs`, no longer the library's.

- A warpy `Transport` is an http-client `Manager`, whose reaper thread
  lives five seconds after the manager is dropped (`Data.KeyedPool.reap`):
  never make one per call. Count them with `GHC.Conc.Sync.listThreads`, as
  the "holds no thread" example of `RpcSpec` does.

## Tests

- "pokeSockAddr: path is too long" in the specs of the clients (Store,
  ZeroMQ): their Unix sockets live in `TMPDIR`, under 108 bytes in all.
  Keep `TMPDIR` to about 25 characters; a symlink does not help, since
  `withSystemTempDirectory` resolves it.
- `haskell-dev test` refuses `--qc-max-success`. For more cases, build, then
  run `.stack-work/dist/x86_64-linux/ghc-9.12.4/build/spec/spec --match
  "/Haskoin.Store.Api" --qc-max-success=2000`.
