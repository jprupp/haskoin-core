# The documents of the endpoints

The OpenAPI documents of the store's API (`Haskoin.Store.Api.Docs`, `Docs/Native.hs`, `Docs/Binfo.hs`),
their examples and the specs that check them (`ApiSpec`, `ExamplesSpec`, `DescriptionsSpec`). The codecs
and the clients are in `warpy.md`.

- `Docs/Native.hs` and `Docs/Binfo.hs` are generated from the store's
  `swagger.yaml` (one `OpDoc` per operation, one `ParamText` per parameter);
  a change of its words is made there by hand, and `ApiSpec` checks that every
  example answer of it decodes (`answerOf`) on some network.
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
  `data/swagger-ui`; compare with `trialRequests`.
- An error that an operation answers goes in its `OpDoc` (`errors`: status,
  words, body as JSON text); the shared ones are `walletNotReady`,
  `walletFailed`, `deriveRefused` and `indexConflict` of `Docs.hs`.
- A description, summary or tag text of `Docs.hs`, `Docs/*.hs` or `Common.hs`
  is written with `prose [lines]`, never `T.unlines` (a viewer must wrap, so no
  newline inside a paragraph or at the end): it keeps blank lines, list items,
  table rows, headings, fences. `DescriptionsSpec` fails on any other text.
- Examples of `swagger.yaml` that the store's encoder does not write (a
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
