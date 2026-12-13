# The data formats and the client of Haskoin Store

`Haskoin.Store.Data`, `Haskoin.Store.WebCommon`, the client `Haskoin.Store.Api.Client` and their specs
(`test/Haskoin/Store/`). `Haskoin.Store.WebClient` is being retired: write new code on the Api client.

## Language

- The package is `Haskell2010`; these modules were written for `GHC2024`
  with four default extensions. Each file starts with `{-# LANGUAGE GHC2024
  #-}` and `DuplicateRecordFields`, `NoFieldSelectors`,
  `OverloadedRecordDot`, `OverloadedStrings`: a new Store module needs them.
- `-Wall` warns of a record wildcard (`Balance {..}`) that binds a field
  named as a Prelude function: `Data.hs` and `Gen.hs` import `Prelude
  hiding (head, last, max, min, sequence)` and call `Ord.max`. A field named
  as a function of the module (`confirmed`, `bytes`): bind it by name
  (`Balance {confirmed = conf, ..}`).
- The configuration of a client is `storeConfig network url`
  (`Haskoin.Store.Api.Client`), then `newStoreClient`; the README shows it.

## Health

- `/health` is `Health`: `text` and a list of `Check` (`status`, `text`,
  `detail`); `ok` and `degraded` are derived from the statuses. A new type of check: a record, a `Detail`
  constructor, its name in `checkType` and `readDetail`, a `...Check` judge, a shape in
  `checkJson`, and the generators of `Gen.hs` (`Detail`, `knownTypes`).
- Record updates of `rpc`, `synced`, `headers`, `blocks`, `age`, `maxAge`,
  `reorganising` are ambiguous (several check records have them): build
  the record whole, or with a helper (`offline`, `blocksOf` of `DataSpec`).
- `h.ok`, `c.ok` and `c.degraded` are `HasField` instances, not fields: a
  client needs the type imported with `(..)`, and the record of a detail
  (`NodeHealth (..)`) for its fields, as the README example does.
- The `Pairs` function of each record writes both `toJSON` and
  `toEncoding`, in order; the check writes its data with `detailEncoding`.
  The examples of `healthCheckDoc` were printed by the encoder from a
  `main` (`ghc` in the Nix shell), then cut with string gaps.
- The Blockchain.info types keep their peer fields (`connected`,
  `relayed`). `EventFilterLoad` and `EventFilterAdd` stay: the Bloom filter
  of a client of `/events`.
