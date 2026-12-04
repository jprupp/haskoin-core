# The data formats and the client of Haskoin Store

`Haskoin.Store.Data`, `Haskoin.Store.WebCommon`, `Haskoin.Store.WebClient`
and their specs (`test/Haskoin/Store/`), folded in from haskoin-store-data
5.0.0 (its commit 171a0771).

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
- `def {net = btc}` of an `ApiConfig` is an ambiguous record update under
  `import Haskoin` (`XKey` has `net` too): build `ApiConfig {..}` instead,
  as the README does.

## Peers in the types

- The P2P network is gone from the library, but the types of the store
  still speak of peers: `PeerInfo`, `HealthCheck.peers` (`CountHealth`,
  `peersText`), the source fields of `MempoolHealth`, and
  `EventFilterLoad`/`EventFilterAdd` (the Bloom filter of a client). The
  store's agent decides their fate: leave them unless told.
