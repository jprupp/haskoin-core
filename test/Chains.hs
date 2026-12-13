{-# LANGUAGE OverloadedRecordDot #-}

-- | The networks that the specs run a behaviour on, when the code under
-- test takes the network as a parameter.
--
-- The networks of one chain differ in the values of their constants
-- (prefixes, magic bytes, genesis block), and those are checked once, for
-- each network, by the constants spec of "Haskoin.NetworkSpec". The code
-- branches only on what tells the two chains apart: whether a network has
-- SegWit, a Bech32 prefix, a CashAddr prefix or the fork id of Bitcoin
-- Cash, and that spec also checks that every network of a chain agrees on
-- those with its main network. So a behaviour runs on one network of each
-- chain, the main ones, and not on the nine: the seven others would run the
-- same branches with other constants.
--
-- A property draws its value for each chain in every case, rather than a
-- random network: with the few cases that a property runs, a random network
-- may miss a chain.
module Chains
  ( chains,
    eachChain,
    onEachChain,
  )
where

import Haskoin.Network.Constants (bch, btc)
import Haskoin.Network.Data (Network (..))
import Test.QuickCheck

-- | One network of each chain: Bitcoin and Bitcoin Cash.
chains :: [Network]
chains = [btc, bch]

-- | A property that holds on each chain.
eachChain :: (Testable p) => (Network -> p) -> Property
eachChain law = conjoin [counterexample net.name (law net) | net <- chains]

-- | A property that holds on each chain, for a value drawn on that chain.
onEachChain :: (Show a, Testable p) => (Network -> Gen a) -> (Network -> a -> p) -> Property
onEachChain gen law =
  conjoin [counterexample net.name (forAll (gen net) (law net)) | net <- chains]
