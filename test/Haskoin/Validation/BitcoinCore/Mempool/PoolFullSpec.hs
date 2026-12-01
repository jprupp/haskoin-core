-- | A full pool against the mempool of a regtest node of Bitcoin Core with
-- a mempool of one megabyte: what is evicted, and the fee that the node
-- asks after. The tests are those of
-- "Haskoin.Validation.BitcoinCore.Mempool.PoolCoreSpec"; they are run from
-- a module of their own so that a second test process runs their node.
module Haskoin.Validation.BitcoinCore.Mempool.PoolFullSpec (spec) where

import Haskoin.Validation.BitcoinCore.Mempool.PoolCoreSpec (evictionSpec)
import Test.Hspec (Spec)

spec :: Spec
spec = evictionSpec
