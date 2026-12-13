-- | The search for a local node against Bitcoin Core: every
-- example of "Haskoin.Bitcoind.LocalNodes", with one node for each home,
-- those that are the same code on every node included.
module Haskoin.Bitcoind.LocalCoreSpec (spec) where

import Haskoin.Bitcoind.LocalNodes (Flavor (..), localNodesSpec)
import Haskoin.Bitcoind.Rpc.Answers (NodeKind (..))
import Haskoin.Network.Constants (btcRegTest)
import Test.Hspec

spec :: Spec
spec =
  describe "Bitcoin Core finds itself" $
    localNodesSpec
      Flavor
        { kind = BitcoinCore,
          net = btcRegTest,
          groupName = "local-core"
        }
