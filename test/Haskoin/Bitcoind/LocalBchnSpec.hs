-- | The search for a local node against Bitcoin Cash Node in Podman: the
-- examples of "Haskoin.Bitcoind.LocalNodes" where the nodes read their
-- files differently, with one node for each home that they need.
module Haskoin.Bitcoind.LocalBchnSpec (spec) where

import BitcoinCashNode (nodeImage)
import Haskoin.Bitcoind.LocalNodes (Flavor (..), localNodesSpec)
import Haskoin.Bitcoind.Rpc.Answers (NodeKind (..))
import Haskoin.Network.Constants (bchRegTest)
import Test.Hspec

spec :: Spec
spec =
  describe "Bitcoin Cash Node finds itself" $
    localNodesSpec
      Flavor
        { kind = BitcoinCashNode,
          net = bchRegTest,
          image = nodeImage,
          bin = "/opt/bchn/bin",
          podName = "local-bchn"
        }
