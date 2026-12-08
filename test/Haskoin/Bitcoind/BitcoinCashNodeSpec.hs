{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The clients of a node ("Haskoin.Bitcoind.Rpc", "Haskoin.Bitcoind.Zmq")
-- against Bitcoin Cash Node in Podman: the examples of
-- "Haskoin.Bitcoind.NodeClients" that check what differs between the
-- nodes, on one node, whose default wallet is turned on
-- (@-disablewallet=0@), and which publishes on TCP and on a Unix socket.
-- What the clients do the same way on every node runs on Bitcoin Core
-- alone.
module Haskoin.Bitcoind.BitcoinCashNodeSpec (spec) where

import BitcoinCashNode (aroundNodeEndpoints, execNode, nodeAddress, rpc)
import Data.Aeson (Value (..))
import Haskoin.Bitcoind.NodeClients (NodeUnderTest (..), nodeClientsSpec, nodeEndpoints, zmqOptions)
import Haskoin.Bitcoind.Rpc.Answers (NodeKind (..))
import Haskoin.Network.Constants (bchRegTest)
import Test.Hspec

spec :: Spec
spec = describe "Bitcoin Cash Node" $ aroundNodeEndpoints (nodeEndpoints BitcoinCashNode) options setup nodeClientsSpec
  where
    options = zmqOptions BitcoinCashNode <> ["-disablewallet=0"]
    setup node = do
      address <- rpc node "getnewaddress" []
      _ <- rpc node "generatetoaddress" [Number 101, address]
      return
        NodeUnderTest
          { kind = BitcoinCashNode,
            net = bchRegTest,
            helper = rpc node,
            endpointOf = nodeAddress node,
            execute = execNode node,
            program = "/opt/bchn/bin/bitcoind"
          }
