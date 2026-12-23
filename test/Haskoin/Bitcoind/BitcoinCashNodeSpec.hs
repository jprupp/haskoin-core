{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The clients of a node ("Haskoin.Bitcoind.Rpc", "Haskoin.Bitcoind.Zmq")
-- against Bitcoin Cash Node ("Nodes"): the examples of
-- "Haskoin.Bitcoind.NodeClients" that check what differs between the
-- nodes, on one node, whose default wallet is turned on
-- (@-disablewallet=0@), and which publishes on TCP and on a Unix socket.
-- What the clients do the same way on every node runs on Bitcoin Core
-- alone.
module Haskoin.Bitcoind.BitcoinCashNodeSpec (spec) where

import Data.Bytewise.Json (Value (..))
import Haskoin.Bitcoind.NodeClients (NodeUnderTest (..), nodeClientsSpec, zmqOptions)
import Haskoin.Network.Constants (bchRegTest)
import Nodes (NodeKind (..), aroundNodeWhere, rpc, withNode)
import Test.Hspec

spec :: Spec
spec = describe "Bitcoin Cash Node" $ aroundNodeWhere BitcoinCashNode options setup nodeClientsSpec
  where
    options w = zmqOptions BitcoinCashNode w <> ["-disablewallet=0"]
    setup node = do
      address <- rpc node "getnewaddress" []
      _ <- rpc node "generatetoaddress" [Number 101, address]
      return
        NodeUnderTest
          { kind = BitcoinCashNode,
            net = bchRegTest,
            helper = rpc node,
            node,
            another = withNode BitcoinCashNode (const [])
          }
