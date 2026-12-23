{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The clients of a node ("Haskoin.Bitcoind.Rpc", "Haskoin.Bitcoind.Zmq")
-- against Bitcoin Core ("Nodes"): the examples of
-- "Haskoin.Bitcoind.NodeClients" on one node, which has a wallet and
-- publishes on TCP and on a Unix socket. Core runs both lists of that
-- module: what differs between the nodes, and what is the same on every
-- node, which no other node runs.
module Haskoin.Bitcoind.BitcoinCoreSpec (spec) where

import Data.Bytewise.Json (Value (..))
import Haskoin.Bitcoind.NodeClients
  ( NodeUnderTest (..),
    nodeClientsSpec,
    sameOnEveryNodeSpec,
    zmqOptions,
  )
import Haskoin.Network.Constants (btcRegTest)
import Nodes (NodeKind (..), aroundNodeWhere, rpc, withNode)
import Test.Hspec

spec :: Spec
spec =
  describe "Bitcoin Core" $
    aroundNodeWhere BitcoinCore (zmqOptions BitcoinCore) setup $
      nodeClientsSpec >> sameOnEveryNodeSpec
  where
    setup node = do
      _ <- rpc node "createwallet" [String "w"]
      address <- rpc node "getnewaddress" []
      _ <- rpc node "generatetoaddress" [Number 101, address]
      return
        NodeUnderTest
          { kind = BitcoinCore,
            net = btcRegTest,
            helper = rpc node,
            node,
            another = withNode BitcoinCore (const ["-disablewallet"])
          }
