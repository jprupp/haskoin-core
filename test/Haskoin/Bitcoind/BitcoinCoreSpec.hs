{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The clients of a node ("Haskoin.Bitcoind.Rpc", "Haskoin.Bitcoind.Zmq")
-- against Bitcoin Core in Podman: the examples of
-- "Haskoin.Bitcoind.NodeClients" on one node, which has a wallet and
-- publishes on TCP and on a Unix socket. Core runs both lists of that
-- module: what differs between the nodes, and what is the same on every
-- node, which no other node runs.
module Haskoin.Bitcoind.BitcoinCoreSpec (spec) where

import BitcoinCore (aroundNodeEndpoints, execNode, nodeAddress, rpc)
import Data.Aeson (Value (..))
import Haskoin.Bitcoind.NodeClients
  ( NodeUnderTest (..),
    nodeClientsSpec,
    nodeEndpoints,
    sameOnEveryNodeSpec,
    zmqOptions,
  )
import Haskoin.Bitcoind.Rpc.Answers (NodeKind (..))
import Haskoin.Network.Constants (btcRegTest)
import Test.Hspec

spec :: Spec
spec = describe "Bitcoin Core" $ aroundNodeEndpoints (nodeEndpoints BitcoinCore) (zmqOptions BitcoinCore) setup $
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
            endpointOf = nodeAddress node,
            execute = execNode node,
            program = "/opt/bitcoin-core/bin/bitcoind"
          }
