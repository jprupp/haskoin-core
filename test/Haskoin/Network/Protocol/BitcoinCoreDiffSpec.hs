{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The protocol machine of Bitcoin Core 32.1 against Bitcoin Core 32.1 in
-- Podman: each scenario goes to both, and what they send back is compared
-- ("ProtocolDiff").
module Haskoin.Network.Protocol.BitcoinCoreDiffSpec (spec) where

import BitcoinCore hiding (Node)
import BitcoinCore qualified
import Control.Concurrent (threadDelay)
import Control.Exception (try)
import Control.Monad (forM_)
import Data.Aeson (Value (..))
import Data.ByteString qualified as B
import Data.Maybe (fromMaybe)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word64)
import Haskoin.Address (Address (..), addrToText)
import Haskoin.Crypto.Hash (ripemd160)
import Haskoin.Network
import Haskoin.Network.Protocol
import Haskoin.Network.Protocol.BitcoinCore qualified as Core
import ProtocolDiff
import Test.Hspec

net :: Network
net = btcRegTest

machineOf :: Machine 'Core
machineOf = BitcoinCore (Core.defaultOptions net)

-- | The address that the blocks of the tests pay to, which nobody holds.
minerAddress :: Text
minerAddress = fromMaybe "" (addrToText net (PubKeyAddress (ripemd160 (B.pack [0]))))

-- | The services of the test's peer: a full node with witnesses.
full :: Word64
full = nodeNetwork + nodeWitness

target :: [Permission 'Core] -> BitcoinCore.Node -> IO (Target 'Core)
target ps node = do
  t <- nowSeconds
  tg <-
    newTarget
      "Bitcoin Core"
      net
      machineOf
      (Set.fromList ps)
      NodeOps
        { call = rpc node,
          peerAt = peerAddress node,
          listenOn = listenForNode node,
          logWith = nodeLog node,
          connectOut = addConnection node
        }
      t
  mineBlocks tg 10 minerAddress
  return tg

-- | @addconnection@, tried again while the node is at capacity for the
-- type, which it is until it has removed the last connection of the type.
addConnection :: BitcoinCore.Node -> String -> Text -> IO ()
addConnection node addr kind = go (50 :: Int)
  where
    go n = do
      r <- try (rpc node "addconnection" [String (T.pack addr), String kind, Bool False])
      case r of
        Right _ -> return ()
        Left e@(RpcError _ _)
          | n > 0 -> threadDelay 100000 >> go (n - 1)
          | otherwise -> fail (show e)

spec :: Spec
spec =
  describe "Bitcoin Core 32.1 protocol, against the node" $
    aroundPeerNode [] (target []) $
      forM_ scenarios $ \sc -> it sc.title $ \tg -> do
        (nodeSide, machineSide) <- runScenario tg sc
        machineSide `shouldBe` nodeSide

scenarios :: [Scenario 'Core]
scenarios =
  [ scenario "inbound handshake" [hello, Msg MVerAck],
    (scenario "outbound full relay handshake" [hello, Msg MVerAck])
      { direction = Out OutboundFullRelay "outbound-full-relay"
      }
  ]

-- | Our @version@, at the time of the node.
hello :: Step 'Core
hello = MsgAt (MVersion . peerVersion full)
