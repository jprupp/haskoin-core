{-# LANGUAGE DataKinds #-}
{-# LANGUAGE MonoLocalBinds #-}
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
import Control.Monad (forM_, when)
import Data.Aeson (Value (..))
import Data.ByteString qualified as B
import Data.Maybe (fromMaybe)
import Data.Aeson.KeyMap qualified as KM
import Numeric (showHex)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin.Address (Address (..), addrToText)
import Haskoin.Crypto.Hash (ripemd160)
import Haskoin.Network
import Haskoin.Network.Protocol
import Haskoin.Transaction (TxHash (..))
import Haskoin.Network.Protocol.BitcoinCore qualified as Core
import ProtocolDiff
import ProtocolScenarios
import Data.String (fromString)
import Haskoin.Block (isValidPOW, headerHash, BlockHeader (..), Block (..))
import System.Timeout (timeout)
import Test.Hspec

net :: Network
net = btcRegTest

-- | The address that the blocks of the tests pay to, which nobody holds.
minerAddress :: Text
minerAddress = fromMaybe "" (addrToText net (PubKeyAddress (ripemd160 (B.pack [0]))))

-- | The services of the test's peer: a full node with witnesses.
full :: Word64
full = nodeNetwork + nodeWitness

-- | A node of some options, the machine of the same options, the
-- permissions the node gives the test, the blocks it mines first, and the
-- scenarios run on it.
data Group = Group
  { label :: String,
    options :: [String],
    machineOptions :: Core.Options -> Core.Options,
    permissions :: [Permission 'Core],
    blocks :: Chain,
    scenarios :: [Scenario 'Core]
  }

target :: Group -> BitcoinCore.Node -> IO (Target 'Core)
target g node = do
  t <- nowSeconds
  tg <-
    newTarget
      "Bitcoin Core"
      net
      (BitcoinCore (g.machineOptions (Core.defaultOptions net)))
      (Set.fromList g.permissions)
      NodeOps
        { call = rpc node,
          peerAt = peerAddress node,
          listenOn = listenForNode node,
          logWith = nodeLog node,
          connectOut = addConnection node
        }
      coreInfo
      t
  prepareChain peer tg g.blocks
  return tg

-- | The fields of @getpeerinfo@ that the machine keeps too: whether the
-- node relays transactions and addresses to the peer, the peer's fee
-- filter (in coins per 1000 bytes), whether it asked for high-bandwidth
-- compact blocks, and the peer's services. Whether a ping waits cannot
-- be read: @pingwait@ shows only once the mock clock has moved.
coreInfo :: [InfoField 'Core]
coreInfo =
  [ InfoField "relaytxes" (field "relaytxes") (core (Bool . Core.txRelayEnabled)),
    InfoField "addr_relay_enabled" (field "addr_relay_enabled") (core (Bool . Core.addrRelayEnabled)),
    InfoField "minfeefilter" (field "minfeefilter") (core (coins . fromMaybe 0 . Core.feeFilterOf)),
    InfoField
      "bip152_hb_from"
      (field "bip152_hb_from")
      (core (\s -> let (_, hb, _) = Core.compactBlocksOf s in Bool hb)),
    InfoField "services" (field "services") (core (String . hex16 . Core.peerServicesOf))
  ]
  where
    field k o = fromMaybe Null (KM.lookup k o)
    core :: (Core.State -> Value) -> Connection 'Core -> Value
    core f (CoreConnection _ s) = f s
    coins sat = Number (fromRational (toRational sat / 100000000))
    hex16 w = let h = showHex w "" in T.pack (replicate (16 - length h) '0' <> h)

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
  -- each group at the top, so that the test processes of haskell-dev
  -- share them (slow-specs)
  forM_ groups $ \g ->
    describe ("Bitcoin Core 32.1 protocol, against the node: " <> g.label) $
      aroundPeerNode g.options (target g) $ do
        forM_ g.scenarios $ \sc -> it sc.title $ \tg -> do
          r <- timeout 180000000 (runScenario tg sc {envWith = coreVerdicts . sc.envWith})
          case r of
            Nothing -> expectationFailure "The scenario took more than three minutes"
            Just (nodeSide, machineSide) -> machineSide `shouldBe` nodeSide
        when (g.label == "a tip of six transactions") $
          it "short ids of the library, as the node makes them" $ \tg -> do
            (cb, blk) <- compactOfNode peer tg
            let ours = compactBlock (shortIdKind net) <$> fmap (.nonce) cb <*> blk
            fmap (.shortIds) ours `shouldBe` fmap (.shortIds) cb
            fmap length (fmap (.shortIds) cb) `shouldBe` Just 5
        when (null g.options) $
          it "a connection to itself" $ \tg -> do
            (nodeClosed, machineClosed) <- selfConnection tg full "outbound-full-relay"
            (nodeClosed, machineClosed) `shouldBe` (True, True)

peer :: Peer
peer = Peer {network = net, services = full, miner = minerAddress}

-- | The nodes the scenarios run on: the defaults with a chain of ten
-- blocks, which is out of initial block download; a whitelisted test; Bloom
-- filters offered; blocks only; and a node in initial block download, with
-- the genesis block only.
groups :: [Group]
groups =
  [ Group "defaults" [] id [] (Mined 10) (commonScenarios peer <> clockScenarios peer <> coreScenarios),
    Group
      "whitelisted (-whitelist=127.0.0.1)"
      ["-whitelist=127.0.0.1"]
      id
      [PermImplicit]
      (Mined 10)
      ( concatMap
          ($ peer)
          [handshakeScenarios, framing, getHeaders, headersScenarios, getData, blockTxn, inventory, addresses]
      ),
    Group
      "Bloom filters (-peerbloomfilters=1)"
      ["-peerbloomfilters=1"]
      (\o -> o {Core.peerBloomFilters = True})
      []
      (Mined 10)
      (concatMap ($ peer) [handshakeScenarios, getData, inventory]),
    Group
      "blocks only (-blocksonly=1)"
      ["-blocksonly=1"]
      (\o -> o {Core.blocksOnly = True})
      []
      (Mined 10)
      (concatMap ($ peer) [handshakeScenarios, inventory, announcements]),
    Group "a chain of 200 blocks" [] id [] (Mined 200) (lowWork peer),
    Group "a tip of six transactions" [] id [] (WithTransactions 5) (compactScenarios peer),
    Group
      "initial block download"
      []
      id
      []
      (Mined 0)
      ( concatMap ($ peer) [handshakeScenarios, getHeaders, getData, inventory]
          -- in initial block download the blocks of new headers are asked
          -- by the download of the whole node, across peers, which the
          -- machine leaves to 'RequestBlock'
          <> map (\sc -> sc {ignored = ["getdata"]}) (headersScenarios peer)
      )
  ]

-- | The scenarios of Bitcoin Core alone: the connection types it opens, and
-- the messages that only it has.
coreScenarios :: [Scenario 'Core]
coreScenarios =
  [ (scenario ("outbound " <> kind <> ": " <> name) ss) {direction = Out ct (T.pack kind)}
  | (ct, kind) <-
      [ (OutboundFullRelay, "outbound-full-relay"),
        (BlockRelayOnly, "block-relay-only"),
        (Feeler, "feeler"),
        (AddrFetch, "addr-fetch")
      ],
    (name, ss) <-
      [ ("handshake", handshake peer),
        ("no services", [helloWith peer 0 70016, verack]),
        ("network only", [helloWith peer nodeNetwork 70016, verack]),
        ("limited and witness", [helloWith peer (nodeNetworkLimited + nodeWitness) 70016, verack]),
        ("version only", [hello peer]),
        -- the download of transactions asks a full relay peer for what it
        -- announced, and never an address fetch peer
        ( "an inv of a transaction",
          handshake peer
            <> [MsgAnd (MInv (Inv [InvVector InvTx zeroH])) [Notify (RequestTx (TxHash zeroH)) | fetches ct]]
        ),
        ("a transaction", handshake peer <> [Msg (MTx bogusTx)]),
        ("one address", handshake peer <> [MsgE (\e -> MAddr (Addr [ipv4 full (secs e) 1]))]),
        ("two addresses", handshake peer <> [MsgE (\e -> MAddr (Addr [ipv4 full (secs e) i | i <- [1, 2]]))]),
        ("getaddr", handshake peer <> [Msg MGetAddr]),
        ("five minutes", handshake peer <> [Advance 301])
      ]
  ]
    <> [ scenario ("bip157: " <> name) (handshake peer <> [MsgE m])
       | (name, m) <-
           [ ("getcfilters", \e -> MGetCFilters (GetCFilters 0 0 (tipHash e))),
             ("getcfheaders", \e -> MGetCFHeaders (GetCFHeaders 0 0 (tipHash e))),
             ("getcfcheckpt", \e -> MGetCFCheckpt (GetCFCheckpt 0 (tipHash e)))
           ]
       ]
    <> [ scenario "sendcmpct: announce byte 2" (handshake peer <> [announce2]),
         scenario "sendcmpct: announce byte 2 before verack" [hello peer, announce2, verack]
       ]
  where
    fetches OutboundFullRelay = True
    fetches _ = False
    zeroH = fromString (replicate 64 '0')
    secs :: Env 'Core -> Word32
    secs e = fromIntegral (e.now `div` 1000000)
    announceTwo = B.pack [2, 2, 0, 0, 0, 0, 0, 0, 0]
    announce2 = rawFrame peer "sendcmpct" announceTwo (BadFrame (BadPayload "sendcmpct" announceTwo))

-- | The verdicts of Bitcoin Core on headers and blocks, as far as the tests
-- need them, from the chain of the environment: headers whose first parent
-- is unknown do not connect, headers that do not follow one another are
-- not continuous, a header without its proof of work is refused, and the
-- rest is accepted; a block of an unknown parent is missing its parent,
-- and one of a known parent is mutated, since the tests only send blocks
-- that are not whole.
coreVerdicts :: Env 'Core -> Env 'Core
coreVerdicts e =
  e
    { checkHeaders = \hs -> case hs of
        [] -> HeadersAccepted e.tip.height
        h : _
          | not (all (isValidPOW net) hs) -> HeadersBadPoW
          | not (and (zipWith (\a b -> b.prev == headerHash a) hs (drop 1 hs))) -> HeadersNonContinuous
          | Nothing <- e.lookupBlock h.prev -> HeadersUnconnected
          | otherwise ->
              HeadersAccepted (maybe 0 (.height) (e.lookupBlock h.prev) + fromIntegral (length hs)),
      checkBlock = \b -> case e.lookupBlock b.header.prev of
        Nothing -> BlockMissingParent
        Just _ -> BlockMutated
    }
