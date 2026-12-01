{-# LANGUAGE DataKinds #-}
{-# LANGUAGE MonoLocalBinds #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The protocol machine of Bitcoin Cash Node 29.2.0 against Bitcoin Cash
-- Node 29.2.0 in Podman: each scenario goes to both, and what they send
-- back is compared ("ProtocolDiff"). The node opens only manual
-- connections on request (@addnode onetry@), so the outbound scenarios are
-- those of a manual connection.
module Haskoin.Network.Protocol.BitcoinCashNodeDiffSpec (spec) where

import BitcoinCashNode hiding (Node)
import BitcoinCashNode qualified
import Control.Monad (forM_, when)
import Data.Aeson (Value (..))
import Data.Aeson.KeyMap qualified as KM
import Data.ByteString qualified as B
import Data.Maybe (fromMaybe)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin.Address (Address (..), addrToText)
import Haskoin.Block (Block (..), BlockHeader (..), headerHash, isValidPOW)
import Haskoin.Crypto.Hash (ripemd160)
import Haskoin.Network
import Haskoin.Network.Protocol
import Haskoin.Network.Protocol.BitcoinCashNode qualified as BCHN
import ProtocolDiff
import ProtocolScenarios
import System.Timeout (timeout)
import Test.Hspec

net :: Network
net = bchRegTest

-- | The address that the blocks of the tests pay to, which nobody holds.
minerAddress :: Text
minerAddress = fromMaybe "" (addrToText net (PubKeyAddress (ripemd160 (B.pack [0]))))

-- | The services of the test's peer: @NODE_NETWORK@ and
-- @NODE_BITCOIN_CASH@.
full :: Word64
full = nodeNetwork + 32

-- | A node of some options, the machine of the same options, the
-- permissions the node gives the test, the blocks it mines first, and the
-- scenarios run on it.
data Group = Group
  { label :: String,
    options :: [String],
    machineOptions :: BCHN.Options -> BCHN.Options,
    permissions :: [Permission 'Bchn],
    blocks :: Chain,
    scenarios :: [Scenario 'Bchn]
  }

target :: Group -> BitcoinCashNode.Node -> IO (Target 'Bchn)
target g node = do
  t <- nowSeconds
  tg <-
    newTarget
      "Bitcoin Cash Node"
      net
      (BitcoinCashNode (g.machineOptions (BCHN.defaultOptions net)))
      (Set.fromList g.permissions)
      NodeOps
        { call = rpc node,
          peerAt = peerAddress node,
          listenOn = listenForNode node,
          logWith = nodeLog node,
          connectOut = \addr _ -> () <$ rpc node "addnode" [String (T.pack addr), String "onetry"]
        }
      bchnInfo
      t
  prepareChain peer tg g.blocks
  return tg

-- | The fields of @getpeerinfo@ that the machine keeps too: whether the
-- node relays transactions to the peer, the ban score, whether the peer
-- asked for high-bandwidth compact blocks, and the peer's protocol
-- version.
bchnInfo :: [InfoField 'Bchn]
bchnInfo =
  [ InfoField "relaytxes" (field "relaytxes") (bchn (Bool . BCHN.relaysTransactions)),
    InfoField "banscore" (field "banscore") (bchn (Number . fromIntegral . BCHN.banScoreOf)),
    InfoField "bip152_hb_from" (field "bip152_hb_from") (bchn (Bool . BCHN.highBandwidthFrom)),
    InfoField "version" (field "version") (bchn (Number . fromIntegral . fromMaybe 0 . BCHN.peerVersionOf))
  ]
  where
    field k o = fromMaybe Null (KM.lookup k o)
    bchn :: (BCHN.State -> Value) -> Connection 'Bchn -> Value
    bchn f (BchnConnection _ s) = f s

spec :: Spec
spec =
  -- each group at the top, so that the test processes of haskell-dev
  -- share them (slow-specs)
  forM_ groups $ \g ->
    describe ("Bitcoin Cash Node 29.2.0 protocol, against the node: " <> g.label) $
      aroundPeerNode g.options (target g) $ do
        forM_ g.scenarios $ \sc -> it sc.title $ \tg -> do
          r <- timeout 180000000 (runScenario tg sc {envWith = bchnVerdicts . sc.envWith})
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
            (nodeClosed, machineClosed) <- selfConnection tg full "onetry"
            (nodeClosed, machineClosed) `shouldBe` (True, True)

peer :: Peer
peer = Peer {network = net, services = full, miner = minerAddress}

-- | The nodes the scenarios run on: the defaults with a chain of ten
-- blocks, which is out of initial block download; a whitelisted test; no
-- Bloom filters; blocks only; the extended version handshake; and a node
-- in initial block download, with the genesis block only.
groups :: [Group]
groups =
  [ Group "defaults" [] id [] (Mined 10) (commonScenarios peer <> bchnScenarios),
    Group
      "whitelisted (-whitelist=127.0.0.1)"
      ["-whitelist=127.0.0.1"]
      id
      [PermImplicit]
      (Mined 10)
      ( concatMap
          ($ peer)
          [ handshakeScenarios,
            beforeVersion,
            framing,
            getHeaders,
            headersScenarios,
            getData,
            blockTxn,
            inventory,
            addresses
          ]
      ),
    Group
      "no Bloom filters (-peerbloomfilters=0)"
      ["-peerbloomfilters=0"]
      (\o -> o {BCHN.peerBloomFilters = False})
      []
      (Mined 10)
      (concatMap ($ peer) [handshakeScenarios, getData, inventory]),
    Group
      "blocks only (-blocksonly=1)"
      ["-blocksonly=1"]
      (\o -> o {BCHN.blocksOnly = True})
      []
      (Mined 10)
      (concatMap ($ peer) [handshakeScenarios, inventory, announcements]),
    Group
      "extended versions (-useextversion=1)"
      ["-useextversion=1"]
      (\o -> o {BCHN.useExtVersion = True})
      []
      (Mined 10)
      (concatMap ($ peer) [handshakeScenarios, beforeVerAck]),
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

-- | The scenarios of Bitcoin Cash Node alone: its manual connections, and
-- the messages that only it has.
bchnScenarios :: [Scenario 'Bchn]
bchnScenarios =
  [ (scenario ("outbound manual: " <> name) ss) {direction = Out Manual "onetry"}
  | (name, ss) <-
      [ ("handshake", handshake peer),
        ("no services", [helloWith peer 0 70016, verack]),
        ("version only", [hello peer]),
        ("getaddr", handshake peer <> [Msg MGetAddr]),
        ("two addresses", handshake peer <> [MsgE (\e -> MAddr (Addr [ipv4 full (secs e) i | i <- [1, 2]]))]),
        ( "1001 addresses",
          handshake peer <> [MsgE (\e -> MAddr (Addr [ipv4 full (secs e) (i `mod` 250) | i <- [1 .. 1001]]))]
        ),
        ("ten messages before verack", [hello peer] <> replicate 10 (Msg (MPing (Ping 3))) <> [verack])
      ]
  ]
    <> [ scenario "timers: nothing for 61 seconds of the wall clock" [Sleep 61],
         scenario "timers: no verack for 61 seconds of the wall clock" [hello peer, Sleep 61]
       ]
    <> [ scenario ("dsproof: " <> name) (handshake peer <> [Msg m])
       | (name, m) <-
           [ ("garbage", MOther "dsproof-beta" (B.pack [1, 2, 3])),
             ("empty", MOther "dsproof-beta" "")
           ]
       ]
  where
    secs :: Env 'Bchn -> Word32
    secs e = fromIntegral (e.now `div` 1000000)

-- | The verdicts of Bitcoin Cash Node on headers and blocks, as far as the
-- tests need them, from the chain of the environment.
bchnVerdicts :: Env 'Bchn -> Env 'Bchn
bchnVerdicts e =
  e
    { checkHeaders = \hs -> case hs of
        [] -> HeadersAccepted e.tip.height
        h : _
          | not (and (zipWith (\a b -> b.prev == headerHash a) hs (drop 1 hs))) -> HeadersNonContinuous
          | not (all (isValidPOW net) hs) -> HeadersRejected 50 "high-hash"
          | Nothing <- e.lookupBlock h.prev -> HeadersUnconnected
          | otherwise ->
              HeadersAccepted (maybe 0 (.height) (e.lookupBlock h.prev) + fromIntegral (length hs)),
      checkBlock = \b -> case e.lookupBlock b.header.prev of
        Nothing -> BlockMissingParent
        Just _ -> BlockRejected 0x10 100 "bad-txnmrklroot",
      checkTx = const (TxRejected 0x10 10 "bad-txns-vin-empty")
    }
