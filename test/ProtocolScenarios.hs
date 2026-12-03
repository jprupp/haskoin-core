{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The scenarios that both nodes are checked on ("ProtocolDiff"): the
-- handshake in every order, the framing, @ping@, the timers, headers,
-- blocks, compact blocks, inventory, filters and addresses. They expect
-- nothing: each one is run on a node and on its machine, and the two are
-- compared. What differs between the nodes (the services of the peer, the
-- connection types) is a parameter.
--
-- This module is part of the test suite only, not of the library.
module ProtocolScenarios
  ( -- * Peers
    Peer (..),

    -- * Scenarios
    commonScenarios,
    clockScenarios,
    handshakeScenarios,
    beforeVersion,
    beforeVerAck,
    framing,
    pings,
    getHeaders,
    headersScenarios,
    getData,
    blockTxn,
    announcements,
    inventory,
    addresses,
    lowWork,
    compactScenarios,

    -- * Chains
    Chain (..),
    prepareChain,
    compactOfNode,

    -- * Steps
    hello,
    helloWith,
    verack,
    handshake,
    mine,
    rawFrame,
    validHeaders,
    tipHash,
    hashAt,
    unknownHash,
    bogusTx,
    ipv4,
  )
where

import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Control.Monad (forM_)
import Data.Aeson qualified as A
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.IORef (modifyIORef', readIORef)
import Data.Int (Int32)
import Data.Maybe (fromMaybe)
import Data.Sequence qualified as Seq
import Data.String (fromString)
import Data.Text (Text)
import Data.Word (Word32, Word64)
import Haskoin.Address (addrToText, addressHash160, addressToOutput, pubKeyAddr, textToAddr)
import Haskoin.Block
import Haskoin.Crypto.Keys.Common (derivePublicKey, wrapSecKey)
import Haskoin.Script (ScriptOutput (..), setForkIdFlag, sigHashAll)
import Haskoin.Util (encodeHex)
import Crypto.Secp256k1 (secKey)
import Haskoin.Crypto.Hash (Hash256)
import Haskoin.Network
import Haskoin.Network.Protocol
import Haskoin.Transaction
import PeerWire (Incoming (..), closeWire, connectWire, frame, frameWith, receiveQuiet, sendMessage)
import ProtocolDiff

-- | The test as a peer of one node.
data Peer = Peer
  { network :: Network,
    -- | the services of a full node of the network
    services :: Word64,
    -- | an address of the network that nobody holds, for the blocks the
    -- tests mine
    miner :: Text
  }

-- | Our @version@ with the services of a full node.
hello :: Peer -> Step n
hello p = helloWith p p.services 70016

-- | Our @version@ with these services and this protocol version, at the
-- time of the node.
helloWith :: Peer -> Word64 -> Int32 -> Step n
helloWith _ svc v = MsgE $ \e ->
  case peerVersion svc (e.now `div` 1000000) of
    Version _ s t r a n u h l -> MVersion (Version v s t r a n u h l)

verack :: Step n
verack = Msg MVerAck

-- | Both messages of the handshake.
handshake :: Peer -> [Step n]
handshake p = [hello p, verack]

-- | Mine a block at the node: the machine hears of it as the node's
-- signals tell its peers, first that the block passed its checks of proof
-- of work, then that it is the new tip.
mine :: Peer -> Step n
mine p = AtNode $ \tg -> do
  mineBlocks tg 1 p.miner
  e <- readIORef tg.chain
  return $ case e.headerOf e.tip.hash of
    Just hdr -> [Notify (NewPoWValidBlock hdr), Notify (NewTip [hdr])]
    Nothing -> []

-- | A frame of a command and a payload with the magic of the network, and
-- the input that the machine gets for it.
rawFrame :: Peer -> ByteString -> ByteString -> Input n -> Step n
rawFrame p cmd payload = Raw (frame p.network cmd payload)

-- | The hash of the tip of the node.
tipHash :: Env n -> BlockHash
tipHash e = e.tip.hash

-- | The hash of the block of the active chain at a height, or of the tip.
hashAt :: BlockHeight -> Env n -> BlockHash
hashAt h e = maybe e.tip.hash (.hash) (e.blockAtHeight h)

-- | The hash inside a block hash, for inventory.
hashOf :: BlockHash -> Hash256
hashOf (BlockHash h) = h

-- | A header with another nonce.
withNonce :: Word32 -> BlockHeader -> BlockHeader
withNonce n (BlockHeader v p m t b _) = BlockHeader v p m t b n

-- | A block hash that no node knows.
unknownHash :: BlockHash
unknownHash = fromString (replicate 63 '0' <> "7")

-- | Headers that extend the tip with valid proof of work on regtest
-- (@nBits@ 0x207fffff), one second apart from the later of the time of the
-- node and one second after the tip, so that their times are valid.
validHeaders :: Int -> Env n -> [BlockHeader]
validHeaders n e = go n e.tip.hash (max (fromIntegral (e.now `div` 1000000)) (e.tip.time + 1))
  where
    go 0 _ _ = []
    go k prev t =
      let h = grind (BlockHeader 0x20000000 prev zeroHash t 0x207fffff 0)
       in h : go (k - 1 :: Int) (headerHash h) (t + 1)
    zeroHash = fromString (replicate 64 '0')

-- | A header with a nonce that gives it the proof of work of regtest.
grind :: BlockHeader -> BlockHeader
grind h
  | isValidPOW btcRegTest h = h
  | otherwise = grind (withNonce (h.nonce + 1) h)

-- | A transaction that no node accepts: no inputs.
bogusTx :: Tx
bogusTx = Tx 1 [] [TxOut 0 (B.pack [0x6a])] [] 0

-- | A routable IPv4 address (1.2.3.n) of a node of these services, seen
-- at a time.
ipv4 :: Word64 -> Word32 -> Int -> NetworkAddressTime
ipv4 svc t n =
  (t, NetworkAddress svc (inet6HostAddress 8333 (0, 0, 0xffff, 0x01020300 + fromIntegral n)))

-- | The scenarios run on both nodes. Each title says what it checks.
commonScenarios :: Peer -> [Scenario n]
commonScenarios p =
  concat
    [ handshakeScenarios p,
      beforeVersion p,
      beforeVerAck p,
      framing p,
      pings p,
      getHeaders p,
      headersScenarios p,
      getData p,
      blockTxn p,
      announcements p,
      inventory p,
      addresses p
    ]

handshakeScenarios :: Peer -> [Scenario n]
handshakeScenarios p =
  [ scenario "handshake: version, verack" (handshake p),
    scenario "handshake: verack before version" [verack, hello p, verack],
    scenario "handshake: version twice" [hello p, hello p, verack],
    scenario "handshake: version after verack" [hello p, verack, hello p],
    scenario "handshake: verack twice" [hello p, verack, verack],
    scenario "handshake: version only" [hello p],
    scenario "handshake: relay off in version" [MsgE (\e -> relayOff (peerAt e)), verack],
    scenario "handshake: no services" [helloWith p 0 70016, verack],
    scenario "handshake: a time before the genesis block" [Msg oldTime, verack],
    scenario "handshake: a negative time" [Msg negativeTime, verack]
  ]
    <> [ scenario ("handshake: protocol version " <> show v) [helloWith p p.services v, verack]
       | v <- [-1, 0, 209, 31799, 31800, 60000, 60001, 70001, 70002, 70011, 70012]
           <> [70013, 70014, 70015, 70016, 70017, 70018, 80000]
       ]
  where
    peerAt :: Env n -> Message
    peerAt e = MVersion (peerVersion p.services (e.now `div` 1000000))
    relayOff (MVersion v) = MVersion v {relay = False}
    relayOff m = m
    oldTime = MVersion (peerVersion p.services 1000)
    negativeTime = MVersion (peerVersion p.services (-5))

-- | Messages that come before the peer's @version@.
beforeVersion :: Peer -> [Scenario n]
beforeVersion p =
  [ scenario ("before version: " <> name) [Msg m, hello p, verack]
  | (name, m) <- early p
  ]
    <> [ scenario "before version: ten pings" (replicate 10 (Msg (MPing (Ping 5))) <> [hello p]),
         scenario "before version: eleven unknown messages" (replicate 11 (Msg (MOther "foo" "")) <> [hello p])
       ]

-- | Messages that come between the peer's @version@ and its @verack@.
beforeVerAck :: Peer -> [Scenario n]
beforeVerAck p =
  [ scenario ("before verack: " <> name) [hello p, Msg m, verack]
  | (name, m) <- early p <> handshakeExtras
  ]
    <> [ scenario ("after verack: " <> name) (handshake p <> [Msg m])
       | (name, m) <- handshakeExtras <> late
       ]
    <> [ scenario "before verack: wtxidrelay twice" [hello p, Msg MWtxidRelay, Msg MWtxidRelay, verack],
         scenario "before verack: wtxidrelay at 70015" [helloWith p p.services 70015, Msg MWtxidRelay, verack],
         scenario "before verack: sendaddrv2 at 70015" [helloWith p p.services 70015, Msg MSendAddrV2, verack],
         scenario "before verack: sendaddrv2 twice" [hello p, Msg MSendAddrV2, Msg MSendAddrV2, verack]
       ]
  where
    handshakeExtras =
      [ ("wtxidrelay", MWtxidRelay),
        ("sendaddrv2", MSendAddrV2),
        ("sendtxrcncl", MSendTxRcncl (SendTxRcncl 1 7)),
        ("sendtxrcncl version 0", MSendTxRcncl (SendTxRcncl 0 7)),
        ("feature", MOther "feature" (B.pack [4, 0x61, 0x62, 0x63, 0x64, 0])),
        ("feature with a short id", MOther "feature" (B.pack [1, 0x61, 0])),
        ("extversion", MOther "extversion" (B.pack [1, 0, 1, 100]))
      ]
    late =
      [ ("alert", MOther "alert" (B.pack [0, 0])),
        ("reject", MReject (Reject MCTx RejectInvalid (VarString "bad") Nothing)),
        ("merkleblock", MOther "merkleblock" ""),
        ("cfilter", MOther "cfilter" ""),
        ("unknown command", MOther "foo" "bar"),
        ("empty unknown command", MOther "x" "")
      ]

-- | Messages of all kinds, for the gates of the handshake.
early :: Peer -> [(String, Message)]
early p =
  [ ("ping", MPing (Ping 1)),
    ("pong", MPong (Pong 1)),
    ("getaddr", MGetAddr),
    ("addr", MAddr (Addr [ipv4 p.services 1 1])),
    ("getheaders", MGetHeaders (GetHeaders 70016 [] unknownHash)),
    ("headers", MHeaders (Headers [])),
    ("inv of a block", MInv (Inv [InvVector InvBlock (hashOf unknownHash)])),
    ("getdata of a block", MGetData (GetData [InvVector InvBlock (hashOf unknownHash)])),
    ("sendheaders", MSendHeaders),
    ("sendcmpct", MSendCompact (SendCompact True 1)),
    ("feefilter", MFeeFilter (FeeFilter 1000)),
    ("mempool", MMempool),
    ("tx", MTx bogusTx),
    ("unknown command", MOther "foo" ""),
    ("filterclear", MFilterClear)
  ]

framing :: Peer -> [Scenario n]
framing p =
  concat
    [ [ scenario (title "wrong magic") (pre <> [Raw (wrongMagic pre) (BadFrame (WrongMagic 0xdeadbeef))]),
        scenario (title "bad checksum") (pre <> [Raw badChecksum (BadFrame (BadChecksum "ping"))]),
        scenario (title "bad command") (pre <> [Raw badCommand (BadFrame (BadCommand "pi\1ng"))]),
        scenario
          ("framing " <> when' <> ": oversized payload")
          (pre <> [Raw oversized (BadFrame (Oversized "ping" 4000001))]),
        scenario
          ("framing " <> when' <> ": short ping payload")
          (pre <> [rawFrame p "ping" (B.pack [1, 2, 3]) (BadFrame (BadPayload "ping" (B.pack [1, 2, 3])))]),
        scenario
          ("framing " <> when' <> ": garbage getheaders")
          (pre <> [rawFrame p "getheaders" (B.pack [1, 2]) (BadFrame (BadPayload "getheaders" (B.pack [1, 2])))])
      ]
    | (when', pre) <- [("before version", []), ("after the handshake", handshake p)],
      let title what = "framing " <> when' <> ": " <> what
    ]
    <> [ scenario
           "framing: garbage version"
           [rawFrame p "version" (B.pack [1, 2, 3]) (BadFrame (BadPayload "version" (B.pack [1, 2, 3])))],
         scenario
           "framing: a message after a bad checksum"
           (handshake p <> [Raw badChecksum (BadFrame (BadChecksum "ping")), Msg (MPing (Ping 9))])
       ]
  where
    pingPayload = B.pack [1, 2, 3, 4, 5, 6, 7, 8]
    -- a v1 peer of another network opens with its version
    wrongMagic pre
      | null pre = frameWith 0xdeadbeef "version" 8 0 pingPayload
      | otherwise = frameWith 0xdeadbeef "ping" 8 0 pingPayload
    badChecksum = frameWith p.network.magic "ping" 8 0x01020304 pingPayload
    badCommand = frameWith p.network.magic "pi\1ng" 8 0 pingPayload
    oversized = frameWith p.network.magic "ping" 4000001 0 ""

pings :: Peer -> [Scenario n]
pings p =
  [ scenario "ping: answered" (handshake p <> [AnswerPing]),
    scenario "ping: a pong of another nonce" (handshake p <> [Msg (MPong (Pong 12345))]),
    scenario "ping: a pong of nonce 0" (handshake p <> [Msg (MPong (Pong 0))]),
    scenario "ping: a pong without a ping" (handshake p <> [AnswerPing, Msg (MPong (Pong 77))]),
    scenario "ping: asked by the operator" (handshake p <> [AnswerPing, AtNode pingRpc])
  ]
  where
    pingRpc :: Target n -> IO [Input n]
    pingRpc tg = do
      _ <- tg.ops.call "ping" []
      return [Notify PingRequested]

-- | The timers that run on the mock time of the node: all of those of
-- Bitcoin Core. Bitcoin Cash Node reads the wall clock for its ping and
-- inactivity timers, which a test cannot move.
clockScenarios :: Peer -> [Scenario n]
clockScenarios p =
  [ scenario "ping: the next one after two minutes" (handshake p <> [AnswerPing, Advance 119, Advance 2]),
    scenario "ping: unanswered for twenty minutes" (handshake p <> [Advance 600, Advance 601]),
    scenario "ping: answered late" (handshake p <> [Advance 600, AnswerPing, Advance 601]),
    scenario "timers: nothing for 59 seconds" [Advance 59],
    scenario "timers: nothing for 61 seconds" [Advance 61],
    scenario "timers: no verack for 61 seconds" [hello p, Advance 61],
    scenario "timers: a version after 59 seconds" [Advance 59, hello p, verack, Advance 2],
    (scenario "timers: nothing received for twenty minutes" (handshake p <> [AnswerPing, Advance 1201]))
      { ignored = ["ping"]
      }
  ]

getHeaders :: Peer -> [Scenario n]
getHeaders p =
  [ scenario ("getheaders: " <> name) (handshake p <> [MsgE (\e -> MGetHeaders (GetHeaders 70016 (loc e) (stop e)))])
  | (name, loc, stop) <-
      [ ("empty locator, stop at the tip", const [], tipHash),
        ("empty locator, stop at block 3", const [], hashAt 3),
        ("empty locator, unknown stop", const [], const unknownHash),
        ("from genesis", \e -> [hashAt 0 e], const zero),
        ("from the tip", \e -> [tipHash e], const zero),
        ("from block 5 to block 7", \e -> [hashAt 5 e], hashAt 7),
        ("from block 5, stop at block 2", \e -> [hashAt 5 e], hashAt 2),
        ("from an unknown block", const [unknownHash], const zero),
        ("unknown, then block 3", \e -> [unknownHash, hashAt 3 e], const zero),
        ("block 3, then block 6", \e -> [hashAt 3 e, hashAt 6 e], const zero),
        ("101 entries", \e -> replicate 101 (hashAt 0 e), const zero),
        ("102 entries", \e -> replicate 102 (hashAt 0 e), const zero)
      ]
  ]
    <> [ scenario
           "getheaders: twice"
           (handshake p <> replicate 2 (MsgE (\e -> MGetHeaders (GetHeaders 70016 [hashAt 8 e] zero)))),
         scenario
           "getblocks: from genesis"
           (handshake p <> [MsgE (\e -> MGetBlocks (GetBlocks 70016 [hashAt 0 e] zero))]),
         scenario
           "getblocks: from block 4 to block 6"
           (handshake p <> [MsgE (\e -> MGetBlocks (GetBlocks 70016 [hashAt 4 e] (hashAt 6 e)))]),
         scenario
           "getblocks: 102 entries"
           (handshake p <> [MsgE (\e -> MGetBlocks (GetBlocks 70016 (replicate 102 (hashAt 0 e)) zero))])
       ]
  where
    zero = fromString (replicate 64 '0')

headersScenarios :: Peer -> [Scenario n]
headersScenarios p =
  [ scenario ("headers: " <> name) (handshake p <> ss)
  | (name, ss) <-
      [ ("empty", [Msg (MHeaders (Headers []))]),
        ("the tip, which the node has", [MsgE (\e -> hdrs [tipHeader e])]),
        ("one that does not connect", [Msg (hdrs [orphan 1])]),
        ("ten that do not connect", map (\i -> Msg (hdrs [orphan i])) [1 .. 10]),
        ("one valid on the tip", [MsgE (hdrs . validHeaders 1)]),
        ("two valid on the tip", [MsgE (hdrs . validHeaders 2)]),
        ("not continuous", [MsgE (\e -> hdrs (notContinuous e))]),
        ("bad proof of work", [MsgE (\e -> hdrs [badPow e])]),
        ("2001 of them", [MsgE (\e -> hdrs (replicate 2001 (tipHeader e)))]),
        ("a fork from block 8", [MsgE (\e -> hdrs [forkAt 8 e])])
      ]
  ]
  where
    hdrs hs = MHeaders (Headers [(h, VarInt 0) | h <- hs])
    tipHeader :: Env n -> BlockHeader
    tipHeader e = fromMaybe (error "no tip") (e.headerOf e.tip.hash)
    orphan i =
      grind $
        BlockHeader 0x20000000 (fromString (replicate 62 '0' <> show (10 + i :: Int))) zeroHash 1 0x207fffff 0
    zeroHash = fromString (replicate 64 '0')
    notContinuous e = case validHeaders 2 e of
      [a, b] -> [a, b {prev = unknownHash}]
      hs -> hs
    badPow e = case validHeaders 1 e of
      h : _ -> head' [x | n <- [0 ..], let x = withNonce n h, not (isValidPOW btcRegTest x)]
      [] -> error "no header"
    head' (x : _) = x
    head' [] = error "no header"
    forkAt n e =
      let base = validHeaders 1 e {tip = fromMaybe e.tip (e.blockAtHeight n)}
       in case base of
            h : _ -> h
            [] -> error "no header"

getData :: Peer -> [Scenario n]
getData p =
  [ scenario ("getdata: " <> name) (handshake p <> [MsgE (\e -> MGetData (GetData (vs e)))])
  | (name, vs) <-
      [ ("the tip block", \e -> [blockVec InvBlock (tipHash e)]),
        ("the tip witness block", \e -> [blockVec InvWitnessBlock (tipHash e)]),
        ("the genesis block", \e -> [blockVec InvBlock (hashAt 0 e)]),
        ("an unknown block", const [blockVec InvBlock unknownHash]),
        ("a filtered block", \e -> [blockVec InvMerkleBlock (tipHash e)]),
        ("a compact block of the tip", \e -> [blockVec InvCompactBlock (tipHash e)]),
        ("a compact block of genesis", \e -> [blockVec InvCompactBlock (hashAt 0 e)]),
        ("an unknown transaction", const [InvVector InvTx (hashOf unknownHash)]),
        ("an unknown witness transaction", const [InvVector InvWTx (hashOf unknownHash)]),
        ("a transaction and a block", \e -> [InvVector InvTx (hashOf unknownHash), blockVec InvBlock (tipHash e)]),
        ("two unknown transactions", const [InvVector InvTx (hashOf unknownHash), InvVector InvTx zeroH]),
        ("an unknown type", const [InvVector (InvType 99) zeroH]),
        ("50001 entries", const (replicate 50001 (InvVector InvTx zeroH)))
      ]
  ]
  where
    blockVec t h = InvVector t (hashOf h)
    zeroH = hashOf (fromString (replicate 64 '0'))

blockTxn :: Peer -> [Scenario n]
blockTxn p =
  [ scenario ("getblocktxn: " <> name) (handshake p <> [MsgE (\e -> MGetBlockTxn (GetBlockTxn (h e) is))])
  | (name, h, is) <-
      [ ("the coinbase of the tip", tipHash, [0]),
        ("out of range in the tip", tipHash, [1]),
        ("no indexes", tipHash, []),
        ("block 1, 9 deep", hashAt 1, [0]),
        ("genesis, 10 deep", hashAt 0, [0]),
        ("an unknown block", const unknownHash, [0])
      ]
  ]

announcements :: Peer -> [Scenario n]
announcements p =
  [ scenario ("announce a new block: " <> name) (handshake p <> ss <> [mine p])
  | (name, ss) <-
      [ ("by default", []),
        ("after sendheaders", [Msg MSendHeaders]),
        ("after sendcmpct 1 1", [Msg (MSendCompact (SendCompact True 1))]),
        ("after sendcmpct 0 1", [Msg (MSendCompact (SendCompact False 1))]),
        ("after sendcmpct 1 2", [Msg (MSendCompact (SendCompact True 2))]),
        ("after sendcmpct 0 2", [Msg (MSendCompact (SendCompact False 2))]),
        ( "after sendheaders and getheaders",
          [Msg MSendHeaders, MsgE (\e -> MGetHeaders (GetHeaders 70016 [hashAt 0 e] zero))]
        ),
        ("after headers of the tip", [Msg MSendHeaders, tipHeaders]),
        ("after sendcmpct 1 2 and headers of the tip", [Msg (MSendCompact (SendCompact True 2)), tipHeaders]),
        ("after sendcmpct 1 1 and headers of the tip", [Msg (MSendCompact (SendCompact True 1)), tipHeaders])
      ]
  ]
    <> [scenario "announce two new blocks after sendheaders" (handshake p <> [Msg MSendHeaders, mine p, mine p])]
  where
    zero = fromString (replicate 64 '0')
    tipHdr :: Env n -> BlockHeader
    tipHdr e = fromMaybe (error "no tip") (e.headerOf e.tip.hash)
    tipHeaders = MsgE (\e -> MHeaders (Headers [(tipHdr e, VarInt 0)]))

inventory :: Peer -> [Scenario n]
inventory p =
  [ scenario ("inv: " <> name) (handshake p <> ss)
  | (name, ss) <-
      [ ("an unknown block", [Msg (MInv (Inv [InvVector InvBlock (hashOf unknownHash)]))]),
        ("the tip", [MsgE (\e -> MInv (Inv [InvVector InvBlock (hashOf (tipHash e))]))]),
        ("an unknown type", [Msg (MInv (Inv [InvVector (InvType 99) zeroH]))]),
        ("50001 entries", [Msg (MInv (Inv (replicate 50001 (InvVector InvBlock zeroH))))]),
        ("a bogus transaction", [Msg (MTx bogusTx)]),
        ("mempool", [Msg MMempool]),
        ("feefilter", [Msg (MFeeFilter (FeeFilter 5000))]),
        ("feefilter of more than the coins", [Msg (MFeeFilter (FeeFilter (21000001 * 100000000)))]),
        ("filterload", [Msg (filterLoad 10 5)]),
        ("filterload too large", [Msg (filterLoad 36001 5)]),
        ("filterload with 51 functions", [Msg (filterLoad 10 51)]),
        ("filteradd", [Msg (MFilterAdd (FilterAdd (B.replicate 20 1)))]),
        ("filteradd too large", [Msg (MFilterAdd (FilterAdd (B.replicate 521 1)))]),
        ("filterclear", [Msg MFilterClear])
      ]
  ]
  where
    zeroH = hashOf (fromString (replicate 64 '0'))
    filterLoad size functions =
      MFilterLoad (FilterLoad (BloomFilter (Seq.replicate size 0) functions 0 BloomUpdateNone))

addresses :: Peer -> [Scenario n]
addresses p =
  [ scenario ("addresses: " <> name) (handshake p <> ss)
  | (name, ss) <-
      [ ("getaddr", [Msg MGetAddr]),
        ("getaddr twice", [Msg MGetAddr, Msg MGetAddr]),
        ("one address", [MsgE (\e -> MAddr (Addr [ipv4 p.services (secs e) 1]))]),
        ("ten addresses", [MsgE (\e -> MAddr (Addr [ipv4 p.services (secs e) i | i <- [1 .. 10]]))]),
        ("1001 addresses", [MsgE (\e -> MAddr (Addr [ipv4 p.services (secs e) (i `mod` 250) | i <- [1 .. 1001]]))]),
        ("sendaddrv2 then addrv2", [Msg (MAddrV2 (AddrV2 []))]),
        ("1001 addresses in addrv2", [MsgE (\e -> MAddrV2 (AddrV2 (replicate 1001 (v2 (secs e)))))])
      ]
  ]
  where
    secs :: Env n -> Word32
    secs e = fromIntegral (e.now `div` 1000000)
    v2 t =
      NetworkAddressV2
        { time = t,
          services = p.services,
          network = AddrIPv4,
          address = B.pack [1, 2, 3, 4],
          port = 8333
        }

-- | Headers of a chain that forks at the genesis block, on a node of 200
-- blocks: one or 100 headers have less work than the anti-DoS threshold of
-- Bitcoin Core (the tip less 144 blocks), which ignores them, while Bitcoin
-- Cash Node stores them once they are valid; 2000 headers outweigh the
-- tip, and a direct fetch that far back is a large reorganisation. The
-- blocks of a heavier fork are then asked by the download of the whole
-- node, across peers, which is not compared.
--
-- Last, 2000 headers on the tip: the node asks for more with the locator of
-- the last (@GetLocator(pindexLast)@), whose entries below the tip, at
-- heights 144 and 0, the machine takes from @locatorBelow@ of its
-- environment, as the headers are not in it.
lowWork :: Peer -> [Scenario n]
lowWork p =
  [ (scenario name (handshake p <> ss)) {ignored = ["getdata"]}
  | (name, ss) <-
      [ ("low work: one header from genesis", [MsgE (hdrs . fromGenesis 1)]),
        ("low work: 100 headers from genesis", [MsgE (hdrs . fromGenesis 100)]),
        ("heavier fork: 2000 headers from genesis", [MsgE (hdrs . fromGenesis 2000)]),
        ("heavier fork: 1999 headers from genesis", [MsgE (hdrs . fromGenesis 1999)]),
        ("2000 headers on the tip", [MsgE (hdrs . validHeaders 2000)])
      ]
  ]
  where
    hdrs hs = MHeaders (Headers [(h, VarInt 0) | h <- hs])
    fromGenesis :: Int -> Env n -> [BlockHeader]
    fromGenesis n e = validHeaders n e {tip = fromMaybe e.tip (e.blockAtHeight 0)}

-- | The chain a node mines before its scenarios: so many blocks to an
-- address that nobody holds, or enough blocks to a key of the test for
-- their first coinbases to mature, then a block with so many transactions
-- that spend them, for the short ids of compact blocks.
data Chain = Mined Int | WithTransactions Int

-- | Mine the chain of a group at a node.
prepareChain :: Peer -> Target n -> Chain -> IO ()
prepareChain p tg = \case
  Mined 0 -> return ()
  Mined n -> mineBlocks tg n p.miner
  WithTransactions n -> do
    let net = p.network
        sk = fromMaybe (error "no key") (secKey (B.replicate 31 0 <> B.singleton 7))
        key = wrapSecKey True sk
        pub = derivePublicKey key
        addr = pubKeyAddr pub
        h = fromMaybe (error "no hash") (addressHash160 addr)
        sighash = maybe sigHashAll (const (setForkIdFlag sigHashAll)) net.sigHashForkId
    mineBlocks tg (100 + n + 1) (fromMaybe "" (addrToText net addr))
    e <- readIORef tg.chain
    forM_ [1 .. n] $ \height -> case e.blockAtHeight (fromIntegral height) >>= e.blockData . (.hash) of
      Just blk | coinbase : _ <- blk.txs, out : _ <- coinbase.outputs -> do
        let op = OutPoint (txHash coinbase) 0
            payee = fromMaybe (error "no address") (textToAddr net p.miner)
            tx = buildTx [op] [(fromMaybe (error "no script") (addressToOutput payee), out.value - 10000)]
            signed = either error id (signTx net tx [SigInput (PayPKHash h) out.value op sighash Nothing] [sk])
        _ <- tg.ops.call "sendrawtransaction" [A.String (encodeHex (runPutS (serialize signed)))]
        return ()
      _ -> fail ("No coinbase at height " <> show height)
    mineBlocks tg 1 p.miner

-- | The scenarios of a node whose tip holds transactions: the compact block
-- of the tip, asked and announced, and the transactions of the tip asked
-- with @getblocktxn@.
compactScenarios :: Peer -> [Scenario n]
compactScenarios p =
  [ scenario ("compact blocks: " <> name) (handshake p <> ss)
  | (name, ss) <-
      [ ("getdata of the tip", [MsgE (\e -> MGetData (GetData [InvVector InvCompactBlock (hashOf (tipHash e))]))]),
        ("getblocktxn of the tip", [MsgE (\e -> MGetBlockTxn (GetBlockTxn (tipHash e) [1, 2, 3]))]),
        ("getblocktxn past the end", [MsgE (\e -> MGetBlockTxn (GetBlockTxn (tipHash e) [1, 99]))])
      ]
  ]

-- | The compact block that the node sends for its tip, and the tip block:
-- for a test of the short ids that the library makes.
compactOfNode :: Peer -> Target n -> IO (Maybe CompactBlock, Maybe Block)
compactOfNode p tg = do
  e <- readIORef tg.chain
  w <- connectWire p.network tg.ops.peerAt
  t <- readIORef tg.clock
  modifyIORef' tg.nextPeer (+ 1)
  sendMessage w (MVersion (peerVersion p.services t))
  sendMessage w MVerAck
  _ <- receiveQuiet w 500
  sendMessage w (MGetData (GetData [InvVector InvCompactBlock (hashOf e.tip.hash)]))
  got <- receiveQuiet w 1000
  closeWire w
  return
    ( case [c | Got (MCompactBlock c) <- got] of
        c : _ -> Just c
        [] -> Nothing,
      e.blockData e.tip.hash
    )
