{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}

module Haskoin.Store.DataSpec (spec) where

import Control.Monad (forM_)
import Data.Aeson (Value)
import Data.Aeson qualified as A
import Data.Aeson.Encoding (encodingToLazyByteString)
import Data.Aeson.Types (parseMaybe)
import Data.Aeson.KeyMap qualified as KeyMap
import Data.ByteString qualified as B
import Data.ByteString.Lazy qualified as BL
import Data.Default (def)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (Serial, serialize)
import Data.HashMap.Strict qualified as HashMap
import Data.IntMap qualified as IntMap
import Data.Maybe (fromJust, fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (encodeUtf8)
import Haskoin
import Haskoin.Store.Data
import Haskoin.Store.Gen
import Haskoin.Store.Laws
import Haskoin.Util.Arbitrary
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck hiding (witness)

spec :: Spec
spec = do
  -- only the types that the server keeps in its database and caches have
  -- a binary encoding: the API speaks JSON
  describe "Binary encoding" $ do
    binaryLaws (arbitrary :: Gen BlockRef)
    binaryLaws (arbitrary :: Gen TxRef)
    binaryLaws (arbitrary :: Gen BlockData)
    binaryLaws (arbitrary :: Gen Spender)
    binaryLaws (arbitrary :: Gen Prev)
    binaryLaws arbitraryTxData
    -- also covered inside the types below, but each has its own cereal and
    -- binary instances
    binaryLaws (anyNet arbitraryBalance)
    binaryLaws (anyNet arbitraryTokenBalance)
    binaryLaws (anyNet arbitraryUnspent)
    binaryLaws (anyNet arbitraryDeriveType)
    binaryLaws (anyNet arbitraryXPubSpec)
    binaryLaws (anyNet arbitraryXPubBal)

  describe "JSON" $ do
    jsonLaws (arbitrary :: Gen TxRef)
    jsonLaws (arbitrary :: Gen BlockRef)
    jsonLaws (arbitrary :: Gen Spender)
    jsonLaws (arbitrary :: Gen XPubSummary)
    jsonLaws (arbitrary :: Gen HealthCheck)
    jsonLaws (arbitrary :: Gen NodeHealth)
    jsonLaws (arbitrary :: Gen MempoolHealth)
    jsonLaws (arbitrary :: Gen DbStats)
    jsonLaws (arbitrary :: Gen Event)
    jsonLaws (arbitrary :: Gen TxId)
    jsonLaws (arbitrary :: Gen (GenericResult XPubSummary))
    jsonLaws (arbitrary :: Gen (RawResult BlockData))
    jsonLaws (arbitrary :: Gen (RawResultList BlockData))
    jsonLaws (arbitrary :: Gen Except)
    jsonLaws (arbitrary :: Gen BinfoWallet)
    jsonLaws (arbitrary :: Gen BinfoSymbol)
    jsonLaws (arbitrary :: Gen BinfoBlockInfo)
    jsonLaws (arbitrary :: Gen BinfoInfo)
    jsonLaws (arbitrary :: Gen BinfoSpender)
    jsonLaws (arbitrary :: Gen BinfoRate)
    jsonLaws (arbitrary :: Gen BinfoTicker)
    jsonLaws (arbitrary :: Gen BinfoTxId)
    jsonLaws (arbitrary :: Gen BinfoShortBal)
    jsonLaws (arbitrary :: Gen BinfoHistory)
    jsonLaws (arbitrary :: Gen BinfoHeader)
    jsonLaws (arbitrary :: Gen BinfoBlockInfos)

  -- Balance, Unspent, StoreInput, StoreOutput and the inputs and outputs of
  -- BinfoTx are encoded through their own instances inside these.
  describe "JSON of a network" $ do
    marshalLaws arbitraryXPubBal
    marshalLaws arbitraryTokenBalance
    marshalLaws arbitraryXPubUnspent
    marshalLaws arbitraryBlockData
    marshalLaws arbitraryTransaction
    marshalLaws arbitraryEventCommand
    marshalLaws arbitraryBinfoMultiAddr
    marshalLaws arbitraryBinfoBalance
    marshalLaws arbitraryBinfoBlock
    marshalLaws arbitraryBinfoTx
    marshalLaws arbitraryBinfoXPubPath
    marshalLaws arbitraryBinfoUnspent
    marshalLaws arbitraryBinfoRawAddr
    marshalLaws arbitraryBinfoMempool

  describe "Blockchain.info multiaddr" $ do
    let cashNets = filter ((== BitcoinCash) . (.chain)) allNets
        firstAddress net m = case marshalValue net m of
          A.Object o -> case KeyMap.lookup "addresses" o of
            Just (A.Array as) | [A.Object b] <- foldr (:) [] as -> KeyMap.lookup "address" b
            _ -> Nothing
          _ -> Nothing
        multiAddr a cashAddr =
          BinfoMultiAddr
            { addresses = [BinfoAddrBalance a 1 2 1 1],
              wallet = BinfoWallet 1 1 1 2 1,
              txs = [],
              info = BinfoInfo 0 1 def def (BinfoBlockInfo (BlockHash (sha256 B.empty)) 1 1 1),
              recommendFee = True,
              cashAddr
            }
    it "writes legacy addresses on every network of Bitcoin Cash when not asked for CashAddr" $
      forM_ cashNets $ \net -> do
        let a = PubKeyAddress (ripemd160 B.empty)
        firstAddress net (multiAddr a False) `shouldBe` A.String <$> addrToBase58 net a
        firstAddress net (multiAddr a True) `shouldBe` A.String <$> addrToText net a
        parseMaybe (unmarshalValue net) (marshalValue net (multiAddr a False)) `shouldBe` Just (multiAddr a False)
    it "writes on mainnet the bytes that it wrote through btc" $
      forAll (arbitraryBinfoMultiAddr bch) $ \m ->
        let legacy = m {cashAddr = False} :: BinfoMultiAddr
         in encodingToLazyByteString (marshalEncoding bch legacy)
              === encodingToLazyByteString (marshalEncoding btc legacy)

  describe "Token balance" $ do
    let balance = zeroTokenBalance (PubKeyAddress (ripemd160 B.empty)) (TxHash (sha256 B.empty))
        with key v = case marshalValue btc balance of
          A.Object o -> A.Object (KeyMap.insert key (A.String v) o)
          other -> other
        readWith key v = parseMaybe (unmarshalValue btc) (with key v) :: Maybe TokenBalance
    it "reads amounts written as the encoder writes them, up to their bounds" $ do
      (.confirmedTokens) <$> readWith "confirmed" "9223372036854775807" `shouldBe` Just maxTokenAmount
      (.unconfirmedTokens) <$> readWith "unconfirmed" "0" `shouldBe` Just 0
      (.receivedTokens) <$> readWith "received" "18446744073709551615" `shouldBe` Just maxBound
    it "refuses a sign, spaces, a plus, a zero in front, and a number out of range" $
      forM_ ["confirmed", "unconfirmed", "received"] $ \key ->
        forM_ ["-1", "-0", " 1", "1 ", "+1", "01", "00", "", "1e3", "0x10", "1.0", "18446744073709551616"] $ \v ->
          readWith key v `shouldBe` Nothing
    it "refuses an amount held above the supply that CashTokens allows" $ do
      readWith "confirmed" "9223372036854775808" `shouldBe` Nothing
      readWith "unconfirmed" "9223372036854775808" `shouldBe` Nothing
      (.receivedTokens) <$> readWith "received" "9223372036854775808" `shouldBe` Just 9223372036854775808

  describe "Health check" $ do
    let bare =
          HealthCheck
            { blocks = BlockHealth (Just 10) 10 2,
              lastBlock = TimeHealth 5 100,
              lastTx = TimeHealth 5 100,
              pendingTxs = MaxHealth 0 100,
              network = "btc",
              version = "1.9.0",
              time = 1700000000,
              node = Nothing,
              reorganising = False,
              database = Nothing,
              mempool = Nothing,
              prices = Nothing
            }
        nodeUp =
          NodeHealth
            { rpc = True,
              zmq = True,
              synced = True,
              stop = Nothing,
              embedded = True
            }
        mempoolFull =
          MempoolHealth {dirty = False, known = 0, held = 0, synced = True, primed = True}
        database =
          DatabaseHealth
            { writes = Just WritesFlowing,
              pendingCompaction = Just 0,
              delayedWriteRate = Just 0,
              compactions = Just 0,
              flushes = Just 1,
              memtables = Just 0,
              size = Just 70000000000,
              liveData = Just 69000000000,
              errors = Just 0
            }
        text key = \case
          A.Object o ->
            KeyMap.lookup key o >>= \case
              A.Object c -> KeyMap.lookup "text" c
              _ -> Nothing
          _ -> Nothing
        without key = \case
          A.Object o -> A.Object (KeyMap.delete key o)
          v -> v
        with key v = \case
          A.Object o -> A.Object (KeyMap.insert key v o)
          other -> other
        section key h = case A.toJSON h of
          A.Object o -> KeyMap.lookup key o
          _ -> Nothing
    it "writes the node section in one-word booleans, with ok and a text" $ do
      section "node" bare {node = Just nodeUp}
        `shouldBe` Just
          ( A.object
              [ "rpc" A..= True,
                "zmq" A..= True,
                "synced" A..= True,
                "following" A..= True,
                "embedded" A..= True,
                "ok" A..= True,
                "text" A..= nodeText nodeUp
              ]
          )
      A.fromJSON (A.toJSON nodeUp) `shouldBe` A.Success nodeUp
      section "node" bare `shouldBe` Nothing
      -- a field from before it is refused, not read with a guess
      (A.fromJSON (without "zmq" (A.toJSON nodeUp)) :: A.Result NodeHealth) `shouldSatisfy` \case
        A.Error _ -> True
        A.Success _ -> False
    it "writes the reason of a stop after following, and reads each state back" $ do
      let stopped = nodeUp {stop = Just "the node is pruned"}
      following nodeUp `shouldBe` True
      following stopped `shouldBe` False
      isOK stopped `shouldBe` False
      case A.toJSON stopped of
        A.Object o -> do
          KeyMap.lookup "following" o `shouldBe` Just (A.Bool False)
          KeyMap.lookup "stop" o `shouldBe` Just (A.String "the node is pruned")
        _ -> expectationFailure "not an object"
      A.fromJSON (A.toJSON stopped) `shouldBe` A.Success stopped
      A.fromJSON (A.toJSON nodeUp) `shouldBe` A.Success nodeUp
    it "refuses a node section whose following and stop disagree, or without following" $ do
      let refused v = (A.fromJSON v :: A.Result NodeHealth) `shouldSatisfy` \case
            A.Error _ -> True
            A.Success _ -> False
          stopped = A.toJSON nodeUp {stop = Just "the node is pruned"}
      refused (without "following" (A.toJSON nodeUp))
      refused (with "stop" (A.String "a reason") (A.toJSON nodeUp))
      refused (without "stop" stopped)
    it "says in words how the store stands with its node" $ do
      nodeText nodeUp
        `shouldBe` "The node answers its RPC. Its ZeroMQ messages arrive. \
                   \It is out of its initial block download. The store follows the node's chain. \
                   \The store runs the node itself."
      nodeText nodeUp {rpc = False, embedded = False}
        `shouldBe` "The node does not answer its RPC: the store can read nothing more from it until it does. \
                   \Its ZeroMQ messages arrive. \
                   \It is out of its initial block download. The store follows the node's chain. \
                   \The node runs apart from the store."
    it "fails the health when the node does not answer, and says why first" $ do
      let h = bare {node = Just nodeUp {rpc = False}, blocks = BlockHealth (Just 100) 10 2}
      isOK h `shouldBe` False
      healthText h
        `shouldSatisfy` T.isPrefixOf
          "The store is not healthy. The node does not answer its RPC: \
          \the store can read nothing more from it until it does. The database is 90 blocks behind"
    it "fails the health when the ZeroMQ messages do not arrive" $ do
      let h = bare {node = Just nodeUp {zmq = False}}
      isOK h `shouldBe` False
      healthText h
        `shouldBe` "The store is not healthy. The ZeroMQ messages of the node do not arrive: \
                   \the store does not hear of new blocks and transactions until they do."
    it "fails the health while the node is in its initial block download" $ do
      -- a record update of synced would be ambiguous: MempoolHealth has one
      let node' =
            NodeHealth
              { rpc = True,
                zmq = True,
                synced = False,
                stop = Nothing,
                embedded = True
              }
          h = bare {node = Just node'}
      isOK h `shouldBe` False
      healthText h
        `shouldBe` "The store is not healthy. The node is in its initial block download: \
                   \its chain is behind the network's, and so is the store's."
    it "fails the health when the follower has stopped" $ do
      let h = bare {node = Just nodeUp {stop = Just "the node is pruned"}}
      isOK h `shouldBe` False
      healthText h
        `shouldBe` "The store is not healthy. The store no longer follows the node's chain: \
                   \its follower has stopped, and it takes no new block. Reason: the node is pruned"
    it "counts the setup of the node as facts, not health" $ do
      let h = bare {node = Just nodeUp {embedded = False}}
      isOK h `shouldBe` True
      healthText h `shouldBe` healthText bare
    it "reads what a store wrote before there was a node section" $
      A.fromJSON (without "node" (A.toJSON bare {node = Just nodeUp})) `shouldBe` A.Success bare
    it "reads what a store with peers wrote, and writes nothing of peers, of judging blocks or warnings" $ do
      let old =
            with "peers" (A.object ["count" A..= (8 :: Int), "min" A..= (1 :: Int), "ok" A..= True])
              . with "consensus" (A.object ["sound" A..= True, "last-refusal" A..= A.Null])
              . with "warnings" (A.toJSON ["The store lacks something" :: Text])
              . with
                "mempool"
                (with "sources" (A.Number 1) (with "sourced" (A.Bool True) (A.toJSON mempoolFull)))
          full = bare {node = Just nodeUp, mempool = Just mempoolFull}
      A.fromJSON (old (A.toJSON full)) `shouldBe` A.Success full
      forM_ ["peers", "consensus", "validation", "warnings"] $ \key ->
        (key, section key full) `shouldBe` (key, Nothing)
      A.toJSON mempoolFull `shouldSatisfy` \case
        A.Object o -> not (KeyMap.member "sources" o || KeyMap.member "sourced" o)
        _ -> False
    it "refuses a report without reorganising, which is never guessed" $
      (A.fromJSON (without "reorganising" (A.toJSON bare)) :: A.Result HealthCheck) `shouldSatisfy` \case
        A.Error _ -> True
        A.Success _ -> False
    it "refuses a time that it cannot read, instead of failing when the time is used" $ do
      (A.fromJSON (with "time" (A.String "yesterday") (A.toJSON bare)) :: A.Result HealthCheck)
        `shouldSatisfy` \case
          A.Error _ -> True
          A.Success _ -> False
    it "says in words what the whole store and each check found" $ do
      let encoded = A.toJSON bare {node = Just nodeUp, database = Just database}
      encoded `shouldSatisfy` \case
        A.Object o ->
          KeyMap.lookup "text" o
            == Just
              ( A.String
                  "The store is healthy: it has every block of its node up to height 10."
              )
        _ -> False
      text "blocks" encoded
        `shouldBe` Just (A.String "The database has every block up to the best header, at height 10.")
      text "node" encoded `shouldBe` Just (A.String (nodeText nodeUp))
      text "database" encoded
        `shouldBe` Just
          ( A.String . T.unwords $
              [ "RocksDB writes at full speed.",
                "Its files hold 70.0 GB, 69.0 GB of them live data.",
                "1 flush running."
              ]
          )
    it "says what is wrong with a store that is not healthy, and nothing else" $ do
      let sick = bare {blocks = BlockHealth (Just 100) 10 2, database = Just database {writes = Just WritesStopped}}
      healthText sick
        `shouldBe` T.unwords
          [ "The store is not healthy.",
            "The database is 90 blocks behind the best header, at height 100, more than the 2 allowed:",
            "the store is syncing, or cannot import blocks fast enough.",
            "RocksDB stopped writes until compactions or flushes catch up: the store imports nothing.",
            "Its files hold 70.0 GB, 69.0 GB of them live data.",
            "1 flush running."
          ]
      isOK bare {database = Just database {writes = Just WritesStopped}} `shouldBe` False
      isOK bare {database = Just database {writes = Just WritesDelayed}} `shouldBe` True
    it "fails the database when RocksDB does not say how writes go, and says what is not known" $ do
      let unknown =
            DatabaseHealth
              { writes = Nothing,
                pendingCompaction = Nothing,
                delayedWriteRate = Nothing,
                compactions = Nothing,
                flushes = Nothing,
                memtables = Nothing,
                size = Nothing,
                liveData = Nothing,
                errors = Nothing
              }
      isOK unknown `shouldBe` False
      isOK bare {database = Just unknown} `shouldBe` False
      databaseText unknown
        `shouldBe` "RocksDB does not say whether it stops or slows down writes: \
                   \the store cannot tell whether it imports blocks. The size of its files is not known. \
                   \Nothing waits to be compacted or flushed. Not known: the bytes to compact, \
                   \the compactions running, the flushes running, the full tables in memory, \
                   \the errors in the background."
      -- a number that cannot be read decides nothing
      let sizeless = database {size = Nothing, liveData = Nothing, errors = Nothing}
      isOK sizeless `shouldBe` True
      databaseText sizeless
        `shouldBe` "RocksDB writes at full speed. The size of its files is not known. 1 flush running. \
                   \Not known: the errors in the background."
      databaseText database {liveData = Nothing}
        `shouldSatisfy` T.isInfixOf "Its files hold 70.0 GB, live data not known."
      -- null in the JSON, never 0, and read back
      A.fromJSON (A.toJSON unknown) `shouldBe` A.Success unknown
      case A.toJSON unknown of
        A.Object o -> do
          KeyMap.lookup "writes" o `shouldBe` Just A.Null
          KeyMap.lookup "size-bytes" o `shouldBe` Just A.Null
          KeyMap.lookup "ok" o `shouldBe` Just (A.Bool False)
        _ -> expectationFailure "not an object"
      -- a key left out is refused: null is the only way to say not known
      (A.fromJSON (without "size-bytes" (A.toJSON database)) :: A.Result DatabaseHealth) `shouldSatisfy` \case
        A.Error _ -> True
        A.Success _ -> False
    it "fails the blocks while the best block of the node is not known, and writes null" $ do
      let unknown = BlockHealth {headers = Nothing, blocks = 10, max = 2}
          known = BlockHealth {headers = Just 11, blocks = 10, max = 2}
          refused v = (A.fromJSON v :: A.Result BlockHealth) `shouldSatisfy` \case
            A.Error _ -> True
            A.Success _ -> False
      isOK unknown `shouldBe` False
      isOK known `shouldBe` True
      A.toJSON unknown
        `shouldBe` json "{\"headers\":null,\"blocks\":10,\"diff\":null,\"max\":2,\"ok\":false}"
      A.toJSON known
        `shouldBe` json "{\"headers\":11,\"blocks\":10,\"diff\":1,\"max\":2,\"ok\":true}"
      A.fromJSON (json "{\"headers\":null,\"blocks\":10,\"max\":2}") `shouldBe` A.Success unknown
      A.fromJSON (json "{\"headers\":11,\"blocks\":10,\"max\":2}") `shouldBe` A.Success known
      -- a missing best header is refused: null is the only way to say unknown
      refused (json "{\"blocks\":10,\"max\":2}")
      refused (json "{\"headers\":\"eleven\",\"blocks\":10,\"max\":2}")
      blocksText unknown
        `shouldBe` "The best block of the node is not known yet: \
                   \the store has not heard it from its node since it started."
      let waiting = bare {blocks = unknown, node = Just nodeUp {rpc = False}}
      isOK bare {blocks = unknown, node = Nothing} `shouldBe` False
      healthText bare {blocks = unknown, node = Nothing}
        `shouldBe` "The store is not healthy. The best block of the node is not known yet: \
                   \the store has not heard it from its node since it started."
      -- in the order of the reasons: the node first, then the blocks
      let (ahead, rest) = T.breakOn "The best block of the node is not known yet" (healthText waiting)
      ahead `shouldSatisfy` T.isInfixOf "does not answer its RPC"
      rest `shouldSatisfy` (not . T.null)
    it "writes numbers as people read them, and leaves out the work that is nothing" $ do
      let busy =
            database
              { pendingCompaction = Just 1234567890123,
                compactions = Just 3,
                flushes = Just 0,
                memtables = Just 2
              }
      databaseText busy
        `shouldBe` T.unwords
          [ "RocksDB writes at full speed.",
            "Its files hold 70.0 GB, 69.0 GB of them live data.",
            "1.2 TB to compact, 3 compactions running, 2 full tables in memory to flush."
          ]
      databaseText database {size = Just 0, liveData = Just 0, flushes = Just 0}
        `shouldBe` "RocksDB writes at full speed. The database has written no files yet: \
                   \what it holds is in memory. Nothing waits to be compacted or flushed."
      pendingTxsText (MaxHealth 12345 10000)
        `shouldBe` "12,345 transactions are waiting to be imported, more than the 10,000 allowed: \
                   \the node does not give what the store asks for, or the store cannot take it in fast enough."
      lastBlockText (TimeHealth (-24) 14400) `shouldBe` "The best header is new, within the 4 hours allowed."
    it "writes the example of the API reference of haskoin-store" $ do
      let reference =
            HealthCheck
              { blocks = BlockHealth (Just 688798) 688794 2,
                lastBlock = TimeHealth 3279 7200,
                lastTx = TimeHealth 0 300,
                pendingTxs = MaxHealth 0 100,
                network = "bch",
                version = "2.0.0",
                time = 1623666103,
                node = Just nodeUp,
                reorganising = False,
                database = Just database {size = Just 412000000000, liveData = Just 405300000000, flushes = Just 0},
                mempool = Just mempoolFull,
                prices = Nothing
              }
      healthText reference
        `shouldBe` T.unwords
          [ "The store is not healthy. The database is 4 blocks behind the best",
            "header, at height 688,798, more than the 2 allowed: the store is",
            "syncing, or cannot import blocks fast enough."
          ]
      lastBlockText reference.lastBlock `shouldBe` "The best header is 54 minutes old, within the 2 hours allowed."
      lastTxText reference.lastTx `shouldBe` "A transaction or block came just now, within the 5 minutes allowed."
      pendingTxsText reference.pendingTxs
        `shouldBe` "0 transactions are waiting to be imported, within the 100 allowed."
      fmap databaseText reference.database
        `shouldBe` Just
          "RocksDB writes at full speed. Its files hold 412.0 GB, 405.3 GB of \
          \them live data. Nothing waits to be compacted or flushed."
    it "writes the prices section in one-word booleans and a text, with these exact bytes" $ do
      let p = PriceHealth {ticker = PriceUp 42, history = PriceNotAsked}
      A.encode p
        `shouldBe` "{\"history\":{\"asked\":false},\"text\":\"The ticker of prices answered its last \
                   \request, 42 seconds ago. The history of prices has not been asked since the store \
                   \started.\",\"ticker\":{\"asked\":true,\"success-age\":42,\"up\":true}}"
      forM_ [PriceNotAsked, PriceUp 0, PriceDown Nothing, PriceDown (Just 7)] $ \t ->
        A.fromJSON (A.toJSON p {ticker = t}) `shouldBe` A.Success p {ticker = t}
      section "prices" bare `shouldBe` Nothing
    it "refuses a price service whose fields disagree, or that leaves one out" $
      forM_
        [ A.object ["asked" A..= False, "up" A..= False],
          A.object ["asked" A..= False, "success-age" A..= A.Null],
          A.object ["asked" A..= True, "up" A..= True, "success-age" A..= A.Null],
          A.object ["asked" A..= True, "up" A..= True],
          A.object ["asked" A..= True, "up" A..= False],
          A.object ["asked" A..= True, "success-age" A..= (3 :: Int)],
          A.object ["up" A..= True, "success-age" A..= (3 :: Int)]
        ]
        $ \v -> (A.fromJSON v :: A.Result PriceService) `shouldSatisfy` \case
          A.Error _ -> True
          A.Success _ -> False
    prop "never fails or passes the health for the prices, in any state of them" $ \h p ->
      isOK (h :: HealthCheck) {prices = p} === isOK h {prices = Nothing}
    it "says that stale prices do not fail the check, healthy or not" $ do
      let down = PriceHealth {ticker = PriceDown (Just 600), history = PriceNotAsked}
          up = PriceHealth {ticker = PriceUp 30, history = PriceDown Nothing}
      isOK bare {prices = Just down} `shouldBe` True
      healthText bare {prices = Just down}
        `shouldBe` "The store is healthy: it has every block of its node up to height 10. \
                   \Its prices are stale or missing: the price service failed its last request. \
                   \This does not fail the check."
      healthText bare {prices = Just down {ticker = PriceUp 5}} `shouldBe` healthText bare
      healthText bare {prices = Just up} `shouldBe` healthText bare {prices = Just down}
      healthText bare {prices = Just down, blocks = BlockHealth (Just 100) 10 2}
        `shouldSatisfy` T.isSuffixOf "This does not fail the check."
      priceText down
        `shouldBe` "The ticker of prices failed its last request; it last answered 10 minutes ago. \
                   \The history of prices has not been asked since the store started. \
                   \Its prices are stale or missing: the price service failed its last request. \
                   \This does not fail the check."
      priceText up
        `shouldSatisfy` T.isInfixOf "The history of prices failed its last request, and has not answered once"
    it "reads an answer from before prices, and leaves the rest of a new one as it was" $ do
      let p = PriceHealth {ticker = PriceUp 3, history = PriceUp 9}
      A.fromJSON (without "prices" (A.toJSON bare {prices = Just p})) `shouldBe` A.Success bare
      A.fromJSON (with "prices" A.Null (A.toJSON bare)) `shouldBe` A.Success bare
      without "prices" (A.toJSON bare {prices = Just p}) `shouldBe` A.toJSON bare
    it "says how the store stands with the mempool of its node, which is no check" $ do
      let behind = MempoolHealth {dirty = True, known = 3, held = 1, synced = False, primed = True}
      mempoolText mempoolFull `shouldBe` "The shared mempool holds what the node's holds."
      mempoolText behind
        `shouldBe` "Its mempool is not synced yet: it has not taken in all that it read of its node's mempool. \
                   \It may have missed some, and is about to read the node's mempool again. \
                   \3 transactions are on the way to the shared mempool, 1 held."
      isOK bare {mempool = Just behind} `shouldBe` True
      healthText bare {mempool = Just behind}
        `shouldBe` "The store is healthy: it has every block of its node up to height 10. \
                   \Its mempool is not synced yet: it has not taken in all that it read of its node's mempool."
      A.fromJSON (without "mempool" (A.toJSON bare {mempool = Just behind})) `shouldBe` A.Success bare
    it "is healthy at the head of the chain, whatever the state of the mempool" $ do
      -- no transaction for an hour, and more waiting than allowed: each
      -- check says so, and the store is healthy
      let quiet = bare {lastTx = TimeHealth 3600 300, pendingTxs = MaxHealth 20000 10000}
      isOK quiet.lastTx `shouldBe` False
      isOK quiet.pendingTxs `shouldBe` False
      isOK quiet `shouldBe` True
      healthText quiet `shouldBe` healthText bare
      -- behind on its blocks, it is not
      let HealthCheck {database = quietDatabase, ..} = quiet
      isOK HealthCheck {blocks = BlockHealth (Just 100) 10 2, database = quietDatabase, ..} `shouldBe` False
    it "says whether the mempool is dirty, synced and primed, in booleans, which are no check either" $ do
      let syncing = MempoolHealth {dirty = False, known = 60000, held = 20000, synced = False, primed = False}
      isOK bare {mempool = Just syncing} `shouldBe` True
      mempoolText syncing `shouldSatisfy` T.isInfixOf "Its mempool is not synced yet"
      mempoolText MempoolHealth {dirty = False, known = 60000, held = 20000, synced = True, primed = False}
        `shouldSatisfy` (not . T.isInfixOf "not synced")
      -- three booleans, each named by one word
      let field k = case A.toJSON syncing of
            A.Object o -> KeyMap.lookup k o
            _ -> Nothing
      mapM field ["dirty", "synced", "primed"] `shouldBe` Just (map A.Bool [False, False, False])
      field "sync" `shouldBe` Nothing
      A.fromJSON (A.toJSON syncing) `shouldBe` A.Success syncing
      -- a store from before the fields is refused, not read with a guess
      (A.fromJSON (without "synced" (A.toJSON syncing)) :: A.Result MempoolHealth) `shouldSatisfy` \case
        A.Error _ -> True
        A.Success _ -> False
    it "reads what a store wrote before the database had a check" $ do
      A.fromJSON (without "database" (A.toJSON bare {database = Just database})) `shouldBe` A.Success bare
    it "is healthy while it reorganises its chain, and says that it is reorganising" $ do
      let busy = bare {reorganising = True}
      isOK busy `shouldBe` True
      A.toJSON busy `shouldSatisfy` \case
        A.Object o -> KeyMap.lookup "reorganising" o == Just (A.Bool True)
        _ -> False
      healthText busy
        `shouldBe` "The store is healthy: it has every block of its node up to height 10. \
                   \It is reorganising its chain: requests wait until it is done, and its mempool fills again after."
      A.toJSON bare `shouldSatisfy` \case
        A.Object o -> KeyMap.lookup "reorganising" o == Just (A.Bool False)
        _ -> False

  -- Other programs read these formats: they must not change by accident.
  describe "Database statistics" $ do
    -- record updates of these fields would be ambiguous: other types have
    -- them, so the values are made with these
    let familyOf name levels live =
          DbFamilyStats
            { name,
              memtableBytes = Just 67108864,
              tableReaderBytes = Just 512000000,
              immutableMemtables = Just 0,
              pendingCompactionBytes = Just 0,
              liveDataBytes = live,
              sstFileBytes = Just 54000000000,
              filesPerLevel = levels,
              estimatedKeys = Just 1100000000
            }
        family = familyOf "tx" (Just [2, 10, 95, 820]) (Just 52000000000)
        statsOf families blockCache openFilesLimit =
          DbStats
            { families,
              blockCache,
              runningCompactions = Just 1,
              runningFlushes = Just 0,
              writeStopped = Just False,
              delayedWriteRate = Just 0,
              backgroundErrors = Just 0,
              openFilesLimit
            }
        cache = DbBlockCache (Just 4294967296) (Just 4200000000) (Just 1048576)
        twoOf f = statsOf [f, familyOf "default" (Just [0]) (Just 0)] cache (OpenFilesAtMost 5000)
        stats = twoOf family
        untexted = \case
          A.Object o -> A.Object (fmap untexted (KeyMap.delete "text" o))
          A.Array a -> A.Array (fmap untexted a)
          v -> v
        refused v = (A.fromJSON v :: A.Result DbStats) `shouldSatisfy` \case
          A.Error _ -> True
          A.Success _ -> False
        modify f = \case
          A.Object o -> A.Object (f o)
          v -> v
        adjust f k o = maybe o (\v -> KeyMap.insert k (f v) o) (KeyMap.lookup k o)
        inFamilies f = modify (adjust (\case A.Array a -> A.Array (fmap f a); v -> v) "families")
    it "reads a literal sample, totals included" $ do
      let literal =
            "{\"families\":[{\"name\":\"tx\",\"memtable-bytes\":100,\"table-reader-bytes\":20,\
            \\"immutable-memtables\":1,\"pending-compaction-bytes\":0,\"live-data-bytes\":900,\
            \\"sst-file-bytes\":1000,\"files-per-level\":[1,2],\"estimated-keys\":50}],\
            \\"total\":{\"memtable-bytes\":100,\"table-reader-bytes\":20,\"immutable-memtables\":1,\
            \\"pending-compaction-bytes\":0,\"live-data-bytes\":900,\"sst-file-bytes\":1000,\
            \\"table-files\":3,\"estimated-keys\":50,\"memory-bytes\":130},\
            \\"block-cache\":{\"capacity-bytes\":64,\"usage-bytes\":10,\"pinned-bytes\":null},\
            \\"running-compactions\":0,\"running-flushes\":0,\"write-stopped\":false,\
            \\"delayed-write-rate-bytes-per-second\":0,\"background-errors\":0,\
            \\"open-files-limit\":\"unlimited\"}"
          expected =
            DbStats
              { families =
                  [ DbFamilyStats
                      { name = "tx",
                        memtableBytes = Just 100,
                        tableReaderBytes = Just 20,
                        immutableMemtables = Just 1,
                        pendingCompactionBytes = Just 0,
                        liveDataBytes = Just 900,
                        sstFileBytes = Just 1000,
                        filesPerLevel = Just [1, 2],
                        estimatedKeys = Just 50
                      }
                  ],
                blockCache = DbBlockCache (Just 64) (Just 10) Nothing,
                runningCompactions = Just 0,
                runningFlushes = Just 0,
                writeStopped = Just False,
                delayedWriteRate = Just 0,
                backgroundErrors = Just 0,
                openFilesLimit = OpenFilesUnlimited
              }
      A.fromJSON (json literal) `shouldBe` A.Success expected
      -- the texts aside, which the next examples check
      untexted (A.toJSON expected) `shouldBe` json literal
    it "adds up the column families and the memory" $ do
      let t = dbTotals stats
      t.memtableBytes `shouldBe` Just (2 * 67108864)
      t.liveDataBytes `shouldBe` Just 52000000000
      t.tableFiles `shouldBe` Just 927
      t.memoryBytes `shouldBe` Just (2 * 67108864 + 2 * 512000000 + 4200000000)
      (dbTotals (statsOf [] cache OpenFilesUnlimited)).tableFiles `shouldBe` Just 0
    it "keeps a property that RocksDB does not give apart from 0" $ do
      let unknown = twoOf (familyOf "tx" (Just [1]) Nothing)
          t = dbTotals unknown
      -- a total without one of its parts is not known either
      t.liveDataBytes `shouldBe` Nothing
      t.sstFileBytes `shouldBe` Just 108000000000
      (dbTotals (statsOf [family] (DbBlockCache (Just 1) Nothing Nothing) OpenFilesUnlimited)).memoryBytes
        `shouldBe` Nothing
      A.fromJSON (A.toJSON unknown) `shouldBe` A.Success unknown
      A.toJSON unknown `shouldNotBe` A.toJSON (twoOf (familyOf "tx" (Just [1]) (Just 0)))
      case A.toJSON unknown of
        A.Object o ->
          (KeyMap.lookup "total" o >>= \case A.Object t' -> KeyMap.lookup "live-data-bytes" t'; _ -> Nothing)
            `shouldBe` Just A.Null
        _ -> expectationFailure "not an object"
    it "says in words what each part means" $ do
      familyText family
        `shouldBe` "Column family tx: memtables 64.0 MiB, table readers (indexes and filters) 488.2 MiB. \
                   \On disk, 50.2 GiB of table files in 927 files (2, 10, 95, 820 by level), live data 48.4 GiB. \
                   \About 1,100,000,000 keys. Nothing to compact. No full memtable waits to be flushed."
      blockCacheText cache
        `shouldBe` "Block cache: used 3.9 GiB of 4.0 GiB (97.7%), pinned by reads in progress 1.0 MiB."
      totalsText stats
        `shouldBe` "Memory of RocksDB outside the GHC heap: 4.9 GiB, of which memtables 128.0 MiB, \
                   \table readers 976.5 MiB and block cache 3.9 GiB. Table files: 100.5 GiB, live data 48.4 GiB. \
                   \927 table files, within the 5,000 open files allowed: all stay open."
      dbStatsText stats
        `shouldBe` "The database keeps up with the writes of the store. Writes go through at full speed. \
                   \Compaction has nothing to rewrite. Running now: 1 compaction and 0 flushes."
      -- the JSON carries them, beside the numbers
      case A.toJSON stats of
        A.Object o -> do
          KeyMap.lookup "text" o `shouldBe` Just (A.String (dbStatsText stats))
          (KeyMap.lookup "total" o >>= \case A.Object t -> KeyMap.lookup "text" t; _ -> Nothing)
            `shouldBe` Just (A.String (totalsText stats))
        _ -> expectationFailure "not an object"
    it "says what needs attention, and what is not known" $ do
      let sick =
            DbStats
              { families = [familyOf "tx" Nothing Nothing],
                blockCache = DbBlockCache (Just 0) Nothing Nothing,
                runningCompactions = Nothing,
                runningFlushes = Just 1,
                writeStopped = Just False,
                delayedWriteRate = Just 16777216,
                backgroundErrors = Just 2,
                openFilesLimit = OpenFilesAtMost 20
              }
      familyText (familyOf "tx" Nothing Nothing)
        `shouldBe` "Column family tx: memtables 64.0 MiB, table readers (indexes and filters) 488.2 MiB. \
                   \On disk, 50.2 GiB of table files, in a number of files not known, live data not known. \
                   \About 1,100,000,000 keys. Nothing to compact. No full memtable waits to be flushed."
      blockCacheText sick.blockCache
        `shouldBe` "Block cache: used not known of 0 bytes, pinned by reads in progress not known."
      totalsText sick
        `shouldBe` "Memory of RocksDB outside the GHC heap: not known, of which memtables 64.0 MiB, \
                   \table readers 488.2 MiB and block cache not known. Table files: 50.2 GiB, live data not known. \
                   \The number of table files is not known."
      dbStatsText sick
        `shouldBe` "The database needs attention. \
                   \RocksDB slows writes down to 16.0 MiB a second, to let compactions catch up. \
                   \Compaction has nothing to rewrite. \
                   \2 errors in the background since the database opened: RocksDB may refuse writes. \
                   \What runs now is not known."
      dbStatsText (statsOf [family] cache (OpenFilesAtMost 900))
        `shouldBe` "The database needs attention. Writes go through at full speed. Compaction has nothing to rewrite. \
                   \There are more table files than open files allowed: RocksDB closes and opens them again, \
                   \and reads their indexes and filters each time. Running now: 1 compaction and 0 flushes."
      totalsText (statsOf [family] cache (OpenFilesAtMost 900))
        `shouldSatisfy` T.isSuffixOf
          "927 table files, more than the 900 open files allowed: RocksDB closes some and opens them again."
      dbStatsText sick {writeStopped = Just True, delayedWriteRate = Nothing}
        `shouldBe` "The database needs attention. \
                   \RocksDB has stopped every write until compactions or flushes catch up: the store imports nothing. \
                   \Compaction has nothing to rewrite. \
                   \2 errors in the background since the database opened: RocksDB may refuse writes. \
                   \What runs now is not known."
      let late =
            DbFamilyStats
              { name = "unspent",
                memtableBytes = Just 0,
                tableReaderBytes = Just 0,
                immutableMemtables = Just 2,
                pendingCompactionBytes = Just 70000000000,
                liveDataBytes = Just 0,
                sstFileBytes = Just 0,
                filesPerLevel = Just [],
                estimatedKeys = Just 1
              }
      dbStatsText (statsOf [late] cache OpenFilesUnlimited)
        `shouldBe` "The database needs attention. Writes go through at full speed. \
                   \Compaction is far behind, with 65.1 GiB to rewrite. \
                   \Flushes are behind: full memtables wait in a column family. \
                   \Running now: 1 compaction and 0 flushes."
      dbStatsText sick {writeStopped = Nothing, delayedWriteRate = Just 0}
        `shouldSatisfy` T.isInfixOf "Whether writes are stopped or slowed down is not known."
    it "refuses a missing key, a wrong total, a family named twice, a bad number or limit" $ do
      let good = A.toJSON stats
      A.fromJSON good `shouldBe` A.Success stats
      refused (modify (KeyMap.delete "running-flushes") good)
      refused (inFamilies (modify (KeyMap.delete "estimated-keys")) good)
      refused (modify (adjust (modify (KeyMap.insert "table-files" (A.Number 1))) "total") good)
      refused (modify (KeyMap.delete "total") good)
      refused (A.toJSON (statsOf [family, family] cache OpenFilesUnlimited))
      refused (inFamilies (modify (KeyMap.insert "memtable-bytes" (A.Number (-1)))) good)
      refused (inFamilies (modify (KeyMap.insert "memtable-bytes" (A.Number 1.5))) good)
      refused (modify (KeyMap.insert "open-files-limit" (A.String "many")) good)
      refused (modify (KeyMap.insert "open-files-limit" (A.Number (-1))) good)
      let unlimited = statsOf [family] cache OpenFilesUnlimited
      A.fromJSON (A.toJSON unlimited) `shouldBe` A.Success unlimited

  describe "Wire format" $ do
    let txid = TxHash (sha256 B.empty)
        txidHex = "55b852781b9995a44c939b64e441ae2724b96f99c8f4fb9a141cfc9842c4b0e3"
        txidRaw = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        burn = fromJust (textToAddr btc "1111111111111111111114oLvT2")
    wire (BlockRef 100 2) "{\"height\":100,\"position\":2}" "01ffffff9bfffffffd"
    wire (MemRef 1700000000) "{\"mempool\":1700000000}" "00ffffffff9aac0eff"
    wire (Spender txid 3) ("{\"txid\":\"" <> txidHex <> "\",\"input\":3}") (txidRaw <> "00000003")
    wire
      (TxRef (BlockRef 100 2) txid)
      ("{\"block\":{\"height\":100,\"position\":2},\"txid\":\"" <> txidHex <> "\"}")
      ("01ffffff9bfffffffd" <> txidRaw)
    it "Balance" $
      marshalValue btc (Balance burn 1 2 3 4 5)
        `shouldBe` json
          "{\"address\":\"1111111111111111111114oLvT2\",\"confirmed\":1,\
          \\"unconfirmed\":2,\"utxo\":3,\"txs\":4,\"received\":5}"
    it "XPubSummary" $
      A.toJSON XPubSummary {confirmed = 1, unconfirmed = 2, received = 3, utxo = 4, change = 5, external = 6}
        `shouldBe` json
          "{\"balance\":{\"confirmed\":1,\"unconfirmed\":2,\"received\":3,\"utxo\":4},\
          \\"indices\":{\"change\":5,\"external\":6}}"

  describe "Blockchain.info helpers" $ do
    it "reads its request parameters" $ do
      let h = TxHash (sha256 B.empty)
          b = BlockHash (sha256 B.empty)
      parseBinfoTxId (txHashToHex h) `shouldBe` Just (BinfoTxIdHash h)
      parseBinfoTxId "8011147086339971" `shouldBe` Just (BinfoTxIdIndex 8011147086339971)
      parseBinfoTxId "nonsense" `shouldBe` Nothing
      parseBinfoBlockId (blockHashToHex b) `shouldBe` Just (BinfoBlockHash b)
      parseBinfoBlockId "100" `shouldBe` Just (BinfoBlockIndex 100)
      map parseBinfoFilter ["0", "1", "2", "3", "4", "5", "6", "7"]
        `shouldBe` [ Just BinfoFilterAll,
                     Just BinfoFilterSent,
                     Just BinfoFilterReceived,
                     Just BinfoFilterMoved,
                     Nothing,
                     Just BinfoFilterConfirmed,
                     Just BinfoFilterAll,
                     Just BinfoFilterMempool
                   ]
      map parseBinfoDate ["09-11-2026", "09/11/2026", "2026-11-09"]
        `shouldBe` [Just (BinfoDate 1794182400), Just (BinfoDate 1794182400), Nothing]
    it "numbers a transaction by the first bits of its hash" $ do
      let h = TxHash (sha256 B.empty)
      encodeBinfoTxId False h `shouldBe` BinfoTxIdHash h
      encodeBinfoTxId True h `shouldBe` BinfoTxIdIndex 8011147086339971
    it "writes values as signed big-endian hexadecimal" $
      map binfoHexValue [0, 1, 127, 128, 255, 256, 65535]
        `shouldBe` ["00", "01", "7f", "0080", "00ff", "0100", "00ffff"]
    it "reads addresses and xpubs separated by bars or commas" $
      forAll (vectorOf 3 (arbitraryAddress btc)) $ \as ->
        forAll (arbitraryXPubKey) $ \x ->
          let txt =
                mconcat [t <> sep | (a, sep) <- zip as ["|", ",", "|"], Just t <- [addrToText btc a]]
                  <> xPubExport btc x
           in parseBinfoAddr btc txt `shouldBe` Just (map BinfoAddr as <> [BinfoXpub x])
    it "refuses anything that is neither an address nor an xpub" $
      parseBinfoAddr btc "nonsense" `shouldBe` Nothing
    it "reads nothing from nothing" $
      parseBinfoAddr btc "" `shouldBe` Just []
    it "gives the next indices of an xpub and counts only payments to it" $
      forAll (arbitraryXPubSpec btc) $ \x ->
        forAll (vectorOf 3 (arbitraryAddress btc)) $ \as -> case as of
          [a1, a2, a3] ->
            let bal a r c = (zeroBalance a) {received = r, confirmed = c, txs = 1}
                xbals =
                  [ XPubBal [0, 4] (bal a1 100 60),
                    XPubBal [0, 1] (bal a2 50 0),
                    XPubBal [1, 2] (bal a3 30 30)
                  ]
             in case toBinfoAddrs HashMap.empty (HashMap.singleton x xbals) (HashMap.singleton x 7) of
                  [BinfoXPubBalance {..}] ->
                    (external, change, received, balance, sent, txs) `shouldBe` (5, 3, 150, 90, 60, 7)
                  bs -> expectationFailure ("not the balance of one xpub: " <> show bs)
          _ -> discard

  describe "Balances" $
    it "are null only when nothing ever touched the address" $
      forAll (arbitraryBalance btc) $ \b ->
        nullBalance b
          === (b.confirmed == 0 && b.unconfirmed == 0 && b.utxo == 0 && b.txs == 0 && b.received == 0)
          .&&. nullBalance (zeroBalance b.address)

  -- a SegWit address has no text form on Bitcoin Cash, and haskoin-core 3
  -- stopped the program for it: the JSON says null, or leaves the field out
  describe "An address with no text form on its network" $ do
    let (witness, net) = (WitnessPubKeyAddress, bch)
    it "has no text there, and the JSON of its fields is null or absent" $
      forAll arbitraryHash160 $ \h -> do
        let a = witness h
            b = zeroBalance a
            o = BinfoTxOutput 0 False 1 0 (BinfoTxIdIndex 0) B.empty [] (Just a) Nothing
        addrToText net a `shouldBe` Nothing
        marshalValue net b `shouldSatisfy` \case
          A.Object m -> KeyMap.lookup "address" m == Just A.Null
          _ -> False
        A.decode (encodingToLazyByteString (marshalEncoding net b))
          `shouldBe` Just (marshalValue net b)
        marshalValue net o `shouldSatisfy` \case
          A.Object m -> not (KeyMap.member "addr" m)
          _ -> False
        A.decode (encodingToLazyByteString (marshalEncoding net o))
          `shouldBe` Just (marshalValue net o)
    it "does not read back as an address" $
      forAll arbitraryHash160 $ \h ->
        parseMaybe (unmarshalValue net) (marshalValue net (zeroBalance (witness h)))
          `shouldBe` (Nothing :: Maybe Balance)

  describe "Tokens" $ do
    it "are read from the script field on Bitcoin Cash only" $
      forAll arbitraryTokenData $ \t ->
        forAll arbitraryBS1 $ \lock ->
          let script = maybe B.empty (<> lock) (encodeTokenPrefix t)
           in (scriptTokens bch script, scriptTokens btc script, scriptTokens bch lock)
                === (Just t, Nothing, Nothing)
    it "are in the JSON of an output on Bitcoin Cash, with null for none" $
      forAll arbitraryTokenData $ \t ->
        let script = fromMaybe B.empty (encodeTokenPrefix t) <> "\x51"
            out s = StoreOutput {value = 1, script = s, spender = Nothing, address = Nothing}
            field net s = case marshalValue net (out s) of
              A.Object o -> KeyMap.lookup "token" o
              _ -> Nothing
         in (field bch script, field bch "\x51", field btc script)
              === (Just (A.toJSON (Just t)), Just A.Null, Nothing)

  describe "Derivation types" $
    it "are named legacy, compat and segwit, and read normal as legacy" $ do
      map deriveTypeToText [DeriveNormal, DeriveP2SH, DeriveP2WPKH]
        `shouldBe` ["legacy", "compat", "segwit"]
      map textToDeriveType ["legacy", "normal", "compat", "segwit", "other", "Legacy"]
        `shouldBe` map Just [DeriveNormal, DeriveNormal, DeriveP2SH, DeriveP2WPKH]
          <> [Nothing, Nothing]

  describe "Coin instance of Unspent" $
    it "reads the input kind from the output script" $
      property $
        forAll (arbitraryScriptOutput btc) $ \so ->
          case encodeOutput so of
            Left _ -> discard
            Right script ->
              let u =
                    Unspent
                      { block = MemRef 0,
                        outpoint = OutPoint (TxHash z) 0,
                        value = 1,
                        script = runPutS (serialize script),
                        address = Nothing
                      }
               in coinInputKind u `shouldBe` expectedKind so
  describe "toTransaction" $ do
    -- The JSON of the only output of a transaction that pays 1000 satoshi
    -- to a script given in hex.
    let outputJson net scriptHex =
          let script = fromJust (decodeHex scriptHex)
              tx = Tx 2 [TxIn (OutPoint (TxHash z) 0) "" maxBound] [TxOut 1000 script] [] 0
              td =
                TxData
                  { block = MemRef 0,
                    tx = tx,
                    prevs = IntMap.empty,
                    deleted = False,
                    rbf = False,
                    timestamp = 0,
                    spenders = IntMap.empty
                  }
           in map (marshalValue net) (toTransaction net td).outputs
        -- Pay to witness public key hash, from the examples of BIP 173.
        p2wpkh = "0014751e76e8199196d454941c45d1b3a323f1433bd6"
        -- OP_HASH256, a push of 32 bytes, OP_EQUAL.
        hashLock = "aa20bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb87"
    it "computes the id, size, weight and witnesses of the transaction" $
      forAll (arbitraryTxData) $ \td ->
        let t = toTransaction btc td
            len :: Tx -> Int
            len = B.length . runPutS . serialize
            witless = let Tx {..} = td.tx in Tx {witness = [], ..}
            ws = take (length td.tx.inputs) (td.tx.witness <> repeat [])
         in (t.txid, t.size, t.weight, map (.witness) t.inputs)
              `shouldBe` ( txHash td.tx,
                           fromIntegral (len td.tx),
                           fromIntegral (len witless * 3 + len td.tx),
                           ws
                         )
    it "gives the same with the id given" $
      forAll (arbitraryTxData) $ \td ->
        toTransactionWithId btc (txHash td.tx) td `shouldBe` toTransaction btc td
    it "counts sizes as serializing does, with large counts and pushes" $
      -- counts and lengths of 253 and more take more than a byte
      forAll (arbitraryTxData) $ \td -> forAll (choose (0, 3)) $ \k ->
        let big = B.replicate (0xfc + k * 0x100) 0x51
            Tx {..} = td.tx
            grown = case outputs of
              TxOut v _ : os -> Tx {outputs = TxOut v big : os, ..}
              [] -> Tx {..}
            TxData {..} = td
            t = toTransaction btc TxData {tx = grown, ..}
         in t.size `shouldBe` fromIntegral (B.length (runPutS (serialize grown)))
    -- an output has an address only where the network has that kind
    forM_
      [ ("a SegWit output an address on Bitcoin", btc, p2wpkh, "\"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\"", ""),
        ("a SegWit-shaped output no address on Bitcoin Cash", bch, p2wpkh, "null", ",\"token\":null"),
        ("a 256-bit hash lock no address on Bitcoin", btc, hashLock, "null", "")
      ]
      $ \(what, net, script, addr, token) ->
        it ("gives " <> what) $
          outputJson net script
            `shouldBe` [ json
                           ( "{\"address\":"
                               <> addr
                               <> ",\"pkscript\":\""
                               <> BL.fromStrict (encodeUtf8 script)
                               <> "\",\"value\":1000,\"spent\":false,\"spender\":null"
                               <> token
                               <> "}"
                           )
                       ]
  where
    z = sha256 B.empty
    expectedKind = \case
      PayPK {} -> InputPK
      PayPKHash {} -> InputPKHash
      PayMulSig {keys, required} -> InputMulSig required (length keys)
      PayScriptHash {} -> InputNestedWitnessPKHash
      PayWitnessPKHash {} -> InputWitnessPKHash
      PayWitnessScriptHash {} -> InputWitnessMulSig 1 1
      PayWitness 1 bs | B.length bs == 32 -> InputTaproot
      _ -> InputPKHash

-- | A value has this JSON and these bytes.
wire :: (Show a, A.ToJSON a, Serial a) => a -> BL.ByteString -> Text -> Spec
wire x j h =
  it (takeWhile (/= ' ') (show x)) $ do
    A.toJSON x `shouldBe` json j
    encodeHex (runPutS (serialize x)) `shouldBe` h

-- | Read a JSON literal.
json :: BL.ByteString -> Value
json = fromJust . A.decode
