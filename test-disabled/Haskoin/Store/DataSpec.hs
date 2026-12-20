{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE NoFieldSelectors #-}

module Haskoin.Store.DataSpec (spec) where

import Control.Monad (forM_)
import Data.Aeson (Value)
import Data.Aeson qualified as A
import Data.Aeson.Encoding (encodingToLazyByteString)
import Data.Aeson.Key qualified as Key
import Data.Aeson.KeyMap qualified as KeyMap
import Data.Aeson.Types (parseMaybe)
import Data.ByteString qualified as B
import Data.ByteString.Lazy qualified as BL
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (Serial, serialize)
import Data.Default (def)
import Data.HashMap.Strict qualified as HashMap
import Data.IntMap qualified as IntMap
import Data.List qualified as L
import Data.Maybe (fromJust, fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (encodeUtf8)
import Data.Time.Clock (UTCTime)
import Data.Time.Clock.POSIX (posixSecondsToUTCTime)
import Data.Time.Format (defaultTimeLocale, formatTime)
import Data.Word (Word64)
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
    jsonLaws (arbitrary :: Gen Health)
    jsonLaws (arbitrary :: Gen Check)
    jsonLaws (arbitrary :: Gen ServiceHealth)
    jsonLaws (arbitrary :: Gen PreparationHealth)
    jsonLaws (arbitrary :: Gen NodeHealth)
    jsonLaws (arbitrary :: Gen BlocksHealth)
    jsonLaws (arbitrary :: Gen DatabaseHealth)
    jsonLaws (arbitrary :: Gen MempoolHealth)
    jsonLaws (arbitrary :: Gen FleetHealth)
    jsonLaws (arbitrary :: Gen PriceHealth)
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
    -- on every network of the chain, and not on mainnet only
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
    let balance =
          TokenBalance
            { address = PubKeyAddress (ripemd160 B.empty),
              category = TxHash (sha256 B.empty),
              confirmedTokens = 0,
              unconfirmedTokens = 0,
              nfts = 0,
              tokenUtxo = 0,
              tokenTxs = 0,
              receivedTokens = 0
            }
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
    let nodeUp =
          NodeHealth
            { rpc = True,
              zmq = True,
              synced = True,
              stop = Nothing,
              checking = Nothing,
              reorganising = False
            }
        -- record updates of these fields would be ambiguous: other checks
        -- have them, so the values are made with these
        offline =
          NodeHealth
            { rpc = False,
              zmq = True,
              synced = True,
              stop = Nothing,
              checking = Nothing,
              reorganising = False
            }
        blocksOf headers age = BlocksHealth {headers, blocks = 10, maxLag = 2, age, maxAge = Just 7200}
        blocksAt = blocksOf (Just 10) 5
        mempoolFull =
          MempoolHealth
            { synced = True,
              primed = True,
              restoring = False,
              dirty = False,
              known = 0,
              held = 0,
              pending = 0,
              maxPending = 100,
              age = 5,
              maxAge = 300
            }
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
        service = ServiceHealth {version = "3.0.0", net = "btc", time = 1700000000}
        well =
          [ serviceCheck service,
            nodeCheck nodeUp,
            blocksCheck blocksAt,
            databaseCheck database,
            mempoolCheck mempoolFull,
            fleetCheck FleetHealth {rebuilding = False, keeper = True, conflict = False, behind = False}
          ]
        keys = \case
          A.Object o -> map Key.toText (KeyMap.keys o)
          _ -> []
        dataOf c = case A.toJSON c of
          A.Object o -> KeyMap.lookup "data" o
          _ -> Nothing
        readCheck v = A.fromJSON v :: A.Result Check
        keyOf k = \case
          A.Object o -> KeyMap.lookup k o
          _ -> Nothing
        without k = \case
          A.Object o -> A.Object (KeyMap.delete k o)
          v -> v
        with k v = \case
          A.Object o -> A.Object (KeyMap.insert k v o)
          other -> other
        failed :: A.Result a -> Bool
        failed = \case
          A.Error _ -> True
          A.Success _ -> False
        checkJson kind ok degraded value =
          A.object
            [ "type" A..= (kind :: Text),
              "ok" A..= ok,
              "degraded" A..= degraded,
              "text" A..= ("Some words" :: Text),
              "data" A..= value
            ]
    prop "writes exactly ok, degraded, text and checks at the root, and five fields in each check" $ \h ->
      (L.sort (keys (A.toJSON (h :: Health))) === ["checks", "degraded", "ok", "text"])
        .&&. conjoin
          [ L.sort (keys (A.toJSON c)) === ["data", "degraded", "ok", "text", "type"]
          | c <- h.checks
          ]
    prop "is ok exactly when every check is, at the root and in the JSON" $ \cs ->
      let h = healthOf cs
       in h.ok === all (\c -> c.status /= Failing) cs
            .&&. keyOf "ok" (A.toJSON h) === Just (A.Bool h.ok)
    prop "is degraded exactly when it is ok and a check is degraded, at the root and in the JSON" $ \cs ->
      let h = healthOf cs
       in h.degraded === (h.ok && any (\c -> c.status == Degraded) cs)
            .&&. keyOf "degraded" (A.toJSON h) === Just (A.Bool h.degraded)
            .&&. (not h.ok ==> not h.degraded)
    it "reads the answer of a store that writes no degraded at the root" $
      let older =
            A.object
              [ "ok" A..= True,
                "text" A..= ("x" :: Text),
                "checks" A..= [checkJson "disk" True True (A.object [])]
              ]
       in fmap (.degraded) (A.fromJSON older :: A.Result Health) `shouldBe` A.Success True
    prop "writes the three states, and only them" $ \c ->
      (keyOf "ok" (A.toJSON c), keyOf "degraded" (A.toJSON c))
        === case (c :: Check).status of
          Passing -> (Just (A.Bool True), Just (A.Bool False))
          Degraded -> (Just (A.Bool True), Just (A.Bool True))
          Failing -> (Just (A.Bool False), Just (A.Bool False))
    it "reads ok false with degraded true as failing, the fourth combination" $
      fmap (.status) (readCheck (checkJson "disk" False True (A.object [])))
        `shouldBe` A.Success Failing
    prop "keeps a check of a type that it does not know, and writes it back as it was" $ \status ->
      forAll (elements ["disk", "peers", "a-new-check"]) $ \kind ->
        let value = A.object ["used" A..= (93 :: Int), "mounts" A..= ["/", "/var" :: Text]]
            c = Check {status, text = "The disk is nearly full.", detail = OtherDetail kind value}
         in A.fromJSON (A.toJSON c) === A.Success c
              .&&. dataOf c === Just value
    it "keeps a known type whose data it cannot read as another check, never refusing the answer" $ do
      let broken = A.object ["rpc" A..= True, "following" A..= False, "stop" A..= A.Null, "checking" A..= A.Null]
          answer =
            A.object
              ["ok" A..= False, "text" A..= ("x" :: Text), "checks" A..= [checkJson "node" False False broken]]
      fmap (map (.detail) . (.checks)) (A.fromJSON answer :: A.Result Health)
        `shouldBe` A.Success [OtherDetail "node" broken]
    it "reads a known check that has fields it does not know, and ignores them" $ do
      let newer = case A.toJSON nodeUp of
            A.Object o -> A.Object (KeyMap.insert "uptime" (A.Number 300) o)
            v -> v
      fmap (.detail) (readCheck (checkJson "node" True False newer)) `shouldBe` A.Success (NodeDetail nodeUp)
    it "reads an answer whose root has a field it does not know" $ do
      let h = healthOf well
          newer = case A.toJSON h of
            A.Object o -> A.Object (KeyMap.insert "region" (A.String "eu") o)
            v -> v
      A.fromJSON newer `shouldBe` A.Success h
    it "makes the data of each check an object, with the fields of its type" $ do
      dataOf (serviceCheck service)
        `shouldBe` Just (json "{\"version\":\"3.0.0\",\"net\":\"btc\",\"time\":\"2023-11-14T22:13:20Z\"}")
      dataOf (fleetCheck FleetHealth {rebuilding = True, keeper = False, conflict = False, behind = True})
        `shouldBe` Just (json "{\"rebuilding\":true,\"keeper\":false,\"conflict\":false,\"behind\":true}")
      dataOf (blocksCheck blocksAt)
        `shouldBe` Just (json "{\"headers\":10,\"blocks\":10,\"lag\":0,\"max-lag\":2,\"age\":5,\"max-age\":7200}")
    it "writes the time of the service in ISO 8601, and refuses one that is not" $ do
      (serviceCheck service).text `shouldBe` "Haskoin Store 3.0.0 on btc, at 2023-11-14T22:13:20Z."
      (A.fromJSON (json "{\"version\":\"3.0.0\",\"net\":\"btc\",\"time\":\"yesterday\"}") :: A.Result ServiceHealth)
        `shouldSatisfy` failed
    prop "reads the time of the service back, whatever it is" $ \s ->
      A.fromJSON (A.toJSON s) === A.Success (s :: ServiceHealth)

    it "says that all is well, how far the store has the chain, and what it does" $ do
      (healthOf well).text `shouldBe` "Healthy. It has every block of its node up to height 10."
      let rebuilding = FleetHealth {rebuilding = True, keeper = False, conflict = False, behind = False}
          filling = healthOf (well <> [fleetCheck rebuilding])
      -- a fleet that fills its mempool again is degraded, and still healthy
      filling.ok `shouldBe` True
      filling.text
        `shouldBe` "Healthy, degraded (fleet). The store is not the keeper of its fleet. \
                   \The shared mempool is filling again from the keeper's node: answers show only part of \
                   \the mempool until it is full."
      let reorganising = nodeCheck nodeUp {reorganising = True}
      (healthOf (well <> [reorganising])).text
        `shouldBe` "Healthy. It has every block of its node up to height 10. It is reorganising its chain."
      (healthOf [serviceCheck service]).text `shouldBe` "Healthy. Every check passes."
    it "says what fails first, and names what is degraded" $ do
      let down = PriceHealth {ticker = PriceDown (Just 600), history = PriceNotAsked}
          sick = well <> [pricesCheck down, nodeCheck offline]
      (healthOf sick).ok `shouldBe` False
      (healthOf sick).text
        `shouldBe` "Not healthy (failing: node; degraded: prices). \
                   \The node does not answer its RPC: the store can read nothing more from it until it does."
      (healthOf (well <> [pricesCheck down])).ok `shouldBe` True
      (healthOf (well <> [pricesCheck down])).text
        `shouldBe` "Healthy, degraded (prices). \
                   \The prices are stale or missing: the price service failed its last request. \
                   \The ticker of prices failed its last request; it last answered 10 minutes ago. \
                   \The history of prices has not been asked since the store started."
    it "counts a check of a type that it does not know, by its status" $ do
      let other = Check {status = Failing, text = "The disk is full.", detail = OtherDetail "disk" (A.object [])}
      (healthOf (well <> [other])).ok `shouldBe` False
      (healthOf (well <> [other])).text `shouldBe` "Not healthy (failing: disk). The disk is full."

    it "fails the node when any of its four checks fails, and says it first" $ do
      forM_
        [ offline,
          nodeUp {zmq = False},
          NodeHealth {rpc = True, zmq = True, synced = False, stop = Nothing, checking = Nothing, reorganising = False},
          nodeUp {stop = Just "the node is pruned"}
        ]
        $ \n -> (nodeCheck n).status `shouldBe` Failing
      (nodeCheck nodeUp {reorganising = True}).status `shouldBe` Passing
      (nodeCheck nodeUp).text
        `shouldBe` "The store follows its node: the node answers its RPC, its ZeroMQ messages arrive, \
                   \and it is out of its initial block download."
      (nodeCheck nodeUp {zmq = False, reorganising = True}).text
        `shouldBe` "The ZeroMQ messages of the node do not arrive: \
                   \the store does not hear of new blocks and transactions until they do. \
                   \The store is taking in a reorganisation of its node's chain: requests go on, from the fleet tip."
      (nodeCheck nodeUp {stop = Just "the node is pruned"}).text
        `shouldSatisfy` T.isPrefixOf
          "The store no longer follows the node's chain: \
          \its follower has stopped, and it takes no new block. Reason: the node is pruned"
    it "says the first check of the chain as a step of a start, and not as a stop" $ do
      let checkingNow = nodeUp {checking = Just (500, 2100)}
          said = (nodeCheck checkingNow).text
      (nodeCheck checkingNow).status `shouldBe` Failing
      said
        `shouldBe` "The store is not following its node yet: it is checking where the node's files hold \
                   \the blocks of its chain, at block 500 of 2100. \
                   \It is a step of every start, and it takes no more than a minute or so on a main network."
      said `shouldBe` checkingText 500 2100
      said `shouldSatisfy` (not . T.isInfixOf "no longer follows")
      -- what else is wrong with the node is said after it
      (nodeCheck checkingNow {zmq = False}).text
        `shouldBe` T.unwords
          [ checkingText 500 2100,
            "The ZeroMQ messages of the node do not arrive: \
            \the store does not hear of new blocks and transactions until they do."
          ]
      -- a node that does not answer is the cause, said first, and the
      -- check waits for it: the store cannot be checking yet
      (nodeCheck checkingNow {rpc = False, zmq = False}).text
        `shouldBe` T.unwords
          [ "The node does not answer its RPC: the store can read nothing more from it until it does.",
            checkDueText,
            "The ZeroMQ messages of the node do not arrive: \
            \the store does not hear of new blocks and transactions until they do."
          ]
      -- a stop is the worse: with both, only the stop is said
      (nodeCheck checkingNow {stop = Just "the node is pruned"}).text
        `shouldSatisfy` T.isPrefixOf "The store no longer follows the node's chain"
      (nodeCheck checkingNow {stop = Just "the node is pruned"}).text
        `shouldSatisfy` (not . T.isInfixOf "not following its node yet")
    it "writes the first check of the chain as done and total, and holds following to stop and checking" $ do
      let checkingNow = nodeUp {checking = Just (500, 2100)}
          refused v = (A.fromJSON v :: A.Result NodeHealth) `shouldSatisfy` failed
      A.toJSON checkingNow
        `shouldBe` json
          "{\"rpc\":true,\"zmq\":true,\"synced\":true,\"following\":false,\"stop\":null,\
          \\"checking\":{\"done\":500,\"total\":2100},\"reorganising\":false}"
      following checkingNow `shouldBe` False
      following nodeUp `shouldBe` True
      A.fromJSON (A.toJSON checkingNow) `shouldBe` A.Success checkingNow
      keyOf "checking" (A.toJSON nodeUp) `shouldBe` Just A.Null
      refused (with "following" (A.Bool True) (A.toJSON checkingNow))
      refused (with "following" (A.Bool False) (A.toJSON nodeUp))
      refused (with "checking" (A.object ["done" A..= (1 :: Int), "total" A..= (2 :: Int)]) (A.toJSON nodeUp))
      refused (without "checking" (A.toJSON nodeUp))
      refused (with "checking" (A.object ["done" A..= (1 :: Int)]) (A.toJSON checkingNow))
    it "writes following and stop of the node together, in one-word booleans, and refuses them apart" $ do
      let stopped = nodeUp {stop = Just "the node is pruned"}
          refused v = (A.fromJSON v :: A.Result NodeHealth) `shouldSatisfy` failed
      A.toJSON nodeUp
        `shouldBe` json
          "{\"rpc\":true,\"zmq\":true,\"synced\":true,\"following\":true,\"stop\":null,\
          \\"checking\":null,\"reorganising\":false}"
      keyOf "stop" (A.toJSON stopped) `shouldBe` Just (A.String "the node is pruned")
      keyOf "following" (A.toJSON stopped) `shouldBe` Just (A.Bool False)
      following stopped `shouldBe` False
      A.fromJSON (A.toJSON stopped) `shouldBe` A.Success stopped
      refused (with "stop" (A.String "a reason") (A.toJSON nodeUp))
      refused (with "stop" A.Null (A.toJSON stopped))
      refused (without "stop" (A.toJSON nodeUp))
      refused (without "reorganising" (A.toJSON nodeUp))

    it "fails the blocks when the store is too far behind, the best header is unknown, or too old" $ do
      let status b = (blocksCheck b).status
      status blocksAt `shouldBe` Passing
      status (blocksOf (Just 12) 5) `shouldBe` Passing
      status (blocksOf (Just 13) 5) `shouldBe` Failing
      status (blocksOf Nothing 5) `shouldBe` Failing
      status (blocksOf (Just 10) 7201) `shouldBe` Failing
      status (blocksOf (Just 10) (-24)) `shouldBe` Passing
    it "says what fails of the blocks first, and writes null for a lag not known" $ do
      (blocksCheck blocksAt).text
        `shouldBe` "The database has every block up to the best header, at height 10. \
                   \The best header is 5 seconds old, within the 2 hours allowed."
      (blocksCheck (blocksOf (Just 100) 5)).text
        `shouldBe` "The database is 90 blocks behind the best header, at height 100, more than the 2 allowed: \
                   \the store is syncing, or cannot import blocks fast enough. \
                   \The best header is 5 seconds old, within the 2 hours allowed."
      (blocksCheck (blocksOf (Just 10) 14400)).text
        `shouldBe` "The best header is 4 hours old, more than the 2 hours allowed: \
                   \the node may be stuck or behind, or the network has found no block for that long. \
                   \The database has every block up to the best header, at height 10."
      (blocksCheck (blocksOf Nothing 5)).text
        `shouldSatisfy` T.isPrefixOf
          "The best block of the node is not known yet: \
          \the store has not heard it from its node since it started."
      (blocksCheck (blocksOf (Just 10) (-24))).text
        `shouldSatisfy` T.isSuffixOf "The best header is new, within the 2 hours allowed."
      keyOf "lag" (A.toJSON (blocksOf Nothing 5)) `shouldBe` Just A.Null
      A.fromJSON (A.toJSON (blocksOf Nothing 5)) `shouldBe` A.Success (blocksOf Nothing 5)
      (A.fromJSON (without "headers" (A.toJSON blocksAt)) :: A.Result BlocksHealth) `shouldSatisfy` failed

    it "has no age limit when max-age is Nothing, written -1, and refuses other negatives" $ do
      let unlimited age = BlocksHealth {headers = Just 10, blocks = 10, maxLag = 2, age, maxAge = Nothing}
          withMaxAge n = case A.toJSON blocksAt of
            A.Object o -> A.Object (KeyMap.insert "max-age" (A.Number n) o)
            v -> v
      keyOf "max-age" (A.toJSON (unlimited 5)) `shouldBe` Just (A.Number (-1))
      A.fromJSON (A.toJSON (unlimited 5)) `shouldBe` A.Success (unlimited 5)
      A.fromJSON (withMaxAge (-1)) `shouldBe` A.Success (unlimited 5)
      (A.fromJSON (withMaxAge (-2)) :: A.Result BlocksHealth) `shouldSatisfy` failed
      (A.fromJSON (withMaxAge 18446744073709551616) :: A.Result BlocksHealth) `shouldSatisfy` failed
      let zero = BlocksHealth {headers = Just 10, blocks = 10, maxLag = 2, age = 5, maxAge = Just 0}
      (A.fromJSON (withMaxAge 0) :: A.Result BlocksHealth) `shouldBe` A.Success zero
      forM_ [5, 1000000000] $ \age -> (blocksCheck (unlimited age)).status `shouldBe` Passing
      (blocksCheck (unlimited 14400)).text
        `shouldBe` "The database has every block up to the best header, at height 10. \
                   \The best header is 4 hours old, with no age limit."
    it "names the height of the store in the healthy text, and how far it is behind" $ do
      let at h b = BlocksHealth {headers = Just h, blocks = b, maxLag = 3, age = 5, maxAge = Just 7200}
          text h b = (healthOf [blocksCheck (at h b)]).text
      text 10 10 `shouldBe` "Healthy. It has every block of its node up to height 10."
      text 10 11 `shouldBe` "Healthy. It has every block of its node up to height 11."
      text 11 10 `shouldBe` "Healthy. It has the blocks of its node up to height 10, 1 behind its best block at 11."
      text 13 10 `shouldBe` "Healthy. It has the blocks of its node up to height 10, 3 behind its best block at 13."
      (healthOf [blocksCheck (at 14 10)]).ok `shouldBe` False
    prop "writes the time as formatTime does, to the second" $
      forAll (choose (0, 400000000000)) $ \s ->
        keyOf "time" (A.toJSON (ServiceHealth {version = "3.0.0", net = "btc", time = s}))
          === Just (A.String (T.pack (formatTime defaultTimeLocale isoFormat (secondsTime s))))

    it "fails the database when writes stop or are not known, and is degraded when they are slow or erred" $ do
      let status d = (databaseCheck d).status
      status database `shouldBe` Passing
      status database {writes = Just WritesDelayed} `shouldBe` Degraded
      status database {errors = Just 2} `shouldBe` Degraded
      status database {writes = Just WritesStopped} `shouldBe` Failing
      status database {writes = Just WritesStopped, errors = Just 2} `shouldBe` Failing
      status database {writes = Nothing} `shouldBe` Failing
      status database {size = Nothing, liveData = Nothing, errors = Nothing} `shouldBe` Passing
    it "says in words what RocksDB does, the errors first after the writes, and what is not known" $ do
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
          busy =
            database
              { pendingCompaction = Just 1234567890123,
                compactions = Just 3,
                flushes = Just 0,
                memtables = Just 2
              }
      (databaseCheck database).text
        `shouldBe` "RocksDB writes at full speed. Its files hold 70.0 GB, 69.0 GB of them live data. 1 flush running."
      (databaseCheck unknown).text
        `shouldBe` "RocksDB does not say whether it stops or slows down writes: \
                   \the store cannot tell whether it imports blocks. The size of its files is not known. \
                   \Nothing waits to be compacted or flushed. Not known: the bytes to compact, \
                   \the compactions running, the flushes running, the full tables in memory, \
                   \the errors in the background."
      (databaseCheck database {errors = Just 2, writes = Just WritesDelayed, delayedWriteRate = Just 16000000}).text
        `shouldBe` "RocksDB delays writes to 16.0 MB a second, to let compactions catch up. \
                   \2 errors in the background since the database opened: see the log of the store. \
                   \Its files hold 70.0 GB, 69.0 GB of them live data. 1 flush running."
      (databaseCheck busy).text
        `shouldBe` "RocksDB writes at full speed. Its files hold 70.0 GB, 69.0 GB of them live data. \
                   \1.2 TB to compact, 3 compactions running, 2 full tables in memory to flush."
      (databaseCheck database {size = Just 0, liveData = Just 0, flushes = Just 0}).text
        `shouldBe` "RocksDB writes at full speed. The database has written no files yet: \
                   \what it holds is in memory. Nothing waits to be compacted or flushed."
      (databaseCheck database {liveData = Nothing}).text
        `shouldSatisfy` T.isInfixOf "Its files hold 70.0 GB, live data not known."
      -- null in the JSON, never 0, and read back; a key left out is refused
      A.fromJSON (A.toJSON unknown) `shouldBe` A.Success unknown
      keyOf "size-bytes" (A.toJSON unknown) `shouldBe` Just A.Null
      (A.fromJSON (without "size-bytes" (A.toJSON database)) :: A.Result DatabaseHealth) `shouldSatisfy` failed

    prop "never fails the mempool, in any state of it" $ \m ->
      (mempoolCheck m).status =/= Failing
    it "is degraded when no transaction came for too long, or too many wait, and says it first" $ do
      let quiet =
            MempoolHealth
              { synced = True,
                primed = True,
                restoring = False,
                dirty = False,
                known = 0,
                held = 0,
                pending = 0,
                maxPending = 100,
                age = 3600,
                maxAge = 300
              }
          crowded = mempoolFull {pending = 20000, maxPending = 10000}
          behind =
            MempoolHealth
              { synced = False,
                primed = True,
                restoring = False,
                dirty = True,
                known = 3,
                held = 1,
                pending = 2,
                maxPending = 100,
                age = 5,
                maxAge = 300
              }
      map (\m -> (mempoolCheck m).status) [mempoolFull, quiet, crowded, behind]
        `shouldBe` [Passing, Degraded, Degraded, Passing]
      (mempoolCheck mempoolFull).text `shouldBe` "The shared mempool holds what the node's holds."
      (mempoolCheck quiet).text
        `shouldBe` "No transaction or block came for 1 hour, more than the 5 minutes allowed: \
                   \the store may hear nothing from its node. The shared mempool holds what the node's holds."
      (mempoolCheck crowded).text
        `shouldBe` "20,000 transactions are waiting to be imported, more than the 10,000 allowed: \
                   \the node does not give what the store asks for, or the store cannot take it in fast enough. \
                   \The shared mempool holds what the node's holds."
      (mempoolCheck behind).text
        `shouldBe` "Its mempool is not synced yet: it has not taken in all that it read of its node's mempool. \
                   \It may have missed some, and is about to read the node's mempool again. \
                   \3 transactions are on the way to the shared mempool, 1 held. \
                   \2 transactions are waiting to be imported, within the 100 allowed."
      (healthOf (well <> [mempoolCheck behind])).text
        `shouldBe` "Healthy. It has every block of its node up to height 10. \
                   \Its mempool is not synced yet: it has not taken in all that it read of its node's mempool."
      map (\k -> keyOf k (A.toJSON behind)) ["synced", "primed", "restoring", "dirty"]
        `shouldBe` map (Just . A.Bool) [False, True, False, True]
    it "says when a reorganisation left the mempool short, and refuses health that leaves it out" $ do
      let short =
            MempoolHealth
              { synced = False,
                primed = True,
                restoring = True,
                dirty = False,
                known = 0,
                held = 0,
                pending = 0,
                maxPending = 100,
                age = 5,
                maxAge = 300
              }
      (mempoolCheck short).status `shouldBe` Passing
      (mempoolCheck short).text
        `shouldBe` "Its mempool is not synced yet: it has not taken in all that it read of its node's mempool. \
                   \A reorganisation of the chain took transactions out of it, \
                   \and it has not taken back yet all that the node kept."
      (healthOf (well <> [mempoolCheck short])).text
        `shouldBe` "Healthy. It has every block of its node up to height 10. \
                   \Its mempool is not synced yet: it has not taken in all that it read of its node's mempool. \
                   \A reorganisation of the chain took transactions out of it, \
                   \and it has not taken back yet all that the node kept."
      keyOf "restoring" (A.toJSON short) `shouldBe` Just (A.Bool True)
      A.fromJSON (A.toJSON short) `shouldBe` A.Success short
      (A.fromJSON (without "restoring" (A.toJSON short)) :: A.Result MempoolHealth) `shouldSatisfy` failed

    prop "never fails the prices, and is degraded exactly when a last request failed" $ \p ->
      (pricesCheck p).status === if priceUnavailable p then Degraded else Passing
    it "writes the prices in one-word booleans, with these exact bytes" $ do
      let p = PriceHealth {ticker = PriceUp 42, history = PriceNotAsked}
      A.encode p
        `shouldBe` "{\"ticker\":{\"asked\":true,\"success-age\":42,\"up\":true},\"history\":{\"asked\":false}}"
      forM_ [PriceNotAsked, PriceUp 0, PriceDown Nothing, PriceDown (Just 7)] $ \t ->
        A.fromJSON (A.toJSON p {ticker = t}) `shouldBe` A.Success p {ticker = t}
      (pricesCheck p).text
        `shouldBe` "The ticker of prices answered its last request, 42 seconds ago. \
                   \The history of prices has not been asked since the store started."
      (pricesCheck p {history = PriceDown Nothing}).text
        `shouldSatisfy` T.isInfixOf "The history of prices failed its last request, and has not answered once"
    it "refuses a price service whose fields disagree, or that leaves one out"
      $ forM_
        [ A.object ["asked" A..= False, "up" A..= False],
          A.object ["asked" A..= False, "success-age" A..= A.Null],
          A.object ["asked" A..= True, "up" A..= True, "success-age" A..= A.Null],
          A.object ["asked" A..= True, "up" A..= True],
          A.object ["asked" A..= True, "up" A..= False],
          A.object ["asked" A..= True, "success-age" A..= (3 :: Int)],
          A.object ["up" A..= True, "success-age" A..= (3 :: Int)]
        ]
      $ \v -> (A.fromJSON v :: A.Result PriceService) `shouldSatisfy` failed

    it "passes the fleet, says whether the store keeps it, and is degraded while the shared mempool fills again" $ do
      let f = FleetHealth {rebuilding = True, keeper = True, conflict = False, behind = False}
      (fleetCheck f).status `shouldBe` Degraded
      (fleetCheck f).text
        `shouldBe` "The store is the keeper of its fleet: it writes the shared mempool and moves the fleet tip. \
                   \The shared mempool is filling again from the keeper's node: answers show only part of \
                   \the mempool until it is full."
      (fleetCheck f {rebuilding = False}).status `shouldBe` Passing
      (fleetCheck f {rebuilding = False, keeper = False}).text `shouldBe` "The store is not the keeper of its fleet."
      -- what fails comes before what degrades
      (fleetCheck f {behind = True}).status `shouldBe` Failing
    it "fails a store whose node is in conflict with the keeper's next block, or behind it, and says why first" $ do
      let f = FleetHealth {rebuilding = False, keeper = False, conflict = True, behind = False}
      (fleetCheck f).status `shouldBe` Failing
      (fleetCheck f).text
        `shouldBe` "Its node follows another chain than the block that the keeper of its fleet holds next, \
                   \with at least as much work: it does not answer for the fleet until its node or the keeper's \
                   \takes the other's chain. The store is not the keeper of its fleet."
      (fleetCheck f {conflict = False, behind = True}).status `shouldBe` Failing
      (fleetCheck f {conflict = False, behind = True}).text
        `shouldBe` "Its node is two blocks or more behind the block that the keeper of its fleet holds next: \
                   \it does not answer for the fleet until its node catches up. \
                   \The store is not the keeper of its fleet."

    it "fails a store that prepares, and says what it does and why it builds again" $ do
      let p =
            PreparationHealth
              { phase = PrepareWaitingForDownload,
                rpc = True,
                synced = False,
                headers = Just 900000,
                blocks = Just 812000,
                index = Nothing,
                step = Nothing,
                problem = Nothing,
                rebuild = Just "A bootstrap started and did not end"
              }
      (preparationCheck p).status `shouldBe` Failing
      (preparationCheck p).text
        `shouldBe` "The store is not ready: it waits for its node's initial block download to end, \
                   \at block 812,000 of 900,000 headers. \
                   \The database is built again: A bootstrap started and did not end."
      (preparationCheck p {phase = PrepareBootstrap, step = Just "scanning the blocks", rebuild = Nothing}).text
        `shouldBe` "The store is not ready: it builds its database by the bootstrap: scanning the blocks."
      (preparationCheck p {phase = PrepareWaitingForIndex, index = Just 500000, rebuild = Nothing}).text
        `shouldBe` "The store is not ready: it waits for its node's index of coin statistics, \
                   \at block 500,000 of 812,000 blocks, before it builds its database by the bootstrap."
      (preparationCheck p {phase = PrepareWaitingForNode, problem = Just "Cannot connect.", rebuild = Nothing}).text
        `shouldBe` "The store is not ready: it waits for its node to answer: Cannot connect."
      keyOf "phase" (A.toJSON p) `shouldBe` Just (A.String "waiting-for-download")
      (healthOf [serviceCheck service, preparationCheck p]).ok `shouldBe` False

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
        refused v =
          (A.fromJSON v :: A.Result DbStats) `shouldSatisfy` \case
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
      parseBinfoBlockId "00000000000000000000000000000000000000000000000000000000000000100"
        `shouldBe` Just (BinfoBlockIndex 100)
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

  -- a SegWit address has no text form on Bitcoin Cash: the JSON says null,
  -- or leaves the field out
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

  describe "Derivation types" $ do
    it "are named legacy, compat, segwit and taproot, and read normal as legacy" $ do
      map deriveTypeToText [minBound .. maxBound]
        `shouldBe` ["legacy", "compat", "segwit", "taproot"]
      map textToDeriveType ["legacy", "normal", "compat", "segwit", "taproot", "other", "Legacy", "p2tr"]
        `shouldBe` map Just [DeriveNormal, DeriveNormal, DeriveP2SH, DeriveP2WPKH, DeriveP2TR]
          <> [Nothing, Nothing, Nothing]
    it "are the tags 0 to 3 in binary, in the order of the kinds" $
      -- a store names the entries of its cache by these bytes: a kind
      -- keeps its tag
      map encodeSerial [DeriveNormal, DeriveP2SH, DeriveP2WPKH, DeriveP2TR]
        `shouldBe` map B.singleton [0, 1, 2, 3]

  describe "Required fields of JSON" $ do
    -- the store writes each of these, so a reader refuses a value without
    let without :: (MarshalJSON Network a, Show a) => Gen a -> [Text] -> Property
        without gen keys = forAll gen $ \x ->
          let value = marshalValue btc x
              parsed v = fmap (`asTypeOf` x) (parseMaybe (unmarshalValue btc) v)
              lacking k = case value of
                A.Object o -> A.Object (KeyMap.delete (Key.fromText k) o)
                v -> v
           in conjoin (isJust (parsed value) : [isNothing (parsed (lacking k)) | k <- keys])
        isJust = maybe False (const True)
        isNothing = not . isJust
    it "are rbf and weight of a transaction" $
      property (without (arbitraryTransaction btc) ["rbf", "weight"])
    it "is the witness of an input" $
      property (without (arbitraryStoreInput btc) ["witness"])
    it "are tweak and flags of a filter" $
      property (without (EventFilterLoad <$> arbitraryBloomFilter) ["tweak", "flags"])
    it "is derive of a key to watch" $
      property (without (EventWatchXPub <$> arbitraryXPubSpec btc) ["derive"])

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

-- | The format of a time in a health report, for 'formatTime'.
isoFormat :: String
isoFormat = "%Y-%m-%dT%H:%M:%SZ"

-- | A count of seconds since 1970 as a time.
secondsTime :: Word64 -> UTCTime
secondsTime = posixSecondsToUTCTime . fromIntegral
