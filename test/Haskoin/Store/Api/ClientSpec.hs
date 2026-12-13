{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The client of the store's API, "Haskoin.Store.Api.Client", against a
-- real server: warpy-server serves every endpoint of "Haskoin.Store.Api" on
-- a Unix socket, each with an answer generated for it, and records what it
-- was asked. Each endpoint is called once; the answer must decode to what
-- the server was given, and the server must have read the input that the
-- client sent.
module Haskoin.Store.Api.ClientSpec (spec) where

import Control.Concurrent (forkIO, killThread)
import Control.Exception (bracket)
import Data.Aeson qualified as A
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.HashMap.Strict qualified as HashMap
import Data.IORef (IORef, atomicModifyIORef', modifyIORef', newIORef, readIORef, writeIORef)
import Data.Maybe (isJust)
import Data.Text qualified as T
import Data.Time (fromGregorian)
import Data.Word (Word32)
import Haskoin
import Haskoin.Store.Api.Addresses
import Haskoin.Store.Api.Binfo
import Haskoin.Store.Api.Binfo.Query qualified as Q
import Haskoin.Store.Api.Blocks
import Haskoin.Store.Api.Client
import Haskoin.Store.Api.Common (unknownLimits)
import Haskoin.Store.Api.Docs (storeInfo)
import Haskoin.Store.Api.Errors (ApiError (..), storeErrors)
import Haskoin.Store.Api.Events
import Haskoin.Store.Api.Health
import Haskoin.Store.Api.Mempool
import Haskoin.Store.Api.Transactions
import Haskoin.Store.Api.XPubs
import Haskoin.Store.Data
import Haskoin.Store.Gen
import Haskoin.Store.WebCommon
import Haskoin.Util.Arbitrary
import Network.HTTP.Types (status429)
import Network.Socket qualified as S
import Network.Wai qualified as Wai
import Network.Wai.Handler.Warp qualified as Warp
import System.IO.Temp (withSystemTempDirectory)
import Test.Hspec
import Test.QuickCheck (Gen, arbitrary, generate, listOf, suchThat)
import Warpy.Client (TransportSettings (..))
import Warpy.Endpoint (Endpoint)
import Warpy.Error (Failure (..))
import Warpy.Server (Route, application, defaultSettings, serve, serveSocket)
import Warpy.Socket (Channel (..))
import Warpy.Stream (Part (..), Stream, Whole, streamOf)

-- | The network of the server.
net :: Network
net = bch

-- | An endpoint, its input and the answer of the server, how the client
-- reads it and what it must read.
data Case = forall i o x. (Eq i, Show i, Eq x, Show x) => Case
  { name :: String,
    endpoint :: Endpoint i o,
    input :: i,
    output :: o,
    reading :: StoreClient -> Endpoint i o -> i -> IO (Either StoreFailure x),
    expected :: x
  }

-- | A case of an endpoint that answers one value.
fresh :: (Eq i, Show i, Eq o, Show o, Whole o) => String -> Endpoint i o -> i -> o -> Case
fresh n e i o = Case n e i o storeCall o

-- | 'fresh' for an endpoint that streams a list: the server sends the
-- items, which the client reads whole.
freshList :: (Eq i, Show i, Eq a, Show a) => String -> Endpoint i (Stream a) -> i -> [a] -> Case
freshList n e i xs = Case n e i (streamOf xs) storeStrict xs

-- | 'fresh' for a raw block, sent as parts of its bytes: the client must
-- read the bytes of its serialization.
freshRaw :: (Eq i, Show i) => String -> Endpoint i (Stream ByteString) -> i -> Block -> Case
freshRaw n e i b =
  Case n e i (streamOf (inParts bytes)) (\sc e' -> fmap (fmap B.concat) . storeStrict sc e') bytes
  where
    bytes = runPutS (serialize b)

-- | The case of @\/blockchain\/rawblock@: a block of Blockchain.info in
-- parts, read back whole. One route serves an endpoint, so the answer in
-- hexadecimal, the other side of its choice, is warpy's to test
-- (@hexText@, @callStrictChoice@).
binfoBlockCase :: [Part BinfoBlock BinfoTx] -> Case
binfoBlockCase parts =
  Case
    "BinfoBlock"
    (getBinfoBlock net)
    (BinfoBlockRequest (BinfoBlockIndex 7) False False)
    (Left (streamOf parts) :: Either (Stream (Part BinfoBlock BinfoTx)) (Stream ByteString))
    storeStrictChoice
    (Left parts)

-- | Bytes in parts of 1,000 bytes, as a store sends a raw block.
inParts :: ByteString -> [ByteString]
inParts b
  | B.null b = []
  | otherwise = let (h, t) = B.splitAt 1000 b in h : inParts t

spec :: Spec
spec = do
  bals <- runIO (generate (small1 (arbitraryBalance net)))
  cases <- runIO (generate (allCases bals))
  evs <- runIO (generate (small1 arbitrary))
  recorded <- runIO (mapM (const (newIORef Nothing)) cases)
  let routes = zipWith route cases recorded <> eventRoutes evs
  aroundAll (withServer routes) $ do
    describe "Every endpoint" $
      mapM_ (\(c, ref) -> it c.name (newCall c ref)) (zip cases recorded)
    describe "Failures" $ do
      it "a value that cannot be written is Unwritable, and nothing is sent" $ \sc -> do
        tx <- generate (arbitraryTx net `suchThat` (not . null . (.witness)))
        storeCall sc (postTx net) (PostTx tx) >>= (`shouldSatisfy` \case Left (Unwritable _ _) -> True; _ -> False)
      it "a server that cannot be reached is Unreachable" $ \_ -> do
        down <- newStoreClient (storeConfig net "http://localhost/") {socket = Just "/nonexistent/socket"}
        d <- either (fail . T.unpack) return down
        storeCall d getHealth GetHealth >>= (`shouldSatisfy` \case Left (Unreachable _) -> True; _ -> False)
    describe "Batches" $ do
      it "of no item make no call" $ \sc ->
        storeBatch sc 2 (getAddrsBalance net) (GetAddrsBalance []) `shouldReturn` Right []
    describe "Events" $ do
      it "over the WebSocket" $ \sc -> do
        heard <- newIORef []
        storeEvents sc noEvents (\e -> modifyIORef' heard (e :) >> return True) `shouldReturn` Right ()
        reverse <$> readIORef heard `shouldReturn` evs
      it "as lines over HTTP" $ \sc -> do
        heard <- newIORef []
        storeEventLines sc noEvents (\e -> modifyIORef' heard (e :) >> return True) `shouldReturn` Right ()
        reverse <$> readIORef heard `shouldReturn` evs
      it "stop when the function says so" $ \sc -> do
        heard <- newIORef (0 :: Int)
        storeEvents sc noEvents (\_ -> modifyIORef' heard (+ 1) >> return False) `shouldReturn` Right ()
        readIORef heard `shouldReturn` 1
  describe "The bound on an answer" $
    it "lets through twice the most detailed answer about the largest Bitcoin Cash block" $
      -- 2,000 MB of block, the ceiling of the chain's adaptive limit, and
      -- 11 bytes of JSON for each, the most that /blockchain/rawblock takes
      -- for a block of the smallest transactions, with room for the longer
      -- fields of mainnet (warpy's defaultMaxAnswer says how)
      (storeConfig bch "https://api.haskoin.com/").settings.maxAnswer
        `shouldSatisfy` maybe False (\n -> toInteger n >= 2 * 2000 * 1000 * 1000 * 11)
  describe "Long answers, through a client that reads at most 4 KiB at a time" $ do
    hash <- runIO (generate arbitraryBlockHash)
    txid <- runIO (generate arbitraryTxHash)
    let piece = B.replicate 1000 0xab
        pieces = 8000 :: Int
        mempool = 200000 :: Int
        long =
          [ serve (getBlockRaw net) (\_ -> return (streamOf (replicate pieces piece))),
            serve getMempool (\_ -> return (streamOf (replicate mempool txid)))
          ]
        tiny settings = settings {maxAnswer = Just 4096}
        counted sc e i size = do
          n <- newIORef 0
          storeEach sc e i (\x -> modifyIORef' n (+ size x) >> return True) `shouldReturn` Right ()
          readIORef n
    it "read a raw block of 8 MB (16 MB of hexadecimal) in parts" $
      withServerSettings tiny Nothing id long $ \sc ->
        counted sc (getBlockRaw net) (GetBlockRaw hash) B.length `shouldReturn` pieces * B.length piece
    it "read a list of 200,000 transaction ids (13 MB) an item at a time" $
      withServerSettings tiny Nothing id long $ \sc ->
        counted sc getMempool (GetMempool Nothing (OffsetParam 0)) (const 1) `shouldReturn` mempool
    it "refuse to read the raw block whole over the bound" $
      withServerSettings tiny Nothing id long $ \sc ->
        storeStrict sc (getBlockRaw net) (GetBlockRaw hash)
          >>= (`shouldSatisfy` \case Left (AnswerTooLarge _) -> True; _ -> False)
  describe "Calls that recover" $ do
    block <- runIO (generate (runPutS . serialize <$> arbitraryBlock net))
    let best = [serve getBlockBestRaw (\_ -> return (streamOf (inParts block)))]
    it "wait the Retry-After of a 429 and ask again, with a recovery set" $ do
      asked <- newIORef 0
      waits <- newIORef []
      steps <- newIORef []
      let recovery =
            defaultRecovery
              { sleep = \us -> modifyIORef' waits (us :),
                onStep = \s -> modifyIORef' steps (s :)
              }
      withServerOf (Just recovery) (busyFirst asked) best $ \sc -> do
        fmap B.concat <$> storeStrict sc getBlockBestRaw GetBlockBestRaw `shouldReturn` Right block
        readIORef asked `shouldReturn` 2
        readIORef waits `shouldReturn` [2000000]
        readIORef steps `shouldReturn` [Waiting status429 2000000]
    it "give the 429 at once without one, after one request" $ do
      asked <- newIORef 0
      withServerOf Nothing (busyFirst asked) best $ \sc -> do
        storeStrict sc getBlockBestRaw GetBlockBestRaw
          >>= ( `shouldSatisfy`
                  \case
                    Left (Refused st (ServerBusy _)) -> st == status429
                    _ -> False
              )
        readIORef asked `shouldReturn` 1
  where
    newCall Case {endpoint, input, reading, expected} ref sc = do
      reading sc endpoint input `shouldReturn` Right expected
      readIORef ref `shouldReturn` Just (show input)

-- | The route of a case, which answers its output and records its input.
route :: Case -> IORef (Maybe String) -> Route () ()
route Case {endpoint, output} ref = serve endpoint (\i -> writeIORef ref (Just (show i)) >> return output)

-- | The routes of the events: lines of JSON over HTTP, and the WebSocket.
eventRoutes :: [Event] -> [Route () ()]
eventRoutes evs =
  [ serve (getEvents net) (\_ -> return (streamOf evs)),
    serveSocket (eventsSocket net) (\_ -> return (\ch -> mapM_ ch.send evs))
  ]

-- | Run the server of routes on a Unix socket under @\/bch@, as a store
-- of the network serves its API, and give the clients of it.
withServer :: [Route () ()] -> (StoreClient -> IO ()) -> IO ()
withServer = withServerOf Nothing id

-- | 'withServer' with a client that recovers or not, and the application
-- of the server wrapped by a function, such as 'busyFirst'.
withServerOf ::
  Maybe Recovery ->
  (Wai.Application -> Wai.Application) ->
  [Route () ()] ->
  (StoreClient -> IO ()) ->
  IO ()
withServerOf = withServerSettings id

-- | 'withServerOf' with the settings of the client's transport changed.
withServerSettings ::
  (TransportSettings -> TransportSettings) ->
  Maybe Recovery ->
  (Wai.Application -> Wai.Application) ->
  [Route () ()] ->
  (StoreClient -> IO ()) ->
  IO ()
withServerSettings change recovery wrap routes test =
  withSystemTempDirectory "haskoin-api" $ \dir -> do
    let file = dir <> "/api.sock"
    app <- either (fail . show) return (application (defaultSettings storeInfo storeErrors) routes)
    bracket (listenOn file) S.close $ \sock -> do
      let running = Warp.runSettingsSocket Warp.defaultSettings sock (wrap (underNetwork app))
      bracket (forkIO running) killThread $ \_ -> do
        let c = storeConfig net "http://localhost/"
            cfg =
              StoreConfig
                { network = net,
                  url = c.url,
                  socket = Just file,
                  settings = change c.settings,
                  limits = c.limits,
                  recovery = recovery
                }
        sc <- newStoreClient cfg >>= either (fail . T.unpack) return
        test sc
  where
    listenOn file = do
      sock <- S.socket S.AF_UNIX S.Stream S.defaultProtocol
      S.bind sock (S.SockAddrUnix file)
      S.listen sock 16
      return sock
    underNetwork app req = app req {Wai.pathInfo = drop 1 (Wai.pathInfo req)}

-- | Answer the first request as a store does whose wallet is not in its
-- cache yet: 429, @Retry-After: 2@ and the store's body; then serve. The
-- requests are counted.
busyFirst :: IORef Int -> Wai.Application -> Wai.Application
busyFirst asked app req respond = do
  n <- atomicModifyIORef' asked (\k -> (k + 1, k))
  if n == 0
    then respond (Wai.responseLBS status429 busy "{\"error\":\"server-busy\"}")
    else app req respond
  where
    busy = [("Retry-After", "2"), ("Content-Type", "application/json")]

-- | Every endpoint, with a generated input and answer.
allCases :: [Balance] -> Gen [Case]
allCases bals =
  sequence
    [ fresh "GetBlockBest" (getBlockBest net) <$> (GetBlockBest <$> noTx) <*> blockData,
      freshRaw "GetBlockBestRaw" getBlockBestRaw GetBlockBestRaw <$> arbitraryBlock net,
      freshList "GetBlockLatest" (getBlockLatest net) <$> (GetBlockLatest <$> noTx) <*> small (blockData),
      fresh "GetBlock" (getBlock net) <$> (GetBlock <$> arbitraryBlockHash <*> noTx) <*> blockData,
      freshRaw "GetBlockRaw" (getBlockRaw net)
        <$> (GetBlockRaw <$> arbitraryBlockHash)
        <*> arbitraryBlock net,
      freshList "GetBlocks" (getBlocks net)
        <$> (GetBlocks <$> small1 arbitraryBlockHash <*> noTx)
        <*> small blockData,
      freshList "GetBlockHeight" (getBlockHeight net)
        <$> (GetBlockHeight <$> height <*> noTx)
        <*> small blockData,
      freshList "GetBlockHeightRaw" getBlockHeightRaw <$> (GetBlockHeightRaw <$> height) <*> rawBlocks,
      fresh "GetBlockTime" (getBlockTime net) <$> (GetBlockTime <$> time <*> noTx) <*> blockData,
      freshRaw "GetBlockTimeRaw" (getBlockTimeRaw net)
        <$> (GetBlockTimeRaw <$> time)
        <*> arbitraryBlock net,
      fresh "GetBlockMTP" (getBlockMTP net) <$> (GetBlockMTP <$> time <*> noTx) <*> blockData,
      freshRaw "GetBlockMTPRaw" (getBlockMTPRaw net)
        <$> (GetBlockMTPRaw <$> time)
        <*> arbitraryBlock net,
      freshList "GetBlockHeights" (getBlockHeights net)
        <$> (GetBlockHeights <$> (HeightsParam <$> small1 (fromIntegral <$> (arbitrary :: Gen Word32))) <*> noTx)
        <*> small blockData,
      fresh "GetTx" (getTx net) <$> (GetTx <$> arbitraryTxHash) <*> transaction,
      freshList "GetTxs" (getTxs net) <$> (GetTxs <$> small1 arbitraryTxHash) <*> small transaction,
      fresh "GetTxRaw" (getTxRaw net) <$> (GetTxRaw <$> arbitraryTxHash) <*> (RawResult <$> arbitraryTx net),
      freshList "GetTxsRaw" (getTxsRaw net) <$> (GetTxsRaw <$> small1 arbitraryTxHash) <*> rawTxs,
      freshList "GetTxsBlock" (getTxsBlock net)
        <$> (GetTxsBlock <$> arbitraryBlockHash)
        <*> small transaction,
      freshList "GetTxsBlockRaw" (getTxsBlockRaw net)
        <$> (GetTxsBlockRaw <$> arbitraryBlockHash)
        <*> rawTxs,
      fresh "GetTxAfter" (getTxAfter net)
        <$> (GetTxAfter <$> arbitraryTxHash <*> height)
        <*> (GenericResult <$> arbitrary),
      fresh "PostTx" (postTx net)
        <$> (PostTx <$> arbitraryTx net `suchThat` (null . (.witness)))
        <*> (Published <$> arbitraryTxHash <*> (Just . T.pack <$> listOf (pure 'a'))),
      freshList "GetMempool" getMempool
        <$> (GetMempool <$> pure Nothing <*> pure (OffsetParam 0))
        <*> small arbitraryTxHash,
      freshList "GetAddrTxs" (getAddrTxs net lims)
        <$> (GetAddrTxs <$> address <*> limits)
        <*> small arbitrary,
      freshList "GetAddrsTxs" (getAddrsTxs net lims)
        <$> (GetAddrsTxs <$> small1 address <*> limits)
        <*> small arbitrary,
      freshList "GetAddrTxsFull" (getAddrTxsFull net lims)
        <$> (GetAddrTxsFull <$> address <*> limits)
        <*> small transaction,
      freshList "GetAddrsTxsFull" (getAddrsTxsFull net lims)
        <$> (GetAddrsTxsFull <$> small1 address <*> limits)
        <*> small transaction,
      fresh "GetAddrBalance" (getAddrBalance net) <$> (GetAddrBalance <$> address) <*> arbitraryBalance net,
      freshList "GetAddrsBalance" (getAddrsBalance net)
        <$> (GetAddrsBalance <$> small1 address)
        <*> pure bals,
      freshList "GetAddrUnspent" (getAddrUnspent net lims)
        <$> (GetAddrUnspent <$> address <*> limits)
        <*> small (arbitraryUnspent net),
      freshList "GetAddrsUnspent" (getAddrsUnspent net lims)
        <$> (GetAddrsUnspent <$> small1 address <*> limits)
        <*> small (arbitraryUnspent net),
      freshList "GetAddrTokens" (getAddrTokens net)
        <$> (GetAddrTokens <$> address)
        <*> small (arbitraryTokenBalance net),
      freshList "GetTokenHolders" (getTokenHolders net)
        <$> (GetTokenHolders <$> arbitraryTxHash <*> pure Nothing <*> pure (OffsetParam 0))
        <*> small (arbitraryTokenBalance net),
      freshList "GetTokenUnspent" (getTokenUnspent net lims)
        <$> (GetTokenUnspent <$> arbitraryTxHash <*> limits)
        <*> small (arbitraryUnspent net),
      freshList "GetTokenTxs" (getTokenTxs lims)
        <$> (GetTokenTxs <$> arbitraryTxHash <*> limits)
        <*> small arbitrary,
      fresh "GetXPub" (getXPub net) <$> (GetXPub <$> arbitraryXPubKey <*> derive <*> noCache) <*> arbitrary,
      freshList "GetXPubTxs" (getXPubTxs net lims)
        <$> (GetXPubTxs <$> arbitraryXPubKey <*> derive <*> limits <*> noCache)
        <*> small arbitrary,
      freshList "GetXPubTxsFull" (getXPubTxsFull net lims)
        <$> (GetXPubTxsFull <$> arbitraryXPubKey <*> derive <*> limits <*> noCache)
        <*> small transaction,
      freshList "GetXPubBalances" (getXPubBalances net)
        <$> (GetXPubBalances <$> arbitraryXPubKey <*> derive <*> noCache)
        <*> small (arbitraryXPubBal net),
      freshList "GetXPubUnspent" (getXPubUnspent net lims)
        <$> (GetXPubUnspent <$> arbitraryXPubKey <*> derive <*> limits <*> noCache)
        <*> small (arbitraryXPubUnspent net),
      fresh "DelCachedXPub" (delCachedXPub net)
        <$> (DelCachedXPub <$> arbitraryXPubKey <*> derive)
        <*> (GenericResult <$> arbitrary),
      fresh "GetHealth" getHealth GetHealth <$> arbitrary,
      fresh "GetDbStats" getDbStats GetDbStats <$> arbitrary,
      freshList "GetDsProofs" getDsProofs DsProofs <$> small (T.pack <$> listOf (pure 'f')),
      fresh "GetDsProof" getDsProof <$> (txHashToHex <$> arbitraryTxHash) <*> pure (A.object []),
      -- Blockchain.info
      fresh "BinfoMultiAddr" (getBinfoMultiAddr net)
        <$> (multiAddr <$> wallet)
        <*> arbitraryBinfoMultiAddr net,
      fresh "BinfoBalance" (getBinfoBalance net)
        <$> (BinfoBalanceRequest <$> wallet <*> arbitrary)
        <*> (HashMap.fromList <$> small ((,) <$> (addrText <$> address) <*> arbitrary)),
      fresh "BinfoRawAddr" (getBinfoRawAddr net)
        <$> ( BinfoRawAddrRequest
                <$> (BinfoAddr <$> address)
                <*> pure DeriveNormal
                <*> pure (Just 10)
                <*> pure 0
                <*> arbitrary
            )
        <*> arbitraryBinfoRawAddr net,
      fresh "BinfoUnspent" (getBinfoUnspent net)
        <$> (BinfoUnspentRequest <$> wallet <*> pure 10 <*> pure 1 <*> arbitrary)
        <*> arbitraryBinfoUnspents net,
      freshList "BinfoHistory" (getBinfoHistory net)
        <$> ( BinfoHistoryRequest
                <$> wallet
                <*> pure (fromGregorian 2020 1 2)
                <*> pure (fromGregorian 2021 3 4)
                <*> pure (Just "EUR")
            )
        <*> small arbitrary,
      -- one route an endpoint: the transaction in JSON, the block in
      -- hexadecimal, the two answers of the two
      fresh "BinfoRawTx JSON" (getBinfoRawTx net)
        <$> (BinfoTxRequest <$> (BinfoTxIdHash <$> arbitraryTxHash) <*> pure False <*> arbitrary)
        <*> (Left <$> arbitraryBinfoTx net),
      binfoBlockCase . binfoBlockParts <$> arbitraryBinfoBlock net,
      fresh "BinfoLatest" getBinfoLatest <$> (BinfoLatestRequest <$> arbitrary) <*> arbitrary,
      fresh "BinfoMempool" (getBinfoMempool net)
        <$> (BinfoMempoolRequest <$> pure (Just 5) <*> pure 3 <*> arbitrary)
        <*> arbitraryBinfoMempool net,
      freshList "BinfoBlockHeight" (getBinfoBlockHeight net)
        <$> (BinfoBlockHeightRequest <$> arbitrary <*> arbitrary)
        <*> (concatMap binfoBlockParts <$> small (arbitraryBinfoBlock net)),
      freshList "BinfoBlocksDay" (getBinfoBlocksDay net) <$> (BinfoBlocksDayRequest <$> arbitrary) <*> small arbitrary,
      fresh "Q addresstohash" (Q.getAddressHash net) <$> address <*> pure "",
      fresh "Q hashtoaddress" (Q.getHashAddress net) <$> arbitraryHash160 <*> address,
      fresh "Q addrpubkey" (Q.getPubKeyAddress net) <$> (snd <$> arbitraryKeyPair) <*> address,
      fresh "Q pubkeyaddr" (Q.getAddressPubKey net) <$> address <*> pure "02aa",
      fresh "Q hashpubkey" Q.getPubKeyHash "02aa" <$> (encodeHex . runPutS . serialize <$> arbitraryHash160),
      fresh "Q getblockcount" Q.getBlockCount () <$> arbitrary,
      fresh "Q latesthash" Q.getLatestHash () <$> arbitraryBlockHash,
      fresh "Q bcperblock" Q.getBlockSubsidy () <$> pure 3.125,
      fresh "Q txtotalbtcoutput" (Q.getTotalOutput net) <$> (BinfoTxIdHash <$> arbitraryTxHash) <*> arbitrary,
      fresh "Q txtotalbtcinput" (Q.getTotalInput net) <$> (BinfoTxIdIndex <$> arbitrary) <*> arbitrary,
      fresh "Q txfee" (Q.getTxFee net) <$> (BinfoTxIdHash <$> arbitraryTxHash) <*> arbitrary,
      fresh "Q txresult" (Q.getTxResult net)
        <$> ((,) <$> (BinfoTxIdHash <$> arbitraryTxHash) <*> address)
        <*> arbitrary,
      fresh "Q getreceivedbyaddress" (Q.getReceivedByAddress net) <$> address <*> arbitrary,
      fresh "Q getsentbyaddress" (Q.getSentByAddress net) <$> address <*> arbitrary,
      fresh "Q addressbalance" (Q.getAddressBalance net) <$> address <*> arbitrary,
      fresh "Q addressfirstseen" (Q.getAddressFirstSeen net) <$> address <*> arbitrary
    ]
  where
    lims = unknownLimits
    noTx = NoTx <$> arbitrary
    noCache = NoCache <$> arbitrary
    height = HeightParam . fromIntegral <$> (arbitrary :: Gen Word32)
    time = TimeParam <$> arbitrary
    limits = LimitsParam <$> pure (Just (LimitParam 10)) <*> pure (OffsetParam 2) <*> pure Nothing
    derive = arbitraryDeriveType net
    address = arbitraryAddress net `suchThat` (isJust . addrToText net)
    addrText a = maybe (error "an address that cannot be written") id (addrToText net a)
    blockData = arbitraryBlockData net
    transaction = arbitraryTransaction net
    rawBlocks = small (arbitraryBlock net)
    rawTxs = small (arbitraryTx net)
    wallet = BinfoActive <$> small (BinfoAddr <$> address) <*> small (BinfoXpub <$> arbitraryXPubKey) <*> pure []
    multiAddr w = BinfoMultiAddrRequest w [] (Just 5) 0 False False Nothing False False BinfoFilterAll
