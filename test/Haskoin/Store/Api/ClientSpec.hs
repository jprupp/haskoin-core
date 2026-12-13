{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The clients of the store's API, "Haskoin.Store.Api.Client" and the old
-- "Haskoin.Store.WebClient" over it, against a real server: warpy-server
-- serves every endpoint of "Haskoin.Store.Api" on a Unix socket, each with
-- an answer generated for it, and records what it was asked. Each endpoint
-- is called once through the new client, and the native ones once more
-- through the old layer; the answer must decode to what the server was
-- given, and the server must have read the input that the client sent.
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
import Haskoin.Store.WebClient (ApiConfig (..), StoreRequest, apiBatch, apiCall, apiEvents, toExcept)
import Haskoin.Store.WebCommon
import Haskoin.Util.Arbitrary
import Network.HTTP.Types (status200, status301, status404, status429, status500, status502)
import Network.Socket qualified as S
import Network.Wai qualified as Wai
import Network.Wai.Handler.Warp qualified as Warp
import System.IO.Temp (withSystemTempDirectory)
import Test.Hspec
import Test.QuickCheck (Gen, arbitrary, generate, listOf, suchThat, vectorOf)
import Warpy.Client (TransportSettings (..))
import Warpy.Endpoint (Endpoint)
import Warpy.Error (Failure (..))
import Warpy.Server (Route, application, defaultSettings, serve, serveSocket)
import Warpy.Socket (Channel (..))
import Warpy.Stream (Part (..), Stream, Whole, streamOf)

-- | The network of the server.
net :: Network
net = bch

-- | An endpoint, its input and the answer of the server, how the new
-- client reads it and what it must read, with the check through the old
-- layer, if the endpoint has a request type of it.
data Case = forall i o x. (Eq i, Show i, Eq x, Show x) => Case
  { name :: String,
    endpoint :: Endpoint i o,
    input :: i,
    output :: o,
    reading :: StoreClient -> Endpoint i o -> i -> IO (Either StoreFailure x),
    expected :: x,
    old :: Maybe (ApiConfig -> Expectation)
  }

-- | A case of a native endpoint, with its call through the old layer,
-- whose answer is the server's in the old client's form.
native ::
  (Eq i, Show i, Eq o, Show o, Whole o, StoreRequest i b, Eq b, Show b) =>
  String ->
  Endpoint i o ->
  (o -> b) ->
  i ->
  o ->
  Case
native n e f i o = Case n e i o storeCall o (Just (\conf -> apiCall conf i `shouldReturn` Right (f o)))

-- | 'native' for an endpoint that streams a list: the server sends the
-- items, which the new client reads whole.
nativeList ::
  (Eq i, Show i, Eq a, Show a, StoreRequest i b, Eq b, Show b) =>
  String ->
  Endpoint i (Stream a) ->
  ([a] -> b) ->
  i ->
  [a] ->
  Case
nativeList n e f i xs =
  Case n e i (streamOf xs) storeStrict xs (Just (\conf -> apiCall conf i `shouldReturn` Right (f xs)))

-- | 'native' for a raw block, sent as parts of its bytes: the client must
-- read the bytes of its serialization, and the old layer the block.
nativeRaw ::
  (Eq i, Show i, StoreRequest i (RawResult Block)) =>
  String ->
  Endpoint i (Stream ByteString) ->
  i ->
  Block ->
  Case
nativeRaw n e i b =
  Case n e i (streamOf (inParts bytes)) (\sc e' -> fmap (fmap B.concat) . storeStrict sc e') bytes old
  where
    bytes = runPutS (serialize b)
    old = Just (\conf -> apiCall conf i `shouldReturn` Right (RawResult b))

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
    Nothing

-- | Bytes in parts of 1,000 bytes, as a store sends a raw block.
inParts :: ByteString -> [ByteString]
inParts b
  | B.null b = []
  | otherwise = let (h, t) = B.splitAt 1000 b in h : inParts t

-- | A case of an endpoint that only the new client calls.
fresh :: (Eq i, Show i, Eq o, Show o, Whole o) => String -> Endpoint i o -> i -> o -> Case
fresh n e i o = Case n e i o storeCall o Nothing

-- | 'fresh' for an endpoint that streams a list.
freshList :: (Eq i, Show i, Eq a, Show a) => String -> Endpoint i (Stream a) -> i -> [a] -> Case
freshList n e i xs = Case n e i (streamOf xs) storeStrict xs Nothing

spec :: Spec
spec = do
  bals <- runIO (generate (small1 (arbitraryBalance net)))
  cases <- runIO (generate (allCases bals))
  evs <- runIO (generate (small1 arbitrary))
  recorded <- runIO (mapM (const (newIORef Nothing)) cases)
  let routes = zipWith route cases recorded <> eventRoutes evs
  aroundAll (withServer routes) $ do
    describe "Every endpoint, through the new client" $
      mapM_ (\(c, ref) -> it c.name (newCall c ref)) (zip cases recorded)
    describe "Every native endpoint, through the old layer" $
      mapM_ (\c -> it c.name (oldCall c)) [c | c@Case {old = Just _} <- cases]
    describe "The errors of the old layer" $ do
      it "a value that cannot be written is UserError \"Invalid Param\"" $ \(_, conf) -> do
        tx <- generate (arbitraryTx net `suchThat` (not . null . (.witness)))
        apiCall conf (PostTx tx) `shouldReturn` Left (UserError "Invalid Param")
      it "a server that cannot be reached is a StringError" $ \(_, conf) ->
        apiCall ApiConfig {net = conf.net, host = conf.host, socket = Just "/nonexistent/socket"} GetHealth
          >>= (`shouldSatisfy` either isStringError (const False))
      it "each failure of warpy is the error of the old client" $ \_ -> do
        toExcept (Refused status404 (ApiExcept ThingNotFound)) `shouldBe` ThingNotFound
        -- the old client read a code of error that it did not know as a StringError
        toExcept (Refused status429 (ServerBusy (Just 3))) `shouldBe` StringError "server-busy"
        toExcept (Unexpected status502 "<html>bad gateway</html>")
          `shouldBe` StringError "HTTP 502: <html>bad gateway</html>"
        toExcept (Unexpected status500 "{\"error\":\"server-error\",\"message\":\"\"}") `shouldBe` ServerError
        toExcept (Undecodable status200 "no") `shouldBe` StringError "Could not read the response: no"
        toExcept (Unreachable "down") `shouldBe` StringError "Could not reach the server: down"
        toExcept (Unanswered "timed out") `shouldBe` StringError "Could not reach the server: timed out"
        toExcept (AnswerTooLarge 512) `shouldBe` StringError "Could not read the response: it is larger than 512 bytes"
        toExcept (Unwritable "addresses" "an empty list") `shouldBe` UserError "Invalid Param"
        toExcept (Redirected status301 "https://elsewhere/bch")
          `shouldBe` StringError "HTTP 301: redirected to https://elsewhere/bch"
    describe "Batches" $ do
      it "of the old layer call the server once a part and join the answers in order" $ \(_, conf) -> do
        addrs <- generate (vectorOf 5 (arbitraryAddress net))
        -- the server answers the same list to every part
        apiBatch 2 conf (GetAddrsBalance addrs) `shouldReturn` Right (SerialList (concat (replicate 3 bals)))
      it "of no item make no call" $ \(sc, _) ->
        storeBatch sc 2 (getAddrsBalance net) (GetAddrsBalance []) `shouldReturn` Right []
    describe "Events" $ do
      it "over the WebSocket of the new client" $ \(sc, _) -> do
        heard <- newIORef []
        storeEvents sc noEvents (\e -> modifyIORef' heard (e :) >> return True) `shouldReturn` Right ()
        reverse <$> readIORef heard `shouldReturn` evs
      it "as lines over HTTP, through the new client" $ \(sc, _) -> do
        heard <- newIORef []
        storeEventLines sc noEvents (\e -> modifyIORef' heard (e :) >> return True) `shouldReturn` Right ()
        reverse <$> readIORef heard `shouldReturn` evs
      it "over HTTP, through the old layer" $ \(_, conf) -> do
        heard <- newIORef []
        apiEvents conf (\e -> modifyIORef' heard (e :) >> return True) `shouldReturn` Right ()
        reverse <$> readIORef heard `shouldReturn` evs
      it "stop when the function says so" $ \(sc, _) -> do
        heard <- newIORef (0 :: Int)
        storeEvents sc noEvents (\_ -> modifyIORef' heard (+ 1) >> return False) `shouldReturn` Right ()
        readIORef heard `shouldReturn` 1
  describe "The bound on an answer" $
    it "lets through twice the most detailed answer about the largest Bitcoin Cash block" $
      -- 2,000 MB of block, the ceiling of the chain's adaptive limit, and
      -- 11 bytes of JSON for each: 10.31 measured on /blockchain/rawblock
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
      withServerSettings tiny Nothing id long $ \(sc, _) ->
        counted sc (getBlockRaw net) (GetBlockRaw hash) B.length `shouldReturn` pieces * B.length piece
    it "read a list of 200,000 transaction ids (13 MB) an item at a time" $
      withServerSettings tiny Nothing id long $ \(sc, _) ->
        counted sc getMempool (GetMempool Nothing (OffsetParam 0)) (const 1) `shouldReturn` mempool
    it "refuse to read the raw block whole over the bound" $
      withServerSettings tiny Nothing id long $ \(sc, _) ->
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
      withServerOf (Just recovery) (busyFirst asked) best $ \(sc, _) -> do
        fmap B.concat <$> storeStrict sc getBlockBestRaw GetBlockBestRaw `shouldReturn` Right block
        readIORef asked `shouldReturn` 2
        readIORef waits `shouldReturn` [2000000]
        readIORef steps `shouldReturn` [Waiting status429 2000000]
    it "give the 429 at once without one, after one request" $ do
      asked <- newIORef 0
      withServerOf Nothing (busyFirst asked) best $ \(sc, _) -> do
        storeStrict sc getBlockBestRaw GetBlockBestRaw
          >>= ( `shouldSatisfy`
                  \case
                    Left (Refused st (ServerBusy _)) -> st == status429
                    _ -> False
              )
        readIORef asked `shouldReturn` 1
  where
    newCall Case {endpoint, input, reading, expected} ref (sc, _) = do
      reading sc endpoint input `shouldReturn` Right expected
      readIORef ref `shouldReturn` Just (show input)
    oldCall Case {old} (_, conf) = mapM_ ($ conf) old

isStringError :: Except -> Bool
isStringError = \case
  StringError _ -> True
  _ -> False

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
withServer :: [Route () ()] -> ((StoreClient, ApiConfig) -> IO ()) -> IO ()
withServer = withServerOf Nothing id

-- | 'withServer' with a client that recovers or not, and the application
-- of the server wrapped by a function, such as 'busyFirst'.
withServerOf ::
  Maybe Recovery ->
  (Wai.Application -> Wai.Application) ->
  [Route () ()] ->
  ((StoreClient, ApiConfig) -> IO ()) ->
  IO ()
withServerOf = withServerSettings id

-- | 'withServerOf' with the settings of the client's transport changed.
withServerSettings ::
  (TransportSettings -> TransportSettings) ->
  Maybe Recovery ->
  (Wai.Application -> Wai.Application) ->
  [Route () ()] ->
  ((StoreClient, ApiConfig) -> IO ()) ->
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
        test (sc, ApiConfig {net = net, host = "http://localhost/", socket = Just file})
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
    [ native "GetBlockBest" (getBlockBest net) id <$> (GetBlockBest <$> noTx) <*> blockData,
      nativeRaw "GetBlockBestRaw" getBlockBestRaw GetBlockBestRaw <$> arbitraryBlock net,
      nativeList "GetBlockLatest" (getBlockLatest net) SerialList <$> (GetBlockLatest <$> noTx) <*> small (blockData),
      native "GetBlock" (getBlock net) id <$> (GetBlock <$> arbitraryBlockHash <*> noTx) <*> blockData,
      nativeRaw "GetBlockRaw" (getBlockRaw net)
        <$> (GetBlockRaw <$> arbitraryBlockHash)
        <*> arbitraryBlock net,
      nativeList "GetBlocks" (getBlocks net) SerialList
        <$> (GetBlocks <$> small1 arbitraryBlockHash <*> noTx)
        <*> small blockData,
      nativeList "GetBlockHeight" (getBlockHeight net) SerialList
        <$> (GetBlockHeight <$> height <*> noTx)
        <*> small blockData,
      nativeList "GetBlockHeightRaw" getBlockHeightRaw RawResultList <$> (GetBlockHeightRaw <$> height) <*> rawBlocks,
      native "GetBlockTime" (getBlockTime net) id <$> (GetBlockTime <$> time <*> noTx) <*> blockData,
      nativeRaw "GetBlockTimeRaw" (getBlockTimeRaw net)
        <$> (GetBlockTimeRaw <$> time)
        <*> arbitraryBlock net,
      native "GetBlockMTP" (getBlockMTP net) id <$> (GetBlockMTP <$> time <*> noTx) <*> blockData,
      nativeRaw "GetBlockMTPRaw" (getBlockMTPRaw net)
        <$> (GetBlockMTPRaw <$> time)
        <*> arbitraryBlock net,
      nativeList "GetBlockHeights" (getBlockHeights net) SerialList
        <$> (GetBlockHeights <$> (HeightsParam <$> small1 (fromIntegral <$> (arbitrary :: Gen Word32))) <*> noTx)
        <*> small blockData,
      native "GetTx" (getTx net) id <$> (GetTx <$> arbitraryTxHash) <*> transaction,
      nativeList "GetTxs" (getTxs net) SerialList <$> (GetTxs <$> small1 arbitraryTxHash) <*> small transaction,
      native "GetTxRaw" (getTxRaw net) id <$> (GetTxRaw <$> arbitraryTxHash) <*> (RawResult <$> arbitraryTx net),
      nativeList "GetTxsRaw" (getTxsRaw net) RawResultList <$> (GetTxsRaw <$> small1 arbitraryTxHash) <*> rawTxs,
      nativeList "GetTxsBlock" (getTxsBlock net) SerialList
        <$> (GetTxsBlock <$> arbitraryBlockHash)
        <*> small transaction,
      nativeList "GetTxsBlockRaw" (getTxsBlockRaw net) RawResultList
        <$> (GetTxsBlockRaw <$> arbitraryBlockHash)
        <*> rawTxs,
      native "GetTxAfter" (getTxAfter net) id
        <$> (GetTxAfter <$> arbitraryTxHash <*> height)
        <*> (GenericResult <$> arbitrary),
      native "PostTx" (postTx net) (\p -> TxId p.txid)
        <$> (PostTx <$> arbitraryTx net `suchThat` (null . (.witness)))
        <*> (Published <$> arbitraryTxHash <*> (Just . T.pack <$> listOf (pure 'a'))),
      nativeList "GetMempool" getMempool SerialList
        <$> (GetMempool <$> pure Nothing <*> pure (OffsetParam 0))
        <*> small arbitraryTxHash,
      nativeList "GetAddrTxs" (getAddrTxs net lims) SerialList
        <$> (GetAddrTxs <$> address <*> limits)
        <*> small arbitrary,
      nativeList "GetAddrsTxs" (getAddrsTxs net lims) SerialList
        <$> (GetAddrsTxs <$> small1 address <*> limits)
        <*> small arbitrary,
      nativeList "GetAddrTxsFull" (getAddrTxsFull net lims) SerialList
        <$> (GetAddrTxsFull <$> address <*> limits)
        <*> small transaction,
      nativeList "GetAddrsTxsFull" (getAddrsTxsFull net lims) SerialList
        <$> (GetAddrsTxsFull <$> small1 address <*> limits)
        <*> small transaction,
      native "GetAddrBalance" (getAddrBalance net) id <$> (GetAddrBalance <$> address) <*> arbitraryBalance net,
      nativeList "GetAddrsBalance" (getAddrsBalance net) SerialList
        <$> (GetAddrsBalance <$> small1 address)
        <*> pure bals,
      nativeList "GetAddrUnspent" (getAddrUnspent net lims) SerialList
        <$> (GetAddrUnspent <$> address <*> limits)
        <*> small (arbitraryUnspent net),
      nativeList "GetAddrsUnspent" (getAddrsUnspent net lims) SerialList
        <$> (GetAddrsUnspent <$> small1 address <*> limits)
        <*> small (arbitraryUnspent net),
      nativeList "GetAddrTokens" (getAddrTokens net) SerialList
        <$> (GetAddrTokens <$> address)
        <*> small (arbitraryTokenBalance net),
      nativeList "GetTokenHolders" (getTokenHolders net) SerialList
        <$> (GetTokenHolders <$> arbitraryTxHash <*> pure Nothing <*> pure (OffsetParam 0))
        <*> small (arbitraryTokenBalance net),
      nativeList "GetTokenUnspent" (getTokenUnspent net lims) SerialList
        <$> (GetTokenUnspent <$> arbitraryTxHash <*> limits)
        <*> small (arbitraryUnspent net),
      nativeList "GetTokenTxs" (getTokenTxs lims) SerialList
        <$> (GetTokenTxs <$> arbitraryTxHash <*> limits)
        <*> small arbitrary,
      native "GetXPub" (getXPub net) id <$> (GetXPub <$> arbitraryXPubKey <*> derive <*> noCache) <*> arbitrary,
      nativeList "GetXPubTxs" (getXPubTxs net lims) SerialList
        <$> (GetXPubTxs <$> arbitraryXPubKey <*> derive <*> limits <*> noCache)
        <*> small arbitrary,
      nativeList "GetXPubTxsFull" (getXPubTxsFull net lims) SerialList
        <$> (GetXPubTxsFull <$> arbitraryXPubKey <*> derive <*> limits <*> noCache)
        <*> small transaction,
      nativeList "GetXPubBalances" (getXPubBalances net) SerialList
        <$> (GetXPubBalances <$> arbitraryXPubKey <*> derive <*> noCache)
        <*> small (arbitraryXPubBal net),
      nativeList "GetXPubUnspent" (getXPubUnspent net lims) SerialList
        <$> (GetXPubUnspent <$> arbitraryXPubKey <*> derive <*> limits <*> noCache)
        <*> small (arbitraryXPubUnspent net),
      native "DelCachedXPub" (delCachedXPub net) id
        <$> (DelCachedXPub <$> arbitraryXPubKey <*> derive)
        <*> (GenericResult <$> arbitrary),
      native "GetHealth" getHealth id GetHealth <$> arbitrary,
      native "GetDbStats" getDbStats id GetDbStats <$> arbitrary,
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
