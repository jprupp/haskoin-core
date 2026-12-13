{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The endpoints of "Haskoin.Store.Api" against the store's client and
-- documentation of today: the same requests as the old client for every
-- request type it has, a server that parses back what the client renders,
-- an OpenAPI file that validates and whose examples conform, and the same
-- paths, methods and parameters as the store's @swagger.yaml@, but for
-- the differences listed here with their reasons.
module Haskoin.Store.ApiSpec (spec) where

import Chains
import Data.Aeson (Value (..))
import Data.Aeson.Key qualified as Key
import Data.Aeson.KeyMap qualified as KeyMap
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Lazy qualified as L
import Data.Foldable (toList)
import Data.List (sort, (\\))
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe, isJust, mapMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Time (Day (..))
import Data.Word (Word64)
import Data.Yaml qualified as Yaml
import Haskoin
import Haskoin.Store.Api
import Haskoin.Store.Api.Addresses
import Haskoin.Store.Api.Binfo
import Haskoin.Store.Api.Binfo.Query qualified as Q
import Haskoin.Store.Api.Blocks
import Haskoin.Store.Api.Docs (OpDoc (..))
import Haskoin.Store.Api.Docs.Binfo qualified as BinfoDocs
import Haskoin.Store.Api.Docs.Native qualified as NativeDocs
import Haskoin.Store.Api.Errors (ApiError (..), storeErrors)
import Haskoin.Store.Api.Events
import Haskoin.Store.Api.Health
import Haskoin.Store.Api.Mempool
import Haskoin.Store.Api.Transactions
import Haskoin.Store.Api.XPubs
import Haskoin.Store.Data
  ( BinfoAddr (..),
    BinfoBlockId (..),
    BinfoFilter (..),
    BinfoTxId (..),
    DeriveType (..),
    Except (..),
  )
import Haskoin.Store.WebCommon
import Haskoin.Util.Arbitrary
import Network.HTTP.Types (Method, hContentType, renderStdMethod)
import Numeric.Natural (Natural)
import System.Exit (ExitCode (..))
import System.FilePath ((</>))
import System.IO.Temp (withSystemTempDirectory)
import Test.Backend (chooseBackend)
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.Podman (flakeProgram)
import Test.QuickCheck
import Test.Tool (Tool, runTool, tool)
import TestFlake (flakeFolder, packageAttribute)
import Warpy.Endpoint (Endpoint (..), requestRoundTrips)
import Warpy.Error (Errors (..), ParamError (..))
import Warpy.OpenApi (Described (..), Operation (..), examplesConform, openApiJson)
import Warpy.Request (Incoming (..), Refusal (..), Rendered (..), Request, parseRequest, renderRequest)
import Warpy.Response (Outgoing (..), Response (..))
import Warpy.Stream (streamOf)
import Warpy.Tree (toValue)

spec :: Spec
spec = do
  describe "Endpoints render the requests of the old client" $ do
    same "GetBlockBest" getBlockBest (const (GetBlockBest <$> noTx))
    same "GetBlockBestRaw" (const getBlockBestRaw) (const (pure GetBlockBestRaw))
    same "GetBlockLatest" getBlockLatest (const (GetBlockLatest <$> noTx))
    same "GetBlock" getBlock (const (GetBlock <$> arbitraryBlockHash <*> noTx))
    same "GetBlockRaw" getBlockRaw (const (GetBlockRaw <$> arbitraryBlockHash))
    same "GetBlocks" getBlocks (const (GetBlocks <$> listOf1 arbitraryBlockHash <*> noTx))
    same "GetBlockHeight" getBlockHeight (const (GetBlockHeight <$> height <*> noTx))
    same "GetBlockHeightRaw" (const getBlockHeightRaw) (const (GetBlockHeightRaw <$> height))
    same "GetBlockTime" getBlockTime (const (GetBlockTime <$> time <*> noTx))
    same "GetBlockTimeRaw" getBlockTimeRaw (const (GetBlockTimeRaw <$> time))
    same "GetBlockMTP" getBlockMTP (const (GetBlockMTP <$> time <*> noTx))
    same "GetBlockMTPRaw" getBlockMTPRaw (const (GetBlockMTPRaw <$> time))
    same "GetBlockHeights" getBlockHeights (const (GetBlockHeights <$> heights <*> noTx))
    same "GetTx" getTx (const (GetTx <$> arbitraryTxHash))
    same "GetTxs" getTxs (const (GetTxs <$> listOf1 arbitraryTxHash))
    same "GetTxRaw" getTxRaw (const (GetTxRaw <$> arbitraryTxHash))
    same "GetTxsRaw" getTxsRaw (const (GetTxsRaw <$> listOf1 arbitraryTxHash))
    same "GetTxsBlock" getTxsBlock (const (GetTxsBlock <$> arbitraryBlockHash))
    same "GetTxsBlockRaw" getTxsBlockRaw (const (GetTxsBlockRaw <$> arbitraryBlockHash))
    same "GetTxAfter" getTxAfter (const (GetTxAfter <$> arbitraryTxHash <*> height))
    same "PostTx" postTx (\net -> PostTx <$> sendable net)
    same "GetMempool" (const getMempool) (const (GetMempool <$> maybeOf limit <*> offset))
    same "GetAddrTxs" (paged getAddrTxs) (const (GetAddrTxs <$> address <*> limits))
    same "GetAddrsTxs" (paged getAddrsTxs) (const (GetAddrsTxs <$> listOf1 address <*> limits))
    same "GetAddrTxsFull" (paged getAddrTxsFull) (const (GetAddrTxsFull <$> address <*> limits))
    same "GetAddrsTxsFull" (paged getAddrsTxsFull) (const (GetAddrsTxsFull <$> listOf1 address <*> limits))
    same "GetAddrBalance" getAddrBalance (const (GetAddrBalance <$> address))
    same "GetAddrsBalance" getAddrsBalance (const (GetAddrsBalance <$> listOf1 address))
    same "GetAddrUnspent" (paged getAddrUnspent) (const (GetAddrUnspent <$> address <*> limits))
    same "GetAddrsUnspent" (paged getAddrsUnspent) (const (GetAddrsUnspent <$> listOf1 address <*> limits))
    same "GetAddrTokens" getAddrTokens (const (GetAddrTokens <$> address))
    same
      "GetTokenHolders"
      getTokenHolders
      (const (GetTokenHolders <$> arbitraryTxHash <*> maybeOf limit <*> offset))
    same "GetTokenUnspent" (paged getTokenUnspent) (const (GetTokenUnspent <$> arbitraryTxHash <*> limits))
    same "GetTokenTxs" (const (getTokenTxs unknownLimits)) (const (GetTokenTxs <$> arbitraryTxHash <*> limits))
    same "GetXPub" getXPub (const (GetXPub <$> arbitraryXPubKey <*> derive <*> noCache))
    same "GetXPubTxs" (paged getXPubTxs) (const (GetXPubTxs <$> arbitraryXPubKey <*> derive <*> limits <*> noCache))
    same
      "GetXPubTxsFull"
      (paged getXPubTxsFull)
      (const (GetXPubTxsFull <$> arbitraryXPubKey <*> derive <*> limits <*> noCache))
    same "GetXPubBalances" getXPubBalances (const (GetXPubBalances <$> arbitraryXPubKey <*> derive <*> noCache))
    same
      "GetXPubUnspent"
      (paged getXPubUnspent)
      (const (GetXPubUnspent <$> arbitraryXPubKey <*> derive <*> limits <*> noCache))
    same "DelCachedXPub" delCachedXPub (const (DelCachedXPub <$> arbitraryXPubKey <*> derive))
    same "GetHealth" (const getHealth) (const (pure GetHealth))
    same "GetDbStats" (const getDbStats) (const (pure GetDbStats))
    it "the events endpoint, as a request for every event" $
      forM_' chains $ \net ->
        new (getEvents net) noEvents `shouldBe` Right ("GET", "/events", [])

  describe "Endpoints refuse what the store would refuse, before sending it" $ do
    it "a transaction with witnesses on a network without SegWit" $
      forAll (arbitraryTx bch `suchThat` (not . null . (.witness))) $ \tx ->
        new (postTx bch) (PostTx tx) `shouldSatisfy` isLeft
    it "of addresses, transactions, blocks and heights" $ do
      new (getAddrsBalance btc) (GetAddrsBalance []) `shouldSatisfy` isLeft
      new (getTxs btc) (GetTxs []) `shouldSatisfy` isLeft
      new (getBlocks btc) (GetBlocks [] (NoTx False)) `shouldSatisfy` isLeft
      new (getBlockHeights btc) (GetBlockHeights (HeightsParam []) (NoTx False)) `shouldSatisfy` isLeft

  describe "The server parses what the client renders" $ do
    trips "GetBlock" getBlock (const (GetBlock <$> arbitraryBlockHash <*> noTx))
    trips "GetBlocks" getBlocks (const (GetBlocks <$> listOf1 arbitraryBlockHash <*> noTx))
    trips "GetBlockHeights" getBlockHeights (const (GetBlockHeights <$> heights <*> noTx))
    trips "GetTxAfter" getTxAfter (const (GetTxAfter <$> arbitraryTxHash <*> height))
    trips "PostTx" postTx (\net -> PostTx <$> sendable net)
    trips "GetAddrTxs" (paged getAddrTxs) (\net -> GetAddrTxs <$> arbitraryAddress net <*> limits)
    trips
      "GetAddrsUnspent"
      (paged getAddrsUnspent)
      (\net -> GetAddrsUnspent <$> listOf1 (arbitraryAddress net) <*> limits)
    trips "GetTokenHolders" getTokenHolders (const (GetTokenHolders <$> arbitraryTxHash <*> maybeOf limit <*> offset))
    trips "GetXPubTxs" (paged getXPubTxs) (const (GetXPubTxs <$> arbitraryXPubKey <*> derive <*> limits <*> noCache))
    trips "GetMempool" (const getMempool) (const (GetMempool <$> maybeOf limit <*> offset))
    trips "GetDsProof" (const getDsProof) (const (T.pack <$> listOf1 (elements "0123456789abcdef")))
    trips "Events" getEvents events
    trips "BinfoMultiAddr" getBinfoMultiAddr binfoMultiAddr
    trips "BinfoBalance" getBinfoBalance (\net -> BinfoBalanceRequest <$> active net <*> arbitrary)
    trips "BinfoRawAddr" getBinfoRawAddr binfoRawAddr
    trips "BinfoUnspent" getBinfoUnspent (\net -> BinfoUnspentRequest <$> active net <*> nat <*> nat <*> arbitrary)
    trips "BinfoHistory" getBinfoHistory binfoHistory
    trips "BinfoRawTx" getBinfoRawTx (const (BinfoTxRequest <$> binfoTxId <*> arbitrary <*> arbitrary))
    trips "BinfoBlock" getBinfoBlock (const (BinfoBlockRequest <$> binfoBlockId <*> arbitrary <*> arbitrary))
    trips "BinfoLatest" (const getBinfoLatest) (const (BinfoLatestRequest <$> arbitrary))
    trips "BinfoMempool" getBinfoMempool (const (BinfoMempoolRequest <$> maybeOf nat <*> nat <*> arbitrary))
    trips "BinfoBlockHeight" getBinfoBlockHeight (const (BinfoBlockHeightRequest <$> arbitrary <*> arbitrary))
    trips "BinfoBlocksDay" getBinfoBlocksDay (const (BinfoBlocksDayRequest <$> arbitrary))
    trips "Q addresstohash" Q.getAddressHash arbitraryAddress
    trips "Q hashtoaddress" Q.getHashAddress (const arbitraryHash160)
    trips "Q addrpubkey" Q.getPubKeyAddress (const (snd <$> arbitraryKeyPair))
    trips "Q hashpubkey" (const Q.getPubKeyHash) (const (T.pack <$> listOf (elements "0123456789abcdef")))
    trips "Q txresult" Q.getTxResult (\net -> (,) <$> binfoTxId <*> arbitraryAddress net)
    trips "Q txfee" Q.getTxFee (const binfoTxId)
    trips "Q addressfirstseen" Q.getAddressFirstSeen arbitraryAddress

  describe "A parameter that does not read is answered in the store's words" $ do
    it "Invalid value for parameter, on the native API" $
      refused getMempool.request [("limit", "x")]
        `shouldBe` Just (ApiExcept (UserError "Invalid value for parameter limit: x"))
    it "The parameter after is not a hash, on /events" $
      refused (getEvents btc).request [("after", "x")]
        `shouldBe` Just (ApiExcept (UserError "The parameter after is not a hash"))
    it "Could not read parameter, on /events" $ do
      refused (getEvents btc).request [("quiet", "maybe")]
        `shouldBe` Just (ApiExcept (UserError "Could not read parameter quiet"))
      refused (getEvents btc).request [("addresses", "nope")]
        `shouldBe` Just (ApiExcept (UserError "Could not read parameter addresses"))
    it "the first wrong one in the order the store reads them" $
      refused (getEvents btc).request [("flags", "x"), ("quiet", "maybe")]
        `shouldBe` Just (ApiExcept (UserError "Could not read parameter quiet"))
    it "Unknown parameter, naming those refused and not those of the route" $
      storeErrors.param (Unknown ["limt", "ofset"] ["limit", "offset", "height"])
        `shouldBe` ApiExcept (UserError "Unknown parameter: limt, ofset")
    it "invalid address, on Blockchain.info" $ do
      refused (getBinfoBalance btc).request [("active", "nope")]
        `shouldBe` Just (ApiExcept (UserError "invalid address"))
      refused (getBinfoMultiAddr btc).request [("onlyShow", "nope")]
        `shouldBe` Just (ApiExcept (UserError "invalid address"))

  describe "The content type, in the bytes the store writes" $ do
    let contentType :: Endpoint i o -> o -> Maybe ByteString
        contentType e x = lookup hContentType (e.response.send x).headers
    it "is application/json; charset=utf-8 for the double-spend proofs, as the store's streamEncoding" $ do
      contentType getDsProofs (streamOf []) `shouldBe` Just "application/json; charset=utf-8"
      contentType getDsProof (Object KeyMap.empty) `shouldBe` Just "application/json; charset=utf-8"
    it "is application/json; charset=utf-8 for Blockchain.info, and application/json for the native API" $ do
      contentType (getBinfoBlocksDay bch) (streamOf []) `shouldBe` Just "application/json; charset=utf-8"
      contentType getMempool (streamOf []) `shouldBe` Just "application/json"

  describe "The OpenAPI file" $ do
    it "is made for each chain, with and without Blockchain.info" $
      forM_' chains $ \net ->
        forM_' [False, True] $ \binfo ->
          storeOpenApi net unknownLimits binfo `shouldSatisfy` either (const False) (const True)
    it "has examples that conform to their schemas" $
      forM_' [btc, bch] $ \net ->
        examplesConform storeErrors (storeApi net unknownLimits True) `shouldBe` []
    it "shows each example of an answer of swagger.yaml on a network at least" $
      -- the operations under POST of Blockchain.info show the examples of
      -- those under GET, which are the same
      -- the samples of every operation on every network, counted once: the
      -- API of a network is made once, not once for each operation
      let shown =
            Map.fromListWith
              (+)
              [ (i, length o.answerSamples)
              | net <- chains,
                DescribedHttp o <- storeApi net unknownLimits True,
                Just i <- [o.operationId]
              ]
       in forM_' (NativeDocs.operations <> filter (not . posted) BinfoDocs.operations) $ \d ->
            (d.operationId, Map.findWithDefault 0 d.operationId shown >= length d.answers)
              `shouldBe` (d.operationId, True)
    it "says what every operation, parameter and answer is, and shows each answer" $
      forM_' [btc, bch] $
        \net -> undocumented net `shouldBe` []
    -- the validator runs from its variable as a plain process, or from the
    -- flake in Podman: the test fails, and says why, when it can do neither
    it "validates against the official schemas of OpenAPI 3.1" $ do
      backend <- chooseBackend [validatorVariable]
      withSystemTempDirectory "openapi" $ \dir ->
        forM_' [btc, bch] $ \net -> case storeOpenApi net unknownLimits True of
          Left problems -> expectationFailure (show problems)
          Right tree -> do
            let file = dir </> ("store-" <> net.name <> ".json")
            L.writeFile file (openApiJson tree)
            (result, _, problems) <- runTool backend openApiValidator [file] dir
            (result, problems) `shouldBe` (ExitSuccess, "")

  describe "Against the store's swagger.yaml" $ do
    it "has the same operations, but those listed" $ do
      file <- swaggerOperations
      let mine = generatedOperations bch
      (sort (Map.keys mine \\ Map.keys file), sort (Map.keys file \\ Map.keys mine))
        `shouldBe` (sort onlyHere, [])
    it "has the same parameters, with the same required flags, but those listed" $ do
      file <- swaggerOperations
      let mine = generatedOperations bch
          differ =
            [ (k, sort (p \\ q), sort (q \\ p))
            | (k, p) <- Map.toList mine,
              Just q <- [Map.lookup k file],
              sort p /= sort q
            ]
      differ `shouldBe` paramDifferences
  where
    isLeft = either (const True) (const False)
    posted d = "postBinfo" `T.isPrefixOf` d.operationId

-- | The error that the store answers to a query string that a request does
-- not read, or 'Nothing' if it reads.
refused :: Request i a -> [(Text, Text)] -> Maybe ApiError
refused r q = either (Just . storeErrors.param) (const Nothing) (parseRequest r (Incoming [] q [] Nothing))

-- | The operations of the generated file that @swagger.yaml@ does not
-- have: the native endpoints that the store also answers under @POST@,
-- with their lists in a form ('Warpy.Endpoint.alsoPost'), which the
-- store's file never listed, and the aliases of @rawaddr@ that the store
-- answers and its file does not name.
onlyHere :: [(Text, Text)]
onlyHere =
  [ ("post", "/address/balances"),
    ("post", "/address/transactions"),
    ("post", "/address/transactions/full"),
    ("post", "/address/unspent"),
    ("post", "/block/heights"),
    ("post", "/blocks"),
    ("post", "/transactions/raw")
  ]

-- | The parameters that differ, by operation: those the generated file has
-- and @swagger.yaml@ does not, then the reverse. @nocache@, which the store
-- takes and ignores so that older clients are not refused, and which its
-- file no longer names; and @no_compact@ of @multiaddr@, the older name of
-- @noCompact@, which the store still reads.
paramDifferences :: [((Text, Text), [(Text, Bool)], [(Text, Bool)])]
paramDifferences =
  [ (("get", "/blockchain/multiaddr"), [("no_compact", False)], []),
    (("get", "/xpub/{xpub}"), [("nocache", False)], []),
    (("get", "/xpub/{xpub}/balances"), [("nocache", False)], []),
    (("get", "/xpub/{xpub}/transactions"), [("nocache", False)], []),
    (("get", "/xpub/{xpub}/transactions/full"), [("nocache", False)], []),
    (("get", "/xpub/{xpub}/unspent"), [("nocache", False)], [])
  ]

-- | What the generated file of a network leaves unsaid: an operation without
-- a summary, a parameter without a description, a successful answer without
-- an example, but for those that 'noExample' lists. The hand-written file
-- said all of it, and a gap that opens again is found here.
undocumented :: Network -> [Text]
undocumented net = case storeOpenApi net unknownLimits True of
  Left problems -> problems
  Right tree -> concatMap operation (operationList (toValue tree))
  where
    operation (method, path, op) =
      [where' <> ": no summary" | text "summary" op == Nothing]
        <> [where' <> ": parameter " <> name p <> " has no description" | p <- params, text "description" p == Nothing]
        <> [ where' <> ": the " <> status <> " has no example (" <> ct <> ")"
           | (status, r) <- responses,
             T.isPrefixOf "2" status,
             (ct, m) <- media r,
             not (has "examples" m || has "example" m),
             lookup (method, path) noExample == Nothing
           ]
      where
        where' = method <> " " <> path
        params = [p | Just (Array a) <- [KeyMap.lookup "parameters" op'], p <- toList a]
        name p = fromMaybe "?" (text "name" p)
        responses = case KeyMap.lookup "responses" op' of
          Just (Object o) -> [(Key.toText k, v) | (k, v) <- KeyMap.toList o]
          _ -> []
        media r = case at ["content"] r of
          Just (Object o) -> [(Key.toText k, v) | (k, v) <- KeyMap.toList o]
          _ -> []
        op' = case op of
          Object o -> o
          _ -> mempty
    text k v = case at [k] v of
      Just (String t) | not (T.null (T.strip t)) -> Just t
      _ -> Nothing
    has k v = isJust (at [k] v)
    at [] v = Just v
    at (k : ks) (Object o) = KeyMap.lookup (Key.fromText k) o >>= at ks
    at _ _ = Nothing

-- | The operations of an OpenAPI file, with their method and path, and
-- every @$ref@ of their parameters and answers resolved (and no other, which
-- may be recursive).
operationList :: Value -> [(Text, Text, Value)]
operationList doc =
  [ (Key.toText m, Key.toText p, shallow op)
  | Just (Object paths) <- [at ["paths"] doc],
    (p, Object item) <- KeyMap.toList paths,
    (m, op) <- KeyMap.toList item,
    Key.toText m `elem` ["get", "post", "put", "delete"]
  ]
  where
    shallow (Object o) = Object (KeyMap.mapWithKey (\k v -> if k `elem` resolved then each v else v) o)
    shallow v = v
    resolved = ["parameters", "responses"]
    each (Array a) = Array (fmap deref a)
    each (Object o) = Object (fmap deref o)
    each v = v
    deref (Object o)
      | Just (String r) <- KeyMap.lookup "$ref" o,
        Just path <- T.stripPrefix "#/" r,
        Just v <- at (T.splitOn "/" path) doc =
          v
    deref v = v
    at [] v = Just v
    at (k : ks) (Object o) = KeyMap.lookup (Key.fromText k) o >>= at ks
    at _ _ = Nothing

-- | The successful answers that cannot show an example, by method and path,
-- with the reason: none.
noExample :: [((Text, Text), Text)]
noExample = []

-- | The operations of the store's @swagger.yaml@, a copy of which is in
-- the test data, with their parameters and whether each is required.
swaggerOperations :: IO (Map.Map (Text, Text) [(Text, Bool)])
swaggerOperations = do
  doc <- either (error . show) id <$> Yaml.decodeFileEither "test/data/store-swagger.yaml"
  return (operationsOf doc)

-- | The operations of the generated file of a network.
generatedOperations :: Network -> Map.Map (Text, Text) [(Text, Bool)]
generatedOperations net = case storeOpenApi net unknownLimits True of
  Left problems -> error (show problems)
  Right tree -> operationsOf (toValue tree)

-- | The operations of an OpenAPI file: the method and path of each, and
-- its parameters with whether each is required, @$ref@ resolved.
operationsOf :: Value -> Map.Map (Text, Text) [(Text, Bool)]
operationsOf doc =
  Map.fromList
    [ ((Key.toText m, Key.toText p), mapMaybe param (array (KeyMap.lookup "parameters" op)))
    | Just (Object paths) <- [at ["paths"] doc],
      (p, Object item) <- KeyMap.toList paths,
      (m, Object op) <- KeyMap.toList item,
      Key.toText m `elem` ["get", "post", "put", "delete"]
    ]
  where
    array (Just (Array a)) = toList a
    array _ = []
    param v = case resolve v of
      Object o
        | Just (String n) <- KeyMap.lookup "name" o ->
            Just (n, KeyMap.lookup "required" o == Just (Bool True))
        -- the store's file writes the name of @n@ of @multiaddr@ bare, which
        -- YAML 1.1, as the package yaml reads it, takes for false
        | Just (Bool False) <- KeyMap.lookup "name" o ->
            Just ("n", KeyMap.lookup "required" o == Just (Bool True))
      _ -> Nothing
    resolve (Object o)
      | Just (String r) <- KeyMap.lookup "$ref" o,
        Just path <- T.stripPrefix "#/" r,
        Just v <- at (T.splitOn "/" path) doc =
          v
    resolve v = v
    at [] v = Just v
    at (k : ks) (Object o) = KeyMap.lookup (Key.fromText k) o >>= at ks
    at _ _ = Nothing

-- | The method, path and query that the old client sends for a request,
-- or 'Nothing' where it answers an error instead.
old :: (ApiResource a b) => Network -> a -> Maybe (Method, Text, [(Text, Text)])
old net a
  | not (pathEncodes net a) = Nothing
  | otherwise = do
      qs <- mapM (\(ParamBox p) -> (paramLabel p,) . T.intercalate "," <$> encodeParam net p) (snd (queryParams a))
      Just (renderStdMethod (resourceMethod (asProxy a)), queryPath net a, qs)

-- | The method, path and query that an endpoint renders for an input, or
-- the refusal.
new :: Endpoint i o -> i -> Either Text (Method, Text, [(Text, Text)])
new e i = case renderRequest e.request i of
  Left r -> Left r.reason
  Right r -> Right (e.method, "/" <> T.intercalate "/" r.segments, r.query)

-- | An endpoint against the old client on generated inputs and networks:
-- the same request, and a refusal where the old client answers an error.
-- The body of a publication too.
same :: (ApiResource a b, Show a) => String -> (Network -> Endpoint a o) -> (Network -> Gen a) -> Spec
same name endpoint gen =
  prop name $ eachChain $ \net -> forAll (gen net) $ \a ->
    case (old net a, new (endpoint net) a) of
      (Just o, Right n) -> o === n .&&. body net a === sentBody (endpoint net) a
      (Nothing, Left _) -> property True
      (o, n) -> counterexample (show (o, n)) False
  where
    body net a = case resourceBody a of
      Just (PostBox t) | pathEncodes net a -> Just (L.fromStrict (TE.encodeUtf8 t))
      _ -> Nothing
    sentBody e a = either (const Nothing) (fmap snd . (.bodyOut)) (renderRequest e.request a)

-- | The law of an endpoint on generated inputs that the client writes.
trips :: (Eq i, Show i) => String -> (Network -> Endpoint i o) -> (Network -> Gen i) -> Spec
trips name endpoint gen =
  prop name $ eachChain $ \net -> forAll (gen net) $ \i ->
    case renderRequest (endpoint net).request i of
      Left _ -> property True
      Right _ -> requestRoundTrips (endpoint net) i === Right ()

-- | An endpoint that takes the limits of the server, with none known.
paged :: (Network -> ApiLimits -> e) -> Network -> e
paged f net = f net unknownLimits

-- | Each of a list, in order.
forM_' :: (Monad m) => [a] -> (a -> m ()) -> m ()
forM_' xs f = mapM_ f xs

noTx :: Gen NoTx
noTx = NoTx <$> arbitrary

noCache :: Gen NoCache
noCache = NoCache <$> arbitrary

natural :: Gen Natural
natural = oneof [arbitrarySizedNatural, fromIntegral <$> (arbitrary :: Gen Word64)]

height :: Gen HeightParam
height = HeightParam <$> natural

heights :: Gen HeightsParam
heights = HeightsParam <$> listOf1 natural

time :: Gen TimeParam
time = TimeParam <$> arbitrary

limit :: Gen LimitParam
limit = LimitParam <$> natural

offset :: Gen OffsetParam
offset = OffsetParam <$> oneof [pure 0, natural]

maybeOf :: Gen a -> Gen (Maybe a)
maybeOf g = oneof [pure Nothing, Just <$> g]

-- | Starts of every kind, also those that cannot be written.
start :: Gen StartParam
start =
  oneof
    [ StartParamHash <$> arbitraryHash256,
      StartParamHeight <$> natural,
      StartParamTime <$> oneof [arbitrary, choose (1230767990, 1230768010)]
    ]

limits :: Gen LimitsParam
limits = LimitsParam <$> maybeOf limit <*> offset <*> maybeOf start

-- | A transaction that the network reads: on a network without SegWit, one
-- without witnesses, which the old client sent and the store refused.
sendable :: Network -> Gen Tx
sendable net
  | net.segWit = arbitraryTx net
  | otherwise = arbitraryTx net `suchThat` (null . (.witness))

-- | An address of any network, so that some cannot be written.
address :: Gen Address
address = elements chains >>= arbitraryAddress

derive :: Gen DeriveType
derive = elements [minBound .. maxBound]

nat :: Gen Natural
nat = natural

-- | Addresses and extended keys of a network.
binfoAddrs :: Network -> Gen [BinfoAddr]
binfoAddrs net = listOf (binfoAddr net)

binfoAddr :: Network -> Gen BinfoAddr
binfoAddr net = oneof [BinfoAddr <$> arbitraryAddress net, BinfoXpub <$> arbitraryXPubKey]

active :: Network -> Gen BinfoActive
active net = BinfoActive <$> binfoAddrs net <*> binfoAddrs net <*> binfoAddrs net

binfoTxId :: Gen BinfoTxId
binfoTxId = oneof [BinfoTxIdHash <$> arbitraryTxHash, BinfoTxIdIndex <$> arbitrary]

binfoBlockId :: Gen BinfoBlockId
binfoBlockId = oneof [BinfoBlockHash <$> arbitraryBlockHash, BinfoBlockIndex <$> arbitrary]

binfoMultiAddr :: Network -> Gen BinfoMultiAddrRequest
binfoMultiAddr net =
  BinfoMultiAddrRequest
    <$> active net
    <*> binfoAddrs net
    <*> maybeOf nat
    <*> nat
    <*> arbitrary
    <*> arbitrary
    <*> maybeOf (elements ["USD", "eur", "Jpy"])
    <*> arbitrary
    <*> arbitrary
    <*> elements
      [ BinfoFilterAll,
        BinfoFilterSent,
        BinfoFilterReceived,
        BinfoFilterMoved,
        BinfoFilterConfirmed,
        BinfoFilterMempool
      ]

binfoRawAddr :: Network -> Gen BinfoRawAddrRequest
binfoRawAddr net =
  BinfoRawAddrRequest
    <$> binfoAddr net
    <*> (if net.segWit then derive else pure DeriveNormal)
    <*> maybeOf nat
    <*> nat
    <*> arbitrary

-- | Days from 1970 to 9999, which the store reads, and some it does not.
binfoHistory :: Network -> Gen BinfoHistoryRequest
binfoHistory net = BinfoHistoryRequest <$> active net <*> day <*> day <*> maybeOf (pure "USD")
  where
    day = ModifiedJulianDay <$> oneof [choose (40587, 2973483), arbitrary]

-- | What a client of @\/events@ may ask for.
events :: Network -> Gen EventsRequest
events net =
  EventsRequest
    <$> maybeOf (txHashToHex <$> arbitraryTxHash)
    <*> arbitrary
    <*> listOf (arbitraryAddress net)
    <*> maybeOf arbitraryXPubKey
    <*> listOf derive
    <*> maybeOf (encodeHex . B.pack <$> listOf arbitrary)
    <*> maybeOf arbitrary
    <*> maybeOf arbitrary
    <*> maybeOf arbitrary

-- | The variable that holds the path of the validator of the OpenAPI file
-- in the store: the flake sets it in its check and in its development
-- shell, and with it unset the validator runs in Podman.
validatorVariable :: String
validatorVariable = "HASKOIN_TEST_OPENAPI_VALIDATOR"

-- | The validator of the OpenAPI file (@scripts/validate-openapi.py@ with
-- the schemas of OpenAPI 3.1 and a Python that has @jsonschema@, built by
-- @packages.SYSTEM.openapi-validator@ of the flake), in both of its forms.
openApiValidator :: Tool
openApiValidator =
  tool validatorVariable $ do
    flake <- flakeFolder
    return (flakeProgram flake (packageAttribute "openapi-validator") "bin/openapi-validator")
