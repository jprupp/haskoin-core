{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The endpoints of "Haskoin.Store.Api" against the store's client and
-- documentation: a server that parses back what the client renders,
-- an OpenAPI file that validates and whose examples conform, and the same
-- paths, methods and parameters as the store's @swagger.yaml@, but for
-- the differences listed here with their reasons.
module Haskoin.Store.ApiSpec (spec) where

import Chains
import Data.Aeson (Value (..))
import Data.Aeson qualified as A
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
import Haskoin.Store.Api.Mempool
import Haskoin.Store.Api.Transactions
import Haskoin.Store.Api.XPubs
import Haskoin.Store.Data
  ( BinfoAddr (..),
    BinfoBlockId (..),
    BinfoFilter (..),
    BinfoHeight (..),
    BinfoTxId (..),
    DeriveType (..),
    Except (..),
  )
import Haskoin.Store.Gen ()
import Haskoin.Store.WebCommon
import Haskoin.Util.Arbitrary
import Network.HTTP.Types (Method, hContentType, status400)
import Numeric.Natural (Natural)
import System.Exit (ExitCode (..))
import System.FilePath ((</>))
import System.IO.Temp (withSystemTempDirectory)
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck
import TestFlake (flakeFolder, packageAttribute)
import Testbed (chooseRunner)
import Testbed.Container (flakeProgram)
import Testbed.Tool (Tool, runTool, tool)
import Warpy.Endpoint (Endpoint (..), incomingOf, requestRoundTrips)
import Warpy.Error (Errors (..), ParamError (..))
import Warpy.OpenApi (Described (..), Operation (..), examplesConform, openApiJson)
import Warpy.Request (Incoming (..), Refusal (..), Rendered (..), Request, parseRequest, renderRequest)
import Warpy.Response (Outgoing (..), Payload (..), Response (..))
import Warpy.Stream (streamOf)
import Warpy.Tree (toValue)

spec :: Spec
spec = do
  describe "Events" $ do
    it "the events endpoint, as a request for every event" $
      sequence_ $
        chains $ \(_ :: Network n) ->
          new (getEvents @n) noEvents `shouldBe` Right ("GET", "/events", [])

  describe "Endpoints refuse what the store would refuse, before sending it" $ do
    it "a transaction with witnesses on a network without SegWit" $
      forAll (arbitraryTx @'Bch `suchThat` (not . null . (.witness))) $ \tx ->
        new (postTx @'Bch) (PostTx tx) `shouldSatisfy` isLeft
    it "of addresses, transactions, blocks and heights" $ do
      new (getAddrsBalance @'Btc) (GetAddrsBalance []) `shouldSatisfy` isLeft
      new (getTxs @'Btc) (GetTxs []) `shouldSatisfy` isLeft
      new (getBlocks @'Btc) (GetBlocks [] (NoTx False)) `shouldSatisfy` isLeft
      new (getBlockHeights @'Btc) (GetBlockHeights (HeightsParam []) (NoTx False)) `shouldSatisfy` isLeft

  describe "The server parses what the client renders" $ do
    trips "GetBlock" (trip (\(_ :: Network n) -> getBlock @n) (const (GetBlock <$> arbitraryBlockHash <*> noTx)))
    trips
      "GetBlocks"
      ( trip
          (\(_ :: Network n) -> getBlocks @n)
          (const (GetBlocks <$> listOf1 arbitraryBlockHash <*> noTx))
      )
    trips
      "GetBlockHeights"
      ( trip
          (\(_ :: Network n) -> getBlockHeights @n)
          (const (GetBlockHeights <$> heights <*> noTx))
      )
    trips "GetTxAfter" (trip getTxAfter (const (GetTxAfter <$> arbitraryTxHash <*> height)))
    trips
      "PostTx"
      ( trip
          (\(_ :: Network n) -> postTx @n)
          (\net -> PostTxWith <$> sendable net <*> maybeOf (listOf arbitraryAddress))
      )
    trips
      "GetAddrTxs"
      ( trip
          (\(_ :: Network n) -> getAddrTxs @n unknownLimits)
          (\_ -> GetAddrTxs <$> arbitraryAddress <*> limits)
      )
    trips
      "GetAddrsUnspent"
      ( trip
          (\(_ :: Network n) -> getAddrsUnspent @n unknownLimits)
          (\_ -> GetAddrsUnspent <$> listOf1 arbitraryAddress <*> limits)
      )
    trips
      "GetTokenHolders"
      ( trip
          (\(_ :: Network n) -> getTokenHolders @n)
          (const (GetTokenHolders <$> arbitraryTxHash <*> maybeOf limit <*> offset))
      )
    trips "GetXPubTxs" (trip (paged getXPubTxs) (const (GetXPubTxs <$> arbitraryXPubKey <*> derive <*> limits)))
    trips "GetMempool" (trip (const getMempool) (const (GetMempool <$> maybeOf limit <*> offset)))
    trips "GetDsProof" (trip (const getDsProof) (const (T.pack <$> listOf1 (elements "0123456789abcdef"))))
    trips "Events" (trip (\(_ :: Network n) -> getEvents @n) events)
    trips "BinfoMultiAddr" (trip (\(_ :: Network n) -> getBinfoMultiAddr @n) binfoMultiAddr)
    trips
      "BinfoBalance"
      ( trip
          (\(_ :: Network n) -> getBinfoBalance @n)
          (\net -> BinfoBalanceRequest <$> active net <*> arbitrary)
      )
    trips "BinfoRawAddr" (trip (\(_ :: Network n) -> getBinfoRawAddr @n) binfoRawAddr)
    trips
      "BinfoUnspent"
      ( trip
          (\(_ :: Network n) -> getBinfoUnspent @n)
          (\net -> BinfoUnspentRequest <$> active net <*> nat <*> nat <*> arbitrary)
      )
    trips "BinfoHistory" (trip (\(_ :: Network n) -> getBinfoHistory @n) binfoHistory)
    trips
      "BinfoRawTx"
      ( trip
          (\(_ :: Network n) -> getBinfoRawTx @n)
          (const (BinfoTxRequest <$> binfoTxId <*> arbitrary <*> arbitrary))
      )
    trips
      "BinfoBlock"
      ( trip
          (\(_ :: Network n) -> getBinfoBlock @n)
          (const (BinfoBlockRequest <$> binfoBlockId <*> arbitrary <*> arbitrary))
      )
    trips "BinfoLatest" (trip (const getBinfoLatest) (const (BinfoLatestRequest <$> arbitrary)))
    trips
      "BinfoMempool"
      ( trip
          (\(_ :: Network n) -> getBinfoMempool @n)
          (const (BinfoMempoolRequest <$> maybeOf nat <*> nat <*> arbitrary))
      )
    trips
      "BinfoBlockHeight"
      ( trip
          (\(_ :: Network n) -> getBinfoBlockHeight @n)
          (const (BinfoBlockHeightRequest <$> arbitrary <*> arbitrary))
      )
    trips "BinfoBlocksDay" (trip getBinfoBlocksDay (const (BinfoBlocksDayRequest <$> arbitrary)))
    trips "Q addresstohash" (trip (\(_ :: Network n) -> Q.getAddressHash @n) (const arbitraryAddress))
    trips "Q hashtoaddress" (trip (\(_ :: Network n) -> Q.getHashAddress @n) (const arbitraryHash160))
    trips "Q addrpubkey" (trip (\(_ :: Network n) -> Q.getPubKeyAddress @n) (const (snd <$> arbitraryKeyPair)))
    trips "Q hashpubkey" (trip (const Q.getPubKeyHash) (const (T.pack <$> listOf (elements "0123456789abcdef"))))
    trips "Q txresult" (trip (\(_ :: Network n) -> Q.getTxResult @n) (\_ -> (,) <$> binfoTxId <*> arbitraryAddress))
    trips "Q txfee" (trip Q.getTxFee (const binfoTxId))
    trips "Q addressfirstseen" (trip (\(_ :: Network n) -> Q.getAddressFirstSeen @n) (const arbitraryAddress))

  describe "A parameter that does not read is answered in the store's words" $ do
    it "Invalid value for parameter, on the native API" $
      refused getMempool.request [("limit", "x")]
        `shouldBe` Just (ApiExcept (UserError "Invalid value for parameter limit: x"))
    it "The parameter after is not a hash, on /events" $
      refused (getEvents @'Btc).request [("after", "x")]
        `shouldBe` Just (ApiExcept (UserError "The parameter after is not a hash"))
    it "Could not read parameter, on /events" $ do
      refused (getEvents @'Btc).request [("quiet", "maybe")]
        `shouldBe` Just (ApiExcept (UserError "Could not read parameter quiet"))
      refused (getEvents @'Btc).request [("addresses", "nope")]
        `shouldBe` Just (ApiExcept (UserError "Could not read parameter addresses"))
    it "the first wrong one in the order the store reads them" $
      refused (getEvents @'Btc).request [("flags", "x"), ("quiet", "maybe")]
        `shouldBe` Just (ApiExcept (UserError "Could not read parameter quiet"))
    it "Unknown parameter, naming those refused and not those of the route" $
      storeErrors.param (Unknown ["limt", "ofset"] ["limit", "offset", "height"])
        `shouldBe` ApiExcept (UserError "Unknown parameter: limt, ofset")
    it "invalid address, on Blockchain.info" $ do
      refused (getBinfoBalance @'Btc).request [("active", "nope")]
        `shouldBe` Just (ApiExcept (UserError "invalid address"))
      refused (getBinfoMultiAddr @'Btc).request [("onlyShow", "nope")]
        `shouldBe` Just (ApiExcept (UserError "invalid address"))

  describe "protect and exempt of POST /transactions" $ do
    let addr = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
        other = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"
        cash = "bitcoincash:qp3wjpa3tjlj042z2wv7hahsldgwhwy0rq9sywjpyy"
        reading tx q x = postedWith tx q `shouldBe` x
        invalid n v = Left (ApiExcept (UserError (T.unpack ("Invalid value for parameter " <> n <> ": " <> v))))
        needs = Left (ApiExcept (UserError "exempt needs protect=true"))
        address t = fromMaybe (error ("not an address: " <> T.unpack t)) (textToAddr t) :: Address 'Btc
        queryOf = fmap (\(_, _, q) -> q)
    it "reads protect and exempt" $
      forAll (sendable btc) $ \tx -> do
        reading tx [] (Right Nothing)
        reading tx [("protect", "false")] (Right Nothing)
        reading tx [("protect", "true")] (Right (Just []))
        reading tx [("protect", "true"), ("exempt", addr <> "," <> other)] (Right (Just [address addr, address other]))
    it "writes nothing without protection, and no exempt for an empty list" $
      forAll (sendable btc) $ \tx -> do
        queryOf (new (postTx @'Btc) (PostTxWith tx Nothing)) `shouldBe` Right []
        queryOf (new (postTx @'Btc) (PostTxWith tx (Just []))) `shouldBe` Right [("protect", "true")]
        queryOf (new (postTx @'Btc) (PostTxWith tx (Just [address addr])))
          `shouldBe` Right [("protect", "true"), ("exempt", addr)]
    it "reads protect as notx does: exactly true or false" $
      forAll (sendable btc) $ \tx -> do
        reading tx [("protect", "TRUE")] (invalid "protect" "TRUE")
        reading tx [("protect", "1")] (invalid "protect" "1")
    it "refuses exempt without protect=true" $
      forAll (sendable btc) $ \tx -> do
        reading tx [("exempt", addr)] needs
        reading tx [("protect", "false"), ("exempt", addr)] needs
    it "refuses an empty list and an address of another network, before the cross-check" $
      forAll (sendable btc) $ \tx -> do
        reading tx [("protect", "true"), ("exempt", "")] (invalid "exempt" "")
        reading tx [("protect", "false"), ("exempt", "")] (invalid "exempt" "")
        reading tx [("exempt", "")] (invalid "exempt" "")
        reading tx [("protect", "true"), ("exempt", cash)] (invalid "exempt" cash)
        reading tx [("exempt", cash)] (invalid "exempt" cash)
        reading tx [("protect", "maybe"), ("exempt", addr)] (invalid "protect" "maybe")
    it "answers checked only when the rules ran, and reads it back" $
      forAll arbitraryTxHash $ \h ->
        forM_' [Published h Nothing False, Published h (Just "took") False, Published h (Just "took") True] $ \p ->
          answered p `shouldBe` (Just (Right p), p.checked)
    it "the error key-exposure goes to JSON and back, with status 400" $ do
      let words' = "Not sent: the transaction pays 1Abc, which has spent before" :: Text
          e = KeyExposure (T.unpack words')
      A.toJSON e `shouldBe` A.object ["error" A..= ("key-exposure" :: Text), "message" A..= words']
      A.fromJSON (A.toJSON e) `shouldBe` A.Success e
      (\(st, _, _) -> st) (storeErrors.encode (ApiExcept e)) `shouldBe` status400
      storeErrors.decode status400 (A.toJSON e) `shouldBe` Just (ApiExcept e)

  describe "A height of Blockchain.info is read as digits, never as a number" $ do
    let atHeight t =
          either
            (Left . storeErrors.param)
            (Right . (.height))
            (parseRequest (getBinfoBlockHeight @'Btc).request (Incoming [("height", t)] [] [] Nothing))
        block t =
          either
            (Left . storeErrors.param)
            (Right . (.block))
            (parseRequest (getBinfoBlock @'Btc).request (Incoming [("block", t)] [] [] Nothing))
        digits30 = "123456789012345678901234567890"
    it "block-height: up to 4294967295 fits, above it is kept as its digits" $ do
      atHeight "0" `shouldBe` Right (BinfoHeightAt 0)
      atHeight "4294967295" `shouldBe` Right (BinfoHeightAt 4294967295)
      atHeight "4294967296" `shouldBe` Right (BinfoHeightPast "4294967296")
      atHeight digits30 `shouldBe` Right (BinfoHeightPast digits30)
      atHeight "0004294967296" `shouldBe` Right (BinfoHeightPast "4294967296")
      atHeight "0000000000000000000000000000001" `shouldBe` Right (BinfoHeightAt 1)
    it "block-height: a text that is not decimal digits is not found (404)" $
      forM_' ["x", "-1", "+1", "0x1", "", "1.5", " 1"] $ \t ->
        (t, atHeight t) `shouldBe` (t, Left (ApiExcept ThingNotFound))
    it "rawblock: the same, as a block index" $ do
      block "4294967295" `shouldBe` Right (BinfoBlockIndex 4294967295)
      block "4294967296" `shouldBe` Right (BinfoBlockPast "4294967296")
      block digits30 `shouldBe` Right (BinfoBlockPast digits30)
      block "0004294967296" `shouldBe` Right (BinfoBlockPast "4294967296")
    it "rawblock: 64 digits are a block hash first, as before" $
      block (T.replicate 64 "7") `shouldSatisfy` (\case Right (BinfoBlockHash _) -> True; _ -> False)
    it "rawblock: a text that is not decimal digits is not found (404)" $
      forM_' ["x", "-1", "+1", "0x1", ""] $ \t ->
        (t, block t) `shouldBe` (t, Left (ApiExcept ThingNotFound))
    it "a height of 100,000 digits is read at once" $ do
      atHeight (T.replicate 100000 "9") `shouldBe` Right (BinfoHeightPast (T.replicate 100000 "9"))
      block (T.replicate 100000 "9") `shouldBe` Right (BinfoBlockPast (T.replicate 100000 "9"))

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
      sequence_ $
        chains $ \net ->
          forM_' [False, True] $ \binfo ->
            storeOpenApi net unknownLimits binfo `shouldSatisfy` either (const False) (const True)
    it "has examples that conform to their schemas" $
      sequence_ $
        chains $ \net ->
          examplesConform storeErrors (storeApi net unknownLimits True) `shouldBe` []
    it "shows each example of an answer of swagger.yaml on a network at least" $
      -- the operations under POST of Blockchain.info show the examples of
      -- those under GET, which are the same
      -- the samples of every operation on every network, counted once: the
      -- API of a network is made once, not once for each operation
      let shown =
            Map.fromListWith
              (+)
              . concat
              $ chains
              $ \net ->
                [ (i, length o.answerSamples)
                | DescribedHttp o <- storeApi net unknownLimits True,
                  Just i <- [o.operationId]
                ]
       in forM_' (NativeDocs.operations <> filter (not . posted) BinfoDocs.operations) $ \d ->
            (d.operationId, Map.findWithDefault 0 d.operationId shown >= length d.answers)
              `shouldBe` (d.operationId, True)
    it "says what every operation, parameter and answer is, and shows each answer" $
      sequence_ $
        chains $
          \net -> undocumented net `shouldBe` []
    -- the validator runs from its variable as a plain process, or from the
    -- flake in Podman: the test fails, and says why, when it can do neither
    it "validates against the official schemas of OpenAPI 3.1" $ do
      backend <- chooseRunner [validatorVariable]
      withSystemTempDirectory "openapi" $ \dir ->
        sequence_ $ chains $ \net -> case storeOpenApi net unknownLimits True of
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

-- | What the store reads of a post of a transaction on Bitcoin with a
-- query string: the protection asked, or the error that it answers.
postedWith :: Tx 'Btc -> [(Text, Text)] -> Either ApiError (Maybe [Address 'Btc])
postedWith tx q = case incomingOf (postTx @'Btc).request (PostTx tx) of
  Left r -> error ("postedWith: the client refuses to write " <> show r)
  Right inc ->
    either
      (Left . storeErrors.param)
      (\(PostTxWith _ p) -> Right p)
      (parseRequest (postTx @'Btc).request (Incoming inc.captures q inc.headers inc.bodyBytes))

-- | What the client reads back of the answer that the store writes for a
-- publication, and whether its body has @"checked":true@.
answered :: Published -> (Maybe (Either Text Published), Bool)
answered p = case out.body of
  Bytes b -> (r.receive out.status (lookup hContentType out.headers) b, "\"checked\":true" `B.isInfixOf` L.toStrict b)
  _ -> (Nothing, False)
  where
    r = (postTx @'Btc).response
    out = r.send p

-- | The operations of the generated file that @swagger.yaml@ does not
-- have: the native endpoints that the store also answers under @POST@,
-- with their lists in a form ('Warpy.Endpoint.alsoPost'), which the
-- store's file does not list.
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
-- and @swagger.yaml@ does not, then the reverse. @no_compact@ of @multiaddr@,
-- the older name of @noCompact@, which the store still reads; @protect@ and
-- @exempt@ of @POST /transactions@, newer than the file.
paramDifferences :: [((Text, Text), [(Text, Bool)], [(Text, Bool)])]
paramDifferences =
  [ (("get", "/blockchain/multiaddr"), [("no_compact", False)], []),
    (("post", "/transactions"), [("exempt", False), ("protect", False)], [])
  ]

-- | What the generated file of a network leaves unsaid: an operation without
-- a summary, a parameter without a description, a successful answer without
-- an example, but for those that 'noExample' lists.
undocumented :: (KnownNetwork n) => Network n -> [Text]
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
generatedOperations :: (KnownNetwork n) => Network n -> Map.Map (Text, Text) [(Text, Bool)]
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

-- | The method, path and query that an endpoint renders for an input, or
-- the refusal.
new :: Endpoint i o -> i -> Either Text (Method, Text, [(Text, Text)])
new e i = case renderRequest e.request i of
  Left r -> Left r.reason
  Right r -> Right (e.method, "/" <> T.intercalate "/" r.segments, r.query)

-- | The law of an endpoint on generated inputs that the client writes.
trips :: String -> (forall n. (KnownNetwork n) => Network n -> Trip) -> Spec
trips name t =
  prop name $ eachChain $ \net -> case t net of
    Trip endpoint gen -> forAll gen $ \i ->
      case renderRequest endpoint.request i of
        Left _ -> property True
        Right _ -> requestRoundTrips endpoint i === Right ()

-- | An endpoint of a network and a generator of its inputs.
data Trip = forall i o. (Eq i, Show i) => Trip (Endpoint i o) (Gen i)

-- | The endpoint and the generator of a network, as 'trips' takes them.
trip :: (Eq i, Show i) => (Network n -> Endpoint i o) -> (Network n -> Gen i) -> Network n -> Trip
trip endpoint gen net = Trip (endpoint net) (gen net)

-- | An endpoint that takes the limits of the server, with none known.
paged :: (Network n -> ApiLimits -> e) -> Network n -> e
paged f net = f net unknownLimits

-- | Each of a list, in order.
forM_' :: (Monad m) => [a] -> (a -> m ()) -> m ()
forM_' xs f = mapM_ f xs

noTx :: Gen NoTx
noTx = NoTx <$> arbitrary

natural :: Gen Natural
natural = oneof [arbitrarySizedNatural, fromIntegral <$> (arbitrary :: Gen Word64)]

height :: Gen HeightParam
height = HeightParam <$> natural

heights :: Gen HeightsParam
heights = HeightsParam <$> listOf1 natural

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
-- without witnesses, which the store refuses.
sendable :: (KnownNetwork n) => Network n -> Gen (Tx n)
sendable net
  | net.segWit = arbitraryTx
  | otherwise = arbitraryTx `suchThat` (null . (.witness))

derive :: Gen DeriveType
derive = elements [minBound .. maxBound]

nat :: Gen Natural
nat = natural

-- | Addresses and extended keys of a network.
binfoAddrs :: (KnownNetwork n) => Network n -> Gen [BinfoAddr n]
binfoAddrs net = listOf (binfoAddr net)

binfoAddr :: (KnownNetwork n) => Network n -> Gen (BinfoAddr n)
binfoAddr _ = oneof [BinfoAddr <$> arbitraryAddress, BinfoXpub <$> arbitraryXPubKey]

active :: (KnownNetwork n) => Network n -> Gen (BinfoActive n)
active net = BinfoActive <$> binfoAddrs net <*> binfoAddrs net <*> binfoAddrs net

binfoTxId :: Gen BinfoTxId
binfoTxId = oneof [BinfoTxIdHash <$> arbitraryTxHash, BinfoTxIdIndex <$> arbitrary]

binfoBlockId :: Gen BinfoBlockId
binfoBlockId = oneof [BinfoBlockHash <$> arbitraryBlockHash, atHeight <$> arbitrary]
  where
    atHeight = \case
      BinfoHeightAt h -> BinfoBlockIndex h
      BinfoHeightPast d -> BinfoBlockPast d

binfoMultiAddr :: (KnownNetwork n) => Network n -> Gen (BinfoMultiAddrRequest n)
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

binfoRawAddr :: (KnownNetwork n) => Network n -> Gen (BinfoRawAddrRequest n)
binfoRawAddr net =
  BinfoRawAddrRequest
    <$> binfoAddr net
    <*> (if net.segWit then derive else pure DeriveNormal)
    <*> maybeOf nat
    <*> nat
    <*> arbitrary

-- | Days from 1970 to 9999, which the store reads, and some it does not.
binfoHistory :: (KnownNetwork n) => Network n -> Gen (BinfoHistoryRequest n)
binfoHistory net = BinfoHistoryRequest <$> active net <*> day <*> day <*> maybeOf (pure "USD")
  where
    day = ModifiedJulianDay <$> oneof [choose (40587, 2973483), arbitrary]

-- | What a client of @\/events@ may ask for.
events :: (KnownNetwork n) => Network n -> Gen (EventsRequest n)
events _ =
  EventsRequest
    <$> maybeOf (txHashToHex <$> arbitraryTxHash)
    <*> arbitrary
    <*> listOf arbitraryAddress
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
