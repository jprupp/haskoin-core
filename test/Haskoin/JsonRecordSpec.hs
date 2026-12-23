{-# LANGUAGE AllowAmbiguousTypes #-}
{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE TypeOperators #-}

-- | The JSON of the package, as it was recorded: the bytes that each type
-- and each request to a node is written as, and what each reader makes of a
-- document. A change of the JSON code keeps both files as they are.
--
-- * @data\/json_written.txt@ has a line for each value of 'written' and
--   'requests': the type, the name of the value, its JSON.
-- * @data\/json_read.txt@ has a line for each document: the reader, the
--   document, what the reader gave: the value as 'show' writes it, or
--   @same@ for what the first document of that reader gave, or @refused@
--   with the text of the refusal, if that is one of 'ownTexts'. The text of
--   any other refusal is the JSON library's and is not recorded, nor is the
--   place in the document that the library puts before an own text. A key,
--   which 'show' may hide, is written as its own JSON.
--
-- The fields are separated by tabs. A backslash is written twice, and a byte
-- that is not a printable character of ASCII as a backslash and two hex
-- digits, so a document may hold any bytes. A line that starts with @#@ is a
-- comment.
--
-- To make the files again, run this module with @HASKOIN_RECORD_JSON=1@ in
-- the environment (@haskell-dev test JsonRecord@), and read the difference:
-- every changed line is a change of behaviour. The values that are written
-- are in this module; the documents that are read are in their file, where a
-- new one is a new line without a result. Values too large for the files are
-- in 'largeValues', which compares them with JSON put together by hand.
module Haskoin.JsonRecordSpec (spec) where

import Control.Monad (forM_, unless, when, (<=<))
import Data.Bifunctor (first)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Builder qualified as BB
import Data.ByteString.Char8 qualified as C
import Data.ByteString.Lazy qualified as L
import Data.Bytewise (Serial)
import Data.Bytewise.Json (parseEither)
import Data.Bytewise.Json qualified as A
import Data.Char (isAsciiLower)
import Data.IORef (newIORef, readIORef, writeIORef)
import Data.List (maximumBy, nub, sort)
import Data.Maybe (isJust)
import Data.Ord (comparing)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (encodeUtf8)
import Haskoin
import Haskoin.Bitcoind.Config (Chain (Main), NodeNetwork (..))
import Haskoin.Bitcoind.Endpoint (Endpoint (..))
import Haskoin.Bitcoind.FakeServer (withHttpServer)
import Haskoin.Bitcoind.Local
  ( Environment (..),
    LocalNode (..),
    Platform (Unix),
    Probe (..),
    findLocalNode,
    probeLocalNode,
  )
import Haskoin.Bitcoind.Rpc
import Haskoin.Bitcoind.Rpc.Protocol (readResult)
import Numeric (readHex, showHex)
import System.Environment (lookupEnv)
import Test.Hspec

-- | A value as the package writes it.
encodeJson :: (A.ToJSON a) => a -> ByteString
encodeJson = L.toStrict . A.encode

-- | A document as the package reads it, or why it cannot be.
decodeJson :: (A.FromJSON a) => ByteString -> Either Text a
decodeJson = first T.pack . A.eitherDecodeStrict

-- | 'unmarshalJSON', and why it reads nothing.
unmarshalWith :: forall s a. (MarshalJSON s a) => s -> ByteString -> Either Text a
unmarshalWith s document = maybe (Left why) Right (unmarshalJSON s (L.fromStrict document))
  where
    why = either T.pack (const "") (parseEither (unmarshalValue @s @a s) =<< A.eitherDecodeStrict document)

spec :: Spec
spec = do
  recording <- runIO (isJust <$> lookupEnv "HASKOIN_RECORD_JSON")
  when recording (runIO record)
  describe "what is written" . beforeAll (readRecord writtenFile) $ do
    it "is recorded for each value, once" $ \recorded -> do
      sent <- requests
      let names = [[kind, name] | (kind, name, _) <- written <> sent]
      map (take 2) recorded `shouldBe` names
      nub names `shouldBe` names
    forM_ (nub [kind | (kind, _, _) <- written]) $ \kind ->
      it (C.unpack kind <> " is written as recorded") $ \recorded ->
        [line | line@(k : _) <- recorded, k == kind]
          `shouldBe` [[k, name, json] | (k, name, json) <- written, k == kind]
    it "the requests to a node are written as recorded" $ \recorded -> do
      sent <- requests
      [line | line@("request" : _) <- recorded] `shouldBe` [[k, name, json] | (k, name, json) <- sent]
  describe "what is read" . beforeAll (readRecord readFile') $ do
    it "is recorded for each reader" $ \recorded ->
      sort (nub (map (B.concat . take 1) recorded)) `shouldBe` sort (map fst readers)
    forM_ readers $ \(name, reader) ->
      it (C.unpack name <> " is read as recorded") $ \recorded ->
        forM_ [line | line@(k : _) <- recorded, k == name] $ \line -> do
          now <- mapM reader (take 1 (drop 1 line))
          (line, map (resultNow line) now) `shouldBe` (line, fullResult recorded line)
  describe "large values" largeValues
  where
    resultNow line = \case
      Left _ | drop 2 line == ["refused"] -> "refused"
      now -> either refusal id now

{- The files -}

writtenFile, readFile' :: FilePath
writtenFile = "data/json_written.txt"
readFile' = "data/json_read.txt"

-- | The lines of a file, each as its fields.
readRecord :: FilePath -> IO [[ByteString]]
readRecord path = map fieldsOf . filter (not . comment) . C.lines <$> B.readFile path

comment :: ByteString -> Bool
comment line = B.null line || "#" `B.isPrefixOf` line

fieldsOf :: ByteString -> [ByteString]
fieldsOf = map unescape . C.split '\t'

lineOf :: [ByteString] -> ByteString
lineOf = B.intercalate "\t" . map escape

-- | The result that a line records, with @same@ replaced by what it stands
-- for.
fullResult :: [[ByteString]] -> [ByteString] -> [ByteString]
fullResult recorded line = case line of
  [name, _, "same"] -> take 1 [value | [k, _, value] <- recorded, k == name]
  _ -> drop 2 line

escape :: ByteString -> ByteString
escape = C.concatMap $ \case
  '\\' -> "\\\\"
  c
    | c >= ' ' && c <= '~' -> C.singleton c
    | otherwise -> C.pack ('\\' : drop 1 (showHex (0x100 + fromEnum c) ""))

unescape :: ByteString -> ByteString
unescape bytes = case C.break (== '\\') bytes of
  (plain, rest)
    | B.null rest -> plain
    | "\\\\" `B.isPrefixOf` rest -> plain <> "\\" <> unescape (B.drop 2 rest)
    | [(n, "")] <- readHex (C.unpack (B.take 2 (B.drop 1 rest))) ->
        plain <> B.cons n (unescape (B.drop 3 rest))
    | otherwise -> error ("neither a backslash nor two hex digits after a backslash: " <> show (B.take 3 rest))

-- | Write both files from what the code does now. The comments stay, and so
-- do the documents of the second.
record :: IO ()
record = do
  comments <- filter comment . C.lines <$> B.readFile writtenFile
  sent <- requests
  B.writeFile writtenFile . C.unlines $
    comments <> [lineOf [kind, name, json] | (kind, name, json) <- written <> sent]
  text <- C.lines <$> B.readFile readFile'
  results <- mapM recordLine [take 2 (fieldsOf line) | line <- text, not (comment line)]
  B.writeFile readFile' . C.unlines $ filter comment text <> map lineOf (shorter [] results)
  where
    recordLine = \case
      [name, document] | Just reader <- lookup name readers -> do
        result <- either refusal id <$> reader document
        return (name, document, result)
      line -> fail ("no reader for the line " <> show line)
    shorter firsts = \case
      [] -> []
      (name, document, result) : rest -> case lookup name firsts of
        Nothing -> [name, document, result] : shorter ((name, result) : firsts) rest
        Just value
          | value == result && not ("refused" `B.isPrefixOf` result) -> [name, document, "same"] : shorter firsts rest
          | otherwise -> [name, document, result] : shorter firsts rest

-- | A refusal as the file has it: @refused@, and the text from the first of
-- 'ownTexts' on, after the name of the method that the package puts before
-- it.
refusal :: Text -> ByteString
refusal why
  | T.null own = "refused"
  | otherwise = "refused: " <> encodeUtf8 (name <> own)
  where
    (name, rest) = case T.breakOn ": " why of
      (named, text)
        | not (T.null text), T.all isAsciiLower named -> (named <> ": ", T.drop 2 text)
      _ -> ("", why)
    own = maximumBy (comparing T.length) [snd (T.breakOn start rest) | start <- ownTexts]

-- | How each text starts that this package, or a package below it that is
-- not the JSON library, gives as the reason of a refusal.
ownTexts :: [Text]
ownTexts =
  [ "a header of ",
    "a type that does not start with pub: ",
    "an amount that is not a number",
    "an empty answer",
    "Cannot decode hex signature",
    "Commitment is not hex",
    "could not decode address",
    "Could not decode hex script",
    "Could not decode signature",
    "Could not decode WIF",
    "could not read xprv",
    "could not read xpub",
    "Expected hex public key",
    "Failed reading: ",
    "Fingerprint: ",
    "Invalid Merkle root",
    "Invalid token data",
    "neither size nor vsize",
    "not a block hash: ",
    "not a height",
    "not a number of seconds",
    "not a text",
    "not a transaction id: ",
    "not a whole number of satoshis: ",
    "not hexadecimal",
    "one answer to a batch",
    "Read in the extended format of BIP 144",
    "the answer to a batch is not an array",
    "the ids of the answers are not those of the calls",
    "the node judged ",
    "The witness data must have one stack per input, or none",
    "Token amount ",
    "Unable to decode hex",
    "Unknown token capability: ",
    "warnings are neither a text nor a list",
    "Witness data on a network without SegWit"
  ]

{- What is written -}

-- | The type, the name of the value, and its JSON.
type Written = (ByteString, ByteString, ByteString)

values :: ByteString -> (a -> ByteString) -> [(ByteString, a)] -> [Written]
values kind encode named = [(kind, name, encode a) | (name, a) <- named]

written :: [Written]
written =
  concat
    [ values "Address btc" encodeJson (plainAddresses @'Btc <> bitcoinAddresses),
      values "Address btcTest" encodeJson (plainAddresses @'BtcTest <> bitcoinAddresses),
      values "Address btcTest4" encodeJson (plainAddresses @'BtcTest4 <> bitcoinAddresses),
      values "Address btcRegTest" encodeJson (plainAddresses @'BtcRegTest <> bitcoinAddresses),
      values "Address bch" encodeJson (plainAddresses @'Bch <> cashAddresses),
      values "Address bchTest3" encodeJson (plainAddresses @'BchTest3 <> cashAddresses),
      values "Address bchTest4" encodeJson (plainAddresses @'BchTest4 <> cashAddresses),
      values "Address bchChip" encodeJson (plainAddresses @'BchChip <> cashAddresses),
      values "Address bchRegTest" encodeJson (plainAddresses @'BchRegTest <> cashAddresses),
      values "addrJson btc" (built . addrJson) (plainAddresses @'Btc <> bitcoinAddresses),
      values "addrJson bch" (built . addrJson) (plainAddresses @'Bch <> cashAddresses),
      values "addrJsonBytes btc" addrJsonBytes (plainAddresses @'Btc <> bitcoinAddresses),
      values "addrJsonBytes bch" addrJsonBytes (plainAddresses @'Bch <> cashAddresses),
      values "Sig" encodeJson [("short r and s", shortSig), ("high r", longSig)],
      values
        "Fingerprint"
        encodeJson
        [ ("zero", "00000000"),
          ("leading zero", "0a1b2c3d"),
          ("largest", "ffffffff" :: Fingerprint)
        ],
      values
        "PublicKey"
        encodeJson
        [ ("compressed", keyG),
          ("compressed, odd", key2G),
          ("uncompressed", keyGLong)
        ],
      values "XOnlyPubKey" encodeJson [("even", XOnlyPubKey keyG.point), ("odd", XOnlyPubKey key2G.point)],
      values "Script" encodeJson [("empty", Script []), ("each push", eachPush), ("300 bytes", longScript)],
      values "ScriptOutput" encodeJson scriptOutputs,
      values
        "SigHash"
        encodeJson
        [ ("zero", 0),
          ("all with the fork id", 0x41),
          ("largest", SigHash maxBound)
        ],
      values
        "TokenCapability"
        encodeJson
        [ ("none", NoCapability),
          ("mutable", MutableCapability),
          ("minting", MintingCapability)
        ],
      values
        "NFToken"
        encodeJson
        [ ("no commitment", nft NoCapability ""),
          ("minting", nft MintingCapability (B.pack [0 .. 39]))
        ],
      values "TokenData" encodeJson tokenData,
      values "TxHash" encodeJson [("genesis", genesisTxHash), ("zero", TxHash zero256)],
      values "WTxHash" encodeJson [("bytes 0 to 31", WTxHash hash256)],
      values
        "Satoshi"
        encodeJson
        [ ("zero", Satoshi 0),
          ("above 2^53", Satoshi 9007199254740993),
          ("largest", Satoshi maxBound)
        ],
      values "LockTime" encodeJson [("zero", LockTime 0), ("largest", LockTime maxBound)],
      values "Sequence" encodeJson [("zero", Sequence 0), ("largest", Sequence maxBound)],
      values
        "OutPoint"
        encodeJson
        [ ("first", OutPoint genesisTxHash 0),
          ("of a coinbase", OutPoint (TxHash zero256) maxBound)
        ],
      values
        "TxIn"
        encodeJson
        [ ("no script", bareInput),
          ("script", TxIn (OutPoint genesisTxHash 1) "\x00\xff\x7f" (Sequence 0))
        ],
      values
        "TxOut"
        encodeJson
        [ ("no script", TxOut (Satoshi 0) ""),
          ("script", output),
          ("largest value", TxOut (Satoshi maxBound) "\x6a")
        ],
      values "Tx btc" encodeJson (plainTxs @'Btc <> witnessTxs <> [longTx]),
      values "Tx bch" encodeJson (plainTxs @'Bch),
      values "BlockHash" encodeJson [("genesis", headerHash genesisHeader)],
      values "BlockHeader" encodeJson [("genesis", genesisHeader), ("largest", largestHeader)],
      values "Block btc" encodeJson (blocks (plainTxs @'Btc <> witnessTxs)),
      values "Block bch" encodeJson (blocks (plainTxs @'Bch)),
      values "SigInput" encodeJson sigInputs,
      values "DerivPath" encodeJson [("empty", Deriv), ("mixed", mixedPath)],
      values
        "HardPath"
        encodeJson
        [ ("empty", Deriv),
          ("largest", Deriv :| idx 44 :| idx 2147483647 :: HardPath)
        ],
      values
        "SoftPath"
        encodeJson
        [ ("empty", Deriv),
          ("largest", Deriv :/ idx 0 :/ idx 2147483647 :: SoftPath)
        ],
      values "ParsedPath" encodeJson parsedPaths,
      values "PrivateKey btc" (onNetwork btc) privateKeys,
      values "PrivateKey btcTest4" (onNetwork btcTest4) privateKeys,
      values "PrivateKey bch" (onNetwork bch) privateKeys,
      values "PrivateKey bchRegTest" (onNetwork bchRegTest) privateKeys,
      values "XPrvKey btc" (onNetwork btc) extendedKeys,
      values "XPrvKey btcTest4" (onNetwork btcTest4) extendedKeys,
      values "XPrvKey bch" (onNetwork bch) extendedKeys,
      values "XPrvKey bchRegTest" (onNetwork bchRegTest) extendedKeys,
      values "XPubKey btc" (onNetwork btc . deriveXPubKey) extendedKeys,
      values "XPubKey btcTest4" (onNetwork btcTest4 . deriveXPubKey) extendedKeys,
      values "XPubKey bch" (onNetwork bch . deriveXPubKey) extendedKeys,
      values "XPubKey bchRegTest" (onNetwork bchRegTest . deriveXPubKey) extendedKeys,
      values "TxSignature btc" (onNetwork btc) (txSignatures sigHashAll),
      values "TxSignature bch" (onNetwork bch) (txSignatures 0x41)
    ]
  where
    built = L.toStrict . BB.toLazyByteString

-- | A value whose JSON depends on the network, as the package writes it.
onNetwork :: (MarshalJSON (Network n) a) => Network n -> a -> ByteString
onNetwork net = L.toStrict . marshalJSON net

-- | Bytes of a hex string.
hex :: Text -> ByteString
hex t = maybe (error ("not hex: " <> show t)) id (decodeHex t)

-- | The value whose binary form is a hex string.
bytesOf :: (Serial a) => Text -> a
bytesOf = orError . decodeSerial . hex

orError :: Either String a -> a
orError = either error id

justOne :: Maybe a -> a
justOne = maybe (error "a value of the tests is not valid") id

hash160 :: Hash160
hash160 = "751e76e8199196d454941c45d1b3a323f1433bd6"

hash256, zero256 :: Hash256
hash256 = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
zero256 = "0000000000000000000000000000000000000000000000000000000000000000"

genesisTxHash :: TxHash
genesisTxHash = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"

plainAddresses :: [(ByteString, Address n)]
plainAddresses = [("public key hash", PubKeyAddress hash160), ("script hash", ScriptAddress hash160)]

bitcoinAddresses :: (ChainOf n ~ 'Bitcoin) => [(ByteString, Address n)]
bitcoinAddresses =
  [ ("witness public key hash", WitnessPubKeyAddress hash160),
    ("witness script hash", WitnessScriptAddress hash256),
    ("witness version 1", justOne (witnessAddress 1 (B.pack [0 .. 31]))),
    ("witness version 16, 2 bytes", justOne (witnessAddress 16 "\x75\x1e")),
    ("witness version 2, 40 bytes", justOne (witnessAddress 2 (B.replicate 40 0xff)))
  ]

cashAddresses :: (ChainOf n ~ 'BitcoinCash) => [(ByteString, Address n)]
cashAddresses =
  [ ("script hash of 32 bytes", Script32Address hash256),
    ("public key hash with tokens", justOne (cashAddress 2 (B.replicate 20 0xff))),
    ("script hash of 32 bytes with tokens", justOne (cashAddress 3 (B.pack [0 .. 31]))),
    ("type 15, 64 bytes", justOne (cashAddress 15 (B.pack [0 .. 63])))
  ]

shortSig, longSig :: Sig
shortSig = bytesOf "3006020101020101"
longSig =
  bytesOf
    "3045022100f9b1f2b1a6b1b4f7d1b1f2b1a6b1b4f7d1b1f2b1a6b1b4f7d1b1f2b1a6b1b4f7\
    \02206c82f244d04ac0a48024fb9cc246b66e58598acf206139bdb7b75a2941a2b1e4"

-- | The generator of the curve, in its two forms, and its double.
keyG, keyGLong, key2G :: PublicKey
keyG = bytesOf "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
keyGLong = wrapPubKey False keyG.point
key2G = bytesOf "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"

eachPush, longScript :: Script
eachPush =
  Script
    [ OP_0,
      OP_PUSHDATA "\xaa" OPCODE,
      OP_PUSHDATA "\xbb" OPDATA1,
      OP_PUSHDATA "\xcc" OPDATA2,
      OP_PUSHDATA "\xdd" OPDATA4,
      OP_16,
      OP_CHECKSIG
    ]
longScript = Script (replicate 300 OP_NOP)

scriptOutputs :: [(ByteString, ScriptOutput)]
scriptOutputs =
  [ ("public key", PayPK keyG),
    ("public key hash", PayPKHash hash160),
    ("1 of 1", PayMulSig [keyG] 1),
    ("2 of 3", PayMulSig [keyG, key2G, keyGLong] 2),
    ("script hash", PayScriptHash hash160),
    ("witness public key hash", PayWitnessPKHash hash160),
    ("witness script hash", PayWitnessScriptHash hash256),
    ("witness version 1", PayWitness 1 (B.pack [0 .. 31])),
    ("witness version 16", PayWitness 16 "\x75\x1e"),
    ("script hash of 32 bytes", PayScript32Hash hash256),
    ("no data", DataCarrier []),
    ("data", DataCarrier ["", "\x01", "hello", B.replicate 80 0x5a])
  ]

nft :: TokenCapability -> ByteString -> NFToken
nft = NFToken

tokenData :: [(ByteString, TokenData)]
tokenData =
  [ ("fungible", TokenData genesisTxHash (TokenAmount 1000) Nothing),
    ("fungible, largest amount", TokenData genesisTxHash maxTokenAmount Nothing),
    ("not fungible", TokenData genesisTxHash (TokenAmount 0) (Just (nft NoCapability ""))),
    ("both", TokenData genesisTxHash (TokenAmount 1) (Just (nft MutableCapability "\x00\xff"))),
    ("not valid: no tokens", TokenData genesisTxHash (TokenAmount 0) Nothing),
    ("not valid: an amount above the largest", TokenData genesisTxHash (TokenAmount maxBound) Nothing)
  ]

bareInput :: TxIn
bareInput = TxIn (OutPoint (TxHash zero256) maxBound) "" finalSequence

output :: TxOut
output = TxOut (Satoshi 5000000000) (hex "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac")

plainTxs :: [(ByteString, Tx n)]
plainTxs =
  [ ("empty", Tx 0 [] [] [] (LockTime 0)),
    ("largest numbers", Tx maxBound [bareInput] [TxOut (Satoshi maxBound) ""] [] (LockTime maxBound)),
    ("a list of empty witnesses", Tx 2 [bareInput, bareInput] [output] [[], []] (LockTime 0))
  ]

longTx :: (ByteString, Tx 'Btc)
longTx =
  ( "40 inputs and outputs",
    Tx 1 (replicate 40 bareInput) [TxOut (Satoshi n) "\x51" | n <- [1 .. 40]] [] (LockTime 0)
  )

witnessTxs :: [(ByteString, Tx 'Btc)]
witnessTxs =
  [ ("witness", Tx 2 [bareInput, bareInput] [output] [["", "\x01", "\xff\x00"], []] (LockTime 500000000)),
    ("a witness for the first of two inputs", Tx 2 [bareInput, bareInput] [output] [["\x01"]] (LockTime 0)),
    ("a witness more than the inputs", Tx 2 [bareInput] [output] [["\x01"], ["\x02"]] (LockTime 0))
  ]

genesisHeader, largestHeader :: BlockHeader
genesisHeader = btc.genesisHeader
largestHeader = BlockHeader maxBound (BlockHash hash256) hash256 maxBound maxBound maxBound

blocks :: [(ByteString, Tx n)] -> [(ByteString, Block n)]
blocks txs =
  [ ("no transactions", Block genesisHeader []),
    ("each transaction", Block largestHeader (map snd txs))
  ]

sigInputs :: [(ByteString, SigInput)]
sigInputs =
  [ ("no tokens, no redeem script", SigInput (PayPKHash hash160) (Satoshi 0) Nothing coin sigHashAll Nothing),
    ( "a redeem script",
      SigInput (PayScriptHash hash160) (Satoshi maxBound) Nothing coin 0x41 (Just (PayPK keyG))
    ),
    ( "tokens",
      SigInput (PayPKHash hash160) (Satoshi 1000) (Just tokens) coin (SigHash maxBound) (Just (DataCarrier []))
    )
  ]
  where
    coin = OutPoint genesisTxHash 0
    tokens = TokenData genesisTxHash (TokenAmount 1) (Just (nft MintingCapability "\xab"))

mixedPath :: DerivPath
mixedPath = Deriv :| idx 44 :| idx 0 :/ idx 0 :/ idx 2147483647

parsedPaths :: [(ByteString, ParsedPath)]
parsedPaths =
  [ ("private", ParsedPrv mixedPath),
    ("private, empty", ParsedPrv Deriv),
    ("public", ParsedPub mixedPath),
    ("public, empty", ParsedPub Deriv),
    ("no key", ParsedEmpty mixedPath),
    ("no key, empty", ParsedEmpty Deriv)
  ]

-- | The secret key 1, in its two forms.
privateKeys :: [(ByteString, PrivateKey)]
privateKeys = [("compressed", wrapSecKey True one256), ("uncompressed", wrapSecKey False one256)]
  where
    one256 = justOne (decodeSecKey (B.replicate 31 0 <> "\x01"))

-- | The first two keys of the first test vector of BIP 32.
extendedKeys :: [(ByteString, XPrvKey)]
extendedKeys = [("master", master), ("child", orError (hardSubKey master (idx 0)))]
  where
    master = orError (makeXPrvKey (B.pack [0 .. 15]))

txSignatures :: SigHash -> [(ByteString, TxSignature)]
txSignatures h =
  [ ("empty", TxSignatureEmpty),
    ("short", TxSignature shortSig h),
    ("long", TxSignature longSig h)
  ]

-- | The bodies of the requests to a node.
requests :: IO [Written]
requests =
  sequence
    [ request "getblockchaininfo" getBlockchainInfo,
      request "getbestblockhash" getBestBlockHash,
      request "getblockcount" getBlockCount,
      request "getblockhash, zero" (getBlockHash 0),
      request "getblockhash, largest" (getBlockHash maxBound),
      request "getblockheader, raw" (getBlockHeader block),
      request "getblockheader" (getBlockHeaderInfo block),
      request "getblock" (getBlockRaw block),
      request "gettxoutsetinfo, hash_serialized_3" (getTxOutSetInfo HashSerialized3),
      request "gettxoutsetinfo, muhash" (getTxOutSetInfo CoreMuHash),
      request "gettxoutsetinfo, ecmh" (getTxOutSetInfo BchnEcmh),
      request "gettxoutsetinfo, none" (getTxOutSetInfo NoCoinSetHash),
      request "getrawmempool" getRawMempool,
      request "getrawmempool, sequence" getRawMempoolSequence,
      request "getmempoolentry" (getMempoolEntry genesisTxHash),
      request "getrawtransaction" (getRawTransaction genesisTxHash :: Method (Tx 'Btc)),
      request "sendrawtransaction, btc" (sendRawTransaction btcTx),
      request "sendrawtransaction, bch" (sendRawTransaction bchTx),
      request "sendrawtransaction, high fees" (sendRawTransactionWith (BchnAllowHighFees True) bchTx),
      request "sendrawtransaction, no high fees" (sendRawTransactionWith (BchnAllowHighFees False) bchTx),
      feeRate "0" 0,
      feeRate "0.10" 0.10,
      feeRate "0.00001500" 0.00001500,
      feeRate "0.00000001" 0.00000001,
      feeRate "0.000000001" 1e-9,
      feeRate "1" 1,
      feeRate "12.5" 12.5,
      feeRate "1000" 1000,
      feeRate "21000000" 21000000,
      feeRate "20999999.97690000" 20999999.97690000,
      feeRate "1e22" 1e22,
      feeRate "1e400" 1e400,
      feeRate "-0.5" (-0.5),
      request "testmempoolaccept" (testMempoolAccept btcTx),
      request "getnetworkinfo" getNetworkInfo,
      request "getrpcinfo" getRpcInfo,
      request "getzmqnotifications" getZmqNotifications,
      request "uptime" uptime,
      request "stop" stop,
      request "a method of any name" (rawMethod "\"quoted\" \\ / \x7f\t\x00\233\8364\128512" []),
      request "texts" . raw $
        ["\"\"", "\"a\\\"b\\\\c\\/d\"", "\"\\b\\f\\n\\r\\t\\u0000\\u001f\\u007f\"", "\"<>&'\\u2028\\u2029\""],
      request "texts outside ASCII" (raw ["\"\\u00e9\\u20ac\\ud83d\\ude00\\uffff\"", utf8 "\"\233\8364\128512\""]),
      request "numbers" (raw ["0", "-0", "-1", "1.0", "1.50", "1e3", "1E-7", "0.1", "123456789012345678901234567890"]),
      request "large and small numbers" . raw $
        ["1e21", "1e22", "1e1023", "1e1024", "1e400", "-1.5e-400", "18446744073709551615"],
      request "trees" . raw $
        [ "null",
          "true",
          "false",
          "[]",
          "{}",
          "[[],[1,[null]]]",
          "{\"b\":1,\"a\":{\"d\":[],\"c\":\"\"},\"B\":2,\"\":0}"
        ],
      request "300 numbers" (raw (map (C.pack . show) [1 :: Int .. 300])),
      requestBody "batch" (\node -> () <$ runBatch node ((,) <$> one getBlockCount <*> one (getBlockHash 7))),
      requestBody "batch of one" (\node -> () <$ runBatch node (one uptime)),
      requestBody "batch of 12" (\node -> () <$ runBatch node (traverse (one . getBlockHash) [100 .. 111]))
    ]
  where
    block = headerHash genesisHeader
    btcTx = Tx 2 [bareInput] [output] [["\x01"]] (LockTime 0) :: Tx 'Btc
    bchTx = Tx 1 [bareInput] [output] [] (LockTime 0) :: Tx 'Bch
    utf8 = encodeUtf8
    raw = rawMethod "echo" . map (orError . first T.unpack . decodeJson)
    feeRate name rate =
      request ("sendrawtransaction, at most " <> name) $
        sendRawTransactionWith (CoreMaxFeeRate rate) bchTx
    request :: ByteString -> Method a -> IO Written
    request name m = requestBody name (\node -> () <$ call node m)

-- | The body of the request that an action sends.
requestBody :: ByteString -> (RpcConfig -> IO ()) -> IO Written
requestBody name act = do
  seen <- newIORef B.empty
  withHttpServer (\bytes -> answerOf 200 "" <$ writeIORef seen bytes) (act . nodeAt)
  body <- B.drop 4 . snd . B.breakSubstring "\r\n\r\n" <$> readIORef seen
  return ("request", name, body)

-- | The node of a scripted server.
nodeAt :: Int -> RpcConfig
nodeAt port = RpcConfig (TcpEndpoint "127.0.0.1" port) (UserPassword "test" (password "test"))

-- | An answer of HTTP with a status and a body.
answerOf :: Int -> ByteString -> ByteString
answerOf status body =
  B.concat
    [ "HTTP/1.1 " <> shown status <> " X\r\n",
      "Content-Length: " <> shown (B.length body) <> "\r\n",
      "Connection: close\r\n\r\n",
      body
    ]

{- What is read -}

-- | A document read: the value, or why it is refused.
type Reader = ByteString -> IO (Either Text ByteString)

shown :: (Show a) => a -> ByteString
shown = C.pack . show

-- | The reader of a type.
typed :: forall a. (A.FromJSON a, Show a) => Reader
typed = return . fmap shown . decodeJson @a

-- | The reader of a type whose JSON depends on the network, with its JSON as
-- the value.
typedOn :: forall a n. (MarshalJSON (Network n) a) => Network n -> Reader
typedOn net = return . fmap (onNetwork net) . unmarshalWith @_ @a net

-- | The reader of the result of a method.
answer :: (Show a) => Method a -> Reader
answer m = return . fmap shown . resultOf m

-- | The result of a method, read from a document.
resultOf :: Method a -> ByteString -> Either Text a
resultOf m = first malformed . readResult m <=< decodeJson
  where
    malformed = \case
      RpcMalformed why -> why
      e -> T.pack (show e)

-- | The reader of a whole answer of a node, with its status of HTTP.
envelope :: (Show a) => Int -> (RpcConfig -> IO (Either RpcError a)) -> Reader
envelope status act document =
  withHttpServer (const (return (answerOf status document))) (act . nodeAt) >>= \case
    Left (RpcMalformed why) -> return (Left why)
    result -> return (Right (shown result))

-- | What the probe of a local node makes of an answer of
-- @getblockchaininfo@.
probed :: Reader
probed document = do
  found <- findLocalNode environment (NodeNetwork BitcoinCore Main)
  local <- either (fail . show) return found
  let probeAt port = probeLocalNode local {rpc = nodeAt port}
  withHttpServer (const (return (answerOf 200 answers))) probeAt >>= \case
    ProbeFailed (RpcMalformed why) -> return (Left why)
    probe -> return (Right (shown probe))
  where
    environment = Environment {home = Just "/nonexistent", workingDirectory = "/", platform = Unix}
    answers =
      B.concat
        [ "[{\"result\":" <> networkInfo <> ",\"error\":null,\"id\":0},",
          "{\"result\":" <> document <> ",\"error\":null,\"id\":1}]"
        ]
    networkInfo =
      "{\"version\":320100,\"subversion\":\"/Satoshi:32.1.0/\",\"protocolversion\":70016,\
      \\"connections\":0,\"networkactive\":true,\"relayfee\":0.00000100}"

readers :: [(ByteString, Reader)]
readers =
  [ ("Address btc", typed @(Address 'Btc)),
    ("Address btcTest", typed @(Address 'BtcTest)),
    ("Address bch", typed @(Address 'Bch)),
    ("Address bchRegTest", typed @(Address 'BchRegTest)),
    ("Sig", typed @Sig),
    ("Fingerprint", typed @Fingerprint),
    ("PublicKey", typed @PublicKey),
    ("XOnlyPubKey", typed @XOnlyPubKey),
    ("Script", typed @Script),
    ("ScriptOutput", typed @ScriptOutput),
    ("SigHash", typed @SigHash),
    ("TokenCapability", typed @TokenCapability),
    ("NFToken", typed @NFToken),
    ("TokenData", typed @TokenData),
    ("TxHash", typed @TxHash),
    ("WTxHash", typed @WTxHash),
    ("Satoshi", typed @Satoshi),
    ("LockTime", typed @LockTime),
    ("Sequence", typed @Sequence),
    ("OutPoint", typed @OutPoint),
    ("TxIn", typed @TxIn),
    ("TxOut", typed @TxOut),
    ("Tx btc", typed @(Tx 'Btc)),
    ("Tx bch", typed @(Tx 'Bch)),
    ("BlockHash", typed @BlockHash),
    ("BlockHeader", typed @BlockHeader),
    ("Block btc", typed @(Block 'Btc)),
    ("Block bch", typed @(Block 'Bch)),
    ("SigInput", typed @SigInput),
    ("DerivPath", typed @DerivPath),
    ("HardPath", typed @HardPath),
    ("SoftPath", typed @SoftPath),
    ("ParsedPath", typed @ParsedPath),
    ("PrivateKey btc", typedOn @PrivateKey btc),
    ("PrivateKey bchRegTest", typedOn @PrivateKey bchRegTest),
    ("XPrvKey btc", typedOn @XPrvKey btc),
    ("XPrvKey bchRegTest", typedOn @XPrvKey bchRegTest),
    ("XPubKey btc", typedOn @XPubKey btc),
    ("XPubKey bchRegTest", typedOn @XPubKey bchRegTest),
    ("TxSignature btc", typedOn @TxSignature btc),
    ("TxSignature bch", typedOn @TxSignature bch),
    ("getblockchaininfo", answer getBlockchainInfo),
    ("getbestblockhash", answer getBestBlockHash),
    ("getblockcount", answer getBlockCount),
    ("getblockheader, raw", answer (getBlockHeader (headerHash genesisHeader))),
    ("getblockheader", answer (getBlockHeaderInfo (headerHash genesisHeader))),
    ("getblock", answer (getBlockRaw (headerHash genesisHeader))),
    ("gettxoutsetinfo, muhash", answer (getTxOutSetInfo CoreMuHash)),
    ("gettxoutsetinfo, none", answer (getTxOutSetInfo NoCoinSetHash)),
    ("getrawmempool", answer getRawMempool),
    ("getrawmempool, sequence", answer getRawMempoolSequence),
    ("getmempoolentry", answer (getMempoolEntry genesisTxHash)),
    ("getrawtransaction, btc", answer (getRawTransaction genesisTxHash :: Method (Tx 'Btc))),
    ("getrawtransaction, bch", answer (getRawTransaction genesisTxHash :: Method (Tx 'Bch))),
    ("testmempoolaccept", answer (testMempoolAccept (Tx 1 [] [] [] (LockTime 0)))),
    ("getnetworkinfo", answer getNetworkInfo),
    ("getrpcinfo", answer getRpcInfo),
    ("getzmqnotifications", answer getZmqNotifications),
    ("uptime", answer uptime),
    ("stop", answer stop),
    ("satoshis", answer (method "satoshis" [] readSatoshis)),
    ("any method", return . resultOf anyMethod),
    ("answer of getblockcount", envelope 200 (`call` getBlockCount)),
    ("answer of getblockcount, status 500", envelope 500 (`call` getBlockCount)),
    ("answer of any method", envelope 200 (`call` anyMethod)),
    ("answer of a batch", envelope 200 (`runBatch` countAndUptime)),
    ("answer of a batch, status 500", envelope 500 (`runBatch` countAndUptime)),
    ("answer of a batch of any method", envelope 200 (`runBatch` ((,) <$> one anyMethod <*> one anyMethod))),
    ("probe of a local node", probed)
  ]
  where
    anyMethod = encodeJson <$> rawMethod "echo" []
    countAndUptime = (,) <$> one getBlockCount <*> one uptime

{- Large values -}

-- | Values longer than the buffers and chunks that JSON is written and read
-- in, at lengths on both sides of the powers of two.
largeValues :: Spec
largeValues = do
  it "scripts up to 100,000 bytes are written and read as their hex" $
    forM_ (concat [[n - 16 .. n + 1] | n <- [2048, 4096, 8192, 16384, 32768]] <> [100000]) $ \n -> do
      let script = varied n
          json = "{\"value\":7,\"outputscript\":\"" <> plainHex script <> "\"}"
      encodeJson (TxOut (Satoshi 7) script) `isTheText` json
      decodeJson json `isTheValue` TxOut (Satoshi 7) script
  it "a block of 300 transactions is written and read as its parts, btc" $
    blockOfParts @'Btc [manySizes i [[varied i], []] | i <- [1 .. 300]]
  it "a block of 300 transactions is written and read as its parts, bch" $
    blockOfParts @'Bch [manySizes i [] | i <- [1 .. 300]]
  it "a transaction of 100,000 bytes is sent as its hex" $ do
    let tx = manySizes 100000 [] :: Tx 'Bch
    (_, _, body) <- requestBody "" (\node -> () <$ call node (sendRawTransaction tx))
    body `isTheText` requestOf "sendrawtransaction" ("\"" <> plainHex (encodeSerial tx) <> "\"")
  it "a long text with escapes is sent and read" $
    forM_ [0 .. 20] $ \shift -> do
      let start = T.replicate shift "a"
          text = start <> T.replicate 4000 "\233\n\"\8364\\\128512\0a"
          json = "\"" <> encodeUtf8 (start <> T.replicate 4000 "\233\\n\\\"\8364\\\\\128512\\u0000a") <> "\""
      resultOf stop json `isTheValue` text
      param <- either (fail . T.unpack) return (decodeJson json)
      (_, _, body) <- requestBody "" (\node -> () <$ call node (rawMethod "echo" [param]))
      body `isTheText` requestOf "echo" json
  it "a block of a node of 500,000 bytes is read from its hex" $ do
    let block = varied 500000
        body = "{\"result\":\"" <> plainHex block <> "\",\"error\":null,\"id\":0}\n"
    result <- withHttpServer (const (return (answerOf 200 body))) (\port -> call (nodeAt port) blockOfNode)
    result `isTheValue` block
  it "a digit anywhere in a long hex text may be an escape, and must be a digit" $ do
    let block = varied 40000
        digits = plainHex block
        with digit i = "\"" <> B.take i digits <> digit <> B.drop (i + 1) digits <> "\""
    forM_ (concat [[n - 2 .. n] | n <- [4096, 8192, 16384, 32768, 65536]] <> [0, 79999]) $ \i -> do
      resultOf blockOfNode (with (C.pack ("\\u00" <> showHex (B.index digits i) "")) i) `isTheValue` block
      forM_ ["g", "\\u0067", "\195\169", "\\n"] $ \digit ->
        resultOf blockOfNode (with digit i) `shouldBe` Left "getblock: not hexadecimal"
  it "a mempool of 5,000 transactions is read" $ do
    let numbered n = B.replicate 30 0xab <> B.pack [fromIntegral (n `div` 256), fromIntegral n]
        ids = [plainHex (numbered n) | n <- [1 .. 5000 :: Int]]
        quoted = ["\"" <> txid <> "\"" | txid <- ids]
    (map encodeJson <$> resultOf getRawMempool ("[" <> B.intercalate "," quoted <> "]")) `isTheValue` quoted
  where
    blockOfNode = getBlockRaw (headerHash genesisHeader)
    varied n = B.pack (take n (cycle [0 .. 250]))
    plainHex bytes = fst (B.unfoldrN (2 * B.length bytes) (\i -> Just (digitAt bytes i, i + 1)) 0)
    digitAt bytes i =
      let (high, low) = B.index bytes (i `div` 2) `divMod` 16
       in B.index "0123456789abcdef" (fromIntegral (if even i then high else low))
    requestOf name param =
      "{\"jsonrpc\":\"1.0\",\"id\":0,\"method\":\"" <> name <> "\",\"params\":[" <> param <> "]}"
    manySizes :: Int -> WitnessData -> Tx n
    manySizes n witness =
      Tx 2 [bareInput, bareInput] [TxOut (Satoshi (fromIntegral n)) (varied n)] witness (LockTime 0)
    blockOfParts :: forall n. (KnownChain n) => [Tx n] -> Expectation
    blockOfParts txs = do
      let json =
            B.concat
              [ "{\"header\":" <> encodeJson genesisHeader <> ",\"transactions\":[",
                B.intercalate "," (map encodeJson txs),
                "]}"
              ]
      encodeJson (Block genesisHeader txs) `isTheText` json
      decodeJson json `isTheValue` Block genesisHeader txs

-- | That two long texts are the same, without printing them: a failure tells
-- the length that they share.
isTheText :: ByteString -> ByteString -> Expectation
isTheText now expected =
  unless (now == expected) $
    (shared, B.length now) `shouldBe` (B.length expected, B.length expected)
  where
    shared = length (takeWhile id (B.zipWith (==) now expected))

-- | That a long value was read, without printing it.
isTheValue :: (Eq a, Show e) => Either e a -> a -> Expectation
isTheValue now expected = case now of
  Right a | a == expected -> return ()
  Right _ -> expectationFailure "another value was read"
  Left e -> expectationFailure ("refused: " <> take 200 (show e))
