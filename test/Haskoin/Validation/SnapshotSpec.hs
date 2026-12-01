{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | Snapshot files of the coin set ("Haskoin.Validation.Snapshot") and the
-- compact forms of a coin ("Haskoin.Validation.Snapshot.Compress"): the
-- vectors of @compress_tests.cpp@ and @coins_tests.cpp@ of Bitcoin Core
-- 32.1, files written and read again in chunks of every size, and each
-- refusal of the reader, the verification and the writer. The tests
-- against a node are in the @SnapshotSpec@ of each chain.
module Haskoin.Validation.SnapshotSpec
  ( spec,
    sampleCoins,
    cashSampleCoins,
    writeAll,
    readAll,
    chunksOf,
  )
where

import Crypto.Secp256k1 (derivePubKey, exportPubKey, secKey)
import Conduit (fuseBoth, runConduitPure, sinkList, yieldMany, (.|))
import Data.Bits (shiftR)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Builder (toLazyByteString)
import Data.ByteString.Lazy qualified as BL
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.Either (isLeft)
import Data.List (sortOn)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Word (Word32, Word64)
import Haskoin.Block.Common (BlockHash, BlockHeight)
import Haskoin.Crypto.Hash (sha256)
import Haskoin.Network.Constants (bchRegTest, btc, btcRegTest)
import Haskoin.Network.Data (Network (..))
import Haskoin.Script.CashToken (NFToken (..), TokenCapability (..), TokenData (..), encodeTokenPrefix)
import Haskoin.Transaction.Common (OutPoint (..), TxHash (..), TxOut (..))
import Haskoin.Util.Helpers (decodeHex, encodeHex)
import Haskoin.Validation (chainStateAbla, chainStateUtxoHash)
import Haskoin.Validation.BitcoinCashNode.Abla (AblaState (..))
import Haskoin.Validation.BitcoinCore.Assumeutxo
import Haskoin.Validation.Common (Utxo (..))
import Haskoin.Validation.Snapshot
import Haskoin.Validation.Snapshot.Compress
import Haskoin.Validation.UtxoHash (hashCoins, utxoCommitment)
import Test.Hspec

spec :: Spec
spec = do
  compressSpec
  coinSpec
  roundTripSpec
  readerSpec
  verifySpec
  cashSpec
  writerSpec

-- * The compact forms

compressSpec :: Spec
compressSpec = describe "compressor.cpp" $ do
  it "compresses the amounts of compress_amounts" $ do
    let cent = 1000000
        coin = 100000000
        pairs = [(0, 0x0), (1, 0x1), (cent, 0x7), (coin, 0x9), (50 * coin, 0x32), (21000000 * coin, 0x1406f40)]
    map (compressAmount . fst) pairs `shouldBe` map snd pairs
    map (decompressAmount . snd) pairs `shouldBe` map fst pairs
  it "decodes what it encodes, as compress_amounts loops" $ do
    let encodes xs = all (\i -> decompressAmount (compressAmount i) == i) xs
    encodes [1 .. 100000] `shouldBe` True
    encodes (map (* 1000000) [1 .. 10000]) `shouldBe` True
    encodes (map (* 100000000) [1 .. 10000]) `shouldBe` True
    encodes (map (* 5000000000) [1 .. 420000]) `shouldBe` True
    all (\i -> compressAmount (decompressAmount i) == i) [0 .. 99999] `shouldBe` True
  it "wraps around in 64 bits, as the C++ does" $
    decompressAmount maxBound `shouldBe` 2049638230412174624
  it "compresses pay to public key hash and pay to script hash" $ do
    let h = B.replicate 20 0xab
        p2pkh = B.pack [0x76, 0xa9, 20] <> h <> B.pack [0x88, 0xac]
        p2sh = B.pack [0xa9, 20] <> h <> B.singleton 0x87
    compressScript p2pkh `shouldBe` Just (B.cons 0 h)
    compressScript p2sh `shouldBe` Just (B.cons 1 h)
    decompressScript 0 h `shouldBe` Just p2pkh
    decompressScript 1 h `shouldBe` Just p2sh
  it "compresses pay to a public key, compressed or not" $ do
    let c = pubKeyBytes True
        u = pubKeyBytes False
        scriptC = B.singleton 33 <> c <> B.singleton 0xac
        scriptU = B.singleton 65 <> u <> B.singleton 0xac
        parity = B.last u `mod` 2
    compressScript scriptC `shouldBe` Just c
    compressScript scriptU `shouldBe` Just (B.cons (4 + parity) (B.take 32 (B.drop 1 u)))
    (compressScript scriptU >>= roundTrip) `shouldBe` Just scriptU
    (compressScript scriptC >>= roundTrip) `shouldBe` Just scriptC
  it "does not compress a key that is not on the curve, nor decompress it" $ do
    let x = notOnCurve
        script = B.pack [65, 4] <> x <> B.replicate 32 0 <> B.singleton 0xac
    compressScript script `shouldBe` Nothing
    decompressScript 4 x `shouldBe` Nothing
    decompressScript 5 x `shouldBe` Nothing
  it "writes the VARINT of coins_tests" $
    encodeHex (diskVarIntBytes 3000000000) `shouldBe` "8a95c0bb00"
  it "refuses a VARINT too large for its type" $ do
    readDiskVarInt 0xffffffff (B.pack [0x8f, 0xff, 0xff, 0xff, 0x7f]) 0 `shouldBe` DiskVarIntTooLarge
    readDiskVarInt 0xffffffff (B.pack [0x8e, 0xfe, 0xfe, 0xfe, 0x7f]) 0 `shouldBe` DiskVarInt 0xffffffff 5
    readDiskVarInt 0xffffffff (B.pack [0x80]) 0 `shouldBe` DiskVarIntShort
  it "reads back every number it writes" $
    all (\n -> readDiskVarInt maxBound (diskVarIntBytes n) 0 == DiskVarInt n (B.length (diskVarIntBytes n))) samples
      `shouldBe` True
  where
    roundTrip x = B.uncons x >>= \(n, rest) -> decompressScript (fromIntegral n) rest
    samples = [0 .. 300] <> [2 ^ k - d | k <- [7 .. 63 :: Int], d <- [0, 1]] <> [maxBound]

-- | A public key, compressed or not.
pubKeyBytes :: Bool -> ByteString
pubKeyBytes c = exportPubKey c (derivePubKey (fromMaybe (error "key") (secKey (B.replicate 32 7))))

-- | An x that is not on the curve: x = 5 has no y (5^3 + 7 = 132 is not a
-- square modulo the prime).
notOnCurve :: ByteString
notOnCurve = B.replicate 31 0 <> B.singleton 5

coinSpec :: Spec
coinSpec = describe "Coin::Unserialize, as ccoins_serialization" $ do
  it "reads the good examples" $ do
    coinOf "97f23c835800816115944e077fe7c803cfa57f29b36bf87c1d35"
      `shouldBe` Right (Utxo (TxOut 60000000000 (p2pkh "816115944e077fe7c803cfa57f29b36bf87c1d35")) 203998 False)
    coinOf "8ddf77bbd123008c988f1a4a4de2161e0f50aac7f17e7f9555caa4"
      `shouldBe` Right (Utxo (TxOut 110397 (p2pkh "8c988f1a4a4de2161e0f50aac7f17e7f9555caa4")) 120891 True)
    coinOf "000006" `shouldBe` Right (Utxo (TxOut 0 "") 0 False)
  it "refuses a script that ends beyond the bytes" $ do
    coinOf "000007" `shouldSatisfy` isLeft
    coinOf "00008a95c0bb00" `shouldSatisfy` isLeft
  it "writes the good examples back" $
    hexOf (putCoin (Utxo (TxOut 60000000000 (p2pkh "816115944e077fe7c803cfa57f29b36bf87c1d35")) 203998 False))
      `shouldBe` "97f23c835800816115944e077fe7c803cfa57f29b36bf87c1d35"
  it "reads a script of a key not on the curve as empty, as the node does" $
    coinOf ("000004" <> encodeHex notOnCurve) `shouldBe` Right (Utxo (TxOut 0 "") 0 False)
  where
    p2pkh h = B.pack [0x76, 0xa9, 20] <> fromHexText h <> B.pack [0x88, 0xac]
    hexOf = encodeHex . BL.toStrict . toLazyByteString
    coinOf h = case runParse (parseCoin False True) (fromHexText h) 0 of
      Done c n
        | n == B.length (fromHexText h) -> case c.script of
            ScriptBytes s -> Right (rawCoinUtxo c.code c.amount s)
            ScriptSkip _ -> Left "skip"
        | otherwise -> Left ("bytes left: " <> show n)
      Short n -> Left ("short " <> show n)
      Bad e -> Left e

fromHexText :: Text -> ByteString
fromHexText = fromMaybe (error "hex") . decodeHex

-- | Eight bytes of a number, least significant first.
le64 :: Word64 -> ByteString
le64 w = B.pack [fromIntegral (w `shiftR` (8 * i)) | i <- [0 .. 7]]

-- | The first coin of a list, for tests of lists known to be long.
firstOf :: [(OutPoint, Utxo)] -> OutPoint
firstOf cs = case cs of
  (op, _) : _ -> op
  [] -> error "no coin"

-- | The list with its first two coins swapped.
swapTwo :: [a] -> [a]
swapTwo xs = case xs of
  a : b : rest -> b : a : rest
  other -> other

-- * Files

-- | Coins of every form of script, in the order of the node, at heights up
-- to 150.
sampleCoins :: Int -> [(OutPoint, Utxo)]
sampleCoins n = sortOn (\(op, _) -> (op.hash, op.index)) $
  [ (OutPoint (txid i) (fromIntegral j), Utxo (TxOut (value i j) (scriptOf (i + j))) (heightOf i) (j == 0 && even i))
  | i <- [1 .. n],
    j <- [0 .. i `mod` 3]
  ]
  where
    heightOf i = fromIntegral (i `mod` 151)
    value i j = fromIntegral (i * 1000 + j) * (if even i then 100000 else 1)
    scriptOf k = case k `mod` 9 of
      0 -> B.pack [0x76, 0xa9, 20] <> B.replicate 20 (fromIntegral k) <> B.pack [0x88, 0xac]
      1 -> B.pack [0xa9, 20] <> B.replicate 20 (fromIntegral k) <> B.singleton 0x87
      2 -> B.singleton 33 <> pubKeyBytes True <> B.singleton 0xac
      3 -> B.singleton 65 <> pubKeyBytes False <> B.singleton 0xac
      4 -> B.pack [65, 4] <> notOnCurve <> B.replicate 32 1 <> B.singleton 0xac
      5 -> B.pack [0x00, 0x14] <> B.replicate 20 (fromIntegral k)
      6 -> B.empty
      7 -> B.replicate (if k `mod` 2 == 0 then 10000 else 200) 0x51
      _ -> B.pack [0x51, 0x20] <> B.replicate 32 (fromIntegral k)

txid :: Int -> TxHash
txid i = TxHash (sha256 (runPutS (serialize (fromIntegral i :: Word32))))

-- | 'sampleCoins' with tokens on some of them.
cashSampleCoins :: Int -> [(OutPoint, Utxo)]
cashSampleCoins n =
  [(op, if i `mod` 4 == 0 then withToken i u else u) | (i, (op, u)) <- zip [0 :: Int ..] (sampleCoins n)]
  where
    withToken i u =
      let nft = if even i then Just (NFToken MintingCapability "abc") else Nothing
          t = TokenData (txid (i + 1000)) (max 1 (fromIntegral i)) nft
          pfx = fromMaybe (error "token") (encodeTokenPrefix t)
       in withScript (pfx <> u.output.script) u

-- | A whole file from the writer.
writeAll :: Network -> BlockHeight -> BlockHash -> Maybe AblaState -> [(OutPoint, Utxo)] -> ByteString
writeAll net height hash abla coins =
  let (w0, header) = newSnapshotWriter net height (snapshotMetadata net hash (fromIntegral (length coins)) abla)
      step (w, acc) c = either (error . show) (\(w', b) -> (w', acc <> b)) (writeSnapshotCoin w c)
      (w1, body) = foldl step (w0, mempty) coins
   in header <> BL.toStrict (toLazyByteString (body <> either (error . show) id (finishSnapshotWriter w1)))

-- | Read a whole file in chunks of a size.
readAll :: Network -> ReadOptions -> Int -> ByteString -> Either SnapshotFileError ([(OutPoint, Utxo)], ReadSummary)
readAll net o size bytes = do
  (acc, s) <- foldSnapshot net o (flip (:)) [] (chunksOf size bytes)
  return (reverse acc, s)

chunksOf :: Int -> ByteString -> [ByteString]
chunksOf n b
  | B.null b = []
  | otherwise = B.take n b : chunksOf n (B.drop n b)

base :: BlockHash
base = "0000000000000000000000000000000000000000000000000000000000000abc"

opts :: BlockHeight -> ReadOptions
opts h = withBase h (defaultReadOptions btcRegTest)

withBase :: BlockHeight -> ReadOptions -> ReadOptions
withBase h o = ReadOptions (givenBase h) o.utxoHash o.parallel

noHash :: ReadOptions -> ReadOptions
noHash o = ReadOptions o.baseHeight False o.parallel

inParallel :: Int -> ReadOptions -> ReadOptions
inParallel n o = ReadOptions o.baseHeight o.utxoHash n

atHeight :: BlockHeight -> Utxo -> Utxo
atHeight h u = Utxo u.output h u.coinbase

withScript :: ByteString -> Utxo -> Utxo
withScript sc u = Utxo (TxOut u.output.value sc) u.height u.coinbase

withValue :: Word64 -> Utxo -> Utxo
withValue v u = Utxo (TxOut v u.output.script) u.height u.coinbase

roundTripSpec :: Spec
roundTripSpec = describe "a file written and read again" $ do
  let coins = sampleCoins 60
      file = writeAll btcRegTest 150 base Nothing coins
  it "gives the coins back, whatever the size of the chunks" $
    mapM_
      (\size -> fmap (\(cs, s) -> (cs == coins, s.coins)) (readAll btcRegTest (opts 150) size file)
          `shouldBe` Right (True, fromIntegral (length coins)))
      [1, 2, 7, 51, 52, 100, 4096, B.length file]
  it "gives the same hashes, whatever the size of the chunks and the cores" $ do
    let hashes size par = do
          (_, s) <- readAll btcRegTest (inParallel par (opts 150)) size file
          return (s.hashSerialized, utxoCommitment <$> s.utxoHash)
        expected = Right (hashSerialized coins, Just (utxoCommitment (hashCoins btcRegTest coins)))
    mapM_ (\(size, par) -> hashes size par `shouldBe` expected) [(1, 0), (13, 0), (13, 2), (1000, 4), (100000, 1)]
  it "writes the metadata of SnapshotMetadata::Serialize" $
    encodeHex (B.take 51 file)
      `shouldBe` mconcat
        [ "7574786fff",
          "0200",
          "fabfb5da",
          "bc0a000000000000000000000000000000000000000000000000000000000000",
          encodeHex (le64 (fromIntegral (length coins)))
        ]
  where
    hashSerialized cs = Just (SerializedHash (doubleHash (mconcat [serializedCoinBytes op u | (op, u) <- cs])))
    doubleHash = sha256 . runPutS . serialize . sha256

readerSpec :: Spec
readerSpec = describe "the reader, as PopulateAndValidateSnapshot" $ do
  let coins = sampleCoins 20
      n = fromIntegral (length coins) :: Word64
      file = writeAll btcRegTest 150 base Nothing coins
      readIt = fmap snd . readAll btcRegTest (opts 150) 1000
      firstErr = either Just (const Nothing) . readIt
  it "refuses bad magic bytes" $
    firstErr (B.pack [0xf0, 0x0f, 0x00, 0xf0, 0x00] <> B.drop 5 file) `shouldBe` Just BadMagicBytes
  it "refuses another version" $
    mapM_ (\v -> firstErr (B.take 5 file <> B.pack [v, 0] <> B.drop 7 file)
      `shouldBe` Just (UnsupportedVersion (fromIntegral v))) [0, 1, 3]
  it "refuses the version of Bitcoin Cash on Bitcoin" $
    firstErr (B.take 5 file <> B.pack [0x01, 0xbc] <> B.drop 7 file) `shouldBe` Just (UnsupportedVersion 0xbc01)
  it "names the network of another magic, or says it is unknown" $ do
    firstErr (B.take 7 file <> B.pack [0xf9, 0xbe, 0xb4, 0xd9] <> B.drop 11 file) `shouldBe` Just (WrongNetwork "btc")
    firstErr (B.take 7 file <> B.pack [0xe3, 0xe1, 0xf3, 0xe8] <> B.drop 11 file) `shouldBe` Just (WrongNetwork "bch")
    firstErr (B.take 7 file <> B.replicate 4 0 <> B.drop 11 file) `shouldBe` Just (UnknownNetwork 0)
    firstErr (B.take 7 file <> B.replicate 4 0xff <> B.drop 11 file) `shouldBe` Just (UnknownNetwork 0xffffffff)
  it "refuses a file that ends in its metadata" $ do
    firstErr (B.take 50 file) `shouldBe` Just MetadataTruncated
    firstErr B.empty `shouldBe` Just MetadataTruncated
    firstErr (B.pack [0x75, 0x74, 0x00]) `shouldBe` Just MetadataTruncated
  it "refuses a base block it does not know, before any coin" $ do
    let refused = foldSnapshot btcRegTest (defaultReadOptions btcRegTest) (\a _ -> a + 1 :: Int) 0 [B.take 60 file]
    either Just (const Nothing) refused `shouldBe` Just (UnknownBase base)
  it "refuses one coin less in the metadata: coins left over" $
    firstErr (withCount (n - 1) file) `shouldBe` Just (CoinsLeftOver (n - 1))
  it "refuses one coin more in the metadata: truncated" $
    firstErr (withCount (n + 1) file) `shouldBe` Just (BadOrTruncated n "end of data")
  it "refuses a transaction with more coins than are left" $
    firstErr (B.take 83 file <> B.pack [0xfd, 0xff, 0xff] <> B.drop 84 file) `shouldBe` Just CoinCountMismatch
  it "refuses a compact size that is not canonical" $
    firstErr (B.take 83 file <> B.pack [0xfd, 0x01, 0x00] <> B.drop 84 file)
      `shouldBe` Just (BadOrTruncated 0 "non-canonical ReadCompactSize()")
  it "names the coins read before a coin above the base height" $ do
    let h0 = 7
        low = [(op, atHeight h0 u) | (op, u) <- take 3 coins] <> [(op, atHeight (h0 + 1) u) | (op, u) <- drop 3 coins]
        f = writeAll btcRegTest 150 base Nothing low
    either Just (const Nothing) (readAll btcRegTest (opts h0) 10 f) `shouldBe` Just (BadCoinData 3)
  it "refuses an amount out of the money range" $ do
    let bad = rawFile btcRegTest [(txid 1, [(0, coinBytes 4 (21000000 * 100000000 + 1) (B.pack [0x51]))])]
    firstErr bad `shouldBe` Just (BadCoinValue 0)
  it "refuses an amount that wraps to a negative number" $ do
    let bad = rawFile btcRegTest [(txid 1, [(0, putV 4 <> putV maxBound <> putV 7 <> B.singleton 0x51)])]
    firstErr bad `shouldBe` Just (BadCoinValue 0)
  it "refuses a height code too large for 32 bits" $ do
    let bad = rawFile btcRegTest [(txid 1, [(0, B.pack [0x90, 0x80, 0x80, 0x80, 0x00] <> putV 0 <> putV 6)])]
    firstErr bad `shouldBe` Just (BadOrTruncated 0 "ReadVarInt(): size too large")
  it "refuses bytes after the last coin" $
    firstErr (file <> B.singleton 0) `shouldBe` Just (CoinsLeftOver n)
  it "takes a file of no coins" $
    fmap (.coins) (readIt (writeAll btcRegTest 150 base Nothing [])) `shouldBe` Right 0
  it "takes a transaction of no coins, as the node does" $ do
    let f = rawFile btcRegTest [(txid 1, []), (txid 2, [(0, coinBytes 4 1 (B.pack [0x51]))])]
    fmap (.coins) (readIt (withCount 1 f)) `shouldBe` Right 1
  it "passes over a script over 10,000 bytes and keeps OP_RETURN, in any chunks" $ do
    let long = putV 4 <> putV (compressAmount 5) <> putV (10001 + 6) <> B.replicate 10001 0x51
        f = rawFile btcRegTest [(txid 1, [(0, long), (1, coinBytes 4 7 (B.pack [0x52]))])]
        scripts size = map (\(_, u) -> u.output.script) . fst <$> readAll btcRegTest (opts 150) size f
    mapM_ (\size -> scripts size `shouldBe` Right [B.singleton 0x6a, B.singleton 0x52]) [1, 9, 4096, B.length f]
  it "refuses a long script that ends beyond the file" $ do
    let f = rawFile btcRegTest [(txid 1, [(0, B.pack [0, 0, 0x8a, 0x95, 0xc0, 0xbb, 0x00])])]
    mapM_
      (\size -> either Just (const Nothing) (readAll btcRegTest (opts 150) size f)
        `shouldBe` Just (BadOrTruncated 0 "end of data"))
      [1, 3, 100]
  it "notes the first coin out of order, without refusing it" $ do
    let f = rawFileOf btcRegTest (swapTwo coins)
    fmap (.outOfOrder) (readIt f) `shouldBe` Right (Just (firstOf coins))
    fmap (.outOfOrder) (readIt file) `shouldBe` Right Nothing
  where
    withCount c f = B.take 43 f <> le64 c <> B.drop 51 f

-- | A compressed coin of bytes chosen by hand: a height code, an amount
-- and a script of 6 bytes at most, uncompressed.
coinBytes :: Word64 -> Word64 -> ByteString -> ByteString
coinBytes code amount script =
  putV code <> putV (compressAmount amount) <> putV (fromIntegral (B.length script) + 6) <> script

putV :: Word64 -> ByteString
putV = diskVarIntBytes

-- | A file of groups of coins given as bytes, with the metadata of the
-- network and as many coins as given.
rawFile :: Network -> [(TxHash, [(Word32, ByteString)])] -> ByteString
rawFile net groups =
  metadataBytes (snapshotMetadata net base (fromIntegral (sum (map (length . snd) groups))) Nothing)
    <> mconcat
      [ runPutS (serialize t)
          <> compactBytes (length cs)
          <> mconcat [compactBytes (fromIntegral i) <> c | (i, c) <- cs]
      | (t, cs) <- groups
      ]

-- | A file of coins in the order given, one group for each.
rawFileOf :: Network -> [(OutPoint, Utxo)] -> ByteString
rawFileOf net coins =
  rawFile net [(op.hash, [(op.index, BL.toStrict (toLazyByteString (putCoin u)))]) | (op, u) <- coins]

compactBytes :: Int -> ByteString
compactBytes n
  | n < 253 = B.singleton (fromIntegral n)
  | otherwise = B.pack [0xfd, fromIntegral n, fromIntegral (n `div` 256)]

verifySpec :: Spec
verifySpec = describe "the verification of a snapshot of Bitcoin" $ do
  let coins = sampleCoins 30
      file = writeAll btcRegTest 150 base Nothing coins
      summary o = either (error . show) snd (readAll btcRegTest o 4096 file)
      s = summary (opts 150)
      good = fromMaybe (error "hash") s.hashSerialized
      entry = AssumeutxoData 150 good 777 base
      muhash = utxoCommitment (hashCoins btcRegTest coins)
      pinned c = btcRegTest {utxoCommitments = [(150, base, c)]}
  it "takes the file whose hash is the node's, with no pin at that height" $ do
    let r = verifyBitcoinSnapshotWith [entry] btcRegTest s
    fmap (\x -> (x.height, x.blockHash, x.coins, x.chainTxCount, x.trust, x.pinCheck)) r
      `shouldBe` Right (150, base, fromIntegral (length coins), Just 777, TrustNodeConstant, NoPinAtHeight)
    fmap (fmap utxoCommitment . chainStateUtxoHash . (.state)) r `shouldBe` Right (Just muhash)
    fmap (chainStateAbla . (.state)) r `shouldBe` Right Nothing
  it "checks a pinned commitment as well" $ do
    fmap (.pinCheck) (verifyBitcoinSnapshotWith [entry] (pinned muhash) s) `shouldBe` Right PinMatched
    verifyBitcoinSnapshotWith [entry] (pinned zero) s `shouldBe` Left (CommitmentMismatch 150 zero muhash)
    let other = "0000000000000000000000000000000000000000000000000000000000000def"
    verifyBitcoinSnapshotWith [entry] btcRegTest {utxoCommitments = [(150, other, muhash)]} s
      `shouldBe` Left (PinnedBlockDiffers 150 other base)
  it "says when it could not check a pin" $ do
    let s' = summary (noHash (opts 150))
    fmap (.pinCheck) (verifyBitcoinSnapshotWith [entry] (pinned muhash) s') `shouldBe` Right PinNotComputed
    fmap (chainStateUtxoHash . (.state)) (verifyBitcoinSnapshotWith [entry] btcRegTest s') `shouldBe` Right Nothing
  it "refuses a hash that is not the node's" $ do
    let wrong = AssumeutxoData 150 "00000000000000000000000000000000000000000000000000000000000000aa" 777 base
    verifyBitcoinSnapshotWith [wrong] btcRegTest s `shouldBe` Left (HashSerializedMismatch wrong.hashSerialized good)
  it "refuses a base block the node does not know, and another height" $ do
    verifyBitcoinSnapshotWith [] btcRegTest s `shouldBe` Left (UnknownBase base)
    verifyBitcoinSnapshot btcRegTest s `shouldBe` Left (UnknownBase base)
    verifyBitcoinSnapshotWith [AssumeutxoData 149 good 777 base] btcRegTest s
      `shouldBe` Left (BaseHeightMismatch 150 149)
  it "refuses coins out of order" $ do
    let s' = either (error . show) snd (readAll btcRegTest (opts 150) 4096 (rawFileOf btcRegTest (swapTwo coins)))
    verifyBitcoinSnapshotWith [entry] btcRegTest s' `shouldBe` Left (NotInNodeOrder (firstOf coins))
  it "refuses a network of Bitcoin Cash" $
    verifyBitcoinSnapshotWith [entry] bchRegTest s `shouldBe` Left WrongChain
  it "has the constants of Bitcoin Core 32.1" $ do
    map (.height) (assumeutxoData btc) `shouldBe` [840000, 880000, 910000, 935000, 965000]
    let block840000 = "0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5"
    fmap (serializedHashToHex . (.hashSerialized)) (assumeutxoForHash (assumeutxoData btc) block840000)
      `shouldBe` Just "a2a5521b1b5ab65f67818e5e8eccabb7171a517f9e2382208f77687310768f96"
  where
    zero = "0000000000000000000000000000000000000000000000000000000000000001"

cashSpec :: Spec
cashSpec = describe "snapshots of Bitcoin Cash" $ do
  let coins = cashSampleCoins 40
      abla = Just (AblaState 1000 2000000 3000000)
      file = writeAll bchRegTest 150 base abla coins
      cashOpts = withBase 150 (defaultReadOptions bchRegTest)
      s = either (error . show) snd (readAll bchRegTest cashOpts 333 file)
      ecmh = utxoCommitment (hashCoins bchRegTest coins)
      caller = CallerCommitment 150 base ecmh abla
  it "has tokens in the sample" $
    length [() | (_, u) <- coins, B.take 1 u.output.script == B.singleton 0xef] `shouldSatisfy` (> 5)
  it "gives the coins and the state of the size limit back" $ do
    fmap (\(cs, x) -> (cs == coins, x.metadata.ablaState, x.metadata.version)) (readAll bchRegTest cashOpts 7 file)
      `shouldBe` Right (True, abla, cashSnapshotVersion)
    let noAbla = writeAll bchRegTest 150 base Nothing coins
    fmap (\(cs, x) -> (cs == coins, x.metadata.ablaState)) (readAll bchRegTest cashOpts 7 noAbla)
      `shouldBe` Right (True, Nothing)
  it "takes the file against values from the caller's node, and says so" $ do
    let r = verifyCashSnapshotAgainst caller bchRegTest s
    fmap (\x -> (x.trust, x.height, chainStateAbla x.state)) r `shouldBe` Right (TrustCaller, 150, abla)
    fmap (fmap utxoCommitment . chainStateUtxoHash . (.state)) r `shouldBe` Right (Just ecmh)
  it "takes the file against what the library pins, and says so" $ do
    let net = bchRegTest {utxoCommitments = [(150, base, ecmh)]}
        r = verifyCashSnapshotWith (\h -> if h == 150 then abla else Nothing) net s
    fmap (.trust) r `shouldBe` Right TrustLibraryPin
  it "refuses a height that the library does not pin" $ do
    verifyCashSnapshot bchRegTest s `shouldBe` Left (NoPinnedCommitmentAt 150)
    verifyCashSnapshot bchRegTest {utxoCommitments = [(150, base, ecmh)]} s `shouldBe` Left (NoPinnedAblaState 150)
  it "refuses another commitment, state of the size limit or block" $ do
    verifyCashSnapshotAgainst (CallerCommitment 150 base one abla) bchRegTest s
      `shouldBe` Left (CommitmentMismatch 150 one ecmh)
    verifyCashSnapshotAgainst (CallerCommitment 150 base ecmh Nothing) bchRegTest s
      `shouldBe` Left (AblaStateMismatch Nothing abla)
    verifyCashSnapshotAgainst (CallerCommitment 151 base ecmh abla) bchRegTest s
      `shouldBe` Left (BaseHeightMismatch 150 151)
    let other = "0000000000000000000000000000000000000000000000000000000000000def"
    verifyCashSnapshotAgainst (CallerCommitment 150 other ecmh abla) bchRegTest s
      `shouldBe` Left (PinnedBlockDiffers 150 other base)
    verifyCashSnapshotAgainst caller btcRegTest s `shouldBe` Left WrongChain
  it "refuses a file read without the hash of its coins" $ do
    let s' = either (error . show) snd (readAll bchRegTest (noHash cashOpts) 333 file)
    verifyCashSnapshotAgainst caller bchRegTest s' `shouldBe` Left UtxoHashNotComputed
  it "refuses a bad flag of the state of the size limit" $
    either Just (const Nothing) (readAll bchRegTest cashOpts 100 (B.take 51 file <> B.singleton 2 <> B.drop 52 file))
      `shouldBe` Just (BadAblaFlag 2)
  it "refuses a script over 10,000 bytes after its token prefix, and takes one of 10,000" $ do
    let pfx = fromMaybe (error "token") (encodeTokenPrefix (TokenData (txid 9) 5 Nothing))
        coinOf k =
          let script = pfx <> B.replicate k 0x51
           in putV 4 <> putV 1 <> putV (fromIntegral (B.length script) + 6) <> script
        f k = withMeta (rawFile bchRegTest [(txid 1, [(0, coinOf k)])])
        withMeta x = metadataBytes (snapshotMetadata bchRegTest base 1 Nothing) <> B.drop 52 x
    either Just (const Nothing) (readAll bchRegTest cashOpts 100 (f 10001)) `shouldBe` Just (ScriptTooLong 0)
    fmap (.coins) (snd <$> readAll bchRegTest cashOpts 100 (f 10000)) `shouldBe` Right 1
  it "refuses a Bitcoin file on Bitcoin Cash" $
    either Just (const Nothing) (readAll bchRegTest cashOpts 100 (writeAll btcRegTest 150 base Nothing (take 3 coins)))
      `shouldBe` Just (UnsupportedVersion 2)
  where
    one = "0000000000000000000000000000000000000000000000000000000000000001"

writerSpec :: Spec
writerSpec = describe "the writer" $ do
  let (c1, c2, c3, c4) = case sampleCoins 5 of
        a : b : c : d : _ -> (a, b, c, d)
        _ -> error "few coins"
      (w0, _) = newSnapshotWriter btcRegTest 150 (snapshotMetadata btcRegTest base 3 Nothing)
      write w c = fst <$> writeSnapshotCoin w c
  it "refuses a coin out of order, or twice" $ do
    (write w0 c2 >>= \w -> write w c1) `shouldBe'` Left (WriterOutOfOrder (fst c1))
    (write w0 c1 >>= \w -> write w c1) `shouldBe'` Left (WriterOutOfOrder (fst c1))
  it "refuses a coin too many, or too few" $ do
    (write w0 c1 >>= \w -> write w c2 >>= \w' -> write w' c3 >>= \w'' -> write w'' c4)
      `shouldBe'` Left (WriterCountMismatch 3 4)
    fmap (const ()) (write w0 c1 >>= finishSnapshotWriter) `shouldBe` Left (WriterCountMismatch 3 1)
  it "refuses a coin above the base, out of range, or with a script too long" $ do
    let (op, u) = c1
    write w0 (op, atHeight 151 u) `shouldBe'` Left (WriterBadCoin op "above the base height")
    write w0 (op, withValue (21000000 * 100000000 + 1) u) `shouldBe'` Left (WriterBadCoin op "out of the money range")
    write w0 (op, withScript (B.replicate 10001 0) u) `shouldBe'` Left (WriterBadCoin op "script too long")
  it "writes and reads the same file through its conduits" $ do
    let coins = sampleCoins 400
        meta = snapshotMetadata btcRegTest base (fromIntegral (length coins)) Nothing
        (r, chunks) = runConduitPure (yieldMany coins .| writeSnapshotC btcRegTest 150 meta `fuseBoth` sinkList)
        bytes = B.concat chunks
    r `shouldBe` Right ()
    (bytes == writeAll btcRegTest 150 base Nothing coins) `shouldBe` True
    all ((<= 65536 + 20000) . B.length) chunks `shouldBe` True
    let (summary, batches) =
          runConduitPure (yieldMany (chunksOf 5000 bytes) .| readSnapshotC btcRegTest (opts 150) `fuseBoth` sinkList)
    (concat batches == coins) `shouldBe` True
    fmap (.coins) summary `shouldBe` Right (fromIntegral (length coins))
  where
    shouldBe' :: Either SnapshotFileError SnapshotWriter -> Either SnapshotFileError () -> Expectation
    shouldBe' a b = fmap (const ()) a `shouldBe` b
