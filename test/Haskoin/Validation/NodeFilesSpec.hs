{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The readers of the block and undo files ("Haskoin.Validation.NodeFiles")
-- on bytes made here: the mask, the end of a walk (the file, reserved
-- zeros, bytes that are no record, a record cut short), undo data of the
-- current form and of before Bitcoin Core 0.15, and the changes that
-- combine ('UtxoDelta'), with their laws. The tests against real files of
-- each node are in the @SnapshotSpec@ of each chain.
module Haskoin.Validation.NodeFilesSpec (spec) where

import Data.Bits (xor)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Builder (toLazyByteString)
import Data.ByteString.Lazy qualified as BL
import Data.Either (isLeft)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.Word (Word32)
import Haskoin.Block.Common (Block (..), BlockHash, BlockHeader (..))
import Haskoin.Network.Constants (bch, bchRegTest, btcRegTest)
import Haskoin.Network.Data (Network (..))
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash (..), TxIn (..), TxOut (..), nullOutPoint, txHash)
import Haskoin.Validation.Common (CoinChanges (..), Utxo (..))
import Haskoin.Validation.Merkle (computeMerkleRoot)
import Haskoin.Validation.NodeFiles
import Haskoin.Validation.Snapshot.Compress (diskVarIntBytes, putCoin)
import Haskoin.Validation.SnapshotSpec (sampleCoins)
import Haskoin.Validation.UtxoHash
import Test.Hspec

spec :: Spec
spec = do
  maskSpec
  walkSpec
  undoSpec
  deltaSpec

key :: XorKey
key = either error id (xorKey (B.pack [1, 2, 3, 4, 5, 6, 7, 0x80]))

maskSpec :: Spec
maskSpec = describe "the mask of xor.dat" $ do
  it "masks byte N with byte N modulo 8 of the key, from any offset" $ do
    let bytes = B.pack [0 .. 40]
    unmask key 0 bytes `shouldBe` B.pack [b `xor` k | (b, k) <- zip [0 .. 40] (cycle [1, 2, 3, 4, 5, 6, 7, 0x80])]
    unmask key 3 (B.drop 3 (unmask key 0 bytes)) `shouldBe` B.drop 3 bytes
    unmask noXorKey 5 bytes `shouldBe` bytes
  it "takes a key of 8 bytes only" $ do
    xorKey (B.replicate 7 0) `shouldSatisfy` isLeft
    xorKey (B.replicate 9 0) `shouldSatisfy` isLeft
  it "has the disk magic of each node" $ do
    diskMagic btcRegTest `shouldBe` Just 0xfabfb5da
    diskMagic bchRegTest `shouldBe` Just 0xfabfb5da
    diskMagic bch `shouldBe` Just 0xf9beb4d9
    diskMagic bch {name = "mine"} `shouldBe` Nothing

-- | A record: the magic, the length, the content, and a tail.
record :: Word32 -> ByteString -> ByteString -> ByteString
record magic content tl = be32 magic <> le32 (B.length content) <> content <> tl
  where
    be32 w = B.pack [fromIntegral (w `div` (256 ^ i)) | i <- [3, 2, 1, 0 :: Int]]
    le32 :: Int -> ByteString
    le32 w = B.pack [fromIntegral (w `div` (256 ^ i)) | i <- [0 .. 3 :: Int]]

-- | The bytes of a block with a coinbase only.
blockBytes :: Int -> ByteString
blockBytes n = B.replicate 80 (fromIntegral n) <> B.singleton 1 <> B.replicate 60 7

walkSpec :: Spec
walkSpec = describe "the walk of a file" $ do
  let magic = 0xfabfb5da
      plain = record magic (blockBytes 1) "" <> record magic (blockBytes 2) ""
      masked = unmask key 0 plain
      walk m k b = blockRecords m k 4 0 (bytesFile b) :: Maybe (Either FileError (Walk BlockRecord))
      ends m k b = fmap (fmap (\w -> (length w.records, w.end))) (walk m k b)
  it "finds the records of a masked file, and where each is" $ do
    ends magic key masked `shouldBe` Just (Right (2, FileEnd))
    fmap (fmap (map (\r -> (r.place, r.txCount)) . (.records))) (walk magic key masked)
      `shouldBe` Just (Right [(Place 4 8 141, 1), (Place 4 157 141, 1)])
  it "stops at the zeros the node reserved, which it does not mask" $
    ends magic key (masked <> B.replicate 100 0) `shouldBe` Just (Right (2, Reserved (B.length plain)))
  it "stops at bytes that are no record" $
    ends magic key (masked <> unmask key (B.length plain) (B.replicate 20 0x55))
      `shouldBe` Just (Right (2, NotARecord (B.length plain)))
  it "refuses a record cut short" $ do
    ends magic key (B.take (B.length masked - 1) masked) `shouldBe` Just (Left (TruncatedRecord 4 149))
    ends magic key (B.take 160 masked) `shouldBe` Just (Left (TruncatedRecord 4 149))
  it "walks undo records with their checksum" $ do
    let sums = B.replicate 32 9
        undo = unmask key 0 (record magic (B.singleton 0) sums <> record magic (B.pack [1, 0]) sums)
    fmap (fmap (map (\r -> (r.place, r.txCount)) . (.records))) (undoRecords magic key 0 0 (bytesFile undo))
      `shouldBe` Just (Right [(Place 0 8 1, 0), (Place 0 49 2, 1)])
  it "finds nothing with the magic of another network" $
    ends 0xf9beb4d9 key masked `shouldBe` Just (Right (0, NotARecord 0))

-- | A block of a coinbase and one transaction that spends two coins, the
-- second of which the coinbase made.
spender :: Block
spender = Block header [coinbase, spending]
  where
    header = BlockHeader 1 parent (fst (computeMerkleRoot [(txHash t).get | t <- [coinbase, spending]])) 0 0 0

coinbase :: Tx
coinbase = Tx 1 [TxIn nullOutPoint (B.pack [1, 5]) 0xffffffff] [TxOut 5000 (B.singleton 0x51)] [] 0

spending :: Tx
spending =
  Tx 2 [TxIn earlier B.empty 0, TxIn (OutPoint (txHash coinbase) 0) B.empty 0] [TxOut 100 (B.singleton 0x52)] [] 0

earlier :: OutPoint
earlier = case sampleCoins 1 of
  (op, _) : _ -> op
  [] -> error "no coin"

parent :: BlockHash
parent = "0000000000000000000000000000000000000000000000000000000000000001"

-- | A coin as an undo record holds it.
undoCoinBytes :: Utxo -> ByteString
undoCoinBytes c = codeBytes <> (if c.height > 0 then B.singleton 0 else B.empty) <> B.drop (B.length codeBytes) full
  where
    codeBytes = diskVarIntBytes (fromIntegral (c.height * 2 + (if c.coinbase then 1 else 0)))
    full = BL.toStrict (toLazyByteString (putCoin c))

undoSpec :: Spec
undoSpec = describe "undo data" $ do
  let coin = Utxo (TxOut 70000 (B.pack [0x76, 0xa9, 20] <> B.replicate 20 3 <> B.pack [0x88, 0xac])) 7 True
      coinBytes = undoCoinBytes
  it "reads undo data of the current form" $ do
    let bytes = B.pack [1, 2] <> coinBytes coin <> coinBytes coin {height = 9, coinbase = False}
    decodeUndo btcRegTest bytes `shouldBe` Right [[coin, coin {height = 9, coinbase = False}]]
  it "reads undo data of before 0.15 as the node does: height 0 when unknown" $ do
    -- code 0 (no height, no flag), no version field, then the output
    let unknown = coin {height = 0, coinbase = False}
        old = B.pack [1, 1, 0] <> B.drop 1 (BL.toStrict (toLazyByteString (putCoin unknown)))
    decodeUndo btcRegTest old `shouldBe` Right [[coin {height = 0, coinbase = False}]]
  it "refuses bytes after the undo data, and data cut short" $ do
    decodeUndo btcRegTest (B.pack [0, 0]) `shouldSatisfy` isLeft
    decodeUndo btcRegTest (B.pack [1, 1]) `shouldSatisfy` isLeft
  it "checks the checksum against the parent" $ do
    let undo = B.pack [0]
        rec = undo <> runPutS (serialize (undoChecksum parent undo))
    checkUndo parent rec `shouldBe` Right undo
    checkUndo "0000000000000000000000000000000000000000000000000000000000000002" rec `shouldSatisfy` isLeft
    checkUndo parent (B.take 32 rec) `shouldSatisfy` isLeft
  it "replaces a script over 10,000 bytes after a token prefix with OP_RETURN on Bitcoin Cash" $ do
    let pfx = B.pack [0xef] <> B.replicate 32 1 <> B.pack [0x10, 5]
        long = pfx <> B.replicate 10001 0x51
        c = Utxo (TxOut 1 long) 3 False
        bytes = B.pack [1, 1] <> coinBytes c
    decodeUndo bchRegTest bytes `shouldBe` Right [[c {output = TxOut 1 (pfx <> B.singleton 0x6a)}]]
    decodeUndo btcRegTest bytes `shouldBe` Right [[c {output = TxOut 1 (B.singleton 0x6a)}]]
  it "refuses undo data of another shape than the block, and coins without height" $ do
    let b = spender
        undo = [[coin, Utxo (TxOut 5000 (B.singleton 0x51)) 10 True]]
    blockUndoChanges btcRegTest 10 b [] `shouldBe` Left (UndoTxCountMismatch 1 0)
    blockUndoChanges btcRegTest 10 b [[coin]] `shouldBe` Left (UndoInputCountMismatch 1)
    blockUndoChanges btcRegTest 10 b [[coin {height = 0}, coin]] `shouldBe` Left (HeightUnknown 1 0)
    blockUndoChanges btcRegTest 10 b undo
      `shouldBe` Right
        CoinChanges
          { spent = [(earlier, coin)],
            created = [(OutPoint (txHash spending) 0, Utxo (TxOut 100 (B.singleton 0x52)) 10 False)]
          }

deltaSpec :: Spec
deltaSpec = describe "changes that combine" $ do
  let coins = sampleCoins 12
      (a, rest) = splitAt 5 coins
      (b, c) = splitAt 4 rest
      hashed xs = Changed (hashCoins btcRegTest xs)
      da = hashed a
      db = hashed b
      dc = hashed c
      commit d = fmap utxoCommitment (deltaUtxoHash btcRegTest d)
  it "has the laws of a monoid, and ignores order" $ do
    commit (da <> mempty) `shouldBe` commit da
    commit (mempty <> da) `shouldBe` commit da
    commit ((da <> db) <> dc) `shouldBe` commit (da <> (db <> dc))
    commit (da <> db) `shouldBe` commit (db <> da)
    commit (da <> db <> dc) `shouldBe` Just (utxoCommitment (hashCoins btcRegTest coins))
  it "never takes two kinds for one" $ do
    let other = Changed (hashCoins bchRegTest a)
    da <> other `shouldBe` MixedKinds
    (MixedKinds <> da, da <> MixedKinds, MixedKinds <> mempty) `shouldBe` (MixedKinds, MixedKinds, MixedKinds)
    deltaUtxoHash btcRegTest (da <> other) `shouldBe` Nothing
    applyDelta da (emptyUtxoHash bchRegTest) `shouldBe` Nothing
    deltaUtxoHash bchRegTest da `shouldBe` Nothing
  it "takes a block out again with its spent coins" $ do
    let changes = CoinChanges {spent = a, created = b}
        d = utxoDelta btcRegTest 10 parent changes
        prior = Changed (hashCoins btcRegTest (a <> c))
    commit (prior <> d) `shouldBe` Just (utxoCommitment (hashCoins btcRegTest (b <> c)))
    utxoDelta btcRegTest 0 parent changes `shouldBe` NoChange
  it "hashes a coin from its parts as addCoin does" $
    mapM_
      ( \net ->
          let addOne :: UtxoHash -> (OutPoint, Utxo) -> UtxoHash
              addOne h (op, u) = addRawCoin op u.output.value u.output.script u.height u.coinbase h
              raw = foldl addOne (emptyUtxoHash net) coins
              gone = foldl (\h (op, u) -> removeRawCoin op u.output.value u.output.script u.height u.coinbase h) raw a
           in (utxoCommitment raw, utxoCommitment gone)
                `shouldBe` (utxoCommitment (hashCoins net coins), utxoCommitment (hashCoins net (b <> c)))
      )
      [btcRegTest, bchRegTest]
