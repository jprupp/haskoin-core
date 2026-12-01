{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | "Haskoin.Validation.UtxoHash" without a node: the bytes of a coin for
-- each hash, the special cases of the genesis and of BIP 30, the text of
-- the commitment, the state as bytes, and the laws of connecting and
-- undoing blocks. The values of the nodes themselves are checked by
-- "Haskoin.Validation.BitcoinCore.UtxoHashSpec" and
-- "Haskoin.Validation.BitcoinCashNode.UtxoHashSpec".
module Haskoin.Validation.UtxoHashSpec (spec) where

import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bits (shiftL, (.|.))
import Data.Bytes.Put (putWord32le, putWord64le, runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Haskoin.Block.Common (BlockHash, hexToBlockHash)
import Data.Word (Word64)
import Haskoin.Block.Common (BlockHeight)
import Haskoin.Network.Common (putVarInt, putVarIntBytes)
import Haskoin.Network.Constants (bch, bchRegTest, bchTest4, btc, btcRegTest, btcTest4)
import Haskoin.Transaction.Common (OutPoint (..), TxOut (..))
import Haskoin.Util.Arbitrary.Block (arbitraryBlockHash)
import Haskoin.Util.Arbitrary.Transaction (arbitraryOutPoint, arbitraryTxOut)
import Haskoin.Util.Helpers (decodeHex, encodeHex)
import Haskoin.Validation.Common (CoinChanges (..), Utxo (..))
import Haskoin.Validation.UtxoHash
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck

hex :: Text -> B.ByteString
hex = fromMaybe (error "bad hex") . decodeHex

-- | A coin of index 300, height 1000, of a coinbase, of 50 coins, whose
-- transaction id is the bytes 0 to 31 in the order of the wire.
aCoin :: (OutPoint, Utxo)
aCoin = (OutPoint txid 300, Utxo (TxOut 5000000000 (B.pack [0x76, 0xa9])) 1000 True)
  where
    txid = either error id (runGetS deserialize (B.pack [0 .. 31]))

txidBytes :: Text
txidBytes = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

blockHash :: Text -> BlockHash
blockHash = fromMaybe (error "bad block hash") . hexToBlockHash

coins :: Gen [(OutPoint, Utxo)]
coins = listOf ((,) <$> arbitraryOutPoint <*> (Utxo <$> arbitraryTxOut btc <*> arbitrary <*> arbitrary))

-- | The parts of a coin, with outputs of either chain (tokens on Bitcoin
-- Cash), any height and value, indices and script lengths on each side of
-- the limits of a compact size.
rawCoins :: Gen (OutPoint, Word64, B.ByteString, BlockHeight, Bool)
rawCoins = do
  op <- arbitraryOutPoint
  index <- oneof [pure op.index, elements [0xfc, 0xfd, 0xffff, 0x10000, maxBound], arbitrary]
  out <- oneof [arbitraryTxOut btc, arbitraryTxOut bch]
  value <- oneof [pure out.value, elements [0xfc, 0xfd, 0xffff, 0x10000, 0xffffffff, 0x100000000], arbitrary]
  script <- oneof [pure out.script, (`B.replicate` 0x51) <$> elements [0, 0xfc, 0xfd, 0xffff, 0x10000]]
  (,,,,) (OutPoint op.hash index) value script <$> arbitrary <*> arbitrary

-- | The bytes of a coin as the serializer writes them, as
-- 'rawCoinHashBytes' wrote them until it wrote them without a builder.
serializedCoin :: UtxoHashKind -> OutPoint -> Word64 -> B.ByteString -> BlockHeight -> Bool -> B.ByteString
serializedCoin kind op value script height coinbase = runPutS $ case kind of
  UtxoMuHash -> do
    serialize op
    putWord32le code
    putWord64le value
    putVarIntBytes script
  UtxoEcmh -> do
    serialize op.hash
    putVarInt op.index
    putWord32le code
    putVarInt value
    putVarIntBytes script
  where
    code = (height `shiftL` 1) .|. (if coinbase then 1 else 0)

kinds :: Gen UtxoHashKind
kinds = elements [minBound .. maxBound]

addAll :: [(OutPoint, Utxo)] -> UtxoHash -> UtxoHash
addAll cs h = foldl (\x (op, c) -> addCoin op c x) h cs

spec :: Spec
spec = describe "Haskoin.Validation.UtxoHash" $ do
  describe "the bytes of a coin" $ do
    it "for MuHash3072: outpoint, height and coinbase, output" $
      encodeHex (uncurry (utxoHashBytes UtxoMuHash) aCoin)
        `shouldBe` txidBytes <> "2c010000" <> "d1070000" <> "00f2052a01000000" <> "0276a9"
    it "for the EC multiset hash: compact sizes for the index and the value" $
      encodeHex (uncurry (utxoHashBytes UtxoEcmh) aCoin)
        `shouldBe` txidBytes <> "fd2c01" <> "d1070000" <> "ff00f2052a01000000" <> "0276a9"
    it "the script keeps its token prefix" $ do
      let (op, u) = aCoin
          script = hex "ef" <> B.replicate 33 7 <> B.pack [0x76, 0xa9]
          bytes = utxoHashBytes UtxoEcmh op (Utxo (TxOut 1 script) u.height u.coinbase)
      B.drop (32 + 3 + 4 + 1) bytes `shouldBe` B.cons (fromIntegral (B.length script)) script
    prop "are those of the serializer, on random coins of both chains" $
      forAll kinds $ \k -> forAll rawCoins $ \(op, v, script, h, cb) ->
        rawCoinHashBytes k op v script h cb === serializedCoin k op v script h cb
    it "a height of 2^31 or more loses its top bit, as in the nodes" $ do
      let (op, u) = aCoin
      B.take 4 (B.drop 36 (utxoHashBytes UtxoMuHash op (Utxo u.output 0x80000001 False)))
        `shouldBe` B.pack [2, 0, 0, 0]
  describe "the kind of each network" $ do
    it "MuHash3072 on Bitcoin" $ map utxoHashKind [btc, btcTest4, btcRegTest] `shouldBe` replicate 3 UtxoMuHash
    it "the EC multiset hash on Bitcoin Cash" $
      map utxoHashKind [bch, bchTest4, bchRegTest] `shouldBe` replicate 3 UtxoEcmh
    it "the empty hash of each" $ do
      kindOf (emptyUtxoHash btc) `shouldBe` UtxoMuHash
      kindOf (emptyUtxoHash bch) `shouldBe` UtxoEcmh
  describe "the commitment" $ do
    -- the values of height 0 that the nodes print, which the differential
    -- tests check against them
    it "of the empty set for MuHash3072" $
      utxoCommitment (emptyUtxoHash btc)
        `shouldBe` fromMaybe (error "hex") (hexToCommitment emptyMuHashHex)
    it "of the empty set for the EC multiset hash is zero" $
      commitmentToHex (utxoCommitment (emptyUtxoHash bch)) `shouldBe` mconcat (replicate 64 "0")
    it "is printed reversed" $ do
      let c = utxoCommitment (addAll [aCoin] (emptyUtxoHash btc))
      encodeHex (B.reverse (runPutS (serialize c.get))) `shouldBe` commitmentToHex c
      show c `shouldBe` show (commitmentToHex c)
    it "refuses hex of the wrong length" $ do
      hexToCommitment (mconcat (replicate 62 "0")) `shouldBe` Nothing
      hexToCommitment (mconcat (replicate 66 "0")) `shouldBe` Nothing
      hexToCommitment "zz" `shouldBe` Nothing
    prop "reads back what it prints" $
      forAll kinds $ \k -> forAll coins $ \cs ->
        let c = utxoCommitment (addAll cs (emptyUtxoHashOf k)) in hexToCommitment (commitmentToHex c) === Just c
  describe "blocks" $ do
    it "the genesis block changes nothing" $
      utxoCommitment (connectCoins 0 genesis (CoinChanges [] [aCoin]) (emptyUtxoHash btc))
        `shouldBe` utxoCommitment (emptyUtxoHash btc)
    it "the coinbases of blocks 91722 and 91812 are left out" $ do
      let (op, u) = aCoin
          plain = (op, Utxo u.output u.height False)
          only = addAll [plain] (emptyUtxoHash btc)
          both = CoinChanges [] [aCoin, plain]
      utxoCommitment (connectCoins 91722 bip30a both (emptyUtxoHash btc)) `shouldBe` utxoCommitment only
      utxoCommitment (connectCoins 91812 bip30b both (emptyUtxoHash btc)) `shouldBe` utxoCommitment only
      utxoCommitment (disconnectCoins 91812 bip30b both only)
        `shouldBe` utxoCommitment (emptyUtxoHash btc)
    it "but not at another height or with another hash" $ do
      let with h hash = utxoCommitment (connectCoins h hash (CoinChanges [] [aCoin]) (emptyUtxoHash btc))
          added = utxoCommitment (addAll [aCoin] (emptyUtxoHash btc))
      with 91723 bip30a `shouldBe` added
      with 91812 bip30a `shouldBe` added
      with 91842 (blockHash "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec") `shouldBe` added
    it "isBip30Unspendable names the two blocks only" $ do
      isBip30Unspendable 91722 bip30a `shouldBe` True
      isBip30Unspendable 91812 bip30b `shouldBe` True
      isBip30Unspendable 91722 bip30b `shouldBe` False
    prop "undoing a block gives the state before" $
      forAll kinds $ \k -> forAll coins $ \old -> forAll coins $ \new -> forAll arbitraryBlockHash $ \hash ->
        forAll (sublistOf old) $ \spent ->
          forAll (choose (1, maxBound)) $ \h ->
            let start = addAll old (emptyUtxoHashOf k)
                changes = CoinChanges spent new
             in utxoCommitment (disconnectCoins h hash changes (connectCoins h hash changes start))
                  === utxoCommitment start
    prop "connecting a block is removing what it spends and adding what it makes" $
      forAll kinds $ \k -> forAll coins $ \old -> forAll coins $ \new -> forAll arbitraryBlockHash $ \hash ->
        forAll (sublistOf old) $ \spent ->
          let start = addAll old (emptyUtxoHashOf k)
              rest = [c | c <- old, c `notElem` spent]
           in utxoCommitment (connectCoins 1 hash (CoinChanges spent new) start)
                === utxoCommitment (addAll (rest <> new) (emptyUtxoHashOf k))
  describe "the state as bytes" $ do
    it "a byte for the kind, then the state of the node" $ do
      B.length (runPutS (serialize (emptyUtxoHash btc))) `shouldBe` 769
      runPutS (serialize (emptyUtxoHash bch)) `shouldBe` B.cons 1 (B.replicate 33 0)
    it "refuses another kind" $
      (runGetS deserialize (B.cons 2 (B.replicate 33 0)) :: Either String UtxoHash)
        `shouldSatisfy` either (const True) (const False)
    prop "reads back what it writes" $
      forAll kinds $ \k -> forAll coins $ \cs ->
        let h = addAll cs (emptyUtxoHashOf k) in runGetS deserialize (runPutS (serialize h)) === Right h
  where
    genesis = blockHash "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    bip30a = blockHash "00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e"
    bip30b = blockHash "00000000000af0aed4792b1acee3d966af36cf5def14935db8de83d6f9306f2f"

-- | @gettxoutsetinfo muhash 0@ of Bitcoin Core, the hash of the empty set:
-- the SHA-256 digest of 1 in 384 bytes, little-endian, reversed.
emptyMuHashHex :: Text
emptyMuHashHex = "dd5ad2a105c2d29495f577245c357409002329b9f4d6182c0af3dc2f462555c8"
