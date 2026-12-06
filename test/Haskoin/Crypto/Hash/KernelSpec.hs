{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The SHA-256 kernel against the digests of FIPS 180-4 and of Bitcoin, and
-- against crypton on messages of every length, with each implementation
-- that this processor runs: the portable one always, the SHA instructions
-- and AVX2 where the processor has them. The digests that the standard does
-- not give come from coreutils' @sha256sum@.
--
-- The functions of "Haskoin.Crypto.Hash" that hash with the kernel are
-- checked here against crypton too, on both sides of 'largeMessage', where
-- the foreign call changes from @unsafe@ to @safe@.
module Haskoin.Crypto.Hash.KernelSpec (spec) where

import Control.Exception (ErrorCall, IOException, evaluate, try)
import Control.Monad (forM_)
import Crypto.Hash (RIPEMD160 (..), SHA256 (..), hashWith)
import Data.Bits (shiftL, shiftR, xor)
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Char8 qualified as C
import Data.ByteString.Short qualified as Short
import Data.List (sort)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Word (Word64, Word8)
import Haskoin.Crypto.Hash
  ( addressHash,
    doubleSHA256,
    doubleSHA256Pair,
    doubleSHA256Pairs,
  )
import Haskoin.Crypto.Hash qualified as Hash
import Haskoin.Crypto.Hash.Kernel
import Haskoin.Util (decodeHex, encodeHex)
import Haskoin.Util.Arbitrary (arbitraryBS, arbitraryHash256)
import Test.Hspec
import Test.Hspec.QuickCheck (modifyMaxSize, prop)
import Test.QuickCheck

spec :: Spec
spec = do
  describe "implementations" $ do
    it "end with the portable implementation, which runs everywhere" $
      map show implementations `shouldEndWith` ["Portable"]
    it "hold the SHA instructions exactly when the processor lists sha_ni" $
      withCpuFlags $ \flags ->
        ("ShaNi" `elem` map show implementations) `shouldBe` ("sha_ni" `elem` flags)
    it "hold AVX2 exactly when the processor lists avx2" $
      withCpuFlags $ \flags ->
        ("Avx2" `elem` map show implementations) `shouldBe` ("avx2" `elem` flags)
    it "give one message the SHA instructions where the processor has them, else plain C" $
      show bestImplementation `shouldBe` expectedBest False
    it "give many messages the first of them" $
      show bestBatchImplementation `shouldBe` expectedBest True

  describe "the fastest implementation" $ do
    it "hashes \"abc\"" $
      encodeHex (sha256 "abc") `shouldBe` abcDigest
    it "hashes the genesis block header to the genesis block hash" $
      encodeHex (doubleSha256 genesisHeader) `shouldBe` genesisDigest
    it "hashes \"a\" and \"bc\" as \"abc\"" $
      encodeHex (sha256Pieces ["a", "bc"]) `shouldBe` abcDigest
    it "hashes the genesis block header in three pieces to the genesis block hash" $
      encodeHex (doubleSha256Pieces (inThreePieces genesisHeader)) `shouldBe` genesisDigest
    prop "agrees with crypton on any message" $
      forAll arbitraryBS $ \message ->
        sha256 message === crypton message
          .&&. doubleSha256 message === crypton (crypton message)
    it "agrees with crypton on both sides of largeMessage, in one piece and in two" $
      forM_ [largeMessage - 1, largeMessage, largeMessage + 65] $ \size -> do
        let message = pseudoRandom size
        sha256 message `shouldBe` crypton message
        doubleSha256 message `shouldBe` crypton (crypton message)
        sha256Pieces [B.take 3 message, B.drop 3 message] `shouldBe` crypton message
    prop "hashes many messages as each alone" $
      forAll (listOf arbitraryBS) $ \messages ->
        doubleSha256Many messages === map (crypton . crypton) messages
    prop "hashes the pairs of a level as each alone" $
      forAll (listOf (vectorOf 64 arbitrary)) $ \pairs ->
        doubleSha256Pairs (B.concat (map B.pack pairs))
          === B.concat (map (crypton . crypton . B.pack) pairs)

  forM_ implementations $ \impl -> describe (show impl) $ do
    describe "sha256With" $ do
      it "hashes the empty message" $
        encodeHex (sha256With impl "") `shouldBe` emptyDigest
      it "hashes \"abc\"" $
        encodeHex (sha256With impl "abc") `shouldBe` abcDigest
      it "hashes the 448-bit message of the standard" $
        encodeHex (sha256With impl "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
          `shouldBe` "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
      it "hashes the 896-bit message of the standard" $
        encodeHex (sha256With impl longVector)
          `shouldBe` "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
      it "hashes a million times \"a\"" $
        encodeHex (sha256With impl (C.replicate 1000000 'a')) `shouldBe` millionDigest
      forM_ paddingCases $ \(size, why, digest) ->
        it ("hashes " <> show size <> " times \"a\", " <> why) $
          encodeHex (sha256With impl (C.replicate size 'a')) `shouldBe` digest
      it "agrees with crypton on every length from 0 to 300 bytes" $
        forM_ [0 .. 300] $ \size -> do
          let message = pseudoRandom size
          (size, sha256With impl message) `shouldBe` (size, crypton message)
      modifyMaxSize (const 1000) $
        prop "agrees with crypton on any message" $
          forAll arbitraryBS $ \message ->
            sha256With impl message === crypton message

    describe "doubleSha256With" $ do
      it "hashes the empty message twice" $
        encodeHex (doubleSha256With impl "")
          `shouldBe` "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456"
      it "hashes \"abc\" twice" $
        encodeHex (doubleSha256With impl "abc")
          `shouldBe` "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358"
      it "hashes the genesis block header to the genesis block hash" $
        encodeHex (doubleSha256With impl genesisHeader) `shouldBe` genesisDigest
      it "agrees with crypton on every length from 0 to 300 bytes" $
        forM_ [0 .. 300] $ \size -> do
          let message = pseudoRandom size
          (size, doubleSha256With impl message) `shouldBe` (size, crypton (crypton message))

    describe "sha256PiecesWith" $ do
      it "hashes no piece as the empty message" $
        encodeHex (sha256PiecesWith impl []) `shouldBe` emptyDigest
      it "hashes \"a\" and \"bc\" as \"abc\"" $
        encodeHex (sha256PiecesWith impl ["a", "bc"]) `shouldBe` abcDigest
      it "hashes pieces that cross a block, with an empty one, as their concatenation" $
        -- 1 + 62 + 0 + 2 + 55 = 120 times "a": the third piece ends the
        -- first block at byte 64, one byte into it
        encodeHex (sha256PiecesWith impl (map (`C.replicate` 'a') [1, 62, 0, 2, 55]))
          `shouldBe` "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c"
      it "hashes a thousand pieces of a thousand times \"a\" as a million times \"a\"" $
        encodeHex (sha256PiecesWith impl (replicate 1000 (C.replicate 1000 'a')))
          `shouldBe` millionDigest
      it "hashes a piece of largeMessage bytes between short ones as their concatenation" $ do
        let parts = [pseudoRandom 5, pseudoRandom largeMessage, pseudoRandom 70]
        sha256PiecesWith impl parts `shouldBe` crypton (B.concat parts)
      prop "agrees with crypton on a message cut anywhere" $
        forAll arbitraryBS $ \message ->
          forAll (cuts (B.length message)) $ \at ->
            sha256PiecesWith impl (pieces at message) === crypton message

    describe "doubleSha256PiecesWith" $ do
      it "hashes the genesis block header in three pieces to the genesis block hash" $
        encodeHex (doubleSha256PiecesWith impl (inThreePieces genesisHeader)) `shouldBe` genesisDigest
      prop "agrees with crypton on a message cut anywhere" $
        forAll arbitraryBS $ \message ->
          forAll (cuts (B.length message)) $ \at ->
            doubleSha256PiecesWith impl (pieces at message) === crypton (crypton message)

    describe "doubleSha256ManyWith" $ do
      it "hashes no message to no digest" $
        doubleSha256ManyWith impl [] `shouldBe` []
      it "hashes every count from 1 to 20 of messages of every size around a block" $
        forM_ [1 .. 20] $ \count -> do
          let messages = [pseudoRandom ((count * 37 + i * 29) `mod` 200) | i <- [1 .. count]]
          (count, doubleSha256ManyWith impl messages)
            `shouldBe` (count, map (crypton . crypton) messages)
      it "hashes a batch of largeMessage bytes in all as each alone" $ do
        let messages = replicate 3 (pseudoRandom (largeMessage `div` 2))
        doubleSha256ManyWith impl messages `shouldBe` map (crypton . crypton) messages
      prop "hashes many messages as each alone" $
        forAll (listOf arbitraryBS) $ \messages ->
          doubleSha256ManyWith impl messages === map (crypton . crypton) messages

    describe "doubleSha256PairsWith" $ do
      it "hashes no pair to nothing" $
        doubleSha256PairsWith impl "" `shouldBe` ""
      it "hashes every count from 1 to 20 of pairs as each alone" $
        forM_ [1 .. 20] $ \count -> do
          let level = pseudoRandom (64 * count)
          (count, doubleSha256PairsWith impl level) `shouldBe` (count, eachPair level)
      it "hashes a level of largeMessage bytes as each pair alone" $ do
        let level = pseudoRandom (largeMessage + 64)
        doubleSha256PairsWith impl level `shouldBe` eachPair level
      it "fails loudly on a level that is not a whole number of pairs" $
        (evaluate (doubleSha256PairsWith impl (pseudoRandom 65)) >> return ())
          `shouldThrow` (\e -> const True (e :: ErrorCall))

  describe "Haskoin.Crypto.Hash on the kernel" $ do
    prop "sha256 agrees with crypton" $
      forAll arbitraryBS $ \message ->
        Short.fromShort (Hash.sha256 message).get === crypton message
    prop "doubleSHA256 agrees with crypton" $
      forAll arbitraryBS $ \message ->
        Short.fromShort (doubleSHA256 message).get === crypton (crypton message)
    prop "addressHash is the RIPEMD-160 of crypton of the SHA-256" $
      forAll arbitraryBS $ \message ->
        Short.fromShort (addressHash message).get
          === BA.convert (hashWith RIPEMD160 (crypton message))
    prop "doubleSHA256Pair is the double hash of the two hashes end to end" $
      forAll arbitraryHash256 $ \a ->
        forAll arbitraryHash256 $ \b ->
          Short.fromShort (doubleSHA256Pair a b).get
            === crypton (crypton (Short.fromShort a.get <> Short.fromShort b.get))
    prop "doubleSHA256Pairs is doubleSHA256Pair of each pair" $
      forAll (listOf ((,) <$> arbitraryHash256 <*> arbitraryHash256)) $ \pairs ->
        doubleSHA256Pairs pairs === map (uncurry doubleSHA256Pair) pairs
    it "sha256 and doubleSHA256 agree with crypton on both sides of largeMessage" $
      forM_ [largeMessage - 1, largeMessage, largeMessage + 1] $ \size -> do
        let message = pseudoRandom size
        Short.fromShort (Hash.sha256 message).get `shouldBe` crypton message
        Short.fromShort (doubleSHA256 message).get `shouldBe` crypton (crypton message)

-- | The SHA-256 of crypton, as bytes.
crypton :: ByteString -> ByteString
crypton = BA.convert . hashWith SHA256

-- | The double SHA-256 of each 64 bytes of a level, end to end.
eachPair :: ByteString -> ByteString
eachPair level
  | B.null level = B.empty
  | otherwise = crypton (crypton (B.take 64 level)) <> eachPair (B.drop 64 level)

-- | Bytes that look random and are the same in every run, from a xorshift
-- generator: every byte value appears, so a mistake in a byte order shows.
pseudoRandom :: Int -> ByteString
pseudoRandom size = fst (B.unfoldrN size (Just . next) (0x9e3779b97f4a7c15 + fromIntegral size))
  where
    next :: Word64 -> (Word8, Word64)
    next x0 =
      let x1 = x0 `xor` (x0 `shiftL` 13)
          x2 = x1 `xor` (x1 `shiftR` 7)
          x3 = x2 `xor` (x2 `shiftL` 17)
       in (fromIntegral (x3 `shiftR` 32), x3)

-- | Sorted places to cut a message of that many bytes, the same place more
-- than once for an empty piece.
cuts :: Int -> Gen [Int]
cuts size = do
  count <- choose (0, 5)
  sort <$> vectorOf count (choose (0, size))

-- | A message cut at the sorted places.
pieces :: [Int] -> ByteString -> [ByteString]
pieces at message = zipWith slice (0 : at) (at <> [B.length message])
  where
    slice from to = B.take (to - from) (B.drop from message)

-- | The flags of the processor that Linux lists, or pending elsewhere.
withCpuFlags :: ([String] -> Expectation) -> Expectation
withCpuFlags check = do
  cpuinfo <- try (readFile "/proc/cpuinfo") :: IO (Either IOException String)
  case cpuinfo of
    Right text -> check (concatMap (drop 1 . words) [l | l <- lines text, take 5 l == "flags"])
    Left _ -> pendingWith "no /proc/cpuinfo to read the flags of the processor from"

-- | The name of the implementation that the kernel should choose for one
-- message, or for many, from the implementations that this processor runs.
-- What a processor without the SHA instructions runs is tested by the specs
-- of each implementation, which name it.
expectedBest :: Bool -> String
expectedBest many
  | runs "ShaNi" = "ShaNi"
  | many && runs "Avx2" = "Avx2"
  | otherwise = "Portable"
  where
    runs name = name `elem` map show implementations

-- | The lengths around the edges of the padding, which takes the byte 0x80
-- and 8 bytes of length after the message, with the SHA-256 of that many
-- times "a", from @sha256sum@.
paddingCases :: [(Int, String, Text)]
paddingCases =
  [ ( 55,
      "the longest message that one block pads",
      "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
    ),
    ( 56,
      "the shortest that needs a second block",
      "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
    ),
    ( 63,
      "one byte short of a block",
      "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"
    ),
    ( 64,
      "one whole block",
      "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
    ),
    ( 65,
      "one byte over a block",
      "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"
    ),
    ( 119,
      "the longest that two blocks pad",
      "31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb"
    ),
    ( 120,
      "the shortest that needs a third block",
      "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c"
    )
  ]

emptyDigest, abcDigest, millionDigest, genesisDigest :: Text
emptyDigest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
abcDigest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
millionDigest = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
-- the hash of the genesis block, in the order of the hash: it is shown as
-- 000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f
genesisDigest = "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000"

-- | The message of 896 bits of FIPS 180-4's examples (and of NIST's
-- SHAVS), which takes two blocks and a third for its padding.
longVector :: ByteString
longVector =
  "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn\
  \hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"

-- | The header of the genesis block of Bitcoin.
genesisHeader :: ByteString
genesisHeader =
  hex $
    "01000000"
      <> "0000000000000000000000000000000000000000000000000000000000000000"
      <> "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
      <> "29ab5f49ffff001d1dac2b7c"

-- | Bytes from their hex, written by hand here.
hex :: Text -> ByteString
hex = fromMaybe (error "KernelSpec: bad hex") . decodeHex

-- | A header in three pieces, as the id of a SegWit transaction is
-- hashed: the 4 first bytes, the 72 in the middle and the 4 last.
inThreePieces :: ByteString -> [ByteString]
inThreePieces bytes = [B.take 4 bytes, B.take 72 (B.drop 4 bytes), B.drop 76 bytes]
