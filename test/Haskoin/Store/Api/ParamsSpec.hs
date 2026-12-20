{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The codecs of "Haskoin.Store.Api.Params" hold to the 'Param' instances
-- of "Haskoin.Store.WebCommon", which the store's server and client use:
-- the same text written for every value, the same values read from
-- every text, valid or not, and the same values refused. The store's own
-- readers of numbers and of a hash, which no class holds, have their law
-- stated directly.
module Haskoin.Store.Api.ParamsSpec (spec) where

import Chains
import Control.Monad (forM_)
import Data.Aeson (Value (..))
import Data.ByteString qualified as B
import Data.Maybe (isNothing)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin
import Haskoin.Store.Api.Binfo.Params (hash160Codec, natCodec)
import Haskoin.Store.Api.Common (boundedCodec, xPubDeriveCodec)
import Haskoin.Store.Api.Params
import Haskoin.Store.Data (DeriveType (..))
import Haskoin.Store.WebCommon
import Haskoin.Util.Arbitrary
import Numeric.Natural (Natural)
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck
import Warpy.Codec (Codec (..))
import Warpy.Schema (validate)

spec :: Spec
spec = do
  describe "Parameter codecs agree with the Param instances" $ do
    agree "block" (const (Agree blockHashCodec arbitraryBlockHash))
    agree "blocks" (const (Agree blockHashesCodec (listOf arbitraryBlockHash)))
    agree "txid" (const (Agree txHashCodec arbitraryTxHash))
    agree "txids" (const (Agree txHashesCodec (listOf arbitraryTxHash)))
    agree "address" (\(_ :: Network n) -> Agree (addressCodec @n) arbitraryAddress)
    agree "addresses" (\(_ :: Network n) -> Agree (addressesCodec @n) (listOf arbitraryAddress))
    agree "xpub" (\net -> Agree (xPubCodec net) arbitraryXPubKey)
    agree "derive" (\net -> Agree (deriveCodec net) (elements [minBound .. maxBound]))
    agree "start" (const (Agree startCodec arbitraryStart))
    agree "offset" (const (Agree offsetCodec (OffsetParam <$> arbitraryNatural)))
    agree "limit" (const (Agree limitCodec (LimitParam <$> arbitraryNatural)))
    agree "height" (const (Agree heightCodec (HeightParam <$> arbitraryNatural)))
    agree "heights" (const (Agree heightsCodec (HeightsParam <$> listOf arbitraryNatural)))
    agree "time" (const (Agree timeCodec (TimeParam <$> arbitraryWord64)))
    agree "notx" (const (Agree noTxCodec (NoTx <$> arbitrary)))

  describe "Parameter codecs, by example" $ do
    it "read normal as legacy, and SegWit derivations only where there is SegWit" $ do
      (deriveCodec btc).parse "normal" `shouldBe` Right DeriveNormal
      (deriveCodec btc).render DeriveNormal `shouldBe` "legacy"
      (deriveCodec btc).parse "segwit" `shouldBe` Right DeriveP2WPKH
      isLeft ((deriveCodec bch).parse "segwit") `shouldBe` True
    it "read and write taproot where there is SegWit, and refuse it elsewhere" $ do
      forM_ (filter (.segWit) allNets) $ \sn -> withNetwork sn $ \(_ :: Network n) -> do
        let net = network :: Network n
        (deriveCodec net).parse "taproot" `shouldBe` Right DeriveP2TR
        (deriveCodec net).render DeriveP2TR `shouldBe` "taproot"
        (deriveCodec net).refuse DeriveP2TR `shouldBe` Nothing
      forM_ (filter (not . (.segWit)) allNets) $ \sn -> withNetwork sn $ \(_ :: Network n) ->
        (deriveCodec (network :: Network n)).parse "taproot" `shouldBe` Left "the network has no SegWit addresses"
      (deriveCodec bch).refuse DeriveP2TR `shouldBe` Just "bch has no SegWit addresses"
      (deriveCodec btc).parse "Taproot" `shouldBe` Left "not legacy, normal, compat, segwit or taproot"
    it "read every kind as legacy on the routes of keys of a network without SegWit" $ do
      forM_ (filter (not . (.segWit)) allNets) $ \sn -> withNetwork sn $ \(_ :: Network n) ->
        forM_ ["legacy", "normal", "compat", "segwit", "taproot"] $ \t ->
          (xPubDeriveCodec (network :: Network n)).parse t `shouldBe` Right DeriveNormal
      (xPubDeriveCodec bch).parse "p2tr" `shouldBe` Left "not legacy, normal, compat, segwit or taproot: p2tr"
      (xPubDeriveCodec btc).parse "taproot" `shouldBe` Right DeriveP2TR
    it "refuse an empty list, and a comma in a parameter of one value" $ do
      isLeft (txHashesCodec.parse "") `shouldBe` True
      isLeft (heightCodec.parse "1,2") `shouldBe` True
      heightsCodec.parse "1,2" `shouldBe` Right (HeightsParam [1, 2])
    it "read a height up to 1230768000 and a time after it" $ do
      startCodec.parse "1230768000" `shouldBe` Right (StartParamHeight 1230768000)
      startCodec.parse "1230768001" `shouldBe` Right (StartParamTime 1230768001)
    it "refuse a value that the network cannot write, saying why" $ do
      let segwit = WitnessPubKeyAddress (ripemd160 B.empty) :: Address 'Btc
      (addressCodec @'Btc).refuse segwit `shouldBe` Nothing
      (deriveCodec bch).refuse DeriveP2WPKH `shouldBe` Just "bch has no SegWit addresses"
      startCodec.refuse (StartParamHeight 1230768001) `shouldBe` Just "a height above 1230768000 reads as a time"
    it "refuse an empty list that the server would refuse, and its items' refusals" $ do
      txHashesCodec.refuse [] `shouldBe` Just "an empty list, which the server refuses"
      heightsCodec.refuse (HeightsParam []) `shouldBe` Just "an empty list, which the server refuses"
      (addressesCodec @'Btc).refuse [] `shouldBe` Just "an empty list, which the server refuses"

  -- the store's own readers (its readNat, readBounded and the hash of
  -- hashtoaddress), whose law is stated here
  describe "The store's exact readers" $ do
    prop "read a natural from its decimal digits, and only from them" $
      forAll arbitraryNatural $ \n ->
        natCodec.parse (natCodec.render n) == Right n && natCodec.render n == T.pack (show n)
    prop "read a bounded number exactly when its digits fit the type" $
      forAll arbitraryNatural $ \n ->
        let w32 = boundedCodec "Word32" :: Codec Word32
         in w32.parse (T.pack (show n))
              === if n <= fromIntegral (maxBound :: Word32)
                then Right (fromIntegral n)
                else Left "larger than 4294967295"
    prop "write every bounded number as digits that read back and conform to the schema" $
      \(w :: Word64) ->
        let c = boundedCodec "Word64" :: Codec Word64
         in c.parse (c.render w) === Right w .&&. validate c.schema (String (c.render w)) === []
    it "refuse a sign, hexadecimal, parentheses, white space and nothing" $
      forM_ ["-1", "-0", "+1", "0x1", "(1)", " 1", "1 ", "", "1e3", "1.0", "\x0661"] $ \t -> do
        natCodec.parse t `shouldSatisfy` isLeft
        (boundedCodec "Word32" :: Codec Word32).parse t `shouldSatisfy` isLeft
    it "take leading zeros, and refuse one more than the largest" $ do
      natCodec.parse "007" `shouldBe` Right 7
      (boundedCodec "Word32" :: Codec Word32).parse "4294967295" `shouldBe` Right maxBound
      (boundedCodec "Word32" :: Codec Word32).parse "4294967296" `shouldSatisfy` isLeft
      (boundedCodec "Word64" :: Codec Word64).parse "18446744073709551616" `shouldSatisfy` isLeft
    prop "read a hash of 160 bits from exactly twenty bytes" $
      forAll arbitraryBS $ \bs ->
        isRight (hash160Codec.parse (encodeHex bs)) === (B.length bs == 20)
    prop "write a hash of 160 bits that reads back" $
      forAll (ripemd160 <$> arbitraryBS) $
        \h -> hash160Codec.parse (hash160Codec.render h) === Right h
  where
    isLeft = either (const True) (const False)
    isRight = not . isLeft

-- | Small and large natural numbers, some with more than the 40 digits that
-- the store reads.
arbitraryNatural :: Gen Natural
arbitraryNatural =
  oneof
    [ arbitrarySizedNatural,
      fromIntegral <$> arbitraryWord64,
      fromInteger <$> choose (0, 10 ^ (45 :: Int))
    ]

-- | Numbers of 64 bits, small ones, ones around the limit between heights
-- and times, and any.
arbitraryWord64 :: Gen Word64
arbitraryWord64 =
  oneof [arbitrarySizedNatural, choose (1230767990, 1230768010), arbitrary]

-- | Starts of every kind, also those that cannot be written: a height above
-- 1230768000 and a time at or below it.
arbitraryStart :: Gen StartParam
arbitraryStart =
  oneof
    [ StartParamHash <$> arbitraryHash256,
      StartParamHeight <$> arbitraryNatural,
      StartParamTime <$> arbitraryWord64
    ]

-- | The three laws of a codec against its 'Param' instance, each case on
-- each chain.
agree :: String -> (forall n. (KnownNetwork n) => Network n -> Agree n) -> Spec
agree name ag = describe name $ do
  prop "renders what encodeParam writes, and refuses where it refuses" $
    eachChain $ \net -> case ag net of
      Agree codec gen -> forAll gen (renders net codec)
  prop "parses what parseParam reads from the split text, and refuses the rest" $
    eachChain $ \net -> case ag net of
      Agree codec gen -> forAll (texts net gen) $ \t ->
        either (const Nothing) Just (codec.parse t) === (parseParam net (T.splitOn "," t) `asTypeOf` Just (head' gen))
  prop "reads back what it writes, where the Param instance does" $
    eachChain $ \net -> case ag net of
      Agree codec gen -> forAll gen $ \x ->
        -- through the text that goes on the wire, which loses an empty list
        case encodeParam net x >>= parseParam net . T.splitOn "," . T.intercalate "," of
          Just y | y == x -> codec.parse (codec.render x) === Right x
          _ -> property True
  where
    head' :: Gen a -> a
    head' _ = error "a type witness, never evaluated"

-- | A codec and a generator of the values of its 'Param' instance on the
-- network @n@.
data Agree n = forall a. (Eq a, Show a, Param n a) => Agree (Codec a) (Gen a)

-- | The text that a codec renders, against the pieces that 'encodeParam'
-- writes, joined by commas as the client sends them; and its refusals
-- against the values that 'encodeParam' cannot write. The codec also
-- refuses what 'encodeParam' writes and 'parseParam' refuses, the empty
-- list.
renders :: (Param n a, Show a) => Network n -> Codec a -> a -> Property
renders net c x = case (encodeParam net x, c.refuse x) of
  (Just pieces, Nothing) -> c.render x === T.intercalate "," pieces
  (Nothing, Just _) -> property True
  (Just pieces, Just _)
    | isNothing (parseParam net (T.splitOn "," (T.intercalate "," pieces)) `asTypeOf` Just x) -> property True
  (old, new) -> counterexample (show (x, old, new)) False

-- | Texts to parse: what the client writes for generated values, those
-- texts changed a little, lists of them, and noise made of the characters
-- and words that the parameters use.
texts :: (Param n a) => Network n -> Gen a -> Gen Text
texts net gen = oneof [written, written >>= changed, joined, noise]
  where
    written = gen >>= \x -> maybe noise (return . T.intercalate ",") (encodeParam net x)
    joined = T.intercalate "," <$> listOf1 written
    noise =
      oneof
        [ T.pack <$> listOf (elements "0123456789abcdefABCDEF,+- xX:qpzry13"),
          elements
            [ "",
              ",",
              "true",
              "false",
              "TRUE",
              "legacy",
              "normal",
              "compat",
              "segwit",
              "taproot",
              "1230768000",
              "1230768001",
              "18446744073709551615",
              "18446744073709551616",
              "-1",
              "+1",
              "0x10",
              " 1"
            ]
        ]
    changed t =
      oneof
        [ return (T.toUpper t),
          return ("+" <> t),
          return (t <> " "),
          return (t <> ","),
          return ("," <> t),
          return (T.drop 1 t),
          return (T.dropEnd 1 t),
          (\c -> t <> T.singleton c) <$> elements "0a,Z ",
          (\i c -> T.take i t <> T.singleton c <> T.drop (i + 1) t)
            <$> choose (0, max 0 (T.length t - 1))
            <*> elements "0fF,g "
        ]
