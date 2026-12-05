{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The codecs of "Haskoin.Store.Api.Params" hold to the 'Param' instances
-- of "Haskoin.Store.WebCommon", which the store's server and client use
-- today: the same text written for every value, the same values read from
-- every text, valid or not, and the same values refused.
module Haskoin.Store.Api.ParamsSpec (spec) where

import Control.Exception (ErrorCall, evaluate, try)
import Data.ByteString qualified as B
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word64)
import Haskoin
import Haskoin.Store.Api.Params
import Haskoin.Store.Data (DeriveType (..))
import Haskoin.Store.WebCommon
import Haskoin.Util.Arbitrary
import Numeric.Natural (Natural)
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck
import Warpy.Codec (Codec (..))

spec :: Spec
spec = do
  describe "Parameter codecs agree with the Param instances" $ do
    agree "block" (const blockHashCodec) (const arbitraryBlockHash)
    agree "blocks" (const blockHashesCodec) (const (listOf arbitraryBlockHash))
    agree "txid" (const txHashCodec) (const arbitraryTxHash)
    agree "txids" (const txHashesCodec) (const (listOf arbitraryTxHash))
    agree "address" addressCodec (const anyAddress)
    agree "addresses" addressesCodec (const (listOf anyAddress))
    agree "xpub" xPubCodec (const arbitraryXPubKey)
    agree "derive" deriveCodec (const (elements [DeriveNormal, DeriveP2SH, DeriveP2WPKH]))
    agree "start" (const startCodec) (const arbitraryStart)
    agree "offset" (const offsetCodec) (const (OffsetParam <$> arbitraryNatural))
    agree "limit" (const limitCodec) (const (LimitParam <$> arbitraryNatural))
    agree "height" (const heightCodec) (const (HeightParam <$> arbitraryNatural))
    agree "heights" (const heightsCodec) (const (HeightsParam <$> listOf arbitraryNatural))
    agree "time" (const timeCodec) (const (TimeParam <$> arbitraryWord64))
    agree "nocache" (const noCacheCodec) (const (NoCache <$> arbitrary))
    agree "notx" (const noTxCodec) (const (NoTx <$> arbitrary))

  describe "Parameter codecs, by example" $ do
    it "read normal as legacy, and SegWit derivations only where there is SegWit" $ do
      (deriveCodec btc).parse "normal" `shouldBe` Right DeriveNormal
      (deriveCodec btc).render DeriveNormal `shouldBe` "legacy"
      (deriveCodec btc).parse "segwit" `shouldBe` Right DeriveP2WPKH
      isLeft ((deriveCodec bch).parse "segwit") `shouldBe` True
    it "refuse an empty list, and a comma in a parameter of one value" $ do
      isLeft (txHashesCodec.parse "") `shouldBe` True
      isLeft (heightCodec.parse "1,2") `shouldBe` True
      heightsCodec.parse "1,2" `shouldBe` Right (HeightsParam [1, 2])
    it "read a height up to 1230768000 and a time after it" $ do
      startCodec.parse "1230768000" `shouldBe` Right (StartParamHeight 1230768000)
      startCodec.parse "1230768001" `shouldBe` Right (StartParamTime 1230768001)
    it "stop the program for a value that the network cannot write" $ do
      let segwit = WitnessPubKeyAddress (ripemd160 B.empty)
      (try (evaluate ((addressCodec bch).render segwit)) :: IO (Either ErrorCall Text))
        >>= (`shouldSatisfy` isLeft)
  where
    isLeft = either (const True) (const False)

-- | An address of any network, so that some are of another network than
-- the one they are written for, and some have no text form there.
anyAddress :: Gen Address
anyAddress = elements allNets >>= arbitraryAddress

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

-- | The three laws of a codec against its 'Param' instance, on a random
-- network for each case.
agree :: (Eq a, Show a, Param a) => String -> (Network -> Codec a) -> (Network -> Gen a) -> Spec
agree name codec gen = describe name $ do
  prop "renders what encodeParam writes, and stops the program where it refuses" $
    onNet $ \net -> forAll (gen net) (renders net (codec net))
  prop "parses what parseParam reads from the split text, and refuses the rest" $
    onNet $ \net -> forAll (texts net gen) $ \t ->
      either (const Nothing) Just ((codec net).parse t) === parseParam net (T.splitOn "," t)
  prop "reads back what it writes, where the Param instance does" $
    onNet $ \net -> forAll (gen net) $ \x ->
      -- through the text that goes on the wire, which loses an empty list
      case encodeParam net x >>= parseParam net . T.splitOn "," . T.intercalate "," of
        Just y | y == x -> (codec net).parse ((codec net).render x) === Right x
        _ -> property True
  where
    onNet f = forAllShow (elements allNets) (.name) f

-- | The text that a codec renders, against the pieces that 'encodeParam'
-- writes, joined by commas as the client sends them.
renders :: (Param a, Show a) => Network -> Codec a -> a -> Property
renders net c x = ioProperty $ do
  new <- try (evaluate (c.render x)) :: IO (Either ErrorCall Text)
  return $ case (encodeParam net x, new) of
    (Just pieces, Right t) -> t === T.intercalate "," pieces
    (Nothing, Left _) -> property True
    (old, _) -> counterexample (show (x, old, either (const Nothing) Just new)) False

-- | Texts to parse: what the client writes for generated values, those
-- texts changed a little, lists of them, and noise made of the characters
-- and words that the parameters use.
texts :: (Param a) => Network -> (Network -> Gen a) -> Gen Text
texts net gen = oneof [written, written >>= changed, joined, noise]
  where
    written = gen net >>= \x -> maybe noise (return . T.intercalate ",") (encodeParam net x)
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
