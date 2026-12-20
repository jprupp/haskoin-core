{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# OPTIONS_GHC -Wno-orphans #-}

module Haskoin.Store.WebCommonSpec (spec) where

import Chains
import Data.ByteString qualified as B
import Data.Proxy (Proxy (..))
import Data.String.Conversions (cs)
import Data.Text (Text)
import Data.Word (Word64)
import Haskoin
import Haskoin.Store.Data (DeriveType (..))
import Haskoin.Store.Gen (arbitraryDeriveType)
import Haskoin.Store.WebCommon
import Haskoin.Util.Arbitrary
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck

spec :: Spec
spec = do
  -- each case on a random network: they differ in their address prefixes
  describe "Parameters" $ do
    roundTrip (\(_ :: Network n) -> RoundTrip (arbitraryAddress @n))
    roundTrip (\(_ :: Network n) -> RoundTrip (listOf (arbitraryAddress @n)))
    roundTrip (const (RoundTrip (arbitrary :: Gen StartParam)))
    roundTrip (const (RoundTrip (arbitrarySizedNatural :: Gen OffsetParam)))
    roundTrip (const (RoundTrip (arbitrarySizedNatural :: Gen LimitParam)))
    roundTrip (const (RoundTrip (arbitrarySizedNatural :: Gen HeightParam)))
    roundTrip (const (RoundTrip (arbitrary :: Gen HeightsParam)))
    roundTrip (const (RoundTrip (arbitrarySizedNatural :: Gen TimeParam)))
    roundTrip (const (RoundTrip arbitraryXPubKey))
    roundTrip (RoundTrip . arbitraryDeriveType)
    roundTrip (const (RoundTrip (NoTx <$> arbitrary)))
    roundTrip (const (RoundTrip (listOf arbitraryBlockHash)))
    roundTrip (const (RoundTrip (listOf arbitraryTxHash)))

  describe "Start of a page" $ do
    it "is a transaction hash, a height up to 1230768000, or a later time" $ do
      parse ["1230768000"] `shouldBe` Just (StartParamHeight 1230768000)
      parse ["1230768001"] `shouldBe` Just (StartParamTime 1230768001)
      parse [txHashToHex z] `shouldBe` Just (StartParamHash z.get)
    it "refuses anything else" $
      parse ["yesterday"] `shouldBe` Nothing
    it "is written as a height up to 1230768000, and as a time only after it" $ do
      -- a time of 1230768000 would read back as a height
      encodeParam btc (StartParamHeight 1230768000) `shouldBe` Just ["1230768000"]
      encodeParam btc (StartParamHeight 1230768001) `shouldBe` Nothing
      encodeParam btc (StartParamTime 1230768000) `shouldBe` Nothing
      encodeParam btc (StartParamTime 1230768001) `shouldBe` Just ["1230768001"]

  describe "Derivation" $
    it "is only normal on networks without SegWit" $ do
      encodeParam bch DeriveP2WPKH `shouldBe` Nothing
      encodeParam btc DeriveP2WPKH `shouldBe` Just ["segwit"]
      encodeParam bch DeriveP2TR `shouldBe` Nothing
      encodeParam btc DeriveP2TR `shouldBe` Just ["taproot"]
      parseParam btc ["taproot"] `shouldBe` Just DeriveP2TR
      parseParam bch ["taproot"] `shouldBe` (Nothing :: Maybe DeriveType)
  where
    z = TxHash (sha256 B.empty)
    parse = parseParam btc :: [Text] -> Maybe StartParam

-- | A generator of a parameter of a network.
data RoundTrip n = forall a. (Eq a, Show a, Param n a) => RoundTrip (Gen a)

-- | A parameter comes back from its encoding in a URL, on each chain.
roundTrip :: (forall n. (KnownNetwork n) => Network n -> RoundTrip n) -> Spec
roundTrip g =
  prop (named (g btc)) $ eachChain $ \net -> case g net of
    RoundTrip gen ->
      forAll gen $ \p ->
        (encodeParam net p >>= parseParam net) `shouldBe` Just p
  where
    named :: RoundTrip 'Btc -> String
    named (RoundTrip (_ :: Gen a)) = cs (proxyLabel btc (Proxy :: Proxy a))

instance Arbitrary StartParam where
  arbitrary =
    oneof
      [ StartParamHash <$> arbitraryHash256,
        StartParamHeight . fromIntegral <$> (choose (0, 1230768000) :: Gen Word64),
        StartParamTime <$> choose (1230768001, maxBound)
      ]

instance Arbitrary HeightsParam where
  arbitrary = HeightsParam <$> listOf arbitrarySizedNatural
