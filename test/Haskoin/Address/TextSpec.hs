{-# LANGUAGE DataKinds #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}

-- | The text of addresses against golden vectors: data/address_text.txt holds
-- the text that the encoders of haskoin-core 4.0.0 wrote, before they were
-- replaced by writers into a buffer. Every encoder must still write the same
-- characters. Each line is one of:
--
-- > address NET HEX TEXT     addrToText of the address of serialized bytes HEX
-- > base58 NET HEX TEXT      addrToBase58 of that address
-- > b58 - HEX TEXT           encodeBase58 of the bytes HEX
-- > b58check - HEX TEXT      encodeBase58Check of the bytes HEX
--
-- The addresses are of every kind on every network: random hashes, hashes
-- with zero bytes in front, all zeros and all ones; witness versions 1 to 16
-- and CashAddr versions 0 to 15 at each length.
module Haskoin.Address.TextSpec (spec) where

import Chains (onEachChain)
import Control.Monad (forM_)
import Data.Bytewise.Json (encode)
import Data.ByteString (ByteString)
import Data.ByteString.Builder (Builder, toLazyByteString)
import Data.ByteString.Lazy qualified as L
import Data.Bytewise (get, runGet)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding (encodeUtf8)
import Data.Text.IO qualified as T
import Haskoin.Address
import Haskoin.Network.Constants
import Haskoin.Network.Data
import Haskoin.Util (decodeHex)
import Haskoin.Util.Arbitrary
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck (forAll)

spec :: Spec
spec = describe "Address text" $ do
  vectors <- runIO (map (T.splitOn " ") . T.lines <$> T.readFile "data/address_text.txt")
  it "has the golden vectors of every kind" $
    length vectors `shouldBe` 3636
  it "writes the text of the golden vectors in every form" $
    forM_ vectors $ \case
      ["address", name, hex, text] -> onNet name $ \(_ :: Network n) -> do
        a <- address @n hex
        allForms a `shouldBe` forms text
        textToAddr text `shouldBe` Just a
      ["base58", name, hex, text] -> onNet name $ \(_ :: Network n) -> do
        a <- address @n hex
        addrToBase58 a `shouldBe` Just text
        base58ToAddr text `shouldBe` Just a
      ["b58", "-", hex, text] -> do
        let bytes = bytesOf hex
        encodeBase58 bytes `shouldBe` text
        decodeBase58 text `shouldBe` Just bytes
      ["b58check", "-", hex, text] -> do
        let bytes = bytesOf hex
        encodeBase58Check bytes `shouldBe` text
        decodeBase58Check text `shouldBe` Just bytes
      other -> expectationFailure ("bad line: " <> show other)
  prop "writes the same characters in every form" $
    onEachChain $ \(_ :: Network n) -> forAll (arbitraryAddress @n) $ \a ->
      allForms a `shouldBe` forms (addrToText a)
  where
    onNet :: Text -> (forall n. (KnownNetwork n) => Network n -> Expectation) -> Expectation
    onNet name f = case netByName (T.unpack name) of
      Just sn -> withNetwork sn f
      Nothing -> expectationFailure ("unknown network " <> T.unpack name)
    address :: forall n. (KnownNetwork n) => Text -> IO (Address n)
    address hex = either fail pure (runGet get (bytesOf hex))
    bytesOf hex = maybe (error ("bad hex " <> T.unpack hex)) id (decodeHex hex)

-- | The text, its UTF-8 bytes, the same from the 'Builder', and the quoted
-- JSON string from 'addrJson', 'addrJsonBytes' and the 'Data.Bytewise.Json.ToJSON'
-- instance.
allForms :: (KnownNetwork n) => Address n -> (Text, ByteString, ByteString, ByteString, ByteString, ByteString)
allForms a =
  ( addrToText a,
    addrToUtf8 a,
    built (addrBuilder a),
    addrJsonBytes a,
    built (addrJson a),
    L.toStrict (encode a)
  )
  where
    built :: Builder -> ByteString
    built = L.toStrict . toLazyByteString

-- | What 'allForms' must give for a text.
forms :: Text -> (Text, ByteString, ByteString, ByteString, ByteString, ByteString)
forms text = (text, bytes, bytes, json, json, json)
  where
    bytes = encodeUtf8 text
    json = "\"" <> bytes <> "\""
