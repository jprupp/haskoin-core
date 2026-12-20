{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE QuantifiedConstraints #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Laws that every encoding of the data of the store must obey, as specs that
-- take a generator. One line per type in a test table, instead of a block of
-- near-identical code per type and encoding.
--
-- Types whose encoding depends on the network run each case on the main
-- network of each chain ("Chains"): the networks of a chain differ only in
-- their prefixes, and the chains in what the encoding writes (CashAddr and
-- tokens on Bitcoin Cash, SegWit on Bitcoin).
module Haskoin.Store.Laws
  ( NetGen,
    anyNet,
    binaryLaws,
    netBinaryLaws,
    jsonLaws,
    netJsonLaws,
    codecLaws,
    netCodecLaws,
    Codec (..),
    netCodecWith,
  )
where

import Chains
import Data.Aeson (FromJSON, ToJSON, Value)
import Data.Aeson qualified as A
import Data.Aeson.Encoding (encodingToLazyByteString)
import Data.Binary (Binary)
import Data.Binary qualified as Binary
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Lazy qualified as BL
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (Serial (..))
import Data.Proxy (Proxy (..))
import Data.Serialize (Serialize)
import Data.Serialize qualified as Cereal
import Data.Text qualified as T
import Data.Typeable (Typeable, typeRep)
import Haskoin (KnownNetwork, Network (..), btc)
import Haskoin.Util (decodeSerial, encodeSerial)
import Test.Hspec (Spec)
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck
  ( Gen,
    Property,
    arbitrary,
    choose,
    counterexample,
    forAll,
    oneof,
    (.&&.),
    (===),
  )
import Warpy.Json (Json (..), conforms, encodeJson)

-- | Name of the type of a generator, for the description of a test.
name :: forall a. (Typeable a) => Gen a -> String
name _ = show (typeRep (Proxy @a))

-- | The value comes back from its bytes, and the three binary classes
-- ('Serial', cereal and binary) agree on the bytes, as do 'encodeSerial' and
-- 'decodeSerial'.
--
-- The reference is the 'Serial' instance run through cereal with 'runPutS'
-- and 'runGetS'. The cereal instances and the two functions do not run it
-- that way: they write and read on a buffer directly, for speed. So the
-- law also gives cereal bytes that are cut short, changed or followed by
-- others, and wants the result of the reference for them, error included.
binaryLaws :: forall a. (Eq a, Show a, Typeable a, Serial a, Serialize a, Binary a) => Gen a -> Spec
binaryLaws g = prop (name g) (forAll g binaryLaw)

-- | One case of 'binaryLaws'.
binaryLaw :: forall a. (Eq a, Show a, Serial a, Serialize a, Binary a) => a -> Property
binaryLaw x =
  let bytes = runPutS (serialize x)
      reference :: ByteString -> Either String a
      reference = runGetS deserialize
   in reference bytes === Right x
        .&&. Cereal.encode x === bytes
        .&&. BL.toStrict (Binary.encode x) === bytes
        .&&. encodeSerial x === bytes
        .&&. Cereal.decode bytes === Right x
        .&&. Binary.decode (BL.fromStrict bytes) === x
        .&&. decodeSerial bytes === Right x
        .&&. forAll (damaged bytes) (\bad -> Cereal.decode bad === reference bad)

-- | Bytes that are not what was written: cut short, with a byte changed, or
-- with a byte after them.
damaged :: ByteString -> Gen ByteString
damaged bytes =
  oneof
    [ (`B.take` bytes) <$> choose (0, B.length bytes),
      change <$> choose (0, max 0 (B.length bytes - 1)) <*> arbitrary,
      B.snoc bytes <$> arbitrary
    ]
  where
    change i w = B.take i bytes <> B.pack [w | i < B.length bytes] <> B.drop (i + 1) bytes

-- | The value comes back from its JSON, and the fast encoder ('A.toEncoding')
-- writes the same JSON as 'A.toJSON': the two are written by hand and could
-- drift apart.
jsonLaws :: forall a. (Eq a, Show a, Typeable a, ToJSON a, FromJSON a) => Gen a -> Spec
jsonLaws g = prop (name g) (forAll g jsonLaw)

-- | One case of 'jsonLaws'.
jsonLaw :: (Eq a, Show a, ToJSON a, FromJSON a) => a -> Property
jsonLaw x =
  A.fromJSON (A.toJSON x) === A.Success x
    .&&. (A.decode (A.encode x) :: Maybe Value) === Just (A.toJSON x)

-- | A generator of a type of the store that holds the network in its type,
-- for any network.
type NetGen f = forall n. (KnownNetwork n) => Network n -> Gen (f n)

-- | A value of a type without the network, drawn on one of the networks of
-- "Chains" for each case.
anyNet :: (forall n. (KnownNetwork n) => Network n -> Gen a) -> Gen a
anyNet g = oneof (chains g)

-- | Name of a type constructor, for the description of a test.
nameOf :: forall f. (Typeable f) => Proxy f -> String
nameOf = show . typeRep

-- | 'binaryLaws' for a type of a network, each case on a network of each
-- chain.
netBinaryLaws ::
  forall f.
  ( Typeable f,
    forall n. Eq (f n),
    forall n. Show (f n),
    forall n. (KnownNetwork n) => Serial (f n),
    forall n. (KnownNetwork n) => Serialize (f n),
    forall n. (KnownNetwork n) => Binary (f n)
  ) =>
  NetGen f ->
  Spec
netBinaryLaws g = prop (nameOf (Proxy @f)) (eachChain (\net -> forAll (g net) binaryLaw))

-- | 'jsonLaws' for a type of a network, each case on a network of each
-- chain.
netJsonLaws ::
  forall f.
  ( Typeable f,
    forall n. Eq (f n),
    forall n. Show (f n),
    forall n. (KnownNetwork n) => ToJSON (f n),
    forall n. (KnownNetwork n) => FromJSON (f n)
  ) =>
  NetGen f ->
  Spec
netJsonLaws g = prop (nameOf (Proxy @f)) (eachChain (\net -> forAll (g net) jsonLaw))

-- | The law of a JSON codec of warpy (see "Haskoin.Store.Api.Json"): what
-- it writes validates against its schema and decodes back to the value,
-- and its bytes are those of the encoder given, the store's own.
codecLaws :: (Eq a, Show a) => Json a -> (a -> A.Encoding) -> Gen a -> Spec
codecLaws j enc g = prop (T.unpack j.name) (forAll g (codecLaw j enc))

-- | 'codecLaws' for a codec of a network, each case on a network of each
-- chain. The encoder is the store's own: 'A.toEncoding' of the type.
netCodecLaws ::
  forall f.
  ( forall n. Eq (f n),
    forall n. Show (f n),
    forall n. (KnownNetwork n) => ToJSON (f n)
  ) =>
  (forall n. (KnownNetwork n) => Network n -> Json (f n)) ->
  NetGen f ->
  Spec
netCodecLaws j g = netCodecWith (\net -> Codec (j net) A.toEncoding (g net))

-- | A codec, the store's encoder of its type, and a generator: one law of
-- 'codecLaws'.
data Codec = forall a. (Eq a, Show a) => Codec (Json a) (a -> A.Encoding) (Gen a)

-- | 'codecLaws' for the codec of each network that the function gives, each
-- case on a network of each chain: for codecs of types that are not of the
-- form of 'netCodecLaws', such as lists, or encoders of their own.
netCodecWith :: (forall n. (KnownNetwork n) => Network n -> Codec) -> Spec
netCodecWith c = prop (T.unpack (codecName (c btc))) (eachChain (law . c))
  where
    codecName (Codec j _ _) = j.name
    law (Codec j enc g) = forAll g (codecLaw j enc)

-- | One case of 'codecLaws'.
codecLaw :: (Eq a) => Json a -> (a -> A.Encoding) -> a -> Property
codecLaw j enc x =
  counterexample (T.unpack (T.unlines problems)) (null problems)
    .&&. encodeJson j x === encodingToLazyByteString (enc x)
  where
    problems = conforms j x
