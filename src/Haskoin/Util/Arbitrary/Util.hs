{-# LANGUAGE ExistentialQuantification #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Util.Arbitrary.Util
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Generators of the basic values that the other generators build on, and
-- the identity tests that every spec runs on its types: a value must read
-- back from what each of its encodings writes. 'testIdentity' takes the
-- generators boxed by encoding, so that a spec states once which encodings a
-- type has, and the compiler checks that the type has them. These are in the
-- library and not in the test suite so that the packages built on it test
-- their own types the same way.
module Haskoin.Util.Arbitrary.Util
  ( arbitraryBS,
    arbitraryBS1,
    arbitraryBSn,
    arbitraryBSS,
    arbitraryMaybe,
    arbitraryNetwork,
    ReadBox (..),
    JsonBox (..),
    MarshalJsonBox (..),
    SerialBox (..),
    MarshalBox (..),
    IdentityTests (..),
    testIdentity,
    testSerial,
    testInstancesAgree,
    testRead,
    testJson,
    customCerealID,
    readTestFile,
    readTestFileParser,
  )
where

import Control.Monad (forM_, unless)
import qualified Data.Aeson as A
import qualified Data.Aeson.Encoding as A
import qualified Data.Aeson.Types as A
import qualified Data.Binary as Binary
import Data.ByteString (ByteString, pack)
import Data.ByteString.Lazy (fromStrict, toStrict)
import qualified Data.ByteString.Short as BSS
import Data.Bytes.Get
import Data.Bytes.Put
import Data.Bytes.Serial
import Data.Default
import qualified Data.Map.Strict as Map
import Data.Proxy
import qualified Data.Serialize as Cereal
import qualified Data.Typeable as T
import Haskoin.Network.Constants
import Haskoin.Util
import Test.Hspec (Spec, describe, shouldBe, shouldSatisfy)
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck

-- | Arbitrary strict 'ByteString'.
arbitraryBS :: Gen ByteString
arbitraryBS = pack <$> arbitrary

-- | Arbitrary non-empty strict 'ByteString'
arbitraryBS1 :: Gen ByteString
arbitraryBS1 = pack <$> listOf1 arbitrary

-- | Arbitrary strict 'ByteString' of a given length
arbitraryBSn :: Int -> Gen ByteString
arbitraryBSn n = pack <$> vectorOf n arbitrary

-- | Arbitrary t'Data.ByteString.Short.ShortByteString'.
arbitraryBSS :: Gen BSS.ShortByteString
arbitraryBSS = BSS.pack <$> arbitrary

-- | Generate a Maybe from a Gen a
arbitraryMaybe :: Gen a -> Gen (Maybe a)
arbitraryMaybe g =
  frequency
    [ (1, return Nothing),
      (5, Just <$> g)
    ]

-- | Arbitrary network, chosen at run time: open it with 'withNetwork'.
arbitraryNetwork :: Gen SomeNetwork
arbitraryNetwork = elements allNets

-- Helpers for creating Serial and JSON Identity tests

-- | A generator of a type with 'Read' and 'Show', for 'testRead': the type
-- must read back what it shows. A box hides the type, so that a spec lists
-- generators of many types in one t'IdentityTests'.
data ReadBox
  = forall a.
    (Read a, Show a, Eq a, T.Typeable a) =>
    ReadBox (Gen a)

-- | A generator of a type with t'Data.Aeson.ToJSON' and t'Data.Aeson.FromJSON',
-- for 'testJson': the type must read back its value and its encoding.
data JsonBox
  = forall a.
    (Show a, Eq a, T.Typeable a, A.ToJSON a, A.FromJSON a) =>
    JsonBox (Gen a)

-- | A generator of a network, or another parameter, and a value of a type
-- with 'MarshalJSON', for @testMarshalJson@. It draws the two together
-- because a value may have a JSON form on some networks only.
data MarshalJsonBox
  = forall s a.
    (Show a, Show s, Eq a, T.Typeable a, MarshalJSON s a) =>
    MarshalJsonBox (Gen (s, a))

-- | A generator of a type with a binary form, for 'testSerial' and
-- 'testInstancesAgree'. The box asks for the three classes under which a
-- type of this library has that form: 'Serial', and the instances of cereal
-- and of binary, which programs call as often. So the compiler makes every
-- boxed type take the test that the three agree, and a spec cannot leave it
-- out. For a type that has 'Serial' alone, call 'testSerial' on its
-- generator.
data SerialBox
  = forall a.
    (Show a, Eq a, T.Typeable a, Serial a, Cereal.Serialize a, Binary.Binary a) =>
    SerialBox (Gen a)

-- | A generator of a parameter and a value of a type with 'Marshal', for
-- @testMarshal@, drawn together as for t'MarshalJsonBox'.
data MarshalBox
  = forall s a.
    (Show a, Show s, Eq a, T.Typeable a, Marshal s a) =>
    MarshalBox (Gen (s, a))

-- | The identity tests of the types of a spec, one list of boxes for each
-- encoding, for 'testIdentity'. Start from 'def', which has no test, and
-- fill the lists the types need, so that a new encoding of a type is one
-- box more and not a new test to write.
data IdentityTests = IdentityTests
  { readTests :: [ReadBox],
    jsonTests :: [JsonBox],
    marshalJsonTests :: [MarshalJsonBox],
    serialTests :: [SerialBox],
    marshalTests :: [MarshalBox]
  }

instance Default IdentityTests where
  def =
    IdentityTests
      { readTests = [],
        jsonTests = [],
        marshalJsonTests = [],
        serialTests = [],
        marshalTests = []
      }

-- | Make the identity tests of the types of a spec: one group of examples
-- for each list of boxes, in the order of the fields. A t'SerialBox' gets
-- the example of 'testSerial' and the two of 'testInstancesAgree'.
testIdentity :: IdentityTests -> Spec
testIdentity t = do
  describe "Read/Show Encoding" $
    forM_ t.readTests $
      \(ReadBox g) -> testRead g
  describe "Data.Aeson Encoding" $
    forM_ t.jsonTests $
      \(JsonBox g) -> testJson g
  describe "MarshalJSON Encoding" $
    forM_ t.marshalJsonTests $
      \(MarshalJsonBox g) -> testMarshalJson g
  describe "Binary Encoding" $
    forM_ t.serialTests $
      \(SerialBox g) -> testSerial g >> testInstancesAgree g
  describe "Marshal Encoding" $
    forM_ t.marshalTests $
      \(MarshalBox g) -> testMarshal g

-- | Generate Read\/Show identity tests
testRead ::
  (Eq a, Read a, Show a, T.Typeable a) => Gen a -> Spec
testRead gen =
  prop ("read/show identity for " <> name) $
    forAll gen $
      \x -> (read . show) x `shouldBe` x
  where
    name = show $ T.typeRep $ proxy gen
    proxy :: Gen a -> Proxy a
    proxy = const Proxy

-- | Generate binary identity tests: a value that 'serialize' writes must
-- come back from 'deserialize' as itself, with the strict and the lazy
-- runners of both. The bytes must hold the value and nothing else, the rule
-- of 'decodeSerial': a codec that writes a byte that it does not read
-- fails, since that byte would shift every value after it in a stream.
testSerial ::
  (Eq a, Show a, T.Typeable a, Serial a) => Gen a -> Spec
testSerial gen =
  prop ("Binary encoding/decoding identity for " <> name) $
    forAll gen $ \x -> do
      (runGetL deserializeAll . runPutL . serialize) x `shouldBe` x
      (runGetL deserializeAll . fromStrict . runPutS . serialize) x `shouldBe` x
      (runGetS deserializeAll . runPutS . serialize) x `shouldBe` Right x
      (runGetS deserializeAll . toStrict . runPutL . serialize) x `shouldBe` Right x
  where
    name = show $ T.typeRep $ proxy gen
    proxy :: Gen a -> Proxy a
    proxy = const Proxy

-- | Generate the tests that the cereal and the binary instance of a type
-- are its 'Serial' instance under another name: each writes the bytes of
-- 'serialize', and reads those bytes back as the value, with nothing left.
-- 'testSerial' runs 'serialize' and 'deserialize' alone, and a program that
-- stores a value with @Data.Serialize.encode@ or reads a message with
-- @Data.Binary.decode@ runs neither: it runs an instance that no identity
-- test reached. The rule is on the bytes and not on a round trip, since an
-- instance that writes and reads another form of its own is an identity
-- too.
testInstancesAgree ::
  (Eq a, Show a, T.Typeable a, Serial a, Cereal.Serialize a, Binary.Binary a) =>
  Gen a ->
  Spec
testInstancesAgree gen = do
  prop ("Data.Serialize agrees with Serial for " <> name) $
    forAll gen $ \x -> do
      let bytes = runPutS (serialize x)
      Cereal.encode x `shouldBe` bytes
      Cereal.runGetState Cereal.get bytes 0 `shouldBe` Right (x, mempty)
  prop ("Data.Binary agrees with Serial for " <> name) $
    forAll gen $ \x -> do
      let bytes = runPutL (serialize x)
      Binary.encode x `shouldBe` bytes
      valueAndRest (Binary.decodeOrFail bytes) `shouldBe` Right (x, mempty)
  where
    name = show $ T.typeRep $ proxy gen
    proxy :: Gen a -> Proxy a
    proxy = const Proxy
    valueAndRest = fmap (\(rest, _, value) -> (value, rest))

-- | Read a value and require that the input ends there. It is the reader of
-- 'decodeSerial' for any monad, so that 'testSerial' can run it with the
-- strict and the lazy runner.
deserializeAll :: (MonadGet m, Serial a) => m a
deserializeAll = do
  value <- deserialize
  done <- isEmpty
  unless done $ fail "testSerial: bytes left over after the value"
  return value

-- | Generate Marshal identity tests
testMarshal ::
  (Eq a, Show a, Show s, T.Typeable a, Marshal s a) =>
  Gen (s, a) ->
  Spec
testMarshal gen = do
  prop ("Marshal marshalPut/marshalGet identity for " <> name) $
    forAll gen $ \(s, a) -> do
      (unmarshal s . marshal s) a `shouldBe` Right a
      (unmarshalLazy s . marshalLazy s) a `shouldBe` Right a
  where
    name = show $ T.typeRep $ proxy gen
    proxy :: Gen (s, a) -> Proxy a
    proxy = const Proxy

-- | Generate Data.Aeson identity tests: a value comes back from what
-- @toJSON@ makes and from what @toEncoding@ writes, and the two hold
-- the same JSON value, as the documentation of aeson asks of an instance.
-- The two identities do not show the third rule: a parser passes over a
-- member that it does not know, so an encoder that writes one more than the
-- other comes back as the value too. A program then gives two JSON forms of
-- one value, by the function that it happens to call.
testJson ::
  (Eq a, Show a, T.Typeable a, A.ToJSON a, A.FromJSON a) => Gen a -> Spec
testJson gen = do
  prop ("Data.Aeson toJSON/fromJSON identity for " <> name) $
    forAll gen (`shouldSatisfy` jsonID)
  prop ("Data.Aeson toEncoding/fromJSON identity for " <> name) $
    forAll gen (`shouldSatisfy` encodingID)
  prop ("Data.Aeson toEncoding agrees with toJSON for " <> name) $
    forAll gen $
      \x -> written (A.toEncoding x) `shouldBe` Just (A.toJSON x)
  where
    name = show $ T.typeRep $ proxy gen
    proxy :: Gen a -> Proxy a
    proxy = const Proxy
    jsonID x = (A.fromJSON . A.toJSON) (toMap x) == A.Success (toMap x)
    encodingID x =
      (A.decode . A.encodingToLazyByteString . A.toEncoding) (toMap x)
        == Just (toMap x)

-- | The JSON value that an encoding writes
written :: A.Encoding -> Maybe A.Value
written = A.decode . A.encodingToLazyByteString

-- | Generate MarshalJSON identity tests, with the three rules of 'testJson'
-- for 'marshalValue' and 'marshalEncoding'
testMarshalJson ::
  (Eq a, Show a, Show s, T.Typeable a, MarshalJSON s a) =>
  Gen (s, a) ->
  Spec
testMarshalJson gen = do
  prop ("MarshalJSON marshalValue/unmarshalValue identity for " <> name) $
    forAll gen $
      \(s, a) -> val s a `shouldBe` Just a
  prop ("MarshalJSON marshalEncoding/unmarshalValue identity for " <> name) $
    forAll gen $
      \(s, a) -> enc s a `shouldBe` Just a
  prop ("MarshalJSON marshalEncoding agrees with marshalValue for " <> name) $
    forAll gen $
      \(s, a) -> written (marshalEncoding s a) `shouldBe` Just (marshalValue s a)
  where
    name = show $ T.typeRep $ proxy gen
    proxy :: Gen (s, a) -> Proxy a
    proxy = const Proxy
    val s a = A.parseMaybe (unmarshalValue s) (marshalValue s a)
    enc s a = unmarshalJSON s (marshalJSON s a)

toMap :: a -> Map.Map String a
toMap = Map.singleton "object"

-- | Whether the putter and the getter of cereal given read a value back as
-- it was written: the identity test of a serializer written by hand, for a
-- property test. 'Haskoin.Util.Arbitrary.Util.testIdentity' covers the
-- serializers of the classes.
customCerealID :: (Eq a) => Cereal.Get a -> Cereal.Putter a -> a -> Bool
customCerealID g p a = (Cereal.runGet g . Cereal.runPut . p) a == Right a

-- | Read a JSON file of test vectors from the folder @data@ of the package,
-- failing with the name of the file and the error of aeson. It is for the
-- test suite, which runs from the root of the package.
readTestFile :: (A.FromJSON a) => FilePath -> IO a
readTestFile fp =
  A.eitherDecodeFileStrict ("data/" <> fp) >>= either (fail . message) return
  where
    message aesonErr = "Could not read test file " <> fp <> ": " <> aesonErr

-- | Like 'readTestFile', reading the JSON with the parser given, for vectors
-- whose layout no t'Data.Aeson.FromJSON' instance fits.
readTestFileParser :: (A.Value -> A.Parser a) -> FilePath -> IO a
readTestFileParser p fp = do
  v <- readTestFile fp
  case A.parse p v of
    A.Error s -> fail s
    A.Success x -> return x
