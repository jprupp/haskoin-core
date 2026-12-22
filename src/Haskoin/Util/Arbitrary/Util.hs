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
    defaultIdentityTests,
    testIdentity,
    testSerial,
    testRead,
    testJson,
    customPersistID,
    readTestFile,
    readTestFileParser,
  )
where

import Control.Monad (forM_)
import qualified Data.Aeson as A
import qualified Data.Aeson.Encoding as A
import qualified Data.Aeson.Types as A
import Data.ByteString (ByteString, pack)
import qualified Data.ByteString as B
import Data.ByteString.Lazy (toStrict)
import qualified Data.ByteString.Short as BSS
import qualified Data.Map.Strict as Map
import Data.Bytewise (Get, Put, Serial (..), encode, runGet, runPut, runPutLazy)
import Data.Proxy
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

-- | A generator of a type with a binary form, for 'testSerial': the type
-- must have a 'Serial' instance, the only binary class of this library.
data SerialBox
  = forall a.
    (Show a, Eq a, T.Typeable a, Serial a) =>
    SerialBox (Gen a)

-- | A generator of a parameter and a value of a type with 'Marshal', for
-- @testMarshal@, drawn together as for t'MarshalJsonBox'.
data MarshalBox
  = forall s a.
    (Show a, Show s, Eq a, T.Typeable a, Marshal s a) =>
    MarshalBox (Gen (s, a))

-- | The identity tests of the types of a spec, one list of boxes for each
-- encoding, for 'testIdentity'. Start from 'defaultIdentityTests', which has no test, and
-- fill the lists the types need, so that a new encoding of a type is one
-- box more and not a new test to write.
data IdentityTests = IdentityTests
  { readTests :: [ReadBox],
    jsonTests :: [JsonBox],
    marshalJsonTests :: [MarshalJsonBox],
    serialTests :: [SerialBox],
    marshalTests :: [MarshalBox]
  }

-- | The identity tests of no type at all: the start of every t'IdentityTests'.
defaultIdentityTests :: IdentityTests
defaultIdentityTests =
  IdentityTests
    { readTests = [],
      jsonTests = [],
      marshalJsonTests = [],
      serialTests = [],
      marshalTests = []
    }

-- | Make the identity tests of the types of a spec: one group of examples
-- for each list of boxes, in the order of the fields.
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
      \(SerialBox g) -> testSerial g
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

-- | Generate binary identity tests: a value that 'put' writes must come
-- back from 'get' as itself, from strict and from lazy bytes. The bytes must
-- hold the value and nothing else, the rule of 'decodeSerial': a codec that
-- writes a byte that it does not read fails, since that byte would shift
-- every value after it in a stream. The 'byteSize' of the value must be the
-- number of bytes that 'put' writes, and 'encode' must give those bytes.
testSerial ::
  (Eq a, Show a, T.Typeable a, Serial a) => Gen a -> Spec
testSerial gen =
  prop ("Binary encoding/decoding identity for " <> name) $
    forAll gen $ \x -> do
      (decodeSerial . runPut . put) x `shouldBe` Right x
      (decodeSerial . toStrict . runPutLazy . put) x `shouldBe` Right x
      (decodeSerial . encodeSerial) x `shouldBe` Right x
      byteSize x `shouldBe` B.length (runPut (put x))
      encode x `shouldBe` runPut (put x)
  where
    name = show $ T.typeRep $ proxy gen
    proxy :: Gen a -> Proxy a
    proxy = const Proxy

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
-- @toJSON@ makes and from what @toEncoding@ writes. @toJSON@ of this
-- library is @encodingToValue . toEncoding@, so the two paths test the
-- value and the text of the one encoder.
testJson ::
  (Eq a, Show a, T.Typeable a, A.ToJSON a, A.FromJSON a) => Gen a -> Spec
testJson gen = do
  prop ("Data.Aeson toJSON/fromJSON identity for " <> name) $
    forAll gen (`shouldSatisfy` jsonID)
  prop ("Data.Aeson toEncoding/fromJSON identity for " <> name) $
    forAll gen (`shouldSatisfy` encodingID)
  where
    name = show $ T.typeRep $ proxy gen
    proxy :: Gen a -> Proxy a
    proxy = const Proxy
    jsonID x = (A.fromJSON . A.toJSON) (toMap x) == A.Success (toMap x)
    encodingID x =
      (A.decode . A.encodingToLazyByteString . A.toEncoding) (toMap x)
        == Just (toMap x)

-- | Generate MarshalJSON identity tests: a value comes back from the JSON
-- text that 'marshalEncoding' writes.
testMarshalJson ::
  (Eq a, Show a, Show s, T.Typeable a, MarshalJSON s a) =>
  Gen (s, a) ->
  Spec
testMarshalJson gen =
  prop ("MarshalJSON marshalEncoding/unmarshalValue identity for " <> name) $
    forAll gen $
      \(s, a) -> enc s a `shouldBe` Just a
  where
    name = show $ T.typeRep $ proxy gen
    proxy :: Gen (s, a) -> Proxy a
    proxy = const Proxy
    enc s a = unmarshalJSON s (marshalJSON s a)

toMap :: a -> Map.Map String a
toMap = Map.singleton "object"

-- | Whether the getter and the putter given read a value back as it was
-- written: the identity test of a serializer written by hand, for a property
-- test. 'Haskoin.Util.Arbitrary.Util.testIdentity' covers the instances of
-- the class.
customPersistID :: (Eq a) => Get a -> (a -> Put ()) -> a -> Bool
customPersistID g p a = (runGet g . runPut . p) a == Right a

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
