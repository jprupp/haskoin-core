{-# LANGUAGE FunctionalDependencies #-}
{-# LANGUAGE ImportQualifiedPost #-}

-- |
-- Module      : Haskoin.Util.Marshal
-- Description : Encodings that depend on the network
--
-- Most types of this library are written the same way everywhere, and have
-- 'Serial', 'Data.Aeson.ToJSON' and 'Data.Aeson.FromJSON' instances. A few are
-- not: an extended key starts with version bytes that differ from one network
-- to the next, an address has a prefix, and a transaction signature may carry
-- a fork id. Those types cannot have the ordinary instances, since an instance
-- has nowhere to take the network from. They have 'Marshal' and 'MarshalJSON'
-- instances instead, whose functions take a parameter first, a @Network@
-- in every instance of this library.
--
-- The types that hold a public key or a signature need no parameter, since
-- the secp256k1 context is global, so they use the ordinary classes, and
-- 'encodeSerial' and 'decodeSerial' stand in for 'marshal' and 'unmarshal'
-- on them.
module Haskoin.Util.Marshal
  ( Marshal (..),
    marshal,
    marshalLazy,
    unmarshal,
    unmarshalLazy,
    encodeSerial,
    decodeSerial,
    MarshalJSON (..),
    marshalJSON,
    unmarshalJSON,
  )
where

import Control.Monad
import Data.Aeson
import Data.Aeson.Encoding
import Data.Aeson.Types
import Data.ByteString
import Data.ByteString.Builder
import Data.ByteString.Lazy qualified as Lazy
import Data.Bytes.Get
import Data.Bytes.Put
import Data.Bytes.Serial
import Haskoin.Util.Direct (decodeDirect, encodeDirect)

-- | A binary encoding that needs a parameter, the network in every instance
-- of this library, to be written or read. It is 'Serial' with that parameter
-- added, and nothing else: an instance writes and reads the bytes an
-- ordinary serializer would, given the network.
--
-- The functional dependency fixes the parameter by the type, so that a call
-- needs no annotation. Use 'Serial' for a type whose bytes are the same on
-- every network, and this class only when they are not.
class Marshal s a | a -> s where
  -- | Write the value for the parameter given.
  marshalPut :: (MonadPut m) => s -> a -> m ()

  -- | Read a value for the parameter given, from the start of the input,
  -- leaving what follows it; 'unmarshal' requires that nothing follows.
  marshalGet :: (MonadGet m) => s -> m a

-- | The bytes of a value for the parameter given, such as the 78 bytes of an
-- extended key on a network. 'unmarshal' reads them back.
marshal :: (Marshal s a) => s -> a -> ByteString
marshal s = runPutS . marshalPut s

-- | Like 'marshal', as lazy bytes, for a value written into a larger lazy
-- stream.
marshalLazy :: (Marshal s a) => s -> a -> Lazy.ByteString
marshalLazy s = runPutL . marshalPut s

-- | Read a value from bytes that hold the value and nothing else. Bytes left
-- over after the value are an error, so that two different byte strings never
-- read as the same value. To read a value from the start of a longer stream,
-- run 'marshalGet' yourself.
unmarshal :: (Marshal s a) => s -> ByteString -> Either String a
unmarshal s = runGetS (marshalGetAll s)

-- | Like 'unmarshal', for lazy bytes.
unmarshalLazy :: (Marshal s a) => s -> Lazy.ByteString -> Either String a
unmarshalLazy s = runGetS (marshalGetAll s) . Lazy.toStrict

-- | Read a value and require that the input ends there.
marshalGetAll :: (Marshal s a, MonadGet m) => s -> m a
marshalGetAll s = do
  result <- marshalGet s
  done <- isEmpty
  unless done $ fail "unmarshal: bytes left over after the value"
  return result

-- | Write a value of an ordinary 'Serial' type to bytes. It is the
-- counterpart of 'marshal' for the types that need nothing to be read or
-- written, such as public keys, signatures and output scripts. The bytes
-- are those of @'runPutS' . 'serialize'@.
--
-- They are written with 'encodeDirect', into one buffer of their exact
-- length, and the function is inlined where it is called so that GHC
-- compiles the serializer of the type for that. This is the cheapest way
-- to the bytes of a small value: 'runPutS', and @encode@ of cereal, first
-- allocate a buffer of 4 kB whatever the value, which costs about 200 ns
-- before the first byte is written.
encodeSerial :: (Serial a) => a -> ByteString
encodeSerial x = encodeDirect (serialize x)
{-# INLINE encodeSerial #-}

-- | Read a value of an ordinary 'Serial' type from bytes that hold the value
-- and nothing else. It is the counterpart of 'unmarshal' for the types that
-- need nothing to be read, and it keeps the same rule: bytes left over after
-- the value are an error. @'runGetS' 'deserialize'@ does not have that rule
-- and accepts a value followed by junk, so use it only to read from the start
-- of a longer stream.
--
-- The function is inlined where it is called, on purpose. A parser of this
-- library is written for any monad of the 'MonadGet' class. Called from
-- here, behind the 'Serial' dictionary of a type not yet known, it would run
-- every step through the dictionary of the monad. Inlined at a call that
-- names the type, it becomes the parser that GHC compiled for that type and
-- for the one monad used here, which is that of 'decodeDirect': it reads
-- the bytes where they are, and leaves cereal to report the error of bytes
-- that do not parse. For an output script of 34 bytes that is the
-- difference between about 900 ns and under 100 ns, which
-- 'Haskoin.Address.scriptToAddressBS' pays for every script it parses.
decodeSerial :: (Serial a) => ByteString -> Either String a
decodeSerial = decodeDirect $ do
  result <- deserialize
  done <- isEmpty
  unless done $ fail "decodeSerial: bytes left over after the value"
  return result
{-# INLINE decodeSerial #-}

-- | A JSON encoding that needs a parameter, the network in every instance of
-- this library: a private key is its WIF text, an extended key the Base58 of
-- its version bytes. It is 'ToJSON' and 'FromJSON' with that parameter
-- added; the ordinary classes cannot be given these types, as an instance
-- has nowhere to take the network from.
--
-- 'marshalValue' cannot fail, so a type that has no JSON form on some
-- network does not belong here: an address uses
-- 'Haskoin.Address.addrToJSON', which gives a 'Maybe', instead.
class MarshalJSON s a | a -> s where
  -- | The JSON value of a value for the parameter given.
  marshalValue :: s -> a -> Value

  -- | The JSON encoding of a value, written directly. The default goes
  -- through 'marshalValue'; an instance overrides it only to be faster.
  marshalEncoding :: s -> a -> Encoding
  marshalEncoding x = value . marshalValue x

  -- | Read a value for the parameter given from its JSON value.
  unmarshalValue :: s -> Value -> Parser a

-- | The JSON text of a value for the parameter given, as lazy bytes.
marshalJSON :: (MarshalJSON s a) => s -> a -> Lazy.ByteString
marshalJSON s = toLazyByteString . fromEncoding . marshalEncoding s

-- | Read a value for the parameter given from JSON text. 'Nothing' if the
-- text is not JSON or does not hold such a value; to learn why, use
-- 'unmarshalValue' with 'Data.Aeson.Types.parseEither'.
unmarshalJSON :: (MarshalJSON s a) => s -> Lazy.ByteString -> Maybe a
unmarshalJSON s = parseMaybe (unmarshalValue s) <=< decode
