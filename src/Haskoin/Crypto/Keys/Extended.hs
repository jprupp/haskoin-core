{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE FlexibleInstances #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE PatternSynonyms #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeOperators #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Crypto.Keys.Extended
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- BIP-32 extended keys and derivation paths.
--
-- A child key is named by its parent and an index. The index of a path step
-- is a t'PathIndex', below 2^31 by construction, with the hard bit apart; a
-- 'KeyIndex' is a whole child number, the hard bit included, as an extended
-- key holds it. Paths are built with 'idx' for constants and 'pathIndex' for
-- numbers known at run time:
--
-- > Deriv :| idx 84 :| idx 0 :| idx 0 :: HardPath
--
-- The derivation functions never throw: they give every failure as an error
-- value. These are the failures of a derivation:
--
-- * A parent key at depth 255. BIP 32 writes the depth of a key in one
--   byte, so such a key has no child. It is a valid key all the same:
--   'xPubImport' and 'xPrvImport' read it, as Bitcoin Core does, so it can
--   come from outside.
--
-- * A path that leads below depth 255, for 'derivePath' and 'derivePubPath'.
--
-- * A seed that is not 16 to 64 bytes long, for 'makeXPrvKey'.
--
-- * A child key that BIP 32 calls invalid: the left half of its hash is the
--   order of the curve or more, or the key is zero or the point at
--   infinity. BIP 32 puts this below once in 2^127 derivations. No key and
--   index are known that give it, and to find one takes about 2^127 tries.
--
-- An index out of range is not one of them: no t'PathIndex' is out of range.
-- A key at depth /d/ has descendants for 255 - /d/ steps, so a program that
-- checks the depth of a key once meets only the last case.
module Haskoin.Crypto.Keys.Extended
  ( -- * Extended Keys
    XPubKey (..),
    XPrvKey (..),
    ChainCode,
    KeyIndex,
    Fingerprint,
    fingerprintToText,
    textToFingerprint,
    makeXPrvKey,
    deriveXPubKey,
    prvSubKey,
    pubSubKey,
    hardSubKey,
    xPrvIsHard,
    xPubIsHard,
    xPrvChild,
    xPubChild,
    xPubID,
    xPrvID,
    xPubFP,
    xPrvFP,
    xPubAddr,
    xPubWitnessAddr,
    xPubCompatWitnessAddr,
    xPubTaprootAddr,
    xPubKeyHash,
    xPubExport,
    xPrvExport,
    xPubImport,
    xPrvImport,
    xPrvWif,

    -- ** Helper Functions
    prvSubKeys,
    pubSubKeys,
    hardSubKeys,
    deriveAddr,
    deriveWitnessAddr,
    deriveCompatWitnessAddr,
    deriveTaprootAddr,
    deriveAddrs,
    deriveWitnessAddrs,
    deriveCompatWitnessAddrs,
    deriveTaprootAddrs,
    deriveMSAddr,
    deriveMSAddrs,
    indicesFrom,

    -- ** Indices of path steps
    PathIndex,
    idx,
    pathIndex,
    fromPathIndex,
    splitKeyIndex,
    hardKeyIndex,

    -- ** Derivation Paths
    DerivPathI (..),
    AnyDeriv,
    HardDeriv,
    SoftDeriv,
    HardOrAny,
    AnyOrSoft,
    DerivPath,
    HardPath,
    SoftPath,
    Bip32PathIndex (..),
    derivePath,
    derivePubPath,
    toHard,
    toSoft,
    toGeneric,
    (++/),
    pathToStr,
    listToPath,
    pathToList,

    -- *** Derivation Path Parser
    XKey (..),
    ParsedPath (..),
    parsePath,
    parseHard,
    parseSoft,
    applyPath,
    derivePathAddr,
    derivePathAddrs,
    derivePathMSAddr,
    derivePathMSAddrs,
    concatBip32Segments,
  )
where

import Control.Applicative
import Control.DeepSeq
import Control.Monad (foldM, guard, mzero, unless, when, (<=<))
import Crypto.Secp256k1
import Data.Aeson as Aeson
  ( FromJSON,
    ToJSON (..),
    Value (String),
    parseJSON,
    toJSON,
    withText,
  )
import Data.Aeson.Encoding (string, text)
import Data.Bifunctor (first)
import Data.Binary (Binary (get, put))
import Data.Bits (shiftL, testBit, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get
  ( MonadGet
      ( getByteString,
        getWord32be,
        getWord8
      ),
  )
import Data.Bytes.Put
  ( MonadPut
      ( putByteString,
        putWord32be,
        putWord8
      ),
    runPutS,
  )
import Data.Bytes.Serial (Serial (..))
import Data.Char (isDigit)
import Data.Hashable (Hashable)
import Data.Maybe (fromMaybe)
import Data.Serialize (Serialize (..))
import Data.String (IsString, fromString)
import Data.String.Conversions (cs)
import Data.Text qualified as Text
import Data.Word (Word8)
import GHC.Generics (Generic)
import Haskoin.Address
import Haskoin.Crypto.Hash
import Haskoin.Crypto.Keys.Common
import Haskoin.Crypto.Keys.Extended.Internal
import Haskoin.Crypto.Keys.Extended.PathIndex
import Haskoin.Network.Constants (KnownNetwork (..), onChain)
import Haskoin.Network.Data
import Haskoin.Script.Standard
import Haskoin.Transaction.Taproot (TaprootOutput (..), taprootOutputKey)
import Haskoin.Util
import Text.Read as Read
  ( Lexeme (Ident, Number, String),
    Read (readPrec),
    ReadPrec,
    lexP,
    parens,
    pfail,
  )
import Text.Read.Lex (numberToInteger)

-- | Chain code as specified in BIP-32.
type ChainCode = Hash256

-- | Data type representing an extended BIP32 private key. An extended key
-- is a node in a tree of key derivations. It has a depth in the tree, a
-- parent node and an index to differentiate it from other siblings.
data XPrvKey = XPrvKey
  { -- | depth in the tree
    depth :: !Word8,
    -- | fingerprint of parent
    parent :: !Fingerprint,
    -- | child number, with the hard bit set for a hardened child: a
    -- 'KeyIndex', not a t'PathIndex'
    index :: !KeyIndex,
    -- | chain code
    chain :: !ChainCode,
    -- | private key of this node
    key :: !SecKey
  }
  deriving (Generic, Eq, NFData, Hashable)

-- | The chain code and the key are not shown. Together they give every key
-- below this one, so a value that ends up in a log or an error message
-- must not reveal them. There is no 'Read' instance for the same reason:
-- use 'xPrvExport' and 'xPrvImport' to write a key out and read it back.
--
-- The @key@ field is a 'SecKey', whose own 'Show' instance prints
-- @SecKey \<redacted\>@, so showing that field
-- by itself does not reveal the secret either.
instance Show XPrvKey where
  showsPrec d k =
    showParen (d > 10) $
      showString "XPrvKey {depth = "
        . shows k.depth
        . showString ", parent = "
        . shows k.parent
        . showString ", index = "
        . shows k.index
        . showString ", chain = <redacted>, key = <redacted>}"

instance Marshal (Network n) XPrvKey where
  marshalGet net = do
    ver <- getWord32be
    unless (ver == net.xPrvPrefix) $
      fail "Get: Invalid version for extended private key"
    d <- getWord8
    p <- deserialize
    i <- getWord32be
    checkMasterFields d p i
    XPrvKey d p i <$> deserialize <*> getPadPrvKey

  marshalPut net k = do
    putWord32be net.xPrvPrefix
    putWord8 k.depth
    serialize k.parent
    putWord32be k.index
    serialize $ k.chain
    putPadPrvKey k.key

instance MarshalJSON (Network n) XPrvKey where
  marshalValue net = Aeson.String . xPrvExport net

  marshalEncoding net = text . xPrvExport net

  unmarshalValue net =
    withText "XPrvKey" $ \t ->
      case xPrvImport net t of
        Nothing -> fail "could not read xprv"
        Just x -> return x

-- | Data type representing an extended BIP32 public key.
data XPubKey = XPubKey
  { -- | depth in the tree
    depth :: !Word8,
    -- | fingerprint of parent
    parent :: !Fingerprint,
    -- | child number, with the hard bit set for a hardened child: a
    -- 'KeyIndex', not a t'PathIndex'
    index :: !KeyIndex,
    -- | chain code
    chain :: !ChainCode,
    -- | public key of this node
    key :: !PubKey
  }
  deriving (Generic, Eq, Show, Read, Hashable, NFData)

instance Marshal (Network n) XPubKey where
  marshalGet net = do
    ver <- getWord32be
    unless (ver == net.xPubPrefix) $
      fail "Get: Invalid version for extended public key"
    d <- getWord8
    p <- deserialize
    i <- getWord32be
    checkMasterFields d p i
    XPubKey d p i <$> deserialize <*> getCompressedPubKey

  marshalPut net k = do
    putWord32be net.xPubPrefix
    putWord8 k.depth
    serialize k.parent
    putWord32be k.index
    serialize k.chain
    serialize $ wrapPubKey True k.key

instance MarshalJSON (Network n) XPubKey where
  unmarshalValue net =
    withText "XPubKey" $ \t ->
      case xPubImport net t of
        Nothing -> fail "could not read xpub"
        Just x -> return x

  marshalValue net = Aeson.String . xPubExport net

  marshalEncoding net = text . xPubExport net

-- | Read the public key of an extended key. BIP32 serializes it in 33 bytes,
-- the compressed form. The 65-byte form is refused, so that an extended key
-- has one binary form of 78 bytes.
getCompressedPubKey :: (MonadGet m) => m PubKey
getCompressedPubKey = do
  bs <- getByteString 33
  unless (B.take 1 bs `elem` [B.singleton 0x02, B.singleton 0x03]) $
    fail "Extended key must hold a compressed public key"
  case importPubKey bs of
    Nothing -> fail "Extended key holds an invalid public key"
    Just k -> return k

-- | A key at depth 0 is a master key. BIP32 requires its parent fingerprint
-- and child index to be zero; test vector 5 lists keys that break this rule
-- as invalid.
checkMasterFields :: (MonadGet m) => Word8 -> Fingerprint -> KeyIndex -> m ()
checkMasterFields depth parent index =
  when (depth == 0 && (parent /= Fingerprint 0 || index /= 0)) $
    fail "Extended key at depth 0 must have a zero parent fingerprint and index"

-- | Build a BIP32 compatible extended private key from a seed. This will
-- produce a root node (@depth=0@ and @parent=0@).
--
-- The seed must be 16 to 64 bytes long: BIP32 takes a seed "between 128 and
-- 512 bits", and Bitcoin Core refuses any other length. A shorter seed, such
-- as the empty string left by a failed read of entropy, would give a master
-- key that anyone can compute.
--
-- 'Left' for a seed of another length, and in the vanishingly unlikely case
-- that the seed gives a key outside the curve order, which BIP32 declares
-- invalid.
makeXPrvKey :: ByteString -> Either String XPrvKey
makeXPrvKey bs
  | B.length bs < 16 || B.length bs > 64 =
      Left "Invalid seed: its length must be between 16 and 64 bytes"
  | otherwise =
      maybe (Left "Invalid seed") (Right . XPrvKey 0 (Fingerprint 0) 0 c) $
        decodeSecKey (runPutS (serialize p))
  where
    (p, c) = split512 $ hmac512 "Bitcoin seed" bs

-- | Derive an extended public key from an extended private key. This function
-- will preserve the depth, parent, index and chaincode fields of the extended
-- private keys.
deriveXPubKey :: XPrvKey -> XPubKey
deriveXPubKey (XPrvKey d p i c k) = XPubKey d p i c (derivePubKey k)

-- | Compute a private, soft child key derivation. A private soft derivation
-- will allow the equivalent extended public key to derive the public key for
-- this child. Given a parent key /m/ and a derivation index /i/, this function
-- will compute @m\/i@.
--
-- Soft derivations allow for more flexibility such as read-only wallets.
-- However, care must be taken not the leak both the parent extended public key
-- and one of the extended child private keys as this would compromise the
-- extended parent private key.
--
-- 'Left' for a parent at depth 255 and for the child that BIP 32 calls
-- invalid (see the module header). The index is a t'PathIndex', so it is
-- never out of range.
prvSubKey ::
  -- | extended parent private key
  XPrvKey ->
  -- | child derivation index
  PathIndex ->
  -- | extended child private key
  Either String XPrvKey
prvSubKey xkey index = do
  depth <- nextDepth xkey.depth
  k <-
    maybeToEither "Invalid prvSubKey derivation" $
      tweakSecKey xkey.key a
  return $ XPrvKey depth (xPrvFP xkey) child c k
  where
    child = fromPathIndex index
    pK = (deriveXPubKey xkey).key
    m = B.append (exportPubKey True pK) (runPutS (serialize child))
    (a, c) = split512 $ hmac512 (runPutS $ serialize xkey.chain) m

-- | Compute a public, soft child key derivation. Given a parent key /M/
-- and a derivation index /i/, this function will compute @M\/i@.
--
-- 'Left' for a parent at depth 255 and for the child that BIP 32 calls
-- invalid (see the module header).
pubSubKey ::
  -- | extended parent public key
  XPubKey ->
  -- | child derivation index
  PathIndex ->
  -- | extended child public key
  Either String XPubKey
pubSubKey xKey index = do
  depth <- nextDepth xKey.depth
  pK <-
    maybeToEither "Invalid pubSubKey derivation" $
      tweakPubKey xKey.key a
  return $ XPubKey depth (xPubFP xKey) child c pK
  where
    child = fromPathIndex index
    m = B.append (exportPubKey True xKey.key) (runPutS $ serialize child)
    (a, c) = split512 $ hmac512 (runPutS $ serialize xKey.chain) m

-- | Compute a hard child key derivation. Hard derivations can only be computed
-- for private keys. Hard derivations do not allow the parent public key to
-- derive the child public keys. However, they are safer as a breach of the
-- parent public key and child private keys does not lead to a breach of the
-- parent private key. Given a parent key /m/ and a derivation index /i/, this
-- function will compute @m\/i'@.
--
-- 'Left' for a parent at depth 255 and for the child that BIP 32 calls
-- invalid (see the module header). The index is given without the hard
-- bit, which this function sets: the child holds @'hardKeyIndex' index@.
hardSubKey ::
  -- | extended parent private key
  XPrvKey ->
  -- | child derivation index, without the hard bit
  PathIndex ->
  -- | extended child private key
  Either String XPrvKey
hardSubKey xkey index = do
  depth <- nextDepth xkey.depth
  k <-
    maybeToEither "Invalid hardSubKey derivation" $
      tweakSecKey xkey.key a
  return $ XPrvKey depth (xPrvFP xkey) i c k
  where
    i = hardKeyIndex index
    m = B.append (bsPadPrvKey xkey.key) (runPutS $ serialize i)
    (a, c) = split512 $ hmac512 (runPutS $ serialize xkey.chain) m

-- | The error for a derivation below depth 255.
depthError :: String
depthError = "Maximum derivation depth exceeded"

-- | Depth of a child key. BIP32 stores the depth in one byte, so a key at
-- depth 255 can have no children. Bitcoin Core refuses to derive one
-- (@CExtKey::Derive@ and @CExtPubKey::Derive@ return false), and so does this
-- library.
nextDepth :: Word8 -> Either String Word8
nextDepth 255 = Left depthError
nextDepth d = Right (d + 1)

-- | Returns true if the extended private key was derived through a hard
-- derivation.
xPrvIsHard :: XPrvKey -> Bool
xPrvIsHard k = testBit k.index 31

-- | Returns true if the extended public key was derived through a hard
-- derivation.
xPubIsHard :: XPubKey -> Bool
xPubIsHard k = testBit k.index 31

-- | Returns the derivation index of this extended private key without the hard
-- bit set: the index of the last step of its path.
xPrvChild :: XPrvKey -> PathIndex
xPrvChild k = snd (splitKeyIndex k.index)

-- | Returns the derivation index of this extended public key without the hard
-- bit set: the index of the last step of its path.
xPubChild :: XPubKey -> PathIndex
xPubChild k = snd (splitKeyIndex k.index)

-- | Computes the key identifier of an extended private key.
xPrvID :: XPrvKey -> Hash160
xPrvID = xPubID . deriveXPubKey

-- | Computes the key identifier of an extended public key.
xPubID :: XPubKey -> Hash160
xPubID =
  ripemd160
    . runPutS
    . serialize
    . sha256
    . exportPubKey True
    . (.key)

-- | Computes the key fingerprint of an extended private key.
xPrvFP :: XPrvKey -> Fingerprint
xPrvFP = fingerprintOf . xPrvID

-- | Computes the key fingerprint of an extended public key.
xPubFP :: XPubKey -> Fingerprint
xPubFP = fingerprintOf . xPubID

-- | The fingerprint of a key identifier: its first four bytes, read big
-- endian as the binary form of a t'Fingerprint' is.
fingerprintOf :: Hash160 -> Fingerprint
fingerprintOf =
  Fingerprint
    . B.foldl' (\acc b -> acc `shiftL` 8 .|. fromIntegral b) 0
    . B.take 4
    . runPutS
    . serialize

-- | Compute a standard P2PKH address for an extended public key.
xPubAddr :: XPubKey -> Address n
xPubAddr xkey = pubKeyAddr (wrapPubKey True xkey.key)

-- | Compute a SegWit P2WPKH address for an extended public key. Extended
-- public keys are always compressed, so the address always exists: it is
-- 'pubKeyWitnessAddr' of the t'CompressedKey' of the key.
xPubWitnessAddr :: (ChainOf n ~ 'Bitcoin) => XPubKey -> Address n
xPubWitnessAddr xkey = pubKeyWitnessAddr (CompressedKey xkey.key)

-- | Compute a backwards-compatible SegWit P2SH-P2WPKH address for an extended
-- public key. Extended public keys are always compressed, so the address
-- exists on every network with SegWit. Bitcoin only: on a network without
-- SegWit, such as Bitcoin Cash, any miner can take coins sent to such an
-- address: see 'p2shP2wpkhAddr'.
xPubCompatWitnessAddr :: (ChainOf n ~ 'Bitcoin) => XPubKey -> Address n
xPubCompatWitnessAddr xkey =
  pubKeyCompatWitnessAddr (CompressedKey xkey.key)

-- | The Taproot address of an extended public key, as BIP 86 derives it for
-- a wallet of single keys: the key of the extended key is the internal key,
-- the output key is that key tweaked with the tagged hash @TapTweak@ of its
-- x-only form and of no script tree (BIP 341), and the address is the
-- witness version 1 program of the x-only output key ('p2trAddr'), written
-- in Bech32m (BIP 350). Coins sent there are spent by the key path alone,
-- with a Schnorr signature of the tweaked private key
-- ('Haskoin.Transaction.Taproot.taprootOutputSecKey').
--
-- Use it for a wallet that follows BIP 86 (path @m\/86'\/0'\/0'@ on
-- Bitcoin), as Bitcoin Core's descriptor @tr(KEY)@ does. Do not use it for
-- a key that commits to scripts: the output key of a tree is another, and
-- 'Haskoin.Transaction.Taproot.taprootOutputKey' gives it. Like the native
-- SegWit address ('xPubWitnessAddr'), it takes no network: the address has
-- no text on a network without a Bech32 prefix, such as Bitcoin Cash, where
-- 'addrToText' gives 'Nothing'.
--
-- 'Left' where BIP 341 gives no output key: the tweak is not below the order
-- of the curve, or the tweaked key is the point at infinity. The tweak is a
-- SHA-256 hash, so this happens for about one key in 2^128, and no key is
-- known that reaches it. There is then no address, and the function gives
-- none rather than one of another kind; Bitcoin Core stops on an assertion
-- there (@TaprootBuilder::Finalize@).
xPubTaprootAddr :: (ChainOf n ~ 'Bitcoin) => XPubKey -> Either String (Address n)
xPubTaprootAddr xkey =
  p2trAddr <$> taprootOutputKey TaprootOutput {internalKey = xkey.key, mast = Nothing}

-- | HASH160 of the compressed public key of an extended public key: what a
-- pay-to-public-key-hash, a P2WPKH and a nested P2SH-P2WPKH address of the
-- key hold ('Haskoin.Address.p2pkhAddr', 'Haskoin.Address.p2wpkhAddr',
-- 'Haskoin.Address.p2shP2wpkhAddr'), and what an output script or an index
-- by key hash is built from.
xPubKeyHash :: XPubKey -> Hash160
xPubKeyHash xkey = addressHash (encodeSerial (wrapPubKey True xkey.key))

-- | Exports an extended private key to the BIP32 key export format ('Base58').
xPrvExport :: Network n -> XPrvKey -> Base58
xPrvExport net = encodeBase58Check . marshal net

-- | Exports an extended public key to the BIP32 key export format ('Base58').
xPubExport :: Network n -> XPubKey -> Base58
xPubExport net = encodeBase58Check . marshal net

-- | Decodes a BIP32 encoded extended private key. This function will fail if
-- invalid base 58 characters are detected, if the checksum fails, if the
-- payload is not exactly 78 bytes, or if the key fails the checks of BIP32.
--
-- The text must be the key and nothing else. White space around it is
-- refused, where Bitcoin Core skips it, so trim text that comes from a user.
xPrvImport :: Network n -> Base58 -> Maybe XPrvKey
xPrvImport net =
  eitherToMaybe . unmarshal net <=< decodeExtendedKey

-- | Decodes a BIP32 encoded extended public key. This function will fail if
-- invalid base 58 characters are detected, if the checksum fails, if the
-- payload is not exactly 78 bytes, or if the key fails the checks of BIP32.
--
-- The text must be the key and nothing else. White space around it is
-- refused, where Bitcoin Core skips it, so trim text that comes from a user.
xPubImport :: Network n -> Base58 -> Maybe XPubKey
xPubImport net =
  eitherToMaybe . unmarshal net <=< decodeExtendedKey

-- | Size in bytes of a serialized extended key, without its checksum.
extendedKeySize :: Int
extendedKeySize = 78

-- | Longest Base58 string an extended key can take. The 82 bytes of key and
-- checksum never need more than 112 digits because 58^112 is larger than
-- 256^82. Longer strings are rejected before decoding, since the time to decode
-- Base58 grows with the square of the length.
maxExtendedKeyLength :: Int
maxExtendedKeyLength = 112

-- | Decode the Base58Check form of an extended key into its 78 bytes. A payload
-- of another size is refused, as Bitcoin Core does, so that trailing bytes or
-- an uncompressed public key cannot slip through.
decodeExtendedKey :: Base58 -> Maybe ByteString
decodeExtendedKey t = do
  guard (Text.length t <= maxExtendedKeyLength)
  bs <- decodeBase58Check t
  guard (B.length bs == extendedKeySize)
  return bs

-- | Export an extended private key to WIF (Wallet Import Format).
xPrvWif :: Network n -> XPrvKey -> Base58
xPrvWif net xkey = toWif net (wrapSecKey True xkey.key)

{- Derivation helpers -}

-- | List of all private soft child key derivations of a parent key, from
-- an offset index to the last index, 2^31 - 1 ('indicesFrom'): the list
-- ends there, and does not go round to index 0, which would give again
-- the children a wallet has already used.
--
-- 'Left' for a parent at depth 255, which has no child. The list leaves out
-- an index at which the child is invalid, and goes on with the next one, as
-- BIP 32 asks of a wallet. That happens less than once in 2^127
-- derivations.
prvSubKeys :: XPrvKey -> PathIndex -> Either String [(XPrvKey, PathIndex)]
prvSubKeys k = childList k.depth (prvSubKey k)

-- | List of all public soft child key derivations of a parent key, from an
-- offset index to the last index. Fails and lists as 'prvSubKeys' does.
pubSubKeys :: XPubKey -> PathIndex -> Either String [(XPubKey, PathIndex)]
pubSubKeys k = childList k.depth (pubSubKey k)

-- | List of all hard child key derivations of a parent key, from an offset
-- index (without the hard bit) to the last index. Fails and lists as
-- 'prvSubKeys' does.
hardSubKeys :: XPrvKey -> PathIndex -> Either String [(XPrvKey, PathIndex)]
hardSubKeys k = childList k.depth (hardSubKey k)

-- | The children of a key at a depth, from a start index on, through a
-- derivation: 'Left' when the key has no child, and otherwise the list to
-- the last index, without the invalid children.
childList ::
  Word8 -> (PathIndex -> Either String a) -> PathIndex -> Either String [(a, PathIndex)]
childList depth derive start = do
  _ <- nextDepth depth
  return [(c, i) | i <- indicesFrom start, Right c <- [derive i]]

-- | Derive a standard address from an extended public key and an index.
-- 'Left' as 'pubSubKey' gives it, for a key at depth 255 and for an invalid
-- child.
deriveAddr :: XPubKey -> PathIndex -> Either String (Address n, PubKey)
deriveAddr k i = do
  key <- pubSubKey k i
  return (xPubAddr key, key.key)

-- | Derive a SegWit P2WPKH address from an extended public key and an index.
-- 'Left' as 'deriveAddr' gives it.
deriveWitnessAddr :: (ChainOf n ~ 'Bitcoin) => XPubKey -> PathIndex -> Either String (Address n, PubKey)
deriveWitnessAddr k i = do
  key <- pubSubKey k i
  return (xPubWitnessAddr key, key.key)

-- | Derive a backwards-compatible SegWit P2SH-P2WPKH address from an extended
-- public key and an index. 'Left' as 'deriveAddr' gives it, and on a network
-- without SegWit, which has no such address ('xPubCompatWitnessAddr').
deriveCompatWitnessAddr :: (KnownNetwork n) => XPubKey -> PathIndex -> Either String (Address n, PubKey)
deriveCompatWitnessAddr k i = do
  key <- pubSubKey k i
  addr <- compatAddr key
  return (addr, key.key)

-- | Derive the Taproot address of BIP 86 from an extended public key and an
-- index ('xPubTaprootAddr'), with the public key of the child, which is the
-- internal key of the output. 'Left' as 'deriveAddr' gives it, and where
-- the tweak gives no output key, about once in 2^128 keys.
deriveTaprootAddr :: (ChainOf n ~ 'Bitcoin) => XPubKey -> PathIndex -> Either String (Address n, PubKey)
deriveTaprootAddr k i = do
  key <- pubSubKey k i
  addr <- xPubTaprootAddr key
  return (addr, key.key)

-- | The backwards-compatible SegWit address of a key on a network, or
-- 'Left' on a network without SegWit.
compatAddr :: forall n. (KnownNetwork n) => XPubKey -> Either String (Address n)
compatAddr key = onChain net (Right (xPubCompatWitnessAddr key)) (Left (noSegWit net))
  where
    net = network :: Network n

-- | The error for an address of SegWit on a network without it.
noSegWit :: Network n -> String
noSegWit net = "No SegWit address on network " <> net.name

-- | List of all addresses derived from a public key, from an offset index
-- to the last index, 2^31 - 1, where it ends ('indicesFrom').
--
-- 'Left' for a key at depth 255, which has no child. The list leaves out an
-- index at which BIP 32 calls the child key invalid, less than once in
-- 2^127 derivations, and goes on with the next one, as BIP 32 asks of a
-- wallet.
deriveAddrs :: XPubKey -> PathIndex -> Either String [(Address n, PubKey, PathIndex)]
deriveAddrs k = fmap (map (\((a, key), i) -> (a, key, i))) . childList k.depth (deriveAddr k)

-- | List of all SegWit P2WPKH addresses derived from a public key, from an
-- offset index to the last index. Fails and lists as 'deriveAddrs' does.
deriveWitnessAddrs ::
  (ChainOf n ~ 'Bitcoin) => XPubKey -> PathIndex -> Either String [(Address n, PubKey, PathIndex)]
deriveWitnessAddrs k =
  fmap (map (\((a, key), i) -> (a, key, i))) . childList k.depth (deriveWitnessAddr k)

-- | List of all backwards-compatible SegWit P2SH-P2WPKH addresses derived
-- from a public key, from an offset index to the last index. Fails and lists
-- as 'deriveAddrs' does, and fails on a network without SegWit: there is no
-- list there, not an empty one, so that a caller cannot take it for a
-- wallet without addresses.
deriveCompatWitnessAddrs ::
  forall n. (KnownNetwork n) => XPubKey -> PathIndex -> Either String [(Address n, PubKey, PathIndex)]
deriveCompatWitnessAddrs k start = do
  -- Whether an address exists depends on the network, not on the key. One
  -- check on the parent key therefore covers the whole list, which stays
  -- lazy.
  _ <- compatAddr k :: Either String (Address n)
  map (\((a, key), i) -> (a, key, i)) <$> childList k.depth (deriveCompatWitnessAddr k) start

-- | List of all Taproot addresses of BIP 86 derived from a public key, with
-- the internal key of each, from an offset index to the last index. Fails
-- and lists as 'deriveAddrs' does.
--
-- An index where the tweak gives no output key ('xPubTaprootAddr'), about
-- once in 2^128 keys, is left out as an invalid child is: there is no
-- address there to pay or to look for, and the list goes on with the next
-- index, whose number it keeps. Like the list of children, it never puts an
-- address of another kind in its place.
deriveTaprootAddrs ::
  (ChainOf n ~ 'Bitcoin) => XPubKey -> PathIndex -> Either String [(Address n, PubKey, PathIndex)]
deriveTaprootAddrs k =
  fmap (map (\((a, key), i) -> (a, key, i))) . childList k.depth (deriveTaprootAddr k)

-- | Derive a pay-to-script-hash multisig address from a list of public keys,
-- the number of required signatures /m/ and a derivation index. The
-- derivation type is a public, soft derivation, and the keys of the redeem
-- script are sorted as BIP 67 defines.
--
-- Fails when /m/ is not between 1 and the number of keys, and when there are
-- more than 15 keys. The redeem script of 16 compressed keys is 547 bytes
-- (3 + 16 × 34), and a pay-to-script-hash redeem script can have at most 520
-- ('maxRedeemScriptSize'), so on Bitcoin coins sent to such an address could
-- never be spent. For 16 to 20 keys, build a pay-to-witness-script-hash
-- address from the redeem script with 'payToWitnessScriptAddress'. Bitcoin
-- Cash has no such address, and spends a longer redeem script, but the
-- limit is the same there: this function gives no address for 16 to 20 keys
-- on any network.
--
-- Fails also when a key has no child: a key at depth 255 has no child at
-- all. An extended public key that another party sent can be at depth 255,
-- since 'xPubImport' reads it as Bitcoin Core does. Every failure is an
-- error value, so that one check of the result is enough for keys that come
-- from outside. The function does not throw.
deriveMSAddr ::
  [XPubKey] -> Int -> PathIndex -> Either String (Address n, RedeemScript)
deriveMSAddr keys m i = do
  children <- mapM (`pubSubKey` i) keys
  let rdm = sortMulSig $ PayMulSig (map (wrapPubKey True . (.key)) children) m
  addr <- payToScriptAddress rdm
  return (addr, rdm)

-- | List of all multisig addresses derived from a list of public keys, a
-- number of required signatures /m/, from an offset index to the last
-- index. The derivation type is a public, soft derivation. Fails as
-- 'deriveMSAddr' does.
--
-- The list leaves out an index at which a key has no valid child, and goes
-- on with the next one, as BIP 32 asks of a wallet. That happens less than
-- once in 2^127 derivations.
deriveMSAddrs ::
  [XPubKey] ->
  Int ->
  PathIndex ->
  Either String [(Address n, RedeemScript, PathIndex)]
deriveMSAddrs keys m start = do
  -- Whether an address can be made depends on the keys and on m, which are
  -- the same for every index of the list. One check therefore covers the
  -- whole list, which stays lazy.
  _ <- deriveMSAddr keys m start
  return
    [ (a, rdm, i)
    | i <- indicesFrom start,
      Right (a, rdm) <- [deriveMSAddr keys m i]
    ]

-- | Every index from the given one to the last, 2^31 - 1, in order: the
-- indices of the lists of children and addresses ('pubSubKeys',
-- 'deriveAddrs' and the others), which end at the last index. There are
-- 2^31 - i of them, so a caller takes what it needs ('take') and never
-- reaches the end in practice; but a list that wrapped around to index 0
-- would give again keys that a wallet has already
-- handed out, for addresses that others may still pay.
indicesFrom :: PathIndex -> [PathIndex]
indicesFrom (PathIndex i) = map PathIndex [i .. 0x7fffffff]

{- Derivation Paths -}

-- | Phantom type signaling a hardened derivation path that can only be computed
-- from private extended key.
data HardDeriv deriving (Generic, NFData)

-- | Phantom type signaling no knowledge about derivation path: can be hardened or not.
data AnyDeriv deriving (Generic, NFData)

-- | Phantom type signaling derivation path including only non-hardened paths
-- that can be computed from an extended public key.
data SoftDeriv deriving (Generic, NFData)

-- | Hardened derivation path. Can be computed from extended private key only.
type HardPath = DerivPathI HardDeriv

-- | Any derivation path.
type DerivPath = DerivPathI AnyDeriv

-- | Non-hardened derivation path can be computed from extended public key.
type SoftPath = DerivPathI SoftDeriv

-- | Helper class to perform validations on a hardened derivation path.
class HardOrAny a

instance HardOrAny HardDeriv

instance HardOrAny AnyDeriv

-- | Helper class to perform validations on a non-hardened derivation path.
class AnyOrSoft a

instance AnyOrSoft AnyDeriv

instance AnyOrSoft SoftDeriv

-- | Data type representing a derivation path. Two constructors are provided
-- for specifying soft or hard derivations. The path @\/0\/1'\/2@ for example
-- can be expressed as @'Deriv' :\/ idx 0 :| idx 1 :\/ idx 2@. The 'HardOrAny'
-- and 'AnyOrSoft' type classes are used to constrain the valid values for
-- the phantom type /t/. If you mix hard @(:|)@ and soft @(:\/)@ steps, the
-- only valid type for /t/ is 'AnyDeriv'. Otherwise, /t/ can be 'HardDeriv'
-- if you only have hard derivation or 'SoftDeriv' if you only have soft
-- derivations.
--
-- Using this type is as easy as writing the required derivation like in these
-- example:
--
-- > Deriv :/ idx 0 :/ idx 1 :/ idx 2 :: SoftPath
-- > Deriv :| idx 0 :| idx 1 :| idx 2 :: HardPath
-- > Deriv :| idx 0 :/ idx 1 :/ idx 2 :: DerivPath
--
-- The index of a step is a t'PathIndex', below 2^31 for a hardened step as
-- well: @(:|)@ stands for the hard bit. A path can therefore not hold an
-- index that its text and binary forms cannot write, and the two steps are
-- plain constructors that cannot fail. A constant index is written with
-- 'idx', which the compiler checks; a number known at run time goes through
-- 'pathIndex' first, and 'listToPath' reads a list of child numbers with
-- their hard bits.
data DerivPathI t where
  -- | A hardened step. The index is given without the hard bit.
  (:|) :: (HardOrAny t) => !(DerivPathI t) -> !PathIndex -> DerivPathI t
  -- | A soft step.
  (:/) :: (AnyOrSoft t) => !(DerivPathI t) -> !PathIndex -> DerivPathI t
  -- | The empty path, which leads to the key itself.
  Deriv :: DerivPathI t

instance NFData (DerivPathI t) where
  rnf (a :| b) = rnf a `seq` rnf b
  rnf (a :/ b) = rnf a `seq` rnf b
  rnf Deriv = ()

instance Eq (DerivPathI t) where
  (nextA :| iA) == (nextB :| iB) = iA == iB && nextA == nextB
  (nextA :/ iA) == (nextB :/ iB) = iA == iB && nextA == nextB
  Deriv == Deriv = True
  _ == _ = False

-- | A shorter path sorts first. Two paths of the same length sort by the
-- first step that differs, counted from the key down: a soft step before a
-- hardened one, then by index. That is the order of the index lists of
-- 'pathToList', where the hard bit is set, with the shorter list first.
--
-- A path holds its last step outermost, so the comparison walks both paths
-- once from their last step and remembers the difference nearest the key. It
-- takes time by the length of the paths, also for paths that come from
-- outside and are of any length.
instance Ord (DerivPathI t) where
  compare = go EQ
    where
      -- @later@ is the order of the steps seen so far, which are the later
      -- steps of the two paths: a difference in an earlier step replaces it.
      go later (nextA :| iA) (nextB :| iB) = sameKind later iA iB nextA nextB
      go later (nextA :/ iA) (nextB :/ iB) = sameKind later iA iB nextA nextB
      go _ (nextA :/ _) (nextB :| _) = go LT nextA nextB
      go _ (nextA :| _) (nextB :/ _) = go GT nextA nextB
      go later Deriv Deriv = later
      go _ Deriv _ = LT
      go _ _ Deriv = GT
      -- Two steps of the same kind sort by their index
      sameKind later iA iB = go $! compare iA iB <> later

instance Serial DerivPath where
  deserialize = listToPath <$> getList getWord32be
  serialize = putList putWord32be . pathToList

instance Serialize DerivPath where
  put = serialize
  get = deserialize

instance Binary DerivPath where
  put = serialize
  get = deserialize

instance Serial HardPath where
  deserialize =
    maybe
      (fail "Could not decode hard path")
      return
      . toHard
      . listToPath
      =<< getList getWord32be
  serialize = putList putWord32be . pathToList

instance Serialize HardPath where
  put = serialize
  get = deserialize

instance Binary HardPath where
  put = serialize
  get = deserialize

instance Serial SoftPath where
  deserialize =
    maybe
      (fail "Could not decode soft path")
      return
      . toSoft
      . listToPath
      =<< getList getWord32be
  serialize = putList putWord32be . pathToList

instance Serialize SoftPath where
  put = serialize
  get = deserialize

instance Binary SoftPath where
  put = serialize
  get = deserialize

-- | Get the child numbers of the steps of a derivation path, from the key
-- down: each a 'KeyIndex', with the hard bit set for a hardened step. That
-- is how the binary form of a path and PSBT write it.
pathToList :: DerivPathI t -> [KeyIndex]
pathToList =
  reverse . go
  where
    go (next :| i) = hardKeyIndex i : go next
    go (next :/ i) = fromPathIndex i : go next
    go _ = []

-- | Convert a list of child numbers to a derivation path: a number with the
-- hard bit set is a hardened step. Every list of 32-bit numbers is a path, so
-- this cannot fail.
listToPath :: [KeyIndex] -> DerivPath
listToPath =
  go . reverse
  where
    go (k : ks) = case splitKeyIndex k of
      (True, i) -> go ks :| i
      (False, i) -> go ks :/ i
    go [] = Deriv

-- | Convert a derivation path to a human-readable string: each step as @\/@
-- and its index, with @'@ after the index of a hardened step, and no @m@ or
-- @M@ in front. The text is written in one pass over the steps, so it takes
-- time by the length of the path. Every text form of a path is this one: the
-- 'Show' and JSON instances of the path types and of 'ParsedPath'.
pathToStr :: DerivPathI t -> String
pathToStr =
  concatMap step . pathSteps
  where
    step (hard, i) = '/' : shows (fromPathIndex i) (if hard then "'" else "")

-- | Turn a derivation path into a hard derivation path. Will fail if the path
-- contains soft derivations.
toHard :: DerivPathI t -> Maybe HardPath
toHard p = case p of
  next :| i -> (:| i) <$> toHard next
  Deriv -> Just Deriv
  _ -> Nothing

-- | Turn a derivation path into a soft derivation path. Will fail if the path
-- has hard derivations.
toSoft :: DerivPathI t -> Maybe SoftPath
toSoft p = case p of
  next :/ i -> (:/ i) <$> toSoft next
  Deriv -> Just Deriv
  _ -> Nothing

-- | Make a derivation path generic.
toGeneric :: DerivPathI t -> DerivPath
toGeneric p = case p of
  next :/ i -> toGeneric next :/ i
  next :| i -> toGeneric next :| i
  Deriv -> Deriv

-- | Append two derivation paths together: the steps of the first, then the
-- steps of the second. The result is a mixed derivation path, whatever the
-- two paths hold. It takes time by the length of the two paths.
(++/) :: DerivPathI t1 -> DerivPathI t2 -> DerivPath
(++/) p1 p2 =
  foldl' step (toGeneric p1) (pathSteps p2)
  where
    step p (hard, i)
      | hard = p :| i
      | otherwise = p :/ i

-- | Derive a private key from a derivation path, with an error value when the
-- path cannot be followed. BIP32 stores the depth of a key in one byte, so a
-- path that leads below depth 255 has no key. That is checked before any key
-- is derived, so a path that is far too long costs nothing.
derivePath :: DerivPathI t -> XPrvKey -> Either String XPrvKey
derivePath path key = do
  checkPathDepth key.depth steps
  foldM step key steps
  where
    steps = pathSteps path
    step k (hard, i)
      | hard = hardSubKey k i
      | otherwise = prvSubKey k i

-- | Derive a public key from a soft derivation path, with an error value when
-- the path cannot be followed. See 'derivePath'.
derivePubPath :: SoftPath -> XPubKey -> Either String XPubKey
derivePubPath path key = do
  checkPathDepth key.depth steps
  foldM pubSubKey key (map snd steps)
  where
    steps = pathSteps path

-- | The steps of a path from the key down. Each step says whether it is
-- hardened, and gives its index without the hard bit.
pathSteps :: DerivPathI t -> [(Bool, PathIndex)]
pathSteps =
  reverse . go
  where
    go (next :| i) = (True, i) : go next
    go (next :/ i) = (False, i) : go next
    go Deriv = []

-- | Fail when a key at this depth has no descendant that many steps below.
checkPathDepth :: Word8 -> [a] -> Either String ()
checkPathDepth depth steps
  | length steps > 255 - fromIntegral depth = Left depthError
  | otherwise = Right ()

instance Show DerivPath where
  showsPrec d p =
    showParen (d > 10) $
      showString "DerivPath " . shows (pathToStr p)

instance Read DerivPath where
  readPrec = parens $ do
    Ident "DerivPath" <- lexP
    Read.String str <- lexP
    maybe pfail (return . (.get)) (parsePath str)

instance Show HardPath where
  showsPrec d p =
    showParen (d > 10) $
      showString "HardPath " . shows (pathToStr p)

instance Read HardPath where
  readPrec = parens $ do
    Ident "HardPath" <- lexP
    Read.String str <- lexP
    maybe pfail return $ parseHard str

instance Show SoftPath where
  showsPrec d p =
    showParen (d > 10) $
      showString "SoftPath " . shows (pathToStr p)

instance Read SoftPath where
  readPrec = parens $ do
    Ident "SoftPath" <- lexP
    Read.String str <- lexP
    maybe pfail return $ parseSoft str

instance IsString ParsedPath where
  fromString =
    fromMaybe e . parsePath
    where
      e = error "Could not parse derivation path"

instance IsString DerivPath where
  fromString =
    (.get) . fromMaybe e . parsePath
    where
      e = error "Could not parse derivation path"

instance IsString HardPath where
  fromString =
    fromMaybe e . parseHard
    where
      e = error "Could not parse hard derivation path"

instance IsString SoftPath where
  fromString =
    fromMaybe e . parseSoft
    where
      e = error "Could not parse soft derivation path"

instance FromJSON ParsedPath where
  parseJSON = withText "ParsedPath" $ \str -> case parsePath $ cs str of
    Just p -> return p
    _ -> mzero

instance FromJSON DerivPath where
  parseJSON = withText "DerivPath" $ \str -> case parsePath $ cs str of
    Just p -> return p.get
    _ -> mzero

instance FromJSON HardPath where
  parseJSON = withText "HardPath" $ \str -> case parseHard $ cs str of
    Just p -> return p
    _ -> mzero

instance FromJSON SoftPath where
  parseJSON = withText "SoftPath" $ \str -> case parseSoft $ cs str of
    Just p -> return p
    _ -> mzero

instance ToJSON (DerivPathI t) where
  toJSON = Aeson.String . cs . pathToStr
  toEncoding = string . pathToStr

instance ToJSON ParsedPath where
  toJSON (ParsedPrv p) = Aeson.String . cs . ("m" ++) . pathToStr $ p
  toJSON (ParsedPub p) = Aeson.String . cs . ("M" ++) . pathToStr $ p
  toJSON (ParsedEmpty p) = Aeson.String . cs . ("" ++) . pathToStr $ p
  toEncoding (ParsedPrv p) = text . cs . ("m" ++) . pathToStr $ p
  toEncoding (ParsedPub p) = text . cs . ("M" ++) . pathToStr $ p
  toEncoding (ParsedEmpty p) = text . cs . ("" ++) . pathToStr $ p

{- Parsing derivation paths of the form m/1/2'/3 or M/1/2'/3 -}

-- | Type for parsing derivation paths of the form @m\/1\/2'\/3@ or
-- @M\/1\/2'\/3@.
data ParsedPath
  = ParsedPrv {get :: !DerivPath}
  | ParsedPub {get :: !DerivPath}
  | ParsedEmpty {get :: !DerivPath}
  deriving (Eq, Generic, NFData)

instance Show ParsedPath where
  showsPrec d p = showParen (d > 10) $ showString "ParsedPath " . shows f
    where
      f =
        case p of
          ParsedPrv d' -> "m" <> pathToStr d'
          ParsedPub d' -> "M" <> pathToStr d'
          ParsedEmpty d' -> pathToStr d'

instance Read ParsedPath where
  readPrec = parens $ do
    Ident "ParsedPath" <- lexP
    Read.String str <- lexP
    maybe pfail return $ parsePath str

-- | Parse derivation path string for extended key.
-- Forms: @m\/0'\/2@, @M\/2\/3\/4@.
parsePath :: String -> Maybe ParsedPath
parsePath str = do
  x : xs <- Just (splitOn str)
  res <- concatBip32Segments <$> mapM parseBip32PathIndex xs
  case x of
    "m" -> Just $ ParsedPrv res
    "M" -> Just $ ParsedPub res
    "" -> Just $ ParsedEmpty res
    _ -> Nothing
  where
    -- The pieces between the slashes: the empty string and a trailing slash give an empty piece.
    splitOn s = case break (== '/') s of
      (a, []) -> [a]
      (a, _ : rest) -> a : splitOn rest

-- | Concatenate derivation path indices into a derivation path.
concatBip32Segments :: [Bip32PathIndex] -> DerivPath
concatBip32Segments = foldl' appendBip32Segment Deriv

-- | Append an extra derivation path index element into an existing path.
appendBip32Segment :: DerivPath -> Bip32PathIndex -> DerivPath
appendBip32Segment d (Bip32SoftIndex i) = d :/ i
appendBip32Segment d (Bip32HardIndex i) = d :| i

-- | Parse a BIP32 derivation path index element from a string. The element is
-- a decimal number below 2^31, followed by @'@, @h@ or @H@ for a hardened
-- index. BIP32 itself writes a hardened index with a subscript H, as in
-- @m\/0H\/1@. Bitcoin Core and the descriptors of BIP380 take @'@ and @h@
-- only, so write one of those two for text that other software reads.
-- 'pathToStr' writes @'@. The number is read as an 'Integer' so that a value
-- too large for 32 bits cannot wrap around.
parseBip32PathIndex :: String -> Maybe Bip32PathIndex
parseBip32PathIndex segment =
  case span isDigit segment of
    ("", _) -> Nothing
    (digits, "") -> Bip32SoftIndex <$> parseIndex digits
    (digits, [marker])
      | marker `elem` hardMarkers -> Bip32HardIndex <$> parseIndex digits
    _ -> Nothing
  where
    hardMarkers = "'hH" :: String
    parseIndex digits = do
      let n = foldl' (\acc c -> acc * 10 + toInteger (fromEnum c - fromEnum '0')) 0 digits :: Integer
      guard (is31Bit n)
      return (PathIndex (fromInteger n))

-- | Type for BIP32 path index element: a step of a path, hardened or soft,
-- with its index without the hard bit. 'Show' and 'Read' write the index as
-- a number, as in @Bip32HardIndex 44@.
data Bip32PathIndex
  = Bip32HardIndex PathIndex
  | Bip32SoftIndex PathIndex
  deriving (Eq, Generic, NFData)

instance Show Bip32PathIndex where
  showsPrec d (Bip32HardIndex i) =
    showParen (d > 10) $
      showString "Bip32HardIndex " . shows (fromPathIndex i)
  showsPrec d (Bip32SoftIndex i) =
    showParen (d > 10) $
      showString "Bip32SoftIndex " . shows (fromPathIndex i)

instance Read Bip32PathIndex where
  readPrec = h <|> s
    where
      h =
        parens $ do
          Ident "Bip32HardIndex" <- lexP
          Number n <- lexP
          maybe pfail (fmap Bip32HardIndex . readIndex) (numberToInteger n)
      s =
        parens $ do
          Ident "Bip32SoftIndex" <- lexP
          Number n <- lexP
          maybe pfail (fmap Bip32SoftIndex . readIndex) (numberToInteger n)

-- | Read a derivation index that was lexed as a number, refusing values that
-- do not fit in 31 bits instead of wrapping them around.
readIndex :: Integer -> ReadPrec PathIndex
readIndex i
  | is31Bit i = return (PathIndex (fromInteger i))
  | otherwise = pfail

-- | Test whether the number could be a valid BIP32 derivation index.
is31Bit :: (Integral a) => a -> Bool
is31Bit i = i >= 0 && i < 0x80000000

-- | Helper function to parse a hard path.
parseHard :: String -> Maybe HardPath
parseHard = toHard . (.get) <=< parsePath

-- | Helper function to parse a soft path.
parseSoft :: String -> Maybe SoftPath
parseSoft = toSoft . (.get) <=< parsePath

-- | Data type representing a private or public key with its respective network.
data XKey n
  = XPrv
      { xprv :: !XPrvKey,
        net :: !(Network n)
      }
  | XPub
      { xpub :: !XPubKey,
        net :: !(Network n)
      }
  deriving (Show, Eq, Generic, NFData)

-- | Apply a parsed path to an extended key to derive the new key defined in the
-- path. If the path starts with /m/, a private key will be returned and if the
-- path starts with /M/, a public key will be returned. Private derivations on a
-- public key, public derivations with a hard segment, and a path that leads
-- below depth 255 return an error value. The function does not throw.
applyPath :: ParsedPath -> XKey n -> Either String (XKey n)
applyPath path key =
  first ("applyPath: " <>) $
    case (path, key) of
      (ParsedPrv _, XPrv k n) -> (`XPrv` n) <$> derivePrv k
      (ParsedPrv _, XPub {}) -> Left "Invalid public key"
      (ParsedPub _, XPrv k n) -> (`XPub` n) . deriveXPubKey <$> derivePrv k
      (ParsedPub _, XPub k n) -> (`XPub` n) <$> derivePub k
      -- For empty parsed paths, we take a hint from the provided key
      (ParsedEmpty _, XPrv k n) -> (`XPrv` n) <$> derivePrv k
      (ParsedEmpty _, XPub k n) -> (`XPub` n) <$> derivePub k
  where
    derivePrv = derivePath path.get
    derivePub k = do
      soft <- maybeToEither "Invalid hard derivation" (toSoft path.get)
      derivePubPath soft k

{- Helpers for derivation paths and addresses -}

-- | Derive an address from a given parent path. 'Left' as 'derivePubPath' and
-- 'deriveAddr' give it: the key of the address is one step below the end of
-- the path, so the path must end at depth 254 at most.
derivePathAddr :: XPubKey -> SoftPath -> PathIndex -> Either String (Address n, PubKey)
derivePathAddr key path i = derivePubPath path key >>= (`deriveAddr` i)

-- | List, to the last index, of all addresses derived from a given parent path and starting
-- from the given offset index. Fails as 'derivePathAddr' does, and lists as
-- 'deriveAddrs' does.
derivePathAddrs ::
  XPubKey -> SoftPath -> PathIndex -> Either String [(Address n, PubKey, PathIndex)]
derivePathAddrs key path i = derivePubPath path key >>= (`deriveAddrs` i)

-- | Derive a multisig address from a given parent path. The number of required
-- signatures (m in m of n) is also needed. Fails as 'deriveMSAddr' does, and
-- when a key cannot follow the path, as 'derivePubPath' does. The key of an
-- address is one step below the end of the path, so the path must end at
-- depth 254 at most.
derivePathMSAddr ::
  [XPubKey] ->
  SoftPath ->
  Int ->
  PathIndex ->
  Either String (Address n, RedeemScript)
derivePathMSAddr keys path m i = do
  parents <- mapM (derivePubPath path) keys
  deriveMSAddr parents m i

-- | List, to the last index, of all multisig addresses derived from a given parent path and
-- starting from the given offset index. The number of required signatures
-- (m in m of n) is also needed. Fails as 'derivePathMSAddr' does, and lists
-- as 'deriveMSAddrs' does. The keys below the path are derived once, not
-- once for each address.
derivePathMSAddrs ::
  [XPubKey] ->
  SoftPath ->
  Int ->
  PathIndex ->
  Either String [(Address n, RedeemScript, PathIndex)]
derivePathMSAddrs keys path m start = do
  parents <- mapM (derivePubPath path) keys
  deriveMSAddrs parents m start

{- Utilities for extended keys -}

-- | De-serialize HDW-specific private key.
getPadPrvKey :: (MonadGet m) => m SecKey
getPadPrvKey = do
  pad <- getWord8
  unless (pad == 0x00) $ fail "Private key must be padded with 0x00"
  bs <- getByteString 32
  case decodeSecKey bs of
    Nothing -> fail "Secret key is zero or not below the curve order"
    Just x -> return x

-- | Serialize HDW-specific private key.
putPadPrvKey :: (MonadPut m) => SecKey -> m ()
putPadPrvKey p = putWord8 0x00 >> putByteString p.get

bsPadPrvKey :: SecKey -> ByteString
bsPadPrvKey = runPutS . putPadPrvKey
