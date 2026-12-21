{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE FlexibleInstances #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE PatternSynonyms #-}
{-# LANGUAGE RankNTypes #-}
{-# LANGUAGE RoleAnnotations #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE StandaloneDeriving #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE TypeFamilies #-}
{-# LANGUAGE TypeOperators #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Address
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Base58, CashAddr and Bech32 address serialization support.
module Haskoin.Address
  ( -- * Addresses
    Address
      ( PubKeyAddress,
        ScriptAddress,
        WitnessPubKeyAddress,
        WitnessScriptAddress,
        WitnessAddress,
        Script32Address,
        CashAddress
      ),
    isPubKeyAddress,
    isScriptAddress,
    isWitnessAddress,
    isWitnessPubKeyAddress,
    isWitnessScriptAddress,
    isScript32Address,
    isCashAddress,
    pubKeyAddress,
    scriptAddress,
    witnessAddress,
    witnessPubKeyAddress,
    witnessScriptAddress,
    script32Address,
    cashAddress,
    tokenAwareAddress,
    plainAddress,
    addressHash160,
    addressHash256,
    addressVersion,
    addressBytes,
    addrToText,
    addrToUtf8,
    addrBuilder,
    addrJson,
    addrJsonBytes,
    addrToBase58,
    addrToBech32,
    addrToCash,
    textToAddr,
    bech32ToAddr,
    cashToAddr,
    base58ToAddr,
    pubKeyHash,
    pubKeyAddr,
    pubKeyWitnessAddr,
    pubKeyCompatWitnessAddr,
    p2pkhAddr,
    p2wpkhAddr,
    p2shAddr,
    p2wshAddr,
    p2trAddr,
    p2shP2wpkhAddr,
    inputAddress,
    outputAddress,
    addressToScript,
    addressToScriptBS,
    addressToOutput,
    payToScriptAddress,
    payToWitnessScriptAddress,
    payToNestedScriptAddress,
    scriptToAddress,
    scriptToAddressBS,
    module Haskoin.Address.Base58,
    module Haskoin.Address.Bech32,
    module Haskoin.Address.CashAddr,
  )
where

import Control.Applicative (Alternative ((<|>)))
import Control.DeepSeq (NFData (..))
import Control.Monad (guard, mfilter, when, (<=<))
import Crypto.Secp256k1 (PubKey, exportXOnlyPubKey)
import Data.Aeson (FromJSON (..), ToJSON (..), withText)
import Data.Aeson.Encoding (unsafeToEncoding)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Builder (Builder)
import Data.ByteString.Builder.Prim (primBounded)
import Data.ByteString.Builder.Prim.Internal (boundedPrim)
import Data.ByteString.Short (ShortByteString)
import Data.ByteString.Short qualified as SBS
import Data.Hashable (Hashable (hashWithSalt))
import Data.List.NonEmpty (NonEmpty (..))
import Data.List.NonEmpty qualified as NE
import Data.Maybe (isJust)
import Data.Persist (Get, Persist (..), Put, getBE, getByteString, putBE, putByteString, runGet, runPut)
import Data.Proxy (Proxy (..))
import Data.Semigroup (Max (..), sconcat)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word64, Word8)
import Foreign.Ptr (plusPtr)
import Foreign.Storable (pokeByteOff)
import GHC.Read (expectP)
import GHC.Records (HasField)
import Haskoin.Address.Base58
import Haskoin.Address.Bech32
import Haskoin.Address.CashAddr
import Haskoin.Address.Writer
import Haskoin.Crypto.Hash
import Haskoin.Crypto.Keys.Common
import Haskoin.Network.Constants (KnownNetwork (..), onChain)
import Haskoin.Network.Data
import Haskoin.Script.CashToken (hasTokenPrefix, splitTokenData)
import Haskoin.Script.Common
import Haskoin.Script.Standard
import Haskoin.Util
import Text.Read
  ( Lexeme (Ident, Punc),
    Read (readListPrec, readPrec),
    ReadPrec,
    lexP,
    parens,
    pfail,
    prec,
    readListPrecDefault,
    reset,
  )

-- | Address format for Bitcoin and Bitcoin Cash, of network @n@.
--
-- The kinds of address that one chain has and the other has not carry the
-- chain in their constructor: a SegWit address needs @'ChainOf' n ~
-- ''Bitcoin'@, a P2SH32 address and the other CashAddr kinds @'ChainOf' n ~
-- ''BitcoinCash'@. So no value is of a kind its network does not have, and
-- 'addrToText' is total.
--
-- The 'WitnessAddress' and 'CashAddress' patterns can only be used to match.
-- Build those addresses with 'witnessAddress' and 'cashAddress', which check
-- the version and the payload length, and which return the dedicated
-- constructor when one exists. This keeps every address with a single
-- representation, so two addresses with the same text are always equal.
--
-- Two different addresses can still pay the same script. A token-aware
-- CashAddr (type 2 or 3) locks coins with the script of its plain form (type
-- 0 or 1), and the two are not equal. To find what an address was paid, look
-- it up by the script of 'addressToOutput', not by the address.
type role Address nominal

data Address (n :: Net) where
  -- | pay to public key hash (regular)
  PubKeyAddress ::
    { -- | RIPEMD160 hash of public key's SHA256 hash
      hash160 :: !Hash160
    } ->
    Address n
  -- | pay to script hash (160-bit)
  ScriptAddress ::
    { -- | RIPEMD160 hash of script's SHA256 hash
      hash160 :: !Hash160
    } ->
    Address n
  -- | pay to witness public key hash
  WitnessPubKeyAddress ::
    (ChainOf n ~ 'Bitcoin) =>
    { -- | RIPEMD160 hash of public key's SHA256 hash
      hash160 :: !Hash160
    } ->
    Address n
  -- | pay to witness script hash
  WitnessScriptAddress ::
    (ChainOf n ~ 'Bitcoin) =>
    { -- | HASH256 hash of script
      hash256 :: !Hash256
    } ->
    Address n
  -- | SegWit address with a witness version other than zero, such as
  -- Taproot. The version is between 1 and 16 and the program is between 2
  -- and 40 bytes long.
  OtherWitnessAddress ::
    (ChainOf n ~ 'Bitcoin) =>
    { version :: !Word8,
      bytes :: !ByteString
    } ->
    Address n
  -- | pay to script hash (256-bit)
  Script32Address ::
    (ChainOf n ~ 'BitcoinCash) =>
    { -- | HASH256 hash of script
      hash256 :: !Hash256
    } ->
    Address n
  -- | CashAddr with a type or hash size that has no dedicated constructor.
  -- Token-aware addresses have type 2 (P2PKH) or 3 (P2SH). The type is
  -- below 16 and the hash has one of the sizes the standard allows.
  OtherCashAddress ::
    (ChainOf n ~ 'BitcoinCash) =>
    { version :: !Word8,
      bytes :: !ByteString
    } ->
    Address n

deriving instance Eq (Address n)

deriving instance Ord (Address n)

deriving instance Show (Address n)

-- | The kind of an address, as the binary form writes it: what sets apart
-- two addresses of the same bytes.
addressTag :: Address n -> Word8
addressTag = \case
  PubKeyAddress {} -> 0x00
  ScriptAddress {} -> 0x01
  WitnessPubKeyAddress {} -> 0x02
  WitnessScriptAddress {} -> 0x03
  OtherWitnessAddress {} -> 0x04
  Script32Address {} -> 0x05
  OtherCashAddress {} -> 0x06

instance Hashable (Address n) where
  hashWithSalt salt a = hashWithSalt salt (addressTag a, addressVersion a, addressBytes a)

-- | Every field is strict and in normal form once evaluated.
instance NFData (Address n) where
  rnf a = a `seq` ()

-- | Reads the text that 'Show' writes, for a kind that the network has. The
-- two generic kinds go through 'witnessAddress' and 'cashAddress', so a
-- version or a length that those refuse does not read, and neither does a
-- value that has a dedicated constructor.
instance (KnownNetwork n) => Read (Address n) where
  readPrec =
    parens . prec 11 $ do
      Ident name <- lexP
      expectP (Punc "{")
      addr <- case name of
        "PubKeyAddress" -> PubKeyAddress <$> field "hash160"
        "ScriptAddress" -> ScriptAddress <$> field "hash160"
        _ -> onChain (network :: Network n) (bitcoin name) (bitcoinCash name)
      expectP (Punc "}")
      return addr
    where
      bitcoin :: (ChainOf n ~ 'Bitcoin) => String -> ReadPrec (Address n)
      bitcoin = \case
        "WitnessPubKeyAddress" -> WitnessPubKeyAddress <$> field "hash160"
        "WitnessScriptAddress" -> WitnessScriptAddress <$> field "hash256"
        "OtherWitnessAddress" -> generic isWitnessAddress witnessAddress
        _ -> pfail
      bitcoinCash :: (ChainOf n ~ 'BitcoinCash) => String -> ReadPrec (Address n)
      bitcoinCash = \case
        "Script32Address" -> Script32Address <$> field "hash256"
        "OtherCashAddress" -> generic isCashAddress cashAddress
        _ -> pfail
      field :: (Read a) => String -> ReadPrec a
      field name = do
        expectP (Ident name)
        expectP (Punc "=")
        reset readPrec
      generic ::
        (Address n -> Bool) ->
        (Word8 -> ByteString -> Maybe (Address n)) ->
        ReadPrec (Address n)
      generic isKind build = do
        v <- field "version"
        expectP (Punc ",")
        b <- field "bytes"
        maybe pfail return (mfilter isKind (build v b))
  readListPrec = readListPrecDefault

-- | Match a SegWit address with a witness version other than zero. Use
-- 'witnessAddress' to build one.
pattern WitnessAddress :: () => (ChainOf n ~ 'Bitcoin) => Word8 -> ByteString -> Address n
pattern WitnessAddress v d <- OtherWitnessAddress v d

-- | Match a CashAddr that has no dedicated constructor, such as a token-aware
-- address. Use 'cashAddress' to build one.
pattern CashAddress :: () => (ChainOf n ~ 'BitcoinCash) => Word8 -> ByteString -> Address n
pattern CashAddress v d <- OtherCashAddress v d

{-# COMPLETE
  PubKeyAddress,
  ScriptAddress,
  WitnessPubKeyAddress,
  WitnessScriptAddress,
  WitnessAddress,
  Script32Address,
  CashAddress
  #-}

-- | Highest witness version defined by BIP-141.
maxWitnessVersion :: Word8
maxWitnessVersion = 16

-- | Witness program length limits from BIP-141.
minWitnessProgramLength, maxWitnessProgramLength :: Int
minWitnessProgramLength = 2
maxWitnessProgramLength = 40

-- | Highest CashAddr type. The type byte holds the type in four bits.
maxCashAddrType :: Word8
maxCashAddrType = 15

-- | Hash sizes that the CashAddr version byte can describe. The type says
-- that there is one at least, so that the largest needs no default.
cashAddrHashLengths :: NonEmpty Int
cashAddrHashLengths = 20 :| [24, 28, 32, 40, 48, 56, 64]

-- | CashAddr types for token-aware addresses, introduced with CashTokens.
-- They lock coins with the same script as the plain P2PKH and P2SH types.
-- The type only tells the sender that the receiver can handle tokens.
tokenPubKeyType, tokenScriptType :: Word8
tokenPubKeyType = 2
tokenScriptType = 3

-- | Binary form of the 'Address' type is not standard.
-- Do not expect other other software to understand these.
-- Use text format or output scripts for exchange.
--
-- The form is the same on every network, and does not hold the network:
-- reading it as an address of the wrong chain fails on a kind that the
-- chain does not have, but reading a Bitcoin address as one of testnet
-- does not.
instance (KnownNetwork n) => Persist (Address n) where
  put a = do
    put @Word8 (addressTag a)
    case a of
      PubKeyAddress k -> put k
      ScriptAddress s -> put s
      WitnessPubKeyAddress h -> put h
      WitnessScriptAddress s -> put s
      OtherWitnessAddress v d -> do
        put @Word8 v
        putSized d
      Script32Address s -> put s
      OtherCashAddress v d -> do
        put @Word8 v
        putSized d
  {-# INLINEABLE put #-}

  get =
    get @Word8 >>= \case
      0x00 -> PubKeyAddress <$> get
      0x01 -> ScriptAddress <$> get
      0x02 -> bitcoin $ WitnessPubKeyAddress <$> get
      0x03 -> bitcoin $ WitnessScriptAddress <$> get
      0x04 -> bitcoin $ do
        v <- get @Word8
        d <- getSized maxWitnessProgramLength
        checked "SegWit" (witnessAddress v d)
      0x05 -> bitcoinCash $ Script32Address <$> get
      0x06 -> bitcoinCash $ do
        v <- get @Word8
        d <- getSized (getMax (sconcat (NE.map Max cashAddrHashLengths)))
        checked "CashAddr" (cashAddress v d)
      b ->
        fail . T.unpack $
          "Could not decode address type byte: "
            <> encodeHex (B.singleton b)
    where
      checked kind = maybe (fail ("Invalid " <> kind <> " address")) return
      net = network :: Network n
      bitcoin :: ((ChainOf n ~ 'Bitcoin) => Get (Address n)) -> Get (Address n)
      bitcoin m = onChain net m (fail ("No SegWit address on " <> net.name))
      bitcoinCash :: ((ChainOf n ~ 'BitcoinCash) => Get (Address n)) -> Get (Address n)
      bitcoinCash m = onChain net (fail ("No CashAddr address of this kind on " <> net.name)) m
  {-# INLINEABLE get #-}

-- | Write bytes behind their length. The length is a 64-bit word, as the
-- serialisation format fixes.
putSized :: ByteString -> Put ()
putSized d = do
  putBE @Word64 (fromIntegral (B.length d))
  putByteString d
{-# INLINEABLE putSized #-}

-- | Read bytes written by 'putSized'. The length is checked against a maximum
-- while it is still a 64-bit word, so a corrupt or hostile length can neither
-- overflow an 'Int' nor ask for a huge allocation.
getSized :: Int -> Get ByteString
getSized maxLen = do
  n <- getBE @Word64
  when (n > fromIntegral maxLen) $ fail "Address payload too long"
  getByteString (fromIntegral n)
{-# INLINEABLE getSized #-}

-- | The text of the address as a JSON string.
instance (KnownNetwork n) => ToJSON (Address n) where
  toEncoding = unsafeToEncoding . addrJson

  toJSON = encodingToValue . toEncoding

-- | A string that 'textToAddr' reads on the network.
instance (KnownNetwork n) => FromJSON (Address n) where
  parseJSON =
    withText "address" $ \t ->
      case textToAddr t of
        Nothing -> fail "could not decode address"
        Just x -> return x

-- | 'Address' pays to a public key hash.
isPubKeyAddress :: Address n -> Bool
isPubKeyAddress PubKeyAddress {} = True
isPubKeyAddress _ = False

-- | 'Address' pays to a 160-bit script hash.
isScriptAddress :: Address n -> Bool
isScriptAddress ScriptAddress {} = True
isScriptAddress _ = False

-- | 'Address' pays to a witness public key hash.
isWitnessPubKeyAddress :: Address n -> Bool
isWitnessPubKeyAddress WitnessPubKeyAddress {} = True
isWitnessPubKeyAddress _ = False

-- | 'Address' pays to witness script hash.
isWitnessScriptAddress :: Address n -> Bool
isWitnessScriptAddress WitnessScriptAddress {} = True
isWitnessScriptAddress _ = False

-- | 'Address' is another type of SegWit address, not covered above.
isWitnessAddress :: Address n -> Bool
isWitnessAddress OtherWitnessAddress {} = True
isWitnessAddress _ = False

-- | 'Address' pays to a 256-bit script hash.
isScript32Address :: Address n -> Bool
isScript32Address Script32Address {} = True
isScript32Address _ = False

-- | 'Address' is another type of CashAddr, not covered above.
isCashAddress :: Address n -> Bool
isCashAddress OtherCashAddress {} = True
isCashAddress _ = False

-- | Smart constructor for P2PKH address.
pubKeyAddress :: Hash160 -> Address n
pubKeyAddress = PubKeyAddress

-- | Smart constructor for P2SH address.
scriptAddress :: Hash160 -> Address n
scriptAddress = ScriptAddress

-- | Smart constructor for P2WPKH address.
witnessPubKeyAddress :: (ChainOf n ~ 'Bitcoin) => Hash160 -> Address n
witnessPubKeyAddress = WitnessPubKeyAddress

-- | Smart constructor for P2WSH address.
witnessScriptAddress :: (ChainOf n ~ 'Bitcoin) => Hash256 -> Address n
witnessScriptAddress = WitnessScriptAddress

-- | Smart constructor for a SegWit address from its witness version and
-- program. Version zero programs must be 20 or 32 bytes long and become
-- 'WitnessPubKeyAddress' or 'WitnessScriptAddress'. Other versions keep the
-- program as it is, as long as it is between 2 and 40 bytes long.
witnessAddress :: (ChainOf n ~ 'Bitcoin) => Word8 -> ByteString -> Maybe (Address n)
witnessAddress v bs = do
  guard $ v <= maxWitnessVersion
  guard $ B.length bs >= minWitnessProgramLength
  guard $ B.length bs <= maxWitnessProgramLength
  if v == 0
    then case B.length bs of
      20 -> WitnessPubKeyAddress <$> decodeHash bs
      32 -> WitnessScriptAddress <$> decodeHash bs
      _ -> Nothing
    else return $ OtherWitnessAddress v bs

-- | Smart constructor for P2SH32 address.
script32Address :: (ChainOf n ~ 'BitcoinCash) => Hash256 -> Address n
script32Address = Script32Address

-- | Smart constructor for a CashAddr from its type and hash. P2PKH and P2SH
-- types with a 20-byte hash become 'PubKeyAddress' and 'ScriptAddress', and
-- the P2SH type with a 32-byte hash becomes 'Script32Address'. Every other
-- combination that the standard allows is kept as it is.
cashAddress :: (ChainOf n ~ 'BitcoinCash) => Word8 -> ByteString -> Maybe (Address n)
cashAddress v b = do
  guard $ v <= maxCashAddrType
  guard $ B.length b `elem` cashAddrHashLengths
  case (v, B.length b) of
    (0, 20) -> PubKeyAddress <$> decodeHash b
    (1, 20) -> ScriptAddress <$> decodeHash b
    (1, 32) -> Script32Address <$> decodeHash b
    _ -> return $ OtherCashAddress v b

-- | The token-aware form of an address of Bitcoin Cash: CashAddr type 2 for
-- a P2PKH address, type 3 for a P2SH or P2SH32 address. A token-aware
-- address is its own token-aware form. 'Nothing' for any other address,
-- which has no such form.
--
-- CashTokens added these types so that a wallet can tell a sender that it
-- knows about tokens: software that does not would burn tokens sent to it,
-- by spending the coins without carrying the tokens over. Both forms lock
-- coins with the same script, so the token-aware form changes nothing on the
-- chain, only what a sender is told it may send.
--
-- Use it to show the address of an output that holds tokens, or to give a
-- token wallet an address to receive at. 'scriptToAddressBS' returns the
-- plain form for every output, with or without tokens; see there why.
--
-- Bitcoin has no token-aware addresses, and the type says so. On Bitcoin
-- Cash the text starts with @z@ for type 2 and @r@ for type 3 with a 32-byte
-- hash.
tokenAwareAddress :: (ChainOf n ~ 'BitcoinCash) => Address n -> Maybe (Address n)
tokenAwareAddress = \case
  PubKeyAddress h -> cashAddress tokenPubKeyType (hashBytes h)
  ScriptAddress h -> cashAddress tokenScriptType (hashBytes h)
  Script32Address h -> cashAddress tokenScriptType (hashBytes h)
  a@(OtherCashAddress v b)
    | isJust (cashAddressOutput v b) -> Just a
  _ -> Nothing

-- | The plain form of a token-aware address: the inverse of
-- 'tokenAwareAddress'. Every other address is returned as it is.
--
-- Two addresses that lock coins with the same script are different values,
-- so @plainAddress@ is how to put a token-aware address that a user gives
-- next to the addresses that 'scriptToAddressBS' returns, for instance to
-- look up its balance.
plainAddress :: Address n -> Address n
plainAddress = \case
  a@(OtherCashAddress v b)
    | v == tokenPubKeyType && len == 20 -> maybe a PubKeyAddress (decodeHash b)
    | v == tokenScriptType && len == 20 -> maybe a ScriptAddress (decodeHash b)
    | v == tokenScriptType && len == 32 -> maybe a Script32Address (decodeHash b)
    where
      len = B.length b
  a -> a

-- | Read a hash from bytes of the right length.
decodeHash :: (Persist a) => ByteString -> Maybe a
decodeHash = eitherToMaybe . runGet get

-- | The 160-bit hash an address pays to, if it pays to one. Token-aware
-- CashAddr addresses pay to the same hash as their plain counterparts.
addressHash160 :: Address n -> Maybe Hash160
addressHash160 = \case
  PubKeyAddress h -> Just h
  ScriptAddress h -> Just h
  WitnessPubKeyAddress h -> Just h
  OtherCashAddress v b
    | (v == tokenPubKeyType || v == tokenScriptType) && B.length b == 20 ->
        decodeHash b
  _ -> Nothing

-- | The 256-bit hash an address pays to, if it pays to one. Token-aware
-- CashAddr addresses pay to the same hash as their plain counterparts.
addressHash256 :: Address n -> Maybe Hash256
addressHash256 = \case
  WitnessScriptAddress h -> Just h
  Script32Address h -> Just h
  OtherCashAddress v b
    | v == tokenScriptType && B.length b == 32 ->
        decodeHash b
  _ -> Nothing

-- | The witness version of a SegWit address, or the CashAddr type of any
-- other address.
addressVersion :: Address n -> Word8
addressVersion = \case
  PubKeyAddress _ -> 0
  ScriptAddress _ -> 1
  WitnessPubKeyAddress _ -> 0
  WitnessScriptAddress _ -> 0
  OtherWitnessAddress v _ -> v
  Script32Address _ -> 1
  OtherCashAddress v _ -> v

-- | The hash or witness program of an address, without any prefix.
addressBytes :: Address n -> ByteString
addressBytes = \case
  PubKeyAddress h -> hashBytes h
  ScriptAddress h -> hashBytes h
  WitnessPubKeyAddress h -> hashBytes h
  WitnessScriptAddress h -> hashBytes h
  OtherWitnessAddress _ b -> b
  Script32Address h -> hashBytes h
  OtherCashAddress _ b -> b

-- | Raw bytes of a hash.
hashBytes :: (HasField "get" h ShortByteString) => h -> ByteString
hashBytes h = SBS.fromShort h.get

-- | Convert address to human-readable string: CashAddr on Bitcoin Cash, and
-- 'Base58' or t'Bech32' on Bitcoin. Total: every address of the type has a
-- text on its network.
--
-- The text is written straight into a buffer, then copied once into the
-- 'Text'. 'addrToUtf8', 'addrBuilder', 'addrJson' and 'addrJsonBytes' write
-- the same characters into a 'ByteString' or a 'Builder', with no 'Text' in
-- between. The text is ASCII, so its UTF-8 bytes are its characters.
addrToText :: forall n. (KnownNetwork n) => Address n -> Text
addrToText a = writtenText (addrBound (Proxy @n)) (addrWriter a)

-- | The text of an address ('addrToText') as UTF-8 bytes.
addrToUtf8 :: forall n. (KnownNetwork n) => Address n -> ByteString
addrToUtf8 a = writtenBytes (addrBound (Proxy @n)) (addrWriter a)

-- | The text of an address ('addrToText'), written straight into the buffer
-- of the 'Builder'.
addrBuilder :: forall n. (KnownNetwork n) => Address n -> Builder
addrBuilder = primBounded (boundedPrim (addrBound (Proxy @n)) addrWriter)

-- | The text of an address as a JSON string, between double quotes, written
-- straight into the buffer of the 'Builder'. No character of an address
-- needs an escape. 'toEncoding' of the 'ToJSON' instance is this.
addrJson :: forall n. (KnownNetwork n) => Address n -> Builder
addrJson = primBounded (boundedPrim (addrBound (Proxy @n) + 2) (quoted . addrWriter))

-- | The text of an address as a JSON string ('addrJson'), in a strict
-- 'ByteString', for a server that keeps the JSON of an address to write it
-- many times.
addrJsonBytes :: forall n. (KnownNetwork n) => Address n -> ByteString
addrJsonBytes a = writtenBytes (addrBound (Proxy @n) + 2) (quoted (addrWriter a))

-- | A writer between double quotes.
quoted :: Writer -> Writer
quoted write at = do
  pokeByteOff at 0 (34 :: Word8)
  end <- write (at `plusPtr` 1)
  pokeByteOff end 0 (34 :: Word8)
  pure (end `plusPtr` 1)
{-# INLINE quoted #-}

-- | The most characters of the text of an address of the network: a
-- legacy address has at most 35, a SegWit address the human-readable part
-- and at most 72, and a CashAddr the prefix and at most 113.
addrBound :: forall n proxy. (KnownNetwork n) => proxy n -> Int
addrBound _ = case net.params of
  BitcoinParams hrp -> max (base58Bound 25) (segWitBound hrp 40)
  BitcoinCashParams {} -> cashAddrBound (cashPrefix net) 65
  where
    net = network :: Network n

-- | Writes the text of an address ('addrToText'): at most 'addrBound'
-- characters.
addrWriter :: forall n. (KnownNetwork n) => Address n -> Writer
addrWriter a = case net.params of
  BitcoinParams hrp -> case a of
    PubKeyAddress h -> legacyWriter net.addrPrefix h.get
    ScriptAddress h -> legacyWriter net.scriptPrefix h.get
    WitnessPubKeyAddress h -> pokeSegWit hrp 0 (SBS.length h.get) (fillShort h.get)
    WitnessScriptAddress h -> pokeSegWit hrp 0 (SBS.length h.get) (fillShort h.get)
    OtherWitnessAddress v d -> pokeSegWit hrp v (B.length d) (fillBytes d)
  BitcoinCashParams {} -> cashWriter a
  where
    net = network :: Network n
{-# INLINEABLE addrWriter #-}

-- | Writes the legacy text of a version byte and a hash: at most 'base58Bound'
-- of the length of the hash plus 5 characters.
legacyWriter :: Word8 -> ShortByteString -> Writer
legacyWriter version hash = pokeBase58Check (size + 1) $ \at -> do
  pokeByteOff at 0 version
  fillShort hash (at `plusPtr` 1)
  where
    size = SBS.length hash

-- | Writes the CashAddr of an address: 'cashAddrBound' of the prefix and of
-- the length of the payload, the version byte included.
cashWriter :: forall n. (KnownNetwork n, ChainOf n ~ 'BitcoinCash) => Address n -> Writer
cashWriter a = bitcoinCashOnly a $ case a of
  PubKeyAddress h -> cash 0 (SBS.length h.get) (fillShort h.get)
  ScriptAddress h -> cash 1 (SBS.length h.get) (fillShort h.get)
  Script32Address h -> cash 1 (SBS.length h.get) (fillShort h.get)
  OtherCashAddress v b -> cash v (B.length b) (fillBytes b)
  where
    -- the version byte, then the payload
    cash v size fill =
      let versionByte = invariant "CashAddr" (encodeVersionByte v size)
       in pokeCashAddr (cashPrefix (network :: Network n)) (size + 1) $ \at -> do
            pokeByteOff at 0 versionByte
            fill (at `plusPtr` 1)

-- | The CashAddr prefix of a Bitcoin Cash network.
cashPrefix :: Network n -> Text
cashPrefix net = invariant "CashAddr" net.cashAddrPrefix

-- | A value that exists for every address that the constructors of
-- t'Address' allow. A failure is a bug of this module.
invariant :: String -> Maybe a -> a
invariant kind = \case
  Just x -> x
  Nothing -> error ("Haskoin.Address: invalid " <> kind <> " address")

-- | Encode an address in the legacy 'Base58' format of the network: a P2PKH
-- or a P2SH address on every network, and a P2SH32 address on the Bitcoin
-- Cash networks. Other address kinds have no 'Base58' form.
--
-- The format works on the Bitcoin Cash networks for software that still
-- needs it there. Prefer 'addrToCash' where there is a choice: CashAddr is
-- the format of the specification.
--
-- No specification gives a legacy form to a P2SH32 address. The one written
-- here is that of Bitcoin Cash Node, which writes it with @-usecashaddr=0@
-- and reads it: the version byte of a script address, then the 32 bytes of
-- the hash. The text has 50 or 51 characters, where the other legacy
-- addresses have at most 35. Software that knows only those refuses it.
addrToBase58 :: forall n. (KnownNetwork n) => Address n -> Maybe Base58
addrToBase58 = \case
  PubKeyAddress h -> Just $ legacy net.addrPrefix h.get
  ScriptAddress h -> Just $ legacy net.scriptPrefix h.get
  Script32Address h -> Just $ legacy net.scriptPrefix h.get
  _ -> Nothing
  where
    net = network :: Network n
    legacy version hash = writtenText (base58Bound (SBS.length hash + 5)) (legacyWriter version hash)

-- | Encode a SegWit address in the v'Bech32' or 'Bech32m' format of the
-- network. Fails for other address kinds.
addrToBech32 :: forall n. (KnownNetwork n, ChainOf n ~ 'Bitcoin) => Address n -> Maybe Bech32
addrToBech32 a = bitcoinOnly a $ case a of
  WitnessPubKeyAddress _ -> Just (addrToText a)
  WitnessScriptAddress _ -> Just (addrToText a)
  OtherWitnessAddress _ _ -> Just (addrToText a)
  _ -> Nothing

-- | Encode an address in the 'CashAddr' format of the network. Total: every
-- address of a Bitcoin Cash network has one.
addrToCash :: forall n. (KnownNetwork n, ChainOf n ~ 'BitcoinCash) => Address n -> CashAddr
addrToCash a = bitcoinCashOnly a (addrToText a)

-- | Parse 'Base58', t'Bech32' or 'CashAddr' address, depending on network.
-- A Bitcoin Cash network reads CashAddr and the legacy 'Base58' form, that
-- of a P2SH32 address included ('addrToBase58').
--
-- The text must be the address and nothing else. White space around it is
-- refused, where Bitcoin Core skips it around a 'Base58' address, so trim
-- text that comes from a user.
--
-- A result is a well-formed address of the network. It is not always one
-- that can be paid. A CashAddr of a type above 3, or with a hash that is not
-- 20 or 32 bytes long, decodes to an address that has no output script, and
-- Bitcoin Cash Node refuses it as a destination. 'addressToOutput' tells:
-- it gives 'Nothing' for those.
textToAddr :: (KnownNetwork n) => Text -> Maybe (Address n)
textToAddr txt =
  cashToAddr txt <|> bech32ToAddr txt <|> base58ToAddr txt

-- | Parse a CashAddr of the network, with or without its prefix, as
-- 'cashAddrDecode' reads it. 'Nothing' on a network without CashAddr, and
-- for text that is not a CashAddr of the network. One of the three readers
-- that 'textToAddr' tries.
cashToAddr :: forall n. (KnownNetwork n) => Text -> Maybe (Address n)
cashToAddr txt = onChain net Nothing (uncurry cashAddress =<< cashAddrDecode net txt)
  where
    net = network :: Network n

-- | Parse a SegWit address in the Bech32 or Bech32m format of the network,
-- as 'segwitDecode' reads it, which checks that the checksum is the one
-- that the witness version must use (BIP 350). 'Nothing' on a network
-- without SegWit. One of the three readers that 'textToAddr' tries.
bech32ToAddr :: forall n. (KnownNetwork n) => Text -> Maybe (Address n)
bech32ToAddr txt = case (network :: Network n).params of
  BitcoinParams hrp -> do
    (ver, prog) <- segwitDecode hrp txt
    witnessAddress ver prog
  BitcoinCashParams {} -> Nothing

-- | Parse an address in the legacy 'Base58' format of the network: what
-- 'addrToBase58' writes there. That is a P2PKH or a P2SH address on every
-- network, and a P2SH32 address on the Bitcoin Cash networks, in the form
-- that Bitcoin Cash Node reads.
base58ToAddr :: (KnownNetwork n) => Text -> Maybe (Address n)
base58ToAddr txt = do
  guard $ T.length txt <= maxBase58AddressLength
  (version, hash) <- B.uncons =<< decodeBase58Check txt
  legacyAddress version hash

-- | The longest 'Base58' address. Longer strings are rejected before any
-- decoding, since the time to decode grows with the square of the length.
--
-- The longest address is a P2SH32 address of Bitcoin Cash. It holds 37
-- bytes: a version byte, a 32-byte hash and a 4-byte checksum. That never
-- takes more than 51 digits, because 58^51 is larger than 256^37. The other
-- addresses hold 25 bytes, which take at most 35 digits.
--
-- This is a bound on the work, the same on every network, and not a rule
-- of what an address is: 'legacyAddress' decides that from the bytes.
maxBase58AddressLength :: Int
maxBase58AddressLength = 51

-- | The address of a legacy version byte and the hash that follows it. A key
-- hash has 20 bytes. A script hash has 20 bytes, or 32 on a network with
-- P2SH32. Any other length is refused, so no byte is left unread.
legacyAddress :: forall n. (KnownNetwork n) => Word8 -> ByteString -> Maybe (Address n)
legacyAddress version hash =
  case B.length hash of
    20
      | version == net.addrPrefix -> PubKeyAddress <$> decodeHash hash
      | version == net.scriptPrefix -> ScriptAddress <$> decodeHash hash
    32
      | version == net.scriptPrefix -> onChain net Nothing (Script32Address <$> decodeHash hash)
    _ -> Nothing
  where
    net = network :: Network n

-- | HASH160 of a public key in its serialized form, compressed or not as
-- the key says: the hash of a pay-to-public-key-hash address
-- ('pubKeyAddr'), and for a compressed key of its P2WPKH and nested
-- P2SH-P2WPKH addresses ('fromCompressed' gives the t'PublicKey' of a
-- t'CompressedKey'). For an extended key, @xPubKeyHash@ of
-- "Haskoin.Crypto.Keys.Extended".
pubKeyHash :: PublicKey -> Hash160
pubKeyHash = addressHash . encodeSerial

-- | Obtain a standard pay-to-public-key-hash address from a public key.
pubKeyAddr :: PublicKey -> Address n
pubKeyAddr = p2pkhAddr . pubKeyHash

-- | Obtain a SegWit pay-to-witness-public-key-hash (P2WPKH) address from a
-- compressed public key. The key is a t'CompressedKey', so the address of
-- an uncompressed key cannot be built: BIP 143 makes witness spends with
-- uncompressed keys non-standard, so coins sent to such an address could
-- not be spent through the normal network. 'toCompressed' gives the key of
-- a t'PublicKey' whose flag is run-time data, or 'Nothing'.
pubKeyWitnessAddr :: (ChainOf n ~ 'Bitcoin) => CompressedKey -> Address n
pubKeyWitnessAddr = p2wpkhAddr . pubKeyHash . fromCompressed

-- | Obtain a backwards-compatible SegWit P2SH-P2WPKH address from a
-- compressed public key, for the same reason as 'pubKeyWitnessAddr'.
-- Bitcoin only, for the reason that 'p2shP2wpkhAddr' gives.
pubKeyCompatWitnessAddr :: (ChainOf n ~ 'Bitcoin) => CompressedKey -> Address n
pubKeyCompatWitnessAddr = p2shP2wpkhAddr . pubKeyHash . fromCompressed

-- | Obtain a standard pay-to-public-key-hash (P2PKH) address from a 'Hash160'.
p2pkhAddr :: Hash160 -> Address n
p2pkhAddr = PubKeyAddress

-- | Obtain a SegWit pay-to-witness-public-key-hash (P2WPKH) address from a
-- 'Hash160'.
p2wpkhAddr :: (ChainOf n ~ 'Bitcoin) => Hash160 -> Address n
p2wpkhAddr = WitnessPubKeyAddress

-- | Obtain a standard pay-to-script-hash (P2SH) address from a 'Hash160'.
p2shAddr :: Hash160 -> Address n
p2shAddr = ScriptAddress

-- | Obtain a SegWit pay-to-witness-script-hash (P2WSH) address from a 'Hash256'
p2wshAddr :: (ChainOf n ~ 'Bitcoin) => Hash256 -> Address n
p2wshAddr = WitnessScriptAddress

-- | The Taproot address of an output key (BIP 341): witness version 1, with
-- the 32 bytes of the x-only form of the key as its program, written in
-- Bech32m (BIP 350) by 'addrToText'. Only the x coordinate counts, so a key
-- and its negation give the same address.
--
-- The key must be the /output/ key, the one already tweaked, which coins
-- are locked to. An internal key given here makes an address whose coins no
-- wallet that follows BIP 86 or BIP 341 can find or spend. For the address
-- of a single key with no script tree, as BIP 86 derives it, use
-- 'Haskoin.Crypto.Keys.Extended.xPubTaprootAddr' or
-- 'Haskoin.Crypto.Keys.Extended.deriveTaprootAddr'; for a key and a tree,
-- 'Haskoin.Transaction.Taproot.taprootOutputKey' gives the output key.
--
-- Every version 1 program of 32 bytes is an address, so the function cannot
-- fail, where 'witnessAddress' checks a version and a length that it takes
-- from outside.
p2trAddr :: (ChainOf n ~ 'Bitcoin) => PubKey -> Address n
p2trAddr = OtherWitnessAddress 1 . exportXOnlyPubKey

-- | Obtain the backwards-compatible SegWit P2SH-P2WPKH address of the
-- 'Hash160' of a compressed public key. It is the pay-to-script-hash address
-- of the witness program @OP_0@ followed by the push of the 20-byte hash,
-- which is 22 bytes long.
--
-- Bitcoin only: there is no such address on a network without SegWit, such
-- as Bitcoin Cash. The
-- address is an ordinary pay-to-script-hash address, so it has a text there
-- and a payer can send coins to it. But only a witness holds the signature
-- that protects those coins, and such a network has no witness. On Bitcoin
-- Cash a block may spend them with the witness program alone as the input
-- script, without any signature (the SegWit recovery rule of May 2019), so
-- any miner can take them, and nodes do not relay that spend, so the owner
-- cannot make it without a miner. This is why the type asks for Bitcoin: a
-- wallet must not show such an address there.
p2shP2wpkhAddr :: (ChainOf n ~ 'Bitcoin) => Hash160 -> Address n
p2shP2wpkhAddr h =
  bitcoinOnly a a
  where
    a = p2shAddr . addressHash $ B.pack [0x00, 0x14] <> hashBytes h

-- | Compute a standard pay-to-script-hash (P2SH) address for an output script.
--
-- Fails when the redeem script is longer than 'maxRedeemScriptSize' (520)
-- bytes. On Bitcoin, consensus limits a push to that size, and the redeem
-- script is a push of the spending input, so coins sent to such an address
-- could never be spent. A multisig of compressed keys fits up to 15 keys. Use
-- 'payToWitnessScriptAddress' or 'payToNestedScriptAddress' for more.
--
-- The function takes no network, and the limit is the same on all of them.
-- On Bitcoin Cash it is stricter than the network, which spends a redeem
-- script of up to 9,997 bytes: the library gives no address for a multisig
-- of 16 to 20 keys there. 'maxRedeemScriptSize' has the reason.
--
-- Also fails for a value that 'encodeOutput' cannot write, such as a multisig
-- that requires more signatures than it has keys.
payToScriptAddress :: ScriptOutput -> Either String (Address n)
payToScriptAddress =
  fmap p2shAddr . p2shScriptHash <=< encodeOutput

-- | Compute a SegWit pay-to-witness-script-hash (P2WSH) address for an output
-- script.
--
-- Fails when the witness script is longer than 'maxWitnessScriptSize'
-- (10,000) bytes, which consensus could never execute, and for a value that
-- 'encodeOutput' cannot write. The relay policy of Bitcoin Core is stricter
-- than consensus: it does not relay the spend of a witness script above 3,600
-- bytes, nor one with an uncompressed key. This function does not check
-- either.
payToWitnessScriptAddress :: (ChainOf n ~ 'Bitcoin) => ScriptOutput -> Either String (Address n)
payToWitnessScriptAddress =
  fmap p2wshAddr . p2wshScriptHash <=< encodeOutput

-- | Compute a backwards-compatible SegWit P2SH-P2WSH address: the
-- pay-to-script-hash address of the witness program of the script. Fails as
-- 'payToWitnessScriptAddress' does.
--
-- Bitcoin only: on a network without SegWit, such as Bitcoin Cash, any
-- miner can take coins sent to such an address: see 'p2shP2wpkhAddr'.
payToNestedScriptAddress :: forall n. (ChainOf n ~ 'Bitcoin) => ScriptOutput -> Either String (Address n)
payToNestedScriptAddress out = bitcoinOnly (Proxy :: Proxy n) $ do
  h <- p2wshScriptHash =<< encodeOutput out
  payToScriptAddress (PayWitnessScriptHash h)

-- | Get the output script that locks coins sent to an address. Token-aware
-- CashAddr addresses use the same script as their plain counterparts. Other
-- CashAddr kinds have no known script, so the result is 'Nothing'.
--
-- An address of a kind that its chain does not have cannot be built, so the
-- script is always one of the chain of the address.
addressToOutput :: Address n -> Maybe ScriptOutput
addressToOutput =
  \case
    PubKeyAddress h -> Just (PayPKHash h)
    ScriptAddress h -> Just (PayScriptHash h)
    WitnessPubKeyAddress h -> Just (PayWitnessPKHash h)
    WitnessScriptAddress h -> Just (PayWitnessScriptHash h)
    OtherWitnessAddress v d -> Just (PayWitness v d)
    Script32Address h -> Just (PayScript32Hash h)
    OtherCashAddress v b -> cashAddressOutput v b

-- | Output script for a CashAddr kind without a dedicated constructor.
cashAddressOutput :: Word8 -> ByteString -> Maybe ScriptOutput
cashAddressOutput v b
  | v == tokenPubKeyType && len == 20 = PayPKHash <$> decodeHash b
  | v == tokenScriptType && len == 20 = PayScriptHash <$> decodeHash b
  | v == tokenScriptType && len == 32 = PayScript32Hash <$> decodeHash b
  | otherwise = Nothing
  where
    len = B.length b

-- | Get output script AST for an 'Address'.
addressToScript :: Address n -> Maybe Script
addressToScript addr =
  addressToOutput addr >>= eitherToMaybe . encodeOutput

-- | Encode address as output script in 'ByteString' form.
addressToScriptBS :: Address n -> Maybe ByteString
addressToScriptBS addr = (runPut . put) <$> addressToScript addr

-- | Decode an output script into the 'Address' it has on a network, if it
-- has one there. See 'outputAddress'.
--
-- On the Bitcoin Cash networks, a script that starts with the token prefix
-- byte 0xef, which parses as @OP_INVALIDOPCODE 0xef@, is the script field of
-- an output that holds tokens. It is handled as 'scriptToAddressBS' handles
-- it. Most such fields do not parse as a t'Script' at all: give their bytes to
-- 'scriptToAddressBS'.
scriptToAddress :: forall n. (KnownNetwork n) => Script -> Either String (Address n)
scriptToAddress script
  | isJust net.cashAddrPrefix,
    OP_INVALIDOPCODE 0xef : _ <- script.ops =
      scriptToAddressBS (encodeSerial script)
  | otherwise =
      maybeToEither e . outputAddress =<< decodeOutput script
  where
    net = network :: Network n
    e = "Could not decode address"

-- | Decode a serialized script into the 'Address' it has on a network, if it
-- has one there. See 'outputAddress'.
--
-- The four kinds of output that most transactions pay to are told by their
-- bytes, without parsing the script: a key hash, a script hash, and on a
-- network with SegWit a witness key hash and a witness script hash. A server
-- reads the address of every input and output that it shows, and parsing
-- would take most of that time.
--
-- Any other script is parsed with 'decodeSerial', and gives what the parser
-- gives, with the same text in a 'Left'; the tests hold both ways to the
-- same answers. That covers Taproot and the other witness versions, the
-- 256-bit script hash of Bitcoin Cash, and the scripts that have no address:
-- data carriers, bare public keys and multisig, and everything that is not
-- standard. A script with public keys in it costs the most, because each
-- key is checked to be a point of the curve before the answer is no.
--
-- On the Bitcoin Cash networks, the script field of an output that holds
-- tokens (CashTokens) starts with a token prefix, which
-- 'Haskoin.Script.CashToken.splitTokenData' takes off. The address is the
-- one of the locking script after it, and is in its plain form: a P2PKH,
-- P2SH or P2SH32 address of CashAddr type 0 or 1, as for an output without
-- tokens. A field with a prefix that is not valid has no address, and gives
-- the error of the prefix in a 'Left'. On Bitcoin the byte 0xef is no
-- prefix, and such a script has no address.
--
-- The plain form is the one an output has whatever it holds. Bitcoin Cash
-- Node shows the same, with the tokens apart. It keeps all the coins of a
-- key or a script under one address, as an index of addresses should: a
-- wallet receives coins with and without tokens at the same script, and the
-- token-aware form would split its history and its balance in two. Read the
-- tokens with 'splitTokenData', and show the token-aware form with
-- 'tokenAwareAddress' where a user wants it.
--
-- So nothing in the address says that an output holds tokens. A program that
-- serves the unspent outputs of an address must also give the tokens of each
-- one, from 'splitTokenData'. A wallet that spent such an output as a plain
-- coin would burn its tokens, or sign a digest without the token prefix and
-- see the transaction refused: see 'Haskoin.Script.SigHash.txSigHashCashToken'.
-- This is the mistake that token-aware addresses exist to prevent, and the
-- server has to prevent it by other means.
scriptToAddressBS :: forall n. (KnownNetwork n) => ByteString -> Either String (Address n)
scriptToAddressBS bytes
  | isJust net.cashAddrPrefix,
    hasTokenPrefix bytes =
      scriptToAddressBS' . snd =<< splitTokenData bytes
  | otherwise = scriptToAddressBS' bytes
  where
    net = network :: Network n

-- | 'scriptToAddressBS' for a script without a token prefix.
scriptToAddressBS' :: forall n. (KnownNetwork n) => ByteString -> Either String (Address n)
scriptToAddressBS' bytes
  | Just a <- standard = Right a
  | otherwise = maybeToEither e . outputAddress =<< decodeSerial bytes
  where
    e = "Could not decode address"
    len = B.length bytes
    at = B.indexMaybe bytes
    witness :: ((ChainOf n ~ 'Bitcoin) => Maybe (Address n)) -> Maybe (Address n)
    witness a = onChain (network :: Network n) a Nothing
    hash :: (Persist h) => Int -> Int -> Maybe h
    hash from size = eitherToMaybe (runGet get (B.take size (B.drop from bytes)))
    standard
      -- OP_DUP OP_HASH160, a push of 20 bytes, OP_EQUALVERIFY OP_CHECKSIG
      | len == 25,
        at 0 == Just 0x76,
        at 1 == Just 0xa9,
        at 2 == Just 0x14,
        at 23 == Just 0x88,
        at 24 == Just 0xac =
          PubKeyAddress <$> hash 3 20
      -- OP_HASH160, a push of 20 bytes, OP_EQUAL
      | len == 23, at 0 == Just 0xa9, at 1 == Just 0x14, at 22 == Just 0x87 = ScriptAddress <$> hash 2 20
      -- OP_0 and a push of 20 bytes, or of 32
      | len == 22, at 0 == Just 0x00, at 1 == Just 0x14 = witness (WitnessPubKeyAddress <$> hash 2 20)
      | len == 34, at 0 == Just 0x00, at 1 == Just 0x20 = witness (WitnessScriptAddress <$> hash 2 32)
      | otherwise = Nothing

-- | Get the 'Address' that a 'ScriptOutput' has on a network.
--
-- A pay-to-public-key output has no address. Its coins are not spendable with
-- the input script of the P2PKH address of the same key, so reporting that
-- address would mislead.
--
-- An output only has an address on a network that defines its kind. A
-- witness program has none on a network without SegWit, such as Bitcoin
-- Cash. A 256-bit script hash (@OP_HASH256@, a push of 32 bytes, @OP_EQUAL@)
-- has one on the Bitcoin Cash networks only. On Bitcoin that script is a
-- plain hash lock, which Bitcoin Core reports as non-standard. Every address
-- this function returns is of a kind that the network has.
outputAddress :: forall n. (KnownNetwork n) => ScriptOutput -> Maybe (Address n)
outputAddress =
  \case
    PayPKHash h -> Just $ PubKeyAddress h
    PayScriptHash h -> Just $ ScriptAddress h
    PayWitnessPKHash h -> witness $ Just (WitnessPubKeyAddress h)
    PayWitnessScriptHash h -> witness $ Just (WitnessScriptAddress h)
    PayWitness v d -> witness $ witnessAddress v d
    PayScript32Hash h -> script32 $ Just (Script32Address h)
    _ -> Nothing
  where
    net = network :: Network n
    witness :: ((ChainOf n ~ 'Bitcoin) => Maybe (Address n)) -> Maybe (Address n)
    witness a = onChain net a Nothing
    script32 :: ((ChainOf n ~ 'BitcoinCash) => Maybe (Address n)) -> Maybe (Address n)
    script32 a = onChain net Nothing a

-- | Infer the 'Address' that a 'ScriptInput' spends from. It is the address
-- of the public key or of the redeem script that the input carries.
--
-- 'decodeInput' only returns a redeem script in the form 'encodeOutput'
-- writes, so for a decoded input this is the hash of the redeem script bytes
-- of the input. There is no address for a redeem script above
-- 'maxRedeemScriptSize' bytes. On Bitcoin no valid input can carry one. On
-- Bitcoin Cash a valid input can, and this function still
-- gives no address for it: the library keeps one limit on every network.
-- The function does not look at the output being spent, so it is a guess
-- that a caller should confirm against that output when it has it.
inputAddress :: ScriptInput -> Maybe (Address n)
inputAddress =
  \case
    (RegularInput (SpendPKHash _ key)) -> Just $ pubKeyAddr key
    (ScriptHashInput _ rdm) -> eitherToMaybe $ payToScriptAddress rdm
    (NestedWitnessInput rdm) -> eitherToMaybe $ payToScriptAddress rdm
    _ -> Nothing
