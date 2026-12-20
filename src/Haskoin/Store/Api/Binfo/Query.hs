{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Store.Api.Binfo.Query
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The endpoints @\/blockchain\/q\/...@ of the Blockchain.info API of
-- Haskoin Store, as values of warpy: one value of an address, a key, a
-- transaction or the chain, answered as plain text in UTF-8. They are a
-- module of their own because they are many and alike, and unlike the
-- endpoints of "Haskoin.Store.Api.Binfo", which answer JSON.
--
-- Each answer has the type of what the store writes, and a codec that
-- reads the text back: numbers as Haskell 'show's them, addresses, hashes.
-- Where the store writes text that has no type of its own (a hash that may
-- be empty, the bytes of a public key), the answer is 'Text'.
--
-- A path whose capture does not read is answered 404, as the store passes
-- such a request on to no other route. @hashpubkey@ is the exception that
-- the store makes: it answers 400 to a key that does not read, so its
-- capture is any text.
module Haskoin.Store.Api.Binfo.Query
  ( -- * The endpoints
    queryApi,
    getAddressHash,
    getHashAddress,
    getPubKeyAddress,
    getAddressPubKey,
    getPubKeyHash,
    getBlockCount,
    getLatestHash,
    getBlockSubsidy,
    getTotalOutput,
    getTotalInput,
    getTxFee,
    getTxResult,
    getReceivedByAddress,
    getSentByAddress,
    getAddressBalance,
    getAddressFirstSeen,

    -- * Codecs of serialized data
    txHexCodec,
    blockHexCodec,
  )
where

import Data.Aeson (Value (..))
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (Serial, serialize)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin.Address (Address, pubKeyHash)
import Haskoin.Block (Block, BlockHash)
import Haskoin.Crypto (Hash160)
import Haskoin.Crypto.Keys (PublicKey)
import Haskoin.Network.Constants (KnownNetwork)
import Haskoin.Network.Data (Network)
import Haskoin.Store.Api.Binfo.Params (binfoTxIdWithExample, hash160Codec, pubKeyCodec)
import Haskoin.Store.Api.Common (addressWithExample)
import Haskoin.Store.Api.Docs (OpDoc, documented, explained)
import Haskoin.Store.Api.Docs.Binfo qualified as D
import Haskoin.Store.Api.Params (addressCodec, blockHashCodec, examplePublicKey)
import Haskoin.Store.Data (BinfoTxId)
import Haskoin.Transaction (Tx)
import Haskoin.Util (decodeHex, decodeSerial, encodeHex)
import Network.HTTP.Types (status400, status404, status409)
import Text.Read (readMaybe)
import Warpy.Codec (Codec (..), withCodecExamples)
import Warpy.Endpoint (Endpoint, errorsAt, get)
import Warpy.OpenApi (Described, document)
import Warpy.Request (Request, capture, path, segment)
import Warpy.Response (text)
import Warpy.Schema (Schema, anyOf, constant, decimalString, described, hexString, string)

-- | Every endpoint @\/blockchain\/q\/...@, in the order of the store's
-- documentation.
queryApi :: (KnownNetwork n) => Network n -> [Described]
queryApi net =
  [ document (getAddressHash net),
    document (getHashAddress net),
    document (getPubKeyAddress net),
    document (getAddressPubKey net),
    document getPubKeyHash,
    document getBlockCount,
    document getLatestHash,
    document getBlockSubsidy,
    document (getTotalOutput net),
    document (getTotalInput net),
    document (getTxFee net),
    document (getTxResult net),
    document (getReceivedByAddress net),
    document (getSentByAddress net),
    document (getAddressBalance net),
    document (getAddressFirstSeen net)
  ]

-- | @GET \/blockchain\/q\/addresstohash\/:address@: the hash of an
-- address, of 160 or 256 bits, in hexadecimal; empty for an address that
-- has none.
getAddressHash :: (KnownNetwork n) => Network n -> Endpoint (Address n) Text
getAddressHash net =
  errorsAt [status404] . documented D.getAddressHashDoc $
    get "The hash of an address" (path "blockchain/q/addresstohash" *> address net) (text hashText)

-- | @GET \/blockchain\/q\/hashtoaddress\/:hash@: the address that pays to
-- the hash of a public key.
getHashAddress :: (KnownNetwork n) => Network n -> Endpoint Hash160 (Address n)
getHashAddress net =
  errorsAt [status404] . documented D.getHashAddressDoc $
    get
      "The address of the hash of a public key"
      ( path "blockchain/q/hashtoaddress"
          *> explained
            D.hashParamDoc
            (\c -> capture "hash" c id)
            (withCodecExamples [pubKeyHash examplePublicKey] hash160Codec)
      )
      (text (addressCodec net))

-- | @GET \/blockchain\/q\/addrpubkey\/:pubkey@: the address that pays to
-- the hash of a public key.
getPubKeyAddress :: (KnownNetwork n) => Network n -> Endpoint PublicKey (Address n)
getPubKeyAddress net =
  errorsAt [status404] . documented D.getPubKeyAddressDoc $
    get
      "The address of a public key"
      ( path "blockchain/q/addrpubkey"
          *> explained
            D.pubKeyParamDoc
            (\c -> capture "pubkey" c id)
            (withCodecExamples [examplePublicKey] pubKeyCodec)
      )
      (text (addressCodec net))

-- | @GET \/blockchain\/q\/pubkeyaddr\/:address@: the public key of an
-- address, found in an input that spends from it, in hexadecimal. The
-- store answers 400 when the input does not show it. Its address has no
-- example: no address has a key shown on every network, and the reader types
-- one.
getAddressPubKey :: (KnownNetwork n) => Network n -> Endpoint (Address n) Text
getAddressPubKey net =
  errorsAt [status400, status404] . documented D.getAddressPubKeyDoc $
    get
      "The public key of an address"
      (path "blockchain/q/pubkeyaddr" *> explained D.addressParamDoc (\c -> capture "address" c id) (addressCodec net))
      (text (textCodec "PublicKeyHex" (described "A public key, in hexadecimal" (hexString Nothing))))

-- | @GET \/blockchain\/q\/hashpubkey\/:pubkey@: the hash of a public key,
-- in hexadecimal. The store reads the key itself, and answers 400 to one
-- that does not read: the capture is any text.
getPubKeyHash :: Endpoint Text Text
getPubKeyHash =
  errorsAt [status400] . documented D.getPubKeyHashDoc $
    get
      "The hash of a public key"
      (path "blockchain/q/hashpubkey" *> explained D.pubKeyParamDoc (\c -> capture "pubkey" c id) anyKey)
      (text hashText)
  where
    anyKey =
      withCodecExamples [pubKeyCodec.render examplePublicKey] $
        textCodec "PublicKeyText" (described "A public key in hexadecimal; another text is answered 400" string)

-- | @GET \/blockchain\/q\/getblockcount@: the height of the best header.
getBlockCount :: Endpoint () Word32
getBlockCount =
  documented D.getBlockCountDoc $
    get
      "The height of the best header"
      (path "blockchain/q/getblockcount")
      (text (shownCodec "BlockHeight" decimalString))

-- | @GET \/blockchain\/q\/latesthash@: the hash of the best header.
getLatestHash :: Endpoint () BlockHash
getLatestHash =
  documented D.getLatestHashDoc $
    get "The hash of the best header" (path "blockchain/q/latesthash") (text blockHashCodec)

-- | @GET \/blockchain\/q\/bcperblock@: the subsidy of the next block, in
-- coins, as Haskell shows a 'Double' (@3.125@, or @1.0e-2@ when small).
getBlockSubsidy :: Endpoint () Double
getBlockSubsidy =
  documented D.getBlockSubsidyDoc $
    get
      "The subsidy of the next block"
      (path "blockchain/q/bcperblock")
      (text (shownCodec "Coins" (described "A number of coins, as Haskell shows a Double" string)))

-- | @GET \/blockchain\/q\/txtotalbtcoutput\/:txid@: the value of the
-- outputs of a transaction, in satoshis.
getTotalOutput :: Network n -> Endpoint BinfoTxId Word64
getTotalOutput net = txValue net D.getTotalOutputDoc "The value of the outputs of a transaction" "txtotalbtcoutput"

-- | @GET \/blockchain\/q\/txtotalbtcinput\/:txid@: the value of the inputs
-- of a transaction, in satoshis.
getTotalInput :: Network n -> Endpoint BinfoTxId Word64
getTotalInput net = txValue net D.getTotalInputDoc "The value of the inputs of a transaction" "txtotalbtcinput"

-- | @GET \/blockchain\/q\/txfee\/:txid@: the fee of a transaction, in
-- satoshis.
getTxFee :: Network n -> Endpoint BinfoTxId Word64
getTxFee net = txValue net D.getTxFeeDoc "The fee of a transaction" "txfee"

-- | @GET \/blockchain\/q\/txresult\/:txid\/:address@: what a transaction
-- adds to the balance of an address, in satoshis, negative when it takes
-- from it.
getTxResult :: (KnownNetwork n) => Network n -> Endpoint (BinfoTxId, Address n) Integer
getTxResult net =
  errorsAt [status404, status409] . documented D.getTxResultDoc $
    get
      "What a transaction adds to the balance of an address"
      ( path "blockchain/q/txresult"
          *> ( (,)
                 <$> explained D.binfoTxIdDoc (\c -> capture "txid" c fst) (binfoTxIdWithExample net)
                 <*> explained D.addressParamDoc (\c -> capture "address" c snd) (addressWithExample net)
             )
      )
      (text (shownCodec "Satoshis" (described "A number of satoshis, which may be negative" string)))

-- | @GET \/blockchain\/q\/getreceivedbyaddress\/:address@: what an address
-- has received, in satoshis.
getReceivedByAddress :: (KnownNetwork n) => Network n -> Endpoint (Address n) Word64
getReceivedByAddress net =
  addressValue net D.getReceivedByAddressDoc "What an address has received" "getreceivedbyaddress"

-- | @GET \/blockchain\/q\/getsentbyaddress\/:address@: what an address has
-- sent, in satoshis.
getSentByAddress :: (KnownNetwork n) => Network n -> Endpoint (Address n) Word64
getSentByAddress net = addressValue net D.getSentByAddressDoc "What an address has sent" "getsentbyaddress"

-- | @GET \/blockchain\/q\/addressbalance\/:address@: the balance of an
-- address, the mempool included, in satoshis.
getAddressBalance :: (KnownNetwork n) => Network n -> Endpoint (Address n) Word64
getAddressBalance net = addressValue net D.getAddressBalanceDoc "The balance of an address" "addressbalance"

-- | @GET \/blockchain\/q\/addressfirstseen\/:address@: the time of the
-- first block with a transaction of an address, @0@ if there is none.
getAddressFirstSeen :: (KnownNetwork n) => Network n -> Endpoint (Address n) Word32
getAddressFirstSeen net =
  errorsAt [status404] . documented D.getAddressFirstSeenDoc $
    get
      "When an address was first seen"
      (path "blockchain/q/addressfirstseen" *> address net)
      (text (shownCodec "Timestamp" decimalString))

-- | A transaction serialized in hexadecimal, as @\/blockchain\/rawtx@
-- answers it with @format=hex@.
txHexCodec :: Codec (Tx n)
txHexCodec = serialHex "TxHex" "A transaction, serialized in hexadecimal"

-- | A block serialized in hexadecimal, as @\/blockchain\/rawblock@ answers
-- it with @format=hex@.
blockHexCodec :: Codec (Block n)
blockHexCodec = serialHex "BlockHex" "A block, serialized in hexadecimal"

-- | A serialized value in hexadecimal, read whole.
serialHex :: (Serial a) => Text -> Text -> Codec a
serialHex n d =
  Codec
    { name = n,
      schema = described d (hexString Nothing),
      parse = \t ->
        maybe (Left "not hexadecimal") Right (decodeHex t) >>= either (Left . T.pack) Right . decodeSerial,
      render = encodeHex . runPutS . serialize,
      refuse = const Nothing,
      examples = []
    }

-- | An endpoint of a value of a transaction, in satoshis.
txValue :: Network n -> OpDoc -> Text -> Text -> Endpoint BinfoTxId Word64
txValue net d summary name =
  errorsAt [status404, status409] . documented d $
    get
      summary
      ( path "blockchain/q"
          *> segment name
          *> explained D.binfoTxIdDoc (\c -> capture "txid" c id) (binfoTxIdWithExample net)
      )
      (text (shownCodec "Satoshis" decimalString))

-- | An endpoint of a value of an address, in satoshis.
addressValue :: (KnownNetwork n) => Network n -> OpDoc -> Text -> Text -> Endpoint (Address n) Word64
addressValue net d summary name =
  errorsAt [status404] . documented d $
    get summary (path "blockchain/q" *> segment name *> address net) (text (shownCodec "Satoshis" decimalString))

-- | An address in the path, with its example; one that does not read is
-- answered 404.
address :: (KnownNetwork n) => Network n -> Request (Address n) (Address n)
address net = explained D.addressParamDoc (\c -> capture "address" c id) (addressWithExample net)

-- | A hash in hexadecimal that may be empty, as the store writes the hash
-- of an address or of a key.
hashText :: Codec Text
hashText =
  textCodec
    "HashHex"
    ( described
        "A hash of 160 or 256 bits in hexadecimal, or nothing"
        (anyOf [constant (String ""), hexString (Just 40), hexString (Just 64)])
    )

-- | A value as Haskell 'show's it, read back with 'read'.
shownCodec :: (Read a, Show a) => Text -> Schema -> Codec a
shownCodec n s =
  Codec
    { name = n,
      schema = s,
      parse = maybe (Left ("not a " <> n)) Right . readMaybe . T.unpack,
      render = T.pack . show,
      refuse = const Nothing,
      examples = []
    }

-- | Text as it is.
textCodec :: Text -> Schema -> Codec Text
textCodec n s = Codec {name = n, schema = s, parse = Right, render = id, refuse = const Nothing, examples = []}
