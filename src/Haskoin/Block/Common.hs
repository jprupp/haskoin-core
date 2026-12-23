{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE KindSignatures #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RoleAnnotations #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Block.Common
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Common data types and functions to handle blocks from the block chain.
module Haskoin.Block.Common
  ( -- * Blocks
    Block (..),
    BlockHeight,
    Timestamp,
    BlockHeader (..),
    headerHash,
    headerFromBytes,
    BlockHash (..),
    blockHashToHex,
    hexToBlockHash,
    decodeCompact,
  )
where

import Control.DeepSeq
import Control.Monad
import Data.Bytewise.Json (FromJSON (..), ToJSON (..), Encoding, pairs, pair, word32, list, withObject, withText, (.:))
import Data.Bits
import Data.ByteString qualified as B
import Data.Bytewise (Serial (..), getLE, putLE)
import Data.Hashable
import Data.Maybe
import Data.String
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word
import GHC.Generics
import Haskoin.Crypto.Hash
import Haskoin.Network.Common
import Haskoin.Network.Kind (KnownChain, Net)
import Haskoin.Transaction.Common
import Haskoin.Util.Helpers
import Text.Read qualified as R

-- | Height of a block in the block chain, starting at 0 for Genesis.
type BlockHeight = Word32

-- | Block timestamp as Unix time (seconds since 1970-01-01 00:00 UTC).
type Timestamp = Word32

-- | Block header and transactions, of network @n@ like its transactions.
type role Block nominal

data Block (n :: Net) = Block
  { header :: !BlockHeader,
    txs :: ![Tx n]
  }
  deriving (Eq, Show, Read, Generic, Hashable, NFData)

instance (KnownChain n) => Serial (Block n) where
  get = do
    header <- get
    txs <- getVarIntList get
    return $ Block header txs
  {-# INLINEABLE get #-}
  put (Block h txs) = do
    put h
    putVarIntList put txs
  {-# INLINEABLE put #-}
  byteSize (Block _ txs) = 80 + byteSize (VarInt (fromIntegral (length txs))) + sum (map byteSize txs)
  {-# INLINEABLE byteSize #-}

instance ToJSON (Block n) where
  toEncoding (Block h t) =
    pairs $
      mconcat
        [ "header" `pair` toEncoding h,
          "transactions" `pair` list toEncoding t
        ]

  toJSON = encodingToValue . toEncoding

instance (KnownChain n) => FromJSON (Block n) where
  parseJSON =
    withObject "Block" $ \o ->
      Block <$> o .: "header" <*> o .: "transactions"

-- | Block header hash. To be serialized reversed for display purposes.
newtype BlockHash = BlockHash {get :: Hash256}
  deriving (Eq, Ord, Generic, Hashable, NFData)

-- | The instance is written out so that it can be inlined: one derived from
-- that of 'Hash256' has no code that GHC can see from another module, so a
-- block hash would be read through a dictionary.
instance Serial BlockHash where
  put (BlockHash h) = put h
  {-# INLINE put #-}
  get = BlockHash <$> get
  {-# INLINE get #-}
  byteSize _ = 32
  {-# INLINE byteSize #-}

instance Show BlockHash where
  showsPrec _ = shows . blockHashToHex

instance Read BlockHash where
  readPrec = do
    R.String str <- R.lexP
    maybe R.pfail return $ hexToBlockHash $ T.pack str

instance IsString BlockHash where
  fromString s =
    fromMaybe (error "Could not read block hash from hex string") $
      hexToBlockHash $
        T.pack s

instance FromJSON BlockHash where
  parseJSON =
    withText "BlockHash" $
      maybe mzero return . hexToBlockHash

instance ToJSON BlockHash where
  toEncoding (BlockHash h) = reversedHexEncoding h

  toJSON = encodingToValue . toEncoding

-- | Block hashes are reversed with respect to the in-memory byte order in a
-- block hash when displayed.
blockHashToHex :: BlockHash -> Text
blockHashToHex (BlockHash h) = reversedHex h

-- | Convert a human-readable hex block hash into a t'BlockHash'. Bytes are
-- reversed as normal. The text must hold exactly 32 bytes of hex.
hexToBlockHash :: Text -> Maybe BlockHash
hexToBlockHash = fmap BlockHash . hexToReversedHash

-- | Hex of a 256-bit hash in display order, which is the reverse of its byte
-- order in memory. Block hashes and Merkle roots are shown this way.
reversedHex :: Hash256 -> Text
reversedHex = encodeHexReversed . (.get)

-- | JSON encoding of a 256-bit hash in display order.
reversedHexEncoding :: Hash256 -> Encoding
reversedHexEncoding = hexEncodingReversed . (.get)

-- | Parse hex in display order into a 256-bit hash. Any input that is not
-- exactly 32 bytes of hex is rejected instead of being truncated.
hexToReversedHash :: Text -> Maybe Hash256
hexToReversedHash hex = do
  bs <- decodeHex hex
  hash256FromBytes (B.reverse bs)

-- | The header of a t'Block': its summary, 80 bytes serialized. The hash of
-- a block is the hash of its header.
--
-- The JSON form shows the previous block hash and the Merkle root in display
-- order, like the @getblockheader@ RPC call of Bitcoin Core.
data BlockHeader = BlockHeader
  { version :: !Word32, --  4 bytes

    -- | hash of the previous block (parent)
    prev :: !BlockHash, -- 32 bytes

    -- | root of the merkle tree of transactions
    merkle :: !Hash256, -- 32 bytes

    -- | unix timestamp
    timestamp :: !Timestamp, --  4 bytes

    -- | difficulty target
    bits :: !Word32, --  4 bytes

    -- | random nonce
    nonce :: !Word32 --  4 bytes
  }
  deriving (Eq, Ord, Show, Read, Generic, Hashable, NFData)

-- 80 bytes

instance ToJSON BlockHeader where
  toEncoding (BlockHeader v p m t b n) =
    pairs $
      mconcat
        [ "version" `pair` word32 v,
          "prevblock" `pair` toEncoding p,
          "merkleroot" `pair` reversedHexEncoding m,
          "timestamp" `pair` toEncoding t,
          "bits" `pair` toEncoding b,
          "nonce" `pair` toEncoding n
        ]

  toJSON = encodingToValue . toEncoding

instance FromJSON BlockHeader where
  parseJSON =
    withObject "BlockHeader" $ \o ->
      BlockHeader
        <$> o .: "version"
        <*> o .: "prevblock"
        <*> (merkleRoot =<< o .: "merkleroot")
        <*> o .: "timestamp"
        <*> o .: "bits"
        <*> o .: "nonce"
    where
      merkleRoot = maybe (fail "Invalid Merkle root") return . hexToReversedHash

instance Serial BlockHeader where
  get = do
    v <- getLE @Word32
    p <- get
    m <- get
    t <- getLE @Word32
    b <- getLE @Word32
    n <- getLE @Word32
    return
      BlockHeader
        { version = v,
          prev = p,
          merkle = m,
          timestamp = t,
          bits = b,
          nonce = n
        }
  {-# INLINEABLE get #-}
  put (BlockHeader v p m bt bb n) = do
    putLE @Word32 v
    put p
    put m
    putLE @Word32 bt
    putLE @Word32 bb
    putLE @Word32 n
  {-# INLINEABLE put #-}
  byteSize _ = 80
  {-# INLINE byteSize #-}

-- | Compute hash of t'BlockHeader'.
headerHash :: BlockHeader -> BlockHash
headerHash h = BlockHash (doubleSHA256 (runPutSized 80 (put h)))

-- | The header of exactly 80 bytes, as @get@ reads it from them; 'Nothing'
-- for any other length. Every field has a fixed place, so the fields are
-- read where they are, with no reader run: the cheap way to read the
-- headers that a store keeps one by one.
headerFromBytes :: B.ByteString -> Maybe BlockHeader
headerFromBytes bytes
  | B.length bytes /= 80 = Nothing
  | otherwise =
      BlockHeader
        <$> word32LEAt 0 bytes
        <*> (BlockHash <$> hash256FromBytes (slice 4))
        <*> hash256FromBytes (slice 36)
        <*> word32LEAt 68 bytes
        <*> word32LEAt 72 bytes
        <*> word32LEAt 76 bytes
  where
    slice at = B.take 32 (B.drop at bytes)

-- | Decode the compact number used in the difficulty target of a block.
--
-- The compact format is a representation of a whole number \(N\) using an
-- unsigned 32-bit number similar to a floating point format. The most
-- significant 8 bits are the unsigned exponent of base 256. This exponent can
-- be thought of as the number of bytes of \(N\). The lower 23 bits are the
-- mantissa. Bit number 24 represents the sign of \(N\).
--
-- \[
-- N = (-1)^{sign} \times mantissa \times 256^{exponent-3}
-- \]
decodeCompact ::
  Word32 ->
  -- | true means overflow
  (Integer, Bool)
decodeCompact nCompact = (if neg then res * (-1) else res, over)
  where
    nSize :: Int
    nSize = fromIntegral nCompact `shiftR` 24
    nWord' :: Word32
    nWord' = nCompact .&. 0x007fffff
    nWord :: Word32
    nWord
      | nSize <= 3 = nWord' `shiftR` (8 * (3 - nSize))
      | otherwise = nWord'
    res :: Integer
    res
      | nSize <= 3 = fromIntegral nWord
      | otherwise = fromIntegral nWord `shiftL` (8 * (nSize - 3))
    neg = nWord /= 0 && (nCompact .&. 0x00800000) /= 0
    over =
      nWord /= 0
        && ( nSize > 34
               || nWord > 0xff && nSize > 33
               || nWord > 0xffff && nSize > 32
           )
