{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Assumeutxo
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The snapshots of the coin set that Bitcoin Core 32.1 accepts: for each
-- network, the heights of @m_assumeutxo_data@ of @kernel\/chainparams.cpp@,
-- with the block hash, the hash of the serialized set
-- (@hash_serialized_3@) and the number of transactions of the chain up to
-- that block. A snapshot file made by @dumptxoutset@ at one of these
-- blocks is checked against the hash here ("Haskoin.Validation.Snapshot"),
-- exactly as @loadtxoutset@ checks it.
--
-- = What the constants are worth
--
-- The values are those of the node, copied from its source and reviewed
-- there as part of each release: a snapshot whose hash matches is the set
-- the developers of Bitcoin Core computed at that block. They are not a
-- rule of the chain. The node itself treats a snapshot loaded this way as
-- unvalidated until its background validation has replayed the chain up to
-- the snapshot.
--
-- Signet is left out: the library has no network for it.
module Haskoin.Validation.BitcoinCore.Assumeutxo
  ( SerializedHash (..),
    serializedHashToHex,
    AssumeutxoData (..),
    assumeutxoData,
    assumeutxoForHash,
  )
where

import Data.ByteString qualified as B
import Data.ByteString.Short (fromShort)
import Data.String (IsString (..))
import Data.Text (Text)
import Data.Word (Word64)
import Haskoin.Block.Common (BlockHash (..), BlockHeight)
import Haskoin.Crypto.Hash (Hash256 (..))
import Haskoin.Network.Data (Network (..))
import Haskoin.Util.Helpers (encodeHex)

-- | The hash of a serialized coin set, @hash_serialized_3@ of
-- @kernel\/coinstats.cpp@: double SHA-256 over every coin in the order of
-- the database (see "Haskoin.Validation.Snapshot"). The field holds the
-- digest in its own order; 'Show', 'IsString' and 'serializedHashToHex'
-- write it reversed, as the node prints a @uint256@.
newtype SerializedHash = SerializedHash {get :: Hash256}
  deriving (Eq, Ord)

instance Show SerializedHash where
  showsPrec _ = shows . serializedHashToHex

-- | For the literals of the constants, in the order the node prints. Hex
-- that is not 32 bytes is a mistake of the program, and an error when the
-- value is used, as for a literal t'BlockHash'.
instance IsString SerializedHash where
  fromString s = SerializedHash (fromString s :: BlockHash).get

-- | The hash as the node prints it: @txoutset_hash@ of @dumptxoutset@,
-- @hash_serialized_3@ of @gettxoutsetinfo@.
serializedHashToHex :: SerializedHash -> Text
serializedHashToHex (SerializedHash h) = encodeHex (B.reverse (fromShort h.get))

-- | One entry of @m_assumeutxo_data@ (@AssumeutxoData@ of
-- @kernel\/chainparams.h@).
data AssumeutxoData = AssumeutxoData
  { -- | the height of the block of the snapshot
    height :: !BlockHeight,
    -- | the hash of the coin set after that block
    hashSerialized :: !SerializedHash,
    -- | the transactions of the chain up to and including that block
    -- (@m_chain_tx_count@), which the node needs for its estimate of
    -- progress and cannot count without the blocks
    chainTxCount :: !Word64,
    -- | the hash of the block
    blockHash :: !BlockHash
  }
  deriving (Eq, Show)

-- | The snapshots that Bitcoin Core 32.1 accepts on a network, known by its
-- 'name'. None on a network of Bitcoin Cash or one made by hand.
--
-- On regtest these are the values of the tests of the node: the chains of
-- its unit tests (110), of its fuzzer (200) and of its functional tests
-- (299). A regtest chain made elsewhere does not reach them.
assumeutxoData :: Network -> [AssumeutxoData]
assumeutxoData net = case net.name of
  "btc" ->
    [ AssumeutxoData
        840000
        "a2a5521b1b5ab65f67818e5e8eccabb7171a517f9e2382208f77687310768f96"
        991032194
        "0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5",
      AssumeutxoData
        880000
        "dbd190983eaf433ef7c15f78a278ae42c00ef52e0fd2a54953782175fbadcea9"
        1145604538
        "000000000000000000010b17283c3c400507969a9c2afd1dcf2082ec5cca2880",
      AssumeutxoData
        910000
        "4daf8a17b4902498c5787966a2b51c613acdab5df5db73f196fa59a4da2f1568"
        1226586151
        "0000000000000000000108970acb9522ffd516eae17acddcb1bd16469194a821",
      AssumeutxoData
        935000
        "e4b90ef9eae834f56c4b64d2d50143cee10ad87994c614d7d04125e2a6025050"
        1305397408
        "0000000000000000000147034958af1652b2b91bba607beacc5e72a56f0fb5ee",
      AssumeutxoData
        965000
        "4a8d794337118c0c615b574f817c7306c687584a537184b8d233df42bf477ec2"
        1429611231
        "00000000000000000001595977e6000ce56129f5c9b4073e31ccc30b90b97da9"
    ]
  "btctest" ->
    [ AssumeutxoData
        2500000
        "f841584909f68e47897952345234e37fcd9128cd818f41ee6c3ca68db8071be7"
        66484552
        "0000000000000093bcb68c03a9a168ae252572d348a2eaeba2cdf9231d73206f",
      AssumeutxoData
        4840000
        "ce6bb677bb2ee9789c4a1c9d73e6683c53fc20e8fdbedbdaaf468982a0c8db2a"
        536078574
        "00000000000000f4971a7fb37fbdff89315b69a2e1920c467654a382f0d64786",
      AssumeutxoData
        5125000
        "d05430f34c9b7dd7eb98c0718cdf03782bcce8273847557d68ac2efc1365d4b8"
        536708663
        "00000000000009ad1946e21cb4f1a6323ee99c89017b59d5166472672b868133"
    ]
  "btctest4" ->
    [ AssumeutxoData
        90000
        "784fb5e98241de66fdd429f4392155c9e7db5c017148e66e8fdbc95746f8b9b5"
        11347043
        "0000000002ebe8bcda020e0dd6ccfbdfac531d2f6a81457191b99fc2df2dbe3b",
      AssumeutxoData
        120000
        "10b05d05ad468d0971162e1b222a4aa66caca89da2bb2a93f8f37fb29c4794b0"
        14141057
        "000000000bd2317e51b3c5794981c35ba894ce27d3e772d5c39ecd9cbce01dc8",
      AssumeutxoData
        150000
        "ca068cae50679d7c947454bbe4f0e6aeec1fbe2c6c2735a08bb988623649f950"
        14810011
        "0000000000d9877342754dea8ec1eb24631517d38e3443c370465ee53a8b7434"
    ]
  "btcreg" ->
    [ AssumeutxoData
        110
        "86e9a1205b418b16dde3a18a78c730e30137e28466bda5dbf6b33ab8fc05447c"
        111
        "135eec25a6fb277884e5824e7aa7d052c4868161c99a5122170b5266f86c273d",
      AssumeutxoData
        200
        "17dcc016d188d16068907cdeb38b75691a118d43053b8cd6a25969419381d13a"
        201
        "385901ccbd69dff6bbd00065d01fb8a9e464dede7cfe0372443884f9b1dcf6b9",
      AssumeutxoData
        299
        "106b2c56233e378a824cf0d5ff2be42ed32c72f1605c9be288d00942908a40ac"
        334
        "0c552ced4721c249a389eb9b08cb8da261cd46f0e7b5f9d064d48f3113406853"
    ]
  _ -> []

-- | The entry of a block (@AssumeutxoForBlockhash@), if the node has one.
assumeutxoForHash :: [AssumeutxoData] -> BlockHash -> Maybe AssumeutxoData
assumeutxoForHash table hash = case filter (\d -> d.blockHash == hash) table of
  d : _ -> Just d
  [] -> Nothing
