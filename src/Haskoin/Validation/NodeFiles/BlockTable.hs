{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.NodeFiles.BlockTable
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The block records of many block files in a few arrays, and the rows of
-- such a table grouped by a number: the storage under the map of the chain
-- ("Haskoin.Validation.NodeFiles.ChainMap").
--
-- = Why
--
-- A mainnet node has a million blocks, and the map of the chain holds
-- what the walks of "Haskoin.Validation.NodeFiles" found for each of them:
-- a place, a header and a count of transactions. As a list of
-- t'BlockRecord', each block is several values on the heap, about 200
-- bytes that the garbage collector copies at each major collection, so the
-- program needs twice that or more: haskoin-indexer measured 1.0 GB after
-- the walks of a node of 913,000 blocks, half of it lost between small
-- buffers.
--
-- = The design
--
-- A t'BlockTable' holds the same records in columns: three unboxed arrays
-- for the place (file, offset, size), one for the count of transactions,
-- the 80 bytes of each header one after the other in one string, and the
-- hash of each header in another. A block is a /row/, a number from 0.
-- The table takes 144 bytes a row, in seven objects that the collector
-- never copies, whatever the count of blocks. A t'BlockRecord' is built
-- again from its row when someone asks for it ('recordAt').
--
-- The hash of each header is computed once, when the table is made from
-- the records of a walk, which have it decoded: the map links by hash,
-- and so needs every hash anyway.
--
-- The caller makes the table of each block file from its walk
-- ('Haskoin.Validation.NodeFiles.blockRecords' then 'blockTable') and
-- joins the tables of all the files with 'mconcat', so no list of all the
-- blocks of a node ever exists.
--
-- t'Groups' is the companion of a table: the rows that share a number,
-- such as the file of their block or their height, in two arrays.
--
-- Everything here is pure. Every accessor takes any row: a row out of the
-- table gives 'Nothing', or an empty slice for the bytes.
--
-- = Credit
--
-- Ported from the module @Haskoin.Indexer.Node.BlockTable@ of
-- haskoin-indexer (MIT, Haskoin Developers), with the hashes in the table
-- and decoded headers in the records.
module Haskoin.Validation.NodeFiles.BlockTable
  ( -- * The table
    BlockTable,
    blockTable,
    rowCount,
    recordAt,
    placeAt,
    fileAt,
    txCountAt,
    headerBytesAt,
    hashBytesAt,
    tableHashes,
    inFileOrder,
    headerSize,

    -- * Rows by a number
    Groups,
    groupRows,
    rowsOf,
    groupedRows,
  )
where

import Control.Monad (when)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.List (sortOn)
import Data.Vector.Unboxed qualified as VU
import Data.Vector.Unboxed.Mutable qualified as VUM
import Haskoin.Block.Common (headerHash)
import Haskoin.Validation.NodeFiles (BlockRecord (..), Place (..))
import Haskoin.Validation.NodeFiles.HashIndex (hashSize)

-- | Block records in columns. Row N of each column is record N.
data BlockTable = BlockTable
  { files :: !(VU.Vector Int),
    offsets :: !(VU.Vector Int),
    sizes :: !(VU.Vector Int),
    txCounts :: !(VU.Vector Int),
    -- | the headers one after the other, 80 bytes each
    headers :: !ByteString,
    -- | the hash of each header, 32 bytes each, in the order of a header
    hashes :: !ByteString
  }
  deriving (Eq, Show)

-- | One table after the other. Each '<>' copies both tables: join many
-- tables with 'mconcat', which copies each of them once.
instance Semigroup BlockTable where
  a <> b = mconcat [a, b]

instance Monoid BlockTable where
  mempty = BlockTable VU.empty VU.empty VU.empty VU.empty B.empty B.empty
  mconcat tables =
    BlockTable
      { files = VU.concat (map (.files) tables),
        offsets = VU.concat (map (.offsets) tables),
        sizes = VU.concat (map (.sizes) tables),
        txCounts = VU.concat (map (.txCounts) tables),
        headers = B.concat (map (.headers) tables),
        hashes = B.concat (map (.hashes) tables)
      }

-- | Bytes of a block header: 80.
headerSize :: Int
headerSize = 80

-- | The table of these records, in their order, with the hash of each
-- header.
blockTable :: [BlockRecord] -> BlockTable
blockTable records =
  BlockTable
    { files = VU.fromList (map (.place.file) records),
      offsets = VU.fromList (map (.place.offset) records),
      sizes = VU.fromList (map (.place.size) records),
      txCounts = VU.fromList (map (.txCount) records),
      headers = B.concat (map (runPutS . serialize . (.header)) records),
      hashes = B.concat (map (runPutS . serialize . headerHash . (.header)) records)
    }

-- | The count of records in a table. Its rows are 0 to this count less
-- one.
rowCount :: BlockTable -> Int
rowCount table = VU.length table.txCounts

-- | The record of a row, with its header decoded.
recordAt :: BlockTable -> Int -> Maybe BlockRecord
recordAt table row = do
  place <- placeAt table row
  txCount <- txCountAt table row
  header <- either (const Nothing) Just (runGetS deserialize (headerBytesAt table row))
  pure BlockRecord {place, header, txCount}

-- | Where the block of a row is in the block files.
placeAt :: BlockTable -> Int -> Maybe Place
placeAt table row =
  Place <$> table.files VU.!? row <*> table.offsets VU.!? row <*> table.sizes VU.!? row

-- | The number of the block file of a row.
fileAt :: BlockTable -> Int -> Maybe Int
fileAt table row = table.files VU.!? row

-- | The count of the transactions of the block of a row, the coinbase
-- included.
txCountAt :: BlockTable -> Int -> Maybe Int
txCountAt table row = table.txCounts VU.!? row

-- | The 80 bytes of the header of a row. A row out of the table raises an
-- error, as 'Data.Vector.!' does: rows are numbers that the table gave,
-- and empty bytes would have read as a header that fails to decode. They
-- are a slice of the table, and keep all of it alive: copy them
-- before they are kept without it.
headerBytesAt :: BlockTable -> Int -> ByteString
headerBytesAt table = slice "headerBytesAt" headerSize table.headers (rowCount table)

-- | The 32 bytes of the hash of the header of a row, as a header holds it.
-- A row out of the table raises an error, and the bytes are a slice of the
-- table, as with 'headerBytesAt'.
hashBytesAt :: BlockTable -> Int -> ByteString
hashBytesAt table = slice "hashBytesAt" hashSize table.hashes (rowCount table)

-- | The hashes of all the rows, 32 bytes each, one after the other: what
-- 'Haskoin.Validation.NodeFiles.HashIndex.indexHashes' takes.
tableHashes :: BlockTable -> ByteString
tableHashes table = table.hashes

-- | Bytes of row N of a column of rows of a width, out of so many rows; an
-- error, that names the caller, for a row out of them.
slice :: String -> Int -> ByteString -> Int -> Int -> ByteString
slice caller width bytes count row
  | row < 0 || row >= count = error (caller <> ": the row " <> show row <> " is out of a table of " <> show count)
  | otherwise = B.take width (B.drop (width * row) bytes)

-- | The same records, by place: the order of the files, then the order in
-- each file. The walks of the files give them so, one file after the
-- other, and the table is then returned as it is.
inFileOrder :: BlockTable -> BlockTable
inFileOrder table
  | VU.and (VU.zipWith (<=) keys (VU.drop 1 keys)) = table
  | otherwise =
      BlockTable
        { files = pick table.files,
          offsets = pick table.offsets,
          sizes = pick table.sizes,
          txCounts = pick table.txCounts,
          headers = B.concat (map (headerBytesAt table) (VU.toList order)),
          hashes = B.concat (map (hashBytesAt table) (VU.toList order))
        }
  where
    keys = VU.zip table.files table.offsets
    order = VU.fromList (sortOn (keys VU.!?) [0 .. rowCount table - 1])
    pick :: VU.Vector Int -> VU.Vector Int
    pick column = VU.mapMaybe (column VU.!?) order

-- | Rows by a number that each row has, its /key/: the rows of each block
-- file, or the blocks of each height. Two arrays hold all the groups: the
-- rows, by key, and where the rows of each key start.
data Groups = Groups
  { -- | Where the rows of each key start in 'rows', and after the last
    -- key, where they end: one more number than there are keys.
    starts :: !(VU.Vector Int),
    -- | the rows that have a key, by key, and rising for one key
    rows :: !(VU.Vector Int)
  }
  deriving (Eq, Show)

-- | Groups rows 0, 1, 2 and so on by the key of each, which this vector
-- gives. A row with a key below 0 is in no group.
--
-- This is a counting sort: it counts the rows of each key, which gives
-- where each group starts, then puts each row at the next free place of
-- its group. It takes one array as long as the largest key, so the keys
-- must be small numbers, such as heights and numbers of files.
groupRows :: VU.Vector Int -> Groups
groupRows keys = Groups {starts, rows}
  where
    grouped = VU.filter (>= 0) keys
    keyCount = if VU.null grouped then 0 else VU.maximum grouped + 1
    sizes = VU.accumulate (+) (VU.replicate keyCount 0) (VU.map (\k -> (k, 1 :: Int)) grouped)
    starts = VU.scanl' (+) 0 sizes
    rows = VU.create $ do
      -- Where the next row of each key goes: the start of its group, then
      -- one more for each row put there. A group has as many places as it
      -- has rows, so no place is passed.
      free <- VU.thaw (VU.take keyCount starts)
      placed <- VUM.new (VU.length grouped)
      VU.iforM_ keys $ \row key -> when (key >= 0) $ do
        at <- VUM.read free key
        VUM.write placed at row
        VUM.write free key (at + 1)
      pure placed

-- | The rows of a key, rising. None for a key that no row has.
rowsOf :: Groups -> Int -> VU.Vector Int
rowsOf groups key = case (groups.starts VU.!? key, groups.starts VU.!? (key + 1)) of
  (Just start, Just end) | key >= 0 -> VU.slice start (end - start) groups.rows
  _ -> VU.empty

-- | Every row that is in a group, by key, and rising for one key.
groupedRows :: Groups -> VU.Vector Int
groupedRows groups = groups.rows
