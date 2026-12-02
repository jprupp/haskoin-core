{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.NodeFiles.ChainMap
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The map of the chain from the files of a node: which blocks of its block
-- files are the main chain, where each one is, and where its undo record
-- is. Both chains: nothing here depends on the chain but the work of a
-- header, which is the same on both.
--
-- = The problem
--
-- The block files hold the blocks in the order in which they came, with
-- blocks that left the main chain, and, on a node that is syncing, blocks
-- that are downloaded and not yet connected. The undo files hold one
-- record for each block that the node connected, and a record does not
-- name its block (see "What the files do not promise" in
-- "Haskoin.Validation.NodeFiles"). This module is pure: from what the
-- walks of "Haskoin.Validation.NodeFiles" found, it gives the main chain
-- in height order, each block with the place of its undo record.
--
-- It works in three steps, each a function:
--
-- 1. 'linkBlocks' links the blocks by the hash of the block before, from
--    the first block of the network: a t'BlockTree'.
-- 2. 'pairByOrder' and 'pairByChecksum' give blocks their undo records,
--    one undo file at a time: a t'Pairing'.
-- 3. 'bestChain' and 'chainTo' choose the main chain: a t'ChainMap'.
--
-- How a caller builds it from a folder of a node:
--
-- > table <- mconcat <$> forM blockFiles (\n -> blockTable . (.records) <$> walk n)
-- > tree <- either (fail . describeMapError) pure (linkBlocks net table)
-- > pairing <- fmap mconcat . forM undoFiles $ \n -> do
-- >   records <- (.records) <$> walkUndo n
-- >   case pairByOrder tree (blocksOfFile tree n) records of
-- >     Just p -> pure p
-- >     Nothing -> pairByChecksum (blocksOfFile tree n) <$> withBytes n records
-- > let chainMap = bestChain tree pairing   -- or chainTo tipHash tree pairing
--
-- where @walk@ is 'Haskoin.Validation.NodeFiles.blockRecords' over the
-- file, @walkUndo@ is 'Haskoin.Validation.NodeFiles.undoRecords', and
-- @withBytes@ pairs each undo record with its bytes (undo data and
-- checksum, unmasked). Force the pairing of each file (@deepseq@) before
-- the next: it is lazy, and would keep the bytes of its file.
--
-- = A million blocks in a few arrays
--
-- A mainnet node has a million blocks, and the map is the first thing a
-- program builds from its files, on a machine that may have 8 GB of
-- memory. haskoin-indexer measured a value on the heap for each block, in
-- maps by hash, at 3.3 GB and 19 seconds of linking for 913,000 blocks:
-- the garbage collector copies such values at each major collection, and
-- needs their size twice.
--
-- So a tree has no value for a block. A block is a /row/: its rank among
-- the blocks of the files, by place, from 0. What the tree knows of the
-- blocks is in columns, unboxed arrays with one cell for each row, which
-- the collector does not copy:
--
-- * the records of the walks and their hashes
--   ("Haskoin.Validation.NodeFiles.BlockTable");
-- * an index that finds a row by its hash
--   ("Haskoin.Validation.NodeFiles.HashIndex");
-- * the row of the parent, the height, and whether the row is on the
--   trunk (below);
-- * the rows by height and the rows by block file, each as t'Groups'.
--
-- This is about 250 bytes for each block, with the t'Pairing' and the
-- t'ChainMap', which are compact in the same way: the place of an undo
-- record by row, and the row of each height. The rows are by place, so
-- "first in the files" is "the lower row" everywhere below.
--
-- A t'LinkedBlock' is what the callers see: a small value that
-- 'findBlock', 'linkedBlocks', 'chainBlocks' and the others build from
-- the columns when it is asked for. These functions give lazy lists,
-- which cost nothing as long as they are read once and not kept: a kept
-- list of a million blocks is the heap that this design avoids. A caller
-- that needs the chain more than once keeps the t'ChainMap' and asks
-- again.
--
-- = Which chain
--
-- The node's best block names its main chain, and 'chainTo' takes its
-- hash (@getbestblockhash@). Ask the node first and read the files after:
-- the best block of a moment before is then in the files with its undo
-- record, whatever the node did since.
--
-- 'bestChain' needs no answer from the node. It takes __the chain with
-- the most work among the chains whose every block but the first has an
-- undo record__. The node writes the undo record of a block when it has
-- checked the whole block and connects it, so such a chain was the node's
-- main chain at one time, up to each of its blocks. A block that is
-- downloaded and waits for a block before it has no record, and is not
-- taken, however much work its chain has: on a node in its first sync,
-- 'bestChain' ends at the last block that the node connected. When two
-- chains have the same work, it takes the one whose last block is first
-- in the files, as the node keeps the block that came first. The work is
-- that of "Haskoin.Block.Headers" ('Haskoin.Block.Headers.compactWork'),
-- the same as @GetBlockProof@ of both nodes.
--
-- 'bestChain' is not the node's answer in three cases, where 'chainTo' is
-- right:
--
-- * while the node moves from one branch to another, as the files do not
--   say which blocks it has disconnected;
-- * after an @invalidateblock@ of the user, or a block that the node
--   connected and found invalid later (it is not in its best chain, but
--   its undo record stays);
-- * when the chain with the most work ends with a block that has a rival
--   in the same file, with the same parent and the same count of
--   transactions. The pairing gives a record to both, also when the node
--   connected one of them only: with a coinbase only the one record is
--   right for both, and in the other cases the files do not tell whose it
--   is (a t'Doubt'). Both chains then have the same work, and 'bestChain'
--   takes the block that is first in the files, which the node may never
--   have connected. As soon as the node connects a block on top of one of
--   the two, that chain has more work and 'bestChain' is right again.
--
-- Neither checks the blocks: the map says where the node's chain is, and
-- the header chain of the caller ('Haskoin.Block.Headers.connectBlocks')
-- says whether it has the work it claims.
--
-- = Pairing blocks with undo records
--
-- The pairing rests on three facts about the node, which the sources of
-- Bitcoin Core 32.1 (@BlockManager::WriteBlockUndo@ of
-- @node\/blockstorage.cpp@) and Bitcoin Cash Node 29.2.0
-- (@BlockManager::WriteUndoDataForBlock@ of @blockstorage.cpp@) state, and
-- the regtest data of the tests confirms:
--
-- (1) The undo record of a block is in the undo file with the number of
--     its block file.
-- (2) A block has at most one record, written when the node first
--     connects it, at the end of the undo file.
-- (3) The node connects a block only on top of the block before it.
--
-- From (3), a block that was connected has all the blocks before it
-- connected, and connected earlier. So when __all the blocks of a block
-- file are on one chain__, the records of its undo file belong to its
-- lowest blocks, as many as there are records, in height order.
-- 'pairByOrder' pairs them so, and reads no undo data. Nothing here
-- depends on which chain is the main one, nor on how many of the blocks
-- are connected yet.
--
-- "On one chain" is tested against the /trunk/: the chain with the most
-- work among all the linked blocks, connected or not. A file whose blocks
-- are all on the trunk is paired by order. This is a few files short of
-- every file whose blocks are on one chain, and costs one read of an
-- array for each block.
--
-- For any other file, the undo file is read whole and
-- __the checksums decide__ ('pairByChecksum'). The checksum of a record
-- holds the hash of the parent of its block, so with (1) it names the
-- block among the blocks of the file, unless two of them have the same
-- parent. The count of entries of the record must also be the count of
-- transactions of the block without the coinbase, which tells most of
-- such blocks apart. What is left is a /family/: blocks of one file with
-- the same parent and the same count of transactions. A family is settled
-- when the files leave no choice:
--
-- * its blocks have a coinbase only: the undo data of each is the one
--   byte @00@, so the one record is right for each of them, also for one
--   that the node never connected;
-- * or it has a record for each block, and the records are the same
--   bytes.
--
-- Any other family is a t'Doubt'. The checksum cannot settle it, and
-- nothing in the two files can: only the outputs that the blocks spend
-- tell their records apart. Its blocks take its records in the order in
-- which the blocks came, which is the order in which a node that follows
-- the chain connects two blocks of the same work, and a block that is
-- left without one shares the last. The t'Pairing' lists the doubt with
-- every record that each of its blocks can have. The reader of such a
-- block must check the undo data against the block
-- ('Haskoin.Validation.NodeFiles.blockUndoChanges' refuses a record of
-- another shape, and the commitment to the coin set a record that lies
-- about a coin), and take another record of the doubt when they disagree.
-- A doubt needs two rival blocks with the same count of transactions,
-- above one, in the same block file: it is rare, and the regtest data has
-- none.
--
-- A pairing by order is not checked here, to keep the map cheap. It is
-- checked later and for free: whoever reads an undo record verifies its
-- checksum ('Haskoin.Validation.NodeFiles.checkUndo'), which proves the
-- pairing in a file whose blocks are on one chain, by (1). Should a
-- checksum fail there, one of the three facts is false for that file:
-- 'pairByChecksum' on that file gives the right pairing, and
-- 'replacePairing' puts it in the place of the wrong one.
--
-- = What this module refuses
--
-- * Files without the first block of the network ('NoFirstBlock'): a
--   pruned node, or the files of another network.
-- * In 'chainTo', a best block that is not in the files, or a block
--   before it that has no undo record. The files were read before the
--   node wrote them: read them again.
--
-- A block whose parent is not in the files has no height: it is
-- 'unlinked', and is in no chain. A block that is in the files twice
-- keeps its first place, as the node does when it reads its files again
-- (@-reindex@), and its other places are 'duplicates'.
--
-- = Credit
--
-- Ported from the module @Haskoin.Indexer.Node.ChainMap@ of
-- haskoin-indexer (MIT, Haskoin Developers): the same steps, the same
-- pairing and the same choice of chain, with the work arithmetic of this
-- library, the records of "Haskoin.Validation.NodeFiles" (both chains),
-- and no partial function (a row out of range gives 'Nothing').
module Haskoin.Validation.NodeFiles.ChainMap
  ( -- * The tree of blocks
    BlockTree,
    LinkedBlock (..),
    linkBlocks,
    firstBlock,
    findBlock,
    linkedBlocks,
    linkedCount,
    blocksOfFile,
    unlinked,
    duplicates,

    -- * Blocks and their undo records
    Pairing (..),
    UndoPlaces,
    undoPlaces,
    undoPlace,
    Doubt (..),
    pairByOrder,
    pairByChecksum,
    replacePairing,

    -- * The main chain
    ChainMap,
    ChainBlock (..),
    bestChain,
    chainTo,
    MapError (..),
    describeMapError,
    chainLength,
    chainBlock,
    chainBlocks,
    chainTip,
    chainByFile,
    staleBlocks,
    aheadBlocks,
  )
where

import Control.Applicative ((<|>))
import Control.DeepSeq (NFData (..))
import Control.Monad (guard)
import Control.Monad.ST (ST)
import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (Serial, deserialize, serialize)
import Data.Either (isRight)
import Data.Function (on)
import Data.IntMap.Strict (IntMap)
import Data.IntMap.Strict qualified as IntMap
import Data.IntSet qualified as IntSet
import Data.List (find, groupBy, sortOn)
import Data.List.NonEmpty (NonEmpty (..))
import Data.List.NonEmpty qualified as NE
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe, isJust, isNothing, mapMaybe)
import Data.Ord (Down (..))
import Data.Set qualified as Set
import Data.Text qualified as T
import Data.Vector.Unboxed qualified as VU
import Data.Vector.Unboxed.Mutable qualified as VUM
import Data.Word (Word32)
import Haskoin.Block.Common (BlockHash, BlockHeader (..), BlockHeight, blockHashToHex, headerHash)
import Haskoin.Block.Headers (compactWork)
import Haskoin.Network.Data (Network (..))
import Haskoin.Validation.NodeFiles (BlockRecord (..), Place (..), UndoRecord (..), checkUndo, undoChecksum)
import Haskoin.Validation.NodeFiles.BlockTable
import Haskoin.Validation.NodeFiles.HashIndex

-------------------------------------------------------------------------------
-- The tree of blocks
-------------------------------------------------------------------------------

-- | A block of the files that links to the first block of the network, as
-- a tree gives it. It is built when it is asked for: see the head of the
-- module.
data LinkedBlock = LinkedBlock
  { -- | Its row in its tree: its rank among the blocks of the files, by
    -- place. It names the block for that tree and for the pairings of that
    -- tree, and means nothing for another tree.
    number :: !Int,
    -- | its height: 0 for the first block
    height :: !BlockHeight,
    hash :: !BlockHash,
    header :: !BlockHeader,
    -- | where the block is in the block files
    place :: !Place,
    -- | the count of its transactions, the coinbase included
    txCount :: !Int
  }
  deriving (Eq, Show)

-- | The blocks of the block files, linked by the hash of the block
-- before. See the head of the module for how it holds them.
data BlockTree = BlockTree
  { -- | every block of the files, by place: the row of a block is its row
    -- here
    table :: !BlockTable,
    -- | the first row of a hash
    hashes :: !HashIndex,
    -- | The row of the block before each row, or 'none': for the first
    -- block of the network, for a block whose parent is not in the files,
    -- and for a later copy of a block.
    parents :: !(VU.Vector Int),
    -- | The height of each row, or 'none' for a row that does not link to
    -- the first block.
    heights :: !(VU.Vector Int),
    -- | the linked rows of each height
    levels :: !Groups,
    -- | the rows of each block file, by the number of the file
    files :: !Groups,
    -- | the row of the first block of the network
    first :: !Int,
    -- | Whether each row is on the trunk: the chain with the most work
    -- among the linked blocks, whether the node connected them or not.
    -- 'pairByOrder' uses it.
    trunk :: !(VU.Vector Bool)
  }
  deriving (Eq, Show)

-- | Why the files give no map of the chain.
data MapError
  = -- | The first block of the network is not in the block files.
    NoFirstBlock
  | -- | The best block that 'chainTo' was given is not in the block files,
    -- or does not link to the first block.
    UnknownTip !BlockHash
  | -- | This block of the chain that 'chainTo' was asked for has no undo
    -- record.
    NoUndoRecord !BlockHash
  deriving (Eq, Show)

-- | A sentence that says why the files give no map of the chain.
describeMapError :: MapError -> String
describeMapError = \case
  NoFirstBlock ->
    unwords
      [ "The node's block files do not hold the first block of the network:",
        "the node is pruned, or the files are those of another network."
      ]
  UnknownTip hash ->
    "Block " <> hex hash <> " is not in the node's block files, or does not link to the first block."
  NoUndoRecord hash ->
    unwords
      [ "Block " <> hex hash <> " has no undo data in the node's files:",
        "the node had not written it yet when they were read. Read them again."
      ]
  where
    hex = T.unpack . blockHashToHex

-- | What a cell holds for "no row" or "no height".
none :: Int
none = -1

-- | The tree of the blocks of all the block files of a node. The order of
-- the records does not matter: the tree puts them by place.
--
-- Join the tables of the files with 'mconcat', in the order of the files:
-- the table is then by place already, and is not copied again.
linkBlocks :: Network -> BlockTable -> Either MapError BlockTree
linkBlocks net records = case firstRow hashes (encoded (headerHash net.genesisHeader)) of
  Nothing -> Left NoFirstBlock
  Just first ->
    let parents = VU.generate count (parentOf first)
        heights = heightsFrom (groupRows parents) first
        tree =
          BlockTree
            { table,
              hashes,
              parents,
              heights,
              levels = groupRows heights,
              files = groupRows (VU.generate count fileOf),
              first,
              trunk = VU.empty
            }
        trunk = trunkOf tree
     in Right tree {trunk}
  where
    table = inFileOrder records
    count = rowCount table
    hashes = indexHashes (tableHashes table)
    -- every row below the count has a file
    fileOf row = fromMaybe (error ("linkBlocks: no file for the row " <> show row)) (fileAt table row)
    -- The first block has no parent, whatever its header says, and a later
    -- copy of a block has none, so that it is in no chain
    parentOf first row
      | row == first = none
      | firstRow hashes (hashAt hashes row) /= Just row = none
      | otherwise = fromMaybe none (firstRow hashes (previousHash table row))
    -- The heights from the first block, one generation after the other: a
    -- queue of the rows to visit, in which each row is put once, when its
    -- parent is visited. A row has one parent, so it is put at most once,
    -- and the queue never holds more than every row.
    heightsFrom children first = VU.create $ do
      found <- VUM.replicate count none
      queue <- VUM.new (max 1 count)
      VUM.write found first 0
      VUM.write queue 0 first
      visit children found queue 0 1
      pure found
    visit :: Groups -> VUM.MVector s Int -> VUM.MVector s Int -> Int -> Int -> ST s ()
    visit children found queue = go
      where
        go next end
          | next >= end = pure ()
          | otherwise = do
              row <- VUM.read queue next
              h <- VUM.read found row
              end' <- VU.foldM' (put (h + 1)) end (rowsOf children row)
              go (next + 1) end'
        put h end kid
          | end >= count = pure end
          | otherwise = do
              VUM.write found kid h
              VUM.write queue end kid
              pure (end + 1)

-- | The 32 bytes of a value whose binary form has them, such as a hash.
encoded :: (Serial a) => a -> ByteString
encoded = runPutS . serialize

-- | A value from its binary form, if it reads.
decoded :: (Serial a) => ByteString -> Maybe a
decoded = either (const Nothing) Just . runGetS deserialize

-- | The hash of the block before the block of a row: bytes 4 to 35 of its
-- header.
previousHash :: BlockTable -> Int -> ByteString
previousHash table = B.take hashSize . B.drop 4 . headerBytesAt table

-- | The work of the header of a row, from its bits: bytes 72 to 75 of the
-- header, little-endian.
rowWork :: BlockTable -> Int -> Integer
rowWork table row = compactWork bits
  where
    bits :: Word32
    bits = B.foldr' (\byte acc -> acc `shiftL` 8 .|. fromIntegral byte) 0 field
    field = B.take 4 (B.drop 72 (headerBytesAt table row))

-- | Whether each row is on the chain with the most work among all the
-- linked blocks.
trunkOf :: BlockTree -> VU.Vector Bool
trunkOf tree =
  VU.replicate (rowCount tree.table) False
    VU.// [(row, True) | row <- VU.toList (lineage tree (heaviest (const True) tree tree.first))]

-- | The height of a row, or 'none' for a row that does not link to the
-- first block. A row out of the table raises an error: rows are numbers
-- that the table gave, and 'none' would have called it unlinked.
heightOf :: BlockTree -> Int -> Int
heightOf tree row = cellOf "heightOf" tree.heights row

-- | The row before a row, or 'none' (see 'parents'). A row out of the
-- table raises an error, as in 'heightOf'.
parentOfRow :: BlockTree -> Int -> Int
parentOfRow tree row = cellOf "parentOfRow" tree.parents row

-- | The cell of a row in a column of the tree, which has one for every
-- row of the table.
cellOf :: String -> VU.Vector Int -> Int -> Int
cellOf caller column row = case column VU.!? row of
  Just cell -> cell
  Nothing -> error (caller <> ": the row " <> show row <> " is out of a table of " <> show (VU.length column))
{-# INLINE cellOf #-}

-- | The rows of the chain that ends with a linked row, from the first
-- block: as many as its height and one more, each the parent of the next.
-- Empty for a row that is not linked.
lineage :: BlockTree -> Int -> VU.Vector Int
lineage tree row =
  VU.reverse (VU.unfoldrN (heightOf tree row + 1) (\at -> Just (at, parentOfRow tree at)) row)

-- | A linked row, then the rows that have it before them through rows
-- that pass the test only, by height, then by place. Each comes with the
-- work of its chain above the first row of the list.
--
-- The rows are taken one height at a time: a row of a height needs only
-- the rows kept at the height below, which are a few. So a chain of a
-- million blocks costs a million small steps, and no set of a million
-- rows. The list is lazy, and read once.
climb :: (Int -> Bool) -> BlockTree -> Int -> [(Int, Integer)]
climb passes tree from
  | heightOf tree from < 0 = []
  | otherwise = level [(from, 0)] (heightOf tree from + 1)
  where
    -- Each step is one height higher; the rows of a height above the
    -- highest are none, which ends the list
    level [] _ = []
    level below height = below <> level (mapMaybe (above below) (VU.toList (rowsOf tree.levels height))) (height + 1)
    above below row = do
      guard (passes row)
      work <- lookup (parentOfRow tree row) below
      -- Added now: a sum left for later would hold every sum before it
      let !total = work + rowWork tree.table row
      pure (row, total)

-- | The row whose chain has the most work, among a row and the rows above
-- it through rows that pass the test. Of two with the same work, the one
-- that is first in the files.
heaviest :: (Int -> Bool) -> BlockTree -> Int -> Int
heaviest passes tree from = fst (foldl' better (from, 0) (climb passes tree from))
  where
    better best row = if rank row > rank best then row else best
    rank (row, work) = (work, Down row)

-- | Whether a row links to the first block.
isLinked :: BlockTree -> Int -> Bool
isLinked tree row = heightOf tree row /= none

-- | The block of a linked row.
blockAt :: BlockTree -> Int -> Maybe LinkedBlock
blockAt tree row = do
  guard (isLinked tree row)
  hash <- decoded (hashAt tree.hashes row)
  header <- decoded (headerBytesAt tree.table row)
  place <- placeAt tree.table row
  txCount <- txCountAt tree.table row
  pure LinkedBlock {number = row, height = fromIntegral (heightOf tree row), hash, header, place, txCount}

-- | The first block of the network.
firstBlock :: BlockTree -> Maybe LinkedBlock
firstBlock tree = blockAt tree tree.first

-- | The block with this hash, if it is in the files and links to the
-- first block.
findBlock :: BlockHash -> BlockTree -> Maybe LinkedBlock
findBlock hash tree = firstRow tree.hashes (encoded hash) >>= blockAt tree

-- | Every block that links to the first block, the first included, by
-- height, then by place.
linkedBlocks :: BlockTree -> [LinkedBlock]
linkedBlocks tree = mapMaybe (blockAt tree) (VU.toList (groupedRows tree.levels))

-- | The count of the blocks that link to the first block, the first
-- included.
linkedCount :: BlockTree -> Int
linkedCount tree = VU.length (groupedRows tree.levels)

-- | The linked blocks of the block file with this number, by place,
-- without the first block of the network, which has no undo record: the
-- blocks that the undo file with the same number can hold a record for.
blocksOfFile :: BlockTree -> Int -> [LinkedBlock]
blocksOfFile tree file =
  mapMaybe (blockAt tree) (filter (/= tree.first) (VU.toList (rowsOf tree.files file)))

-- | The blocks whose parent, or a block before it, is not in the files,
-- by place. A node that is syncing downloads blocks ahead, so it has
-- some. They have no height and no undo record.
unlinked :: BlockTree -> [BlockRecord]
unlinked tree = mapMaybe (recordAt tree.table) (filter (not . isCopy tree) (unlinkedRows tree))

-- | The later copies of blocks that are in the files more than once, by
-- place. A node that was stopped by a crash can have some for a time.
duplicates :: BlockTree -> [BlockRecord]
duplicates tree = mapMaybe (recordAt tree.table) (filter (isCopy tree) (unlinkedRows tree))

-- | The rows that do not link to the first block: the blocks without
-- their parent, and the later copies.
unlinkedRows :: BlockTree -> [Int]
unlinkedRows tree = filter (not . isLinked tree) [0 .. rowCount tree.table - 1]

-- | Whether a row holds a block that an earlier row holds too.
isCopy :: BlockTree -> Int -> Bool
isCopy tree row = firstRow tree.hashes (hashAt tree.hashes row) /= Just row

-------------------------------------------------------------------------------
-- Blocks and their undo records
-------------------------------------------------------------------------------

-- | The place of the undo record of blocks, for the blocks that have one.
--
-- It holds a million places on a mainnet node, so it is compact: for each
-- block file, one unboxed array of the rows of its blocks that have a
-- record, rising, each with the place of its record (file, offset, size).
newtype UndoPlaces = UndoPlaces (IntMap (VU.Vector (Int, Int, Int, Int)))
  deriving (Eq, Show)

-- | The places of both. For a block that both have, the place of the
-- first.
instance Semigroup UndoPlaces where
  UndoPlaces a <> UndoPlaces b = UndoPlaces (IntMap.unionWith both a b)
    where
      both x y = VU.fromList (map flat (IntMap.toAscList (IntMap.union (byRow x) (byRow y))))
      byRow = IntMap.fromList . map (\(row, f, o, s) -> (row, (f, o, s))) . VU.toList
      flat (row, (f, o, s)) = (row, f, o, s)

instance Monoid UndoPlaces where
  mempty = UndoPlaces IntMap.empty

instance NFData UndoPlaces where
  rnf (UndoPlaces byFile) = rnf byFile

-- | The places of the undo records of these blocks of one tree. For a
-- block that is listed twice, the last place.
undoPlaces :: [(LinkedBlock, Place)] -> UndoPlaces
undoPlaces pairs = UndoPlaces (IntMap.map (VU.fromList . map flat . IntMap.toAscList) byFile)
  where
    byFile =
      IntMap.fromListWith
        (flip IntMap.union)
        [(block.place.file, IntMap.singleton block.number place) | (block, place) <- pairs]
    flat (row, p) = (row, p.file, p.offset, p.size)

-- | Where the undo record of a block is, if these places have it.
undoPlace :: UndoPlaces -> LinkedBlock -> Maybe Place
undoPlace places block = rowUndo places block.place.file block.number

-- | Where the undo record of a row is, from the file of its block.
rowUndo :: UndoPlaces -> Int -> Int -> Maybe Place
rowUndo (UndoPlaces byFile) file row = do
  placed <- IntMap.lookup file byFile
  search placed 0 (VU.length placed)
  where
    -- The rows of a file rise: a search by halves, from one index to
    -- before another, whose distance falls at each step
    search placed low high
      | low >= high = Nothing
      | otherwise = do
          let middle = (low + high) `div` 2
          (found, f, o, s) <- placed VU.!? middle
          case compare row found of
            LT -> search placed low middle
            GT -> search placed (middle + 1) high
            EQ -> Just (Place f o s)

-- | The same places, without those that fail a test.
keepPlaces :: (Place -> Bool) -> UndoPlaces -> UndoPlaces
keepPlaces keep (UndoPlaces byFile) =
  UndoPlaces (IntMap.filter (not . VU.null) (IntMap.map (VU.filter (\(_, f, o, s) -> keep (Place f o s))) byFile))

-- | The undo records of blocks.
data Pairing = Pairing
  { -- | the place of the undo record of each block that has one
    undo :: !UndoPlaces,
    -- | the blocks whose record the files cannot settle
    doubts :: [Doubt],
    -- | The records that belong to no block of their file. A node that
    -- was stopped by a crash can have some for a time.
    unmatched :: [Place]
  }
  deriving (Eq, Show)

instance NFData Pairing where
  rnf pairing = rnf pairing.undo `seq` rnf pairing.doubts `seq` rnf (map placeTuple pairing.unmatched)

-- | The pairings of several undo files, as one.
instance Semigroup Pairing where
  a <> b = Pairing (a.undo <> b.undo) (a.doubts <> b.doubts) (a.unmatched <> b.unmatched)

instance Monoid Pairing where
  mempty = Pairing mempty [] []

-- | Blocks of one file with the same parent and the same count of
-- transactions, and the records of their undo file whose checksum is
-- right for that parent. The files do not tell which record belongs to
-- which block: see the head of the module.
data Doubt = Doubt
  { -- | in the order in which the blocks came
    blocks :: [BlockHash],
    -- | in the order of the undo file
    records :: [Place]
  }
  deriving (Eq, Show)

instance NFData Doubt where
  rnf doubt = rnf doubt.blocks `seq` rnf (map placeTuple doubt.records)

-- | A place as numbers, to force it.
placeTuple :: Place -> (Int, Int, Int)
placeTuple p = (p.file, p.offset, p.size)

-- | Pairs the blocks of one block file with the records of its undo file
-- by their order alone, when the order decides: every block is on the
-- trunk. Then the records belong to the lowest blocks, in height order.
--
-- 'Nothing' when the order does not decide, and also when the result
-- would show that the facts it relies on are false for this file: more
-- records than blocks, or a record whose count of entries is not the one
-- of its block. 'pairByChecksum' then decides.
pairByOrder ::
  BlockTree ->
  -- | the blocks of one block file, from 'blocksOfFile' of this tree
  [LinkedBlock] ->
  -- | the records of the undo file with the same number, in its order
  [UndoRecord] ->
  Maybe Pairing
pairByOrder tree blocks records
  | null records = Just mempty
  | all onTrunk blocks && length records <= length blocks && and (zipWith fits lowest records) =
      Just (Pairing (undoPlaces (zip lowest (map (.place) records))) [] [])
  | otherwise = Nothing
  where
    -- the trunk has a cell for every row
    onTrunk b =
      fromMaybe (error ("pairByOrder: no trunk cell for the row " <> show b.number)) (tree.trunk VU.!? b.number)
    lowest = sortOn (.height) blocks
    fits b record = record.txCount == entries b

-- | The count of entries in the undo data of a block: one for each
-- transaction but the coinbase.
entries :: LinkedBlock -> Int
entries b = b.txCount - 1

-- | Blocks of one file with the same parent and the same count of
-- transactions, and the records found for them so far.
data Family = Family
  { parent :: !BlockHash,
    -- | in the order in which the blocks came
    members :: [LinkedBlock],
    -- | The records whose checksum is right for the parent, last first,
    -- each with its checksum. Never more than the members.
    found :: [(Place, ByteString)]
  }

-- | What names a family among those of its file: the count of entries of
-- the undo data of each of its blocks, their height, which is the same
-- for all, and their parent, which no other family of that count has.
--
-- The keys are in the order in which a record is tried on the families:
-- by count of entries, since a record is tried on the families of its
-- count only, then the lowest first, since the node connects a block
-- after the block before it.
type FamilyKey = (Int, BlockHeight, BlockHash)

-- | The count of entries of the blocks of a family.
entryCount :: FamilyKey -> Int
entryCount (count, _, _) = count

-- | The families of the blocks of one file.
families :: [LinkedBlock] -> Map FamilyKey Family
families blocks =
  Map.fromList
    [ ((entries first, first.height, first.header.prev), Family first.header.prev members [])
    | members@(first : _) <- Map.elems byKin
    ]
  where
    -- The blocks with the same parent and the same count of entries, in
    -- the order in which they came. The last block goes in first, so that
    -- each other one is put in front of its list in one step.
    byKin = Map.fromListWith (<>) [((b.header.prev, entries b), [b]) | b <- sortOn (Down . (.number)) blocks]

-- | Where the search of a family for each record of an undo file stands.
-- A family that has fewer records than blocks waits for one, and is
-- either ready or blocked.
data Search = Search
  { -- | The families that a record is tried on first: the node can have
    -- connected their blocks, because the block before them is in another
    -- file, or is in a family that has a record.
    ready :: !(Map FamilyKey Family),
    -- | the families on top of a family of this file that has no record
    blocked :: !(Map FamilyKey Family),
    -- | the families that have a record for each block, last first
    complete :: [Family],
    -- | the records that no family took, last first
    lost :: [Place]
  }

-- | Pairs the blocks of one block file with the records of its undo file
-- by the checksums, which needs the bytes of each record.
--
-- A record belongs to a block when its checksum is right for the parent
-- of the block, and its count of entries is right for the block. See the
-- head of the module for the blocks that this cannot tell apart, which
-- are listed as 'doubts'. A record that fits no block, or that is one
-- more than the blocks it fits, is 'unmatched'.
--
-- = The cost
--
-- At most one family can take a record: the one with the parent that
-- makes its checksum right, among those of its count of entries. So the
-- order in which the families are tried changes the cost, and never the
-- result. A file of N blocks that the node wrote by its rules is paired
-- in about N steps and N checksums:
--
-- * A family of blocks with a coinbase only is not tried: the undo data
--   of each of its blocks is the one byte @00@, so its whole record is
--   known before any record is read, and a record is looked up. The first
--   block file of the main network of Bitcoin has 120,000 such blocks.
-- * A record of another count is tried on the ready families of its
--   count, the lowest first. The node connects a block only on top of a
--   block that it has connected, so the family of a record is ready, and
--   the ready families of one count are a few: the next block of each
--   branch. A block that the node never connects stays ready for good,
--   and costs one checksum to each later record of its count. Such blocks
--   are a few in a file: each one took the work of a block to make.
--
-- A record that no ready family takes is tried on the blocked families of
-- its count, so the result does not rest on that rule of the node. This
-- costs a checksum for each of them, and happens only for a record that
-- is 'unmatched', or in a file that the node did not write so.
pairByChecksum ::
  -- | the blocks of one block file, from 'blocksOfFile'
  [LinkedBlock] ->
  -- | the records of the undo file with the same number, in its order,
  -- each with its undo data and checksum, unmasked
  [(UndoRecord, ByteString)] ->
  Pairing
pairByChecksum blocks records =
  Pairing
    { undo = undoPlaces (concatMap fst settled),
      doubts = concatMap snd settled,
      unmatched = reverse end.lost
    }
  where
    settled = map settle (Map.elems (Map.union end.ready end.blocked) <> end.complete)
    end = foldl' assign Search {ready = fromOutside, blocked = fromInside, complete = [], lost = []} records
    every = families blocks
    -- Ready from the start: the families whose parent is no block of the
    -- file
    (fromInside, fromOutside) = Map.partition (\family -> Set.member family.parent inFile) every
    inFile = Set.fromList (map (.hash) blocks)
    -- The families on top of each block
    onTopOf = Map.fromListWith (<>) [(family.parent, [key]) | (key, family) <- Map.toList every]
    -- The whole record of each family of blocks with a coinbase only
    coinbaseOnly =
      Map.fromList
        [ (emptyUndo <> encoded (undoChecksum family.parent emptyUndo), key)
        | (key, family) <- Map.toList every,
          entryCount key == 0
        ]

    assign search (record, bytes) = case familyOf search record bytes of
      Nothing -> search {lost = record.place : search.lost}
      Just (key, family) ->
        give key family {found = (record.place, B.takeEnd checksumSize bytes) : family.found} search

    -- The waiting family that a record belongs to
    familyOf search record bytes
      -- A record of the one byte 00 and its checksum is the key of its
      -- family or belongs to none: no family is tried for it, so a record
      -- that is left over costs one lookup too
      | record.txCount == 0, B.length bytes == B.length emptyUndo + checksumSize = do
          key <- Map.lookup bytes coinbaseOnly
          (,) key <$> (Map.lookup key search.ready <|> Map.lookup key search.blocked)
      | otherwise =
          find
            (accepts bytes . snd)
            (concatMap (Map.toAscList . withEntries record.txCount) [search.ready, search.blocked])
    accepts bytes family = isRight (checkUndo family.parent bytes)

    -- Puts back a family that has one more record. Its first record makes
    -- the families on top of its blocks ready.
    give key family search
      | length family.found == length family.members = risen {complete = family : risen.complete}
      | otherwise = risen {ready = Map.insert key family risen.ready}
      where
        taken = search {ready = Map.delete key search.ready, blocked = Map.delete key search.blocked}
        risen = case family.found of
          [_] ->
            taken
              { ready = Map.union taken.ready (Map.restrictKeys taken.blocked above),
                blocked = Map.withoutKeys taken.blocked above
              }
          _ -> taken
        above = Set.fromList (concatMap (\member -> Map.findWithDefault [] member.hash onTopOf) family.members)

-- | Bytes of the checksum of an undo record.
checksumSize :: Int
checksumSize = 32

-- | The undo data of a block with a coinbase only: no entry.
emptyUndo :: ByteString
emptyUndo = B.singleton 0

-- | The families with this count of entries, which are next to each
-- other in the order of their keys.
withEntries :: Int -> Map FamilyKey a -> Map FamilyKey a
withEntries count = Map.takeWhileAntitone ((== count) . entryCount) . Map.dropWhileAntitone ((< count) . entryCount)

-- | The pairing of a family, once every record of the file has found its
-- family: the record of each of its blocks, and the family as a doubt
-- when the files do not settle it. The blocks take the records in the
-- order in which both came, and a block without one shares the last.
settle :: Family -> ([(LinkedBlock, Place)], [Doubt])
settle family = case NE.nonEmpty (reverse family.found) of
  Nothing -> ([], [])
  Just records@((_, firstSum) :| _) ->
    let places = NE.map fst records
        shared = NE.toList places <> repeat (NE.last places)
        coinbaseOnly = all ((== 0) . entries) family.members
        sameBytes = all ((== firstSum) . snd) records
        settled = coinbaseOnly || (NE.length records == length family.members && sameBytes)
     in (zip family.members shared, [Doubt (map (.hash) family.members) (NE.toList places) | not settled])

-- | Puts the pairing of one undo file in the place of what a pairing has
-- for the file with this number. This is the correction of a pairing by
-- order that a checksum has shown wrong.
replacePairing ::
  -- | the number of the file
  Int ->
  -- | the new pairing of that file, from 'pairByChecksum'
  Pairing ->
  Pairing ->
  Pairing
replacePairing number new old =
  new
    <> Pairing
      { undo = keepPlaces elsewhere old.undo,
        doubts = [d | d <- old.doubts, all elsewhere d.records],
        unmatched = filter elsewhere old.unmatched
      }
  where
    elsewhere place = place.file /= number

-------------------------------------------------------------------------------
-- The main chain
-------------------------------------------------------------------------------

-- | The main chain of a tree, and through it the blocks that are not in
-- it. It holds the tree, the places of the undo records and one number
-- for each block of the chain: ask it for the blocks, and do not keep the
-- lists it gives.
data ChainMap = ChainMap
  { tree :: !BlockTree,
    undo :: !UndoPlaces,
    -- | the row of the block of each height, from the first block to the
    -- best block
    chain :: !(VU.Vector Int)
  }
  deriving (Eq, Show)

-- | A block of the main chain.
data ChainBlock = ChainBlock
  { -- | the block: its height, hash, header, place and count of
    -- transactions
    block :: !LinkedBlock,
    -- | Where its undo data is in the undo file that has the number of
    -- its block file. 'Nothing' for the first block, which has none, and
    -- for the blocks of a chain that 'bestChain' gives without any undo
    -- record (the first block alone).
    undo :: !(Maybe Place)
  }
  deriving (Eq, Show)

-- | The chain with the most work among the chains whose every block but
-- the first has an undo record.
--
-- This is not always the main chain of the node: see "Which chain" at
-- the head of the module. In particular, it can end with a block that
-- the node never connected, when that block shares the undo record of a
-- rival with the same parent and the same count of transactions, and is
-- before it in the files. 'chainTo', with the best block of the node, is
-- always right.
bestChain :: BlockTree -> Pairing -> ChainMap
bestChain tree pairing = chainUpTo tree pairing (heaviest hasUndo tree tree.first)
  where
    hasUndo = isJust . undoOfRow tree pairing.undo

-- | The chain that ends with this block: the node's best block, which
-- names its main chain.
chainTo :: BlockHash -> BlockTree -> Pairing -> Either MapError ChainMap
chainTo tipHash tree pairing = case findBlock tipHash tree of
  Nothing -> Left (UnknownTip tipHash)
  Just tip -> case VU.find (isNothing . undoOfRow tree pairing.undo) (VU.drop 1 (lineage tree tip.number)) of
    Nothing -> Right (chainUpTo tree pairing tip.number)
    Just row -> Left (NoUndoRecord (maybe tipHash (.hash) (blockAt tree row)))

-- | Where the undo record of a row of a tree is, if these places have it.
undoOfRow :: BlockTree -> UndoPlaces -> Int -> Maybe Place
undoOfRow tree places row = do
  file <- fileAt tree.table row
  rowUndo places file row

-- | The map of the chain that ends with a linked row.
chainUpTo :: BlockTree -> Pairing -> Int -> ChainMap
chainUpTo tree pairing tip = ChainMap {tree, undo = pairing.undo, chain = lineage tree tip}

-- | The count of blocks of the main chain: the height of the best block,
-- and one more.
chainLength :: ChainMap -> Int
chainLength chainMap = VU.length chainMap.chain

-- | The block of the main chain at a height, if the chain is that high.
chainBlock :: ChainMap -> BlockHeight -> Maybe ChainBlock
chainBlock chainMap height = chainMap.chain VU.!? fromIntegral height >>= chainRow chainMap

-- | The main chain, from the first block to the best block.
chainBlocks :: ChainMap -> [ChainBlock]
chainBlocks chainMap = mapMaybe (chainRow chainMap) (VU.toList chainMap.chain)

-- | The best block: the last of the main chain.
chainTip :: ChainMap -> Maybe ChainBlock
chainTip chainMap = chainMap.chain VU.!? (VU.length chainMap.chain - 1) >>= chainRow chainMap

-- | A row of the main chain, as a block with its undo record.
chainRow :: ChainMap -> Int -> Maybe ChainBlock
chainRow chainMap row = do
  block <- blockAt chainMap.tree row
  pure ChainBlock {block, undo = undoPlace chainMap.undo block}

-- | The heights of the blocks of the main chain that each block file
-- holds, by the number of the file. The heights of a file are in the
-- order of its blocks in the file, which is not the order of the chain. A
-- file that holds no block of the chain is not listed.
--
-- This is the chain as a reader of the files takes it, one file at a
-- time, in one small array for each file: 'chainBlock' gives the block of
-- a height.
chainByFile :: ChainMap -> [(Int, VU.Vector BlockHeight)]
chainByFile chainMap =
  [ (file, VU.fromList (map (fromIntegral . snd) (x : xs)))
  | x@(file, _) : xs <- groupBy ((==) `on` fst) onChainRows
  ]
  where
    tree = chainMap.tree
    onChainRows =
      [ (file, heightOf tree row)
      | row <- [0 .. rowCount tree.table - 1],
        onChain chainMap row,
        Just file <- [fileAt tree.table row]
      ]

-- | Whether a row is a block of the main chain. The chain has one block
-- at each height, so a row is found in it by its height, without a
-- search.
onChain :: ChainMap -> Int -> Bool
onChain chainMap row = heightOf chainMap.tree row >= 0 && chainMap.chain VU.!? heightOf chainMap.tree row == Just row

-- | The blocks that left the main chain or never were in it, by height,
-- then by place.
staleBlocks :: ChainMap -> [LinkedBlock]
staleBlocks chainMap =
  mapMaybe
    (blockAt chainMap.tree)
    [ row
    | row <- VU.toList (groupedRows chainMap.tree.levels),
      not (onChain chainMap row),
      IntSet.notMember row ahead
    ]
  where
    ahead = IntSet.fromList (aheadRows chainMap)

-- | The blocks that build on the best block, by height, then by place. On
-- a node that is syncing, they are downloaded and not yet connected.
aheadBlocks :: ChainMap -> [LinkedBlock]
aheadBlocks chainMap = mapMaybe (blockAt chainMap.tree) (aheadRows chainMap)

-- | The rows of the blocks that build on the best block.
aheadRows :: ChainMap -> [Int]
aheadRows chainMap = case chainMap.chain VU.!? (VU.length chainMap.chain - 1) of
  Just tip -> drop 1 (map fst (climb (const True) chainMap.tree tip))
  Nothing -> []
