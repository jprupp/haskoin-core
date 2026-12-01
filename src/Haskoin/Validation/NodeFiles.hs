{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.NodeFiles
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The block files (@blk*.dat@) and undo files (@rev*.dat@) of a node of
-- either chain: walk their records, check and decode an undo record, and
-- turn a block and its undo data into the t'CoinChanges' of the block, with
-- no set of coins at all.
--
-- = Why
--
-- A program that imports the history of a chain (Haskoin Store) usually
-- replays it block after block, because an input names the coin it spends
-- and nothing more, so the coin must be looked up in the set built so far.
-- The node has done that work already: when it connects a block it writes
-- the coins the block spends to an undo file. With its undo record, each
-- block is complete by itself, so blocks can be read in any order and on
-- every core, with no lookup ('blockUndoChanges'). And since the hashes of
-- the coin set ignore order and combine (@UtxoDelta@ of "Haskoin.Validation.UtxoHash"),
-- the changes of a range of blocks can be hashed apart and checked against
-- a commitment at the end of the range: an undo record that lied about a
-- coin would not match ('rangeDelta'). See the section "Starting without a
-- replay" of @doc\/validation\/README.md@ for the procedure and what such a
-- match proves.
--
-- = The formats
--
-- A block file is a sequence of records: four bytes of the disk magic of
-- the network ('diskMagic'), the length of the block in four bytes
-- (little-endian), the block (@WriteBlock@ of @node\/blockstorage.cpp@ of
-- Bitcoin Core 32.1, @WriteBlockToDisk@ of Bitcoin Cash Node 29.2.0). An
-- undo file is the same with the undo data in place of the block, then a
-- checksum of 32 bytes that the length does not count: the double SHA-256
-- of the hash of the parent of the block followed by the undo data
-- (@WriteBlockUndo@, @UndoWriteToDisk@). The undo data is a list, one entry
-- for each transaction but the coinbase, each entry the list of the coins
-- its inputs spend (@CBlockUndo@, @CTxUndo@ of @undo.h@), each coin as
-- @TxInUndoFormatter@ writes it ('Haskoin.Validation.Snapshot.Compress.parseUndoCoin').
--
-- Where the two nodes differ:
--
-- * __The magic.__ Bitcoin Core frames its records with the magic of the
--   network. Bitcoin Cash Node frames them with a disk magic of its own
--   (@diskMagic@ of @chainparams.cpp@), which is not the network magic:
--   that of Bitcoin on the main network, testnet3 and regtest (because the
--   chain began as Bitcoin's), @cd22a792@ on testnet4.
-- * __The mask.__ Bitcoin Core masks every byte of both files with a key of
--   8 bytes (@blocks\/xor.dat@; byte N with byte N modulo 8 of the key); a
--   node without that file has a key of zeros. Bitcoin Cash Node has no
--   mask: give it 'noXorKey'.
-- * __The coins.__ The same @TxInUndoFormatter@ in both, with the legacy
--   field of a version after the code of a coin of height above zero. On
--   Bitcoin Cash the script of a coin is stored with its token prefix,
--   compressed by the same rules (a prefixed script matches no special
--   form, so it is stored whole), and a script over 10,000 bytes after
--   its prefix is read as @OP_RETURN@ with its prefix kept; on Bitcoin a
--   script over 10,000 bytes is read as @OP_RETURN@. Neither can be in an
--   undo record, since no input can spend such a coin.
-- * __The checksum__ and the framing are the same in both.
--
-- = What the files do not promise
--
-- * The blocks are in the order they came, not in the order of the chain,
--   and stale blocks are there too: the caller links them by the hash of
--   the parent and chooses the chain from its own header chain.
-- * The genesis block has no undo record, and neither has a block that was
--   never connected.
-- * An undo record does not name its block: the checksum covers the parent
--   hash and the undo data only, so two blocks with the same parent whose
--   undo data is the same bytes share one record (two blocks with a
--   coinbase only have the record @00@). "Has an undo record" is not "was
--   connected". 'checkUndo' with the parent hash, then the shape of the
--   block ('blockUndoChanges' refuses a record with another count of
--   entries or of inputs), is all a reader can check.
-- * A file ends in zeros that the node reserved and did not mask, or, for
--   a file the node is writing, possibly in a partial record; after a
--   crash, in bytes that are no record. The walk stops at all three and
--   says which ('End').
-- * Undo data written before Bitcoin Core 0.15 (a data directory synced
--   then and never reindexed) has the height and coinbase flag of the last
--   coin of each transaction only: the others read as height 0. Such a
--   coin cannot be hashed into the coin set, so 'blockUndoChanges' refuses
--   it ('HeightUnknown'). Undo data above the anchors is in the current
--   form.
--
-- = Reading while the node runs
--
-- The files are only ever read here. A reader can walk them while the node
-- runs: walk every undo file first, then the block files. The node writes
-- a block to disk before it connects it, and connects a block only after
-- its parent, so every undo record seen belongs to a block seen after,
-- with all its ancestors. A record the node is writing may be partial: the
-- walk sees its frame only, and the reader of the record checks its
-- checksum ('checkUndo') and the block its header hash. Stopping the node
-- first is the simple safe way; it is not required.
--
-- = Credit
--
-- The walk of records through a t'File' of two actions, the mask, the
-- checksum and the handling of pre-0.15 undo data derive from the modules
-- @Haskoin.Indexer.Node.BlockFiles@ and @Haskoin.Indexer.Node.UndoFiles@ of
-- haskoin-indexer (MIT, Haskoin Developers), adapted to both chains and to
-- the coin parser of "Haskoin.Validation.Snapshot.Compress".
module Haskoin.Validation.NodeFiles
  ( -- * The mask and the magic
    XorKey,
    xorKey,
    noXorKey,
    unmask,
    diskMagic,

    -- * Walking a file
    File (..),
    bytesFile,
    Place (..),
    End (..),
    FileError (..),
    Walk (..),
    BlockRecord (..),
    blockRecords,
    UndoRecord (..),
    undoRecords,

    -- * Reading one record
    readBlock,
    readUndo,

    -- * Undo data
    undoChecksum,
    checkUndo,
    UndoError (..),
    decodeUndo,

    -- * A block and its undo data
    undoView,
    blockUndoChanges,
    checkTxIds,
    rangeDelta,

    -- * Writing records
    blockRecordBytes,
    undoBytes,
    undoRecordBytes,
    undoFromChanges,
  )
where

import Control.Monad (forM, replicateM, unless, when)
import Data.Bits (shiftL, (.|.))
import Data.ByteString.Builder (Builder, byteString, toLazyByteString, word32BE, word32LE, word8)
import Data.ByteString.Lazy qualified as BL
import Data.Bits (xor)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.HashMap.Strict qualified as HashMap
import Data.Word (Word32)
import Haskoin.Block.Common (Block (..), BlockHash, BlockHeader (..), BlockHeight, headerHash)
import Haskoin.Crypto.Hash (Hash256, doubleSHA256)
import Haskoin.Network.Data (ChainFamily (..), Network (..))
import Haskoin.Script.CashToken (splitTokenData)
import Haskoin.Network.Common (VarInt (..))
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash (..), TxIn (..), TxOut (..), txHash)
import Haskoin.Validation.BitcoinCashNode.Block (BlockChanges (..), applyBlockBelowAnchor)
import Haskoin.Validation.BitcoinCore.Block (BlockCoins (..), applyBlock)
import Haskoin.Validation.BitcoinCore.Transaction (isCoinBase)
import Haskoin.Validation.Common (CoinChanges (..), Utxo (..), UtxoView)
import Haskoin.Validation.Merkle (computeMerkleRoot)
import Haskoin.Validation.Snapshot.Compress
  ( CoinScript (..),
    putCompressedScript,
    putDiskVarInt,
    compressAmount,
    Parse,
    RawCoin (..),
    Step (..),
    failParse,
    maxScriptSize,
    parseBytes,
    parseCompactSize,
    parseUndoCoin,
    parseWord32be,
    parseWord32le,
    rawCoinUtxo,
    runParse,
  )
import Haskoin.Validation.UtxoHash (UtxoDelta, utxoDelta)

-------------------------------------------------------------------------------
-- The mask and the magic
-------------------------------------------------------------------------------

-- | The 8 bytes that mask the files of a Bitcoin Core node.
newtype XorKey = XorKey ByteString
  deriving (Eq, Show)

-- | The key from the content of @blocks\/xor.dat@, which must be 8 bytes.
xorKey :: ByteString -> Either String XorKey
xorKey bytes
  | B.length bytes == 8 = Right (XorKey bytes)
  | otherwise = Left ("the key of xor.dat has " <> show (B.length bytes) <> " bytes, not 8")

-- | The key of a node without @xor.dat@ (Bitcoin Core before 28, and every
-- Bitcoin Cash Node): zeros, which mask nothing.
noXorKey :: XorKey
noXorKey = XorKey (B.replicate 8 0)

-- | The true bytes from bytes of a file, given the offset in the file of
-- the first of them: byte N of the file is masked with byte N modulo 8 of
-- the key. Masking again gives the bytes of the file back.
unmask :: XorKey -> Int -> ByteString -> ByteString
unmask (XorKey key) offset bytes
  | B.all (== 0) key = bytes
  | otherwise = B.packZipWith xor bytes mask
  where
    turned = let (end, start) = B.splitAt (offset `mod` 8) key in start <> end
    mask = B.take (B.length bytes) (B.concat (replicate (B.length bytes `div` 8 + 1) turned))

-- | The magic that frames the records of the files of the node of the
-- network: the network magic on Bitcoin; on Bitcoin Cash the disk magic of
-- @chainparams.cpp@ of Bitcoin Cash Node, known for its four networks by
-- their 'name' (@f9beb4d9@ main, @0b110907@ testnet3, @cd22a792@ testnet4,
-- @fabfb5da@ regtest). 'Nothing' for a network of Bitcoin Cash made by
-- hand.
diskMagic :: Network -> Maybe Word32
diskMagic net = case net.chain of
  Bitcoin -> Just net.magic
  BitcoinCash -> case net.name of
    "bch" -> Just 0xf9beb4d9
    "bchtest3" -> Just 0x0b110907
    "bchtest4" -> Just 0xcd22a792
    "bchreg" -> Just 0xfabfb5da
    _ -> Nothing

-------------------------------------------------------------------------------
-- Walking a file
-------------------------------------------------------------------------------

-- | A block or undo file as a walk reads it, in any monad: its size, and at
-- most so many bytes from an offset (fewer at the end of the file). The
-- bytes are those of the disk, still masked. A caller gives these two
-- actions over a file on disk opened for reading; 'bytesFile' gives them
-- for bytes in memory.
data File m = File
  { size :: m Int,
    range :: Int -> Int -> m ByteString
  }

-- | A file whose bytes are in memory.
bytesFile :: (Applicative m) => ByteString -> File m
bytesFile bytes =
  File
    { size = pure (B.length bytes),
      range = \offset count -> pure (B.take count (B.drop offset bytes))
    }

-- | Where a block, or the undo data of a block, is: the number of its file
-- (12 for @blk00012.dat@ and @rev00012.dat@), the offset of its first byte
-- (the frame of 8 bytes is just before), and its length (without the
-- checksum, for undo data).
data Place = Place
  { file :: !Int,
    offset :: !Int,
    size :: !Int
  }
  deriving (Eq, Ord, Show)

-- | What follows the last record that a walk found.
data End
  = -- | nothing: the file ends with its last record
    FileEnd
  | -- | from this offset, zeros that the node reserved
    Reserved !Int
  | -- | at this offset, bytes that are no record (after a crash)
    NotARecord !Int
  deriving (Eq, Show)

-- | A file that cannot be walked: the record at this offset of this file
-- passes the end of the file. The node reserves space before it writes, so
-- a whole file never shows it; a file the node is writing may, for a
-- moment.
data FileError = TruncatedRecord
  { file :: !Int,
    offset :: !Int
  }
  deriving (Eq, Show)

-- | The records of a walk, in the order of the file, and how it ended.
data Walk a = Walk
  { records :: ![a],
    end :: !End
  }
  deriving (Eq, Show)

-- | A block of a block file as a walk reads it.
data BlockRecord = BlockRecord
  { place :: !Place,
    -- | the 80 bytes of its header, a copy
    header :: !BlockHeader,
    -- | its transactions, the coinbase included
    txCount :: !Int
  }
  deriving (Eq, Show)

-- | An undo record of an undo file as a walk reads it.
data UndoRecord = UndoRecord
  { place :: !Place,
    -- | its entries: the transactions of its block but the coinbase
    txCount :: !Int
  }
  deriving (Eq, Show)

-- | The walk of a file from record to record from an offset, reading the
-- frame and the first bytes of each record only.
walkRecords ::
  (Monad m) =>
  Int ->
  Int ->
  (Place -> ByteString -> Maybe a) ->
  Word32 ->
  XorKey ->
  Int ->
  Int ->
  File m ->
  m (Either FileError (Walk a))
walkRecords startSize tailSize decode magic key number from file = go [] from from
  where
    -- the offset grows with each record, by at least its frame
    go found before start = do
      masked <- file.range start (8 + startSize)
      let (header, content) = B.splitAt 8 (unmask key start masked)
      case runParse ((,) <$> parseWord32be <*> parseWord32le) header 0 of
        Done (m, len) _
          | m == magic ->
              let place = Place {file = number, offset = start + 8, size = fromIntegral len}
                  next = place.offset + place.size + tailSize
               in if B.length content < min startSize (place.size + tailSize)
                    then pure (Left (TruncatedRecord number start))
                    else case decode place content of
                      Just !r -> go (r : found) start next
                      Nothing -> done found (NotARecord start)
        _
          | B.null masked -> do
              total <- file.size
              if start > total then pure (Left (TruncatedRecord number before)) else done found FileEnd
          | B.all (== 0) (B.take 8 masked) -> done found (Reserved start)
          | otherwise -> done found (NotARecord start)
    done found e = pure (Right (Walk (reverse found) e))

-- | The blocks of a block file from an offset (0 for the start), with the
-- disk magic of the network ('diskMagic') and the key. At most 97 bytes
-- are read for each block.
blockRecords :: (Monad m) => Word32 -> XorKey -> Int -> Int -> File m -> m (Either FileError (Walk BlockRecord))
blockRecords = walkRecords (80 + 9) 0 blockStart
  where
    blockStart place bytes = case runParse ((,) <$> parseBytes 80 <*> parseCompactSize) bytes 0 of
      Done (h, n) _
        | n > 0 ->
            let record header = Just (BlockRecord place header (fromIntegral n))
             in either (const Nothing) record (runGetS deserialize h)
      _ -> Nothing

-- | The undo records of an undo file from an offset, in the order the node
-- first connected their blocks. At most 17 bytes are read for each.
undoRecords :: (Monad m) => Word32 -> XorKey -> Int -> Int -> File m -> m (Either FileError (Walk UndoRecord))
undoRecords = walkRecords 9 32 undoStart
  where
    undoStart place bytes = case runParse parseCompactSize bytes 0 of
      Done n _ -> Just (UndoRecord place (fromIntegral n))
      _ -> Nothing

-------------------------------------------------------------------------------
-- Reading one record
-------------------------------------------------------------------------------

-- | The block at a place, decoded, if its bytes are all there, decode
-- whole, and its header has the hash expected (a block the node is still
-- writing fails this, and is read again later).
readBlock :: (Monad m) => XorKey -> File m -> Place -> BlockHash -> m (Either String Block)
readBlock key file place expected = do
  bytes <- unmask key place.offset <$> file.range place.offset place.size
  return $ do
    when (B.length bytes /= place.size) (Left "the block is not whole in the file")
    b <- runGetS deserialize bytes
    unless (headerHash b.header == expected) (Left "the block in the file is not the one expected")
    return b

-- | The undo data of the record at a place, checked against the hash of
-- the parent of its block ('checkUndo').
readUndo :: (Monad m) => XorKey -> File m -> Place -> BlockHash -> m (Either String ByteString)
readUndo key file place parent = do
  bytes <- unmask key place.offset <$> file.range place.offset (place.size + 32)
  return $
    if B.length bytes /= place.size + 32
      then Left "the undo record is not whole in the file"
      else checkUndo parent bytes

-------------------------------------------------------------------------------
-- Undo data
-------------------------------------------------------------------------------

-- | The checksum of undo data: double SHA-256 of the hash of the parent of
-- its block, in the order of a header, followed by the undo data.
undoChecksum :: BlockHash -> ByteString -> Hash256
undoChecksum parent undo = doubleSHA256 (runPutS (serialize parent) <> undo)

-- | The undo data of a record (undo data then its 32 bytes of checksum), if
-- the checksum is right for this parent. Every reader of an undo record
-- goes through this: it is what finds a record paired with a block of
-- another parent, or damaged, or not yet written whole.
checkUndo :: BlockHash -> ByteString -> Either String ByteString
checkUndo parent record
  | B.length record <= 32 = Left "the undo record is shorter than its checksum"
  | runPutS (serialize (undoChecksum parent undo)) == checksum = Right undo
  | otherwise = Left "the checksum of the undo record is wrong"
  where
    (undo, checksum) = B.splitAt (B.length record - 32) record

-- | Why undo data, or a block with it, cannot give its changes.
data UndoError
  = -- | the undo data does not decode: what was wrong
    BadUndoData !String
  | -- | its count of entries is not the count of transactions of the block
    -- but the coinbase: the record is not this block's
    UndoTxCountMismatch !Int !Int
  | -- | the entry of the transaction at this index of the block holds
    -- another count of coins than its inputs: the record is not this
    -- block's
    UndoInputCountMismatch !Int
  | -- | a coin of the undo data has no height (undo data of before Bitcoin
    -- Core 0.15): the transaction index in the block and the input
    HeightUnknown !Int !Int
  | -- | the block does not connect with these coins, as its chain applies
    -- it: the reason of the node
    UndoBlockRefused !String
  deriving (Eq, Show)

-- | The coins that a block spends, from its undo data without the
-- checksum: one list for each transaction but the coinbase, one coin for
-- each input, as the node reads them (@CBlockUndo@). A coin read without a
-- height (pre-0.15) has height 0 and coinbase flag 0, as in the node.
decodeUndo :: Network -> ByteString -> Either UndoError [[Utxo]]
decodeUndo net bytes = case runParse undo bytes 0 of
  Done coins n
    | n == B.length bytes -> Right coins
    | otherwise -> Left (BadUndoData (show (B.length bytes - n) <> " bytes follow the undo data"))
  Short _ -> Left (BadUndoData "the undo data ends early")
  Bad e -> Left (BadUndoData e)
  where
    cash = net.chain == BitcoinCash
    undo = listOf (listOf coin)
    coin = do
      raw <- parseUndoCoin cash
      case raw.script of
        ScriptBytes s -> return (rawCoinUtxo raw.code raw.amount (longScript s))
        ScriptSkip _ -> failParse "a script was not read inline"
    -- Bitcoin Cash Node keeps the prefix and replaces a locking script
    -- over 10,000 bytes with OP_RETURN; Bitcoin Core did so in the parser
    longScript s
      | cash = case splitTokenData s of
          Right (_, real)
            | B.length real > maxScriptSize -> B.take (B.length s - B.length real) s <> B.singleton 0x6a
          Left _
            | B.length s > maxScriptSize -> B.singleton 0x6a
          _ -> s
      | otherwise = s

-- | A list that starts with its length as a compact size. The count is at
-- most 0x02000000 ('parseCompactSize'), and each item takes a byte at
-- least, so a count larger than the bytes fails early.
listOf :: Parse a -> Parse [a]
listOf item = parseCompactSize >>= \n -> replicateM (fromIntegral n) item

-------------------------------------------------------------------------------
-- A block and its undo data
-------------------------------------------------------------------------------

-- | The coins that the inputs of a block spend, from its undo data, as a
-- view for 'Haskoin.Validation.processBlock' or for the block functions of
-- a chain: a block can be validated with its undo data alone, with no set
-- of coins, if its scripts and rules are what is checked (the undo record
-- itself is vouched for by 'checkUndo', the shape, and a commitment, see
-- the module header). Inputs beyond the undo data have no coin.
undoView :: Block -> [[Utxo]] -> UtxoView
undoView block undo = \op -> HashMap.lookup op table
  where
    table =
      HashMap.fromList
        [ (i.outpoint, c)
        | (t, cs) <- zip (filter (not . isCoinBase) block.txs) undo,
          (i, c) <- zip t.inputs cs
        ]

-- | The t'CoinChanges' of a block from its undo data, at its height: the
-- same as the block functions of the chain give with a set of coins
-- ('Haskoin.Validation.BitcoinCore.Block.applyBlock',
-- 'Haskoin.Validation.BitcoinCashNode.Block.applyBlockBelowAnchor', which
-- this calls with 'undoView' and which check the merkle root), with no set
-- of coins. Refused: undo data of another shape than the block, and a coin
-- without a height. No rule of the block is checked: that is
-- 'Haskoin.Validation.processBlock' with 'undoView'.
blockUndoChanges :: Network -> BlockHeight -> Block -> [[Utxo]] -> Either UndoError CoinChanges
blockUndoChanges net height block undo = do
  let txs = filter (not . isCoinBase) block.txs
  unless (length txs == length undo) (Left (UndoTxCountMismatch (length txs) (length undo)))
  sequence_
    [ do
        unless (length t.inputs == length cs) (Left (UndoInputCountMismatch k))
        case [j | (j, c) <- zip [0 ..] cs, c.height == 0] of
          j : _ -> Left (HeightUnknown k j)
          [] -> Right ()
    | (k, t, cs) <- zip3 [1 ..] txs undo
    ]
  let view = undoView block undo
  case net.chain of
    Bitcoin ->
      either
        (Left . UndoBlockRefused . show)
        (\c -> Right (CoinChanges c.spent c.created))
        (applyBlock view height block)
    BitcoinCash ->
      either
        (Left . UndoBlockRefused . show)
        (\c -> Right (CoinChanges c.spent c.created))
        (applyBlockBelowAnchor height view block)

-- | The merkle root check of a block from the ids of its transactions, in
-- order, which the caller computed already (@CheckMerkleRoot@ of
-- @CheckBlock@, the same on both chains): 'Left' @bad-txnmrklroot@ when the
-- root is not that of the header, @bad-txns-duplicate@ when the tree is
-- mutated (a repeated tail, CVE-2012-2459).
checkTxIds :: BlockHeader -> [TxHash] -> Either String ()
checkTxIds header ids
  | root /= header.merkle = Left "bad-txnmrklroot"
  | mutated = Left "bad-txns-duplicate"
  | otherwise = Right ()
  where
    (root, mutated) = computeMerkleRoot (map (.get) ids)

-- | The change to the coin set of a range of blocks, each given by its
-- height, hash and t'CoinChanges' (from 'blockUndoChanges'), in any order:
-- the combination of their 'utxoDelta'. Applied to the hash of the set
-- before the range ('Haskoin.Validation.UtxoHash.applyDelta'), it gives
-- the hash of the set after it, to compare with a pinned commitment or
-- with @gettxoutsetinfo@ of the node. The deltas are independent: a caller
-- computes them on every core and combines them with '<>'.
--
-- This is the tool for a range of blocks (from a pinned height to a later
-- one) and for tests. Over a whole chain it is every coin ever made and
-- spent, 7.6 billion operations of the hash on the main network of
-- Bitcoin; a whole import is checked faster by hashing the set at its end
-- and checking each spent coin of an undo record against the output it
-- spends.
rangeDelta :: Network -> [(BlockHeight, BlockHash, CoinChanges)] -> UtxoDelta
rangeDelta net = foldMap (\(h, b, c) -> utxoDelta net h b c)

-------------------------------------------------------------------------------
-- Writing records
-------------------------------------------------------------------------------

-- | A record of a block file as the node writes it (@WriteBlock@,
-- @WriteBlockToDisk@): the disk magic ('diskMagic'), the length of the
-- block in four bytes, the block (with its witnesses on Bitcoin). Unmasked:
-- a writer of a file of Bitcoin Core masks it with 'unmask' at the offset
-- where the record starts, since the mask is its own inverse.
blockRecordBytes :: Word32 -> Block -> ByteString
blockRecordBytes magic block = frame magic body <> body
  where
    body = runPutS (serialize block)

-- | The magic and the length of a record.
frame :: Word32 -> ByteString -> ByteString
frame magic body = BL.toStrict (toLazyByteString (word32BE magic <> word32LE (fromIntegral (B.length body))))

-- | The undo data of a block (@CBlockUndo@): for each transaction but the
-- coinbase, the coins its inputs spend, each as @TxInUndoFormatter::Ser@
-- writes it (the code of height and coinbase flag, a byte 0 for a height
-- above zero, the amount and the script compressed). The inverse of
-- 'decodeUndo'.
undoBytes :: [[Utxo]] -> ByteString
undoBytes undo = BL.toStrict (toLazyByteString (list (list coin) undo))
  where
    list :: (a -> Builder) -> [a] -> Builder
    list item xs = byteString (runPutS (serialize (VarInt (fromIntegral (length xs))))) <> foldMap item xs
    coin :: Utxo -> Builder
    coin u =
      putDiskVarInt (fromIntegral ((u.height `shiftL` 1) .|. (if u.coinbase then 1 else 0)))
        <> (if u.height > 0 then word8 0 else mempty)
        <> putDiskVarInt (compressAmount u.output.value)
        <> putCompressedScript u.output.script

-- | A record of an undo file as the node writes it (@WriteBlockUndo@,
-- @UndoWriteToDisk@): the disk magic, the length of the undo data, the undo
-- data, and the checksum over the hash of the parent of the block and the
-- undo data ('undoChecksum'). Unmasked, as 'blockRecordBytes'.
undoRecordBytes :: Word32 -> BlockHash -> [[Utxo]] -> ByteString
undoRecordBytes magic parent undo = frame magic body <> body <> runPutS (serialize (undoChecksum parent body))
  where
    body = undoBytes undo

-- | The undo data of a block from what connecting it gave: its height, the
-- block, and its t'CoinChanges' (from 'Haskoin.Validation.processBlock').
-- The coins of earlier blocks come from @spent@; a coin that the block
-- makes and spends itself, which t'CoinChanges' leaves out, is built from
-- the block, at its height (the node writes it so). Everything the node
-- writes comes from these: nothing else is needed. 'Left' with the
-- transaction index and the input of an input whose coin is in neither.
undoFromChanges :: BlockHeight -> Block -> CoinChanges -> Either (Int, Int) [[Utxo]]
undoFromChanges height block changes =
  forM (zip [1 ..] (filter (not . isCoinBase) block.txs)) $ \(k, t) ->
    forM (zip [0 ..] t.inputs) $ \(j, i) ->
      maybe (Left (k, j)) Right (HashMap.lookup i.outpoint table)
  where
    own =
      [ (OutPoint (txHash t) n, Utxo {output = o, height, coinbase = isCoinBase t})
      | t <- block.txs,
        (n, o) <- zip [0 ..] t.outputs
      ]
    table = HashMap.fromList (own <> changes.spent)
