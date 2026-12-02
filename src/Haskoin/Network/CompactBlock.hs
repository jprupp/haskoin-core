{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.CompactBlock
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Compact block relay (BIP 152): the messages @sendcmpct@, @cmpctblock@,
-- @getblocktxn@ and @blocktxn@, and what a node does with them: make a
-- compact block from a block, and make the block again from a compact block
-- and the transactions at hand.
--
-- A compact block is a header, a nonce, and for each transaction either the
-- transaction itself or six bytes of a keyed hash of its id (a short id). A
-- peer that already has most of the transactions in its mempool rebuilds
-- the block from them and asks only for those it lacks, so that at the tip
-- a block crosses the network in a few kilobytes and often in no round
-- trip.
--
-- The functions are those of the reference nodes: 'compactBlock' is
-- @CBlockHeaderAndShortTxIDs@, 'rebuild' and 'fill' are @InitData@ and
-- @FillBlock@ of @PartiallyDownloadedBlock@ (@src\/blockencodings.cpp@).
-- They are pure functions of the transactions given, so that a program can
-- call them with whatever it keeps its mempool in, and they give the
-- t'CompactVerdict' that the protocol machines of
-- "Haskoin.Network.Protocol" take (the fields @initCompact@ and
-- @fillCompact@ of their environment), and the machines make their own
-- compact blocks with 'compactBlock' when the environment gives none.
--
-- The two networks differ in one thing: Bitcoin (version 2 of the
-- protocol) makes short ids from the id of the witness form of a
-- transaction, Bitcoin Cash (version 1) from its plain id; on Bitcoin Cash
-- the two are the same. t'ShortIdKind' says which.
--
-- What is left out: the extra pool of transactions that Bitcoin Core also
-- searches (orphans and recent rejects) is the caller's to add to the list
-- it gives; the limit on the number of transactions of a compact block
-- (@MAX_BLOCK_WEIGHT@ over the smallest transaction on Bitcoin) and the
-- size of the buckets of the hash table of short ids, which differ by node
-- and implementation, are not checked; and the order in which the mempool
-- is searched, random upstream, does not matter here, since every
-- transaction given is looked at.
module Haskoin.Network.CompactBlock
  ( -- * Messages
    SendCompact (..),
    CompactBlock (..),
    PrefilledTx (..),
    GetBlockTxn (..),
    BlockTxn (..),
    maxShortId,
    getSendCompact,
    getCompactBlock,
    getGetBlockTxn,
    getBlockTxn,

    -- * Short ids
    ShortIdKind (..),
    shortIdKind,
    shortIdKey,
    shortId,

    -- * Making and rebuilding compact blocks
    compactBlock,
    CompactVerdict (..),
    rebuild,
    fill,
  )
where

import Control.DeepSeq
import Control.Monad (when)
import Data.Binary (Binary (..))
import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.Bytes.Get
import Data.Bytes.Put
import Data.Bytes.Serial
import Data.Maybe (isNothing)
import Data.Serialize (Serialize (..))
import Data.Word (Word32, Word64)
import GHC.Generics (Generic)
import Data.ByteString qualified as B
import Data.Map.Strict qualified as Map
import Haskoin.Block.Common (Block (..), BlockHash, BlockHeader (..))
import Haskoin.Block.Merkle (buildMerkleRoot)
import Haskoin.Crypto.Hash (sha256)
import Haskoin.Crypto.SipHash (sipHash24)
import Haskoin.Network.Common
import Haskoin.Network.Data (Network (..), getNetworkTx)
import Haskoin.Transaction.Common (Tx (..), TxHash (..), txHash, txWitnessHash)

-- | The @sendcmpct@ message. It tells the peer whether to announce new blocks
-- as compact blocks, and which version of the protocol to use. Version 1
-- identifies transactions by their txid and version 2 by their wtxid.
--
-- On the wire the announce flag is one byte. This instance has no network,
-- and reads any byte but 0 as 'True', the wider reading of the two nodes.
-- Read a message of a network with 'getSendCompact', as
-- 'Haskoin.Network.Message.getMessage' does.
data SendCompact = SendCompact
  { -- | announce blocks with @cmpctblock@ instead of @inv@ or @headers@
    announce :: !Bool,
    -- | compact block protocol version
    version :: !Word64
  }
  deriving (Eq, Show, Read, Generic, NFData)

instance Serial SendCompact where
  deserialize = SendCompact <$> ((/= 0) <$> getWord8) <*> getWord64le
  serialize (SendCompact a v) = do
    putWord8 (if a then 1 else 0)
    putWord64le v

instance Binary SendCompact where
  put = serialize
  get = deserialize

instance Serialize SendCompact where
  put = serialize
  get = deserialize

-- | Read a @sendcmpct@ message of a network. On a network without a fork id
-- an announce byte other than 0 and 1 fails the parse. BIP 152 says that the
-- byte "MUST have a value of either 1 or 0", and Bitcoin Core discourages
-- and disconnects the peer that sends another value ("invalid sendcmpct
-- announce field"). On a Bitcoin Cash network any byte but 0 is 'True':
-- Bitcoin Cash Node reads the byte into a @bool@ and keeps the peer.
--
-- Both fields are read before the byte is judged, as in Bitcoin Core, so a
-- message that is cut short fails for its length.
getSendCompact :: (MonadGet m) => Network -> m SendCompact
getSendCompact net = do
  byte <- getWord8
  v <- getWord64le
  when (byte > 1 && isNothing net.sigHashForkId) $
    fail ("sendcmpct: the announce byte must be 0 or 1, and it is " ++ show byte)
  return (SendCompact (byte /= 0) v)

-- | Largest short transaction identifier. Short identifiers are six bytes.
maxShortId :: Word64
maxShortId = 0xffffffffffff

getShortId :: (MonadGet m) => m Word64
getShortId = do
  low <- getWord32le
  high <- getWord16le
  return $ fromIntegral high `shiftL` 32 .|. fromIntegral low

putShortId :: (MonadPut m) => Word64 -> m ()
putShortId x
  | x > maxShortId = error ("Short transaction id does not fit six bytes: " ++ show x)
  | otherwise = do
      putWord32le (fromIntegral x)
      putWord16le (fromIntegral (x `shiftR` 32))

-- | A transaction sent along with a compact block, with its position in the
-- block.
data PrefilledTx = PrefilledTx
  { -- | position of the transaction in the block
    index :: !Word32,
    -- | the transaction
    tx :: !Tx
  }
  deriving (Eq, Show, Generic, NFData)

-- | The @cmpctblock@ message: a block header with short identifiers for most
-- of its transactions, and the full transactions the sender expects the peer
-- to lack. Positions in the block are absolute here; on the wire each one is
-- encoded as its distance from the previous one, as BIP 152 requires.
data CompactBlock = CompactBlock
  { -- | block header
    header :: !BlockHeader,
    -- | nonce the short identifiers were computed with
    nonce :: !Word64,
    -- | short identifiers of the transactions not sent in full
    shortIds :: ![Word64],
    -- | transactions sent in full, in order of their position
    prefilled :: ![PrefilledTx]
  }
  deriving (Eq, Show, Generic, NFData)

-- | This form knows no network, so it takes positions of up to 32 bits and
-- reads transactions in the extended format. Use 'getCompactBlock' for a
-- message from a peer.
instance Serial CompactBlock where
  deserialize = compactBlockWith maxBound deserialize

  serialize c = do
    serialize c.header
    putWord64le c.nonce
    putVarIntList putShortId c.shortIds
    putDifferentialList (.index) (serialize . (.tx)) c.prefilled

instance Binary CompactBlock where
  put = serialize
  get = deserialize

instance Serialize CompactBlock where
  put = serialize
  get = deserialize

-- | The @getblocktxn@ message. It asks for the transactions at the given
-- positions of a block. Positions are absolute here and differentially
-- encoded on the wire.
data GetBlockTxn = GetBlockTxn
  { -- | hash of the block
    hash :: !BlockHash,
    -- | positions of the wanted transactions, in increasing order
    indexes :: ![Word32]
  }
  deriving (Eq, Show, Generic, NFData)

-- | This form knows no network, so it takes positions of up to 32 bits. Use
-- 'getGetBlockTxn' for a message from a peer.
instance Serial GetBlockTxn where
  deserialize = GetBlockTxn <$> deserialize <*> getDifferentialList maxBound return
  serialize g = do
    serialize g.hash
    putDifferentialList id (const (return ())) g.indexes

instance Binary GetBlockTxn where
  put = serialize
  get = deserialize

instance Serialize GetBlockTxn where
  put = serialize
  get = deserialize

-- | The @blocktxn@ message, the answer to t'GetBlockTxn'.
data BlockTxn = BlockTxn
  { -- | hash of the block
    hash :: !BlockHash,
    -- | the requested transactions, in the order they were asked for
    transactions :: ![Tx]
  }
  deriving (Eq, Show, Generic, NFData)

instance Serial BlockTxn where
  deserialize = BlockTxn <$> deserialize <*> getVarIntList deserialize
  serialize b = do
    serialize b.hash
    putVarIntList serialize b.transactions

instance Binary BlockTxn where
  put = serialize
  get = deserialize

instance Serialize BlockTxn where
  put = serialize
  get = deserialize

-- | Read a @cmpctblock@ message of a network. On Bitcoin a position above
-- 65535 fails the parse, and so does a block of more than 65535
-- transactions, as in Bitcoin Core ("indexes overflowed 16 bits"). On
-- Bitcoin Cash positions have 32 bits, as in Bitcoin Cash Node, and the
-- transactions are read in the old format.
getCompactBlock :: (MonadGet m) => Network -> m CompactBlock
getCompactBlock net = compactBlockWith net.maxCompactBlockIndex (getNetworkTx net)

compactBlockWith :: (MonadGet m) => Word32 -> m Tx -> m CompactBlock
compactBlockWith maxIndex getTx = do
  header <- deserialize
  nonce <- getWord64le
  shortIds <- getVarIntList getShortId
  prefilled <- getDifferentialList maxIndex (\i -> PrefilledTx i <$> getTx)
  -- The positions of a block of n transactions are 0 to n - 1, and Bitcoin
  -- Core refuses a count above the largest value of its position type.
  when (toInteger (length shortIds) + toInteger (length prefilled) > toInteger maxIndex) $
    fail ("Compact block: indexes overflowed " ++ show (indexBits maxIndex) ++ " bits")
  return (CompactBlock header nonce shortIds prefilled)

-- | Read a @getblocktxn@ message of a network. On Bitcoin a position above
-- 65535 fails the parse, as in Bitcoin Core ("differential value overflow").
getGetBlockTxn :: (MonadGet m) => Network -> m GetBlockTxn
getGetBlockTxn net =
  GetBlockTxn <$> deserialize <*> getDifferentialList net.maxCompactBlockIndex return

-- | Read a @blocktxn@ message of a network. On a network without SegWit the
-- transactions are read in the old format, see 'getNetworkTx'.
getBlockTxn :: (MonadGet m) => Network -> m BlockTxn
getBlockTxn net = BlockTxn <$> deserialize <*> getVarIntList (getNetworkTx net)

-- | Width of the position type that holds this largest position.
indexBits :: Word32 -> Int
indexBits maxIndex
  | maxIndex <= 0xffff = 16
  | otherwise = 32

-- | Read a list whose elements each start with a block position. The first
-- position is written as is, and every later one as its distance from the
-- previous position minus one. A position above the given largest one fails
-- the parse. Positions are strict numbers, so a long list costs no more than
-- its cells.
getDifferentialList :: (MonadGet m) => Word32 -> (Word32 -> m a) -> m [a]
getDifferentialList maxIndex element = do
  VarInt count <- deserialize
  when (count > maxListSize) $
    fail ("List count too large: " ++ show count)
  -- Positions increase strictly, so there are at most maxIndex + 1 of them.
  when (count > limit + 1) $ tooFar count
  go count Nothing []
  where
    limit = fromIntegral maxIndex :: Word64
    tooFar x =
      fail ("Block position does not fit " ++ show (indexBits maxIndex) ++ " bits: " ++ show x)
    go 0 _ acc = return (reverse acc)
    go n previous acc = do
      VarInt distance <- deserialize
      -- Checked first, so that the sum below cannot wrap around.
      when (distance > limit) $ tooFar distance
      let position = distance + maybe 0 (\p -> fromIntegral p + 1) previous
      when (position > limit) $ tooFar position
      let !i = fromIntegral position :: Word32
      x <- element i
      go (n - 1) (Just i) (x : acc)

-- | Write a list whose elements each carry a block position, in the encoding
-- that 'getDifferentialList' reads. Positions must be strictly increasing,
-- otherwise their distances cannot be encoded and this is an error.
putDifferentialList :: (MonadPut m) => (a -> Word32) -> (a -> m ()) -> [a] -> m ()
putDifferentialList position element xs = do
  putVarInt (length xs)
  go Nothing xs
  where
    go _ [] = return ()
    go previous (x : rest) = do
      let i = position x
      case previous of
        Nothing -> putVarInt i
        Just p
          | i > p -> putVarInt (i - p - 1)
          | otherwise ->
              error ("Block positions must be strictly increasing: " ++ show p ++ " then " ++ show i)
      element x
      go (Just i) rest

-- | Which id of a transaction the short ids are made from.
data ShortIdKind
  = -- | the id of the transaction (version 1, Bitcoin Cash)
    ByTxId
  | -- | the id of its witness form (version 2, Bitcoin)
    ByWitnessId
  deriving (Eq, Show, Read, Generic, NFData)

-- | The short ids of a network: by witness id where there is SegWit.
shortIdKind :: Network -> ShortIdKind
shortIdKind net
  | net.segWit = ByWitnessId
  | otherwise = ByTxId

-- | The key of the short ids of a compact block: the first sixteen bytes of
-- the SHA-256 of its header and its nonce, as two little-endian numbers
-- (@FillShortTxIDSelector@).
shortIdKey :: BlockHeader -> Word64 -> (Word64, Word64)
shortIdKey header nonce =
  let digest = runPutS (serialize (sha256 (runPutS (serialize header >> putWord64le nonce))))
      le = B.foldr (\x acc -> acc `shiftL` 8 .|. fromIntegral x) 0
   in (le (B.take 8 digest), le (B.take 8 (B.drop 8 digest)))

-- | The short id of a transaction: the six low bytes of the SipHash-2-4 of
-- its id with the key of the block (@GetShortID@).
shortId :: ShortIdKind -> (Word64, Word64) -> Tx -> Word64
shortId kind (k0, k1) tx =
  let TxHash h = case kind of
        ByTxId -> txHash tx
        ByWitnessId -> txWitnessHash tx
   in sipHash24 k0 k1 (runPutS (serialize h)) .&. maxShortId

-- | A block as a compact block with this nonce: the coinbase whole, and the
-- short id of every other transaction (@CBlockHeaderAndShortTxIDs@). Both
-- nodes draw the nonce at random for each compact block they make.
compactBlock :: ShortIdKind -> Word64 -> Block -> CompactBlock
compactBlock kind nonce blk =
  CompactBlock
    { header = blk.header,
      nonce = nonce,
      shortIds = map (shortId kind (shortIdKey blk.header nonce)) (drop 1 blk.txs),
      prefilled = [PrefilledTx 0 tx | tx <- take 1 blk.txs]
    }

-- | What the node makes of a compact block when it tries to rebuild the
-- block from its mempool (@ReadStatus@ of @PartiallyDownloadedBlock@).
data CompactVerdict
  = -- | the message is malformed (@READ_STATUS_INVALID@): the peer is at
    -- fault
    CompactInvalid
  | -- | the rebuild failed in a way the peer cannot be blamed for, such as a
    -- collision of short ids (@READ_STATUS_FAILED@)
    CompactFailed
  | -- | the block is whole
    CompactComplete !Block
  | -- | these positions of transactions are missing
    CompactMissing ![Word32]
  deriving (Eq, Show, Read, Generic, NFData)

-- | The places of a compact block, in order: a transaction that it
-- carries, or a short id. 'Nothing' when a transaction is placed past the
-- end, twice at one place, or is null (no inputs and no outputs).
places :: CompactBlock -> Maybe [Either Word64 Tx]
places cb
  | any (\p -> null p.tx.inputs && null p.tx.outputs) cb.prefilled = Nothing
  | Map.size given /= length cb.prefilled = Nothing
  | otherwise = go 0 cb.shortIds given
  where
    given = Map.fromList [(p.index, p.tx) | p <- cb.prefilled]
    total = fromIntegral (length cb.shortIds + length cb.prefilled) :: Word32
    go :: Word32 -> [Word64] -> Map.Map Word32 Tx -> Maybe [Either Word64 Tx]
    go i ids rest
      | i >= total = if Map.null rest && null ids then Just [] else Nothing
      | otherwise = case Map.lookup i rest of
          Just tx -> (Right tx :) <$> go (i + 1) ids (Map.delete i rest)
          Nothing -> case ids of
            sid : more -> (Left sid :) <$> go (i + 1) more rest
            [] -> Nothing

-- | The block of a list of transactions, if they are those of the header
-- (the merkle root of @FillBlock@'s @CheckBlock@).
finish :: CompactBlock -> [Tx] -> CompactVerdict
finish cb txs
  | buildMerkleRoot (map txHash txs) == Right cb.header.merkle = CompactComplete (Block cb.header txs)
  | otherwise = CompactFailed

-- | The transaction given for each short id of a compact block: none for
-- an id that two different transactions share, as upstream resets a place
-- that a second transaction matches.
candidates :: ShortIdKind -> [Tx] -> CompactBlock -> Map.Map Word64 (Maybe Tx)
candidates kind pool cb =
  Map.fromListWith
    same
    [(sid, Just tx) | tx <- pool, let sid = shortId kind key tx, Map.member sid wanted]
  where
    key = shortIdKey cb.header cb.nonce
    wanted = Map.fromList [(sid, ()) | sid <- cb.shortIds]
    same (Just a) (Just b) | txWitnessHash a == txWitnessHash b = Just a
    same _ _ = Nothing

-- | Rebuild a block from a compact block and some transactions, those of a
-- mempool (@PartiallyDownloadedBlock::InitData@): the block, the positions
-- that no transaction fits, a failure that is nobody's fault when two
-- transactions of the block have one short id, or a malformed message
-- (a null header, no transaction at all, a transaction placed wrong). A
-- short id that two of the transactions given share fits none of them.
rebuild :: ShortIdKind -> [Tx] -> CompactBlock -> CompactVerdict
rebuild kind pool cb = case places cb of
  _ | cb.header.bits == 0 || (null cb.shortIds && null cb.prefilled) -> CompactInvalid
  Nothing -> CompactInvalid
  Just slots
    | Map.size distinct /= length cb.shortIds -> CompactFailed
    | otherwise ->
        let found = map (either (\sid -> Map.lookup sid cands >>= id) Just) slots
            missing = [i | (i, Nothing) <- zip [0 ..] found]
         in if null missing
              then finish cb [tx | Just tx <- found]
              else CompactMissing missing
  where
    distinct = Map.fromList [(sid, ()) | sid <- cb.shortIds]
    cands = candidates kind pool cb

-- | Finish a block with the transactions that were missing, in the order
-- of their positions (@PartiallyDownloadedBlock::FillBlock@): too few or
-- too many is malformed, and a block whose merkle root does not match is a
-- failure. The transactions of the mempool are found again as 'rebuild'
-- found them, so give the same ones.
fill :: ShortIdKind -> [Tx] -> CompactBlock -> [Tx] -> CompactVerdict
fill kind pool cb sent = case places cb of
  Nothing -> CompactInvalid
  Just slots ->
    let found = map (either (\sid -> Map.lookup sid cands >>= id) Just) slots
     in maybe CompactInvalid (finish cb) (merge found sent)
  where
    cands = candidates kind pool cb
    -- each gap takes the next transaction sent; none may be left over
    merge [] [] = Just []
    merge [] (_ : _) = Nothing
    merge (Just tx : rest) more = (tx :) <$> merge rest more
    merge (Nothing : rest) (tx : more) = (tx :) <$> merge rest more
    merge (Nothing : _) [] = Nothing
