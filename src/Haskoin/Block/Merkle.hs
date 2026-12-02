{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Block.Merkle
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Function to deal with Merkle trees inside blocks.
module Haskoin.Block.Merkle
  ( -- * Merkle Blocks
    MerkleBlock (..),
    MerkleRoot,
    FlagBits,
    PartialMerkleTree,
    buildMerkleRoot,
    merkleBlockTxs,
    testMerkleRoot,
    buildPartialMerkle,
    extractMatches,
    extractIndexedMatches,
    merkleBlockIndexedTxs,
    maxMerkleFlagBits,
    decodeMerkleFlags,
    encodeMerkleFlags,
    calcTreeHeight,
    calcTreeWidth,
    hash2,
    calcHash,
    splitIn,
    boolsToWord8,
  )
where

import Control.DeepSeq
import Control.Monad (replicateM, when)
import Control.Monad.ST (ST, runST)
import Data.Binary (Binary (..))
import Data.Bits
import qualified Data.ByteString as B
import Data.Bytes.Get
import Data.Bytes.Put
import Data.Bytes.Serial
import Data.Either (isRight)
import Data.Hashable
import Data.List.NonEmpty (NonEmpty (..))
import qualified Data.List.NonEmpty as NE
import Data.Serialize (Serialize (..))
import qualified Data.Vector as V
import qualified Data.Vector.Mutable as MV
import Data.Word (Word32, Word8)
import GHC.Generics
import Haskoin.Block.Common
import Haskoin.Crypto.Hash
import Haskoin.Network.Common
import Haskoin.Network.Data
import Haskoin.Transaction.Common

-- | Hash of the block's Merkle root.
type MerkleRoot = Hash256

-- | Bits that are used to rebuild partial merkle tree transaction hash list.
type FlagBits = [Bool]

-- | Partial Merkle tree for a filtered block.
type PartialMerkleTree = [Hash256]

-- | Filtered block: a block with a partial Merkle tree that only includes the
-- transactions that pass a bloom filter that was negotiated.
--
-- __Equality.__ The flags are written as whole bytes, so a proof that
-- 'buildPartialMerkle' made with five flags is read back with eight. 'Eq'
-- and 'Hashable' compare the flags as the bytes that are written
-- ('encodeMerkleFlags'): a merkle block is equal to itself after it is
-- written and read, and two that are written as other bytes are not equal.
-- To drop the zero bits at the end before the comparison would not do: it
-- makes equal two proofs with another number of flag bytes, and
-- 'extractMatches' refuses one of the two.
data MerkleBlock = MerkleBlock
  { -- | block header
    header :: !BlockHeader,
    -- | total number of transactions in block
    txn :: !Word32,
    -- | hashes in depth-first order
    hashes :: !PartialMerkleTree,
    -- | bits to rebuild partial merkle tree
    flags :: !FlagBits
  }
  deriving (Show, Read, Generic, NFData)

instance Eq MerkleBlock where
  a == b = merkleBlockContent a == merkleBlockContent b

instance Hashable MerkleBlock where
  hashWithSalt salt = hashWithSalt salt . merkleBlockContent

-- | What a merkle block is written from: its fields, with the flags as
-- their bytes
merkleBlockContent :: MerkleBlock -> (BlockHeader, Word32, PartialMerkleTree, [Word8])
merkleBlockContent mb = (mb.header, mb.txn, mb.hashes, encodeMerkleFlags mb.flags)

-- | The parse fails for a merkle block that no verifier accepts because of
-- its size alone: more hashes than transactions, or more flag bytes than
-- 'maxMerkleFlagBits' allows. Both are refused by @ExtractMatches@ of
-- @CPartialMerkleTree@ in Bitcoin Core and Bitcoin Cash Node, the first as
-- such and the second as unused flag bits. Checking them here, before the
-- hashes and the flags are read, bounds the memory that a peer can make the
-- parser use. The flag bytes are kept packed and unpacked on demand.
instance Serial MerkleBlock where
  deserialize = do
    header <- deserialize
    ntx <- getWord32le
    VarInt hashCount <- deserialize
    when (hashCount > maxListSize) $
      fail ("List count too large: " ++ show hashCount)
    when (hashCount > fromIntegral ntx) $
      fail $
        "Merkle block with more hashes than transactions: "
          ++ show hashCount
          ++ " hashes, "
          ++ show ntx
          ++ " transactions"
    hashes <- replicateM (fromIntegral hashCount) deserialize
    VarInt flagCount <- deserialize
    let maxBits = maxMerkleFlagBits (fromIntegral ntx) (fromIntegral hashCount)
    when (toInteger flagCount > (maxBits + 7) `div` 8) $
      fail $
        "Merkle block with more flag bytes than its tree can use: "
          ++ show flagCount
          ++ " bytes, at most "
          ++ show ((maxBits + 7) `div` 8)
    flagBytes <- getByteString (fromIntegral flagCount)
    -- The copy lets go of the message buffer. The list of bits is built when
    -- it is asked for.
    return $ MerkleBlock header ntx hashes (decodeMerkleFlags (B.unpack (B.copy flagBytes)))

  serialize (MerkleBlock h ntx hashes flags) = do
    serialize h
    putWord32le ntx
    putVarIntList serialize hashes
    putVarIntList putWord8 (encodeMerkleFlags flags)

instance Binary MerkleBlock where
  put = serialize
  get = deserialize

instance Serialize MerkleBlock where
  put = serialize
  get = deserialize

-- | Largest number of flag bits that a valid partial Merkle tree can use,
-- for a block of the given number of transactions and a proof of the given
-- number of hashes. A proof spends one flag bit on each tree node it visits.
-- Every node it visits lies on the path from the root to one of its hashes,
-- which has at most the tree height plus one nodes, and it cannot visit more
-- nodes than the tree has.
maxMerkleFlagBits ::
  -- | number of transactions in the block
  Integer ->
  -- | number of hashes in the proof
  Integer ->
  Integer
maxMerkleFlagBits ntx hashCount
  | ntx <= 0 || hashCount <= 0 = 0
  | otherwise = min (hashCount * (height + 1)) nodes
  where
    widths = takeWhile (> 1) (iterate (\w -> (w + 1) `div` 2) ntx)
    -- one level per width above one, and the root
    height = toInteger (length widths)
    nodes = sum widths + 1

-- | Unpack Merkle flags into 'FlagBits' structure. The least significant bit
-- of each byte comes first.
decodeMerkleFlags :: [Word8] -> FlagBits
decodeMerkleFlags = concatMap (\w -> map (testBit w) [0 .. 7])

-- | Pack Merkle flags from 'FlagBits'. The last byte is padded with zero bits.
encodeMerkleFlags :: FlagBits -> [Word8]
encodeMerkleFlags bs = map boolsToWord8 $ splitIn 8 bs

-- | Computes the height of a Merkle tree.
calcTreeHeight ::
  -- | number of transactions (leaf nodes)
  Int ->
  -- | height of the merkle tree
  Int
calcTreeHeight ntx
  | ntx < 2 = 0
  | even ntx = 1 + calcTreeHeight (ntx `div` 2)
  | otherwise = calcTreeHeight $ ntx + 1

-- | Computes the width of a Merkle tree at a specific height. The transactions
-- are at height 0.
calcTreeWidth ::
  -- | number of transactions (leaf nodes)
  Int ->
  -- | height at which we want to compute the width
  Int ->
  -- | width of the Merkle tree
  Int
calcTreeWidth ntx h = (ntx + (1 `shiftL` h) - 1) `shiftR` h

-- | A node of a Merkle tree: its hash, whether some leaf below it (or the
-- node itself, for a leaf) is a matching transaction, and its children. A
-- node on the right edge of an odd level has a left child only, and pairs its
-- hash with itself. Every leaf is at the same depth, as in Bitcoin Core.
--
-- The tree is built as a structure rather than as a list of levels indexed
-- by height and position: walking it can never ask for a node that is not
-- there, so the walks need no bounds to be right.
data MerkleNode = MerkleNode
  { hash :: !Hash256,
    match :: !Bool,
    children :: !(Maybe (MerkleNode, Maybe MerkleNode))
  }

-- | Build the Merkle tree over the given leaves, with whether each one
-- matches, in linear time. Also report whether some node combines two
-- identical hashes, which Bitcoin Core calls a mutated tree (CVE-2012-2459).
-- The last node of an odd level pairing with itself does not count as a
-- duplicate.
merkleTree :: NonEmpty (Hash256, Bool) -> (MerkleNode, Bool)
merkleTree leaves = go (NE.map leaf leaves) False
  where
    leaf (h, m) = MerkleNode h m Nothing
    go (n :| []) mutated = (n, mutated)
    go level mutated = let (level', dup) = combine level in go level' (mutated || dup)
    -- the level above, and whether two siblings were identical
    combine (a :| []) = (parent a Nothing :| [], False)
    combine (a :| [b]) = (parent a (Just b) :| [], a.hash == b.hash)
    combine (a :| (b : c : rest)) =
      let (above, dup) = combine (c :| rest)
       in (parent a (Just b) NE.<| above, dup || a.hash == b.hash)
    parent l r =
      MerkleNode
        { hash = hash2 l.hash (maybe l.hash (.hash) r),
          match = l.match || maybe False (.match) r,
          children = Just (l, r)
        }

-- | Height of a tree: the number of levels below its root.
treeHeight :: MerkleNode -> Int
treeHeight n = maybe 0 ((+ 1) . treeHeight . fst) n.children

-- | The node at a position of the level the given number of levels below a
-- node, counting from 0 on the left.
nodeAt :: Int -> Int -> MerkleNode -> Maybe MerkleNode
nodeAt depth pos n
  | depth <= 0 = if pos == 0 then Just n else Nothing
  | otherwise = do
      (l, r) <- n.children
      let half = 1 `shiftL` (depth - 1)
      if pos < half
        then nodeAt (depth - 1) pos l
        else r >>= nodeAt (depth - 1) (pos - half)

-- | Computes the root of a Merkle tree from a list of leaf node hashes. Fails
-- for an empty list, since a block has at least its coinbase, and for a
-- mutated tree, in which two sibling nodes are identical (CVE-2012-2459). A
-- block with duplicate transactions is invalid, and its mutated tree has the
-- same root as the valid block it was derived from.
buildMerkleRoot ::
  -- | transaction hashes (leaf nodes)
  [TxHash] ->
  -- | root of the Merkle tree
  Either String MerkleRoot
buildMerkleRoot [] = Left "buildMerkleRoot: a block needs at least one transaction"
buildMerkleRoot (t : ts)
  | mutated = Left "buildMerkleRoot: duplicate transaction hashes (mutated tree)"
  | otherwise = Right root
  where
    (root, mutated) = computeMerkleRoot t.get (map (.get) ts)

-- | The root of a Merkle tree over its leaves, the first one given apart so
-- that there is always one, and whether the tree is mutated: a port of
-- @ComputeMerkleRoot@ of @src\/consensus\/merkle.cpp@ in Bitcoin Core.
-- Like it, it writes each level over the one below in a single array, so it
-- allocates that array and the 32 bytes of each new hash, and nothing for
-- the shape of the tree. A block of 2,000 transactions takes 2,000 hashes;
-- 'merkleTree' would also build a node for each of them, which the root does
-- not need.
--
-- Every level is checked for two equal siblings, as Core does when it is
-- asked for the mutation flag: equal pairs can appear above the leaves. The
-- last node of an odd level, paired with itself, does not count.
computeMerkleRoot :: Hash256 -> [Hash256] -> (Hash256, Bool)
computeMerkleRoot first rest = runST $ do
  level <- V.thaw (V.fromList (first : rest))
  go level (MV.length level) False
  where
    go :: MV.MVector s Hash256 -> Int -> Bool -> ST s (Hash256, Bool)
    go level size !mutated
      | size <= 1 = do
          root <- MV.read level 0
          return (root, mutated)
      | otherwise = do
          dup <- pairUp level size 0 False
          go level ((size + 1) `div` 2) (mutated || dup)
    -- write the parent of the nodes at pos and pos + 1 at pos / 2; the
    -- writes stay behind the reads, so the level above takes the place of
    -- the one below
    pairUp :: MV.MVector s Hash256 -> Int -> Int -> Bool -> ST s Bool
    pairUp level size pos !dup
      | pos >= size = return dup
      | otherwise = do
          left <- MV.read level pos
          right <- if pos + 1 < size then MV.read level (pos + 1) else return left
          let !parent = hash2 left right
              same = pos + 1 < size && left == right
          MV.write level (pos `div` 2) parent
          pairUp level size (pos + 2) (dup || same)

-- | The parent of two nodes of a Merkle tree: two rounds of SHA-256 over
-- the two hashes written one after the other. It is 'doubleSHA256Pair',
-- which allocates nothing but its result.
hash2 :: Hash256 -> Hash256 -> Hash256
hash2 = doubleSHA256Pair
{-# INLINE hash2 #-}

-- | Computes the hash of a specific node in a Merkle tree, or 'Nothing' when
-- the tree has no node at that height and position. Builds the whole tree,
-- so use 'buildMerkleRoot' or 'buildPartialMerkle' for more than one node.
calcHash ::
  -- | height of the node
  Int ->
  -- | position of the node (0 for the leftmost node)
  Int ->
  -- | transaction hashes (leaf nodes)
  [TxHash] ->
  -- | hash of the node at the specified position
  Maybe Hash256
calcHash _ _ [] = Nothing
calcHash height pos (t : ts)
  | height < 0 || pos < 0 || height > treeHeight root = Nothing
  | otherwise = (.hash) <$> nodeAt (treeHeight root - height) pos root
  where
    (root, _) = merkleTree (NE.map (\x -> (x.get, False)) (t :| ts))

-- | Build a partial Merkle tree. Provide a list of tuples with all transaction
-- hashes in the block, and whether the transaction is to be included in the
-- partial tree. Returns a flag bits structure and the computed partial Merkle
-- tree.
buildPartialMerkle ::
  -- | transaction hash and whether to include
  [(TxHash, Bool)] ->
  -- | flag bits and partial Merkle tree
  (FlagBits, PartialMerkleTree)
buildPartialMerkle [] = ([], [])
buildPartialMerkle (t : ts) = traverseAndBuild root
  where
    (root, _) = merkleTree (NE.map (\(x, m) -> (x.get, m)) (t :| ts))

-- | Depth-first walk that records the partial Merkle tree, like
-- @CPartialMerkleTree::TraverseAndBuild@ in Bitcoin Core. A node with no match
-- below it is stored as a single hash. A node with a match is descended into.
traverseAndBuild :: MerkleNode -> (FlagBits, PartialMerkleTree)
traverseAndBuild n =
  case n.children of
    Just (l, r)
      | n.match ->
          let (leftBits, leftHashes) = traverseAndBuild l
              (rightBits, rightHashes) = maybe ([], []) traverseAndBuild r
           in (True : leftBits ++ rightBits, leftHashes ++ rightHashes)
    _ -> ([n.match], [n.hash])

-- | Depth-first walk that rebuilds a node of the partial Merkle tree, like
-- @CPartialMerkleTree::TraverseAndExtract@ in Bitcoin Core. Returns the hash
-- of the node, the matching transactions below it with their positions in
-- the block, and the flags and hashes that are still unused.
traverseAndExtract ::
  Int ->
  Int ->
  Int ->
  FlagBits ->
  PartialMerkleTree ->
  Either String (Hash256, [(Int, TxHash)], FlagBits, PartialMerkleTree)
traverseAndExtract height pos ntx flags hashes =
  case flags of
    [] -> Left "extractMatches: ran out of flag bits"
    (parentOfMatch : flags')
      | height == 0 || not parentOfMatch ->
          -- a leaf, or a subtree without matches: its hash is stored as is
          case hashes of
            [] -> Left "extractMatches: ran out of hashes"
            (h : hashes') ->
              Right (h, [(pos, TxHash h) | height == 0 && parentOfMatch], flags', hashes')
      | otherwise -> do
          (left, leftMatches, flags'', hashes'') <-
            traverseAndExtract (height - 1) (pos * 2) ntx flags' hashes
          if pos * 2 + 1 < calcTreeWidth ntx (height - 1)
            then do
              (right, rightMatches, flags''', hashes''') <-
                traverseAndExtract (height - 1) (pos * 2 + 1) ntx flags'' hashes''
              -- Two branches never hash the same set of distinct transactions.
              when (left == right) $
                Left "extractMatches: identical left and right branches (mutated tree)"
              return (hash2 left right, leftMatches ++ rightMatches, flags''', hashes''')
            else return (hash2 left left, leftMatches, flags'', hashes'')

-- | Extracts the matching hashes from a partial merkle tree. This will return
-- the list of transaction hashes that have been included (set to true) in
-- a call to 'buildPartialMerkle'. See 'extractIndexedMatches' for what this
-- does not prove.
extractMatches ::
  Network ->
  FlagBits ->
  PartialMerkleTree ->
  -- | number of transaction at height 0 (leaf nodes)
  Int ->
  -- | Merkle root and list of matching transaction hashes
  Either String (MerkleRoot, [TxHash])
extractMatches net flags hashes ntx =
  fmap (map snd) <$> extractIndexedMatches net flags hashes ntx

-- | Like 'extractMatches', and gives the position of each matching
-- transaction in the block, as @ExtractMatches@ does in Bitcoin Core.
--
-- The number of transactions is a claim of whoever made the proof. Nothing
-- here can check it, and it sets the depth of the tree. A 64-byte
-- transaction hashes like an inner node of the tree, so a proof that claims
-- twice as many transactions can present the two halves of such a
-- transaction as two matches (CVE-2017-12842). A verifier that knows the
-- block compares the count with it, as Bitcoin Core does. One that does not
-- can ask for a proof of the coinbase transaction, which is always at
-- position 0, and require the same number of transactions in both proofs.
extractIndexedMatches ::
  Network ->
  FlagBits ->
  PartialMerkleTree ->
  -- | number of transaction at height 0 (leaf nodes)
  Int ->
  -- | Merkle root, and the matching transactions with their positions
  Either String (MerkleRoot, [(Int, TxHash)])
extractIndexedMatches net flags hashes ntx
  | ntx == 0 =
      Left "extractMatches: number of transactions can not be 0"
  | ntx > net.maxBlockSize `div` 60 =
      Left "extractMatches: number of transactions excessively high"
  | length hashes > ntx =
      Left "extractMatches: More hashes provided than the number of transactions"
  | length flags < length hashes =
      Left "extractMatches: At least one bit per node and one bit per hash"
  | otherwise = do
      (root, matches, unusedFlags, unusedHashes) <-
        traverseAndExtract (calcTreeHeight ntx) 0 ntx flags hashes
      let bitsUsed = length flags - length unusedFlags
      -- Only the padding of the last flag byte may stay unused.
      when ((bitsUsed + 7) `div` 8 /= (length flags + 7) `div` 8) $
        Left "extractMatches: All bits were not consumed"
      when (not (null unusedHashes)) $
        Left "extractMatches: All hashes were not consumed"
      return (root, matches)

-- | Helper function to split a list in chunks 'Int' length. Last chunk may be
-- smaller. A chunk length below one gives the whole list as one chunk.
splitIn :: Int -> [a] -> [[a]]
splitIn _ [] = []
splitIn c xs
  | c < 1 = [xs]
  | otherwise = xs1 : splitIn c xs2
  where
    (xs1, xs2) = splitAt c xs

-- | Pack up to eight bools in a byte.
boolsToWord8 :: [Bool] -> Word8
boolsToWord8 [] = 0
boolsToWord8 xs = foldl setBit 0 (map snd $ filter fst $ zip xs [0 .. 7])

-- | Get matching transactions from Merkle block. The partial tree must
-- rebuild the Merkle root of the header that came in the same message. That
-- is all this checks: the caller has to validate the header itself, its proof
-- of work and its place in the chain, and the transaction count is a claim,
-- see 'extractIndexedMatches'.
merkleBlockTxs :: Network -> MerkleBlock -> Either String [TxHash]
merkleBlockTxs net b = map snd <$> merkleBlockIndexedTxs net b

-- | Like 'merkleBlockTxs', with the position of each matching transaction
-- in the block.
merkleBlockIndexedTxs :: Network -> MerkleBlock -> Either String [(Int, TxHash)]
merkleBlockIndexedTxs net b = do
  (root, ths) <- extractIndexedMatches net b.flags b.hashes (fromIntegral b.txn)
  when (root /= b.header.merkle) $
    Left "merkleBlockTxs: Merkle root incorrect"
  return ths

-- | Check if Merkle block root is valid against the block header. See
-- 'merkleBlockTxs' for what that does not prove.
testMerkleRoot :: Network -> MerkleBlock -> Bool
testMerkleRoot net = isRight . merkleBlockTxs net
