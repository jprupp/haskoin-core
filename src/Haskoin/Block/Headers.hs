{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE FlexibleInstances #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Block.Headers
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Block chain header synchronization and proof-of-work consensus functions.
module Haskoin.Block.Headers
  ( -- * Block Headers
    BlockNode (..),
    BlockHeaders (..),
    BlockWork,
    genesisNode,
    genesisBlock,
    isGenesis,
    chooseBest,

    -- ** Header Store
    parentBlock,
    getParents,
    getAncestor,
    getAncestorEither,
    splitPoint,
    connectBlocks,
    connectBlock,
    blockLocator,

    -- ** Header Memory Store
    HeaderMemory (..),
    HeaderState,
    runHeaderMemory,
    evalHeaderMemory,
    execHeaderMemory,
    BlockMap,
    initialChain,
    genesisMap,

    -- ** Validation
    validBlock,
    validCP,
    afterLastCP,
    bip34,
    validVersion,
    validTimeWarp,
    medianTime,
    mtp,

    -- ** Difficulty
    nextWorkRequired,
    nextWorkRequiredWith,
    nextPowWorkRequired,
    calcNextWork,
    lastNoMinDiff,
    diffInterval,
    nextEdaWorkRequired,
    nextDaaWorkRequired,
    daaFirstParent,
    computeTarget,
    getSuitableBlock,
    nextAsertWorkRequired,
    asertAnchor,
    computeAsertBits,
    isValidPOW,
    blockPOW,
    headerWork,
    compactWork,

    -- ** Helper Functions
    blockLocatorNodes,
    skipHeight,
    appendBlocks,
    mineBlock,
    computeSubsidy,
    firstGreaterOrEqual,
    lastSmallerOrEqual,
    firstGreaterOrEqualEither,
    lastSmallerOrEqualEither,
  )
where

import Control.DeepSeq
import Control.Monad (ap, guard, liftM, unless, when)
import Data.Binary (Binary (..))
import Data.Bits (shiftL, shiftR, (.&.))
import Data.ByteString qualified as B
import Data.ByteString.Short (ShortByteString, fromShort, toShort)
import Data.Bytes.Get hiding (skip)
import Data.Bytes.Put
import Data.Bytes.Serial
import Data.Function (on)
import Data.Void (Void, absurd)
import Data.HashMap.Strict (HashMap)
import Data.HashMap.Strict qualified as HashMap
import Data.Hashable
import Data.Int (Int32)
import Data.List.NonEmpty (NonEmpty (..))
import Data.List.NonEmpty qualified as NE
import Data.Maybe (isJust)
import Data.Ord (comparing)
import Data.Serialize (Serialize (..))
import Data.Word (Word32, Word64)
import GHC.Generics (Generic)
import Haskoin.Block.Common
import Haskoin.Crypto hiding ((:|))
import Haskoin.Network.Data
import Haskoin.Util
import Numeric (showHex)

-- | Memory-based map from the hash of a block to its serialized t'BlockNode'.
-- 'ShortByteString' is used to avoid memory fragmentation and make the data
-- structure compact.
--
-- The key is the whole hash, as in the block index of Bitcoin Core. A shorter
-- key saves about 50 bytes for each header, but two blocks can then share a
-- key, and the map keeps one of them only. A peer can make such a pair where
-- proof of work is cheap, as on a test network.
type BlockMap = HashMap BlockHash ShortByteString

-- | Represents accumulated work in the block chain so far.
type BlockWork = Integer

-- | Data structure representing a block header and its position in the
-- block chain.
data BlockNode = BlockNode
  { header :: !BlockHeader,
    height :: !BlockHeight,
    -- | accumulated work so far
    work :: !BlockWork,
    -- | skip magic block hash
    skip :: !BlockHash
  }
  deriving (Show, Read, Generic, NFData)

-- | Hashes the header only, so that two nodes that are equal hash alike.
instance Hashable BlockNode where
  hashWithSalt salt = hashWithSalt salt . (.header)

instance Serial BlockNode where
  deserialize = do
    header <- deserialize
    height <- getWord32le
    work <- getInteger
    -- Chain work is a 256-bit unsigned number in Bitcoin Core.
    when (work < 0 || work >= 2 ^ (256 :: Int)) $
      fail "BlockNode: chain work out of range"
    if height == 0
      then do
        let skip = headerHash header
        return BlockNode {..}
      else do
        skip <- deserialize
        return BlockNode {..}
  serialize bn = do
    serialize $ bn.header
    putWord32le $ bn.height
    putInteger $ bn.work
    case bn.height of
      0 -> return ()
      _ -> serialize $ bn.skip

instance Serialize BlockNode where
  put = serialize
  get = deserialize

instance Binary BlockNode where
  put = serialize
  get = deserialize

-- | Two nodes are the same when they hold the same header.
instance Eq BlockNode where
  (==) = (==) `on` (.header)

-- | Nodes are ordered by height, then by header, so that equal nodes compare
-- as equal and nodes at the same height still have a total order.
instance Ord BlockNode where
  compare = comparing (\bn -> (bn.height, bn.header))

-- | Memory-based header tree: every header that was added, and the best
-- block. It is the store of t'HeaderState', for tests and for programs that
-- keep no database. Start from 'initialChain'
-- and add headers with 'connectBlocks'. A store made by hand must hold the
-- genesis block and the parent of every other block it holds. The functions
-- that walk down a chain give 'Left' or 'Nothing' on a store that does not.
data HeaderMemory = HeaderMemory
  { blocks :: !BlockMap,
    best :: !BlockNode
  }
  deriving (Eq, Show, Read, Generic, Hashable, NFData)

-- | Typeclass for block header chain storage monad.
--
-- The store is a database of the caller, in a monad over 'IO' of its own,
-- or a t'HeaderMemory' run with t'HeaderState'. The class has no instance
-- for a monad transformer: a walk that must stop on an error takes a
-- comparison that gives 'Either' ('firstGreaterOrEqualEither'), and an
-- environment is an argument of the caller's own monad.
class (Monad m) => BlockHeaders m where
  -- | Add a new t'BlockNode' to the chain. Does not validate.
  addBlockHeader :: BlockNode -> m ()

  -- | Get a t'BlockNode' associated with a t'BlockHash'.
  getBlockHeader :: BlockHash -> m (Maybe BlockNode)

  -- | Locate the t'BlockNode' for the highest block in the chain
  getBestBlockHeader :: m BlockNode

  -- | Set the highest block in the chain.
  setBestBlockHeader :: BlockNode -> m ()

  -- | Add a continuous bunch of block headers the chain. Does not validate.
  addBlockHeaders :: [BlockNode] -> m ()
  addBlockHeaders = mapM_ addBlockHeader

-- | The functions of this module run over a t'HeaderMemory': a function
-- from the store before to a result and the store after, with the
-- 'BlockHeaders' instance that reads and writes it. It is a plain function
-- in a newtype, written here so that the library needs no monad
-- transformer: run it with 'runHeaderMemory', 'evalHeaderMemory' or
-- 'execHeaderMemory'. The store is forced when a header is added, as the
-- strict state monad it replaces did.
newtype HeaderState a = HeaderState (HeaderMemory -> (a, HeaderMemory))

-- | Run over a store: the result and the store after.
runHeaderMemory :: HeaderState a -> HeaderMemory -> (a, HeaderMemory)
runHeaderMemory (HeaderState f) = f

-- | Run over a store: the result.
evalHeaderMemory :: HeaderState a -> HeaderMemory -> a
evalHeaderMemory m = fst . runHeaderMemory m

-- | Run over a store: the store after.
execHeaderMemory :: HeaderState a -> HeaderMemory -> HeaderMemory
execHeaderMemory m = snd . runHeaderMemory m

instance Functor HeaderState where
  fmap = liftM

instance Applicative HeaderState where
  pure a = HeaderState (\s -> (a, s))
  (<*>) = ap

instance Monad HeaderState where
  HeaderState f >>= k = HeaderState $ \s -> case f s of
    (a, s') -> runHeaderMemory (k a) s'

instance BlockHeaders HeaderState where
  addBlockHeader bn = HeaderState (\s -> let !s' = addBlockHeaderMemory bn s in ((), s'))
  getBlockHeader bh = HeaderState (\s -> (getBlockHeaderMemory bh s, s))
  getBestBlockHeader = HeaderState (\s -> (s.best, s))
  setBestBlockHeader bn = HeaderState (\s -> ((), s {best = bn}))

-- | The next step of a computation of the store that can fail: the second
-- runs on the 'Right' of the first. All that the functions of this module
-- need of an error inside the monad of a store.
(>>=?) :: (Monad m) => m (Either e a) -> (a -> m (Either e b)) -> m (Either e b)
m >>=? k = m >>= either (return . Left) k

infixl 1 >>=?

-- | The next step of a computation of the store that can find nothing.
(>>=!) :: (Monad m) => m (Maybe a) -> (a -> m (Maybe b)) -> m (Maybe b)
m >>=! k = m >>= maybe (return Nothing) k

infixl 1 >>=!

-- | A lookup of the store, with this reason when it finds nothing.
orFail :: (Monad m) => e -> m (Maybe a) -> m (Either e a)
orFail e = fmap (maybe (Left e) Right)

-- | Initialize memory-based chain.
initialChain :: Network -> HeaderMemory
initialChain net =
  HeaderMemory
    { blocks = genesisMap net,
      best = genesisNode net
    }

-- | Initialize map for memory-based chain.
genesisMap :: Network -> BlockMap
genesisMap net =
  addBlockToMap (genesisNode net) HashMap.empty

-- | Add block header to memory block map.
addBlockHeaderMemory :: BlockNode -> HeaderMemory -> HeaderMemory
addBlockHeaderMemory bn s = s {blocks = addBlockToMap bn s.blocks}

-- | Get block header from memory block map. 'addBlockToMap' puts each node
-- under the hash of its header, but the constructor of t'HeaderMemory' is
-- public, so a map made by hand can hold a node under another key. The node
-- found is returned only when its header has the hash that was asked for.
getBlockHeaderMemory :: BlockHash -> HeaderMemory -> Maybe BlockNode
getBlockHeaderMemory bh s = do
  bs <- bh `HashMap.lookup` s.blocks
  node <- eitherToMaybe . runGetS deserialize $ fromShort bs
  guard (headerHash node.header == bh)
  return node

-- | Add a block to memory-based block map, under the hash of its header. A
-- node that is added again replaces the one that was there.
addBlockToMap :: BlockNode -> BlockMap -> BlockMap
addBlockToMap node =
  HashMap.insert
    (headerHash node.header)
    (toShort $ runPutS $ serialize node)

-- | Get the ancestor of the provided t'BlockNode' at the specified
-- 'BlockHeight'. 'Nothing' when the height is above the block, and only
-- then.
--
-- A store that lacks a block on the way down is inconsistent: every block
-- of a consistent store has its parent and its skip block in it. This
-- function raises an error then, naming the block that is missing, as
-- version 3.0.0 did; it does not answer 'Nothing', which would read as a
-- height above the block. A caller that must survive such a store, such as
-- one being pruned, calls 'getAncestorEither', which tells the two apart.
getAncestor ::
  (BlockHeaders m) =>
  BlockHeight ->
  BlockNode ->
  m (Maybe BlockNode)
getAncestor height node = either (error . ("getAncestor: " <>)) id <$> getAncestorEither height node

-- | 'getAncestor' for a store that may be inconsistent: 'Right' 'Nothing'
-- when the height is above the block, and 'Left', naming the missing block
-- and the block that points to it, when the store lacks a block on the way
-- down. The difficulty rules, the locators and the contexts of validation
-- use this form, and pass that 'Left' on.
getAncestorEither ::
  (BlockHeaders m) =>
  BlockHeight ->
  BlockNode ->
  m (Either String (Maybe BlockNode))
getAncestorEither height node
  | height > node.height = return (Right Nothing)
  | otherwise = go node
  where
    go walk
      | walk.height > height =
          let height_b = skipHeight (walk.height)
              height_a = skipHeight (walk.height - 1)
              not_genesis = not (isGenesis walk)
              is_b = height_b == height
              below_b = height_b > height
              at_or_below_a = height <= height_a
              far_enough = height_b - 2 > height_a && at_or_below_a
              recurse_b = below_b && not far_enough
              cond = not_genesis && (is_b || recurse_b)
           in if cond
                then step "skip block" walk.skip walk
                else step "parent" walk.header.prev walk
      | otherwise = return (Right (Just walk))
    step what next walk =
      getBlockHeader next >>= \case
        Just n -> go n
        Nothing ->
          return . Left $
            unwords
              [ "the store has no block",
                show next ++ ",",
                "the",
                what,
                "of block",
                show (headerHash walk.header),
                "at height",
                show walk.height
              ]

-- | Is the provided t'BlockNode' the Genesis block?
isGenesis :: BlockNode -> Bool
isGenesis BlockNode {height = 0} = True
isGenesis _ = False

-- | Build the genesis t'BlockNode' for the supplied t'Network'.
genesisNode :: Network -> BlockNode
genesisNode net =
  BlockNode
    { header = net.genesisHeader,
      height = 0,
      work = headerWork net.genesisHeader,
      skip = headerHash net.genesisHeader
    }

-- | Validate a list of continuous block headers and import them into the
-- block chain. Each header is validated against the headers before it and
-- added to the store as it passes, so a failure keeps the headers that came
-- before it and makes the last of them the best block when it has the most
-- work. Return 'Left' on failure with error information, otherwise the new
-- nodes with the newest one first.
--
-- A header that is already in the store is not validated again: its stored
-- node is returned, as @AcceptBlockHeader@ does in Bitcoin Core.
--
-- What bounds the headers a peer can add to the store:
--
-- * Once the best block has reached a checkpoint, a new header at or below
--   that height is refused. The anchor of validation (@anchor@ of the
--   t'Network') counts as a checkpoint here, on every network. On Bitcoin
--   that is a deliberate departure from Bitcoin Core 32.1, which has no
--   checkpoints. The reasons are in the Haddock of the field @anchor@.
-- * Once the best block has the 'minimumChainWork' of the network, a new
--   header whose chain has less work is refused. Such a header can only fork
--   from far below the tip, where proof of work was cheap.
--
-- Neither applies while the node is still syncing below them. Bitcoin Core
-- stores no header from a peer before its chain has shown the minimum work.
-- This function has no such phase, so a caller that syncs from untrusted
-- peers should not keep headers for good before the best block has that
-- work.
connectBlocks ::
  (BlockHeaders m) =>
  Network ->
  -- | current time
  Timestamp ->
  [BlockHeader] ->
  m (Either String [BlockNode])
connectBlocks _ _ [] = return $ Right []
connectBlocks net t bhs
  | not (chained bhs) = return $ Left "Blocks to connect do not form a chain"
  | otherwise = do
      best <- getBestBlockHeader
      (result, nodes, best') <- go Nothing best [] bhs
      when (best' /= best) $ setBestBlockHeader best'
      return $ either Left (const (Right nodes)) result
  where
    chained (h1 : h2 : hs) = headerHash h1 == h2.prev && chained (h2 : hs)
    chained _ = True
    go _ best nodes [] = return (Right (), nodes, best)
    go cache best nodes (bh : rest) =
      connectHeader net t cache best bh >>= \case
        Left err -> return (Left err, nodes, best)
        Right (node, cache') -> go cache' (chooseBest best node) (node : nodes) rest

-- | Block's parent. If the block header is in the store, its parent must also
-- be there. No block header get deleted or pruned from the store.
parentBlock ::
  (BlockHeaders m) =>
  BlockHeader ->
  m (Maybe BlockNode)
parentBlock = getBlockHeader . (.prev)

-- | Validate and connect single block header to the block chain. Return 'Left'
-- if fails to be validated.
--
-- Prefer 'connectBlocks' for the headers of a @headers@ message. On a Bitcoin
-- Cash network without 'asertAnchorBlock', such as regtest, each call searches
-- the chain for the aserti3-2d anchor again; 'connectBlocks' does it once for
-- the whole run.
connectBlock ::
  (BlockHeaders m) =>
  Network ->
  -- | current time
  Timestamp ->
  BlockHeader ->
  m (Either String BlockNode)
connectBlock net t bh = do
  best <- getBestBlockHeader
  connectHeader net t Nothing best bh >>=? \(node, _) -> do
    let best' = chooseBest best node
    when (best' /= best) $ setBestBlockHeader best'
    return (Right node)

-- | The aserti3-2d anchor found for a block, kept while a run of headers is
-- connected. Finding the anchor is a binary search over the whole chain, with
-- a median time past at each step, and it cost milliseconds for every header
-- when each one searched again. The anchor of a block is also the anchor of
-- all of its descendants, since the median time past never decreases along a
-- chain, so one search serves a whole run of headers. The cache holds the
-- hash of the block that the anchor was found for, and the anchor. On a
-- network that knows its anchor ('asertAnchorBlock') the search is already
-- short, and the cache saves only the walk to that block.
type AnchorCache = Maybe (BlockHash, BlockNode)

-- | The anchor for the chain that ends at the given block, from the cache when
-- the block is the one cached or its child, and from 'asertAnchor' otherwise.
-- Returns the cache to use for the next header.
cachedAnchor ::
  (BlockHeaders m) =>
  Network ->
  AnchorCache ->
  BlockNode ->
  m (Either String (Maybe BlockNode, AnchorCache))
cachedAnchor net cache par =
  case cache of
    Just (k, anchor)
      | k == parHash || k == par.header.prev ->
          return $ Right (Just anchor, Just (parHash, anchor))
    _ ->
      asertAnchor net par >>= \case
        Right (Just anchor) -> return $ Right (Just anchor, Just (parHash, anchor))
        Right Nothing -> return $ Right (Nothing, Nothing)
        Left e -> return $ Left e
  where
    parHash = headerHash par.header

-- | Validate one header against the store and add it to the store. The best
-- block passed in is only used by the checkpoint rule and is not updated.
connectHeader ::
  (BlockHeaders m) =>
  Network ->
  Timestamp ->
  AnchorCache ->
  BlockNode ->
  BlockHeader ->
  m (Either String (BlockNode, AnchorCache))
connectHeader net t cache best bh =
  getBlockHeader (headerHash bh) >>= \case
    Just known -> return (Right (known, cache))
    Nothing -> connectNewHeader net t cache best bh

-- | Validate a header that is not in the store yet, and add it.
connectNewHeader ::
  (BlockHeaders m) =>
  Network ->
  Timestamp ->
  AnchorCache ->
  BlockNode ->
  BlockHeader ->
  m (Either String (BlockNode, AnchorCache))
connectNewHeader net t cache best bh =
  orFail "Could not get parent block" (parentBlock bh) >>=? \par ->
    getParents 10 par >>=? \pars ->
      ancestorOr
        ("BUG: Could not get skip for block " ++ show (headerHash par.header))
        (skipHeight (par.height + 1))
        par
        >>=? \skipNode ->
          anchorOf par >>=? \(anchor, cache') ->
            nextWorkRequiredWith net anchor par bh >>=? \requiredBits ->
              case validBlock net t best par pars bh skipNode requiredBits of
                Left e -> return (Left e)
                Right node -> do
                  addBlockHeader node
                  return (Right (node, cache'))
  where
    anchorOf par
      | needsAnchor net = cachedAnchor net cache par
      | otherwise = return (Right (Nothing, cache))

-- | Validate this block header. Build a t'BlockNode' if successful. The checks
-- follow @CheckBlockHeader@ and @ContextualCheckBlockHeader@ in Bitcoin Core.
validBlock ::
  Network ->
  -- | current time
  Timestamp ->
  -- | best block
  BlockNode ->
  -- | immediate parent
  BlockNode ->
  -- | 10 parents above
  [BlockNode] ->
  -- | header to validate
  BlockHeader ->
  -- | skip node (black magic)
  BlockNode ->
  -- | difficulty bits the chain requires, from 'nextWorkRequired'
  Word32 ->
  Either String BlockNode
validBlock net t bb par pars bh sk requiredBits = do
  let mt = medianTime . NE.map (.header.timestamp) $ par :| pars
      nt = bh.timestamp
      hh = headerHash bh
      nv = bh.version
      ng = par.height + 1
      aw = par.work + headerWork bh
  unless (isValidPOW net bh) $
    Left $
      "Proof of work failed: " ++ show (headerHash bh)
  unless (bh.bits == requiredBits) $
    Left $
      "Incorrect difficulty bits: " ++ showBits bh.bits ++ ", expected " ++ showBits requiredBits
  unless (toInteger nt <= toInteger t + 2 * 60 * 60) $
    Left $
      "Invalid header timestamp: " ++ show nt
  -- The timestamp must be strictly above the median time past.
  unless (nt > mt) $
    Left $
      "Block timestamp too early: " ++ show nt
  unless (validTimeWarp net ng par.header.timestamp nt) $
    Left $
      "Block timestamp too early for retarget: " ++ show nt
  -- Once the best chain has the minimum chain work, a header with less can
  -- only be on a fork from far below the tip.
  unless (aw >= net.minimumChainWork || bb.work < net.minimumChainWork) $
    Left $
      "Header chain has less work than the minimum chain work: " ++ show ng
  unless (afterLastCP net (bb.height) ng) $
    Left $
      "Rewriting pre-checkpoint chain: " ++ show ng
  unless (validCP net ng hh) $
    Left $
      "Rejected checkpoint: " ++ show ng
  unless (bip34 net ng hh) $
    Left $
      "Rejected BIP-34 block: " ++ show hh
  unless (validVersion net ng nv) $
    Left $
      "Invalid block version: " ++ show nv
  return
    BlockNode
      { header = bh,
        height = ng,
        work = aw,
        skip = headerHash sk.header
      }
  where
    showBits b = "0x" ++ showHex b ""

-- | Return the median of all provided timestamps. Can be unsorted. For an
-- even count the upper of the two middle values is taken, as Bitcoin Core
-- does. The list is not empty, which the type says: version 3.0.0 took any
-- list and raised an error on an empty one.
medianTime :: NonEmpty Timestamp -> Timestamp
medianTime ts =
  case NE.sort ts of
    x :| xs -> nth (length ts `div` 2) x xs
  where
    -- the element at an index of a list that starts with the given one; the
    -- index, half the length, is below the length
    nth :: Int -> Timestamp -> [Timestamp] -> Timestamp
    nth 0 x _ = x
    nth k _ (y : ys) = nth (k - 1) y ys
    nth _ _ [] = error "medianTime: half the length of a list is not below its length"

-- | Median time past of a block: the median of the timestamps of the block and
-- its ten closest ancestors, or fewer near genesis. This is
-- @GetMedianTimePast@ in Bitcoin Core. 'Left' when the store lacks one of
-- those ancestors.
mtp :: (BlockHeaders m) => BlockNode -> m (Either String Timestamp)
mtp bn =
  fmap (\pars -> medianTime (NE.map (.header.timestamp) (bn :| pars)))
    <$> getParents 10 bn

-- | Calculate the height of the skip (magic) block that corresponds to the
-- given height. The block hash of the ancestor at that height will be placed on
-- the t'BlockNode' structure to help locate ancestors at any height quickly.
skipHeight :: BlockHeight -> BlockHeight
skipHeight height
  | height < 2 = 0
  | height .&. 1 /= 0 = invertLowestOne (invertLowestOne $ height - 1) + 1
  | otherwise = invertLowestOne height

-- | Part of the skip black magic calculation.
invertLowestOne :: BlockHeight -> BlockHeight
invertLowestOne height = height .&. (height - 1)

-- | Get a number of parents for the provided block, fewer near genesis.
-- 'Left' when the store lacks the parent of a block that is not genesis,
-- which a consistent store never does.
getParents ::
  (BlockHeaders m) =>
  Int ->
  BlockNode ->
  -- | starts from immediate parent
  m (Either String [BlockNode])
getParents = getpars []
  where
    getpars acc 0 _ = return . Right $ reverse acc
    getpars acc n BlockNode {..}
      | height == 0 = return . Right $ reverse acc
      | otherwise = do
          parM <- getBlockHeader header.prev
          case parM of
            Just bn -> getpars (bn : acc) (n - 1) bn
            Nothing -> return . Left $ "The store has no parent for block " ++ show (headerHash header)

-- | The blocks that a chain of the network must hold: its checkpoints and
-- the anchor of validation ('anchor'). The anchor is pinned as a checkpoint
-- is: blocks below it are taken without their rules because the chain
-- reaches it (see "Haskoin.Validation.Anchor"), so a chain that does not
-- hold it is refused as early as one that misses a checkpoint. On Bitcoin
-- Cash the anchor is a checkpoint of the node already. On Bitcoin it is a
-- rule of this library alone: Bitcoin Core 32.1 has no checkpoints and
-- would follow a chain that left the anchor, which means redoing all the
-- work since the anchor was mined. The library refuses such a chain rather
-- than apply its blocks below the anchor without the rules that judge them.
pinnedBlocks :: Network -> [(BlockHeight, BlockHash)]
pinnedBlocks net = net.anchor : net.checkpoints

-- | Verify that a header at a pinned height (a checkpoint or the anchor of
-- validation) has the pinned hash.
validCP ::
  Network ->
  -- | new child height
  BlockHeight ->
  -- | new child hash
  BlockHash ->
  Bool
validCP net height newChildHash =
  all (== newChildHash) [h | (c, h) <- pinnedBlocks net, c == height]

-- | New block height above the last checkpoint imported, the anchor of
-- validation included. Used to prevent a reorg below the highest pinned
-- block that was already imported.
afterLastCP ::
  Network ->
  -- | best height
  BlockHeight ->
  -- | new imported block height
  BlockHeight ->
  Bool
afterLastCP net bestHeight newChildHeight =
  all (< newChildHeight) [c | (c, _) <- pinnedBlocks net, c <= bestHeight]

-- | This block should be at least version 2 (BIP34). Block height must be
-- included in the coinbase transaction to prevent non-unique transaction
-- hashes.
bip34 ::
  Network ->
  -- | new child height
  BlockHeight ->
  -- | new child hash
  BlockHash ->
  Bool
bip34 net height hsh
  | height /= net.bip34Height = True
  | otherwise = maybe True (== hsh) net.bip34Hash

-- | Check if the provided block height and version are valid. The three
-- conditions are independent, as in @ContextualCheckBlockHeader@ of Bitcoin
-- Core and Bitcoin Cash Node: a version below 2 is refused from the BIP34
-- height, below 3 from the BIP66 height and below 4 from the BIP65 height,
-- whatever the order of those heights on the network. The version is a
-- signed 32-bit number, so values with the top bit set are negative and
-- count as below version 2.
validVersion ::
  Network ->
  -- | new child height
  BlockHeight ->
  -- | new child version
  Word32 ->
  Bool
validVersion net height version =
  not
    ( (signedVersion < 2 && height >= net.bip34Height)
        || (signedVersion < 3 && height >= net.bip66Height)
        || (signedVersion < 4 && height >= net.bip65Height)
    )
  where
    signedVersion = fromIntegral version :: Int32

-- | BIP94 time warp rule: the first block of a retarget period may not be more
-- than 600 seconds earlier than its parent.
validTimeWarp ::
  Network ->
  -- | new child height
  BlockHeight ->
  -- | parent timestamp
  Timestamp ->
  -- | new child timestamp
  Timestamp ->
  Bool
validTimeWarp net height parent child
  | net.bip94 && height `mod` diffInterval net == 0 =
      toInteger child + 600 >= toInteger parent
  | otherwise = True

-- | Find last block with normal, as opposed to minimum difficulty (for test
-- networks). 'Left' when the store lacks a parent on the way.
lastNoMinDiff :: (BlockHeaders m) => Network -> BlockNode -> m (Either String BlockNode)
lastNoMinDiff _ bn@BlockNode {height = 0} = return (Right bn)
lastNoMinDiff net bn = do
  let i = bn.height `mod` diffInterval net /= 0
      l = Just bn.header.bits == encodeCompact net.powLimit
  if i && l
    then
      getBlockHeader bn.header.prev >>= \case
        Just bn' -> lastNoMinDiff net bn'
        Nothing ->
          return . Left $
            "Could not get block header for parent of " ++ show (headerHash bn.header)
    else return (Right bn)

-- | Test network rule: a block more than twice the target spacing after its
-- parent may be mined at the minimum difficulty.
minDiffGap :: Network -> BlockNode -> BlockHeader -> Bool
minDiffGap net par bh =
  toInteger bh.timestamp > toInteger par.header.timestamp + 2 * toInteger net.targetSpacing

-- | Returns the work required on a block header given the previous block. This
-- corresponds to @GetNextWorkRequired@ in Bitcoin Core and Bitcoin Cash Node.
--
-- On Bitcoin Cash the rule depends on the block: aserti3-2d once the chain
-- has its anchor ('asertAnchor'), the DAA from 'daaHeight', the EDA from
-- 'edaHeight', and the retarget rule of Bitcoin below. That last step is
-- where the library differs from Bitcoin Cash Node, which applies the EDA to
-- every block below the DAA. The field 'edaHeight' says why, and how to get
-- the rule of the node.
--
-- The result is 'Left' where a rule of Bitcoin Cash has no answer for the
-- parent, on a t'Network' made by hand: see 'nextEdaWorkRequired' and
-- 'nextDaaWorkRequired'. 'connectBlock' and 'connectBlocks' then refuse the
-- header with that reason.
nextWorkRequired ::
  (BlockHeaders m) =>
  Network ->
  BlockNode ->
  BlockHeader ->
  m (Either String Word32)
nextWorkRequired net par bh
  | needsAnchor net =
      asertAnchor net par >>= either (return . Left) (\a -> nextWorkRequiredWith net a par bh)
  | otherwise = nextWorkRequiredWith net Nothing par bh

-- | Does the network need the aserti3-2d anchor to work out the difficulty?
needsAnchor :: Network -> Bool
needsAnchor net = isJust net.asertActivationTime && not (usesCashRules net && net.powNoRetarget)

-- | Does the network follow the difficulty rules of Bitcoin Cash?
usesCashRules :: Network -> Bool
usesCashRules net =
  isJust net.edaHeight || isJust net.daaHeight || isJust net.asertActivationTime

-- | 'nextWorkRequired' with the result of 'asertAnchor' for the parent
-- already found, so that a caller connecting many headers can find it once.
nextWorkRequiredWith ::
  (BlockHeaders m) =>
  Network ->
  -- | 'asertAnchor' of the parent
  Maybe BlockNode ->
  BlockNode ->
  BlockHeader ->
  m (Either String Word32)
nextWorkRequiredWith net anchor par bh
  -- Bitcoin Cash Node never retargets on regtest, before picking an algorithm.
  | usesCashRules net && net.powNoRetarget = return $ Right par.header.bits
  | otherwise =
      case anchor of
        Just a -> nextAsertWorkRequired net a par bh
        Nothing
          | activeAt net.daaHeight -> nextDaaWorkRequired net par bh
          | activeAt net.edaHeight -> nextEdaWorkRequired net par bh
          | otherwise -> nextPowWorkRequired net par bh
  where
    activeAt = maybe False (\h -> par.height + 1 >= h)

-- | Find out the next amount of work required according to the Emergency
-- Difficulty Adjustment (EDA) algorithm from Bitcoin Cash. This corresponds to
-- @GetNextEDAWorkRequired@ in Bitcoin Cash Node.
--
-- The rule compares the parent with the sixth block below it, so it has no
-- answer for a parent below height 6 whose bits are not the limit: the result
-- is then 'Left'. Bitcoin Cash Node stops on an assertion there. No network
-- of the library reaches that case; a t'Network' made by hand can.
nextEdaWorkRequired ::
  (BlockHeaders m) => Network -> BlockNode -> BlockHeader -> m (Either String Word32)
nextEdaWorkRequired net par bh
  | (par.height + 1) `mod` diffInterval net == 0 =
      nextPowWorkRequired net par bh
  | net.minDiffBlocks =
      if minDiffGap net par bh
        then return $ powLimitBits net
        else fmap (.header.bits) <$> lastNoMinDiff net par
  | Right par.header.bits == powLimitBits net =
      return $ powLimitBits net
  | par.height < 6 =
      return . Left $ "The EDA cannot look six blocks below a parent at height " ++ show par.height
  | otherwise =
      ancestorOr "Could not get seventh ancestor of block" (par.height - 6) par >>=? \par6 ->
        mtp par >>=? \parMtp ->
          mtp par6 >>=? \par6Mtp ->
            -- If producing the last six blocks took less than twelve hours
            -- the difficulty stays. Otherwise the target grows by a quarter.
            return $
              if toInteger parMtp - toInteger par6Mtp < 12 * 3600
                then Right par.header.bits
                else
                  let (target, _) = decodeCompact par.header.bits
                      target' = target + (target `shiftR` 2)
                   in targetBits net (min net.powLimit target')

-- | The compact form of a target of a block. 'Left' for a target with none,
-- which needs a proof-of-work limit of more than 255 bytes: only a
-- t'Network' made by hand can have one.
targetBits :: Network -> Integer -> Either String Word32
targetBits net = targetResult net . encodeCompact

-- | The compact form of the proof-of-work limit of the network.
powLimitBits :: Network -> Either String Word32
powLimitBits net = targetBits net net.powLimit

-- | The ancestor of a block at a height, or the given reason when the store
-- has none.
ancestorOr :: (BlockHeaders m) => String -> BlockHeight -> BlockNode -> m (Either String BlockNode)
ancestorOr reason height node =
  getAncestorEither height node >>= \case
    Left missing -> return (Left (reason ++ ": " ++ missing))
    Right Nothing -> return (Left (reason ++ ": height " ++ show height ++ " is above the block"))
    Right (Just a) -> return (Right a)

-- | Find the next amount of work required according to the Difficulty
-- Adjustment Algorithm (DAA) from Bitcoin Cash. This corresponds to
-- @GetNextCashWorkRequired@ in Bitcoin Cash Node.
--
-- The result is 'Left' where the rule has no answer, and where Bitcoin Cash
-- Node stops on an assertion or on a division by zero:
--
-- * The parent is below 'daaFirstParent': the node requires a parent at or
--   above the retarget interval, and the window of the rule needs 147 blocks
--   below the new one.
-- * The work of the window rounds down to zero ('computeTarget').
--
-- No network of the library reaches either case. A t'Network' made by hand
-- can, and then a header from a peer chooses the case, so the caller must
-- get an answer and not an exception.
nextDaaWorkRequired ::
  (BlockHeaders m) => Network -> BlockNode -> BlockHeader -> m (Either String Word32)
nextDaaWorkRequired net par bh
  | net.minDiffBlocks && minDiffGap net par bh = return $ powLimitBits net
  | par.height < daaFirstParent net =
      return . Left . unwords $
        [ "The DAA needs a parent at height",
          show (daaFirstParent net),
          "or above: the parent is at height",
          show par.height
        ]
  | otherwise =
      getSuitableBlock par >>=? \l ->
        ancestorOr "Cannot get ancestor at parent - 144 height" (par.height - 144) par >>=? \par144 ->
          getSuitableBlock par144 >>=? \f ->
            return $ computeTarget net f l >>= \nextTarget -> targetBits net (min net.powLimit nextTarget)

-- | Lowest height of a parent for which the DAA has an answer. Bitcoin Cash
-- Node asserts that the parent is at or above the retarget interval. The rule
-- itself needs more than that on a network with a short interval: its window
-- starts at the suitable block of the block 144 below the parent, and a block
-- has a suitable block from height 3 ('getSuitableBlock').
daaFirstParent :: Network -> BlockHeight
daaFirstParent net = max (diffInterval net) 147

-- | The first block of the best chain at which the comparison is 'EQ' or
-- 'GT', found by halves: the comparison must be monotonic along the chain
-- ('LT' up to a height, then not). 'Nothing' when it is 'LT' at the best
-- block. A store that lacks a block of the chain raises the error of
-- 'getAncestor', which a missing block is not mistaken for. The comparison runs
-- in the monad of the store, so it can read it. A comparison that can fail,
-- such as one of 'mtp', goes to 'firstGreaterOrEqualEither'.
firstGreaterOrEqual ::
  (BlockHeaders m) =>
  Network ->
  (BlockNode -> m Ordering) ->
  m (Maybe BlockNode)
firstGreaterOrEqual net f = noError <$> binSearch False net (fmap Right . f)

-- | The last block of the best chain at which the comparison is 'LT' or
-- 'EQ', found by halves as 'firstGreaterOrEqual' finds its block.
-- 'Nothing' when it is 'GT' at the genesis block. A store that lacks a
-- block of the chain raises the error of 'getAncestor'.
lastSmallerOrEqual ::
  (BlockHeaders m) =>
  Network ->
  (BlockNode -> m Ordering) ->
  m (Maybe BlockNode)
lastSmallerOrEqual net f = noError <$> binSearch True net (fmap Right . f)

-- | 'firstGreaterOrEqual' with a comparison that can fail: the first
-- 'Left' it gives ends the search with that error. A caller that compares
-- median times past, which 'mtp' cannot give for a block whose ancestors
-- the store lacks, passes @fmap (fmap (\\t -> compare t q)) . mtp@.
firstGreaterOrEqualEither ::
  (BlockHeaders m) =>
  Network ->
  (BlockNode -> m (Either e Ordering)) ->
  m (Either e (Maybe BlockNode))
firstGreaterOrEqualEither = binSearch False

-- | 'lastSmallerOrEqual' with a comparison that can fail, as
-- 'firstGreaterOrEqualEither'.
lastSmallerOrEqualEither ::
  (BlockHeaders m) =>
  Network ->
  (BlockNode -> m (Either e Ordering)) ->
  m (Either e (Maybe BlockNode))
lastSmallerOrEqualEither = binSearch True

-- | The result of a search whose comparison cannot fail.
noError :: Either Void a -> a
noError = either absurd id

binSearch ::
  (BlockHeaders m) =>
  Bool ->
  Network ->
  (BlockNode -> m (Either e Ordering)) ->
  m (Either e (Maybe BlockNode))
binSearch top net f = do
  (a, b) <- extremes net
  go a b
  where
    go a b =
      middleBlock a b >>= \m ->
        f a >>=? \a' ->
          f b >>=? \b' ->
            f m >>=? \m' ->
              r (a, a') (b, b') (m, m')
    r (a, a') (b, b') (m, m')
      | out_of_bounds a' b' = found Nothing
      | select_first a' = found (Just a)
      | select_last b' = found (Just b)
      | no_middle a b = found (Just (choose_one a b))
      | is_between a' m' = go a m
      | is_between m' b' = go m b
      | otherwise = found Nothing
    found = return . Right
    select_first a'
      | not top = a' /= LT
      | otherwise = False
    select_last b'
      | top = b' /= GT
      | otherwise = False
    out_of_bounds a' b'
      | top = a' == GT
      | otherwise = b' == LT
    no_middle a b = b.height - a.height <= 1
    is_between a' b' = a' /= GT && b' /= LT
    choose_one a b
      | top = a
      | otherwise = b

extremes :: (BlockHeaders m) => Network -> m (BlockNode, BlockNode)
extremes net = do
  b <- getBestBlockHeader
  return (genesisNode net, b)

-- | The block halfway between two blocks of a chain, the second at or above
-- the first, as every call of 'binSearch' gives them. A store that lacks it
-- raises the error of 'getAncestor'.
middleBlock :: (BlockHeaders m) => BlockNode -> BlockNode -> m BlockNode
middleBlock a b
  | a.height > b.height = error "middleBlock: the first block is above the second"
  | otherwise =
      -- the middle height is at most that of b, so the ancestor exists
      getAncestor h b >>= \case
        Just m -> return m
        Nothing -> error "middleBlock: no ancestor at a height below the block"
  where
    h = middleOf a.height b.height

middleOf :: (Integral a) => a -> a -> a
middleOf a b = a + ((b - a) `div` 2)

-- | Anchor block of the aserti3-2d algorithm for the chain that ends at the
-- given block: the earliest ancestor, or the block itself, whose median time
-- past reaches the activation time. The anchor is the last block whose
-- difficulty came from the previous algorithm. Returns 'Nothing' when the
-- block's own median time past is still below the activation time, in which
-- case the previous algorithm applies to its children.
--
-- Where the network knows its anchor ('asertAnchorBlock'), and the chain holds
-- that block at that height, the anchor is that block, found with one walk
-- down the skip pointers. Otherwise it is found with a binary search over the
-- heights, with a median time past at each step: about 1,500 reads of the
-- store at height 100,000, against about 80 for the walk. The constant is checked against
-- the chain rather than trusted, so a fork from below the anchor still gets
-- the anchor of its own chain.
--
-- 'Left' when the store lacks a block that the search reads.
asertAnchor :: (BlockHeaders m) => Network -> BlockNode -> m (Either String (Maybe BlockNode))
asertAnchor net tip =
  case net.asertActivationTime of
    Nothing -> return (Right Nothing)
    Just activation ->
      known >>=? \case
        Just anchor -> return (Right (Just anchor))
        Nothing ->
          mtp tip >>=? \tipMtp ->
            if tipMtp < activation
              then return (Right Nothing)
              else fmap Just <$> search activation 0 tip.height
  where
    -- The constant anchor, when the chain of the tip holds it. Every block
    -- above the anchor has a median time past at least as late, so the
    -- activation time is reached.
    known = case net.asertAnchorBlock of
      Just (h, anchorHash)
        | h <= tip.height ->
            ancestorOr "asertAnchor: could not get the block at the height of the anchor" h tip >>=? \a ->
              return (Right (if headerHash a.header == anchorHash then Just a else Nothing))
      _ -> return (Right Nothing)
    -- The median time past never decreases along a chain, so a binary search
    -- over the heights finds the first block that reaches the activation
    -- time. The upper bound always satisfies it.
    search activation lo hi
      | lo >= hi = ancestorAt lo
      | otherwise =
          let mid = lo + (hi - lo) `div` 2
           in ancestorAt mid >>=? mtp >>=? \midMtp ->
                if midMtp >= activation
                  then search activation lo mid
                  else search activation (mid + 1) hi
    ancestorAt h = ancestorOr "asertAnchor: could not get ancestor" h tip

-- | Find the next amount of work required according to the aserti3-2d
-- algorithm. This corresponds to @GetNextASERTWorkRequired@ in Bitcoin Cash
-- Node.
nextAsertWorkRequired ::
  (BlockHeaders m) =>
  Network ->
  -- | anchor block, see 'asertAnchor'
  BlockNode ->
  -- | parent of the new block
  BlockNode ->
  -- | new block header
  BlockHeader ->
  m (Either String Word32)
nextAsertWorkRequired net anchor par bh
  | net.minDiffBlocks && minDiffGap net par bh = return (powLimitBits net)
  | otherwise =
      -- The clock starts at the anchor's parent. A genesis anchor has no
      -- parent, so its own timestamp is used, as Bitcoin Cash Node does.
      anchorParentTime >>=? \parentTime ->
        -- The formula is evaluated at the parent, as GetNextASERTWorkRequired
        -- does: the time and the height are the parent's. A block's own
        -- timestamp never changes its own difficulty. The minimum-difficulty
        -- rule above is the only use of the new header.
        let timeDiff = toInteger par.header.timestamp - toInteger parentTime
            heightDiff = toInteger par.height - toInteger anchor.height
         in return . targetResult net $
              computeAsertBits net.powLimit net.asertHalfLife anchor.header.bits timeDiff heightDiff
  where
    anchorParentTime
      | isGenesis anchor = return (Right anchor.header.timestamp)
      | otherwise =
          fmap (.header.timestamp)
            <$> orFail "Could not get parent of ASERT anchor block" (getBlockHeader anchor.header.prev)

-- | A compact target from 'calcNextWork' or 'computeAsertBits', or the reason
-- that it has none.
targetResult :: Network -> Maybe Word32 -> Either String Word32
targetResult net =
  maybe (Left ("The target has no compact form on network " ++ net.name)) Right

idealBlockTime :: Integer
idealBlockTime = 10 * 60

rBits :: Int
rBits = 16

radix :: Integer
radix = 1 `shiftL` rBits

-- | The aserti3-2d formula: the target of the anchor block, doubled for every
-- half-life that the chain runs behind its ideal schedule and halved for every
-- half-life it runs ahead, in 16.16 fixed point with a cubic approximation of
-- the exponential.
computeAsertBits ::
  -- | proof-of-work limit (largest target) of the network
  Integer ->
  -- | half-life in seconds
  Integer ->
  -- | bits of the anchor block
  Word32 ->
  -- | seconds from the anchor's parent to the parent of the new block
  Integer ->
  -- | blocks from the anchor to the parent of the new block
  Integer ->
  -- | 'Nothing' when the target has no compact form ('encodeCompact'), which
  -- needs a proof-of-work limit of more than 255 bytes
  Maybe Word32
computeAsertBits powLimit halflife anchorBits timeDiff heightDiff
  | target == 0 = encodeCompact 1
  | target > powLimit = encodeCompact powLimit
  | otherwise = encodeCompact target
  where
    anchorTarget = fst (decodeCompact anchorBits)
    -- Exponent in 16.16 fixed point. The reference C++ code truncates toward
    -- zero, hence quot.
    expo = ((timeDiff - idealBlockTime * (heightDiff + 1)) * radix) `quot` halflife
    -- Whole half-lives (an arithmetic shift, so rounded down) and the
    -- fractional part in [0, radix).
    shifts = expo `shiftR` rBits
    frac = expo - shifts * radix
    -- 2 ^ (frac / radix) in 16.16 fixed point.
    factor =
      radix
        + ( (195766423245049 * frac + 971821376 * frac ^ (2 :: Int) + 5127 * frac ^ (3 :: Int) + 2 ^ (47 :: Int))
              `shiftR` (rBits * 3)
          )
    scaled = anchorTarget * factor
    shifted
      | shifts < 0 = scaled `shiftR` fromInteger (negate shifts)
      | otherwise = scaled `shiftL` fromInteger shifts
    target = shifted `shiftR` rBits

-- | Compute Bitcoin Cash DAA target for a new block, like @ComputeTarget@ in
-- Bitcoin Cash Node.
--
-- The target is the largest hash divided by the work that the window shows
-- for one block time. That work is a whole number, and it rounds down to
-- zero when the window holds less than one unit of work for each block time:
-- blocks at the limit of regtest, 2 of work each, in a window that the choice
-- of suitable blocks makes shorter than 144 blocks. The node then divides by
-- zero. The result here is 'Left': there is no target to give.
computeTarget ::
  Network ->
  -- | first suitable block of the window
  BlockNode ->
  -- | last suitable block of the window
  BlockNode ->
  Either String Integer
computeTarget net firstBlock lastBlock
  | work' <= 0 = Left "The DAA window holds too little work to give a target"
  -- (2^256 - work) / work, as the unsigned negation in the reference code
  | otherwise = Right $ (2 ^ (256 :: Int) - work') `div` work'
  where
    spacing = toInteger net.targetSpacing
    work = (lastBlock.work - firstBlock.work) * spacing
    actual = toInteger lastBlock.header.timestamp - toInteger firstBlock.header.timestamp
    clamped = max (72 * spacing) (min (288 * spacing) actual)
    work' = work `div` clamped

-- | Get suitable block for Bitcoin Cash DAA computation: the block with the
-- median timestamp among the given block, its parent and its grandparent. On
-- equal timestamps the same block as Bitcoin Cash Node's sorting network is
-- chosen. A block below height 3 has no suitable block, as in the node, which
-- asserts that height: the result is 'Left'.
getSuitableBlock :: (BlockHeaders m) => BlockNode -> m (Either String BlockNode)
getSuitableBlock par
  | par.height < 3 =
      return . Left $
        "The DAA cannot pick a suitable block at height " ++ show par.height ++ ", below height 3"
  | otherwise = do
      parents <- getParents 2 par
      return $ case parents of
        Right [parent, grandparent] -> Right $ medianOfThree grandparent parent par
        _ -> Left "Could not get the two parents of the block"
  where
    later x y = x.header.timestamp > y.header.timestamp
    -- Oldest first, swapping only on a strictly later timestamp.
    medianOfThree b0 b1 b2 =
      let (c0, c2) = if later b0 b2 then (b2, b0) else (b0, b2)
          (d0, d1) = if later c0 b1 then (b1, c0) else (c0, b1)
          (e1, _) = if later d1 c2 then (c2, d1) else (d1, c2)
       in const e1 d0

-- | Returns the work required on a block header given the previous block. This
-- coresponds to bitcoind function GetNextWorkRequired in main.cpp.
--
-- 'Left' when the store lacks a block that the rule reads, or when the
-- target has no compact form (@targetBits@).
nextPowWorkRequired ::
  (BlockHeaders m) => Network -> BlockNode -> BlockHeader -> m (Either String Word32)
nextPowWorkRequired net par bh
  | (par.height + 1) `mod` diffInterval net /= 0 =
      if net.minDiffBlocks
        then
          if minDiffGap net par bh
            then return $ powLimitBits net
            else fmap (.header.bits) <$> lastNoMinDiff net par
        else return $ Right par.header.bits
  | otherwise =
      -- First block of the retarget period that ends with the parent.
      ancestorOr "Could not get ancestor for block header" (par.height - (diffInterval net - 1)) par >>=? \f ->
        -- BIP94 bases the retarget on the first block of the period, which
        -- cannot use the min-difficulty exception, instead of the last one.
        let h
              | net.bip94 = (par.header :: BlockHeader) {bits = f.header.bits}
              | otherwise = par.header
         in return . targetResult net $ calcNextWork net h f.header.timestamp

-- | Computes the work required for the first block in a new retarget period.
-- The actual timespan is limited to a quarter and four times the target
-- timespan. A negative timespan, when the last block is dated before the
-- first, is limited like a short one.
calcNextWork ::
  Network ->
  -- | last block in previous retarget (parent)
  BlockHeader ->
  -- | timestamp of first block in previous retarget
  Timestamp ->
  -- | 'Nothing' when the target has no compact form ('encodeCompact'), which
  -- needs a proof-of-work limit of more than 255 bytes
  Maybe Word32
calcNextWork net header firstTime
  | net.powNoRetarget = Just header.bits
  | otherwise = encodeCompact (min net.powLimit new)
  where
    timespan = toInteger net.targetTimespan
    actual = toInteger header.timestamp - toInteger firstTime
    clamped = max (timespan `div` 4) (min (timespan * 4) actual)
    new = fst (decodeCompact header.bits) * clamped `div` timespan

-- | Returns True if the difficulty target (bits) of the header is valid and the
-- proof of work of the header matches the advertised difficulty target. This
-- function corresponds to the function @CheckProofOfWork@ from @bitcoind@ in
-- @main.cpp@.
isValidPOW :: Network -> BlockHeader -> Bool
isValidPOW net h
  | target <= 0 || over || target > net.powLimit = False
  | otherwise = blockPOW (headerHash h) <= fromIntegral target
  where
    (target, over) = decodeCompact h.bits

-- | Returns the proof of work of a block header hash as an 'Integer' number.
blockPOW :: BlockHash -> Integer
blockPOW = bsToInteger . B.reverse . runPutS . serialize

-- | Returns the work represented by this block. Work is defined as the number
-- of tries needed to solve a block in the average case with respect to the
-- target. A header whose bits are negative, overflow or are zero has no work,
-- like @GetBlockProof@ in Bitcoin Core.
headerWork :: BlockHeader -> Integer
headerWork bh = compactWork bh.bits

-- | The work of a target in its compact form (the field @bits@ of a
-- header): what 'headerWork' gives for a header with these bits. For a
-- caller that holds the bits of many headers and not the headers, such as
-- the map of the chain of "Haskoin.Validation.NodeFiles.ChainMap", which
-- reads them from the raw bytes of a header.
compactWork :: Word32 -> Integer
compactWork bits
  | target <= 0 || over = 0
  | otherwise = largestHash `div` (target + 1)
  where
    (target, over) = decodeCompact bits
    largestHash = 1 `shiftL` 256

-- | Number of blocks on average between difficulty cycles (2016 blocks).
diffInterval :: Network -> Word32
diffInterval net = net.targetTimespan `div` net.targetSpacing

-- | Compare two blocks to get the best: the one with more accumulated work.
-- When the work is equal the first argument is kept, whatever the heights,
-- so callers pass the block they already have first and the block that was
-- seen first stays the best. This is the order of
-- @CBlockIndexWorkComparator@ in Bitcoin Core: chain work, then arrival.
chooseBest :: BlockNode -> BlockNode -> BlockNode
chooseBest b1 b2
  | b2.work > b1.work = b2
  | otherwise = b1

-- | Get list of blocks for a block locator: the ten blocks below the best, then
-- blocks at exponentially growing distances, then genesis. This is
-- @LocatorEntries@ in Bitcoin Core. 'Left' when the store lacks one of
-- those blocks.
blockLocatorNodes :: (BlockHeaders m) => BlockNode -> m (Either String [BlockNode])
blockLocatorNodes best =
  fmap reverse <$> go [] (0 :: Int) best 1
  where
    go acc count node step
      | isGenesis node = return (Right (node : acc))
      | otherwise =
          let acc' = node : acc
              count' = count + 1
              height = if node.height > step then node.height - step else 0
              step' = if count' > 10 then step * 2 else step
           in ancestorOr "Could not get ancestor" height node >>=? \ancestor ->
                go acc' count' ancestor step'

-- | Get block locator. 'Left' when the store lacks one of its blocks.
blockLocator :: (BlockHeaders m) => BlockNode -> m (Either String BlockLocator)
blockLocator bn = fmap (map (headerHash . (.header))) <$> blockLocatorNodes bn

-- | Become rich beyond your wildest dreams: the header with the first nonce,
-- counting from the seed, that meets its target. 'Nothing' when none of the
-- 2^32 nonces does, which on regtest is as good as impossible.
mineBlock :: Network -> Word32 -> BlockHeader -> Maybe BlockHeader
mineBlock net seed h =
  case filter (isValidPOW net) [h {nonce = i} | i <- (+ seed) <$> [0 .. maxBound]] of
    (mined : _) -> Just mined
    [] -> Nothing

-- | Generate and append new blocks (mining). Only practical in regtest network.
-- Every block is dated one target spacing after its parent, so the chain
-- passes the median time past rule. 'Nothing' when 'mineBlock' finds no
-- nonce for one of them.
appendBlocks ::
  Network ->
  -- | random seed
  Word32 ->
  BlockHeader ->
  Int ->
  Maybe [BlockHeader]
appendBlocks net seed bh i
  | i <= 0 = Just []
  | otherwise = do
      bh' <- mined
      (bh' :) <$> appendBlocks net seed bh' (i - 1)
  where
    mined =
      mineBlock
        net
        seed
        bh
          { -- Version 4 passes the version rules of BIP34, BIP65 and BIP66
            -- at any height. Regtest applies them from height 1.
            version = 4,
            prev = headerHash bh,
            timestamp = bh.timestamp + net.targetSpacing,
            -- Just to make it different in every header
            merkle = sha256 $ runPutS $ serialize seed
          }

-- | Find the last common block ancestor between provided block headers.
-- 'Nothing' when the two chains share no block, which two chains of one
-- store never do. A store that lacks a block on the way down raises the
-- error of 'getAncestor'.
splitPoint :: (BlockHeaders m) => BlockNode -> BlockNode -> m (Maybe BlockNode)
splitPoint l r =
  getAncestor h0 l >>=! \ll ->
    getAncestor h0 r >>=! \lr ->
      f ll lr
  where
    h0 = min l.height r.height
    f ll lr
      | ll == lr = return (Just lr)
      | ll.height == 0 = return Nothing
      | otherwise =
          let h = ll.height - 1
           in getAncestor h ll >>=! \pl ->
                getAncestor h lr >>=! \pr ->
                  f pl pr

-- | Generate the entire Genesis block for t'Network'.
genesisBlock :: Network -> Block
genesisBlock net = Block net.genesisHeader [net.genesisTx]

-- | Compute block subsidy at particular height.
computeSubsidy :: Network -> BlockHeight -> Word64
computeSubsidy net height =
  let halvings = height `div` net.halvingInterval
      ini = 50 * 100 * 1000 * 1000
   in if halvings >= 64
        then 0
        else ini `shiftR` fromIntegral halvings
