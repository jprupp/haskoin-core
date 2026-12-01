{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Mempool.Orphanage
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The orphan transactions of Bitcoin Cash Node 29.2.0 (@TxOrphanage@ of
-- @src\/txorphanage.cpp@), as a value.
--
-- A transaction whose inputs the node does not know (@missing-inputs@)
-- may be valid once its parents arrive, or may be junk: the node cannot
-- tell. So it keeps a few of them (100 by default, @-maxorphantx@), none
-- over 100,000 bytes, for 20 minutes at most, and evicts at random beyond
-- the limit. When a transaction enters the mempool, the orphans that spend
-- it go to the work set of the peer that sent them, to be tried again.
--
-- The order is the node's: orphans by transaction id as a number
-- ('Haskoin.Validation.BitcoinCashNode.Transaction.txIdKey'), a list for random eviction kept as the node keeps its
-- vector (the last moves into the hole of the one erased), work sets in
-- the order of the ids. The node draws the random position from its own
-- generator; here the caller passes the function that draws it, so that a
-- test can give the node's draws.
module Haskoin.Validation.BitcoinCashNode.Mempool.Orphanage
  ( Orphanage,
    Orphan (..),
    emptyOrphanage,
    orphanTxExpireTime,
    orphanTxExpireInterval,
    defaultMaxOrphanTransactions,
    addTx,
    haveTx,
    getTxToReconsider,
    eraseTx,
    eraseForPeer,
    eraseForBlock,
    limitOrphans,
    addChildrenToWorkSet,
    haveTxToReconsider,
    childrenFromSamePeer,
    childrenFromDifferentPeer,
    orphanCount,
    orphanTransactions,
  )
where

import Data.ByteString (ByteString)
import Data.Int (Int64)
import Data.List (sortBy)
import Data.Map.Strict qualified as Map
import Data.Maybe (mapMaybe)
import Data.Sequence qualified as Seq
import Data.Set qualified as Set
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash, TxIn (..))
import Haskoin.Validation.BitcoinCashNode.Mempool.ProofStorage (NodeId)
import Haskoin.Validation.BitcoinCashNode.Policy (maxStandardTxSize)
import Haskoin.Validation.BitcoinCashNode.Transaction (txId, txIdKey, txSize)

-- | @ORPHAN_TX_EXPIRE_TIME@: 20 minutes, in seconds.
orphanTxExpireTime :: Int64
orphanTxExpireTime = 20 * 60

-- | @ORPHAN_TX_EXPIRE_INTERVAL@: 5 minutes between sweeps, in seconds.
orphanTxExpireInterval :: Int64
orphanTxExpireInterval = 5 * 60

-- | @DEFAULT_MAX_ORPHAN_TRANSACTIONS@.
defaultMaxOrphanTransactions :: Int
defaultMaxOrphanTransactions = 100

-- | An orphan (@OrphanTxBase@): the transaction, the peer that sent it,
-- and when it expires.
data Orphan = Orphan
  { tx :: !Tx,
    fromPeer :: !NodeId,
    timeExpire :: !Int64,
    -- | its place in the list of random eviction
    listPos :: !Int
  }
  deriving (Eq, Show)

-- | A transaction id in the node's order: as a number.
type Key = ByteString

-- | The orphanage.
data Orphanage = Orphanage
  { orphans :: !(Map.Map Key Orphan),
    workSets :: !(Map.Map NodeId (Set.Set Key)),
    byOutPoint :: !(Map.Map OutPoint (Set.Set Key)),
    list :: !(Seq.Seq Key),
    nextSweep :: !Int64
  }
  deriving (Eq, Show)

-- | An empty orphanage.
emptyOrphanage :: Orphanage
emptyOrphanage = Orphanage Map.empty Map.empty Map.empty Seq.empty 0

keyOf :: TxHash -> Key
keyOf = txIdKey

-- | @AddTx@: keep a transaction from a peer, at this time. 'False' if it is
-- kept already, or over 100,000 bytes.
addTx :: Int64 -> Tx -> NodeId -> Orphanage -> (Bool, Orphanage)
addTx now tx peer o
  | Map.member k o.orphans = (False, o)
  | txSize tx > maxStandardTxSize = (False, o)
  | otherwise =
      ( True,
        o
          { orphans = Map.insert k orphan o.orphans,
            list = o.list Seq.|> k,
            byOutPoint = foldl (\m i -> Map.insertWith Set.union i.outpoint (Set.singleton k) m) o.byOutPoint tx.inputs
          }
      )
  where
    k = keyOf (txId tx)
    orphan = Orphan {tx, fromPeer = peer, timeExpire = now + orphanTxExpireTime, listPos = Seq.length o.list}

-- | @HaveTx@.
haveTx :: TxHash -> Orphanage -> Bool
haveTx h o = Map.member (keyOf h) o.orphans

-- | @EraseTx@: 'True' if the orphan was there.
eraseTx :: TxHash -> Orphanage -> (Bool, Orphanage)
eraseTx h = eraseKey (keyOf h)

eraseKey :: Key -> Orphanage -> (Bool, Orphanage)
eraseKey k o = case Map.lookup k o.orphans of
  Nothing -> (False, o)
  Just orphan ->
    let outs = foldl (\m i -> Map.update (shrink k) i.outpoint m) o.byOutPoint orphan.tx.inputs
        pos = orphan.listPos
        lastPos = Seq.length o.list - 1
        (list', orphans')
          | pos /= lastPos = case Seq.lookup lastPos o.list of
              Just lastKey ->
                ( Seq.take lastPos (Seq.update pos lastKey o.list),
                  Map.adjust (\x -> x {listPos = pos}) lastKey (Map.delete k o.orphans)
                )
              Nothing -> (Seq.take lastPos o.list, Map.delete k o.orphans)
          | otherwise = (Seq.take lastPos o.list, Map.delete k o.orphans)
     in (True, o {orphans = orphans', byOutPoint = outs, list = list'})
  where
    shrink x s = let s' = Set.delete x s in if Set.null s' then Nothing else Just s'

-- | @EraseForPeer@: forget the work set of a peer and its orphans. Returns
-- how many were erased.
eraseForPeer :: NodeId -> Orphanage -> (Int, Orphanage)
eraseForPeer peer o0 = foldl step (0, o0 {workSets = Map.delete peer o0.workSets}) (Map.toList o0.orphans)
  where
    step :: (Int, Orphanage) -> (Key, Orphan) -> (Int, Orphanage)
    step (n, o) (k, orphan)
      | orphan.fromPeer == peer = let (ok, o') = eraseKey k o in (if ok then n + 1 else n, o')
      | otherwise = (n, o)

-- | @EraseForBlock@: erase the orphans that spend a coin that a
-- transaction of the block spends: they are in the block or conflict with
-- it.
eraseForBlock :: [Tx] -> Orphanage -> Orphanage
eraseForBlock vtx o = foldl (\acc k -> snd (eraseKey k acc)) o victims
  where
    victims =
      [ k
      | t <- vtx,
        i <- t.inputs,
        k <- maybe [] Set.toList (Map.lookup i.outpoint o.byOutPoint)
      ]

-- | @LimitOrphans@: at this time, sweep the expired orphans if a sweep is
-- due, then evict at random while there are more than the limit. The
-- function draws a position below the number given (the node's
-- @randrange@) from a generator. Returns the number expired and the number
-- evicted.
limitOrphans :: (Int -> g -> (Int, g)) -> g -> Int64 -> Int -> Orphanage -> ((Int, Int), g, Orphanage)
limitOrphans draw g0 now maxOrphans o0 = ((expired, evicted), g1, o2)
  where
    (expired, o1)
      | o0.nextSweep <= now =
          let start = (0, now + orphanTxExpireTime - orphanTxExpireInterval, o0)
              (n, minExp, o') = foldl sweep start (Map.toList o0.orphans)
           in (n, o' {nextSweep = minExp + orphanTxExpireInterval})
      | otherwise = (0, o0)
    sweep :: (Int, Int64, Orphanage) -> (Key, Orphan) -> (Int, Int64, Orphanage)
    sweep (n, minExp, o) (k, orphan)
      | orphan.timeExpire <= now = let (ok, o') = eraseKey k o in (if ok then n + 1 else n, minExp, o')
      | otherwise = (n, min orphan.timeExpire minExp, o)
    (evicted, g1, o2) = evict 0 g0 o1
    evict n g o
      | Map.size o.orphans <= maxOrphans = (n, g, o)
      | otherwise =
          let (pos, g') = draw (Seq.length o.list) g
           in case Seq.lookup pos o.list of
                Just k -> evict (n + 1) g' (snd (eraseKey k o))
                Nothing -> (n, g', o)

-- | @AddChildrenToWorkSet@: the orphans that spend an output of this
-- transaction go to the work set of the peer that sent each.
addChildrenToWorkSet :: Tx -> Orphanage -> Orphanage
addChildrenToWorkSet tx o = o {workSets = foldl add o.workSets children}
  where
    h = txId tx
    children =
      [ (orphan.fromPeer, k)
      | n <- [0 .. length tx.outputs - 1],
        k <- maybe [] Set.toList (Map.lookup (OutPoint h (fromIntegral n)) o.byOutPoint),
        Just orphan <- [Map.lookup k o.orphans]
      ]
    add m (peer, k) = Map.insertWith Set.union peer (Set.singleton k) m

-- | @GetTxToReconsider@: the next orphan of the work set of a peer, which
-- leaves the work set (and stays in the orphanage).
getTxToReconsider :: NodeId -> Orphanage -> (Maybe Tx, Orphanage)
getTxToReconsider peer o = case Map.lookup peer o.workSets of
  Nothing -> (Nothing, o)
  Just ws -> go ws
  where
    go ws = case Set.minView ws of
      Nothing -> (Nothing, o {workSets = Map.insert peer ws o.workSets})
      Just (k, rest) -> case Map.lookup k o.orphans of
        Just orphan -> (Just orphan.tx, o {workSets = Map.insert peer rest o.workSets})
        Nothing -> go rest

-- | @HaveTxToReconsider@.
haveTxToReconsider :: NodeId -> Orphanage -> Bool
haveTxToReconsider peer o = maybe False (not . Set.null) (Map.lookup peer o.workSets)

-- | The orphans of a peer that spend outputs of this transaction
-- (@GetChildrenFromSamePeer@), the latest to expire first, ties by id.
childrenFromSamePeer :: Tx -> NodeId -> Orphanage -> [Tx]
childrenFromSamePeer parent peer o = map (\(_, x) -> x.tx) (dedupe (sortBy order found))
  where
    found = [(k, x) | (k, x) <- childrenOf parent o, x.fromPeer == peer]
    order :: (Key, Orphan) -> (Key, Orphan) -> Ordering
    order (k1, a) (k2, b)
      | a.timeExpire == b.timeExpire = compare k1 k2
      | otherwise = compare b.timeExpire a.timeExpire
    dedupe ((k1, a) : rest@((k2, _) : _))
      | k1 == k2 = dedupe ((k1, a) : drop 1 rest)
    dedupe (x : rest) = x : dedupe rest
    dedupe [] = []

-- | The orphans of other peers that spend outputs of this transaction,
-- with their peers (@GetChildrenFromDifferentPeer@), by id.
childrenFromDifferentPeer :: Tx -> NodeId -> Orphanage -> [(Tx, NodeId)]
childrenFromDifferentPeer parent peer o =
  [ (x.tx, x.fromPeer)
  | (_, x) <- Map.toList (Map.fromList (childrenOf parent o)),
    x.fromPeer /= peer
  ]

childrenOf :: Tx -> Orphanage -> [(Key, Orphan)]
childrenOf parent o =
  mapMaybe
    (\k -> (,) k <$> Map.lookup k o.orphans)
    [ k
    | n <- [0 .. length parent.outputs - 1],
      k <- maybe [] Set.toList (Map.lookup (OutPoint h (fromIntegral n)) o.byOutPoint)
    ]
  where
    h = txId parent

-- | @Size@.
orphanCount :: Orphanage -> Int
orphanCount o = Map.size o.orphans

-- | @GetOrphanTransactions@: the orphans by id.
orphanTransactions :: Orphanage -> [Orphan]
orphanTransactions o = Map.elems o.orphans
