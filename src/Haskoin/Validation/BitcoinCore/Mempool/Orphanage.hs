{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.Orphanage
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The orphanage of Bitcoin Core 32.1 (@node\/txorphanage.cpp@): the
-- transactions that a peer sent whose parents the node does not have yet,
-- kept while it asks for the parents.
--
-- An orphan cannot be told from a transaction that spends coins that do not
-- exist, so the orphanage is small and hard to fill: it counts each pair
-- of a transaction and a peer that announced it (an announcement), and
-- limits the whole by a latency score (one for each announcement and one
-- more for each ten inputs, at most 3000) and by weight (404 000 weight
-- units reserved for each peer). A peer may go over its share while the
-- whole stays within the limits; once the whole is over, the peer that
-- uses the most of its share loses its oldest announcements first, so that
-- no peer can push out the orphans of another. An orphan stays while one
-- peer has announced it.
--
-- When a parent arrives, the orphans that spend it are put in the work set
-- of one of their announcers ('addChildrenToWorkSet'), to be tried again
-- ('getTxToReconsider'). The node picks that peer at random; here the
-- caller gives the choice, so that the orphanage is a value.
module Haskoin.Validation.BitcoinCore.Mempool.Orphanage
  ( -- * Constants of the node
    defaultReservedOrphanWeightPerPeer,
    defaultMaxOrphanageLatencyScore,

    -- * The orphanage
    NodeId,
    Orphanage,
    emptyOrphanage,
    newOrphanage,
    OrphanInfo (..),

    -- * Changes
    addTx,
    addAnnouncer,
    getTxToReconsider,
    eraseTx,
    eraseForPeer,
    eraseForBlock,
    addChildrenToWorkSet,

    -- * Questions
    getTx,
    haveTx,
    haveTxFromPeer,
    haveTxToReconsider,
    getChildrenFromSamePeer,
    getOrphanTransactions,
    totalOrphanUsage,
    usageByPeer,
    countAnnouncements,
    countUniqueOrphans,
    announcementsFromPeer,
    latencyScoreFromPeer,
    maxGlobalLatencyScore,
    totalLatencyScore,
    reservedPeerUsage,
    maxPeerLatencyScore,
    maxGlobalUsage,
    sanityCheck,
  )
where

import Control.Monad (unless)
import Data.Int (Int32, Int64)
import Data.List (sortBy)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (isJust)
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Word (Word64)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash, TxIn (..), txHash, txWitnessHash)
import Haskoin.Validation.BitcoinCore.Policy (maxStandardTxWeight)
import Haskoin.Validation.BitcoinCore.Transaction (transactionWeight)

-- | @DEFAULT_RESERVED_ORPHAN_WEIGHT_PER_PEER@
defaultReservedOrphanWeightPerPeer :: Int64
defaultReservedOrphanWeightPerPeer = 404000

-- | @DEFAULT_MAX_ORPHANAGE_LATENCY_SCORE@
defaultMaxOrphanageLatencyScore :: Int64
defaultMaxOrphanageLatencyScore = 3000

-- | The id of a peer (@NodeId@).
type NodeId = Int64

-- | One announcement: a transaction, the peer that announced it, its place
-- in the order of entry, and whether it is in the work set of the peer.
data Announcement = Announcement
  { tx :: !Tx,
    wtxid :: !TxHash,
    peer :: !NodeId,
    sequence :: !Word64,
    reconsider :: !Bool
  }

-- | @GetMemUsage@: the weight.
memUsage :: Announcement -> Int64
memUsage a = fromIntegral (transactionWeight a.tx)

-- | @GetLatencyScore@: one, and one more for each ten inputs.
latencyScore :: Announcement -> Int64
latencyScore a = 1 + fromIntegral (length a.tx.inputs `div` 10)

-- | @PeerDoSInfo@: the weight, the announcements and the latency score of
-- one peer.
data PeerInfo = PeerInfo
  { usage :: !Int64,
    count :: !Int64,
    latency :: !Int64
  }
  deriving (Eq, Show)

-- | @TxOrphanageImpl@.
data Orphanage = Orphanage
  { currentSequence :: !Word64,
    -- | by witness id and peer (@ByWtxid@)
    byWtxid :: !(Map (TxHash, NodeId) Announcement),
    -- | by peer, work set last, then by order of entry (@ByPeer@)
    byPeer :: !(Map (NodeId, Bool, Word64) TxHash),
    maxLatency :: !Int64,
    reservedUsage :: !Int64,
    uniqueOrphans :: !Int64,
    uniqueUsage :: !Int64,
    uniqueRoundedInputScores :: !Int64,
    outpointToWtxids :: !(Map OutPoint (Set TxHash)),
    reconsiderable :: !(Set TxHash),
    peerInfo :: !(Map NodeId PeerInfo)
  }

-- | An orphanage with the limits of the node.
emptyOrphanage :: Orphanage
emptyOrphanage = newOrphanage defaultMaxOrphanageLatencyScore defaultReservedOrphanWeightPerPeer

-- | @MakeTxOrphanage(max_global_latency_score, reserved_peer_usage)@.
newOrphanage :: Int64 -> Int64 -> Orphanage
newOrphanage maxLatency reservedUsage =
  Orphanage 0 Map.empty Map.empty maxLatency reservedUsage 0 0 0 Map.empty Set.empty Map.empty

-- | @OrphanInfo@: an orphan and the peers that announced it.
data OrphanInfo = OrphanInfo
  { tx :: !Tx,
    announcers :: !(Set NodeId)
  }
  deriving (Eq, Show)

-- | The announcements of a witness id, in the order of the peers.
announcementsOf :: TxHash -> Orphanage -> [Announcement]
announcementsOf w o =
  Map.elems (Map.takeWhileAntitone (\(w', _) -> w' == w) (Map.dropWhileAntitone (\(w', _) -> w' < w) o.byWtxid))

-- | @Erase@: remove one announcement, and the orphan with it if it was the
-- last of its witness id.
erase :: Announcement -> Orphanage -> Orphanage
erase a o =
  let unique = length (take 2 (announcementsOf a.wtxid o)) == 1
      info = case Map.lookup a.peer o.peerInfo of
        Just i ->
          let i' = PeerInfo (i.usage - memUsage a) (i.count - 1) (i.latency - latencyScore a)
           in if i'.count == 0 then Map.delete a.peer o.peerInfo else Map.insert a.peer i' o.peerInfo
        Nothing -> o.peerInfo
      o1 =
        o
          { byWtxid = Map.delete (a.wtxid, a.peer) o.byWtxid,
            byPeer = Map.delete (a.peer, a.reconsider, a.sequence) o.byPeer,
            peerInfo = info,
            reconsiderable = if a.reconsider then Set.delete a.wtxid o.reconsiderable else o.reconsiderable
          }
   in if unique
        then
          o1
            { uniqueOrphans = o1.uniqueOrphans - 1,
              uniqueRoundedInputScores = o1.uniqueRoundedInputScores - (latencyScore a - 1),
              uniqueUsage = o1.uniqueUsage - memUsage a,
              outpointToWtxids = foldl (unlink a.wtxid) o1.outpointToWtxids a.tx.inputs
            }
        else o1
  where
    unlink :: TxHash -> Map OutPoint (Set TxHash) -> TxIn -> Map OutPoint (Set TxHash)
    unlink w m i = Map.update (\s -> let s' = Set.delete w s in if Set.null s' then Nothing else Just s') i.outpoint m

-- | Add an announcement that is not there yet.
insertAnn :: Announcement -> Orphanage -> Orphanage
insertAnn a o =
  o
    { currentSequence = o.currentSequence + 1,
      byWtxid = Map.insert (a.wtxid, a.peer) a o.byWtxid,
      byPeer = Map.insert (a.peer, a.reconsider, a.sequence) a.wtxid o.byPeer,
      peerInfo = Map.insertWith add a.peer (PeerInfo (memUsage a) 1 (latencyScore a)) o.peerInfo
    }
  where
    add :: PeerInfo -> PeerInfo -> PeerInfo
    add new old = PeerInfo (old.usage + new.usage) (old.count + new.count) (old.latency + new.latency)

-- | @AddTx@: an orphan from a peer. 'True' if the orphanage did not hold it
-- from any peer; 'False' for an orphan over the standard weight, or a pair
-- of orphan and peer already there.
addTx :: Tx -> NodeId -> Orphanage -> (Bool, Orphanage)
addTx tx peer o
  | transactionWeight tx > maxStandardTxWeight = (False, o)
  | Map.member (wtxid, peer) o.byWtxid = (False, o)
  | otherwise =
      let a = Announcement tx wtxid peer o.currentSequence False
          o1 = insertAnn a o
          o2
            | brandNew =
                o1
                  { outpointToWtxids = foldl link o1.outpointToWtxids tx.inputs,
                    uniqueOrphans = o1.uniqueOrphans + 1,
                    uniqueUsage = o1.uniqueUsage + memUsage a,
                    uniqueRoundedInputScores = o1.uniqueRoundedInputScores + latencyScore a - 1
                  }
            | otherwise = o1
       in (brandNew, limitOrphans o2)
  where
    wtxid = txWitnessHash tx
    brandNew = not (haveTx wtxid o)
    link :: Map OutPoint (Set TxHash) -> TxIn -> Map OutPoint (Set TxHash)
    link m i = Map.insertWith Set.union i.outpoint (Set.singleton wtxid) m

-- | @AddAnnouncer@: one more peer for an orphan that is there. 'False' if
-- it is not, or the peer announced it already.
addAnnouncer :: TxHash -> NodeId -> Orphanage -> (Bool, Orphanage)
addAnnouncer wtxid peer o = case announcementsOf wtxid o of
  [] -> (False, o)
  first : _
    | Map.member (wtxid, peer) o.byWtxid -> (False, o)
    | otherwise -> (True, limitOrphans (insertAnn (Announcement first.tx wtxid peer o.currentSequence False) o))

-- | @GetTx@
getTx :: TxHash -> Orphanage -> Maybe Tx
getTx w o = case announcementsOf w o of
  a : _ -> Just a.tx
  [] -> Nothing

-- | @HaveTx@: whether an orphan of this witness id is there.
haveTx :: TxHash -> Orphanage -> Bool
haveTx w o = isJust (getTx w o)

-- | @HaveTxFromPeer@
haveTxFromPeer :: TxHash -> NodeId -> Orphanage -> Bool
haveTxFromPeer w p o = Map.member (w, p) o.byWtxid

-- | The first announcement of the work set of a peer.
firstToReconsider :: NodeId -> Orphanage -> Maybe Announcement
firstToReconsider peer o = case Map.lookupGE (peer, True, 0) o.byPeer of
  Just ((p, True, _), w) | p == peer -> Map.lookup (w, peer) o.byWtxid
  _ -> Nothing

-- | @GetTxToReconsider@: take the first transaction of the work set of a
-- peer out of it.
getTxToReconsider :: NodeId -> Orphanage -> (Maybe Tx, Orphanage)
getTxToReconsider peer o = case firstToReconsider peer o of
  Nothing -> (Nothing, o)
  Just a ->
    let a' = a {reconsider = False}
     in ( Just a.tx,
          o
            { byWtxid = Map.insert (a.wtxid, peer) a' o.byWtxid,
              byPeer = Map.insert (peer, False, a.sequence) a.wtxid (Map.delete (peer, True, a.sequence) o.byPeer),
              reconsiderable = Set.delete a.wtxid o.reconsiderable
            }
        )

-- | @HaveTxToReconsider@
haveTxToReconsider :: NodeId -> Orphanage -> Bool
haveTxToReconsider peer o = isJust (firstToReconsider peer o)

-- | @EraseTxInternal@: every announcement of a witness id.
eraseTxInternal :: TxHash -> Orphanage -> (Bool, Orphanage)
eraseTxInternal w o = case announcementsOf w o of
  [] -> (False, o)
  anns -> (True, foldl (flip erase) o anns)

-- | @EraseTx@: erase an orphan, then trim.
eraseTx :: TxHash -> Orphanage -> (Bool, Orphanage)
eraseTx w o = let (r, o') = eraseTxInternal w o in (r, limitOrphans o')

-- | @EraseForPeer@: the announcements of a peer, then trim.
eraseForPeer :: NodeId -> Orphanage -> Orphanage
eraseForPeer peer o =
  let anns =
        [ a
        | ((p, _, _), w) <- Map.toList (peerRange peer o),
          p == peer,
          Just a <- [Map.lookup (w, peer) o.byWtxid]
        ]
   in limitOrphans (foldl (flip erase) o anns)

peerRange :: NodeId -> Orphanage -> Map (NodeId, Bool, Word64) TxHash
peerRange peer o =
  Map.takeWhileAntitone (\(p, _, _) -> p == peer) (Map.dropWhileAntitone (\(p, _, _) -> p < peer) o.byPeer)

-- | @EraseForBlock@: the orphans that spend what the transactions of a
-- block spend, then trim.
eraseForBlock :: [Tx] -> Orphanage -> Orphanage
eraseForBlock txs o
  | Map.null o.byWtxid = o
  | otherwise =
      let gone = Set.unions [s | t <- txs, i <- t.inputs, Just s <- [Map.lookup i.outpoint o.outpointToWtxids]]
       in limitOrphans (foldl (\acc w -> snd (eraseTxInternal w acc)) o (Set.toAscList gone))

-- | @AddChildrenToWorkSet@: put each orphan that spends an output of a
-- transaction in the work set of one of its announcers, unless it is in a
-- work set already. The choice is the caller's: given how many announcers
-- an orphan has (in the order of their ids), the index of the one to take,
-- as the node draws it with @randrange@. Gives the orphans and the peers.
addChildrenToWorkSet :: (Int -> Int) -> Tx -> Orphanage -> ([(TxHash, NodeId)], Orphanage)
addChildrenToWorkSet choose tx o0
  | Map.null o0.byWtxid = ([], o0)
  | otherwise = foldl visit ([], o0) [w | n <- [0 .. length tx.outputs - 1], w <- children n]
  where
    txid = txHash tx
    children n = maybe [] Set.toAscList (Map.lookup (OutPoint txid (fromIntegral n)) o0.outpointToWtxids)
    visit (acc, o) w
      | Set.member w o.reconsiderable = (acc, o)
      | otherwise = case announcementsOf w o of
          [] -> (acc, o)
          anns ->
            let k = max 0 (min (length anns - 1) (choose (length anns)))
             in case drop k anns of
                  a : _ ->
                    let a' = a {reconsider = True}
                     in ( acc <> [(w, a.peer)],
                          o
                            { byWtxid = Map.insert (w, a.peer) a' o.byWtxid,
                              byPeer =
                                Map.insert (a.peer, True, a.sequence) w $
                                  Map.delete (a.peer, False, a.sequence) o.byPeer,
                              reconsiderable = Set.insert w o.reconsiderable
                            }
                        )
                  [] -> (acc, o)

-- | @GetChildrenFromSamePeer@: the orphans of a peer that spend an output
-- of this parent, the work set first, then the most recent first.
getChildrenFromSamePeer :: Tx -> NodeId -> Orphanage -> [Tx]
getChildrenFromSamePeer parent peer o =
  [ a.tx
  | w <- reverse (Map.elems (peerRange peer o))
  , Just a <- [Map.lookup (w, peer) o.byWtxid]
  , any (\i -> i.outpoint.hash == parentId) a.tx.inputs
  ]
  where
    parentId = txHash parent

-- | @GetOrphanTransactions@: every orphan with its announcers, in the order
-- of the witness ids.
getOrphanTransactions :: Orphanage -> [OrphanInfo]
getOrphanTransactions o =
  [ OrphanInfo (annTx a) (Set.fromList (map (.peer) anns))
  | anns@(a : _) <- groups (Map.elems o.byWtxid)
  ]
  where
    annTx :: Announcement -> Tx
    annTx a = a.tx
    groups :: [Announcement] -> [[Announcement]]
    groups [] = []
    groups (x : xs) = let (same, rest) = span (\y -> y.wtxid == x.wtxid) xs in (x : same) : groups rest

-- | @TotalOrphanUsage@: the weight of every orphan, counted once.
totalOrphanUsage :: Orphanage -> Int64
totalOrphanUsage o = o.uniqueUsage

-- | @UsageByPeer@
usageByPeer :: NodeId -> Orphanage -> Int64
usageByPeer p o = maybe 0 (.usage) (Map.lookup p o.peerInfo)

-- | @CountAnnouncements@
countAnnouncements :: Orphanage -> Int64
countAnnouncements o = fromIntegral (Map.size o.byWtxid)

-- | @CountUniqueOrphans@
countUniqueOrphans :: Orphanage -> Int64
countUniqueOrphans o = o.uniqueOrphans

-- | @AnnouncementsFromPeer@
announcementsFromPeer :: NodeId -> Orphanage -> Int64
announcementsFromPeer p o = maybe 0 (.count) (Map.lookup p o.peerInfo)

-- | @LatencyScoreFromPeer@
latencyScoreFromPeer :: NodeId -> Orphanage -> Int64
latencyScoreFromPeer p o = maybe 0 (.latency) (Map.lookup p o.peerInfo)

-- | @MaxGlobalLatencyScore@
maxGlobalLatencyScore :: Orphanage -> Int64
maxGlobalLatencyScore o = o.maxLatency

-- | @TotalLatencyScore@: one for each announcement and the extra scores of
-- the inputs of each orphan, counted once.
totalLatencyScore :: Orphanage -> Int64
totalLatencyScore o = o.uniqueRoundedInputScores + countAnnouncements o

-- | @ReservedPeerUsage@
reservedPeerUsage :: Orphanage -> Int64
reservedPeerUsage o = o.reservedUsage

-- | @MaxPeerLatencyScore@: the global score shared by the peers that have
-- orphans, rounded down.
maxPeerLatencyScore :: Orphanage -> Int64
maxPeerLatencyScore o = o.maxLatency `div` max 1 (fromIntegral (Map.size o.peerInfo))

-- | @MaxGlobalUsage@: the weight reserved for each peer that has orphans.
maxGlobalUsage :: Orphanage -> Int64
maxGlobalUsage o = o.reservedUsage * max 1 (fromIntegral (Map.size o.peerInfo))

-- | @NeedsTrim@
needsTrim :: Orphanage -> Bool
needsTrim o = totalLatencyScore o > maxGlobalLatencyScore o || totalOrphanUsage o > maxGlobalUsage o

-- | A score as @FeeFrac@ holds it: a 64-bit numerator and a 32-bit
-- denominator.
data Score = Score !Int64 !Int32
  deriving (Eq, Show)

-- | @ByRatioNegSize@: by ratio, then the smaller denominator first among
-- equal ratios ("greater").
compareNegSize :: Score -> Score -> Ordering
compareNegSize (Score fa sa) (Score fb sb) =
  case compare (toInteger fa * toInteger sb) (toInteger fb * toInteger sa) of
    EQ -> compare sb sa
    o -> o

-- | @ByRatio@: by ratio alone.
compareRatio :: Score -> Score -> Ordering
compareRatio (Score fa sa) (Score fb sb) = compare (toInteger fa * toInteger sb) (toInteger fb * toInteger sa)

-- | @GetDosScore@: the greater of the latency and the memory used over
-- their shares.
dosScore :: Int64 -> Int64 -> PeerInfo -> Score
dosScore maxLat maxMem i =
  let lat = Score i.latency (fromIntegral maxLat)
      mem = Score i.usage (fromIntegral maxMem)
   in if compareNegSize lat mem == LT then mem else lat

-- | @LimitOrphans@: while the orphanage is over its limits, take the peer
-- of the worst score and erase its oldest announcements, those outside the
-- work set first, until it is no longer the worst.
limitOrphans :: Orphanage -> Orphanage
limitOrphans o0
  | not (needsTrim o0) = o0
  | otherwise = outer o0 initial
  where
    maxLat = maxPeerLatencyScore o0
    maxMem = reservedPeerUsage o0
    one = Score 1 1
    initial =
      sortHeap
        [ (p, s)
        | (p, i) <- Map.toList o0.peerInfo,
          let s = dosScore maxLat maxMem i,
          compareRatio s one == GT
        ]
    -- the worst first: the highest score, then the highest id
    sortHeap = sortBy (\(pa, sa) (pb, sb) -> case compareNegSize sb sa of EQ -> compare pb pa; c -> c)
    -- each round erases at least one announcement, or ends
    outer o [] = o
    outer o ((worst, _) : rest) =
      let threshold = case rest of
            (_, s) : _ -> s
            [] -> one
          o' = inner worst threshold o
       in if not (needsTrim o')
            then o'
            else case Map.lookup worst o'.peerInfo of
              Just i | i.count > 0 -> outer o' (sortHeap ((worst, dosScore maxLat maxMem i) : rest))
              _ -> outer o' rest
    inner worst threshold o
      | not (needsTrim o) = o
      | otherwise = case Map.lookupGE (worst, False, 0) o.byPeer of
          Just ((p, _, _), w) | p == worst, Just a <- Map.lookup (w, worst) o.byWtxid ->
            let o' = erase a o
             in case Map.lookup worst o'.peerInfo of
                  Nothing -> o'
                  Just i
                    | compareNegSize (dosScore maxLat maxMem i) threshold /= GT -> o'
                    | otherwise -> inner worst threshold o'
          _ -> o

-- | @SanityCheck@: the counters agree with the announcements, and the
-- orphanage is within its limits.
sanityCheck :: Orphanage -> Either String ()
sanityCheck o = do
  let anns = Map.elems o.byWtxid
      perPeer =
        Map.fromListWith
          (\a b -> PeerInfo (a.usage + b.usage) (a.count + b.count) (a.latency + b.latency))
          [(a.peer, PeerInfo (memUsage a) 1 (latencyScore a)) | a <- anns]
      unique = Map.fromList [(a.wtxid, a) | a <- anns]
  unless (perPeer == o.peerInfo) $ Left "peer info"
  unless (Set.fromList [a.wtxid | a <- anns, a.reconsider] == o.reconsiderable) $ Left "reconsiderable"
  unless (length [() | a <- anns, a.reconsider] == Set.size o.reconsiderable) $ Left "one reconsiderable each"
  unless (fromIntegral (Map.size unique) == o.uniqueOrphans) $ Left "unique orphans"
  unless (sum (map memUsage (Map.elems unique)) == o.uniqueUsage) $ Left "unique usage"
  unless (sum (map (\a -> latencyScore a - 1) (Map.elems unique)) == o.uniqueRoundedInputScores) $ Left "input scores"
  let outpoints = Set.fromList [i.outpoint | a <- Map.elems unique, i <- a.tx.inputs]
  unless (outpoints == Map.keysSet o.outpointToWtxids) $ Left "outpoints"
  unless (Map.size o.byPeer == Map.size o.byWtxid) $ Left "indexes"
  unless (not (needsTrim o)) $ Left "needs trim"
