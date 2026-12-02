{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Mempool.ProofStorage
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The store of double-spend proofs of the mempool of Bitcoin Cash Node
-- 29.2.0 (@DoubleSpendProofStorage@, @src\/dsproof\/storage*.cpp@), as a
-- value.
--
-- A proof is either attached to the transaction of the mempool that
-- spends its coin, or an orphan: a proof that arrived before the
-- transaction it is about, or whose transaction left the mempool (a block,
-- a reorganisation). An orphan waits to be claimed when that transaction
-- comes ('claimOrphan', 'add'), for 90 seconds by default
-- ('periodicCleanup'), and at most 65,535 orphans are kept: past a quarter
-- more than that, the oldest go until the limit is met. Each orphan
-- remembers the peer that sent it, to be punished if it expires unclaimed.
--
-- The store also keeps a rolling filter of the ids of the proofs that
-- failed to validate (@m_recentRejects@, 120,000 entries, one false positive
-- in a million), so that the node does not ask for them again.
--
-- Times are explicit arguments (the node reads its clock), and so is the
-- tweak of the filter at each 'clear' (the node draws it at random).
--
-- = Order
--
-- The node keeps the proofs in a container with three indexes: by id
-- (hashed), by outpoint (hashed) and by time stamp (ordered, ties in the
-- order of insertion). 'findOrphans' returns the orphans of an outpoint in
-- the order they were stored; the node's order there is that of its hash
-- table, which is not specified. The order by time, which decides which
-- orphans go first at the limit, is the node's.
module Haskoin.Validation.BitcoinCashNode.Mempool.ProofStorage
  ( ProofStorage,
    NodeId,
    emptyStorage,
    storageSize,
    numOrphans,
    secondsToKeepOrphans,
    setSecondsToKeepOrphans,
    maxOrphans,
    setMaxOrphans,
    defaultSecondsToKeepOrphans,
    defaultMaxOrphans,
    add,
    addOrphan,
    remove,
    findOrphans,
    getAll,
    claimOrphan,
    orphanExisting,
    lookupProof,
    exists,
    isOrphan,
    periodicCleanup,
    isRecentlyRejectedProof,
    markProofRejected,
    newBlockFound,
    clear,
    orphanAll,
  )
where

import Data.ByteString.Short qualified as SBS
import Data.HashMap.Strict qualified as HM
import Data.Int (Int64)
import Data.List (sortOn)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Word (Word32, Word64)
import Haskoin.Network.Bloom.Rolling (RollingBloom, rollingBloom, rollingContains, rollingInsert, rollingReset)
import Haskoin.Transaction.Common (OutPoint)
import Haskoin.Validation.BitcoinCashNode.Mempool.DoubleSpendProof
  ( DoubleSpendProof (..),
    DspId (..),
    isEmptyProof,
    nullDspId,
  )

-- | A peer, as the node numbers them (@NodeId@). -1 is none: a proof of
-- this node, or of a peer that cannot be punished.
type NodeId = Int64

-- | One stored proof (@DoubleSpendProofStorage::Entry@).
data Entry = Entry
  { orphan :: !Bool,
    proof :: !DoubleSpendProof,
    nodeId :: !NodeId,
    timeStamp :: !Int64,
    -- | the position among the entries of the same time stamp
    position :: !Word64
  }
  deriving (Eq, Show)

-- | The store of proofs.
data ProofStorage = ProofStorage
  { proofs :: !(HM.HashMap DspId Entry),
    byOutPoint :: !(Map.Map OutPoint (Map.Map Word64 DspId)),
    byTime :: !(Map.Map (Int64, Word64) DspId),
    nextPosition :: !Word64,
    recentRejects :: !RollingBloom,
    secondsToKeep :: !Int,
    maxOrphanCount :: !Int,
    orphans :: !Int
  }
  deriving (Show)

-- | @defaultSecondsToKeepOrphans@: 90.
defaultSecondsToKeepOrphans :: Int
defaultSecondsToKeepOrphans = 90

-- | @defaultMaxOrphans@: 65,535.
defaultMaxOrphans :: Int
defaultMaxOrphans = 65535

-- | An empty store, its filter of rejects with this tweak.
emptyStorage :: Word32 -> ProofStorage
emptyStorage tweak =
  ProofStorage
    { proofs = HM.empty,
      byOutPoint = Map.empty,
      byTime = Map.empty,
      nextPosition = 0,
      recentRejects = rollingBloom 120000 0.000001 tweak,
      secondsToKeep = defaultSecondsToKeepOrphans,
      maxOrphanCount = defaultMaxOrphans,
      orphans = 0
    }

-- | The proofs stored, orphans included (@size@).
storageSize :: ProofStorage -> Int
storageSize s = HM.size s.proofs

-- | The orphans stored (@numOrphans@).
numOrphans :: ProofStorage -> Int
numOrphans s = s.orphans

-- | @secondsToKeepOrphans@.
secondsToKeepOrphans :: ProofStorage -> Int
secondsToKeepOrphans s = s.secondsToKeep

-- | @setSecondsToKeepOrphans@: a negative number changes nothing.
setSecondsToKeepOrphans :: Int -> ProofStorage -> ProofStorage
setSecondsToKeepOrphans n s
  | n >= 0 = s {secondsToKeep = n}
  | otherwise = s

-- | @maxOrphans@.
maxOrphans :: ProofStorage -> Int
maxOrphans s = s.maxOrphanCount

-- | @setMaxOrphans@.
setMaxOrphans :: Int -> ProofStorage -> ProofStorage
setMaxOrphans n s = s {maxOrphanCount = n}

-- | Insert an entry in the three indexes, at the end of its time stamp.
insertEntry :: Entry -> ProofStorage -> ProofStorage
insertEntry e s =
  s
    { proofs = HM.insert i e' s.proofs,
      byOutPoint = Map.insertWith Map.union e.proof.outPoint (Map.singleton pos i) s.byOutPoint,
      byTime = Map.insert (e.timeStamp, pos) i s.byTime,
      nextPosition = pos + 1
    }
  where
    i = e.proof.dspId
    pos = s.nextPosition
    e' = e {position = pos}

-- | Remove an entry from the three indexes.
deleteEntry :: Entry -> ProofStorage -> ProofStorage
deleteEntry e s =
  s
    { proofs = HM.delete e.proof.dspId s.proofs,
      byOutPoint = Map.update shrink e.proof.outPoint s.byOutPoint,
      byTime = Map.delete (e.timeStamp, e.position) s.byTime
    }
  where
    shrink m =
      let m' = Map.filter (/= e.proof.dspId) m
       in if Map.null m' then Nothing else Just m'

-- | Change an entry (@m_proofs.modify@): it keeps its place among the
-- entries of its time stamp, and goes to the end of a new one.
modifyEntry :: (Entry -> Entry) -> Entry -> ProofStorage -> ProofStorage
modifyEntry f e s
  | e'.timeStamp == e.timeStamp = s {proofs = HM.insert e.proof.dspId e' s.proofs}
  | otherwise = insertEntry e' (deleteEntry e s)
  where
    e' = f e

-- | @add@: store a proof, not an orphan. 'False' if it was there already;
-- an orphan then becomes a proof of the mempool, and forgets its peer.
-- The proof must not be empty (the node throws).
add :: DoubleSpendProof -> ProofStorage -> (Bool, ProofStorage)
add p s
  | isEmptyProof p = (False, s)
  | otherwise = case HM.lookup p.dspId s.proofs of
      Just e
        | e.orphan ->
            (False, modifyEntry (\x -> x {orphan = False, nodeId = -1}) e s {orphans = s.orphans - 1})
        | otherwise -> (False, s)
      Nothing -> (True, insertEntry (Entry False p (-1) (-1) 0) s)

-- | @addOrphan@: store a proof as an orphan, sent by this peer, at this
-- time. A proof already stored becomes an orphan, unless the flag asks
-- to leave existing proofs alone, and keeps its first peer and its first
-- time stamp. May drop the oldest orphans (@checkOrphanLimit@).
addOrphan :: Int64 -> DoubleSpendProof -> NodeId -> Bool -> ProofStorage -> (Bool, ProofStorage)
addOrphan now p peer onlyIfNotExists s0
  | onlyIfNotExists && HM.member p.dspId s0.proofs = (False, s0)
  | isEmptyProof p = (False, s0)
  | otherwise = (True, final)
  where
    (_, s1) = add p s0
    -- 'add' stores every proof that is not empty, and 'incrementOrphans'
    -- never drops the one it is told to keep: both lookups find the entry
    stored what = fromMaybe (error ("addOrphan: no entry for the proof " <> what))
    e = stored "after add" (HM.lookup p.dspId s1.proofs)
    s2 = incrementOrphans (if e.orphan then 0 else 1) p.dspId s1
    e2 = stored "after incrementOrphans" (HM.lookup p.dspId s2.proofs)
    update x =
      x
        { nodeId = if x.nodeId < 0 && peer > -1 then peer else x.nodeId,
          timeStamp = if x.timeStamp < 0 then now else x.timeStamp,
          orphan = True
        }
    final = modifyEntry update e2 s2

-- | @findOrphans@: the orphans of an outpoint, with the peer of each.
findOrphans :: OutPoint -> ProofStorage -> [(DspId, NodeId)]
findOrphans op s =
  [ (i, e.nodeId)
  | i <- maybe [] Map.elems (Map.lookup op s.byOutPoint),
    Just e <- [HM.lookup i s.proofs],
    e.orphan
  ]

-- | @getAll@: every proof, and whether it is an orphan. Orphans only if
-- asked for. In the order of their ids.
getAll :: Bool -> ProofStorage -> [(DoubleSpendProof, Bool)]
getAll withOrphans s =
  [ (e.proof, e.orphan)
  | e <- sortOn (\x -> x.proof.dspId) (HM.elems s.proofs),
    withOrphans || not e.orphan
  ]

-- | @claimOrphan@: the orphan becomes a proof of the mempool.
claimOrphan :: DspId -> ProofStorage -> ProofStorage
claimOrphan i s = case HM.lookup i s.proofs of
  Just e | e.orphan -> modifyEntry (\x -> x {orphan = False}) e s {orphans = s.orphans - 1}
  _ -> s

-- | @orphanExisting@: a proof of the mempool becomes an orphan again, with
-- this time stamp (its transaction left the mempool).
orphanExisting :: Int64 -> DspId -> ProofStorage -> ProofStorage
orphanExisting now i s = case HM.lookup i s.proofs of
  Just e
    | not e.orphan ->
        let s1 = incrementOrphans 1 i s
         in case HM.lookup i s1.proofs of
              Just e1 -> modifyEntry (\x -> x {orphan = True, timeStamp = now}) e1 s1
              Nothing -> s1
  _ -> s

-- | @remove@: 'True' if the proof was there.
remove :: DspId -> ProofStorage -> (Bool, ProofStorage)
remove i s = case HM.lookup i s.proofs of
  Just e -> (True, (deleteEntry e s) {orphans = s.orphans - if e.orphan then 1 else 0})
  Nothing -> (False, s)

-- | @lookup@.
lookupProof :: DspId -> ProofStorage -> Maybe DoubleSpendProof
lookupProof i s = (.proof) <$> HM.lookup i s.proofs

-- | @exists@.
exists :: DspId -> ProofStorage -> Bool
exists i s = HM.member i s.proofs

-- | Is the proof stored as an orphan?
isOrphan :: DspId -> ProofStorage -> Bool
isOrphan i s = maybe False (.orphan) (HM.lookup i s.proofs)

-- | @incrementOrphans@, then @checkOrphanLimit@: past a quarter more than
-- the limit, drop orphans from the oldest time stamp until the limit is
-- met, but never this proof.
incrementOrphans :: Int -> DspId -> ProofStorage -> ProofStorage
incrementOrphans 0 _ s = s
incrementOrphans n keep s0
  | s.orphans > highWater = foldl' reap s (Map.elems s.byTime)
  | otherwise = s
  where
    s = s0 {orphans = s0.orphans + n}
    -- size_t(m_maxOrphans * 1.25)
    highWater = truncate (fromIntegral s.maxOrphanCount * (1.25 :: Double)) :: Int
    reap acc i
      | acc.orphans <= acc.maxOrphanCount = acc
      | otherwise = case HM.lookup i acc.proofs of
          Just e | e.orphan && i /= keep -> (deleteEntry e acc) {orphans = acc.orphans - 1}
          _ -> acc

-- | @periodicCleanup@, run each minute by the node: drop the orphans whose
-- time stamp is at least the time to keep in the past. Returns the peers
-- to punish (by 1 point, @dsproof-orphan-expired@), one for each orphan
-- dropped that came from a peer, in the order of the time stamps.
periodicCleanup :: Int64 -> ProofStorage -> ([NodeId], ProofStorage)
periodicCleanup now s0 = foldl' step ([], s0) old
  where
    expire = now - fromIntegral s0.secondsToKeep
    old = [i | ((t, _), i) <- Map.toList s0.byTime, t <= expire]
    step (peers, s) i = case HM.lookup i s.proofs of
      Just e
        | e.orphan ->
            ( peers <> [e.nodeId | e.nodeId > -1],
              (deleteEntry e s) {orphans = s.orphans - 1}
            )
      _ -> (peers, s)

-- | The bytes of an id, as the filter hashes them.
idBytes :: DspId -> SBS.ShortByteString
idBytes (DspId h) = h.get

-- | @isRecentlyRejectedProof@.
isRecentlyRejectedProof :: DspId -> ProofStorage -> Bool
isRecentlyRejectedProof i s = rollingContains (SBS.fromShort (idBytes i)) s.recentRejects

-- | @markProofRejected@.
markProofRejected :: DspId -> ProofStorage -> ProofStorage
markProofRejected i s = s {recentRejects = rollingInsert (SBS.fromShort (idBytes i)) s.recentRejects}

-- | @newBlockFound@: forget the rejected proofs, with a new tweak. The node
-- defines it but never calls it.
newBlockFound :: Word32 -> ProofStorage -> ProofStorage
newBlockFound tweak s = s {recentRejects = rollingReset tweak s.recentRejects}

-- | @clear@: forget the rejected proofs (with a new tweak), and every proof,
-- or every proof but the orphans.
clear :: Word32 -> Bool -> ProofStorage -> ProofStorage
clear tweak withOrphans s
  | withOrphans = (emptyStorage tweak) {secondsToKeep = s.secondsToKeep, maxOrphanCount = s.maxOrphanCount}
  | otherwise = foldl' drop' s' (HM.elems s.proofs)
  where
    s' = s {recentRejects = rollingReset tweak s.recentRejects}
    drop' acc e
      | e.orphan = acc
      | otherwise = deleteEntry e acc

-- | @orphanAll@: every proof becomes an orphan, time stamped now, in the
-- order of the node's hash table, which here is the order of the ids. The
-- limit on orphans applies once, after.
orphanAll :: Int64 -> ProofStorage -> ProofStorage
orphanAll now s0 = incrementOrphans count nullKeep s1
  where
    candidates = [e | e <- sortOn (\x -> x.proof.dspId) (HM.elems s0.proofs), not e.orphan]
    count = length candidates
    s1 = foldl' (\acc e -> modifyEntry (\x -> x {orphan = True, timeStamp = now}) e acc) s0 candidates
    nullKeep = nullDspId
