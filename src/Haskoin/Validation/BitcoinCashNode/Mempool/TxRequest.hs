{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Mempool.TxRequest
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Which peer the node asks for which transaction, and when
-- (@TxRequestTracker@ of @src\/txrequest.cpp@ of Bitcoin Cash Node 29.2.0,
-- taken from Bitcoin Core without the witness ids), as a value.
--
-- Every announcement of a transaction by a peer (an @inv@) is tracked. A
-- transaction is asked of one peer at a time; a peer is asked once per
-- announcement; it is not asked before the time its announcement allows
-- (two seconds later for a peer that is not preferred, two more for one
-- with 100 requests in flight); among the peers that may be asked, a
-- preferred one wins, and among those a pseudo-random one, by a salted
-- hash of the transaction and the peer. A request that gets no answer
-- within a minute (the caller's expiry) fails, and the next candidate is
-- asked.
--
-- Each announcement is in one of five states: delayed (its time has not
-- come), ready, best (the one to ask, when no request is out), requested,
-- or completed (answered, failed or timed out). When only completed ones
-- are left for a transaction, they are all forgotten.
--
-- Times are explicit, in microseconds, and the salt of the hash is an
-- argument ('emptyTracker'): the node draws it at random, or uses zero in
-- its deterministic tests.
--
-- = Order
--
-- The node keeps the announcements in a container with three ordered
-- indexes whose ties fall in the order of insertion. Here the ties break
-- by the order of the announcements, which gives the same answers: the
-- ties that matter are between announcements of different priorities.
module Haskoin.Validation.BitcoinCashNode.Mempool.TxRequest
  ( TxRequestTracker,
    Micros,
    emptyTracker,
    receivedInv,
    disconnectedPeer,
    forgetTxId,
    getRequestable,
    requestedTx,
    receivedResponse,
    countInFlight,
    countCandidates,
    count,
    trackerSize,
    computePriority,
    sanityCheck,
    postRequestableCheck,
  )
where

import Data.Bits (shiftL, shiftR, (.|.))
import Data.ByteArray.Hash (SipHash (..), SipKey (..), sipHash)
import Data.ByteString qualified as B
import Data.ByteString.Short qualified as SBS
import Data.Bytes.Put (putWord64le, runPutS)
import Data.Int (Int64)
import Data.IntMap.Strict qualified as IM
import Data.List (sortOn)
import Data.Map.Strict qualified as Map
import Data.Maybe (mapMaybe)
import Data.Word (Word64)
import Haskoin.Transaction.Common (TxHash (..))
import Haskoin.Crypto.Hash (Hash256 (..))
import Haskoin.Validation.BitcoinCashNode.Mempool.ProofStorage (NodeId)

-- | Microseconds.
type Micros = Int64

-- | The state of an announcement. The order of the constructors is the
-- node's, which the index by transaction relies on.
data State
  = CandidateDelayed
  | CandidateReady
  | CandidateBest
  | Requested
  | Completed
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | An announcement (@Announcement@).
data Ann = Ann
  { txid :: !TxHash,
    -- | the time it may be asked from (a candidate), or of its expiry
    -- (requested)
    time :: !Micros,
    peer :: !NodeId,
    sequence :: !Int,
    preferred :: !Bool,
    state :: !State
  }
  deriving (Eq, Show)

-- | What the node counts for each peer (@PeerInfo@).
data PeerInfo = PeerInfo {total :: !Int, completed :: !Int, requested :: !Int}
  deriving (Eq, Show)

-- | The wait state of the time index.
data WaitState = FutureEvent | NoEvent | PastEvent
  deriving (Eq, Ord, Show)

waitState :: Ann -> WaitState
waitState a
  | a.state == Requested || a.state == CandidateDelayed = FutureEvent
  | a.state == CandidateReady || a.state == CandidateBest = PastEvent
  | otherwise = NoEvent

type PeerKey = (NodeId, Bool, TxHash)

type TxKey = (TxHash, State, Word64, Int)

type TimeKey = (WaitState, Micros, Int)

-- | The tracker.
data TxRequestTracker = TxRequestTracker
  { anns :: !(IM.IntMap Ann),
    byPeer :: !(Map.Map PeerKey Int),
    byTxId :: !(Map.Map TxKey Int),
    byTime :: !(Map.Map TimeKey Int),
    peers :: !(Map.Map NodeId PeerInfo),
    nextSequence :: !Int,
    k0 :: !Word64,
    k1 :: !Word64
  }
  deriving (Show)

-- | An empty tracker with this salt (@TxRequestTracker(deterministic)@
-- with zeros for the deterministic one).
emptyTracker :: Word64 -> Word64 -> TxRequestTracker
emptyTracker k0 k1 = TxRequestTracker IM.empty Map.empty Map.empty Map.empty Map.empty 0 k0 k1

-- | @PriorityComputer@: SipHash-2-4 of the transaction id and the peer,
-- shifted right one bit, with the top bit for a preferred peer.
computePriority :: TxRequestTracker -> TxHash -> NodeId -> Bool -> Word64
computePriority t h peer pref = (v `shiftR` 1) .|. (if pref then 1 `shiftL` 63 else 0)
  where
    bytes = SBS.fromShort h.get.get <> runPutS (putWord64le (fromIntegral peer))
    SipHash v = sipHash (SipKey t.k0 t.k1) (bytes :: B.ByteString)

priority :: TxRequestTracker -> Ann -> Word64
priority t a = computePriority t a.txid a.peer a.preferred

peerKey :: Ann -> PeerKey
peerKey a = (a.peer, a.state == CandidateBest, a.txid)

txKey :: TxRequestTracker -> Ann -> TxKey
txKey t a = (a.txid, a.state, if a.state == CandidateReady then priority t a else 0, a.sequence)

timeKey :: Ann -> TimeKey
timeKey a = (waitState a, a.time, a.sequence)

-- | Insert an announcement in the indexes.
insertAnn :: Ann -> TxRequestTracker -> TxRequestTracker
insertAnn a t =
  t
    { anns = IM.insert a.sequence a t.anns,
      byPeer = Map.insert (peerKey a) a.sequence t.byPeer,
      byTxId = Map.insert (txKey t a) a.sequence t.byTxId,
      byTime = Map.insert (timeKey a) a.sequence t.byTime
    }

-- | Remove an announcement from the indexes.
deleteAnn :: Ann -> TxRequestTracker -> TxRequestTracker
deleteAnn a t =
  t
    { anns = IM.delete a.sequence t.anns,
      byPeer = Map.delete (peerKey a) t.byPeer,
      byTxId = Map.delete (txKey t a) t.byTxId,
      byTime = Map.delete (timeKey a) t.byTime
    }

-- | @Erase@: remove an announcement, keeping the counts of its peer.
erase :: Ann -> TxRequestTracker -> TxRequestTracker
erase a t0 = t1 {peers = Map.update shrink a.peer t1.peers}
  where
    t1 = deleteAnn a t0
    shrink i =
      let i' =
            i
              { completed = i.completed - fromEnum (a.state == Completed),
                requested = i.requested - fromEnum (a.state == Requested),
                total = i.total - 1
              }
       in if i'.total == 0 then Nothing else Just i'

-- | @Modify@: change an announcement, keeping the counts of its peer.
modify :: (Ann -> Ann) -> Ann -> TxRequestTracker -> (Ann, TxRequestTracker)
modify f a t0 = (a', t1 {peers = Map.adjust count' a.peer t1.peers})
  where
    a' = f a
    t1 = insertAnn a' (deleteAnn a t0)
    count' i =
      i
        { completed = i.completed - fromEnum (a.state == Completed) + fromEnum (a'.state == Completed),
          requested = i.requested - fromEnum (a.state == Requested) + fromEnum (a'.state == Requested)
        }

setState :: State -> Ann -> Ann
setState s a = a {state = s}

-- | The announcement after this one in the index by transaction.
nextByTxId :: TxRequestTracker -> Ann -> Maybe Ann
nextByTxId t a = Map.lookupGT (txKey t a) t.byTxId >>= \(_, i) -> IM.lookup i t.anns

-- | The announcement before this one in the index by transaction.
prevByTxId :: TxRequestTracker -> Ann -> Maybe Ann
prevByTxId t a = Map.lookupLT (txKey t a) t.byTxId >>= \(_, i) -> IM.lookup i t.anns

-- | @PromoteCandidateReady@: a delayed candidate becomes ready, and best if
-- it beats the best (or there is no best and nothing is requested).
promoteCandidateReady :: Ann -> TxRequestTracker -> TxRequestTracker
promoteCandidateReady a0 t0 = case nextByTxId t1 a1 of
  Nothing -> snd (modify (setState CandidateBest) a1 t1)
  Just n
    | n.txid /= a1.txid || n.state == Completed -> snd (modify (setState CandidateBest) a1 t1)
    | n.state == CandidateBest && priority t1 a1 > priority t1 n ->
        let (a2, t2) = modify (setState CandidateReady) n t1
            (_, t3) = case IM.lookup a1.sequence t2.anns of
              Just a1' -> modify (setState CandidateBest) a1' t2
              Nothing -> (a2, t2)
         in t3
    | otherwise -> t1
  where
    (a1, t1) = modify (setState CandidateReady) a0 t0

-- | @ChangeAndReselect@: an announcement leaves the best or requested
-- state (to completed or delayed), and the best ready one, if any, becomes
-- best.
changeAndReselect :: Ann -> State -> TxRequestTracker -> TxRequestTracker
changeAndReselect a newState t0 = snd (modify (setState newState) a' t1)
  where
    selected = a.state == CandidateBest || a.state == Requested
    t1 = case prevByTxId t0 a of
      Just p | selected && p.txid == a.txid && p.state == CandidateReady -> snd (modify (setState CandidateBest) p t0)
      _ -> t0
    a' = maybe a id (IM.lookup a.sequence t1.anns)

-- | @IsOnlyNonCompleted@.
isOnlyNonCompleted :: TxRequestTracker -> Ann -> Bool
isOnlyNonCompleted t a = not prevSame && not nextSame
  where
    prevSame = maybe False (\p -> p.txid == a.txid) (prevByTxId t a)
    nextSame = maybe False (\n -> n.txid == a.txid && n.state /= Completed) (nextByTxId t a)

-- | @MakeCompleted@: an announcement becomes completed; when no other
-- announcement of its transaction is not completed, all of them go.
-- Returns whether the announcement is still there.
makeCompleted :: Ann -> TxRequestTracker -> (Bool, TxRequestTracker)
makeCompleted a t
  | a.state == Completed = (True, t)
  | isOnlyNonCompleted t a = (False, forget a.txid t)
  | otherwise = (True, changeAndReselect a Completed t)

-- | Every announcement of a transaction, in the index order.
annsOfTx :: TxHash -> TxRequestTracker -> [Ann]
annsOfTx h t =
  mapMaybe
    (`IM.lookup` t.anns)
    ( Map.elems
        ( Map.takeWhileAntitone (\(x, _, _, _) -> x == h)
            (Map.dropWhileAntitone (\(x, _, _, _) -> x < h) t.byTxId)
        )
    )

forget :: TxHash -> TxRequestTracker -> TxRequestTracker
forget h t = foldl (flip erase) t (annsOfTx h t)

-- | @SetTimePoint@: at this time, delayed candidates whose time has come
-- become ready (or best), requests that expired become completed (and are
-- returned, with their peers), and if the clock went back, ready and best
-- candidates whose time is in the future become delayed again.
setTimePoint :: Micros -> TxRequestTracker -> ([(NodeId, TxHash)], TxRequestTracker)
setTimePoint now t0 = (reverse expired, backward t1)
  where
    (expired, t1) = forward [] t0
    forward acc t = case Map.lookupMin t.byTime >>= \(_, i) -> IM.lookup i t.anns of
      Just a
        | a.state == CandidateDelayed && a.time <= now -> forward acc (promoteCandidateReady a t)
        | a.state == Requested && a.time <= now -> forward ((a.peer, a.txid) : acc) (snd (makeCompleted a t))
      _ -> (acc, t)
    backward t = case Map.lookupMax t.byTime >>= \(_, i) -> IM.lookup i t.anns of
      Just a
        | (a.state == CandidateReady || a.state == CandidateBest) && a.time > now ->
            backward (changeAndReselect a CandidateDelayed t)
      _ -> t

-- | @DisconnectedPeer@: forget every announcement of a peer, making the
-- next candidates of its transactions best.
disconnectedPeer :: NodeId -> TxRequestTracker -> TxRequestTracker
disconnectedPeer peer t0 = foldl step t0 mine
  where
    mine = [i | ((p, _, _), i) <- Map.toList t0.byPeer, p == peer]
    step t i = case IM.lookup i t.anns of
      Nothing -> t
      Just a -> case makeCompleted a t of
        (True, t') -> maybe t' (`erase` t') (IM.lookup i t'.anns)
        (False, t') -> t'

-- | @ForgetTxId@: forget every announcement of a transaction.
forgetTxId :: TxHash -> TxRequestTracker -> TxRequestTracker
forgetTxId = forget

-- | @ReceivedInv@: a new delayed candidate, unless the peer already
-- announced the transaction (in any state).
receivedInv :: NodeId -> TxHash -> Bool -> Micros -> TxRequestTracker -> TxRequestTracker
receivedInv peer h pref reqTime t
  | Map.member (peer, True, h) t.byPeer || Map.member (peer, False, h) t.byPeer = t
  | otherwise =
      (insertAnn a t)
        { peers = Map.insertWith addTotal peer (PeerInfo 1 0 0) t.peers,
          nextSequence = t.nextSequence + 1
        }
  where
    a = Ann {txid = h, time = reqTime, peer, sequence = t.nextSequence, preferred = pref, state = CandidateDelayed}
    addTotal _ i = i {total = i.total + 1}

-- | @GetRequestable@: move the time, then the transactions to ask of this
-- peer now, in the order they were announced, and the requests that
-- expired.
getRequestable :: NodeId -> Micros -> TxRequestTracker -> ([TxHash], [(NodeId, TxHash)], TxRequestTracker)
getRequestable peer now t0 = (map (.txid) (sortOn (.sequence) selected), expired, t1)
  where
    (expired, t1) = setTimePoint now t0
    selected =
      [ a
      | i <- Map.elems (bestOf t1.byPeer),
        Just a <- [IM.lookup i t1.anns],
        a.state == CandidateBest
      ]
    bestOf =
      Map.takeWhileAntitone (\(p, b, _) -> p == peer && b)
        . Map.dropWhileAntitone (\(p, b, _) -> p < peer || (p == peer && not b))

-- | @RequestedTx@: the candidate of this peer becomes requested, expiring
-- at the time given; another request of the transaction completes.
requestedTx :: NodeId -> TxHash -> Micros -> TxRequestTracker -> TxRequestTracker
requestedTx peer h expiry t0 = case lookupPeer (peer, True, h) t0 of
  Just a -> snd (modify request a t0)
  Nothing -> case lookupPeer (peer, False, h) t0 of
    Just a
      | a.state == CandidateDelayed || a.state == CandidateReady ->
          let t1 = case [x | x <- annsOfTx h t0, x.state == CandidateBest || x.state == Requested] of
                old : _
                  | old.state == CandidateBest -> snd (modify (setState CandidateReady) old t0)
                  | otherwise -> snd (modify (setState Completed) old t0)
                [] -> t0
           in case IM.lookup a.sequence t1.anns of
                Just a' -> snd (modify request a' t1)
                Nothing -> t1
    _ -> t0
  where
    request x = x {state = Requested, time = expiry}

lookupPeer :: PeerKey -> TxRequestTracker -> Maybe Ann
lookupPeer k t = Map.lookup k t.byPeer >>= (`IM.lookup` t.anns)

-- | @ReceivedResponse@: the announcement of this peer completes.
receivedResponse :: NodeId -> TxHash -> TxRequestTracker -> TxRequestTracker
receivedResponse peer h t = case lookupPeer (peer, False, h) t of
  Just a -> snd (makeCompleted a t)
  Nothing -> case lookupPeer (peer, True, h) t of
    Just a -> snd (makeCompleted a t)
    Nothing -> t

-- | @CountInFlight@: requested announcements of a peer.
countInFlight :: NodeId -> TxRequestTracker -> Int
countInFlight peer t = maybe 0 (.requested) (Map.lookup peer t.peers)

-- | @CountCandidates@: candidates of a peer.
countCandidates :: NodeId -> TxRequestTracker -> Int
countCandidates peer t = maybe 0 (\i -> i.total - i.requested - i.completed) (Map.lookup peer t.peers)

-- | @Count@: announcements of a peer.
count :: NodeId -> TxRequestTracker -> Int
count peer t = maybe 0 (.total) (Map.lookup peer t.peers)

-- | @Size@: all announcements.
trackerSize :: TxRequestTracker -> Int
trackerSize t = IM.size t.anns

-- | @SanityCheck@: the counts of the peers match the announcements; no
-- transaction has only completed ones; at most one best or requested, and
-- one when there are ready ones; the best at least as good as every ready
-- one; one announcement per peer and transaction.
sanityCheck :: TxRequestTracker -> Either String ()
sanityCheck t = do
  let recomputed =
        Map.fromListWith
          add
          [ (a.peer, PeerInfo 1 (fromEnum (a.state == Completed)) (fromEnum (a.state == Requested)))
          | a <- IM.elems t.anns
          ]
      add (PeerInfo a b c) (PeerInfo x y z) = PeerInfo (a + x) (b + y) (c + z)
  if recomputed /= t.peers then Left "peer counts" else Right ()
  let byTx = Map.fromListWith (<>) [(a.txid, [a]) | a <- IM.elems t.anns]
  mapM_ checkTx (Map.elems byTx)
  where
    checkTx as = do
      let n s = length (filter ((== s) . (.state)) as)
          readyPrios = [priority t a | a <- as, a.state == CandidateReady]
          bestPrios = [priority t a | a <- as, a.state == CandidateBest]
      if n CandidateDelayed + n CandidateReady + n CandidateBest + n Requested == 0
        then Left "only completed"
        else Right ()
      if n CandidateBest + n Requested > 1 then Left "two selected" else Right ()
      if n CandidateReady > 0 && n CandidateBest + n Requested /= 1 then Left "ready without selected" else Right ()
      case (readyPrios, bestPrios) of
        (r : rs, b : _) | b < foldr max r rs -> Left "best not best"
        _ -> Right ()
      let ps = map (.peer) as
      if length ps /= Map.size (Map.fromList [(p, ()) | p <- ps]) then Left "duplicate peer" else Right ()

-- | @PostGetRequestableSanityCheck@: after 'getRequestable' at this time,
-- requested and delayed announcements are in the future, ready and best
-- ones are not.
postRequestableCheck :: Micros -> TxRequestTracker -> Either String ()
postRequestableCheck now t = mapM_ checkOne (IM.elems t.anns)
  where
    checkOne :: Ann -> Either String ()
    checkOne a
      | (a.state == Requested || a.state == CandidateDelayed) && a.time <= now = Left "waiting in the past"
      | (a.state == CandidateReady || a.state == CandidateBest) && a.time > now = Left "selectable in the future"
      | otherwise = Right ()
