{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.TxRequest
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Which transaction to ask which peer for, and when: @TxRequestTracker@ of
-- @txrequest.cpp@ in Bitcoin Core 32.1, as a value.
--
-- Each announcement of a transaction by a peer (an @inv@) is tracked until
-- the transaction is no longer needed. The rules, from the header of the
-- node:
--
-- * one request at a time for one transaction, until it is answered,
--   refused or times out;
-- * never the same transaction twice from one peer, unless it announces it
--   again after being forgotten;
-- * not before the time the caller set for the announcement (later for
--   peers it trusts less);
-- * among the peers that may be asked, the preferred ones (outbound
--   connections) first, and among those one chosen by a salted hash, which
--   an attacker cannot steer.
--
-- An announcement is a candidate (waiting for its time, or ready), the best
-- candidate of its transaction, requested, or completed. Completed ones are
-- kept only to stop a second request to the same peer, and leave when no
-- other announcement of their transaction is left.
--
-- = Time
--
-- The node reads its clock; here every operation that depends on time
-- takes it, in microseconds, so that the tracker can be run against a
-- script of times, as its unit tests do.
--
-- = Priorities
--
-- The priority of an announcement is SipHash-2-4 of the hash of the
-- transaction and the id of the peer, with the key of the tracker, shifted
-- right by one, with the top bit set for a preferred peer. The node draws
-- the key at random, or takes zero in its deterministic mode; here the
-- caller gives it.
module Haskoin.Validation.BitcoinCore.Mempool.TxRequest
  ( GenTxid (..),
    genTxidHash,
    TxRequestTracker,
    newTxRequestTracker,
    computePriority,
    sipHash24,

    -- * Changes
    receivedInv,
    disconnectedPeer,
    forgetTxHash,
    getRequestable,
    requestedTx,
    receivedResponse,

    -- * Questions
    countInFlight,
    countCandidates,
    countAnnouncements,
    trackerSize,
    getCandidatePeers,
    sanityCheck,
    postGetRequestableSanityCheck,
  )
where

import Control.Monad (forM_, unless, when)
import Data.Bits (shiftL, shiftR, (.|.))
import Data.ByteString qualified as B
import Data.ByteString.Short (fromShort)
import Data.Int (Int64)
import Data.List (sortOn)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Set qualified as Set
import Data.Word (Word64)
import Haskoin.Crypto.Hash (Hash256 (get))
import Haskoin.Crypto.SipHash (sipHash24)
import Haskoin.Transaction.Common (TxHash (..))

-- | @GenTxid@: a transaction announced by id or by witness id (BIP 339).
data GenTxid
  = Txid !TxHash
  | Wtxid !TxHash
  deriving (Eq, Ord, Show)

-- | The hash, of either kind.
genTxidHash :: GenTxid -> TxHash
genTxidHash g = case g of
  Txid h -> h
  Wtxid h -> h

-- | The state of an announcement (@State@).
data State
  = -- | a candidate whose time has not come (@CANDIDATE_DELAYED@)
    Delayed
  | -- | a candidate that may be requested, not the best (@CANDIDATE_READY@)
    Ready
  | -- | the candidate to request (@CANDIDATE_BEST@)
    Best
  | -- | requested, waiting for an answer (@REQUESTED@)
    Requested
  | -- | answered, refused or timed out (@COMPLETED@)
    Completed
  deriving (Eq, Ord, Show)

-- | @Announcement@.
data Announcement = Announcement
  { gtxid :: !GenTxid,
    -- | the time it may be requested from, or for a request the time it
    -- times out
    time :: !Int64,
    peer :: !Int64,
    sequence :: !Word64,
    preferred :: !Bool,
    state :: !State
  }
  deriving (Eq, Show)

-- | @TxRequestTracker@: the announcements by hash and peer, and the
-- hashes of each peer.
data TxRequestTracker = TxRequestTracker
  { currentSequence :: !Word64,
    key :: !(Word64, Word64),
    byHash :: !(Map TxHash (Map Int64 Announcement)),
    byPeer :: !(Map Int64 (Set.Set TxHash))
  }

-- | A tracker with this SipHash key; @(0, 0)@ is the deterministic mode of
-- the node.
newTxRequestTracker :: (Word64, Word64) -> TxRequestTracker
newTxRequestTracker k = TxRequestTracker 0 k Map.empty Map.empty

-- | @ComputePriority@: the priority of an announcement of a hash by a peer.
computePriority :: TxRequestTracker -> TxHash -> Int64 -> Bool -> Word64
computePriority t (TxHash h) peer preferred =
  let (k0, k1) = t.key
      -- the id of the peer as eight bytes in little-endian order
      peerBytes = B.pack [fromIntegral (fromIntegral peer `shiftR` (8 * i) :: Word64) | i <- [0 .. 7 :: Int]]
      bytes = fromShort h.get <> peerBytes
      v = sipHash24 k0 k1 bytes
   in (v `shiftR` 1) .|. (if preferred then 1 `shiftL` 63 else 0)

priorityOf :: TxRequestTracker -> Announcement -> Word64
priorityOf t a = computePriority t (genTxidHash a.gtxid) a.peer a.preferred

-- | The announcements of a hash.
group :: TxHash -> TxRequestTracker -> Map Int64 Announcement
group h t = Map.findWithDefault Map.empty h t.byHash

setGroup :: TxHash -> Map Int64 Announcement -> TxRequestTracker -> TxRequestTracker
setGroup h g t
  | Map.null g = t {byHash = Map.delete h t.byHash}
  | otherwise = t {byHash = Map.insert h g t.byHash}

-- | Delete one announcement.
eraseAnn :: TxHash -> Int64 -> TxRequestTracker -> TxRequestTracker
eraseAnn h p t =
  (setGroup h (Map.delete p (group h t)) t)
    { byPeer = Map.update (\s -> let s' = Set.delete h s in if Set.null s' then Nothing else Just s') p t.byPeer
    }

-- | Delete every announcement of a hash.
eraseGroup :: TxHash -> TxRequestTracker -> TxRequestTracker
eraseGroup h t = foldl (\acc p -> eraseAnn h p acc) t (Map.keys (group h t))

-- | Make the best of the ready candidates of a hash the best candidate,
-- unless one is requested or one is the best already: what the node keeps
-- true after every change (the best is the ready candidate of the highest
-- priority, if none is requested).
reselect :: TxHash -> TxRequestTracker -> TxRequestTracker
reselect h t
  | any (\a -> a.state == Requested || a.state == Best) (Map.elems g) = t
  | otherwise = case sortOn (\a -> priorityOf t a) [a | a <- Map.elems g, a.state == Ready] of
      [] -> t
      ready -> let best = last ready in setGroup h (Map.insert best.peer best {state = Best} g) t
  where
    g = group h t

-- | @PromoteCandidateReady@: a waiting candidate whose time came.
promote :: TxHash -> Int64 -> TxRequestTracker -> TxRequestTracker
promote h p t = case Map.lookup p g of
  Nothing -> t
  Just a ->
    let g1 = Map.insert p a {state = Ready} g
        t1 = setGroup h g1 t
     in case [b | b <- Map.elems g1, b.state == Best] of
          [b]
            | priorityOf t a > priorityOf t b ->
                setGroup h (Map.insert p a {state = Best} (Map.insert b.peer b {state = Ready} g1)) t1
          _ -> reselect h t1
  where
    g = group h t

-- | @ChangeAndReselect@: a candidate back to waiting, or any to completed;
-- if it was selected, the best ready candidate takes its place.
changeAndReselect :: TxHash -> Int64 -> State -> TxRequestTracker -> TxRequestTracker
changeAndReselect h p new t = case Map.lookup p (group h t) of
  Nothing -> t
  Just a -> reselect h (setGroup h (Map.insert p a {state = new} (group h t)) t)

-- | @MakeCompleted@: complete an announcement; if it was the last that was
-- not completed, delete every announcement of its hash. Whether the
-- announcement is still there.
makeCompleted :: TxHash -> Int64 -> TxRequestTracker -> (Bool, TxRequestTracker)
makeCompleted h p t = case Map.lookup p g of
  Nothing -> (False, t)
  Just a
    | a.state == Completed -> (True, t)
    | all (\b -> b.peer == p || b.state == Completed) (Map.elems g) -> (False, eraseGroup h t)
    | otherwise -> (True, changeAndReselect h p Completed t)
  where
    g = group h t

-- | @ReceivedInv@: a new candidate, unless the peer announced this hash
-- already, of either kind.
receivedInv :: Int64 -> GenTxid -> Bool -> Int64 -> TxRequestTracker -> TxRequestTracker
receivedInv peer gtxid preferred reqtime t
  | Map.member peer (group h t) = t
  | otherwise =
      (setGroup h (Map.insert peer new (group h t)) t)
        { currentSequence = t.currentSequence + 1,
          byPeer = Map.insertWith Set.union peer (Set.singleton h) t.byPeer
        }
  where
    h = genTxidHash gtxid
    new = Announcement gtxid reqtime peer t.currentSequence preferred Delayed

-- | @DisconnectedPeer@: forget every announcement of a peer.
disconnectedPeer :: Int64 -> TxRequestTracker -> TxRequestTracker
disconnectedPeer peer t0 = foldl step t0 (Set.toList (Map.findWithDefault Set.empty peer t0.byPeer))
  where
    step t h = case makeCompleted h peer t of
      (True, t') -> eraseAnn h peer t'
      (False, t') -> t'

-- | @ForgetTxHash@: forget every announcement of a hash.
forgetTxHash :: TxHash -> TxRequestTracker -> TxRequestTracker
forgetTxHash = eraseGroup

-- | @SetTimePoint@: promote the candidates whose time came, complete the
-- requests that timed out (given back, with their peers), and send back to
-- waiting the candidates whose time is in the future again (a clock that
-- went back).
setTimePoint :: Int64 -> TxRequestTracker -> ([(Int64, GenTxid)], TxRequestTracker)
setTimePoint now t0 = (expired, t2)
  where
    due =
      sortOn
        (\(a, _) -> (a.time, a.sequence))
        [ (a, h)
        | (h, g) <- Map.toList t0.byHash,
          a <- Map.elems g,
          (a.state == Delayed || a.state == Requested) && a.time <= now
        ]
    (expired, t1) = foldl due1 ([], t0) due
    due1 :: ([(Int64, GenTxid)], TxRequestTracker) -> (Announcement, TxHash) -> ([(Int64, GenTxid)], TxRequestTracker)
    due1 (acc, t) (a, h) = case Map.lookup a.peer (group h t) of
      Just a'
        | a'.state == Delayed && a'.time <= now -> (acc, promote h a.peer t)
        | a'.state == Requested && a'.time <= now -> (acc <> [(a.peer, a.gtxid)], snd (makeCompleted h a.peer t))
      _ -> (acc, t)
    future =
      [ (h, a.peer)
      | (h, g) <- Map.toList t1.byHash,
        a <- Map.elems g,
        (a.state == Ready || a.state == Best) && a.time > now
      ]
    t2 = foldl (\t (h, p) -> changeAndReselect h p Delayed t) t1 future

-- | @GetRequestable@: at this time, the announcements to request from a
-- peer now, in the order they were announced, and the requests that timed
-- out (for every peer).
getRequestable :: Int64 -> Int64 -> TxRequestTracker -> ([GenTxid], [(Int64, GenTxid)], TxRequestTracker)
getRequestable peer now t0 =
  let (expired, t) = setTimePoint now t0
      selected = sortOn (.sequence) [a | a <- peerAnns peer t, a.state == Best]
   in (map (.gtxid) selected, expired, t)

-- | @RequestedTx@: a candidate of a peer is requested, until this time. A
-- request already out for the same hash, which the tracker would not have
-- advised, is completed.
requestedTx :: Int64 -> TxHash -> Int64 -> TxRequestTracker -> TxRequestTracker
requestedTx peer h expiry t = case Map.lookup peer g of
  Just a
    | a.state == Best -> setGroup h (Map.insert peer a {state = Requested, time = expiry} g) t
    | a.state == Delayed || a.state == Ready ->
        let g1 = Map.map demote (Map.delete peer g)
            demote b = case b.state of
              Best -> b {state = Ready}
              Requested -> b {state = Completed}
              _ -> b
         in setGroup h (Map.insert peer a {state = Requested, time = expiry} g1) t
  _ -> t
  where
    g = group h t

-- | @ReceivedResponse@: a peer answered for a hash (the transaction or
-- @notfound@).
receivedResponse :: Int64 -> TxHash -> TxRequestTracker -> TxRequestTracker
receivedResponse peer h t = snd (makeCompleted h peer t)

peerAnns :: Int64 -> TxRequestTracker -> [Announcement]
peerAnns peer t =
  [ a
  | h <- Set.toList (Map.findWithDefault Set.empty peer t.byPeer),
    Just a <- [Map.lookup peer (group h t)]
  ]

-- | @CountInFlight@: the requests out to a peer.
countInFlight :: Int64 -> TxRequestTracker -> Int
countInFlight peer t = length [() | a <- peerAnns peer t, a.state == Requested]

-- | @CountCandidates@: the candidates of a peer.
countCandidates :: Int64 -> TxRequestTracker -> Int
countCandidates peer t = length [() | a <- peerAnns peer t, a.state `elem` [Delayed, Ready, Best]]

-- | @Count@: every announcement of a peer.
countAnnouncements :: Int64 -> TxRequestTracker -> Int
countAnnouncements peer t = length (peerAnns peer t)

-- | @Size@: every announcement.
trackerSize :: TxRequestTracker -> Int
trackerSize t = sum (map Map.size (Map.elems t.byHash))

-- | @GetCandidatePeers@: the peers whose announcement of a hash is not
-- completed, in the order of the index of the node: waiting candidates
-- (by the order they were announced), ready ones by priority, the best,
-- the requested one.
getCandidatePeers :: TxHash -> TxRequestTracker -> [Int64]
getCandidatePeers h t =
  map (.peer) $
    sortOn
      (\a -> (a.state, if a.state == Ready then priorityOf t a else 0, a.sequence))
      [a | a <- Map.elems (group h t), a.state /= Completed]

-- | @SanityCheck@: the invariants of the node.
sanityCheck :: TxRequestTracker -> Either String ()
sanityCheck t = forM_ (Map.toList t.byHash) $ \(h, g) -> do
  let states = map (.state) (Map.elems g)
      count s = length (filter (== s) states)
  when (Map.null g) $ Left "empty group"
  when (count Delayed + count Ready + count Best + count Requested == 0) $ Left "only completed"
  when (count Best + count Requested > 1) $ Left "two selected"
  when (count Ready > 0 && count Best + count Requested /= 1) $ Left "ready without selected"
  case ([a | a <- Map.elems g, a.state == Best], [a | a <- Map.elems g, a.state == Ready]) of
    ([b], ready@(_ : _)) -> unless (all (\r -> priorityOf t b >= priorityOf t r) ready) $ Left "best not highest"
    _ -> Right ()
  forM_ (Map.keys g) $ \p -> unless (maybe False (Set.member h) (Map.lookup p t.byPeer)) $ Left "peer index"

-- | @PostGetRequestableSanityCheck@: after 'getRequestable' at this time,
-- nothing waits for a time past, and nothing ready has a time to come.
postGetRequestableSanityCheck :: Int64 -> TxRequestTracker -> Either String ()
postGetRequestableSanityCheck now t =
  forM_ (concatMap Map.elems (Map.elems t.byHash)) $ \a -> do
    when ((a.state == Delayed || a.state == Requested) && a.time <= now) $ Left "waiting in the past"
    when ((a.state == Ready || a.state == Best) && a.time > now) $ Left "ready in the future"
