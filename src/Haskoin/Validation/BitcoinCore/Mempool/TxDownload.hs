{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.TxDownload
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The part of transaction relay that decides what to fetch and what to
-- keep: @TxDownloadManagerImpl@ of @node\/txdownloadman_impl.cpp@ in
-- Bitcoin Core 32.1, as a value. It holds the tracker of announcements
-- ("Haskoin.Validation.BitcoinCore.Mempool.TxRequest"), the orphanage
-- ("Haskoin.Validation.BitcoinCore.Mempool.Orphanage") and three rolling
-- filters ("Haskoin.Validation.BitcoinCore.Mempool.RollingBloom"):
--
-- * the recent rejects: witness ids (and some ids) of transactions the
--   mempool refused, not fetched again until the tip changes;
-- * the reconsiderable rejects: witness ids of transactions refused only
--   for their fee rate, which may pass with a child, and the hashes of
--   packages refused, reset with the tip as well;
-- * the recent confirmations: ids and witness ids of the transactions of
--   the last blocks, reset when a block is disconnected.
--
-- The peer logic of the node calls it on each event: an announcement
-- ('addTxAnnouncement'), the time to send requests ('getRequestsToSend'),
-- a transaction received ('receivedTx'), the verdict of the mempool on it
-- ('mempoolAcceptedTx', 'mempoolRejectedTx', 'mempoolRejectedPackage'), a
-- block ('blockConnected', 'blockDisconnected', 'activeTipChange') and
-- peers coming and going. For a parent refused for its fee, it looks among
-- the orphans of the same peer for a child to try with it as a package of
-- one parent and one child, a t'PackageToValidate'.
--
-- = What the caller gives
--
-- The node reads its clock, draws random numbers and asks its mempool;
-- here each operation that needs them takes them: the time in
-- microseconds, the tweaks of the filters when they are made or reset, the
-- choice among the announcers of an orphan, and whether the mempool holds
-- a transaction by id or witness id.
module Haskoin.Validation.BitcoinCore.Mempool.TxDownload
  ( -- * Constants of the node
    maxPeerTxRequestInFlight,
    maxPeerTxAnnouncements,
    txidRelayDelay,
    nonprefPeerTxDelay,
    overloadedPeerTxDelay,
    getdataTxInterval,

    -- * The state
    TxDownloadManager (..),
    ConnectionInfo (..),
    newTxDownloadManager,
    PackageToValidate (..),
    RejectedTxTodo (..),

    -- * Events
    activeTipChange,
    blockConnected,
    blockDisconnected,
    connectedPeer,
    disconnectedPeer,
    addTxAnnouncement,
    getRequestsToSend,
    receivedNotFound,
    mempoolAcceptedTx,
    mempoolRejectedTx,
    mempoolRejectedPackage,
    receivedTx,
    getTxToReconsider,

    -- * Questions
    alreadyHaveTx,
    haveMoreWork,
    find1P1CPackage,
  )
where

import Data.ByteString (ByteString)
import Data.ByteString.Short (fromShort)
import Data.Int (Int64)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Set qualified as Set
import Data.Word (Word32, Word64)
import Haskoin.Crypto.Hash (Hash256 (get))
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash (..), TxIn (..), hasWitness, txHash, txWitnessHash)
import Haskoin.Validation.BitcoinCore.Mempool.Orphanage (NodeId, Orphanage)
import Haskoin.Validation.BitcoinCore.Mempool.Orphanage qualified as Orphanage
import Haskoin.Validation.BitcoinCore.Mempool.Packages (packageHash)
import Haskoin.Validation.BitcoinCore.Mempool.RollingBloom
import Haskoin.Validation.BitcoinCore.Mempool.TxRequest (GenTxid (..), TxRequestTracker, genTxidHash)
import Haskoin.Validation.BitcoinCore.Mempool.TxRequest qualified as TxRequest
import Haskoin.Validation.BitcoinCore.Transaction (TxValidationResult (..))

-- | @MAX_PEER_TX_REQUEST_IN_FLIGHT@
maxPeerTxRequestInFlight :: Int
maxPeerTxRequestInFlight = 100

-- | @MAX_PEER_TX_ANNOUNCEMENTS@
maxPeerTxAnnouncements :: Int
maxPeerTxAnnouncements = 5000

-- | @TXID_RELAY_DELAY@, in microseconds
txidRelayDelay :: Int64
txidRelayDelay = 2000000

-- | @NONPREF_PEER_TX_DELAY@, in microseconds
nonprefPeerTxDelay :: Int64
nonprefPeerTxDelay = 2000000

-- | @OVERLOADED_PEER_TX_DELAY@, in microseconds
overloadedPeerTxDelay :: Int64
overloadedPeerTxDelay = 2000000

-- | @GETDATA_TX_INTERVAL@, in microseconds
getdataTxInterval :: Int64
getdataTxInterval = 60000000

-- | @TxDownloadConnectionInfo@: what the peer logic knows of a peer.
data ConnectionInfo = ConnectionInfo
  { -- | outbound, or with the permission @noban@
    preferred :: !Bool,
    -- | with the permission @relay@
    relayPermissions :: !Bool,
    -- | announces by witness id (BIP 339)
    wtxidRelay :: !Bool
  }
  deriving (Eq, Show)

-- | A parent and a child to try together, and the peers that sent each.
data PackageToValidate = PackageToValidate
  { parent :: !Tx,
    child :: !Tx,
    parentSender :: !NodeId,
    childSender :: !NodeId
  }
  deriving (Eq, Show)

-- | @RejectedTxTodo@: what the peer logic does after a refusal.
data RejectedTxTodo = RejectedTxTodo
  { -- | keep the transaction for compact blocks
    shouldAddExtraCompactTx :: !Bool,
    -- | the parents of an orphan, which the peer is known to have
    uniqueParents :: ![TxHash],
    packageToValidate :: !(Maybe PackageToValidate)
  }
  deriving (Eq, Show)

-- | @TxDownloadManagerImpl@.
data TxDownloadManager = TxDownloadManager
  { orphanage :: !Orphanage,
    txrequest :: !TxRequestTracker,
    recentRejects :: !RollingBloom,
    recentRejectsReconsiderable :: !RollingBloom,
    recentConfirmed :: !RollingBloom,
    peers :: !(Map NodeId ConnectionInfo),
    wtxidPeers :: !Int
  }

-- | A manager, given the key of the tracker and the tweaks of the three
-- filters (the rejects, the reconsiderable rejects, the confirmations).
-- The node makes the filters when it first uses them, with 120 000, 120 000
-- and 48 000 elements at one false positive in a million.
newTxDownloadManager :: (Word64, Word64) -> (Word32, Word32, Word32) -> TxDownloadManager
newTxDownloadManager key (t1, t2, t3) =
  TxDownloadManager
    { orphanage = Orphanage.emptyOrphanage,
      txrequest = TxRequest.newTxRequestTracker key,
      recentRejects = rollingBloom 120000 0.000001 t1,
      recentRejectsReconsiderable = rollingBloom 120000 0.000001 t2,
      recentConfirmed = rollingBloom 48000 0.000001 t3,
      peers = Map.empty,
      wtxidPeers = 0
    }

hashBytes :: TxHash -> ByteString
hashBytes (TxHash h) = fromShort h.get

-- | @ActiveTipChange@: forget the rejects, with new tweaks.
activeTipChange :: Word32 -> Word32 -> TxDownloadManager -> TxDownloadManager
activeTipChange t1 t2 m =
  m
    { recentRejects = rollingReset t1 m.recentRejects,
      recentRejectsReconsiderable = rollingReset t2 m.recentRejectsReconsiderable
    }

-- | @BlockConnected@: the orphans the block confirms or conflicts with
-- leave; the children of its transactions are tried again; its
-- transactions are recent confirmations and are no longer fetched.
blockConnected :: (Int -> Int) -> [Tx] -> TxDownloadManager -> TxDownloadManager
blockConnected choose txs m0 = foldl step m0 {orphanage = Orphanage.eraseForBlock txs m0.orphanage} txs
  where
    step m t =
      let (_, o) = Orphanage.addChildrenToWorkSet choose t m.orphanage
          confirmed1 = rollingInsert (hashBytes (txHash t)) m.recentConfirmed
          confirmed2 = if hasWitness t then rollingInsert (hashBytes (txWitnessHash t)) confirmed1 else confirmed1
          tr = TxRequest.forgetTxHash (txWitnessHash t) (TxRequest.forgetTxHash (txHash t) m.txrequest)
       in m {orphanage = o, recentConfirmed = confirmed2, txrequest = tr}

-- | @BlockDisconnected@: forget the recent confirmations, with a new
-- tweak.
blockDisconnected :: Word32 -> TxDownloadManager -> TxDownloadManager
blockDisconnected t m = m {recentConfirmed = rollingReset t m.recentConfirmed}

-- | @AlreadyHaveTx@: whether a transaction is in the orphanage (by the
-- hash taken as a witness id), the reconsiderable rejects (when asked),
-- the confirmations, the rejects or the mempool.
alreadyHaveTx :: (GenTxid -> Bool) -> GenTxid -> Bool -> TxDownloadManager -> Bool
alreadyHaveTx inMempool gtxid includeReconsiderable m =
  Orphanage.haveTx h m.orphanage
    || (includeReconsiderable && rollingContains bytes m.recentRejectsReconsiderable)
    || rollingContains bytes m.recentConfirmed
    || rollingContains bytes m.recentRejects
    || inMempool gtxid
  where
    h = genTxidHash gtxid
    bytes = hashBytes h

-- | @ConnectedPeer@
connectedPeer :: NodeId -> ConnectionInfo -> TxDownloadManager -> TxDownloadManager
connectedPeer peer info m
  | Map.member peer m.peers = m
  | otherwise =
      m {peers = Map.insert peer info m.peers, wtxidPeers = m.wtxidPeers + (if info.wtxidRelay then 1 else 0)}

-- | @DisconnectedPeer@
disconnectedPeer :: NodeId -> TxDownloadManager -> TxDownloadManager
disconnectedPeer peer m =
  m
    { orphanage = Orphanage.eraseForPeer peer m.orphanage,
      txrequest = TxRequest.disconnectedPeer peer m.txrequest,
      peers = Map.delete peer m.peers,
      wtxidPeers = m.wtxidPeers - maybe 0 (\i -> if i.wtxidRelay then 1 else 0) (Map.lookup peer m.peers)
    }

-- | The delay of an announcement from a peer.
delayFor :: ConnectionInfo -> Bool -> Int -> TxDownloadManager -> Int64
delayFor info txidDelay inFlight m =
  (if info.preferred then 0 else nonprefPeerTxDelay)
    + (if txidDelay && m.wtxidPeers > 0 then txidRelayDelay else 0)
    + (if not info.relayPermissions && inFlight >= maxPeerTxRequestInFlight then overloadedPeerTxDelay else 0)

-- | @AddTxAnnouncement@: consider fetching a transaction a peer announced.
-- 'True' when it is known already (or is an orphan being resolved); a
-- witness id of an orphan makes the peer a candidate to resolve it.
addTxAnnouncement :: (GenTxid -> Bool) -> NodeId -> GenTxid -> Int64 -> TxDownloadManager -> (Bool, TxDownloadManager)
addTxAnnouncement inMempool peer gtxid now m
  | Wtxid w <- gtxid, Just orphan <- Orphanage.getTx w m.orphanage =
      let parents = filter (\p -> not (alreadyHaveTx inMempool (Txid p) False m)) (uniqueParentsOf orphan)
       in if null parents
            then (True, m)
            else case maybeAddOrphanResolutionCandidate parents w peer now m of
              (True, m') ->
                (True, m' {orphanage = snd (Orphanage.addAnnouncer (txWitnessHash orphan) peer m'.orphanage)})
              (False, m') -> (True, m')
  | alreadyHaveTx inMempool gtxid True m = (True, m)
  | otherwise = case Map.lookup peer m.peers of
      Nothing -> (False, m)
      Just info
        | not info.relayPermissions && TxRequest.countAnnouncements peer m.txrequest >= maxPeerTxAnnouncements ->
            (False, m)
        | otherwise ->
            let isTxid = case gtxid of Txid _ -> True; Wtxid _ -> False
                delay = delayFor info isTxid (TxRequest.countInFlight peer m.txrequest) m
             in (False, m {txrequest = TxRequest.receivedInv peer gtxid info.preferred (now + delay) m.txrequest})

-- | @GetUniqueParents@: the ids of the transactions an orphan spends, each
-- once, in order.
uniqueParentsOf :: Tx -> [TxHash]
uniqueParentsOf t = Set.toAscList (Set.fromList [i.outpoint.hash | i <- t.inputs])

-- | @MaybeAddOrphanResolutionCandidate@: treat the missing parents of an
-- orphan as announced by a peer, if it may resolve it.
maybeAddOrphanResolutionCandidate ::
  [TxHash] ->
  TxHash ->
  NodeId ->
  Int64 ->
  TxDownloadManager ->
  (Bool, TxDownloadManager)
maybeAddOrphanResolutionCandidate parents wtxid peer now m = case Map.lookup peer m.peers of
  Nothing -> (False, m)
  Just info
    | Orphanage.haveTxFromPeer wtxid peer m.orphanage -> (False, m)
    | not info.relayPermissions
        && TxRequest.countAnnouncements peer m.txrequest + length parents > maxPeerTxAnnouncements ->
        (False, m)
    | otherwise ->
        let delay = delayFor info True (TxRequest.countInFlight peer m.txrequest) m
            announce acc p = TxRequest.receivedInv peer (Txid p) info.preferred (now + delay) acc
            tr = foldl announce m.txrequest parents
         in (True, m {txrequest = tr})

-- | @GetRequestsToSend@: the transactions to ask a peer for now; those
-- known since they were announced are forgotten instead.
getRequestsToSend :: (GenTxid -> Bool) -> NodeId -> Int64 -> TxDownloadManager -> ([GenTxid], TxDownloadManager)
getRequestsToSend inMempool peer now m0 =
  let (requestable, _, tr0) = TxRequest.getRequestable peer now m0.txrequest
      step (acc, m) g
        | not (alreadyHaveTx inMempool g False m) =
            ( acc <> [g],
              m {txrequest = TxRequest.requestedTx peer (genTxidHash g) (now + getdataTxInterval) m.txrequest}
            )
        | otherwise = (acc, m {txrequest = TxRequest.forgetTxHash (genTxidHash g) m.txrequest})
   in foldl step ([], m0 {txrequest = tr0}) requestable

-- | @ReceivedNotFound@
receivedNotFound :: NodeId -> [GenTxid] -> TxDownloadManager -> TxDownloadManager
receivedNotFound peer gs m =
  m {txrequest = foldl (\acc g -> TxRequest.receivedResponse peer (genTxidHash g) acc) m.txrequest gs}

-- | @Find1P1CPackage@: a child of this parent among the orphans of the same
-- peer, the most recent first, that has not been tried with it and is not
-- a recent reject.
find1P1CPackage :: Tx -> NodeId -> TxDownloadManager -> Maybe PackageToValidate
find1P1CPackage parent peer m =
  case [ c
       | c <- Orphanage.getChildrenFromSamePeer parent peer m.orphanage,
         not (rollingContains (fromShort (packageHash [parent, c]).get) m.recentRejectsReconsiderable),
         not (rollingContains (hashBytes (txHash c)) m.recentRejects)
       ] of
    c : _ -> Just (PackageToValidate parent c peer peer)
    [] -> Nothing

-- | @MempoolAcceptedTx@: forget the requests for it, try its orphan
-- children, and take it out of the orphanage.
mempoolAcceptedTx :: (Int -> Int) -> Tx -> TxDownloadManager -> TxDownloadManager
mempoolAcceptedTx choose tx m =
  let tr = TxRequest.forgetTxHash (txWitnessHash tx) (TxRequest.forgetTxHash (txHash tx) m.txrequest)
      (_, o1) = Orphanage.addChildrenToWorkSet choose tx m.orphanage
      (_, o2) = Orphanage.eraseTx (txWitnessHash tx) o1
   in m {txrequest = tr, orphanage = o2}

-- | @MempoolRejectedTx@: what a refusal of the mempool, of this class, does
-- to the filters, the requests and the orphanage, at a time. An orphan
-- (missing inputs) refused for the first time is kept if a peer may
-- resolve it, unless a parent is a recent reject (or two are
-- reconsiderable ones not in the mempool); a transaction refused for its
-- fee rate goes to the reconsiderable rejects and is looked at with an
-- orphan child; any other refusal goes to the rejects.
mempoolRejectedTx ::
  (GenTxid -> Bool) ->
  Int64 ->
  Tx ->
  TxValidationResult ->
  NodeId ->
  Bool ->
  TxDownloadManager ->
  (RejectedTxTodo, TxDownloadManager)
mempoolRejectedTx inMempool now tx result peer firstTime m0 =
  let (todo, m1) = classify
      (_, o) =
        if result /= TxMissingInputs
          then Orphanage.eraseTx wtxid m1.orphanage
          else (False, m1.orphanage)
   in (todo, m1 {orphanage = o})
  where
    txid = txHash tx
    wtxid = txWitnessHash tx
    forgetBoth m = m {txrequest = TxRequest.forgetTxHash wtxid (TxRequest.forgetTxHash txid m.txrequest)}
    classify = case result of
      TxMissingInputs
        | firstTime && not (rollingContains (hashBytes wtxid) m0.recentRejects) -> orphan
        | otherwise -> (RejectedTxTodo firstTime [] Nothing, m0)
      TxWitnessStripped -> (RejectedTxTodo False [] Nothing, m0)
      _ ->
        let m1
              | result == TxReconsiderable =
                  m0 {recentRejectsReconsiderable = rollingInsert (hashBytes wtxid) m0.recentRejectsReconsiderable}
              | otherwise = m0 {recentRejects = rollingInsert (hashBytes wtxid) m0.recentRejects}
            package
              | result == TxReconsiderable && firstTime = find1P1CPackage tx peer m1
              | otherwise = Nothing
            m2 = m1 {txrequest = TxRequest.forgetTxHash wtxid m1.txrequest}
            m3
              | result == TxInputsNotStandard && hasWitness tx =
                  m2
                    { recentRejects = rollingInsert (hashBytes txid) m2.recentRejects,
                      txrequest = TxRequest.forgetTxHash txid m2.txrequest
                    }
              | otherwise = m2
         in (RejectedTxTodo firstTime [] package, m3)
    orphan =
      let parents0 = uniqueParentsOf tx
          rejectedParents = go Nothing parents0
          go _ [] = False
          go reconsiderable (p : ps)
            | rollingContains (hashBytes p) m0.recentRejects = True
            | rollingContains (hashBytes p) m0.recentRejectsReconsiderable && not (inMempool (Txid p)) =
                case reconsiderable of
                  Just () -> True
                  Nothing -> go (Just ()) ps
            | otherwise = go reconsiderable ps
       in if rejectedParents
            then
              let m1 =
                    m0
                      { recentRejects =
                          rollingInsert (hashBytes wtxid) (rollingInsert (hashBytes txid) m0.recentRejects)
                      }
               in (RejectedTxTodo firstTime [] Nothing, forgetBoth m1)
            else
              let parents = filter (\p -> not (alreadyHaveTx inMempool (Txid p) False m0)) parents0
                  addExtra = firstTime && not (Orphanage.haveTx wtxid m0.orphanage)
                  candidates =
                    [peer]
                      <> TxRequest.getCandidatePeers txid m0.txrequest
                      <> (if hasWitness tx then TxRequest.getCandidatePeers wtxid m0.txrequest else [])
                  addCandidate m c = case maybeAddOrphanResolutionCandidate parents wtxid c now m of
                    (True, m') -> m' {orphanage = snd (Orphanage.addTx tx c m'.orphanage)}
                    (False, m') -> m'
                  m1 = foldl addCandidate m0 candidates
               in (RejectedTxTodo addExtra parents Nothing, forgetBoth m1)

-- | @MempoolRejectedPackage@: the hash of a refused package goes to the
-- reconsiderable rejects.
mempoolRejectedPackage :: [Tx] -> TxDownloadManager -> TxDownloadManager
mempoolRejectedPackage txs m =
  m {recentRejectsReconsiderable = rollingInsert (fromShort (packageHash txs).get) m.recentRejectsReconsiderable}

-- | @ReceivedTx@: a transaction from a peer. Whether to give it to the
-- mempool, and a package of it with an orphan child to try instead when it
-- is a reconsiderable reject.
receivedTx ::
  (GenTxid -> Bool) ->
  NodeId ->
  Tx ->
  TxDownloadManager ->
  ((Bool, Maybe PackageToValidate), TxDownloadManager)
receivedTx inMempool peer tx m0
  | alreadyHaveTx inMempool (Wtxid wtxid) False m = ((False, Nothing), m)
  | rollingContains (hashBytes wtxid) m.recentRejectsReconsiderable = ((False, find1P1CPackage tx peer m), m)
  | otherwise = ((True, Nothing), m)
  where
    txid = txHash tx
    wtxid = txWitnessHash tx
    tr1 = TxRequest.receivedResponse peer txid m0.txrequest
    tr2 = if hasWitness tx then TxRequest.receivedResponse peer wtxid tr1 else tr1
    m = m0 {txrequest = tr2}

-- | @HaveMoreWork@: whether the peer has orphans to try again.
haveMoreWork :: NodeId -> TxDownloadManager -> Bool
haveMoreWork peer m = Orphanage.haveTxToReconsider peer m.orphanage

-- | @GetTxToReconsider@
getTxToReconsider :: NodeId -> TxDownloadManager -> (Maybe Tx, TxDownloadManager)
getTxToReconsider peer m = let (t, o) = Orphanage.getTxToReconsider peer m.orphanage in (t, m {orphanage = o})
