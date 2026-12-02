{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Mempool.Relay
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The transaction download state of Bitcoin Cash Node 29.2.0, shared by
-- all peers (@PeerLogicValidation@ of @src\/net_processing.cpp@): the
-- filter of recently refused transactions (@m_recentRejects@), the orphans
-- ("Haskoin.Validation.BitcoinCashNode.Mempool.Orphanage"), the tracker of
-- announcements and requests
-- ("Haskoin.Validation.BitcoinCashNode.Mempool.TxRequest"), and what the
-- node does with the messages that carry transactions and double-spend
-- proofs. A pure state machine: the state, the mempool and the message go
-- in; the new state, the new mempool and the effects come out.
--
-- The functions port, in the node's order:
--
-- * 'alreadyHaveTx' and 'alreadyHaveProof': @AlreadyHave@.
-- * 'receiveTxInv' and 'addTxAnnouncement': an @inv@ of a transaction.
-- * 'receiveTx': a @tx@ message, with 'processOrphanTx'.
-- * 'receiveNotFound': a @notfound@ message.
-- * 'receiveProof': a @dsproof-beta@ message.
-- * 'txsToRequest' and 'proofsToRequest': the @getdata@ of @SendMessages@.
-- * 'blockConnected' and 'peerDisconnected'.
--
-- The per-peer protocol machine of "Haskoin.Network.Protocol.BitcoinCashNode"
-- asks its environment the questions these functions answer: @knownTx@ is
-- 'alreadyHaveTx', @recentlyRejected@ the filter of this state, @checkTx@
-- the verdict of 'receiveTx', @knownDsProof@ 'alreadyHaveProof', @dsProof@
-- the store of the mempool, and @checkDsProof@ the verdict of
-- 'receiveProof'. Its @NewDoubleSpendProof@ notification is the effect
-- 'AnnounceProof'.
module Haskoin.Validation.BitcoinCashNode.Mempool.Relay
  ( -- * State
    RelayState (..),
    emptyRelayState,
    RelayEnv (..),
    PeerInfo (..),
    Effect (..),
    TxVerdict (..),
    ProofVerdict (..),

    -- * Constants
    maxPeerTxRequestInFlight,
    maxPeerTxAnnouncements,
    nonPrefPeerTxDelay,
    overloadedPeerTxDelay,
    getDataTxInterval,
    maxNonStandardOrphanPerNode,

    -- * Messages
    alreadyHaveTx,
    alreadyHaveProof,
    receiveTxInv,
    addTxAnnouncement,
    receiveTx,
    processOrphanTx,
    receiveNotFound,
    receiveProof,
    txsToRequest,
    proofsToRequest,
    blockConnected,
    peerDisconnected,
  )
where

import Data.Bits (shiftR, xor)
import Data.ByteString (ByteString)
import Data.ByteString.Short qualified as SBS
import Data.Maybe (fromMaybe)
import Data.Word (Word32, Word64)
import Haskoin.Block.Common (BlockHash)
import Haskoin.Network.Bloom.Rolling (RollingBloom, rollingBloom, rollingContains, rollingInsert, rollingReset)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash (..), TxIn (..))
import Haskoin.Validation.BitcoinCashNode.Mempool.Accept
import Haskoin.Validation.BitcoinCashNode.Mempool.DoubleSpendProof
  ( DoubleSpendProof (..),
    DspId (..),
    Validity (..),
    decodeProof,
  )
import Haskoin.Validation.BitcoinCashNode.Mempool.Orphanage
import Haskoin.Validation.BitcoinCashNode.Mempool.Pool
import Haskoin.Validation.BitcoinCashNode.Mempool.ProofStorage (NodeId)
import Haskoin.Validation.BitcoinCashNode.Mempool.ProofStorage qualified as PS
import Haskoin.Validation.BitcoinCashNode.Mempool.TxRequest
import Haskoin.Validation.BitcoinCashNode.Policy (mempoolScriptFlags)
import Haskoin.Validation.BitcoinCashNode.Transaction (RejectCode (..), TxError (..), txId)
import Haskoin.Validation.Common (ChainContext (..))

-- | @MAX_PEER_TX_REQUEST_IN_FLIGHT@.
maxPeerTxRequestInFlight :: Int
maxPeerTxRequestInFlight = 100

-- | @MAX_PEER_TX_ANNOUNCEMENTS@: twice @MAX_INV_SZ@.
maxPeerTxAnnouncements :: Int
maxPeerTxAnnouncements = 2 * 50000

-- | @NONPREF_PEER_TX_DELAY@: two seconds, in microseconds.
nonPrefPeerTxDelay :: Micros
nonPrefPeerTxDelay = 2000000

-- | @OVERLOADED_PEER_TX_DELAY@: two seconds, in microseconds.
overloadedPeerTxDelay :: Micros
overloadedPeerTxDelay = 2000000

-- | @GETDATA_TX_INTERVAL@: one minute, in microseconds.
getDataTxInterval :: Micros
getDataTxInterval = 60000000

-- | @MAX_NON_STANDARD_ORPHAN_PER_NODE@.
maxNonStandardOrphanPerNode :: Int
maxNonStandardOrphanPerNode = 5

-- | The state shared by the peers.
data RelayState = RelayState
  { -- | @m_recentRejects@: 120,000 transactions, one false positive in a
    -- million
    recentRejects :: !RollingBloom,
    -- | the tip at the last reset of the filter
    -- (@m_hashRecentRejectsChainTip@)
    rejectsTip :: !(Maybe BlockHash),
    orphanage :: !Orphanage,
    requests :: !TxRequestTracker,
    -- | the generator of the random evictions of orphans (SplitMix64; the
    -- node uses its own generator)
    rng :: !Word64
  }

-- | A new state: the tweak of the filter, the salt of the tracker and the
-- seed of the generator.
emptyRelayState :: Word32 -> (Word64, Word64) -> Word64 -> RelayState
emptyRelayState tweak (k0, k1) seed =
  RelayState
    { recentRejects = rollingBloom 120000 0.000001 tweak,
      rejectsTip = Nothing,
      orphanage = emptyOrphanage,
      requests = emptyTracker k0 k1,
      rng = seed
    }

-- | What the functions need from the rest of the node.
data RelayEnv = RelayEnv
  { acceptEnv :: !AcceptEnv,
    -- | the hash of the tip
    tip :: !BlockHash,
    -- | the time, in microseconds
    nowMicros :: !Micros,
    -- | @pcoinsTip->HaveCoinInCache@, which the node uses as a quick check
    -- that a transaction is confirmed
    haveCoin :: OutPoint -> Bool,
    -- | @-maxorphantx@
    maxOrphanTx :: !Int,
    -- | the tweak of the filter of rejects when it resets (the node draws
    -- it at random)
    resetTweak :: !Word32
  }

-- | A peer, as these functions see it.
data PeerInfo = PeerInfo
  { peer :: !NodeId,
    -- | @fPreferredDownload@: outbound, or with @noban@
    preferred :: !Bool,
    -- | @PF_RELAY@
    relay :: !Bool,
    -- | @PF_FORCERELAY@
    forceRelay :: !Bool,
    -- | @PF_NOBAN@
    noBan :: !Bool
  }
  deriving (Eq, Show)

-- | The entry id of a transaction that the mempool took, not only tested.
-- The node asserts that it has one (@*Assert(info.entryId)@ in
-- @ProcessMessage@), and this raises an error where the node aborts: a
-- made-up id would announce the transaction under the wrong entry.
acceptedEntryId :: String -> Accepted -> Word64
acceptedEntryId caller acc =
  fromMaybe (error (caller <> ": the mempool took a transaction without an entry id")) acc.entryId

-- | What the node does besides changing its state.
data Effect
  = -- | announce the transaction to every peer, with its entry id
    -- (@RelayTransaction@)
    RelayTx !TxHash !Word64
  | -- | add to the misbehaviour score of a peer
    Misbehaving !NodeId !Int !String
  | -- | send a @reject@ to the peer for the transaction (BIP 61), when
    -- the node has it on
    SendReject !NodeId !Word32 !String !TxHash
  | -- | announce a double-spend proof of this transaction
    -- (@TransactionDoubleSpent@, the @NewDoubleSpendProof@ notification)
    AnnounceProof !DspId !Tx
  | -- | entries left the mempool
    Evicted !Removed

-- | The verdict on a transaction, for the protocol machine.
data TxVerdict
  = TxAccepted
  | -- | already in the mempool, the orphans, the rejects or the chain
    TxKnown
  | TxOrphaned
  | -- | refused, with the node's refusal
    TxRefused !Rejection
  deriving (Eq, Show)

-- | The verdict on a proof, for the protocol machine.
data ProofVerdict
  = ProofValid
  | ProofDuplicate
  | ProofOrphan
  | ProofInvalid !String
  deriving (Eq, Show)

-- | @AlreadyHave@ of a transaction: a new tip first resets the filter of
-- rejects; then the orphans, the filter, the mempool, and outputs 0 and 1
-- in the coins of the tip.
alreadyHaveTx :: RelayEnv -> TxHash -> Pool -> RelayState -> (Bool, RelayState)
alreadyHaveTx env h pool s0 = (have, s1)
  where
    s1
      | s0.rejectsTip /= Just env.tip =
          s0 {rejectsTip = Just env.tip, recentRejects = rollingReset env.resetTweak s0.recentRejects}
      | otherwise = s0
    have =
      haveTx h s1.orphanage
        || rejected h s1
        || member h pool
        || env.haveCoin (OutPoint h 0)
        || env.haveCoin (OutPoint h 1)

rejected :: TxHash -> RelayState -> Bool
rejected h s = rollingContains (SBS.fromShort h.get.get) s.recentRejects

reject :: TxHash -> RelayState -> RelayState
reject h s = s {recentRejects = rollingInsert (SBS.fromShort h.get.get) s.recentRejects}

-- | @AlreadyHave@ of a proof: stored, orphans included, or recently
-- rejected.
alreadyHaveProof :: DspId -> Pool -> Bool
alreadyHaveProof i pool = PS.exists i store || PS.isRecentlyRejectedProof i store
  where
    store = proofStorage pool

-- | An @inv@ of a transaction, outside of the initial download and from a
-- peer that may send them: a new announcement unless already had.
receiveTxInv :: RelayEnv -> PeerInfo -> TxHash -> Pool -> RelayState -> RelayState
receiveTxInv env p h pool s0
  | have = s1
  | otherwise = addTxAnnouncement env p h s1
  where
    (have, s1) = alreadyHaveTx env h pool s0

-- | @AddTxAnnouncement@: at most 100,000 announcements tracked for a peer
-- without @relay@; two seconds of delay for a peer that is not preferred,
-- two more for one with 100 requests in flight.
addTxAnnouncement :: RelayEnv -> PeerInfo -> TxHash -> RelayState -> RelayState
addTxAnnouncement env p h s
  | not p.relay && count p.peer s.requests >= maxPeerTxAnnouncements = s
  | otherwise = s {requests = receivedInv p.peer h p.preferred (env.nowMicros + delay) s.requests}
  where
    overloaded = not p.relay && countInFlight p.peer s.requests >= maxPeerTxRequestInFlight
    delay = (if p.preferred then 0 else nonPrefPeerTxDelay) + (if overloaded then overloadedPeerTxDelay else 0)

-- | A @tx@ message (@ProcessMessage@, @NetMsgType::TX@), from a peer that
-- may send transactions: the response completes; a new transaction goes to
-- the mempool; then, as in the node, an accepted one is relayed and its
-- orphans reconsidered, an orphan is kept unless a parent was rejected
-- (and its parents are asked for), and a refused one enters the filter of
-- rejects. A refusal with a code is sent back as a @reject@, and its score
-- charged.
receiveTx :: RelayEnv -> PeerInfo -> Tx -> Pool -> RelayState -> (TxVerdict, Pool, RelayState, [Effect])
receiveTx env p tx pool0 s0 =
  if known
    then (TxKnown, pool0, reject h s2 {requests = forgetTxId h s2.requests}, forced Nothing)
    else case res.outcome of
      Right acc ->
        let s3 = s2 {requests = forgetTxId h s2.requests, orphanage = addChildrenToWorkSet tx s2.orphanage}
            relayed = [RelayTx h (acceptedEntryId "receiveTx" acc)]
            evicted = [Evicted res.removed | not (null res.removed)]
            (pool', s4, more) = processOrphanTx env p.peer res.pool s3
         in (TxAccepted, pool', s4, evicted <> concatMap announce res.events <> relayed <> more)
      Left r | isMissingInputs r.reason -> orphan r
      Left r ->
        let s3 = reject h s2 {requests = forgetTxId h s2.requests}
         in (TxRefused r, res.pool, s3, concatMap announce res.events <> forced (Just r) <> refusal r)
  where
    h = txId tx
    s1 = s0 {requests = receivedResponse p.peer h s0.requests}
    (known, s2) = alreadyHaveTx env h pool0 s1
    res = acceptToMemoryPool env.acceptEnv (defaultAcceptOptions env.acceptEnv.now) tx pool0
    announce (ProofAttached i t) = [AnnounceProof i t]
    announce (BadProofPeers ps) = [Misbehaving q 10 "bad-dsproof" | q <- ps]
    orphan r
      | any (\i -> rejected i.outpoint.hash s2) tx.inputs =
          (TxRefused r, res.pool, reject h s2 {requests = forgetTxId h s2.requests}, [])
      | otherwise =
          let s3 = foldl askParent s2 tx.inputs
              (_, o1) = addTx env.acceptEnv.now tx p.peer s3.orphanage
              (_, g, o2) = limitOrphans splitMixBelow s3.rng env.acceptEnv.now env.maxOrphanTx o1
           in (TxOrphaned, res.pool, s3 {orphanage = o2, requests = forgetTxId h s3.requests, rng = g}, [])
    askParent :: RelayState -> TxIn -> RelayState
    askParent s i =
      let (have, s') = alreadyHaveTx env i.outpoint.hash pool0 s
       in if have then s' else addTxAnnouncement env p i.outpoint.hash s'
    -- a peer with @forcerelay@ has its transaction relayed when it is known
    -- or refused without a score
    forced :: Maybe Rejection -> [Effect]
    forced mr
      | p.forceRelay && maybe True (\r -> r.dos == 0) mr = [RelayTx h 0]
      | otherwise = []
    refusal :: Rejection -> [Effect]
    refusal r =
      [SendReject p.peer (codeByte r.code) (show r.reason) h | codeByte r.code > 0, codeByte r.code < 0x100]
        <> [Misbehaving p.peer r.dos (show r.reason) | r.dos > 0]

-- | Is the refusal that of an orphan?
isMissingInputs :: TxError -> Bool
isMissingInputs (TxMissingInputs _) = True
isMissingInputs _ = False

codeByte :: RejectCode -> Word32
codeByte = fromIntegral . rejectionCodeNumber

-- | @ProcessOrphanTx@: try the orphans of the work set of a peer, until one
-- is accepted or refused for a reason other than missing inputs. One that
-- is accepted is relayed, its own orphans join the work set, and it leaves
-- the orphanage; one refused is charged (when it has a score), enters the
-- filter of rejects and leaves the orphanage. Either ends the call. (The
-- node also counts refusals against @MAX_NON_STANDARD_ORPHAN_PER_NODE@,
-- but a refusal ends the call, so the count never passes one.)
processOrphanTx :: RelayEnv -> NodeId -> Pool -> RelayState -> (Pool, RelayState, [Effect])
processOrphanTx env peer = go []
  where
    go acc pool s = case getTxToReconsider peer s.orphanage of
      (Nothing, o) -> (pool, s {orphanage = o}, acc)
      (Just tx, o) ->
            let h = txId tx
                res = acceptToMemoryPool env.acceptEnv (defaultAcceptOptions env.acceptEnv.now) tx pool
                s' = s {orphanage = o}
             in case res.outcome of
                  Right a ->
                    let o2 = snd (eraseTx h (addChildrenToWorkSet tx s'.orphanage))
                     in ( res.pool,
                          s' {orphanage = o2},
                          acc
                            <> [Evicted res.removed | not (null res.removed)]
                            <> [RelayTx h (acceptedEntryId "processOrphanTx" a)]
                        )
                  Left r
                    | isMissingInputs r.reason -> go acc res.pool s'
                    | otherwise ->
                        let charge = [Misbehaving peer r.dos (show r.reason) | r.dos > 0]
                            s'' = reject h s' {orphanage = snd (eraseTx h s'.orphanage)}
                         in (res.pool, s'', acc <> charge)

-- | A @notfound@ (@NetMsgType::NOTFOUND@): the requests of the
-- transactions named complete, unless the message names more than 100,016
-- entries. Takes the transaction ids of the entries of type @MSG_TX@ and
-- the number of entries.
receiveNotFound :: PeerInfo -> Int -> [TxHash] -> RelayState -> RelayState
receiveNotFound p n hs s
  | n <= maxPeerTxAnnouncements + 16 = s {requests = foldl (flip (receivedResponse p.peer)) s.requests hs}
  | otherwise = s

-- | A @dsproof-beta@ message: ignored if the mempool already has a proof
-- for the transaction that spends its outpoint; otherwise validated
-- against the mempool: a valid one is attached and announced, a proof of a
-- missing coin or transaction kept as an orphan from this peer (or from no
-- one, for a peer with @noban@), and an invalid one, or one that does not
-- parse, marked rejected and charged 10 points.
receiveProof :: RelayEnv -> PeerInfo -> ByteString -> Pool -> (ProofVerdict, Pool, [Effect])
receiveProof env p payload pool = case decodeProof payload of
  Left e -> (ProofInvalid e, pool, punish)
  Right d
    | hasDoubleSpendProof d.outPoint pool -> (ProofDuplicate, pool, [])
    | otherwise -> case validateInPool flags height env.acceptEnv.coins Nothing d pool of
        Valid -> case addDoubleSpendProof d Nothing pool of
          (Just t, pool') -> (ProofValid, pool', [AnnounceProof d.dspId t])
          (Nothing, pool') -> (ProofValid, pool', [])
        Invalid ->
          let store = PS.markProofRejected d.dspId (proofStorage pool)
           in (ProofInvalid "Proof didn't validate", setProofStorage store pool, punish)
        _ ->
          let (_, store) = PS.addOrphan env.acceptEnv.now d bannable False (proofStorage pool)
           in (ProofOrphan, setProofStorage store pool, [])
  where
    flags = mempoolScriptFlags env.acceptEnv.policy
    height = env.acceptEnv.context.height
    bannable = if p.noBan then -1 else p.peer
    punish = [Misbehaving p.peer 10 "bad-dsproof" | not p.noBan]

-- | The transactions to ask this peer for now (the @getdata@ of
-- @SendMessages@): the tracker's requestable ones that the node does not
-- have, each marked requested for a minute; the others are forgotten.
-- Also returns the requests that expired.
txsToRequest :: RelayEnv -> PeerInfo -> Pool -> RelayState -> ([TxHash], [(NodeId, TxHash)], RelayState)
txsToRequest env p pool s0 = (reverse asked, expired, s2)
  where
    (ready, expired, tracker) = getRequestable p.peer env.nowMicros s0.requests
    (asked, s2) = foldl step ([], s0 {requests = tracker}) ready
    step (acc, s) h =
      let (have, s') = alreadyHaveTx env h pool s
       in if have
            then (acc, s' {requests = forgetTxId h s'.requests})
            else (h : acc, s' {requests = requestedTx p.peer h (env.nowMicros + getDataTxInterval) s'.requests})

-- | The proofs to ask for out of a batch of announced ones: those the node
-- does not have.
proofsToRequest :: [DspId] -> Pool -> [DspId]
proofsToRequest ids pool = [i | i <- ids, not (alreadyHaveProof i pool)]

-- | @BlockConnected@: orphans in the block or conflicting with it go, and
-- so do the announcements of its transactions.
blockConnected :: [Tx] -> RelayState -> RelayState
blockConnected vtx s =
  s
    { orphanage = eraseForBlock vtx s.orphanage,
      requests = foldl (flip forgetTxId) s.requests (map txId vtx)
    }

-- | @FinalizeNode@: the orphans and announcements of a peer go.
peerDisconnected :: NodeId -> RelayState -> RelayState
peerDisconnected peer s =
  s
    { orphanage = snd (eraseForPeer peer s.orphanage),
      requests = disconnectedPeer peer s.requests
    }

-- | A draw below a bound with SplitMix64.
splitMixBelow :: Int -> Word64 -> (Int, Word64)
splitMixBelow n s = (fromIntegral (z3 `mod` fromIntegral (max 1 n)), s')
  where
    s' = s + 0x9e3779b97f4a7c15
    z1 = (s' `xor` (s' `shiftR` 30)) * 0xbf58476d1ce4e5b9
    z2 = (z1 `xor` (z1 `shiftR` 27)) * 0x94d049bb133111eb
    z3 = z2 `xor` (z2 `shiftR` 31)
