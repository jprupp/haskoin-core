{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Mempool.Accept
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- How Bitcoin Cash Node 29.2.0 takes a transaction into its mempool
-- (@AcceptToMemoryPoolWorker@ of @src\/validation.cpp@), and what it does to
-- the mempool on a reorganisation (@DisconnectedBlockTransactions@ of
-- @src\/txmempool.cpp@), with the mempool of
-- "Haskoin.Validation.BitcoinCashNode.Mempool.Pool".
--
-- 'acceptToMemoryPool' runs the checks of the node in its order, so that a
-- refusal is the node's first refusal, with its reject reason, its code
-- (@REJECT_*@) and the score it holds against the peer:
--
-- 1. the transaction alone ('checkRegularTransaction'), then standardness
--    ('isStandardTx') and its lock time and size at the next block
--    ('contextualCheckTransaction', a refusal of policy here, code 0x40,
--    because it may pass later);
-- 2. @txn-already-in-mempool@;
-- 3. the inputs against the mempool: an input that a transaction of the
--    mempool spends is a double spend, refused (@txn-mempool-conflict@);
--    the node has no replacement by fee. If the transaction of the mempool
--    has no double-spend proof yet, the node makes one from the two spends
--    ("Haskoin.Validation.BitcoinCashNode.Mempool.DoubleSpendProof"),
--    checks it, and attaches it to the transaction of the mempool, before
--    refusing the new one. The refusal carries its id;
-- 4. every input is a coin of the chain or an output of the mempool; if
--    not, @txn-already-known@ when the chain has an output of the
--    transaction, or else the transaction is an orphan
--    ('TxMissingInputs', no reject at all);
-- 5. the relative lock times at the next block, the coins at the next
--    height, the forms of the coins, the minimum relay fee on the size,
--    the high fee limit of the RPC, the tokens, and the scripts;
-- 6. the fee against the minimum of a full mempool on the virtual size
--    (@mempool min fee not met@);
-- 7. then the transaction goes in, and the pool is trimmed to its size
--    limit after expiring old entries: if that evicts the transaction
--    itself, @mempool full@;
-- 8. orphan double-spend proofs of the coins it spends are validated, and
--    the first good one is claimed for it.
--
-- Each step is the function of "Haskoin.Validation.BitcoinCashNode.Transaction"
-- or "Haskoin.Validation.BitcoinCashNode.Policy" that ports it; this module
-- adds the steps that need the mempool. The second run of the scripts with
-- the flags of the next block, which the node does for its script cache, is
-- left out, as it is in 'Haskoin.Validation.BitcoinCashNode.Policy.acceptToMemoryPool'.
--
-- = Reorganisations
--
-- The node keeps no ancestor state to repair, so it does the simplest
-- thing: when a block is disconnected, it takes every transaction out of
-- the mempool ('importMempool'), puts the transactions of the disconnected
-- blocks after them in a topological order ('addForBlock'), drops those
-- that the new blocks hold ('removeForBlockQueue'), and then takes all of
-- them in again ('updateMempoolForReorg'), each through
-- 'acceptToMemoryPool' with the limits of fee and size off and with the
-- time and the fee delta it had. Whatever fails is gone: nothing else is
-- re-validated or kept.
--
-- = Trusted transactions #trusted#
--
-- A program that follows a node of its own, such as a store that reads the
-- node's mempool through its RPC or its ZMQ notices, gets transactions
-- that the node has judged already. Running their scripts again costs
-- most of the time of acceptance and decides nothing. With the field
-- @trusted@ of t'AcceptOptions' set, the rules take the node's word for
-- what it decides alone, and keep what this pool needs to stay a pool.
--
-- Skipped, because the node has made the check and only its answer
-- matters:
--
-- * the scripts ('checkInputs'), so that the signature checks of the
--   transaction are not counted: its entry holds 0, and its virtual size
--   is its size. The limit of signature checks of a block template then
--   counts it for nothing;
-- * the standard rules, as with @requireStandard@ off ('isStandardTx',
--   'areInputsStandard');
-- * the minimum relay fee and the fee of a full mempool, as with
--   @bypassLimits@;
-- * the rules of tokens ('checkTxTokens');
-- * the double-spend proof that a conflict would make from its spend: it
--   would run the scripts of the transaction, and a node that relays makes
--   its own.
--
-- Kept, because the pool needs them to stay consistent with the chain and
-- with itself, or because they read this pool rather than the node's:
--
-- * the checks of the transaction alone ('checkRegularTransaction': no
--   input twice, amounts in range) and of its lock time and size at the
--   next block ('contextualCheckTransaction');
-- * that it is not in the pool, that no transaction of the pool spends
--   what it spends (the node has no replacement), and that every coin it
--   spends is a coin of the chain or of the pool;
-- * the relative lock times, which give the lock points that a
--   reorganisation reads, and the coins and the fee they give
--   ('checkTxInputs');
-- * the high fee limit of the caller, the claim of orphan proofs (which
--   come from peers), and the trimming of a full pool, which may still
--   evict the transaction.
--
-- The node has no such path: every transaction that enters its mempool
-- runs its scripts, even those of disconnected blocks, which skip only the
-- limits of fee and size. Do not use it for anything a peer or a client
-- sent: an invalid transaction would enter the pool and be offered to
-- miners and clients.
--
-- = Explicit inputs
--
-- The clock, the coins of the chain, the context of the next block, the
-- settings of the node and the tweak of a new filter of rejected proofs
-- are arguments (the type @AcceptEnv@); the result is a new pool, with what left
-- it and what the node signals ('AcceptEvent').
module Haskoin.Validation.BitcoinCashNode.Mempool.Accept
  ( -- * Settings
    AcceptEnv (..),
    AcceptOptions (..),
    defaultAcceptOptions,
    defaultMaxMempool,

    -- * Acceptance
    acceptToMemoryPool,
    AcceptResult (..),
    Accepted (..),
    Rejection (..),
    AcceptEvent (..),
    rejectionCodeNumber,

    -- * Reorganisations
    DisconnectedTxs,
    emptyDisconnected,
    disconnectedTxs,
    disconnectedUsage,
    addForBlock,
    addNoLimit,
    removeForBlockQueue,
    importMempool,
    updateMempoolForReorg,
    defaultMaxDisconnectedUsage,
  )
where

import Control.Monad (unless, when)
import Data.HashMap.Strict qualified as HM
import Data.Int (Int64)
import Data.Maybe (fromMaybe, isJust)
import Data.Set qualified as Set
import Data.Word (Word32, Word64)
import Haskoin.Network.Data (Network)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash, TxIn (..))
import Haskoin.Validation.BitcoinCashNode.Interpreter (ScriptMetrics (..))
import Haskoin.Validation.BitcoinCashNode.Mempool.DoubleSpendProof
  ( DoubleSpendProof (..),
    DspId,
    Validity (..),
    createProof,
  )
import Haskoin.Validation.BitcoinCashNode.Mempool.Pool
import Haskoin.Validation.BitcoinCashNode.Mempool.ProofStorage (NodeId)
import Haskoin.Validation.BitcoinCashNode.Mempool.ProofStorage qualified as PS
import Haskoin.Validation.BitcoinCashNode.Mempool.Usage (mallocUsage, txUsage)
import Haskoin.Validation.BitcoinCashNode.Policy
  ( Policy (..),
    areInputsStandard,
    checkInputs,
    isStandardTx,
    mempoolScriptFlags,
  )
import Haskoin.Validation.BitcoinCashNode.Transaction
  ( RejectCode (..),
    TxError (..),
    calculateSequenceLocks,
    checkRegularTransaction,
    checkTxInputs,
    checkTxTokens,
    contextualCheckTransaction,
    dosScore,
    firstTokenHeight,
    isCoinbase,
    rejectCode,
    scriptInputs,
    txId,
    txSize,
  )
import Haskoin.Validation.Common (ChainContext (..), Utxo (..), UtxoView)

-- | What 'acceptToMemoryPool' needs from the rest of the node.
data AcceptEnv = AcceptEnv
  { policy :: !Policy,
    network :: !Network,
    -- | the context of the next block: one above the tip, the median time
    -- past of the tip
    context :: !ChainContext,
    -- | the coins of the chain at the tip (@pcoinsTip@)
    coins :: UtxoView,
    -- | @-maxmempool@, in bytes
    maxMempool :: !Int,
    -- | @-mempoolexpiry@, in seconds
    expiry :: !Int64,
    -- | the time, in seconds
    now :: !Int64,
    -- | @-doublespendproof@: make, claim and check double-spend proofs
    doubleSpendProofs :: !Bool
  }

-- | The arguments of a call (@AcceptToMemoryPoolWithTime@).
data AcceptOptions = AcceptOptions
  { -- | no minimum fee and no size limit: the transactions of disconnected
    -- blocks
    bypassLimits :: !Bool,
    -- | the highest fee the caller allows (@nAbsurdFee@), 0 for no limit.
    -- The RPCs pass 0.1 BCH (@-maxtxfee@) unless @allowhighfees@; the node
    -- itself passes 0.
    absurdFee :: !Word64,
    -- | check without adding (@testmempoolaccept@): no proof is made or
    -- claimed
    testAccept :: !Bool,
    -- | the time of entry, in seconds
    acceptTime :: !Int64,
    -- | the transaction comes from a source that has validated it already,
    -- such as the node that a store follows: no scripts, no standard
    -- rules, no fee rules (see
    -- "Haskoin.Validation.BitcoinCashNode.Mempool.Accept#trusted"). 'False'
    -- for a peer, a client, and anything else that the pool must judge.
    trusted :: !Bool
  }
  deriving (Eq, Show)

-- | The options of a transaction from a peer, at this time.
defaultAcceptOptions :: Int64 -> AcceptOptions
defaultAcceptOptions t =
  AcceptOptions {bypassLimits = False, absurdFee = 0, testAccept = False, acceptTime = t, trusted = False}

-- | @-maxmempool@ by default: 10 MB per MB of the default block size of
-- 32 MB, in bytes.
defaultMaxMempool :: Int
defaultMaxMempool = 320 * 1000000

-- | A transaction the mempool took, or would take (@MempoolAcceptExtraInfo@).
data Accepted = Accepted
  { -- | its entry id, unless only tested
    entryId :: !(Maybe Word64),
    baseFee :: !Int64,
    modifiedFee :: !Int64,
    size :: !Int,
    virtualSize :: !Int,
    sigChecks :: !Int
  }
  deriving (Eq, Show)

-- | A refusal, as the node sets it in its @CValidationState@.
data Rejection = Rejection
  { reason :: !TxError,
    -- | the code; 'RejectNone' for an orphan
    code :: !RejectCode,
    -- | the score against the peer that sent it
    dos :: !Int,
    -- | the double-spend proof made for the transaction of the mempool it
    -- conflicts with (@state.GetDspId()@)
    dspId :: !(Maybe DspId)
  }
  deriving (Eq, Show)

-- | What the node signals while taking a transaction.
data AcceptEvent
  = -- | @TransactionDoubleSpent@: a proof was attached to this transaction
    -- of the mempool, made here or claimed from the orphans; the node
    -- announces it to its peers
    ProofAttached !DspId !Tx
  | -- | @BadDSProofsDetectedFromNodeIds@: orphan proofs from these peers
    -- failed to validate; each costs the peer 10 points
    BadProofPeers ![NodeId]
  deriving (Eq, Show)

-- | The outcome of 'acceptToMemoryPool': the verdict, the pool after it,
-- the entries that left the pool (trimming, expiry), and the signals.
data AcceptResult = AcceptResult
  { outcome :: !(Either Rejection Accepted),
    pool :: !Pool,
    removed :: !Removed,
    events :: ![AcceptEvent]
  }

-- | The number of the code, as @testmempoolaccept@ writes it before the
-- reason.
rejectionCodeNumber :: RejectCode -> Int
rejectionCodeNumber = \c -> case c of
  RejectInvalid -> 0x10
  RejectDuplicate -> 0x12
  RejectNonstandard -> 0x40
  RejectInsufficientFee -> 0x42
  RejectHighFee -> 0x100
  RejectNone -> 0

-- | A refusal with the code and score of the function that ports it.
plain :: TxError -> Rejection
plain e = Rejection {reason = e, code = rejectCode e, dos = dosScore e, dspId = Nothing}

-- | A refusal of policy: code 0x40, no score (@state.DoS(0, ...,
-- REJECT_NONSTANDARD, ...)@).
nonstandard :: TxError -> Rejection
nonstandard e = Rejection {reason = e, code = RejectNonstandard, dos = 0, dspId = Nothing}

-- | Stop with a refusal and the pool as it is.
data Stop = Stop !Rejection !Pool ![AcceptEvent]

-- | @AcceptToMemoryPoolWorker@: check a transaction against the mempool
-- and the coins of the chain, and add it unless only testing. See the
-- module header for the order of the checks.
acceptToMemoryPool :: AcceptEnv -> AcceptOptions -> Tx -> Pool -> AcceptResult
acceptToMemoryPool env opts tx pool0 = case run of
  Left (Stop r p ev) -> AcceptResult {outcome = Left r, pool = p, removed = [], events = ev}
  Right res -> res
  where
    txid = txId tx
    ctx = env.context
    height = ctx.height
    flags = mempoolScriptFlags env.policy
    proofsOn = env.doubleSpendProofs && not opts.testAccept
    -- the standard rules and the fee rules, which a trusted transaction
    -- has passed already
    standard = env.policy.requireStandard && not opts.trusted
    feeRules = not opts.bypassLimits && not opts.trusted
    stop0 r = Left (Stop r pool0 [])
    run = do
      either (stop0 . plain) Right (checkRegularTransaction tx)
      when standard $
        either (stop0 . nonstandard) Right (isStandardTx env.policy tx)
      either (stop0 . nonstandard) Right (contextualCheckTransaction ctx tx)
      when (member txid pool0) $ stop0 (plain TxAlreadyInMempool)
      rescued <- conflicts [] tx.inputs
      checkCoins rescued
    -- step 3: the inputs against the mempool, collecting the orphan proofs
    -- of each input before looking for its conflict
    conflicts :: [(DspId, NodeId)] -> [TxIn] -> Either Stop [(DspId, NodeId)]
    conflicts acc [] = Right acc
    conflicts acc (i : rest) = do
      let acc' = if proofsOn then acc <> PS.findOrphans i.outpoint (proofStorage pool0) else acc
      case spender i.outpoint pool0 of
        Nothing -> conflicts acc' rest
        Just other -> do
          let (made, pool1, events)
                | proofsOn && not opts.trusted = makeProof i.outpoint other
                | otherwise = (Nothing, pool0, [])
          Left (Stop (Rejection TxMempoolConflict RejectDuplicate 0 made) pool1 events)
    -- the proof of a double spend, made from the transaction of the
    -- mempool and this one; any failure leaves the pool as it was
    makeProof op other = fromMaybe (Nothing, pool0, []) $ do
      entry <- lookupEntry other pool0
      when (isJust entry.dspId) Nothing
      coin <- poolView height env.coins pool0 op
      proof <- either (const Nothing) Just (createProof flags entry.tx tx op coin.output)
      unless (validateInPool flags height env.coins (Just entry.tx) proof pool0 == Valid) Nothing
      case addDoubleSpendProof proof (Just other) pool0 of
        (Just spent, pool1) -> Just (Just proof.dspId, pool1, [ProofAttached proof.dspId spent])
        (Nothing, _) -> Nothing
    -- steps 4 to 8
    checkCoins rescued = do
      let view = poolView height env.coins pool0
          stop r = Left (Stop r pool0 [])
      coins <- mapM (lookupCoin view) tx.inputs
      lockPoints <- case calculateSequenceLocks ctx tx (map (.height) coins) of
        Left e -> stop (plain e)
        Right (h, t)
          | h >= fromIntegral height || t >= fromIntegral ctx.medianTimePast ->
              stop (nonstandard TxNotBip68Final)
          | otherwise ->
              Right
                LockPoints
                  { height = h,
                    time = t,
                    maxInputHeight = case [c.height | c <- coins, c.height /= height] of
                      [] -> Nothing
                      x : xs -> Just (foldr max x xs)
                  }
      (_, fee) <- either (stop . plain) Right (checkTxInputs view height tx)
      when standard $
        either (stop . nonstandard) Right (areInputsStandard coins)
      let baseFee = fromIntegral fee :: Int64
          modFee = baseFee + applyDelta txid pool0
          spendsCoinbase = any (.coinbase) coins
          size = txSize tx
          minRelay = feeOfRate (fromIntegral env.policy.minRelayTxFee) size
      when (feeRules && modFee < minRelay) $
        stop (plain (TxMinRelayFeeNotMet fee (fromIntegral (max 0 minRelay))))
      when (opts.absurdFee /= 0 && fee > opts.absurdFee) $
        stop (plain (TxAbsurdlyHighFee fee opts.absurdFee))
      sigChecks <-
        if opts.trusted
          then Right 0
          else do
            either (stop . plain) Right (checkTxTokens (firstTokenHeight env.network) tx coins)
            metrics <- either (stop . plain) Right (checkInputs flags (scriptInputs tx coins))
            Right (sum (map (.sigChecks) metrics))
      let entry = newEntry env.policy.bytesPerSigCheck tx baseFee opts.acceptTime spendsCoinbase sigChecks lockPoints
          vsize = entry.virtualSize
          (minRate, pool1) = getMinFee env.now env.maxMempool pool0
          rejectFee = feeOfRate minRate vsize
          stop1 r = Left (Stop r pool1 [])
      when (feeRules && rejectFee > 0 && modFee < rejectFee) $
        stop1 (plain (TxMempoolMinFeeNotMet modFee rejectFee))
      when (any (\n -> isSpent (OutPoint txid n) pool1) [0 .. fromIntegral (length tx.outputs) - 1]) $
        stop1 (plain TxMempoolConflict)
      let accepted eid = Accepted {entryId = eid, baseFee, modifiedFee = modFee, size, virtualSize = vsize, sigChecks}
      if opts.testAccept
        then Right AcceptResult {outcome = Right (accepted Nothing), pool = pool1, removed = [], events = []}
        else do
          let (eid, pool2) = addUnchecked entry pool1
              (gone, pool3)
                | opts.bypassLimits = ([], pool2)
                | otherwise = limitSize env.now env.maxMempool env.expiry pool2
          unless (member txid pool3) $
            Left (Stop (plain TxMempoolFull) pool3 [])
          let (pool4, events) = claimOrphans rescued pool3
          Right AcceptResult {outcome = Right (accepted (Just eid)), pool = pool4, removed = gone, events}
    lookupCoin :: UtxoView -> TxIn -> Either Stop Utxo
    lookupCoin view i = case view i.outpoint of
      Just c -> Right c
      Nothing
        | any (\n -> isJust (env.coins (OutPoint txid n))) [0 .. fromIntegral (length tx.outputs) - 1] ->
            Left (Stop (plain TxAlreadyKnown) pool0 [])
        | otherwise -> Left (Stop (plain (TxMissingInputs i.outpoint)) pool0 [])
    -- step 8: the first orphan proof that validates is claimed; the ones
    -- before it that do not are dropped (their peers punished when
    -- invalid), and the ones after it are dropped
    claimOrphans rescued p0 = go rescued p0 []
      where
        go [] p bad = (p, badEvent bad)
        go ((i, peer) : rest) p bad =
          let store = proofStorage p
              validity = case PS.lookupProof i store of
                Nothing -> Invalid
                Just d -> validateInPool flags height env.coins Nothing d p
              drop' k q = setProofStorage (snd (PS.remove k (proofStorage q))) q
           in case validity of
                Valid -> case PS.lookupProof i store of
                  Just d -> case addDoubleSpendProof d Nothing p of
                    (Just spent, p') ->
                      let p'' = foldl (\q (k, _) -> drop' k q) p' rest
                       in (p'', badEvent bad <> [ProofAttached i spent])
                    (Nothing, _) -> go rest (drop' i p) bad
                  Nothing -> go rest (drop' i p) bad
                Invalid -> go rest (drop' i p) (bad <> [peer | peer > -1])
                _ -> go rest (drop' i p) bad
        badEvent [] = []
        badEvent b = [BadProofPeers b]

-- | The transactions of disconnected blocks and of the emptied mempool,
-- waiting to go back in (@DisconnectedBlockTransactions@), parents first,
-- with the time and fee delta of those that came from the mempool.
data DisconnectedTxs = DisconnectedTxs
  { -- | parents first: the reverse of the node's @insertion_order@ index
    queue :: ![Tx],
    ids :: !(Set.Set TxHash),
    info :: !(HM.HashMap TxHash (Int64, Int64)),
    usage :: !Int,
    maxUsage :: !Int
  }

-- | @DefaultMaxDynamicUsage@: the larger of 20 blocks of 32 MB and the
-- size limit of the mempool.
defaultMaxDisconnectedUsage :: Int -> Int
defaultMaxDisconnectedUsage maxMempoolBytes = max (20 * 32000000) maxMempoolBytes

-- | An empty queue with a limit of memory.
emptyDisconnected :: Int -> DisconnectedTxs
emptyDisconnected limit = DisconnectedTxs [] Set.empty HM.empty 0 limit

-- | The transactions of the queue, parents first.
disconnectedTxs :: DisconnectedTxs -> [Tx]
disconnectedTxs d = d.queue

-- | @DynamicMemoryUsage@ of the queue: the transactions and an estimate of
-- the overhead of its container and of the map of times.
disconnectedUsage :: DisconnectedTxs -> Int
disconnectedUsage d =
  mallocUsage (16 + 6 * 8) * length d.queue
    + infoUsage
    + d.usage
  where
    -- an @unordered_map@ of a hash and two numbers: the nodes, and the
    -- buckets, of which libstdc++ keeps at least as many as entries
    infoUsage
      | HM.null d.info = 0
      | otherwise = mallocUsage (8 + 32 + 16) * HM.size d.info + mallocUsage (8 * HM.size d.info)

-- | @addNoLimit@: add transactions and sort the queue again in a
-- topological order, those already queued first.
addNoLimit :: [Tx] -> DisconnectedTxs -> DisconnectedTxs
addNoLimit [] d = d
addNoLimit [t] d
  | isCoinbase t && not (Set.member (txId t) d.ids) =
      d {queue = d.queue <> [t], ids = Set.insert (txId t) d.ids, usage = d.usage + txUsage t}
addNoLimit vtx d = d {queue = sorted, ids = Set.fromList (map txId sorted), usage = sum (map txUsage sorted)}
  where
    sorted = topologicalOrder (d.queue <> [t | t <- vtx, not (Set.member (txId t) d.ids)])

-- | @addForBlock@: add the transactions of a disconnected block, then drop
-- the oldest queued while the queue uses more than its limit, with their
-- descendants in the mempool (reason 'RemovedReorg').
addForBlock :: Int64 -> [Tx] -> Pool -> DisconnectedTxs -> (DisconnectedTxs, Removed, Pool)
addForBlock now vtx pool0 d0 = go (addNoLimit vtx d0) [] pool0
  where
    go d removed pool
      | disconnectedUsage d <= d.maxUsage = (d, removed, pool)
      | otherwise = case reverse d.queue of
          [] -> (d, removed, pool)
          oldest : _ ->
            let (r, pool') = removeRecursive now RemovedReorg oldest pool
                d' = removeEntry oldest d
             in go d' (removed <> r) pool'

-- | Drop one transaction from the queue (@removeEntry@).
removeEntry :: Tx -> DisconnectedTxs -> DisconnectedTxs
removeEntry t d =
  d
    { queue = filter ((/= h) . txId) d.queue,
      ids = Set.delete h d.ids,
      info = HM.delete h d.info,
      usage = d.usage - txUsage t
    }
  where
    h = txId t

-- | @removeForBlock@ of the queue: drop the transactions that a connected
-- block holds.
removeForBlockQueue :: [Tx] -> DisconnectedTxs -> DisconnectedTxs
removeForBlockQueue vtx d = foldl (flip removeEntry) d [t | t <- vtx, Set.member (txId t) d.ids]

-- | @importMempool@: take every transaction out of the mempool, in the
-- order of the entry ids, keeping its time and fee delta, and put them in
-- front of the queue in a topological order; the pool is cleared with its
-- double-spend proofs made orphans (time stamped now) and kept. Then drop
-- the oldest while over the limit. The entries leave with
-- 'RemovedReorg'.
importMempool :: Int64 -> Word32 -> Pool -> DisconnectedTxs -> (DisconnectedTxs, Removed, Pool)
importMempool now tweak pool d0 = (trimmed, removed, cleared)
  where
    es = entriesInOrder pool
    removed = [(e, RemovedReorg) | e <- es]
    store = PS.orphanAll now (proofStorage pool)
    cleared = clearPool now tweak False (setProofStorage store pool)
    ordered = addNoLimit (map (.tx) es) (emptyDisconnected d0.maxUsage)
    fresh = [t | t <- ordered.queue, not (Set.member (txId t) d0.ids)]
    d1 =
      d0
        { queue = d0.queue <> fresh,
          ids = Set.union d0.ids (Set.fromList (map txId fresh)),
          info = HM.union d0.info (HM.fromList [(e.txid, (e.time, modifiedFee e - e.fee)) | e <- es]),
          usage = d0.usage + sum (map txUsage fresh)
        }
    trimmed = dropOldest d1
    dropOldest d
      | disconnectedUsage d <= d.maxUsage = d
      | otherwise = case reverse d.queue of
          [] -> d
          oldest : _ -> dropOldest (removeEntry oldest d)

-- | @updateMempoolForReorg@: take the queued transactions back into the
-- mempool, parents first, skipping coinbases, each with the time it had
-- in the mempool (or now) and its fee delta, without limits of fee or
-- size; failures are ignored, and a failed transaction loses its delta.
-- Then the pool is limited ('limitSize'). With 'False', nothing is taken
-- back, and only the limit runs.
updateMempoolForReorg :: AcceptEnv -> Bool -> DisconnectedTxs -> Pool -> (Removed, [AcceptEvent], Pool)
updateMempoolForReorg env add d pool0 = (removed <> gone, events, pool2)
  where
    (removed, events, pool1)
      | add = foldl step ([], [], pool0) d.queue
      | otherwise = ([], [], pool0)
    step (rs, evs, p) t
      | isCoinbase t = (rs, evs, p)
      | otherwise =
          let h = txId t
              (time, delta) = fromMaybe (env.now, 0) (HM.lookup h d.info)
              p' = if delta /= 0 then setDelta h delta p else p
              opts = (defaultAcceptOptions time) {bypassLimits = True}
              res = acceptToMemoryPool env opts t p'
              p'' = case res.outcome of
                Left _ | delta /= 0 -> clearPrioritisation h res.pool
                _ -> res.pool
           in (rs <> res.removed, evs <> res.events, p'')
    setDelta h delta p = prioritiseTransaction h (delta - applyDelta h p) p
    (gone, pool2) = limitSize env.now env.maxMempool env.expiry pool1
