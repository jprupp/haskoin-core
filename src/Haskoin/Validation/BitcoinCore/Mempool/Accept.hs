{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.Accept
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Whether a mempool takes a transaction or a package, and what it becomes:
-- @MemPoolAccept@ of @validation.cpp@ in Bitcoin Core 32.1, as a pure
-- function from a pool to a verdict and the pool after it.
--
-- = The entries
--
-- * 'acceptToMemoryPool': one transaction, as @sendrawtransaction@, a
--   transaction from a peer, or with the test flag set as
--   @testmempoolaccept@ with one transaction. Full replacement by fee: a
--   transaction may replace what it conflicts with, whatever their
--   sequences.
-- * 'processNewPackage': a package, as @submitpackage@ (a child and its
--   parents, judged one by one first and then together for their fee rate)
--   or, with the test flag, as @testmempoolaccept@ with several
--   transactions (no replacement, no package fee rate).
--
-- Each gives the result of each transaction as t'MempoolAcceptResult'
-- (@MempoolAcceptResult@), with the reject string and class of the node
-- ('Haskoin.Validation.BitcoinCore.Transaction.rejectReason',
-- 'Haskoin.Validation.BitcoinCore.Transaction.txResult'), and for a package
-- the error of the package as a whole ("Haskoin.Validation.BitcoinCore.Mempool.Packages").
--
-- = The order of the checks
--
-- The checks run in the order of the node, so that the first refusal is
-- the one it gives: @PreChecks@ (the rules that need no script, the
-- conflicts with the pool and the fee), the rules of replacement, the
-- limits of clusters, the spends of ephemeral dust, then the scripts with
-- the flags of relay and those of a block. A package runs the checks of
-- every transaction that need no script before any script.
--
-- = What the caller gives
--
-- The pool is any 'MempoolEngine'. The rest is an t'AcceptContext': where
-- the chain stands for the next block, the coins of the chain (the coin
-- set at the tip, @CoinsTip@), the blocks of the chain by height (for the
-- lock points of relative lock times) and the time. The coins of the pool
-- are read from the pool, as the node reads them (@CCoinsViewMemPool@):
-- every output of a transaction of the pool, spent or not, with the height
-- of the next block. That a coin is spent by the pool is found by
-- 'spenderOf', which makes a conflict, not a missing input.
--
-- The node answers @txn-already-known@ for a transaction whose input is
-- missing when one of its outputs is in its cache of coins, which is a
-- detail of its memory. This function answers it when one of its outputs
-- is in the coin set that the caller gives.
module Haskoin.Validation.BitcoinCore.Mempool.Accept
  ( -- * Settings
    MempoolOptions (..),
    defaultMempoolOptions,
    defaultIncrementalRelayFee,
    defaultMaxMempoolSize,
    defaultMempoolExpiry,

    -- * Context
    AcceptContext (..),

    -- * Results
    MempoolAcceptResult (..),
    PackageMempoolAcceptResult (..),
    resultError,

    -- * Entries
    acceptToMemoryPool,
    testMempoolAccept,
    processNewPackage,

    -- * Pieces
    calculateLockPoints,
    checkSequenceLocksAtTip,
    limitMempoolSize,
    mempoolView,
  )
where

import Control.Monad (foldM, unless, when)
import Data.Int (Int64)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe, isJust)
import Data.Set (Set)
import Data.Set qualified as Set
import Haskoin.Block.Common (BlockHash, BlockHeight)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash, TxIn (..), TxOut, hasWitness, txHash, txWitnessHash)
import Haskoin.Validation.BitcoinCore.Mempool.Ephemeral
  ( EphemeralError (..),
    checkEphemeralSpends,
    ephemeralMessage,
    preCheckEphemeralTx,
  )
import Haskoin.Validation.BitcoinCore.Mempool.Feerate
import Haskoin.Validation.BitcoinCore.Mempool.Interface
import Haskoin.Validation.BitcoinCore.Mempool.Packages
import Haskoin.Validation.BitcoinCore.Mempool.Rbf
import Haskoin.Validation.BitcoinCore.Mempool.Truc (packageTrucChecks, singleTrucChecks, trucMessage)
import Haskoin.Validation.BitcoinCore.Policy hiding (checkFeeRate, preChecks)
import Haskoin.Validation.BitcoinCore.Transaction
import Haskoin.Validation.Common (ChainContext (..), Utxo (..), UtxoView)

-- | The settings of a mempool that the rules read (@CTxMemPool::Options@
-- of @kernel\/mempool_options.h@), beside the relay rules of one
-- transaction.
data MempoolOptions = MempoolOptions
  { -- | the relay rules of one transaction
    policy :: !Policy,
    -- | @-incrementalrelayfee@: the fee rate a replacement pays on top of
    -- what it replaces
    incrementalRelayFee :: !FeeRate,
    -- | @-maxmempool@, in bytes
    maxSizeBytes :: !Int64,
    -- | @-mempoolexpiry@, in seconds
    expirySeconds :: !Int64
  }
  deriving (Eq, Show)

-- | @DEFAULT_INCREMENTAL_RELAY_FEE@: 100 satoshi for each thousand virtual
-- bytes.
defaultIncrementalRelayFee :: FeeRate
defaultIncrementalRelayFee = FeeRate 100

-- | @DEFAULT_MAX_MEMPOOL_SIZE_MB@, in bytes.
defaultMaxMempoolSize :: Int64
defaultMaxMempoolSize = 300 * 1000000

-- | @DEFAULT_MEMPOOL_EXPIRY_HOURS@, in seconds.
defaultMempoolExpiry :: Int64
defaultMempoolExpiry = 336 * 3600

-- | The defaults of Bitcoin Core 32.1.
defaultMempoolOptions :: MempoolOptions
defaultMempoolOptions =
  MempoolOptions
    { policy = defaultPolicy,
      incrementalRelayFee = defaultIncrementalRelayFee,
      maxSizeBytes = defaultMaxMempoolSize,
      expirySeconds = defaultMempoolExpiry
    }

-- | Where the chain stands, and the time.
data AcceptContext = AcceptContext
  { -- | the next block: one above the tip, with the median time past of the
    -- tip
    chain :: !ChainContext,
    -- | the coins of the chain at the tip
    coins :: !UtxoView,
    -- | the hash of the block of the chain at a height, up to the tip
    blockHashAt :: !(BlockHeight -> Maybe BlockHash),
    -- | the time, in seconds, at which the transactions enter
    now :: !Int64
  }

-- | @MempoolAcceptResult@ of @validation.h@: what became of one
-- transaction.
data MempoolAcceptResult
  = -- | it passed every check, and entered unless it was a test
    -- (@VALID@): the transactions it replaced, its virtual size, its fee,
    -- the fee rate it was judged at (its own, or that of its package), and
    -- the witness ids of the transactions of that rate
    Accepted
      { replaced :: ![Tx],
        vsize :: !Int64,
        baseFee :: !Int64,
        effectiveFeerate :: !Feerate,
        feerateWtxids :: ![TxHash]
      }
  | -- | it was refused (@INVALID@); for a refusal on its fee, the rate it
    -- was judged at and the witness ids of that rate
    Rejected
      { failure :: !TxError,
        feeFailure :: !(Maybe (Feerate, [TxHash]))
      }
  | -- | it was in the pool already (@MEMPOOL_ENTRY@): its virtual size and
    -- fee
    InMempool
      { vsize :: !Int64,
        baseFee :: !Int64
      }
  | -- | a transaction of the same id and another witness is in the pool,
    -- and was kept (@DIFFERENT_WITNESS@): its witness id
    DifferentWitness
      { otherWtxid :: !TxHash
      }
  deriving (Eq, Show)

-- | The refusal of a result, if it is one.
resultError :: MempoolAcceptResult -> Maybe TxError
resultError r = case r of
  Rejected {failure} -> Just failure
  _ -> Nothing

-- | @PackageMempoolAcceptResult@: the error of the package as a whole, if
-- any, and the result of each transaction by witness id. A transaction with
-- no result was not judged to the end.
data PackageMempoolAcceptResult = PackageMempoolAcceptResult
  { packageError :: !(Maybe PackageError),
    results :: !(Map TxHash MempoolAcceptResult)
  }
  deriving (Eq, Show)

-- | @ATMPArgs@: how a transaction is judged.
data Args = Args
  { acceptTime :: !Int64,
    bypassLimits :: !Bool,
    testAccept :: !Bool,
    allowReplacement :: !Bool,
    allowSiblingEviction :: !Bool,
    packageSubmission :: !Bool,
    packageFeerates :: !Bool,
    clientMaxFeerate :: !(Maybe Feerate)
  }

-- | @ATMPArgs::SingleAccept@
singleAccept :: Int64 -> Bool -> Bool -> Args
singleAccept time bypass test = Args time bypass test True True False False Nothing

-- | @ATMPArgs::PackageTestAccept@
packageTestAccept :: Int64 -> Args
packageTestAccept time = Args time False True False False False False Nothing

-- | @ATMPArgs::PackageChildWithParents@
packageChildWithParents :: Int64 -> Maybe Feerate -> Args
packageChildWithParents time = Args time False False True False True True

-- | @ATMPArgs::SingleInPackageAccept@
singleInPackageAccept :: Args -> Args
singleInPackageAccept a =
  a
    { bypassLimits = False,
      allowReplacement = True,
      allowSiblingEviction = True,
      packageSubmission = True,
      packageFeerates = False
    }

-- | @Workspace@: what the checks of one transaction found out.
data Workspace = Workspace
  { tx :: !Tx,
    txid :: !TxHash,
    wtxid :: !TxHash,
    -- | the entry it would be in the pool
    entry :: !PoolEntry,
    -- | the transactions of the pool it conflicts with, or may replace as
    -- a sibling
    conflicts :: !(Set TxHash),
    parents :: ![PoolEntry],
    siblingEviction :: !Bool,
    vsize :: !Int64,
    baseFee :: !Int64,
    modifiedFee :: !Int64,
    spent :: ![TxOut]
  }

-- | @SubPackageState@: what the transactions judged together share.
data SubState = SubState
  { totalModifiedFees :: !Int64,
    totalVSize :: !Int64,
    rbf :: !Bool,
    changes :: !ChangeSet,
    conflictingFees :: !Int64,
    conflictingSize :: !Int64,
    -- | the outputs of the transactions of the package judged before, which
    -- the next may spend (@PackageAddTransaction@)
    tempCoins :: !(Map OutPoint TxOut)
  }

emptySubState :: SubState
emptySubState = SubState 0 0 False emptyChangeSet 0 0 Map.empty

-- | A refusal by @PreChecks@, with the modified fee and virtual size when
-- they were known.
data PreCheckFailure = PreCheckFailure !TxError !(Maybe (Int64, Int64))

-- | The coins that a transaction under judgement sees
-- (@CCoinsViewMemPool@): the outputs of the transactions of the package
-- judged before it, then every output of the transactions of the pool,
-- then the coins of the chain. The coins of the pool and the package have
-- the height of the next block.
mempoolView :: (MempoolEngine p) => p -> BlockHeight -> Map OutPoint TxOut -> UtxoView -> UtxoView
mempoolView pool nextHeight temp chainCoins op = case Map.lookup op temp of
  Just o -> Just (Utxo o nextHeight False)
  Nothing -> case poolGet pool op.hash of
    Just t -> case drop (fromIntegral op.index) t.outputs of
      o : _ -> Just (Utxo o nextHeight False)
      [] -> Nothing
    Nothing -> chainCoins op

-- | @CalculateLockPointsAtTip@: the lock points of a transaction against
-- the next block, given the coin that each input spends. A coin of the
-- pool counts at the height of the next block. 'Nothing' if a median time
-- past that a lock needs is not known.
calculateLockPoints :: AcceptContext -> Tx -> [Utxo] -> Maybe LockPoints
calculateLockPoints ctx tx found = do
  let heights = map (.height) found
      next = ctx.chain.height
  SequenceLock {height, time} <- calculateSequenceLocks ctx.chain tx heights
  let maxInput = foldl' max 0 [h | h <- heights, h /= next]
  return
    LockPoints
      { height,
        time,
        maxInputHeight = maxInput,
        maxInputBlock = ctx.blockHashAt maxInput
      }

-- | @CheckSequenceLocksAtTip@: whether lock points have passed for the
-- next block.
checkSequenceLocksAtTip :: ChainContext -> LockPoints -> Bool
checkSequenceLocksAtTip next lp = evaluateSequenceLocks next (SequenceLock lp.height lp.time)

-- | @CheckFeeRate@ of @MemPoolAccept@: a fee for a size against the rate
-- of a full pool at this time, then the minimum relay fee. Gives the pool
-- with its rate decayed to the time, as the node keeps it.
checkFeeRate :: (MempoolEngine p) => MempoolOptions -> Int64 -> p -> Int64 -> Int64 -> (Either TxError (), p)
checkFeeRate opts now pool size fee = (check, pool')
  where
    (rate, pool') = minFeeRate now pool
    check = do
      let rejectFee = feeRateFee (FeeRate rate) size
      when (rejectFee > 0 && fee < rejectFee) $ Left (MempoolMinFeeNotMet fee rejectFee)
      let relayFee = feeRateFee opts.policy.minRelayTxFee size
      when (fee < relayFee) $ Left (MinRelayFeeNotMet fee relayFee)

-- | @MemPoolAccept::PreChecks@: the checks of one transaction that run no
-- script, in the order of the node. Gives the pool back, with the rate of
-- a full pool decayed if the check of the fee rate was reached.
preChecks ::
  (MempoolEngine p) =>
  MempoolOptions ->
  AcceptContext ->
  Args ->
  p ->
  SubState ->
  Tx ->
  (Either PreCheckFailure (Workspace, SubState), p)
preChecks opts ctx args pool sub tx = case beforeFee of
  Left f -> (Left f, pool)
  Right (ws0, sub1)
    | not args.bypassLimits && not args.packageFeerates ->
        let (feeCheck, pool') = checkFeeRate opts args.acceptTime pool ws0.vsize ws0.modifiedFee
         in case feeCheck of
              Left e -> (Left (PreCheckFailure e (Just (ws0.modifiedFee, ws0.vsize))), pool')
              Right () -> (afterFee ws0 sub1, pool')
    | otherwise -> (afterFee ws0 sub1, pool)
  where
    policy = opts.policy
    txid = txHash tx
    wtxid = txWitnessHash tx
    next = ctx.chain
    fail' :: TxError -> Either PreCheckFailure a
    fail' e = Left (PreCheckFailure e Nothing)
    -- every check before that of the fee rate
    beforeFee :: Either PreCheckFailure (Workspace, SubState)
    beforeFee = do
      either fail' Right (checkTransaction tx)
      when (isCoinBase tx) $ fail' LooseCoinbase
      when policy.requireStandard $ either fail' Right (isStandardTx policy tx)
      when (txStrippedSize tx < minStandardTxNonWitnessSize) $ fail' TxSizeSmall
      unless (isFinalTx next.height (fromIntegral next.medianTimePast) tx) $ fail' NonFinal
      when (isJust (entryByWtxid pool wtxid)) $ fail' TxnAlreadyInMempool
      when (entryExists pool txid) $ fail' TxnSameNonwitnessDataInMempool
      conflicts0 <- foldM conflict Set.empty tx.inputs
      let view = mempoolView pool next.height sub.tempCoins ctx.coins
      found <- case mapM (\i -> view i.outpoint) tx.inputs of
        Just cs -> Right cs
        Nothing
          | any (\n -> isJust (ctx.coins (OutPoint txid n))) [0 .. fromIntegral (length tx.outputs) - 1] ->
              fail' TxnAlreadyKnown
          | otherwise -> fail' InputsMissingOrSpent
      lockPoints <- case calculateLockPoints ctx tx found of
        Just lp | checkSequenceLocksAtTip next lp -> Right lp
        _ -> fail' NonBip68Final
      checked <- either fail' Right (checkTxInputs view next.height tx)
      let spent = map (.output) checked.coins
      when policy.requireStandard $ either fail' Right (validateInputsStandardness tx spent)
      when (hasWitness tx && policy.requireStandard && not (isWitnessStandard tx spent)) $ fail' WitnessNonStandard
      let sigOpCost = fromIntegral (transactionSigOpCost tx spent) :: Int64
          baseFee = fromIntegral checked.fee :: Int64
          modifiedFee = baseFee + feeDelta pool txid
          weight = fromIntegral (transactionWeight tx)
          vsize = virtualTransactionSize weight sigOpCost policy.bytesPerSigOp
          entry =
            PoolEntry
              { tx,
                txid,
                wtxid,
                fee = baseFee,
                modifiedFee,
                vsize,
                adjustedWeight = sigOpsAdjustedWeight weight sigOpCost policy.bytesPerSigOp,
                time = args.acceptTime,
                entryHeight = next.height - 1,
                sequence = if args.bypassLimits then 0 else currentSequence pool,
                spendsCoinbase = any (.coinbase) checked.coins,
                sigOpCost,
                lockPoints
              }
          failFee e = Left (PreCheckFailure e (Just (modifiedFee, vsize)))
          ws =
            Workspace
              { tx,
                txid,
                wtxid,
                entry,
                conflicts = conflicts0,
                parents = parentsInPool pool tx,
                siblingEviction = False,
                vsize,
                baseFee,
                modifiedFee,
                spent
              }
      when policy.requireStandard $
        either failFee Right (preCheckEphemeralTx policy.dustRelayFee tx baseFee modifiedFee)
      when (sigOpCost > fromIntegral maxStandardTxSigOpsCost) $ failFee (TooManySigOps (fromIntegral sigOpCost))
      return (ws, sub {changes = sub.changes {additions = sub.changes.additions <> [entry]}})
    -- the TRUC rules, after the fee rate
    afterFee :: Workspace -> SubState -> Either PreCheckFailure (Workspace, SubState)
    afterFee ws0 sub1 = do
      ws <-
        if args.bypassLimits
          then Right ws0
          else case singleTrucChecks pool tx ws0.parents ws0.conflicts ws0.vsize of
            Nothing -> Right ws0
            Just (_, Just sibling)
              | args.allowSiblingEviction ->
                  Right ws0 {conflicts = Set.insert (txHash sibling) ws0.conflicts, siblingEviction = True}
            Just (err, _) ->
              Left (PreCheckFailure (MempoolTrucViolation (trucMessage err)) (Just (ws0.modifiedFee, ws0.vsize)))
      return (ws, sub1 {rbf = sub1.rbf || not (Set.null ws.conflicts)})
    conflict :: Set TxHash -> TxIn -> Either PreCheckFailure (Set TxHash)
    conflict acc i = case spenderOf pool i.outpoint of
      Nothing -> Right acc
      Just c
        | not args.allowReplacement -> fail' Bip125ReplacementDisallowed
        | otherwise -> Right (Set.insert c acc)

-- | @MemPoolAccept::ReplacementChecks@: the rules of replacement for one
-- transaction.
replacementChecks ::
  (MempoolEngine p) =>
  MempoolOptions ->
  p ->
  SubState ->
  Workspace ->
  Either TxError SubState
replacementChecks opts pool sub ws = do
  allConflicts <- either (Left . TooManyPotentialReplacements ws.siblingEviction) Right $
    getEntriesForConflicts pool ws.txid ws.conflicts
  let entries = [e | h <- Set.toList allConflicts, Just e <- [entryByTxid pool h]]
      fees = sub.conflictingFees + sum (map (.modifiedFee) entries)
      size = sub.conflictingSize + sum (map (.vsize) entries)
  either (Left . InsufficientFee ws.siblingEviction) Right $
    paysForRbf fees ws.modifiedFee ws.vsize opts.incrementalRelayFee ws.txid
  let changes = sub.changes {removals = Set.union sub.changes.removals allConflicts}
      sub' = sub {conflictingFees = fees, conflictingSize = size, changes}
  unless (withinClusterLimits pool changes) $ Left TooLargeCluster
  either (Left . ReplacementFailed) Right (improvesFeerateDiagram pool changes)
  return sub'

-- | The scripts of a transaction with the flags of relay
-- (@PolicyScriptChecks@).
policyScripts :: Workspace -> Either TxError ()
policyScripts ws = policyScriptChecks PendingScripts {tx = ws.tx, spent = ws.spent}

-- | The scripts again with the flags of a block (@ConsensusScriptChecks@).
consensusScripts :: Workspace -> Either TxError ()
consensusScripts ws = consensusScriptChecks PendingScripts {tx = ws.tx, spent = ws.spent}

-- | @FinalizeSubpackage@: apply the change, and give the transactions it
-- replaced, in the order of their ids.
finalize :: (MempoolEngine p) => p -> SubState -> ([Tx], p)
finalize pool sub =
  let replaced = [e.tx | h <- Set.toAscList sub.changes.removals, Just e <- [entryByTxid pool h]]
   in (replaced, applyChangeSet sub.changes pool)

-- | @LimitMempoolSize@: expire what is older than the expiry, then trim the
-- pool to its size.
limitMempoolSize :: (MempoolEngine p) => MempoolOptions -> Int64 -> p -> p
limitMempoolSize opts now pool =
  let (expired, _) = expire (now - opts.expirySeconds) pool
   in fst (trimToSize opts.maxSizeBytes expired)

-- | @AcceptSingleTransactionInternal@.
acceptSingle ::
  forall p.
  (MempoolEngine p) =>
  MempoolOptions ->
  AcceptContext ->
  Args ->
  p ->
  Tx ->
  (MempoolAcceptResult, p)
acceptSingle opts ctx args pool0 tx = case pre of
  Left (PreCheckFailure e fees) -> (reject e fees, pool)
  Right (ws, sub0) -> either (\r -> (r, pool)) id (rest ws sub0)
  where
    (pre, pool) = preChecks opts ctx args pool0 emptySubState tx
    wtxid = txWitnessHash tx
    reject :: TxError -> Maybe (Int64, Int64) -> MempoolAcceptResult
    reject e fees = case fees of
      Just (fee, size)
        | txResult e == TxReconsiderable -> Rejected e (Just (feerate fee size, [wtxid]))
      _ -> Rejected e Nothing
    plain :: TxError -> Either MempoolAcceptResult a
    plain e = Left (Rejected e Nothing)
    rest :: Workspace -> SubState -> Either MempoolAcceptResult (MempoolAcceptResult, p)
    rest ws sub0 = do
      sub1 <-
        if sub0.rbf
          then
            either (\e -> Left (reject e (Just (ws.modifiedFee, ws.vsize)))) Right $
              replacementChecks opts pool sub0 ws
          else Right sub0
      unless (withinClusterLimits pool sub1.changes) $ plain TooLargeCluster
      unless (Set.null ws.conflicts) $
        either (plain . SpendsConflictingTx) Right $
          entriesAndTxidsDisjoint (ancestorsInPool pool tx) ws.conflicts ws.txid
      let sub2 = sub1 {totalVSize = ws.vsize, totalModifiedFees = ws.modifiedFee}
          effective = feerate ws.modifiedFee ws.vsize
      case args.clientMaxFeerate of
        Just maxRate | effective > maxRate -> plain MaxFeerateExceeded
        _ -> Right ()
      when (not args.bypassLimits && opts.policy.requireStandard) $
        either (plain . EphemeralSpendsMissing . ephemeralMessage) Right $
          checkEphemeralSpends opts.policy.dustRelayFee pool [tx]
      either plain Right (policyScripts ws)
      either plain Right (consensusScripts ws)
      let accepted rs = Accepted rs ws.vsize ws.baseFee effective [wtxid]
      if args.testAccept
        then Right (accepted [], pool)
        else do
          let (replaced, pool1) = finalize pool sub2
          if not args.packageSubmission && not args.bypassLimits
            then do
              let pool2 = limitMempoolSize opts args.acceptTime pool1
              if entryExists pool2 ws.txid
                then Right (accepted replaced, bumpSequence pool2)
                else Right (Rejected MempoolFullReconsiderable (Just (effective, [wtxid])), pool2)
            else Right (accepted replaced, bumpSequence pool1)

-- | @MemPoolAccept::PackageRBFChecks@: the rules of replacement for a
-- package of a parent and a child.
packageRbfChecks ::
  (MempoolEngine p) =>
  MempoolOptions ->
  p ->
  [Tx] ->
  [Workspace] ->
  SubState ->
  Either PackageError SubState
packageRbfChecks opts pool txns workspaces sub = case workspaces of
  [parentWs, childWs] | isChildWithParents txns -> do
    when (any (not . null . (.parents)) workspaces) $ Left PackageRbfMempoolAncestors
    let direct = Set.unions (map (.conflicts) workspaces)
    allConflicts <- either (Left . PackageRbfTooManyReplacements) Right $
      getEntriesForConflicts pool childWs.txid direct
    let entries = [e | h <- Set.toList allConflicts, Just e <- [entryByTxid pool h]]
        fees = sub.conflictingFees + sum (map (.modifiedFee) entries)
        size = sub.conflictingSize + sum (map (.vsize) entries)
        changes = sub.changes {removals = Set.union sub.changes.removals allConflicts}
        sub' = sub {conflictingFees = fees, conflictingSize = size, changes}
    either (Left . PackageRbfInsufficientFees) Right $
      paysForRbf fees sub.totalModifiedFees sub.totalVSize opts.incrementalRelayFee childWs.txid
    let parentRate = feerate parentWs.modifiedFee parentWs.vsize
        packageRate = feerate sub.totalModifiedFees sub.totalVSize
    when (packageRate <= parentRate) $
      Left . PackageRbfFeerateNotAboveParent $
        "package feerate " <> feerateString packageRate <> " <= parent feerate is " <> feerateString parentRate
    unless (withinClusterLimits pool changes) $ Left PackageTooLargeCluster
    either (Left . PackageRbfDiagram) Right (improvesFeerateDiagram pool changes)
    return sub'
  _ -> Left PackageRbfNotOneParentOneChild

-- | @AcceptMultipleTransactionsInternal@: transactions judged together,
-- with no conflict between them and parents before children.
acceptMultiple ::
  forall p.
  (MempoolEngine p) =>
  MempoolOptions ->
  AcceptContext ->
  Args ->
  p ->
  [Tx] ->
  (PackageMempoolAcceptResult, p)
acceptMultiple opts ctx args pool0 txns = case isWellFormedPackage txns of
  Left e -> (PackageMempoolAcceptResult (Just e) Map.empty, pool0)
  Right () -> case prechecksAll [] emptySubState pool0 txns of
    Left (r, pool) -> (r, pool)
    Right (workspaces, sub0, pool) -> either (\r -> (r, pool)) id (rest workspaces sub0 pool)
  where
    done :: PackageError -> Map TxHash MempoolAcceptResult -> Either PackageMempoolAcceptResult a
    done e rs = Left (PackageMempoolAcceptResult (Just e) rs)
    rest ::
      [Workspace] ->
      SubState ->
      p ->
      Either PackageMempoolAcceptResult (PackageMempoolAcceptResult, p)
    rest workspaces sub0 poolA = do
      sequence_
        [ maybe (Right ()) (\e -> done (PackageTrucViolation (trucMessage e)) Map.empty) $
            packageTrucChecks poolA txns i ws.vsize ws.parents
        | (i, ws) <- zip [0 ..] workspaces
        ]
      let totalVSize = sum (map (.vsize) workspaces)
          totalFees = sum (map (.modifiedFee) workspaces)
          packageRate = feerate totalFees totalVSize
          allWtxids = map (.wtxid) workspaces
          sub1 = sub0 {totalVSize, totalModifiedFees = totalFees}
          (feeCheck, poolB)
            | args.packageFeerates = checkFeeRate opts args.acceptTime poolA totalVSize totalFees
            | otherwise = (Right (), poolA)
      case feeCheck of
        Left e ->
          Right
            ( PackageMempoolAcceptResult
                (Just PackageTransactionFailed)
                (Map.fromList [(w.wtxid, Rejected e (Just (packageRate, allWtxids))) | w <- lastOf workspaces]),
              poolB
            )
        Right () -> either (\r -> Right (r, poolB)) Right (afterFee workspaces sub1 poolB packageRate allWtxids)
    afterFee ::
      [Workspace] ->
      SubState ->
      p ->
      Feerate ->
      [TxHash] ->
      Either PackageMempoolAcceptResult (PackageMempoolAcceptResult, p)
    afterFee workspaces sub1 pool packageRate allWtxids = do
      sub2 <-
        if sub1.rbf
          then either (`done` Map.empty) Right (packageRbfChecks opts pool txns workspaces sub1)
          else Right sub1
      unless (withinClusterLimits pool sub2.changes) $ done PackageTooLargeCluster Map.empty
      when opts.policy.requireStandard $ case checkEphemeralSpends opts.policy.dustRelayFee pool txns of
        Left err@(MissingEphemeralSpends _ childWtxid) ->
          done PackageUnspentDust $
            Map.singleton childWtxid (Rejected (EphemeralSpendsMissing (ephemeralMessage err)) Nothing)
        Right () -> Right ()
      let effective :: Workspace -> (Feerate, [TxHash])
          effective ws
            | args.packageFeerates = (packageRate, allWtxids)
            | otherwise = (feerate ws.modifiedFee ws.vsize, [ws.wtxid])
          success :: [Tx] -> Workspace -> MempoolAcceptResult
          success rs ws = uncurry (Accepted rs ws.vsize ws.baseFee) (effective ws)
      tested <-
        foldM
          ( \acc ws -> case policyScripts ws of
              Left e -> done PackageTransactionFailed (Map.insert ws.wtxid (Rejected e Nothing) acc)
              Right ()
                | args.testAccept -> Right (Map.insert ws.wtxid (success [] ws) acc)
                | otherwise -> Right acc
          )
          Map.empty
          workspaces
      if args.testAccept
        then Right (PackageMempoolAcceptResult Nothing tested, pool)
        else do
          let (replaced, pool1) = finalize pool sub2
              -- the first result takes the list of what was replaced, as
              -- the node moves it into the first
              results =
                Map.fromList
                  [ (ws.wtxid, success (if i == (0 :: Int) then replaced else []) ws)
                  | (i, ws) <- zip [0 ..] workspaces
                  ]
          -- the node runs the scripts again with the flags of a block here
          -- (@ConsensusScriptChecks@ in @SubmitPackage@), which cannot
          -- refuse what the flags of relay took, and numbers the notice of
          -- each new transaction
          Right (PackageMempoolAcceptResult Nothing results, foldl' (\p _ -> bumpSequence p) pool1 workspaces)
    prechecksAll ::
      [Workspace] ->
      SubState ->
      p ->
      [Tx] ->
      Either (PackageMempoolAcceptResult, p) ([Workspace], SubState, p)
    prechecksAll acc sub pool [] = Right (reverse acc, sub, pool)
    prechecksAll acc sub pool (t : ts) = case preChecks opts ctx args pool sub t of
      (Left (PreCheckFailure e _), pool') ->
        Left (failed (txWitnessHash t) e, pool')
      (Right (ws, sub'), pool')
        | Just maxRate <- args.clientMaxFeerate,
          feerate ws.modifiedFee ws.vsize > maxRate ->
            Left (failed ws.wtxid MaxFeerateExceeded, pool')
        | otherwise ->
            let temp = foldl' (\m (n, o) -> Map.insert (OutPoint ws.txid n) o m) sub'.tempCoins (zip [0 ..] t.outputs)
             in prechecksAll (ws : acc) sub' {tempCoins = temp} pool' ts
    failed w e = PackageMempoolAcceptResult (Just PackageTransactionFailed) (Map.singleton w (Rejected e Nothing))
    lastOf :: [a] -> [a]
    lastOf xs = drop (length xs - 1) xs

-- | @AcceptSubPackage@: one transaction alone, with sibling eviction, or
-- several together.
acceptSubPackage ::
  (MempoolEngine p) =>
  MempoolOptions ->
  AcceptContext ->
  Args ->
  p ->
  [Tx] ->
  (PackageMempoolAcceptResult, p)
acceptSubPackage opts ctx args pool sub = case sub of
  [tx] ->
    let (r, pool') = acceptSingle opts ctx (singleInPackageAccept args) pool tx
        err = case r of
          Accepted {} -> Nothing
          _ -> Just PackageTransactionFailed
     in (PackageMempoolAcceptResult err (Map.singleton (txWitnessHash tx) r), pool')
  _ -> acceptMultiple opts ctx args pool sub

-- | @AcceptPackage@: a child and its parents, each judged alone first, and
-- those that fail only for their fee (or for a parent that did) judged
-- again together.
acceptPackage ::
  forall p.
  (MempoolEngine p) =>
  MempoolOptions ->
  AcceptContext ->
  Args ->
  p ->
  [Tx] ->
  (PackageMempoolAcceptResult, p)
acceptPackage opts ctx args pool0 package = case isWellFormedPackage package of
  Left e -> (PackageMempoolAcceptResult (Just e) Map.empty, pool0)
  Right ()
    | length package > 1 && not (isChildWithParents package) ->
        (PackageMempoolAcceptResult (Just PackageNotChildWithParents) Map.empty, pool0)
    | otherwise ->
        let (final0, nonfinal, quitEarly, quitState, toEval, pool1) =
              foldl' step (Map.empty, Map.empty, False, Nothing, [], pool0) package
            (multi, pool2) =
              if quitEarly || null toEval
                then (PackageMempoolAcceptResult quitState Map.empty, pool1)
                else acceptSubPackage opts ctx args pool1 (reverse toEval)
            pool3 = limitMempoolSize opts args.acceptTime pool2
         in assemble final0 nonfinal multi pool3
  where
    step (final, nonfinal, quit, qstate, toEval, pool) tx
      | Just e <- entryByWtxid pool wtxid =
          (Map.insert wtxid (InMempool e.vsize e.fee) final, nonfinal, quit, qstate, toEval, pool)
      | Just e <- entryByTxid pool txid =
          (Map.insert wtxid (DifferentWitness e.wtxid) final, nonfinal, quit, qstate, toEval, pool)
      | otherwise =
          let (single, pool') = acceptSubPackage opts ctx args pool [tx]
              r = fromMaybe (Rejected InputsMissingOrSpent Nothing) (Map.lookup wtxid single.results)
           in case r of
                Accepted {} -> (Map.insert wtxid r final, nonfinal, quit, qstate, toEval, pool')
                Rejected {failure}
                  | length package == 1
                      || (txResult failure /= TxReconsiderable && txResult failure /= TxMissingInputs) ->
                      (final, Map.insert wtxid r nonfinal, True, Just PackageTransactionFailed, toEval, pool')
                _ -> (final, Map.insert wtxid r nonfinal, quit, qstate, tx : toEval, pool')
      where
        wtxid = txWitnessHash tx
        txid = txHash tx
    assemble ::
      Map TxHash MempoolAcceptResult ->
      Map TxHash MempoolAcceptResult ->
      PackageMempoolAcceptResult ->
      p ->
      (PackageMempoolAcceptResult, p)
    assemble final0 nonfinal multi pool =
      let (finalState, finalResults) = foldl' (gather multi pool nonfinal) (multi.packageError, final0) package
       in (PackageMempoolAcceptResult finalState finalResults, pool)
    gather ::
      PackageMempoolAcceptResult ->
      p ->
      Map TxHash MempoolAcceptResult ->
      (Maybe PackageError, Map TxHash MempoolAcceptResult) ->
      Tx ->
      (Maybe PackageError, Map TxHash MempoolAcceptResult)
    gather multi pool nonfinal (state, final) tx
      | Just r <- Map.lookup wtxid multi.results = case r of
          Accepted {}
            | isJust (entryByWtxid pool wtxid) -> (state, Map.insert wtxid r final)
            | otherwise -> (Just PackageTransactionFailed, Map.insert wtxid (Rejected MempoolFull Nothing) final)
          _ -> (state, Map.insert wtxid r final)
      | Map.member wtxid final =
          if entryExists pool (txHash tx)
            then (state, final)
            else (Just PackageTransactionFailed, Map.insert wtxid (Rejected MempoolFull Nothing) final)
      | Just r <- Map.lookup wtxid nonfinal = (state, Map.insert wtxid r final)
      | otherwise = (state, final)
      where
        wtxid = txWitnessHash tx

-- | @AcceptToMemoryPool@: judge one transaction and, unless it is a test,
-- put it in the pool. With @bypass_limits@ (a transaction back from a
-- block in a reorganisation) the fee rate, the TRUC rules and the spends
-- of ephemeral dust are not checked, and the pool is not trimmed.
acceptToMemoryPool ::
  (MempoolEngine p) =>
  MempoolOptions ->
  AcceptContext ->
  -- | bypass limits
  Bool ->
  -- | test accept
  Bool ->
  p ->
  Tx ->
  (MempoolAcceptResult, p)
acceptToMemoryPool opts ctx bypass test pool tx = acceptSingle opts ctx (singleAccept ctx.now bypass test) pool tx

-- | @testmempoolaccept@: one transaction as 'acceptToMemoryPool' with a
-- test, several as 'processNewPackage' with a test.
testMempoolAccept :: (MempoolEngine p) => MempoolOptions -> AcceptContext -> p -> [Tx] -> PackageMempoolAcceptResult
testMempoolAccept opts ctx pool txs = case txs of
  [tx] ->
    let (r, _) = acceptToMemoryPool opts ctx False True pool tx
     in PackageMempoolAcceptResult Nothing (Map.singleton (txWitnessHash tx) r)
  _ -> fst (processNewPackage opts ctx True Nothing pool txs)

-- | @ProcessNewPackage@: a package for a test (@testmempoolaccept@: no
-- replacement and no package fee rate), or to submit (@submitpackage@: a
-- child and its parents, with the highest fee rate the caller allows).
processNewPackage ::
  (MempoolEngine p) =>
  MempoolOptions ->
  AcceptContext ->
  -- | test accept
  Bool ->
  -- | the highest fee rate allowed
  Maybe Feerate ->
  p ->
  [Tx] ->
  (PackageMempoolAcceptResult, p)
processNewPackage opts ctx test maxRate pool txs
  | test = acceptMultiple opts ctx (packageTestAccept ctx.now) pool txs
  | otherwise = acceptPackage opts ctx (packageChildWithParents ctx.now maxRate) pool txs
