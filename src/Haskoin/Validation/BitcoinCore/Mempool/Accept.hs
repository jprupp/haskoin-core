{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}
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
-- The pool is "Haskoin.Validation.BitcoinCore.Mempool.Pool" (through the
-- class of "Haskoin.Validation.BitcoinCore.Mempool.Interface", which the
-- tests use to run the same rules on a second, naive pool). Its settings
-- are read from it ('poolOptions'): make it with 'poolOptionsFor' so that
-- the pool and the rules agree on the fees and the cost of signature
-- operations, as the node has one set of options for both. A transaction
-- or a package is staged in a change set of the pool
-- (@CTxMemPool::ChangeSet@), judged there, and applied or given up.
--
-- The rest is an t'AcceptContext': where
-- the chain stands for the next block, the coins of the chain (the coin
-- set at the tip, @CoinsTip@), the blocks of the chain by height (for the
-- lock points of relative lock times) and the time. The coins of the pool
-- are read from the pool, as the node reads them (@CCoinsViewMemPool@):
-- every output of a transaction of the pool, spent or not, with the height
-- of the next block. That a coin is spent by the pool is found by
-- 'spender', which makes a conflict, not a missing input.
--
-- The node answers @txn-already-known@ for a transaction whose input is
-- missing when one of its outputs is in its cache of coins, which is a
-- detail of its memory. This function answers it when one of its outputs
-- is in the coin set that the caller gives.
--
-- = Trusted transactions #trusted#
--
-- A program that follows a node of its own, such as a store that reads the
-- node's mempool through its RPC or its ZMQ notices, gets transactions
-- that the node has judged already. Running their scripts again costs
-- most of the time of acceptance and decides nothing. With the field
-- @trusted@ of t'AcceptContext' set, the rules take the node's word for
-- what it decides alone, and keep what this pool needs to stay a pool.
--
-- Skipped, because the node has made the check and only its answer
-- matters:
--
-- * the scripts, with the flags of relay and those of a block;
-- * the standard rules, as with @requireStandard@ off: the form of the
--   transaction and its outputs, the inputs and witnesses, the smallest
--   size, the signature operations of a standard transaction, and the
--   rules of ephemeral dust;
-- * the fee: the minimum relay fee and the rate of a full pool, for one
--   transaction or a package, as with @bypass_limits@;
-- * the rules of replacement by fee: the fee it pays over what it
--   replaces, and the feerate diagram. A replacement that the node took
--   replaces here too.
--
-- Kept, because the pool needs them to stay consistent with the chain
-- and with itself, or because they read this pool rather than the
-- node's:
--
-- * the checks of the transaction alone (@CheckTransaction@: no input
--   twice, amounts in range) and that it is no coinbase;
-- * the lock time and the relative lock times at the next block, which
--   give the lock points that a reorganisation reads;
-- * that it is not in the pool, that every coin it spends is a coin of the
--   chain or of the pool, that what it conflicts with is a replacement
--   (and not one with replacement off, as in a test of a package), and
--   that it does not spend what it replaces;
-- * the coins and the fee that they give (@CheckTxInputs@), the fee and
--   size of the entry, the cost of its signature operations, which is
--   counted from the scripts without running them;
-- * the limits of a replacement's count, of clusters and the TRUC rules;
-- * the trimming of a full pool, which may still evict the transaction.
--
-- Bitcoin Core has no such path: it runs the scripts of every
-- transaction that enters its mempool, even of those that a
-- reorganisation gives back (@bypass_limits@, which skips the fee and
-- the TRUC rules only), and of a test (@test_accept@). What it does have
-- is the cache of scripts, which spares a block the scripts that the
-- mempool ran. This path is closest to @bypass_limits@, with the scripts
-- skipped as a hit of that cache skips them, and the standard rules and
-- the rules of replacement left to the node that applied them. Do not
-- use it for anything a peer or a client sent: an invalid transaction
-- would enter the pool and be offered to miners and clients.
module Haskoin.Validation.BitcoinCore.Mempool.Accept
  ( -- * Settings
    poolOptionsFor,

    -- * Context
    AcceptContext (..),

    -- * Results
    MempoolAcceptResult (..),
    PackageMempoolAcceptResult (..),
    resultError,

    -- * Entries
    acceptToMemoryPool,
    BroadcastError (..),
    broadcastTransaction,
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
import Data.Text (Text)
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
import Haskoin.Validation.BitcoinCore.Mempool.Pool
  ( BlockRef (..),
    Entry (..),
    LockPoints (..),
    NewEntry (..),
    Pool,
    PoolOptions (..),
    Removed (..),
    defaultPoolOptions,
  )
import Haskoin.Validation.BitcoinCore.Mempool.Rbf
import Haskoin.Validation.BitcoinCore.Mempool.Truc (packageTrucChecks, singleTrucChecks, trucMessage)
import Haskoin.Validation.BitcoinCore.Policy hiding (checkFeeRate, preChecks)
import Haskoin.Validation.BitcoinCore.Transaction
import Haskoin.Validation.Common (ChainContext (..), Utxo (..), UtxoView)

-- | The settings of a pool for these relay rules, with the defaults of
-- Bitcoin Core 32.1 for the rest: the minimum relay fee and the cost of a
-- signature operation are those of the rules. The node keeps all of them
-- in one place (@CTxMemPool::Options@); here the relay rules of one
-- transaction are a t'Policy' and the rest is in the pool, and this
-- function keeps the two from disagreeing.
poolOptionsFor :: Policy -> PoolOptions
poolOptionsFor policy =
  PoolOptions
    { maxSizeBytes = d.maxSizeBytes,
      expiry = d.expiry,
      incrementalRelayFeerate = d.incrementalRelayFeerate,
      minRelayFeerate = policy.minRelayTxFee,
      bytesPerSigOp = policy.bytesPerSigOp,
      limits = d.limits,
      linearizeCost = d.linearizeCost,
      workCost = d.workCost,
      seed = d.seed
    }
  where
    d = defaultPoolOptions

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
    now :: !Int64,
    -- | whether the transactions come from a source that has validated
    -- them already, such as the node that a store follows: see
    -- "Haskoin.Validation.BitcoinCore.Mempool.Accept#trusted". 'False' for
    -- a peer, a client, and anything else that the pool must judge.
    trusted :: !Bool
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
    entry :: !Entry,
    -- | the transactions of the pool it conflicts with, or may replace as
    -- a sibling
    conflicts :: !(Set TxHash),
    parents :: ![Entry],
    siblingEviction :: !Bool,
    vsize :: !Int64,
    baseFee :: !Int64,
    modifiedFee :: !Int64,
    spent :: ![TxOut]
  }

-- | @SubPackageState@: what the transactions judged together share.
data SubState p = SubState
  { totalModifiedFees :: !Int64,
    totalVSize :: !Int64,
    rbf :: !Bool,
    -- | the change set of the pool, opened by the first addition
    -- (@m_changeset@)
    changes :: !(Maybe (Staged p)),
    -- | the outputs of the transactions of the package judged before, which
    -- the next may spend (@PackageAddTransaction@)
    tempCoins :: !(Map OutPoint TxOut)
  }

emptySubState :: SubState p
emptySubState = SubState 0 0 False Nothing Map.empty

-- | The pool when the transactions judged together are given up
-- (@ClearSubPackageState@, which drops the change set): the pool they
-- were judged on, or what the change set leaves of it.
abandoned :: (MempoolEngine p) => p -> SubState p -> p
abandoned pool sub = maybe pool basePool sub.changes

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
  Nothing -> case getTx op.hash pool of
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
      { height = fromIntegral height,
        time,
        maxInputBlock = BlockRef maxInput <$> ctx.blockHashAt maxInput
      }

-- | @CheckSequenceLocksAtTip@: whether lock points have passed for the
-- next block.
checkSequenceLocksAtTip :: ChainContext -> LockPoints -> Bool
checkSequenceLocksAtTip next lp = evaluateSequenceLocks next (SequenceLock (fromIntegral lp.height) lp.time)

-- | @CheckFeeRate@ of @MemPoolAccept@: a fee for a size against the rate
-- of a full pool at this time, then the minimum relay fee. Gives the
-- change set with the rate of the pool decayed to the time, as the node
-- keeps it.
checkFeeRate ::
  forall p.
  (MempoolEngine p) =>
  Policy ->
  Int64 ->
  Staged p ->
  Int64 ->
  Int64 ->
  (Either TxError (), Staged p)
checkFeeRate policy now staged size fee = (check, staged')
  where
    (rate, staged') = getMinFeeStaged @p now staged
    check = do
      let rejectFee = feeRateFee rate size
      when (rejectFee > 0 && fee < rejectFee) $ Left (MempoolMinFeeNotMet fee rejectFee)
      let relayFee = feeRateFee policy.minRelayTxFee size
      when (fee < relayFee) $ Left (MinRelayFeeNotMet fee relayFee)

-- | @MemPoolAccept::PreChecks@: the checks of one transaction that run no
-- script, in the order of the node. The state comes back in every case:
-- once the transaction is staged it holds the change set, with the rate
-- of a full pool decayed if the check of the fee rate was reached.
preChecks ::
  forall p.
  (MempoolEngine p) =>
  Policy ->
  AcceptContext ->
  Args ->
  p ->
  SubState p ->
  Tx ->
  (Either PreCheckFailure Workspace, SubState p)
preChecks policy ctx args pool sub tx = case beforeStage of
  Left f -> (Left f, sub)
  Right (new, spent, conflicts0) ->
    case stageAddition @p new (fromMaybe (openChangeSet pool) sub.changes) of
      -- the checks above leave no way to stage an id twice
      Left _ -> (Left (PreCheckFailure TxnSameNonwitnessDataInMempool Nothing), sub)
      Right (entry, staged) -> afterStage entry spent conflicts0 sub {changes = Just staged} staged
  where
    txid = txHash tx
    wtxid = txWitnessHash tx
    next = ctx.chain
    -- the standard rules and the rest of the node's own policy, which a
    -- trusted transaction has passed already
    standard = policy.requireStandard && not ctx.trusted
    nodePolicy = not ctx.trusted
    fail' :: TxError -> Either PreCheckFailure a
    fail' e = Left (PreCheckFailure e Nothing)
    -- every check before the transaction is staged
    beforeStage :: Either PreCheckFailure (NewEntry, [TxOut], Set TxHash)
    beforeStage = do
      either fail' Right (checkTransaction tx)
      when (isCoinBase tx) $ fail' LooseCoinbase
      when standard $ either fail' Right (isStandardTx policy tx)
      when (nodePolicy && txStrippedSize tx < minStandardTxNonWitnessSize) $ fail' TxSizeSmall
      unless (isFinalTx next.height (fromIntegral next.medianTimePast) tx) $ fail' NonFinal
      when (isJust (lookupWtxid wtxid pool)) $ fail' TxnAlreadyInMempool
      when (existsTxid txid pool) $ fail' TxnSameNonwitnessDataInMempool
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
      when standard $ either fail' Right (validateInputsStandardness tx spent)
      when (hasWitness tx && standard && not (isWitnessStandard tx spent)) $ fail' WitnessNonStandard
      let new =
            NewEntry
              { tx,
                fee = fromIntegral checked.fee,
                time = args.acceptTime,
                height = next.height - 1,
                sequence = if args.bypassLimits then 0 else sequenceNumber pool,
                spendsCoinbase = any (.coinbase) checked.coins,
                sigOpCost = fromIntegral (transactionSigOpCost tx spent),
                lockPoints
              }
      return (new, spent, conflicts0)
    -- the checks after @StageAddition@: the entry gives the modified fee
    -- and the virtual size
    afterStage ::
      Entry ->
      [TxOut] ->
      Set TxHash ->
      SubState p ->
      Staged p ->
      (Either PreCheckFailure Workspace, SubState p)
    afterStage entry spent conflicts0 sub1 staged = case beforeFee of
      Left f -> (Left f, sub1)
      Right ()
        | not args.bypassLimits && not args.packageFeerates && nodePolicy ->
            let (feeCheck, staged2) = checkFeeRate @p policy args.acceptTime staged vsize modifiedFee
                sub2 = sub1 {changes = Just staged2}
             in case feeCheck of
                  Left e -> (Left (failFee e), sub2)
                  Right () -> afterFee sub2
        | otherwise -> afterFee sub1
      where
        vsize = fromIntegral entry.vsize :: Int64
        modifiedFee = entry.modifiedFee
        failFee e = PreCheckFailure e (Just (modifiedFee, vsize))
        ws0 =
          Workspace
            { tx,
              txid,
              wtxid,
              entry,
              conflicts = conflicts0,
              parents = txParents tx pool,
              siblingEviction = False,
              vsize,
              baseFee = entry.fee,
              modifiedFee,
              spent
            }
        beforeFee :: Either PreCheckFailure ()
        beforeFee = do
          when standard $
            either (Left . failFee) Right (preCheckEphemeralTx policy.dustRelayFee tx entry.fee modifiedFee)
          when (nodePolicy && entry.sigOpCost > fromIntegral maxStandardTxSigOpsCost) $
            Left (failFee (TooManySigOps (fromIntegral entry.sigOpCost)))
        -- the TRUC rules, after the fee rate
        afterFee :: SubState p -> (Either PreCheckFailure Workspace, SubState p)
        afterFee sub2 =
          let truc
                | args.bypassLimits = Right ws0
                | otherwise = case singleTrucChecks pool tx ws0.parents ws0.conflicts vsize of
                    Nothing -> Right ws0
                    Just (_, Just sibling)
                      | args.allowSiblingEviction ->
                          Right ws0 {conflicts = Set.insert (txHash sibling) ws0.conflicts, siblingEviction = True}
                    Just (err, _) -> Left (failFee (MempoolTrucViolation (trucMessage err)))
           in case truc of
                Left f -> (Left f, sub2)
                Right ws -> (Right ws, sub2 {rbf = sub2.rbf || not (Set.null ws.conflicts)})
    conflict :: Set TxHash -> TxIn -> Either PreCheckFailure (Set TxHash)
    conflict acc i = case spender i.outpoint pool of
      Nothing -> Right acc
      Just c
        | not args.allowReplacement -> fail' Bip125ReplacementDisallowed
        | otherwise -> Right (Set.insert c.txid acc)

-- | Stage the removal of what a replacement takes out, then the checks
-- that the node makes of the staged result: the limits of clusters, then
-- the feerate diagram, unless the replacement is trusted. The errors are
-- for each of the two.
stageReplacement ::
  forall p e.
  (MempoolEngine p) =>
  -- | trusted: no feerate diagram
  Bool ->
  e ->
  (Text -> e) ->
  [Entry] ->
  Staged p ->
  Either e (Staged p)
stageReplacement trusted tooLarge notBetter allConflicts staged0 = do
  let (ok, staged1) = checkLimits @p (foldl (flip (stageRemoval @p)) staged0 allConflicts)
  unless ok $ Left tooLarge
  if trusted
    then return staged1
    else do
      let (better, staged2) = improvesFeerateDiagram @p staged1
      either (Left . notBetter) Right better
      return staged2

-- | @MemPoolAccept::ReplacementChecks@: the rules of replacement for one
-- transaction, on the change set that holds it. A trusted one keeps the
-- count of what it replaces and the limits of clusters, and skips the
-- rules of its fee.
replacementChecks ::
  forall p.
  (MempoolEngine p) =>
  -- | trusted
  Bool ->
  p ->
  Staged p ->
  Workspace ->
  Either TxError (Staged p)
replacementChecks trusted pool staged ws = do
  let direct = [e | h <- Set.toList ws.conflicts, Just e <- [lookupTxid h pool]]
  allConflicts <- either (Left . TooManyPotentialReplacements ws.siblingEviction) Right $
    getEntriesForConflicts pool ws.txid direct
  let fees = sum [e.modifiedFee | e <- allConflicts]
  unless trusted $
    either (Left . InsufficientFee ws.siblingEviction) Right $
      paysForRbf fees ws.modifiedFee ws.vsize (poolOptions pool).incrementalRelayFeerate ws.txid
  stageReplacement @p trusted TooLargeCluster ReplacementFailed allConflicts staged

-- | The scripts of a transaction with the flags of relay
-- (@PolicyScriptChecks@).
policyScripts :: Workspace -> Either TxError ()
policyScripts ws = policyScriptChecks PendingScripts {tx = ws.tx, spent = ws.spent}

-- | The scripts again with the flags of a block (@ConsensusScriptChecks@).
consensusScripts :: Workspace -> Either TxError ()
consensusScripts ws = consensusScriptChecks PendingScripts {tx = ws.tx, spent = ws.spent}

-- | @FinalizeSubpackage@: apply the change set, and give the transactions
-- it replaced, in the order of their ids.
finalize :: forall p. (MempoolEngine p) => Staged p -> ([Tx], p)
finalize staged =
  let (pool, removed) = applyChangeSet @p staged
   in ([r.entry.tx | r <- removed], pool)

-- | @LimitMempoolSize@: expire what is older than the expiry of the pool,
-- then trim the pool to its size.
{-# SPECIALIZE limitMempoolSize ::
  Int64 -> Pool -> Pool #-}
limitMempoolSize :: (MempoolEngine p) => Int64 -> p -> p
limitMempoolSize now pool =
  let opts = poolOptions pool
      (expired, _) = expire (now - opts.expiry) pool
      (trimmed, _, _) = trimToSize opts.maxSizeBytes expired
   in trimmed

-- | @AcceptSingleTransactionInternal@.
acceptSingle ::
  forall p.
  (MempoolEngine p) =>
  Policy ->
  AcceptContext ->
  Args ->
  p ->
  Tx ->
  (MempoolAcceptResult, p)
acceptSingle policy ctx args pool tx = case (pre, sub0.changes) of
  (Left (PreCheckFailure e fees), _) -> (reject e fees, abandoned pool sub0)
  (Right _, Nothing) -> (Rejected InputsMissingOrSpent Nothing, pool)
  (Right ws, Just staged0) -> either (\r -> (r, abandoned pool sub0)) id (rest ws staged0)
  where
    (pre, sub0) = preChecks policy ctx args pool emptySubState tx
    wtxid = txWitnessHash tx
    reject :: TxError -> Maybe (Int64, Int64) -> MempoolAcceptResult
    reject e fees = case fees of
      Just (fee, size)
        | txResult e == TxReconsiderable -> Rejected e (Just (feerate fee size, [wtxid]))
      _ -> Rejected e Nothing
    plain :: TxError -> Either MempoolAcceptResult a
    plain e = Left (Rejected e Nothing)
    rest :: Workspace -> Staged p -> Either MempoolAcceptResult (MempoolAcceptResult, p)
    rest ws staged0 = do
      staged1 <-
        if sub0.rbf
          then
            either (\e -> Left (reject e (Just (ws.modifiedFee, ws.vsize)))) Right $
              replacementChecks ctx.trusted pool staged0 ws
          else Right staged0
      let (ok, staged2) = checkLimits @p staged1
      unless ok $ plain TooLargeCluster
      unless (Set.null ws.conflicts) $
        either (plain . SpendsConflictingTx) Right $
          entriesAndTxidsDisjoint (stagedAncestors @p ws.entry staged2) ws.conflicts ws.txid
      let effective = feerate ws.modifiedFee ws.vsize
      case args.clientMaxFeerate of
        Just maxRate | effective > maxRate -> plain MaxFeerateExceeded
        _ -> Right ()
      when (not args.bypassLimits && policy.requireStandard && not ctx.trusted) $
        either (plain . EphemeralSpendsMissing . ephemeralMessage) Right $
          checkEphemeralSpends policy.dustRelayFee pool [tx]
      unless ctx.trusted $ do
        either plain Right (policyScripts ws)
        either plain Right (consensusScripts ws)
      let accepted rs = Accepted rs ws.vsize ws.baseFee effective [wtxid]
          numbered = snd . nextSequence
      if args.testAccept
        then Right (accepted [], basePool @p staged2)
        else do
          let (replaced, pool1) = finalize @p staged2
          if not args.packageSubmission && not args.bypassLimits
            then do
              let pool2 = limitMempoolSize args.acceptTime pool1
              if existsTxid ws.txid pool2
                then Right (accepted replaced, numbered pool2)
                else Right (Rejected MempoolFullReconsiderable (Just (effective, [wtxid])), pool2)
            else Right (accepted replaced, numbered pool1)

-- | @MemPoolAccept::PackageRBFChecks@: the rules of replacement for a
-- package of a parent and a child, on the change set that holds them.
packageRbfChecks ::
  forall p.
  (MempoolEngine p) =>
  -- | trusted: no rule of the fee
  Bool ->
  p ->
  [Tx] ->
  [Workspace] ->
  SubState p ->
  Staged p ->
  Either PackageError (Staged p)
packageRbfChecks trusted pool txns workspaces sub staged = case workspaces of
  [parentWs, childWs] | isChildWithParents txns -> do
    when (any (not . null . (.parents)) workspaces) $ Left PackageRbfMempoolAncestors
    let direct =
          [e | h <- Set.toList (Set.unions (map (.conflicts) workspaces)), Just e <- [lookupTxid h pool]]
    allConflicts <- either (Left . PackageRbfTooManyReplacements) Right $
      getEntriesForConflicts pool childWs.txid direct
    let fees = sum [e.modifiedFee | e <- allConflicts]
        parentRate = feerate parentWs.modifiedFee parentWs.vsize
        packageRate = feerate sub.totalModifiedFees sub.totalVSize
    unless trusted $ do
      either (Left . PackageRbfInsufficientFees) Right $
        paysForRbf fees sub.totalModifiedFees sub.totalVSize (poolOptions pool).incrementalRelayFeerate childWs.txid
      when (packageRate <= parentRate) $
        Left . PackageRbfFeerateNotAboveParent $
          "package feerate " <> feerateString packageRate <> " <= parent feerate is " <> feerateString parentRate
    stageReplacement @p trusted PackageTooLargeCluster PackageRbfDiagram allConflicts staged
  _ -> Left PackageRbfNotOneParentOneChild

-- | @AcceptMultipleTransactionsInternal@: transactions judged together,
-- with no conflict between them and parents before children.
acceptMultiple ::
  forall p.
  (MempoolEngine p) =>
  Policy ->
  AcceptContext ->
  Args ->
  p ->
  [Tx] ->
  (PackageMempoolAcceptResult, p)
acceptMultiple policy ctx args pool txns = case isWellFormedPackage txns of
  Left e -> (PackageMempoolAcceptResult (Just e) Map.empty, pool)
  Right () -> case prechecksAll [] emptySubState txns of
    Left (r, sub) -> (r, abandoned pool sub)
    Right (workspaces, sub0) -> case sub0.changes of
      -- no transaction was staged: the package is empty
      Nothing -> (PackageMempoolAcceptResult Nothing Map.empty, pool)
      Just staged0 -> rest workspaces sub0 staged0
  where
    done :: PackageError -> Map TxHash MempoolAcceptResult -> Either PackageMempoolAcceptResult a
    done e rs = Left (PackageMempoolAcceptResult (Just e) rs)
    -- the rules of the package before its fee rate, the fee rate, which
    -- moves the rate of the pool, and what follows it
    rest :: [Workspace] -> SubState p -> Staged p -> (PackageMempoolAcceptResult, p)
    rest workspaces sub0 staged0 = case truc of
      Left r -> (r, basePool @p staged0)
      Right () -> case feeCheck of
        Left e ->
          ( PackageMempoolAcceptResult
              (Just PackageTransactionFailed)
              (Map.fromList [(w.wtxid, Rejected e (Just (packageRate, allWtxids))) | w <- lastOf workspaces]),
            basePool @p staged1
          )
        Right () -> either (\r -> (r, basePool @p staged1)) id (afterFee workspaces sub1 staged1 packageRate allWtxids)
      where
        truc =
          sequence_
            [ maybe (Right ()) (\e -> done (PackageTrucViolation (trucMessage e)) Map.empty) $
                packageTrucChecks pool txns i ws.vsize ws.parents
            | (i, ws) <- zip [0 ..] workspaces
            ]
        totalVSize = sum (map (.vsize) workspaces)
        totalFees = sum (map (.modifiedFee) workspaces)
        packageRate = feerate totalFees totalVSize
        allWtxids = map (.wtxid) workspaces
        sub1 = sub0 {totalVSize, totalModifiedFees = totalFees}
        (feeCheck, staged1)
          | args.packageFeerates && not ctx.trusted =
              checkFeeRate @p policy args.acceptTime staged0 totalVSize totalFees
          | otherwise = (Right (), staged0)
    afterFee ::
      [Workspace] ->
      SubState p ->
      Staged p ->
      Feerate ->
      [TxHash] ->
      Either PackageMempoolAcceptResult (PackageMempoolAcceptResult, p)
    afterFee workspaces sub1 staged1 packageRate allWtxids = do
      staged2 <-
        if sub1.rbf
          then either (`done` Map.empty) Right (packageRbfChecks ctx.trusted pool txns workspaces sub1 staged1)
          else Right staged1
      let (ok, staged3) = checkLimits @p staged2
      unless ok $ done PackageTooLargeCluster Map.empty
      when (policy.requireStandard && not ctx.trusted) $ case checkEphemeralSpends policy.dustRelayFee pool txns of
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
          ( \acc ws -> case (if ctx.trusted then Right () else policyScripts ws) of
              Left e -> done PackageTransactionFailed (Map.insert ws.wtxid (Rejected e Nothing) acc)
              Right ()
                | args.testAccept -> Right (Map.insert ws.wtxid (success [] ws) acc)
                | otherwise -> Right acc
          )
          Map.empty
          workspaces
      if args.testAccept
        then Right (PackageMempoolAcceptResult Nothing tested, basePool @p staged3)
        else do
          let (replaced, pool1) = finalize @p staged3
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
          Right (PackageMempoolAcceptResult Nothing results, foldl' (\q _ -> snd (nextSequence q)) pool1 workspaces)
    prechecksAll ::
      [Workspace] ->
      SubState p ->
      [Tx] ->
      Either (PackageMempoolAcceptResult, SubState p) ([Workspace], SubState p)
    prechecksAll acc sub [] = Right (reverse acc, sub)
    prechecksAll acc sub (t : ts) = case preChecks policy ctx args pool sub t of
      (Left (PreCheckFailure e _), sub') ->
        Left (failed (txWitnessHash t) e, sub')
      (Right ws, sub')
        | Just maxRate <- args.clientMaxFeerate,
          feerate ws.modifiedFee ws.vsize > maxRate ->
            Left (failed ws.wtxid MaxFeerateExceeded, sub')
        | otherwise ->
            let temp = foldl' (\m (n, o) -> Map.insert (OutPoint ws.txid n) o m) sub'.tempCoins (zip [0 ..] t.outputs)
             in prechecksAll (ws : acc) sub' {tempCoins = temp} ts
    failed w e = PackageMempoolAcceptResult (Just PackageTransactionFailed) (Map.singleton w (Rejected e Nothing))
    lastOf :: [a] -> [a]
    lastOf xs = drop (length xs - 1) xs

-- | @AcceptSubPackage@: one transaction alone, with sibling eviction, or
-- several together.
acceptSubPackage ::
  (MempoolEngine p) =>
  Policy ->
  AcceptContext ->
  Args ->
  p ->
  [Tx] ->
  (PackageMempoolAcceptResult, p)
acceptSubPackage policy ctx args pool sub = case sub of
  [tx] ->
    let (r, pool') = acceptSingle policy ctx (singleInPackageAccept args) pool tx
        err = case r of
          Accepted {} -> Nothing
          _ -> Just PackageTransactionFailed
     in (PackageMempoolAcceptResult err (Map.singleton (txWitnessHash tx) r), pool')
  _ -> acceptMultiple policy ctx args pool sub

-- | @AcceptPackage@: a child and its parents, each judged alone first, and
-- those that fail only for their fee (or for a parent that did) judged
-- again together.
acceptPackage ::
  forall p.
  (MempoolEngine p) =>
  Policy ->
  AcceptContext ->
  Args ->
  p ->
  [Tx] ->
  (PackageMempoolAcceptResult, p)
acceptPackage policy ctx args pool0 package = case isWellFormedPackage package of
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
                else acceptSubPackage policy ctx args pool1 (reverse toEval)
            pool3 = limitMempoolSize args.acceptTime pool2
         in assemble final0 nonfinal multi pool3
  where
    step (final, nonfinal, quit, qstate, toEval, pool) tx
      | Just e <- lookupWtxid wtxid pool =
          (Map.insert wtxid (InMempool (fromIntegral e.vsize) e.fee) final, nonfinal, quit, qstate, toEval, pool)
      | Just e <- lookupTxid txid pool =
          (Map.insert wtxid (DifferentWitness e.wtxid) final, nonfinal, quit, qstate, toEval, pool)
      | otherwise =
          -- 'acceptSubPackage' of one transaction is 'acceptSingle', whose
          -- result is taken here as it is, with no lookup by witness id
          let (r, pool') = acceptSingle policy ctx (singleInPackageAccept args) pool tx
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
            | isJust (lookupWtxid wtxid pool) -> (state, Map.insert wtxid r final)
            | otherwise -> (Just PackageTransactionFailed, Map.insert wtxid (Rejected MempoolFull Nothing) final)
          _ -> (state, Map.insert wtxid r final)
      | Map.member wtxid final =
          if existsTxid (txHash tx) pool
            then (state, final)
            else (Just PackageTransactionFailed, Map.insert wtxid (Rejected MempoolFull Nothing) final)
      | Just r <- Map.lookup wtxid nonfinal = (state, Map.insert wtxid r final)
      | otherwise = (state, final)
      where
        wtxid = txWitnessHash tx

-- | @AcceptToMemoryPool@: judge one transaction and, unless it is a test,
-- put it in the pool. With @bypass_limits@ (a transaction back from a
-- block in a reorganisation) the fee rate, the TRUC rules and the spends
-- of ephemeral dust are not checked, and the pool is not trimmed. With
-- @trusted@ in the context, a transaction that its source has validated
-- skips the scripts and the node's policy ("#trusted" in the module
-- header).
{-# SPECIALIZE acceptToMemoryPool ::
  Policy -> AcceptContext -> Bool -> Bool -> Pool -> Tx -> (MempoolAcceptResult, Pool) #-}
acceptToMemoryPool ::
  (MempoolEngine p) =>
  Policy ->
  AcceptContext ->
  -- | bypass limits
  Bool ->
  -- | test accept
  Bool ->
  p ->
  Tx ->
  (MempoolAcceptResult, p)
acceptToMemoryPool policy ctx bypass test pool tx = acceptSingle policy ctx (singleAccept ctx.now bypass test) pool tx

-- | Why 'broadcastTransaction' did not put a transaction in the pool
-- (@TransactionError@ of @node\/types.h@, the cases that the pool decides).
data BroadcastError
  = -- | one of its outputs is a coin of the chain: it is in a block
    -- (@ALREADY_IN_UTXO_SET@, "Transaction outputs already in utxo set")
    AlreadyInUtxoSet
  | -- | the pool refused it (@MEMPOOL_REJECTED@, or @MISSING_INPUTS@ for
    -- a missing input)
    BroadcastRejected !TxError
  | -- | its fee is over the most that the caller allows
    -- (@MAX_FEE_EXCEEDED@, "Fee exceeds maximum configured by user")
    MaxFeeExceeded
  deriving (Eq, Show)

-- | @BroadcastTransaction@ of @node\/transaction.cpp@, the part that
-- decides: what @sendrawtransaction@ and a wallet do with a transaction
-- of their own. A transaction that is in the pool already is taken as
-- sent. With a highest fee in satoshi (0 for none; @sendrawtransaction@
-- gives the fee of its @maxfeerate@ for the virtual size of the
-- transaction, signature operations not counted), the transaction is
-- judged as a test first, and refused if it would pay more. Gives the
-- witness id of the transaction in the pool.
{-# SPECIALIZE broadcastTransaction ::
  Policy -> AcceptContext -> Int64 -> Pool -> Tx -> (Either BroadcastError TxHash, Pool) #-}
broadcastTransaction ::
  (MempoolEngine p) =>
  Policy ->
  AcceptContext ->
  -- | the highest fee, or 0
  Int64 ->
  p ->
  Tx ->
  (Either BroadcastError TxHash, p)
broadcastTransaction policy ctx maxFee pool0 tx
  | any (\n -> isJust (ctx.coins (OutPoint txid n))) [0 .. fromIntegral (length tx.outputs) - 1] =
      (Left AlreadyInUtxoSet, pool0)
  | Just e <- lookupTxid txid pool0 = (Right e.wtxid, pool0)
  | maxFee > 0 = case acceptToMemoryPool policy ctx False True pool0 tx of
      (Accepted {baseFee}, pool1)
        | baseFee > maxFee -> (Left MaxFeeExceeded, pool1)
        | otherwise -> submit pool1
      (r, pool1) -> (Left (refusal r), pool1)
  | otherwise = submit pool0
  where
    txid = txHash tx
    -- 'acceptSingle' answers 'Accepted' or 'Rejected' only: 'InMempool' and
    -- 'DifferentWitness' are results of 'acceptPackage'
    refusal r = case r of
      Rejected {failure} -> BroadcastRejected failure
      _ -> error ("broadcastTransaction: acceptToMemoryPool gave a result of a package: " <> show r)
    submit pool = case acceptToMemoryPool policy ctx False False pool tx of
      (Accepted {}, pool') -> (Right (txWitnessHash tx), pool')
      (r, pool') -> (Left (refusal r), pool')

-- | @testmempoolaccept@: one transaction as 'acceptToMemoryPool' with a
-- test, several as 'processNewPackage' with a test. The pool comes back
-- because even a test moves the rate that a full pool asks for, as it
-- does in the node.
{-# SPECIALIZE testMempoolAccept ::
  Policy -> AcceptContext -> Pool -> [Tx] -> (PackageMempoolAcceptResult, Pool) #-}
testMempoolAccept ::
  (MempoolEngine p) =>
  Policy ->
  AcceptContext ->
  p ->
  [Tx] ->
  (PackageMempoolAcceptResult, p)
testMempoolAccept policy ctx pool txs = case txs of
  [tx] ->
    let (r, pool') = acceptToMemoryPool policy ctx False True pool tx
     in (PackageMempoolAcceptResult Nothing (Map.singleton (txWitnessHash tx) r), pool')
  _ -> processNewPackage policy ctx True Nothing pool txs

-- | @ProcessNewPackage@: a package for a test (@testmempoolaccept@: no
-- replacement and no package fee rate), or to submit (@submitpackage@: a
-- child and its parents, with the highest fee rate the caller allows).
{-# SPECIALIZE processNewPackage ::
  Policy -> AcceptContext -> Bool -> Maybe Feerate -> Pool -> [Tx] -> (PackageMempoolAcceptResult, Pool) #-}
processNewPackage ::
  (MempoolEngine p) =>
  Policy ->
  AcceptContext ->
  -- | test accept
  Bool ->
  -- | the highest fee rate allowed
  Maybe Feerate ->
  p ->
  [Tx] ->
  (PackageMempoolAcceptResult, p)
processNewPackage policy ctx test maxRate pool txs
  | test = acceptMultiple policy ctx (packageTestAccept ctx.now) pool txs
  | otherwise = acceptPackage policy ctx (packageChildWithParents ctx.now maxRate) pool txs
