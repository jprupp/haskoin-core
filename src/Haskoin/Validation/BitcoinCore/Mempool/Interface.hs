{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeFamilies #-}
{-# LANGUAGE TypeFamilyDependencies #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.Interface
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The functions of the pool that the relay rules call, as a class:
-- 'MempoolEngine'. It is a seam for tests, and nothing else.
--
-- The node keeps its mempool in two layers. The lower one, @CTxMemPool@
-- with its cluster graph, is "Haskoin.Validation.BitcoinCore.Mempool.Pool".
-- The upper one, @MemPoolAccept@ of @validation.cpp@ and the files of
-- @policy\/@, decides what may enter and what a new transaction replaces:
-- "Haskoin.Validation.BitcoinCore.Mempool.Accept" and its neighbours. The
-- upper layer is written against this class and not against the pool, so
-- that the same rules can run on a second pool that is too simple to be
-- wrong (a map of entries, with clusters and chunks found by brute force),
-- and the two be compared step by step. That second pool is in the test
-- suite. A program uses the one instance of the library, @Pool@, and need
-- not know that the class exists: every function of the rules takes a
-- @Pool@.
--
-- = One set of types and names
--
-- The class adds nothing of its own: every method is the function of
-- "Haskoin.Validation.BitcoinCore.Mempool.Pool" of the same name, with its
-- types (@Entry@, @NewEntry@, @LockPoints@, @Removed@, @PoolError@) and its
-- meaning, and each names the function of the node it ports. Import the
-- pool qualified beside this module: the names are the same on purpose.
--
-- = Change sets
--
-- A change under evaluation is the associated type 'Staged': for the pool
-- of the library it is @Pool.ChangeSet@, the staging level of the cluster
-- graph, as @CTxMemPool::ChangeSet@ is in the node. The rules stage each
-- addition and removal once, ask their questions of the staged result, and
-- end with 'applyChangeSet' or 'basePool'.
module Haskoin.Validation.BitcoinCore.Mempool.Interface
  ( MempoolEngine (..),

    -- * Questions made of the methods
    existsTxid,
    getTx,
    txParents,
  )
where

import Data.Int (Int64)
import Data.Kind (Type)
import Data.Maybe (isJust, mapMaybe)
import Data.Set qualified as Set
import Data.Word (Word64)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash, TxIn (..))
import Haskoin.Validation.BitcoinCore.Mempool.FeeFrac (FeeFrac)
import Haskoin.Validation.BitcoinCore.Mempool.Pool
  ( Entry (..),
    NewEntry,
    Pool,
    PoolError,
    PoolOptions,
    RemovalReason,
    Removed,
    ReorgVerdict,
  )
import Haskoin.Validation.BitcoinCore.Mempool.Pool qualified as P
import Haskoin.Validation.BitcoinCore.Policy (FeeRate)

-- | What the relay rules ask of a pool. A pool is a value: the changes
-- give a new pool. See the function of the same name in
-- "Haskoin.Validation.BitcoinCore.Mempool.Pool" for each.
class MempoolEngine p where
  -- | A change under evaluation on a pool (@CTxMemPool::ChangeSet@).
  type Staged p = (r :: Type) | r -> p

  -- | the settings the pool was made with (@m_opts@)
  poolOptions :: p -> PoolOptions

  -- | @GetIter@, @GetEntry@ by transaction id
  lookupTxid :: TxHash -> p -> Maybe Entry

  -- | @GetIter@ by witness transaction id
  lookupWtxid :: TxHash -> p -> Maybe Entry

  -- | @GetConflictTx@: the entry that spends an output
  spender :: OutPoint -> p -> Maybe Entry

  -- | @ApplyDelta@: the priority of an id, in the pool or not
  applyDelta :: TxHash -> p -> Int64

  -- | @GetMinFee@ at a time in seconds, and the pool with the rate decayed
  getMinFee :: Int64 -> p -> (FeeRate, p)

  -- | @GetSequence@
  sequenceNumber :: p -> Word64

  -- | @GetAndIncrementSequence@
  nextSequence :: p -> (Word64, p)

  -- | @CalculateMemPoolAncestors@: the ancestors in the pool, without the
  -- entry
  ancestors :: Entry -> p -> [Entry]

  -- | @CalculateDescendants@: the descendants in the pool, with the entry
  descendants :: Entry -> p -> [Entry]

  -- | @GetUniqueClusterCount@: how many clusters the entries are in
  uniqueClusterCount :: [Entry] -> p -> Int

  -- | @entryAll@: every entry
  entryAll :: p -> [Entry]

  -- | @GetChangeSet@
  openChangeSet :: p -> Staged p

  -- | @~ChangeSet@: the pool without the change
  basePool :: Staged p -> p

  -- | @StageAddition@
  stageAddition :: NewEntry -> Staged p -> Either PoolError (Entry, Staged p)

  -- | @StageRemoval@
  stageRemoval :: Entry -> Staged p -> Staged p

  -- | @CheckMemPoolPolicyLimits@
  checkLimits :: Staged p -> (Bool, Staged p)

  -- | @ChangeSet::CalculateMemPoolAncestors@ of a staged addition: its
  -- ancestors in the pool
  stagedAncestors :: Entry -> Staged p -> [Entry]

  -- | @CalculateChunksForRBF@
  chunksForRbf :: Staged p -> (Either PoolError ([FeeFrac], [FeeFrac]), Staged p)

  -- | @GetMinFee@ of the pool under an open change set
  getMinFeeStaged :: Int64 -> Staged p -> (FeeRate, Staged p)

  -- | @ChangeSet::Apply@
  applyChangeSet :: Staged p -> (p, [Removed])

  -- | @removeRecursive@
  removeRecursive :: Tx -> RemovalReason -> p -> (p, [Removed])

  -- | @removeForBlock@ at a time in seconds
  removeForBlock :: Int64 -> [Tx] -> p -> (p, [Removed])

  -- | @removeForReorg@
  removeForReorg :: (Entry -> ReorgVerdict) -> p -> (p, [Removed])

  -- | @UpdateTransactionsFromBlock@
  updateTransactionsFromBlock :: [TxHash] -> p -> (p, [Removed])

  -- | @Expire@
  expire :: Int64 -> p -> (p, [Removed])

  -- | @TrimToSize@
  trimToSize :: Int64 -> p -> (p, [Removed], [OutPoint])

-- | The pool of the library.
instance MempoolEngine Pool where
  type Staged Pool = P.ChangeSet
  poolOptions = P.poolOptions
  lookupTxid = P.lookupTxid
  lookupWtxid = P.lookupWtxid
  spender = P.spender
  applyDelta = P.applyDelta
  getMinFee = P.getMinFee
  sequenceNumber = P.sequenceNumber
  nextSequence = P.nextSequence
  ancestors = P.ancestors
  descendants = P.descendants
  uniqueClusterCount = P.uniqueClusterCount
  entryAll = P.entryAll
  openChangeSet = P.openChangeSet
  basePool = P.basePool
  stageAddition = P.stageAddition
  stageRemoval = P.stageRemoval
  checkLimits = P.checkLimits
  stagedAncestors = P.stagedAncestors
  chunksForRbf = P.chunksForRbf
  getMinFeeStaged = P.getMinFeeStaged
  applyChangeSet = P.applyChangeSet
  removeRecursive = P.removeRecursive
  removeForBlock = P.removeForBlock
  removeForReorg = P.removeForReorg
  updateTransactionsFromBlock = P.updateTransactionsFromBlock
  expire = P.expire
  trimToSize = P.trimToSize

-- | @exists@ by transaction id.
{-# INLINEABLE existsTxid #-}
existsTxid :: (MempoolEngine p) => TxHash -> p -> Bool
existsTxid h p = isJust (lookupTxid h p)

-- | @CTxMemPool::get@: the transaction of this id.
{-# INLINEABLE getTx #-}
getTx :: (MempoolEngine p) => TxHash -> p -> Maybe Tx
getTx h p = (\(e :: Entry) -> e.tx) <$> lookupTxid h p

-- | @GetParents@: the entries of the pool whose outputs a transaction
-- spends, each once, in the order of their ids. The transaction need not
-- be in the pool.
{-# INLINEABLE txParents #-}
txParents :: (MempoolEngine p) => Tx -> p -> [Entry]
txParents tx p = mapMaybe (`lookupTxid` p) (Set.toAscList (Set.fromList [i.outpoint.hash | i <- tx.inputs]))
