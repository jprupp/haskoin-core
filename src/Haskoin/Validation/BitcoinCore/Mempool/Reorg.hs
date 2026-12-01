{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Mempool.Reorg
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- What blocks do to the mempool, as Bitcoin Core 32.1 has it: a block
-- connected takes its transactions and their conflicts out of the pool
-- (@ConnectTip@ and @CTxMemPool::removeForBlock@); a block disconnected
-- gives its transactions back, to be judged again once the new chain is in
-- place (@DisconnectTip@, @DisconnectedBlockTransactions@ of
-- @kernel\/disconnected_transactions.cpp@, and
-- @Chainstate::MaybeUpdateMempoolForReorg@ of @validation.cpp@).
--
-- = A reorganisation, step by step
--
-- 1. Each block taken off the tip, last first, puts its transactions in a
--    t'DisconnectedTransactions' ('disconnectBlock'). It holds at most 20
--    MB; past that the transactions of the most recent blocks are dropped,
--    and their descendants leave the pool.
-- 2. Each block of the new chain is connected ('connectBlock'): its
--    transactions leave the pool and the disconnected set, with whatever
--    spends what they spend.
-- 3. 'maybeUpdateMempoolForReorg': the transactions left in the set go back
--    to the pool, the oldest first, judged as new ones but without the
--    limits of fee rate, TRUC and dust ('acceptToMemoryPool' with
--    @bypass_limits@). Those refused are removed with what descends from
--    them. Then every transaction of the pool is checked against the new
--    tip: its lock time, its relative lock times (with lock points
--    computed again when the block they were computed against left the
--    chain) and the maturity of the coinbase outputs it spends; those that
--    fail leave with their descendants. Then the pool is trimmed.
--
-- The TRUC rules are not applied in step 3, so a reorganisation can leave
-- shapes in the pool that they forbid, as in the node.
module Haskoin.Validation.BitcoinCore.Mempool.Reorg
  ( -- * Constants of the node
    maxDisconnectedTxPoolBytes,

    -- * Transactions of disconnected blocks
    DisconnectedTransactions,
    emptyDisconnected,
    disconnectedTransactions,
    disconnectedUsage,
    addTransactionsFromBlock,
    removeDisconnectedForBlock,
    txRecursiveUsage,

    -- * Blocks and the pool
    disconnectBlock,
    connectBlock,
    maybeUpdateMempoolForReorg,
    filterFinalAndMature,
    testLockPointValidity,
  )
where

import Data.Foldable (toList)
import Data.HashSet qualified as HashSet
import Data.Int (Int64)
import Data.Sequence (Seq)
import Data.Sequence qualified as Seq
import Data.ByteString qualified as B
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash, TxIn (..), TxOut (..), txHash)
import Haskoin.Validation.BitcoinCore.Mempool.Accept
import Haskoin.Validation.BitcoinCore.Mempool.Interface
import Haskoin.Validation.BitcoinCore.Transaction (coinbaseMaturity, inputWitnesses, isCoinBase, isFinalTx)
import Haskoin.Validation.Common (ChainContext (..), Utxo (..))

-- | @MAX_DISCONNECTED_TX_POOL_BYTES@: the memory that the transactions of
-- disconnected blocks may take.
maxDisconnectedTxPoolBytes :: Int64
maxDisconnectedTxPoolBytes = 20000000

-- | @DisconnectedBlockTransactions@: the transactions of the blocks taken
-- off the tip, the most recent first (the last transaction of the last
-- block disconnected is the first), and the memory they take as the node
-- counts it.
data DisconnectedTransactions = DisconnectedTransactions
  { queue :: !(Seq Tx),
    ids :: !(HashSet.HashSet TxHash),
    innerUsage :: !Int64,
    maxUsage :: !Int64
  }

-- | An empty set with a limit of memory ('maxDisconnectedTxPoolBytes' in
-- the node).
emptyDisconnected :: Int64 -> DisconnectedTransactions
emptyDisconnected = DisconnectedTransactions Seq.empty HashSet.empty 0

-- | The transactions, the most recent first.
disconnectedTransactions :: DisconnectedTransactions -> [Tx]
disconnectedTransactions d = toList d.queue

-- | @DynamicMemoryUsage@: the memory of the transactions, of the nodes of
-- the list and of the hash map by id. The node counts the buckets of its
-- hash map, which depend on how it grew; this counts one bucket for each
-- transaction, so the total is close to that of the node, not equal.
disconnectedUsage :: DisconnectedTransactions -> Int64
disconnectedUsage d = d.innerUsage + mapUsage + listUsage
  where
    n = fromIntegral (Seq.length d.queue)
    -- an unordered node of an id and a list iterator, and one bucket
    mapUsage = mallocUsage 48 * n + mallocUsage (8 * n)
    -- a list node of a shared pointer
    listUsage = mallocUsage 32 * n

-- | @memusage::MallocUsage@ on a 64-bit system.
mallocUsage :: Int64 -> Int64
mallocUsage 0 = 0
mallocUsage a = ((a + 31) `div` 16) * 16

-- | @RecursiveDynamicUsage(CTransactionRef)@ of @core_memusage.h@ on a
-- 64-bit system: the shared pointer and the transaction (128 bytes and a
-- counter of 24), its vectors of inputs (104 bytes each) and outputs (40
-- each), the scripts longer than the 28 bytes a script holds in place,
-- and the witness stacks and their items.
txRecursiveUsage :: Tx -> Int64
txRecursiveUsage tx =
  mallocUsage (128 + 24)
    + mallocUsage (104 * fromIntegral (length tx.inputs))
    + mallocUsage (40 * fromIntegral (length tx.outputs))
    + sum (map (\i -> script i.script) tx.inputs)
    + sum (map witness (inputWitnesses tx))
    + sum (map (\o -> script o.script) tx.outputs)
  where
    script s
      | B.length s > 28 = mallocUsage (fromIntegral (B.length s))
      | otherwise = 0
    witness stack =
      mallocUsage (24 * fromIntegral (length stack))
        + sum (map (mallocUsage . fromIntegral . B.length) stack)

-- | @AddTransactionsFromBlock@: put the transactions of a disconnected
-- block in the set, the last first, then drop the most recent while the
-- set takes more than its limit. Gives the transactions dropped.
addTransactionsFromBlock :: [Tx] -> DisconnectedTransactions -> (DisconnectedTransactions, [Tx])
addTransactionsFromBlock txs d0 = limit [] (foldl add d0 (reverse txs))
  where
    add d t =
      d
        { queue = d.queue Seq.|> t,
          ids = HashSet.insert (txHash t) d.ids,
          innerUsage = d.innerUsage + txRecursiveUsage t
        }
    -- each step drops one transaction, so the loop ends
    limit evicted d
      | disconnectedUsage d > d.maxUsage,
        t Seq.:<| rest <- d.queue =
          limit
            (t : evicted)
            d {queue = rest, ids = HashSet.delete (txHash t) d.ids, innerUsage = d.innerUsage - txRecursiveUsage t}
      | otherwise = (d, reverse evicted)

-- | @DisconnectedBlockTransactions::removeForBlock@: take out the
-- transactions of a block connected in the new chain.
removeDisconnectedForBlock :: [Tx] -> DisconnectedTransactions -> DisconnectedTransactions
removeDisconnectedForBlock txs d
  | Seq.null d.queue = d
  | otherwise =
      let gone = HashSet.intersection d.ids (HashSet.fromList (map txHash txs))
          (kept, removed) = Seq.partition (\t -> not (HashSet.member (txHash t) gone)) d.queue
       in d
            { queue = kept,
              ids = HashSet.difference d.ids gone,
              innerUsage = d.innerUsage - sum (fmap txRecursiveUsage removed)
            }

-- | The part of @DisconnectTip@ that touches the pool: the transactions of
-- the block go to the disconnected set, and those it drops for its limit
-- leave the pool with their descendants.
disconnectBlock :: (MempoolEngine p) => [Tx] -> (DisconnectedTransactions, p) -> (DisconnectedTransactions, p)
disconnectBlock txs (d, pool) =
  let (d', evicted) = addTransactionsFromBlock txs d
   in (d', foldl (\p t -> removeRecursive RemovedReorg t p) pool evicted)

-- | The part of @ConnectTip@ that touches the pool, at a time in seconds:
-- the transactions of the block and their conflicts leave the pool, and
-- the disconnected set. Gives the entries that left for being in the
-- block.
connectBlock ::
  (MempoolEngine p) =>
  Int64 ->
  [Tx] ->
  (DisconnectedTransactions, p) ->
  (DisconnectedTransactions, p, [PoolEntry])
connectBlock now txs (d, pool) =
  let (pool', removed) = removeForBlock now txs pool
   in (removeDisconnectedForBlock txs d, pool', removed)

-- | @TestLockPointValidity@: the block the lock points were computed
-- against is still in the chain.
testLockPointValidity :: AcceptContext -> LockPoints -> Bool
testLockPointValidity ctx lp = case lp.maxInputBlock of
  Just h -> ctx.blockHashAt lp.maxInputHeight == Just h
  Nothing -> False

-- | The filter of @MaybeUpdateMempoolForReorg@ (@filter_final_and_mature@)
-- on one entry of the pool, against the new tip: its lock time has passed,
-- its relative lock times have passed (with lock points computed again
-- when the old ones no longer hold), and the coinbase outputs it spends
-- outside the pool are mature.
filterFinalAndMature :: (MempoolEngine p) => AcceptContext -> p -> PoolEntry -> ReorgVerdict
filterFinalAndMature ctx pool entry
  | not (isFinalTx next.height (fromIntegral next.medianTimePast) entry.tx) = RemoveEntry
  | otherwise = case lockVerdict of
      RemoveEntry -> RemoveEntry
      v
        | entry.spendsCoinbase && any immature entry.tx.inputs -> RemoveEntry
        | otherwise -> v
  where
    next = ctx.chain
    lockVerdict
      | testLockPointValidity ctx entry.lockPoints =
          if checkSequenceLocksAtTip next entry.lockPoints then KeepEntry else RemoveEntry
      | otherwise =
          let view = mempoolView pool next.height mempty ctx.coins
           in case mapM (\i -> view i.outpoint) entry.tx.inputs >>= calculateLockPoints ctx entry.tx of
                Just lp | checkSequenceLocksAtTip next lp -> KeepWithLockPoints lp
                _ -> RemoveEntry
    immature :: TxIn -> Bool
    immature i
      | entryExists pool i.outpoint.hash = False
      | otherwise = case ctx.coins i.outpoint of
          Just coin -> coin.coinbase && toInteger next.height - toInteger coin.height < coinbaseMaturity
          Nothing -> False

-- | @MaybeUpdateMempoolForReorg@: give the transactions of the
-- disconnected set back to the pool, the oldest first, unless the flag
-- says not to (a failed reorganisation only removes); remove what is
-- refused with its descendants; link those that entered with their
-- children; remove what the new tip makes invalid; trim the pool. The
-- context is the new tip, and its time is that of the new entries.
maybeUpdateMempoolForReorg ::
  (MempoolEngine p) =>
  MempoolOptions ->
  AcceptContext ->
  Bool ->
  DisconnectedTransactions ->
  p ->
  (DisconnectedTransactions, p)
maybeUpdateMempoolForReorg opts ctx addToMempool d pool0 =
  let (pool1, updated) = foldl readd (pool0, []) (reverse (toList d.queue))
      pool2 = updateTransactionsFromBlock (reverse updated) pool1
      pool3 = removeForReorg (filterFinalAndMature ctx pool2) pool2
      pool4 = limitMempoolSize opts ctx.now pool3
   in (emptyDisconnected d.maxUsage, pool4)
  where
    readd (pool, updated) tx
      | not addToMempool || isCoinBase tx = (removeRecursive RemovedReorg tx pool, updated)
      | otherwise = case acceptToMemoryPool opts ctx True False pool tx of
          (Accepted {}, pool')
            | entryExists pool' (txHash tx) -> (pool', txHash tx : updated)
            | otherwise -> (pool', updated)
          (_, pool') -> (removeRecursive RemovedReorg tx pool', updated)
