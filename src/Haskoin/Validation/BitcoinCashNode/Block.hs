{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Block
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The rules of a block of Bitcoin Cash, as Bitcoin Cash Node 29.2.0
-- enforces them since the upgrade of May 2026, scripts included.
--
-- 'validateBlock' applies, in the order of the node:
--
-- 1. 'checkBlock' (@CheckBlock@ of @validation.cpp@): the merkle root and
--    its mutation (CVE-2012-2459), a coinbase first and only first, the
--    size against the cap of 2 GB, and the rules of each transaction alone.
-- 2. 'contextualCheckBlock' (@ContextualCheckBlock@): the canonical order of
--    transactions (CTOR), each transaction final at the median time past of
--    the parent and of the minimum size and version, and the height at the
--    start of the coinbase script (BIP 34).
-- 3. 'connectBlock' (the parts of @ConnectBlock@ that run no script): the
--    size against the limit of the block, which the adaptive block size
--    limit ("Haskoin.Validation.BitcoinCashNode.Abla") gives from the state
--    of the parent, BIP 30 where the network checks it, the coins spent,
--    the CashTokens rules, BIP 68, and the coinbase worth no more than the
--    subsidy and the fees.
-- 4. 'finishBlock': the script of every input with the flags of a block
--    ('blockFlagsAt'), and the signature checks against 'maxTxSigChecks'
--    for each transaction and 'maxBlockSigChecks' for the block. Any
--    failure there is @blk-bad-inputs@.
--
-- It returns the change to the coins and the state of the adaptive block
-- size limit after the block, which the caller keeps for the child.
--
-- The header is not checked here: proof of work, difficulty, time and
-- version are the rules of "Haskoin.Block.Headers", which a caller applies
-- when it connects the header, before the block.
--
-- = The scripts, in parallel or not
--
-- The node queues the script of every input while it connects the block,
-- runs them on all its cores, and waits for them only after it has checked
-- the coinbase amount; so 'BlockCoinbaseAmount' comes before any script
-- failure. The script of one input depends on nothing but its transaction
-- and the coins that transaction spends, so it is a pure value here:
-- 'checkBlockRules' does steps 1 to 3, 'scriptChecks' gives the script
-- check of every input as a lazy list of independent 'Either' values, and
-- 'finishBlock' folds their results in the order of the block. A caller
-- with several cores can force the elements of 'scriptChecks' in parallel
-- (with 'GHC.Conc.par', or 'Control.Concurrent.forkIO' and
-- 'Control.Exception.evaluate') before 'finishBlock', and gets the same
-- answer as 'validateBlock', which forces them one by one.
--
-- = The script cache
--
-- The node does not run again the scripts of a transaction that it has
-- already checked with the same flags, most often in its mempool: its
-- script cache keeps the transaction and its count of signature checks.
-- 'validateBlockCached' takes such a cache ('ScriptCache'), with the same
-- effect: the scripts of those transactions are not run, and their counts
-- are taken as the node takes them from its cache, while the block is
-- connected.
--
-- = Coins made and spent in the same block
--
-- Since the canonical order, a transaction may spend an output of a
-- transaction that comes after it in the block. The node handles that by
-- adding every output of the block to its view of the coins first, and
-- spending the inputs after, transaction by transaction. This module does
-- the same, so a block in either order is applied alike. The caller's
-- 'UtxoView' only needs the coins of earlier blocks; the result gives the
-- net change: coins of earlier blocks spent, and new coins left unspent.
-- On a network that checks BIP 30 (regtest, see below), the view is also
-- asked for the outputs of the block, which must answer 'Nothing' unless
-- an earlier coin of the same outpoint is unspent.
-- Outputs that no input can ever spend ('isUnspendable') are not coins, as
-- in the node.
--
-- = The rules that regtest starts late
--
-- On its regtest, Bitcoin Cash Node starts some rules of today at heights
-- of its own (@CRegTestParams@ of @chainparams.cpp@), which 'lateRules' of
-- the network holds: below @CSVHeight@ a block is not held to BIP 68,
-- compares lock times with its own timestamp instead of the median time
-- past of its parent, and runs @OP_CHECKSEQUENCEVERIFY@ as a no-op; below
-- @BIP65Height@ it runs @OP_CHECKLOCKTIMEVERIFY@ as a no-op; below
-- @BIP66Height@ it has no flag of strict DER signatures; below
-- @BIP34Height@ (never, there) its coinbase need not start with its
-- height. This module does the same, so that its verdict on a regtest
-- block is the node's at every height. On every other network 'lateRules'
-- is 'Nothing', and every rule applies.
--
-- = BIP 30
--
-- The node no longer checks BIP 30 on any public network: past the block
-- of BIP 34 no transaction can repeat the id of another. Nor does this
-- module there. It does on regtest, where the node checks it on every
-- block (the field 'bip30' of 'lateRules'): no coinbase has to hold its
-- height there, so two blocks can have the same coinbase, and the second
-- is refused while the first is unspent (@bad-txns-BIP30@). What remains
-- elsewhere is the node's refusal to add an output that is already among
-- the coins it holds in memory (@tx-duplicate@), which in practice only a
-- transaction repeated in the same block reaches, and the canonical order
-- refuses that first.
module Haskoin.Validation.BitcoinCashNode.Block
  ( -- * Errors
    BlockError (..),
    blockRejectReason,

    -- * The block
    validateBlock,
    validateBlockCached,
    BlockValid (..),

    -- * The block in steps
    ScriptCache,
    noScriptCache,
    checkBlockRules,
    BlockResult (..),
    TxScripts (..),
    scriptChecks,
    finishBlock,
    checkBlock,
    contextualCheckBlock,
    connectBlock,

    -- * Blocks below the anchor
    BlockChanges (..),
    applyBlockBelowAnchor,

    -- * The rules that regtest starts late
    blockFlagsAt,
    csvActive,
    cltvActive,
    coinbaseHeightRequired,
    bip30Checked,

    -- * Parts
    blockSize,
    blockMerkleRoot,
    blockSubsidy,
    coinbaseHeightPrefix,
    maxBlockSigChecks,
    blockMaxBytesMaxSigChecksRatio,
    minTransactionSize,
  )
where

import Control.Monad (forM_, unless, when)
import Data.Bits (complement, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (isJust)
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Word (Word64)
import Haskoin.Block.Common (Block (..), BlockHeader (..), BlockHeight)
import Haskoin.Crypto.Hash (Hash256)
import Haskoin.Network.Data (LateRules (..), Network (..))
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash (..), TxIn (..))
import Haskoin.Validation.BitcoinCashNode.Interpreter
  ( ScriptError,
    ScriptFlags,
    ScriptMetrics (..),
    blockFlags,
  )
import Haskoin.Validation.BitcoinCashNode.Interpreter.Flags
  ( noFlags,
    verifyCheckLockTimeVerify,
    verifyCheckSequenceVerify,
    verifyDerSig,
  )
import Haskoin.Validation.BitcoinCashNode.Interpreter.Number (encodeNumber)
import Haskoin.Validation.BitcoinCashNode.Transaction
  ( ScriptInput,
    TxError (..),
    checkCoinbase,
    checkRegularTransaction,
    checkScriptInput,
    checkTxInputs,
    checkTxTokens,
    contextualCheckTransaction,
    firstTokenHeight,
    isCoinbase,
    isUnspendable,
    lockingScript,
    maxTxSigChecks,
    rejectReason,
    scriptInputs,
    sequenceLocks,
    txId,
    txIdKey,
    txSize,
    valueOut,
  )
import Haskoin.Validation.BitcoinCashNode.Abla
  ( AblaState,
    blockAblaState,
    maxConsensusBlockSize,
    nextBlockLimit,
  )
import Haskoin.Validation.Amount (toMoney)
import Haskoin.Validation.Merkle (computeMerkleRoot)
import Haskoin.Validation.Common (ChainContext (..), Utxo (..), UtxoView)

-- | Why the node refuses a block. One constructor for each reject reason;
-- 'blockRejectReason' gives the string of the node.
data BlockError
  = -- | @bad-txnmrklroot@: the merkle root is not that of the header.
    BlockBadMerkleRoot
  | -- | @bad-txns-duplicate@: the merkle tree is mutated (CVE-2012-2459).
    BlockMutated
  | -- | @bad-cb-missing@: no transaction at all.
    BlockNoTransactions
  | -- | @bad-blk-length@: over the limit. Holds the limit.
    BlockLength !Word64
  | -- | A transaction breaks a rule: the reason of the transaction. Holds
    -- the index of the transaction in the block.
    BlockTx !Int !TxError
  | -- | @tx-duplicate@: a transaction twice in the block.
    BlockTxDuplicate !TxHash
  | -- | @tx-ordering@: transactions not in the canonical order. Holds the
    -- index of the first out of order.
    BlockTxOrdering !Int
  | -- | @bad-cb-height@: the coinbase script does not start with the
    -- height (BIP 34).
    BlockCoinbaseHeight
  | -- | @bad-txns-BIP30@: a transaction makes an output that is already an
    -- unspent coin, on a network that checks it ('bip30Checked'). Holds the
    -- index of the transaction in the block.
    BlockBip30 !Int
  | -- | @bad-txns-accumulated-fee-outofrange@
    BlockAccumulatedFeeOutOfRange
  | -- | @bad-cb-amount@: the coinbase pays more than the subsidy and the
    -- fees. Holds what it pays and the most it may.
    BlockCoinbaseAmount !Integer !Integer
  | -- | @blk-bad-inputs@: the script of an input fails with the flags of
    -- a block. Holds the index of the transaction in the block, the index
    -- of the input, and the error. The node runs the scripts of a block in
    -- parallel and does not say which failed; the indexes are those of
    -- the first failure in the order of the block.
    BlockBadInputs !Int !Int !ScriptError
  | -- | @blk-bad-inputs@: a transaction over 'maxTxSigChecks' signature
    -- checks. Holds its index in the block.
    BlockTxSigChecks !Int
  | -- | @blk-bad-inputs@: the block over 'maxBlockSigChecks'.
    BlockSigChecks
  | -- | @too-many-sigchecks@: a transaction of the script cache (see
    -- 'ScriptCache') over 'maxTxSigChecks' signature checks, the block
    -- not yet over its limit. Holds its index in the block. Only
    -- 'validateBlockCached' gives it, as only the node's script cache
    -- does: a caller that hands a count over the limit gets what the node
    -- would answer.
    BlockTooManySigChecks !Int
  deriving (Eq, Show)

-- | The reject reason of the node.
blockRejectReason :: BlockError -> Text
blockRejectReason = \case
  BlockBadMerkleRoot -> "bad-txnmrklroot"
  BlockMutated -> "bad-txns-duplicate"
  BlockNoTransactions -> "bad-cb-missing"
  BlockLength _ -> "bad-blk-length"
  BlockTx _ e -> rejectReason e
  BlockTxDuplicate _ -> "tx-duplicate"
  BlockTxOrdering _ -> "tx-ordering"
  BlockCoinbaseHeight -> "bad-cb-height"
  BlockBip30 _ -> "bad-txns-BIP30"
  BlockAccumulatedFeeOutOfRange -> "bad-txns-accumulated-fee-outofrange"
  BlockCoinbaseAmount _ _ -> "bad-cb-amount"
  BlockBadInputs {} -> "blk-bad-inputs"
  BlockTxSigChecks _ -> "blk-bad-inputs"
  BlockSigChecks -> "blk-bad-inputs"
  BlockTooManySigChecks _ -> "too-many-sigchecks"

-- | @BLOCK_MAXBYTES_MAXSIGCHECKS_RATIO@
blockMaxBytesMaxSigChecksRatio :: Word64
blockMaxBytesMaxSigChecksRatio = 141

-- | @GetMaxBlockSigChecksCount@: the signature checks a block may hold,
-- given its size limit (not its size).
maxBlockSigChecks :: Word64 -> Word64
maxBlockSigChecks limit = limit `quot` blockMaxBytesMaxSigChecksRatio

-- | @MIN_TRANSACTION_SIZE@: the size of an empty transaction, 10 bytes,
-- which the node uses to refuse at once a block of too many transactions.
minTransactionSize :: Word64
minTransactionSize = 10

-- | The size of a block as the node writes it.
blockSize :: Block -> Word64
blockSize b = 80 + varIntSize (length b.txs) + sum (map (fromIntegral . txSize) b.txs)
  where
    varIntSize :: Int -> Word64
    varIntSize n
      | n < 0xfd = 1
      | n <= 0xffff = 3
      | toInteger n <= 0xffffffff = 5
      | otherwise = 9

-- | @ComputeMerkleRoot@ of @consensus\/merkle.cpp@: the root over the ids of
-- the transactions, and whether some level pairs two equal hashes
-- (mutation). The root of no transaction is zero, as in the node.
blockMerkleRoot :: [Tx] -> (Hash256, Bool)
blockMerkleRoot txs = computeMerkleRoot (map ((.get) . txId) txs)

-- | @CheckBlockSize@: at most this many bytes, with the quick refusal of a
-- block of too many transactions first.
checkBlockSize :: Word64 -> Block -> Either BlockError Word64
checkBlockSize limit b = do
  when (toInteger (length b.txs) * toInteger minTransactionSize > toInteger limit) $
    Left (BlockLength limit)
  let size = blockSize b
  when (size > limit) $ Left (BlockLength limit)
  return size

-- | @CheckBlock@ of @validation.cpp@, without the proof of work: the
-- merkle root, then the coinbase and the rules of each transaction alone.
-- Returns the size of the block.
checkBlock :: Block -> Either BlockError Word64
checkBlock b = do
  let (root, mutated) = blockMerkleRoot b.txs
  when (root /= b.header.merkle) $ Left BlockBadMerkleRoot
  when mutated $ Left BlockMutated
  case b.txs of
    [] -> Left BlockNoTransactions
    coinbase : rest -> do
      size <- checkBlockSize maxConsensusBlockSize b
      either (Left . BlockTx 0) Right (checkCoinbase coinbase)
      forM_ (zip [1 ..] rest) $ \(i, tx) ->
        either (Left . BlockTx i) Right (checkRegularTransaction tx)
      return size

-- | The start of the coinbase script that BIP 34 asks for: the height,
-- pushed as @CScript() << height@ pushes it (@OP_1@ to @OP_16@ for small
-- heights), with the number written by the interpreter's 'encodeNumber'.
coinbaseHeightPrefix :: BlockHeight -> ByteString
coinbaseHeightPrefix h
  | h == 0 = B.singleton 0x00
  | h <= 16 = B.singleton (0x50 + fromIntegral h)
  | otherwise = B.cons (fromIntegral (B.length num)) num
  where
    num = encodeNumber (toInteger h)

-- | Whether a block at this height is held to BIP 68, BIP 112 and BIP 113:
-- from @CSVHeight@ of 'lateRules', on every network without them.
csvActive :: Network -> BlockHeight -> Bool
csvActive net height = maybe True (\r -> height >= r.csvHeight) net.lateRules

-- | Whether a block at this height runs @OP_CHECKLOCKTIMEVERIFY@ (BIP 65):
-- from @BIP65Height@ of 'lateRules', on every network without them.
cltvActive :: Network -> BlockHeight -> Bool
cltvActive net height = maybe True (\r -> height >= r.cltvHeight) net.lateRules

-- | Whether the coinbase of a block at this height must start with the
-- height (BIP 34): from @BIP34Height@ of 'lateRules', on every network
-- without them.
coinbaseHeightRequired :: Network -> BlockHeight -> Bool
coinbaseHeightRequired net height = maybe True (\r -> height >= r.coinbaseHeight) net.lateRules

-- | Whether a block is refused for an output that is already an unspent
-- coin (BIP 30): only where 'lateRules' says so, on regtest. The node
-- skips the check on the public networks above their BIP 34 block, and so
-- above their anchors.
bip30Checked :: Network -> Bool
bip30Checked net = maybe False (.bip30) net.lateRules

-- | @GetNextBlockScriptFlags@ of @validation.cpp@ for a block at this
-- height: 'blockFlags', without @SCRIPT_VERIFY_CHECKSEQUENCEVERIFY@ below
-- @CSVHeight@, @SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY@ below @BIP65Height@ and
-- @SCRIPT_VERIFY_DERSIG@ below @BIP66Height@ of 'lateRules'. 'blockFlags'
-- on every network without them.
blockFlagsAt :: Network -> BlockHeight -> ScriptFlags
blockFlagsAt net height = case net.lateRules of
  Nothing -> blockFlags
  Just r ->
    blockFlags
      .&. complement
        ( off r.csvHeight verifyCheckSequenceVerify
            .|. off r.cltvHeight verifyCheckLockTimeVerify
            .|. off r.derSigHeight verifyDerSig
        )
  where
    off from flag
      | height >= from = noFlags
      | otherwise = flag

-- | @ContextualCheckBlock@ of @validation.cpp@: the canonical order of the
-- transactions after the coinbase, each transaction against the height and
-- the median time past of the context, and the height in the coinbase.
-- Below the heights of 'lateRules' of the network (regtest only), lock
-- times are compared with the timestamp of the block ('csvActive') and the
-- coinbase need not hold the height ('coinbaseHeightRequired'), as in the
-- node.
contextualCheckBlock :: Network -> ChainContext -> Block -> Either BlockError ()
contextualCheckBlock net ctx b = do
  go Nothing (zip [0 ..] b.txs)
  when (coinbaseHeightRequired net ctx.height) $ case b.txs of
    coinbase : _
      | i : _ <- coinbase.inputs ->
          unless (coinbaseHeightPrefix ctx.height `B.isPrefixOf` i.script) $
            Left BlockCoinbaseHeight
    _ -> Left BlockCoinbaseHeight
  where
    -- @nLockTimeCutoff@: the median time past of the parent from
    -- @CSVHeight@ on (BIP 113), the time of the block below it
    cutoff
      | csvActive net ctx.height = ctx
      | otherwise = ctx {medianTimePast = b.header.timestamp}
    go :: Maybe ByteString -> [(Int, Tx)] -> Either BlockError ()
    go _ [] = Right ()
    go prev ((i, tx) : rest) = do
      let key = txIdKey (txId tx)
      case prev of
        Just p
          | key == p -> Left (BlockTxDuplicate (txId tx))
          | key < p -> Left (BlockTxOrdering i)
        _ -> Right ()
      let prev' = case prev of
            Nothing | isCoinbase tx -> Nothing
            _ -> Just key
      either (Left . BlockTx i) Right (contextualCheckTransaction cutoff tx)
      go prev' rest

-- | @GetBlockSubsidy@: 50 coins, halved every 'halvingInterval' blocks.
blockSubsidy :: Network -> BlockHeight -> Word64
blockSubsidy net h
  | net.halvingInterval == 0 = 0
  | halvings >= 64 = 0
  | otherwise = (50 * 100000000) `shiftR` fromIntegral halvings
  where
    halvings = h `quot` net.halvingInterval

-- | What a block does to the coins: the net change.
data BlockChanges = BlockChanges
  { -- | coins of earlier blocks that the block spends, in the order of the
    -- inputs that spend them: remove them, and keep them to undo the block
    spent :: ![(OutPoint, Utxo)],
    -- | new coins that the block leaves unspent: add them, replacing any
    -- coin of the same outpoint (see 'applyBlockBelowAnchor')
    created :: ![(OutPoint, Utxo)]
  }
  deriving (Eq, Show)

-- | The scripts of one transaction of the block that are still to run.
data TxScripts = TxScripts
  { -- | the index of the transaction in the block
    txIndex :: !Int,
    -- | what the script check of each of its inputs needs, in order
    pending :: ![ScriptInput]
  }
  deriving (Eq, Show)

-- | What 'connectBlock' found: everything but the scripts.
data BlockResult = BlockResult
  { -- | the change to the coins
    changes :: !BlockChanges,
    -- | the fees of all transactions
    fees :: !Word64,
    -- | the size of the block, for the ABLA state of the block
    size :: !Word64,
    -- | the size limit the block was held to
    limit :: !Word64,
    -- | the flags of the scripts of the block ('blockFlagsAt')
    flags :: !ScriptFlags,
    -- | for each transaction but the coinbase and those of the script
    -- cache, in the order of the block, what the script check of each of
    -- its inputs needs
    scripts :: ![TxScripts],
    -- | the signature checks of the transactions of the script cache,
    -- already counted against the limit of the block
    cachedSigChecks :: !Int
  }
  deriving (Eq, Show)

-- | A valid block: what 'validateBlock' returns.
data BlockValid = BlockValid
  { -- | the change to the coins: remove 'spent', add 'created'
    changes :: !BlockChanges,
    -- | the fees of all transactions
    fees :: !Word64,
    -- | the size of the block, in bytes
    size :: !Word64,
    -- | the size limit the block was held to
    limit :: !Word64,
    -- | the signature checks of the block, those of the script cache
    -- included
    sigChecks :: !Int,
    -- | the state of the adaptive block size limit after this block, to
    -- keep with it and hand to 'validateBlock' for its child. 'Nothing'
    -- below the activation of the algorithm
    -- ('Haskoin.Validation.BitcoinCashNode.Abla.ablaActivationHeight').
    abla :: !(Maybe AblaState)
  }
  deriving (Eq, Show)

-- | The script cache of the node (@ScriptCacheKey@ with its count of
-- signature checks): for the id of a transaction whose scripts the caller
-- has already checked with the flags of the block ('blockFlagsAt') or
-- stricter ones, and the same coins, the number of signature checks they
-- made. 'Nothing' for any other transaction, whose
-- scripts are run. The flags of the mempool hold those of a block, and its
-- count of signature checks is the same, so a transaction that
-- 'Haskoin.Validation.BitcoinCashNode.Policy.acceptToMemoryPool' took may
-- be in it with the @sigChecks@ of its result.
type ScriptCache = TxHash -> Maybe Int

-- | The empty cache: every script is run.
noScriptCache :: ScriptCache
noScriptCache = const Nothing

-- | The coins of a block as the node holds them while it connects it.
data Pass = Pass
  { -- | every output of the block that is a coin
    made :: !(Map OutPoint Utxo),
    -- | every outpoint spent so far in the block
    used :: !(Set OutPoint),
    -- | coins of earlier blocks spent so far, last first
    spentRev :: ![(OutPoint, Utxo)]
  }

-- | @AddCoins@ for every transaction of the block, in order: a non-coinbase
-- output that is already among the outputs added is @tx-duplicate@; a
-- coinbase may overwrite, as the node lets it for the two duplicate
-- coinbases of 2010.
addOutputs :: BlockHeight -> [Tx] -> Either BlockError (Map OutPoint Utxo)
addOutputs height = go Map.empty
  where
    go :: Map OutPoint Utxo -> [Tx] -> Either BlockError (Map OutPoint Utxo)
    go !m [] = Right m
    go !m (tx : rest) = do
      let h = txId tx
          cb = isCoinbase tx
          outs =
            [ (OutPoint h (fromIntegral i), Utxo {output = o, height, coinbase = cb})
            | (i, o) <- zip [0 :: Integer ..] tx.outputs,
              not (isUnspendable (lockingScript o))
            ]
      when (not cb && any ((`Map.member` m) . fst) outs) $ Left (BlockTxDuplicate h)
      go (foldl (\acc (op, u) -> Map.insert op u acc) m outs) rest

-- | The view of the coins in the middle of the block: what is spent is
-- gone, the outputs of the block come before the coins of earlier blocks.
passView :: UtxoView -> Pass -> UtxoView
passView view p op
  | op `Set.member` p.used = Nothing
  | otherwise = case Map.lookup op p.made of
      Just u -> Just u
      Nothing -> view op

-- | @SpendCoins@: the inputs of a transaction, with the coins they spend.
spendInputs :: Pass -> Tx -> [Utxo] -> Pass
spendInputs p tx coins = foldl spend p (zip tx.inputs coins)
  where
    spend :: Pass -> (TxIn, Utxo) -> Pass
    spend acc (i, u) =
      let op = i.outpoint
          earlier
            | op `Map.member` acc.made = acc.spentRev
            | otherwise = (op, u) : acc.spentRev
       in acc {used = Set.insert op acc.used, spentRev = earlier}

finish :: Pass -> BlockChanges
finish p =
  BlockChanges
    { spent = reverse p.spentRev,
      created = [(op, u) | (op, u) <- Map.toList p.made, not (op `Set.member` p.used)]
    }

-- | The parts of @ConnectBlock@ of @validation.cpp@ that run no script,
-- after the size against the limit of the block (@CheckBlockSize@). The
-- view holds the coins of earlier blocks that the block spends. Call it
-- after 'checkBlock' and 'contextualCheckBlock', as 'checkBlockRules' does.
--
-- For a transaction of the script cache, @CheckInputs@ takes its count of
-- signature checks from the cache at once, in the loop over the
-- transactions: over 'maxTxSigChecks' it is 'BlockTooManySigChecks', and
-- when the count takes the block over 'maxBlockSigChecks', 'BlockSigChecks'.
-- The scripts of the other transactions are left in 'scripts'. The node
-- starts them on other threads at once, so that in the node their counts
-- may reach the limit of the block before a later transaction of the cache
-- is counted; here they are counted after all transactions, which gives
-- the same reject reason whenever the limit is crossed, but may give it
-- after another failure of the loop that the node, by chance of timing,
-- would not reach.
connectBlock ::
  ScriptCache ->
  Network ->
  ChainContext ->
  Word64 ->
  UtxoView ->
  Block ->
  Either BlockError BlockResult
connectBlock cache net ctx limit view b = do
  size <- checkBlockSize limit b
  when (bip30Checked net) $
    forM_ (zip [0 ..] b.txs) $ \(i, tx) ->
      let h = txId tx
       in when (any (\(n, _) -> isJust (view (OutPoint h n))) (zip [0 ..] tx.outputs)) $
            Left (BlockBip30 i)
  made <- addOutputs ctx.height b.txs
  (p, fees, scriptsRev, cachedTotal) <-
    loop (Pass made Set.empty []) 0 [] 0 (zip [0 ..] b.txs)
  case b.txs of
    coinbase : _ -> do
      let paid = valueOut coinbase
          reward = toInteger fees + toInteger (blockSubsidy net ctx.height)
      when (paid > reward) $ Left (BlockCoinbaseAmount paid reward)
    [] -> Left BlockNoTransactions
  return
    BlockResult
      { changes = finish p,
        fees,
        size,
        limit,
        flags = blockFlagsAt net ctx.height,
        scripts = reverse scriptsRev,
        cachedSigChecks = fromInteger cachedTotal
      }
  where
    firstHeight = firstTokenHeight net
    blockBudget = toInteger (maxBlockSigChecks limit)
    -- The fees are in 'moneyRange', which 'toMoney' checks as it makes
    -- them
    loop ::
      Pass ->
      Word64 ->
      [TxScripts] ->
      Integer ->
      [(Int, Tx)] ->
      Either BlockError (Pass, Word64, [TxScripts], Integer)
    loop p !fees acc !cached [] = Right (p, fees, acc, cached)
    loop p !fees acc !cached ((i, tx) : rest)
      | isCoinbase tx = do
          tag i (checkTxTokens firstHeight tx [])
          loop p fees acc cached rest
      | otherwise = do
          (coins, fee) <- tag i (checkTxInputs (passView view p) ctx.height tx)
          fees' <-
            maybe (Left BlockAccumulatedFeeOutOfRange) Right $
              toMoney (toInteger fees + toInteger fee)
          tag i (checkTxTokens firstHeight tx coins)
          -- @LOCKTIME_VERIFY_SEQUENCE@ from @CSVHeight@ on
          when (csvActive net ctx.height) $ tag i (sequenceLocks ctx tx coins)
          let p' = spendInputs p tx coins
          case cache (txId tx) of
            Just n -> do
              -- @TxSigCheckLimiter@, then @CheckInputsLimiter@ of the block;
              -- the second is not charged when the first refuses
              when (n > maxTxSigChecks) $ Left (BlockTooManySigChecks i)
              let cached' = cached + toInteger n
              when (cached' > blockBudget) $ Left BlockSigChecks
              loop p' fees' acc cached' rest
            Nothing ->
              loop p' fees' (TxScripts i (scriptInputs tx coins) : acc) cached rest
    tag :: Int -> Either TxError a -> Either BlockError a
    tag i = either (Left . BlockTx i) Right

-- | Every rule of a block that runs no script, in the order of the node:
-- 'checkBlock', 'contextualCheckBlock', then 'connectBlock'. Takes the
-- script cache, the network, the context of the block (its height, the
-- median time past of its parent), the size limit of the block (from
-- 'Haskoin.Validation.BitcoinCashNode.Abla.nextBlockLimit'), and the coins
-- of earlier blocks that it spends. Go on with 'scriptChecks' and
-- 'finishBlock'.
checkBlockRules ::
  ScriptCache ->
  Network ->
  ChainContext ->
  Word64 ->
  UtxoView ->
  Block ->
  Either BlockError BlockResult
checkBlockRules cache net ctx limit view b = do
  _ <- checkBlock b
  contextualCheckBlock net ctx b
  connectBlock cache net ctx limit view b

-- | The script check of every input still to run, with the flags of the
-- block ('flags'), in the order of 'scripts': one list for each
-- t'TxScripts', one value for each input. Each value is independent of the others and computed only
-- when forced, so a caller may force them in parallel; 'finishBlock' reads
-- them in order.
scriptChecks :: BlockResult -> [[Either ScriptError ScriptMetrics]]
scriptChecks r = [map (checkScriptInput r.flags) t.pending | t <- r.scripts]

-- | The end of @ConnectBlock@: the results of the script checks, in the
-- order of 'scriptChecks', with the signature checks counted input by input
-- against 'maxTxSigChecks' for the transaction and 'maxBlockSigChecks' for
-- the block, after those of the script cache. The first failure in the
-- order of the block is the one returned; all are @blk-bad-inputs@, as the
-- node, whose checks run in parallel, does not say which came first.
-- Returns the signature checks of the block.
finishBlock :: BlockResult -> [[Either ScriptError ScriptMetrics]] -> Either BlockError Int
finishBlock r results =
  go (toInteger (maxBlockSigChecks r.limit) - toInteger r.cachedSigChecks) (zip r.scripts results)
  where
    go :: Integer -> [(TxScripts, [Either ScriptError ScriptMetrics])] -> Either BlockError Int
    go !remaining [] = Right (fromInteger (toInteger (maxBlockSigChecks r.limit) - remaining))
    go !remaining ((t, rs) : rest) = do
      remaining' <- inputs t.txIndex (toInteger maxTxSigChecks) remaining (zip [0 ..] rs)
      go remaining' rest
    inputs :: Int -> Integer -> Integer -> [(Int, Either ScriptError ScriptMetrics)] -> Either BlockError Integer
    inputs _ _ !blockLeft [] = Right blockLeft
    inputs ti !txLeft !blockLeft ((ii, res) : rest) = case res of
      Left e -> Left (BlockBadInputs ti ii e)
      Right m -> do
        let n = toInteger m.sigChecks
        -- @CScriptCheck@: the limiter of the transaction, then that of the
        -- block, which is not charged when the first refuses
        when (txLeft - n < 0) $ Left (BlockTxSigChecks ti)
        when (blockLeft - n < 0) $ Left BlockSigChecks
        inputs ti (txLeft - n) (blockLeft - n) rest

-- | A whole block, scripts included, as the node connects it: steps 1 to 4
-- of the module header. Takes the network, the context of the block (its
-- height, the median time past of its parent), the state of the adaptive
-- block size limit after the parent ('Nothing' below the activation of the
-- algorithm, where the limit is the default of the network), and the coins
-- of earlier blocks that it spends. Returns the change to the coins and
-- the state for the child.
validateBlock ::
  Network ->
  ChainContext ->
  Maybe AblaState ->
  UtxoView ->
  Block ->
  Either BlockError BlockValid
validateBlock = validateBlockCached noScriptCache

-- | 'validateBlock' with the script cache of the node: the transactions
-- for which the cache has a count are not run again (see 'ScriptCache').
validateBlockCached ::
  ScriptCache ->
  Network ->
  ChainContext ->
  Maybe AblaState ->
  UtxoView ->
  Block ->
  Either BlockError BlockValid
validateBlockCached cache net ctx parent view b = do
  let limit = nextBlockLimit net parent
  r <- checkBlockRules cache net ctx limit view b
  sigChecks <- finishBlock r (scriptChecks r)
  return
    BlockValid
      { changes = r.changes,
        fees = r.fees,
        size = r.size,
        limit,
        sigChecks,
        abla = blockAblaState net ctx.height parent r.size
      }

-- | Apply a block below the anchor, where no rule is checked but the
-- merkle root (and its mutation): the work of the header and the chain to
-- the anchor vouch for the rest. The coins are handled as 'connectBlock'
-- handles them, all outputs first, so a block in the old order (each
-- transaction after those it spends) and one in the canonical order are
-- applied alike, without knowing which it is. A coin that is not there is
-- still an error: the caller's view is missing it.
--
-- The two coinbases that repeat an earlier one (blocks 91842 and 91880 of
-- the main network repeat those of 91812 and 91722) are in 'created' like
-- any coin, and replace the earlier coin of the same outpoint when the
-- caller adds them, as they did in the node: the earlier coin is lost.
-- Undoing such a block removes the coin; the earlier one does not come
-- back, as it does not in the node.
applyBlockBelowAnchor :: BlockHeight -> UtxoView -> Block -> Either BlockError BlockChanges
applyBlockBelowAnchor height view b = do
  let (root, mutated) = blockMerkleRoot b.txs
  when (root /= b.header.merkle) $ Left BlockBadMerkleRoot
  when mutated $ Left BlockMutated
  made <- addOutputs height b.txs
  finish <$> go (Pass made Set.empty []) (zip [0 ..] b.txs)
  where
    go :: Pass -> [(Int, Tx)] -> Either BlockError Pass
    go p [] = Right p
    go p ((i, tx) : rest)
      | isCoinbase tx = go p rest
      | otherwise = do
          coins <- mapM (coin p i) tx.inputs
          go (spendInputs p tx coins) rest
    coin :: Pass -> Int -> TxIn -> Either BlockError Utxo
    coin p i input =
      maybe (Left (BlockTx i (TxInputsMissingOrSpent input.outpoint))) Right (passView view p input.outpoint)
