{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- One entry to the validation of both chains: hand it a t'Network', and it
-- applies the rules of Bitcoin Core 32.1 or of Bitcoin Cash Node 29.2.0,
-- whichever the 'chain' of the network names.
--
-- The rules themselves are in the modules of each chain
-- ("Haskoin.Validation.BitcoinCore.Policy",
-- "Haskoin.Validation.BitcoinCore.Block",
-- "Haskoin.Validation.BitcoinCashNode.Policy",
-- "Haskoin.Validation.BitcoinCashNode.Block"), which a caller that follows
-- one chain may use directly, with every option they have. This module
-- adds what a program that follows any chain needs: one function for each
-- question, one type of result and of error, the choice between the two
-- sides of the anchor, and the state that the rules of a block carry from
-- one block to the next. See @doc\/validation\/README.md@ for the design.
--
-- = A transaction
--
-- 'validateTransaction' answers what the mempool of the node would answer
-- for a transaction whose inputs it knows, with the default relay policy:
-- the rules of relay, then the scripts. What needs a mempool (conflicts,
-- replacement, the fee rate of a full mempool) is left to the caller.
--
-- = A block
--
-- 'processBlock' connects a block to the coins. Below the anchor of the
-- network ("Haskoin.Validation.Anchor") it checks only the Merkle root and
-- applies the coins; at the anchor and above it validates the block in full.
-- The result holds what the caller writes to its set of coins, and keeps to
-- undo the block, a t'CoinChanges'; the fees; and the t'ChainState' to hand
-- to the next block.
--
-- The header must have been connected first with
-- 'Haskoin.Block.Headers.connectBlocks', which checks its work and pins the
-- anchor; nothing here checks the header again.
--
-- = The commitment to the coin set
--
-- Validation takes the coins from the caller, and the blocks below the
-- anchor are not validated in full, so a set of coins loaded from elsewhere
-- needs another proof. A network pins commitments to the coin set
-- ('Haskoin.Network.Data.utxoCommitments', see 'pinnedCommitment'): at the
-- parent of the anchor ('anchorParentHeight'), the set a caller starts from
-- to validate the anchor, and at sparse later heights. A caller checks a
-- snapshot with 'anchorStateFromSnapshot' or 'verifySnapshot', and, if it
-- chooses to carry the running hash of its set in the t'ChainState'
-- ('withUtxoHash'), 'processBlock' refuses a block at a pinned height after
-- which the set differs ('PinnedCommitmentMismatch'). The hash costs 10 to
-- 18 µs for each coin, so it is the caller's choice; without it nothing is
-- checked and nothing is slower. The section "Pinned commitments" of
-- @doc\/validation\/README.md@ says which heights, how the values are made,
-- and what a match proves.
--
-- = Where the chain stands
--
-- Validation is pure: the caller reads its coins and its headers first.
-- 'blockContext' and 'transactionContext' read from the header chain what
-- a block or a transaction needs: its height, the median time past of its
-- parent, and the median time past at each height from which a relative
-- lock time in seconds counts. Those heights depend on the coins spent, so
-- 'lockTimeHeights' names them from the view of the coins, the lookups run
-- in the monad of the store, and the t'ChainContext' that comes out is a
-- plain value.
--
-- = Not re-exported by "Haskoin"
--
-- "Haskoin" does not re-export this module, although none of its functions,
-- types or constructors has a name that "Haskoin" exports. Its records do
-- share field names with records that "Haskoin" exports: @height@ is a field
-- of t'ChainContext', of t'Utxo' and of 'Haskoin.Block.Headers.BlockNode'.
-- A program that imports "Haskoin" alone and writes
-- @BlockNode {height = ...}@, or updates or matches that field, without the
-- extension @DuplicateRecordFields@, would no longer compile. Import this
-- module on purpose, and use @DuplicateRecordFields@ (or qualify) in a module
-- that builds these records with both in scope. The modules of each chain
-- name their own types @BlockError@, @Policy@ and @TxError@: import those
-- qualified when both are used.
module Haskoin.Validation
  ( -- * The chain of a network
    ChainFamily (..),

    -- * Coins and chain facts
    Utxo (..),
    UtxoView,
    CoinChanges (..),
    ChainContext (..),

    -- * The anchor
    anchorHeight,
    anchorHash,
    isBelowAnchor,

    -- * Where the chain stands, from the header chain
    lockTimeHeights,
    chainContextAt,
    blockContext,
    transactionContext,

    -- * Errors
    InvalidTx (..),
    invalidTxReason,
    InvalidBlock (..),
    invalidBlockReason,
    isNodeBlockReason,

    -- * A transaction
    RelayPolicy (..),
    defaultRelayPolicy,
    AcceptedTx (..),
    AcceptedDetails (..),
    validateTransaction,
    validateTransactionWith,

    -- * The state of a chain between blocks
    ChainState,
    genesisState,
    anchorState,
    chainStateAbla,
    chainStateFromAbla,
    withUtxoHash,
    withoutUtxoHash,
    chainStateUtxoHash,
    undoBlockState,

    -- * A block
    ProcessedBlock (..),
    processBlock,
    KnownScripts,
    noKnownScripts,
    processBlockSkipping,
    processBlockParallel,

    -- * Hybrid validation
    -- $hybrid
    hybridDepth,
    ValidationLevel (..),
    validationLevel,
    processBlockHybrid,

    -- * A block in steps
    PreparedBlock,
    prepareBlock,
    preparedJobs,
    ScriptJob,
    forceScriptJob,
    finishPreparedBlock,

    -- * The commitment to the coin set
    UtxoHash,
    emptyUtxoHash,
    addCoin,
    removeCoin,
    hashCoins,
    hashUtxoMap,
    UtxoCommitment (..),
    utxoCommitment,
    commitmentToHex,
    hexToCommitment,
    pinnedCommitment,

    -- * A snapshot of the coin set
    anchorParentHeight,
    SnapshotError (..),
    verifySnapshot,
    anchorStateFromSnapshot,
  )
where

import Data.Bits ((.&.))
import Data.HashMap.Strict qualified as HashMap
import Data.HashSet qualified as HashSet
import Data.Map.Strict qualified as Map
import Data.Maybe (isJust)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Word (Word64)
import GHC.Conc (par, pseq)
import Haskoin.Block.Common (Block (..), BlockHash, BlockHeight, headerHash)
import Haskoin.Block.Headers (BlockHeaders, BlockNode (..), genesisBlock, getAncestorEither, mtp)
import Haskoin.Network.Data (ChainFamily (..), Network (..), UtxoCommitment (..), commitmentToHex, hexToCommitment)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxIn (..), TxOut (..), txHash, txWitnessHash)
import Haskoin.Validation.Anchor (anchorAblaState, anchorHash, anchorHeight, isBelowAnchor)
import Haskoin.Validation.BitcoinCashNode.Abla (AblaState, blockAblaState, nextBlockLimit)
import Haskoin.Validation.BitcoinCashNode.Block qualified as Cash
import Haskoin.Validation.BitcoinCashNode.Interpreter qualified as CashScript
import Haskoin.Validation.BitcoinCashNode.Policy qualified as CashPolicy
import Haskoin.Validation.BitcoinCashNode.Transaction qualified as CashTx
import Haskoin.Validation.BitcoinCore.Block qualified as Core
import Haskoin.Validation.BitcoinCore.Policy qualified as CorePolicy
import Haskoin.Validation.BitcoinCore.Transaction qualified as CoreTx
import Haskoin.Validation.Common (ChainContext (..), CoinChanges (..), Utxo (..), UtxoView)
import Haskoin.Validation.UtxoHash
  ( UtxoHash,
    addCoin,
    connectCoins,
    disconnectCoins,
    emptyUtxoHash,
    hashCoins,
    removeCoin,
    utxoCommitment,
  )
import Haskoin.Validation.UtxoMap (UtxoMap, utxoMapToList)

-- | The heights whose median time past the relative lock times in seconds
-- (BIP 68) of these transactions count from, for a block at this height (or
-- the next block, for transactions of the mempool): for each input of a
-- transaction of version 2 or more whose lock is in seconds, the height of
-- the coin it spends less one (0 for a coin of the genesis block). A coin
-- that the view does not know is taken to be made in the same block, at
-- this height; if it does not exist, validation refuses the transaction
-- anyway.
--
-- These are the heights at which 'medianTimeAt' of the t'ChainContext' must
-- answer: give them to 'chainContextAt'. A height may be named that a rule
-- does not need in the end (the lock of a transaction that is refused
-- first, the version of a transaction that Bitcoin Cash Node reads as
-- negative): reading one too many costs a lookup, never a wrong answer.
lockTimeHeights :: BlockHeight -> UtxoView -> [Tx] -> [BlockHeight]
lockTimeHeights height view txs =
  Set.toAscList . Set.fromList $
    [ if coinHeight == 0 then 0 else coinHeight - 1
    | tx <- txs,
      not (CoreTx.isCoinBase tx),
      tx.version >= 2,
      input <- tx.inputs,
      input.sequence .&. CoreTx.sequenceLocktimeDisableFlag == 0,
      input.sequence .&. CoreTx.sequenceLocktimeTypeFlag /= 0,
      let coinHeight = maybe height (.height) (view input.outpoint)
    ]

-- | Read from the header chain where it stands for a child of this block:
-- the height of the child, the median time past of the block, and the
-- median time past of the blocks of its chain at these heights (from
-- 'lockTimeHeights'). The lookups happen here, in the monad of the store;
-- 'medianTimeAt' of the result answers from what was read, and 'Nothing' at
-- any other height. A height above the block is left out. 'Left' when the
-- store lacks a block of the chain.
chainContextAt :: (BlockHeaders m) => BlockNode -> [BlockHeight] -> m (Either String ChainContext)
chainContextAt parent heights =
  mtp parent >>= \case
    Left e -> return (Left e)
    Right past -> fmap (context past) <$> times [] (filter (<= parent.height) heights)
  where
    context past found =
      let table = Map.fromList found
       in ChainContext
            { height = parent.height + 1,
              medianTimePast = past,
              medianTimeAt = \h -> Map.lookup h table
            }
    -- the median time past at each height, in order; the first block that
    -- the store lacks, or whose own median time past it cannot give, stops
    times acc [] = return (Right (reverse acc))
    times acc (h : hs) =
      getAncestorEither h parent >>= \case
        Left missing -> return (Left missing)
        Right Nothing -> return (Left ("The store has no block at height " <> show h))
        Right (Just node) ->
          mtp node >>= \case
            Left e -> return (Left e)
            Right t -> times ((h, t) : acc) hs

-- | 'chainContextAt' for a block whose parent is this node, with the heights
-- that the block needs, given the view of the coins it spends.
blockContext :: (BlockHeaders m) => BlockNode -> UtxoView -> Block -> m (Either String ChainContext)
blockContext parent view block = chainContextAt parent (lockTimeHeights (parent.height + 1) view block.txs)

-- | 'chainContextAt' for a transaction of the mempool, with the best block
-- of the chain, given the view of the coins it spends.
transactionContext :: (BlockHeaders m) => BlockNode -> UtxoView -> Tx -> m (Either String ChainContext)
transactionContext best view tx = chainContextAt best (lockTimeHeights (best.height + 1) view [tx])

-- | Why a transaction is refused, by the rules of the chain of the network.
data InvalidTx
  = -- | by Bitcoin Core
    InvalidBitcoinTx !CoreTx.TxError
  | -- | by Bitcoin Cash Node
    InvalidBitcoinCashTx !CashTx.TxError
  deriving (Eq, Show)

-- | The reject string of the node, such as @bad-txns-vin-empty@.
invalidTxReason :: InvalidTx -> Text
invalidTxReason e = case e of
  InvalidBitcoinTx t -> CoreTx.rejectReason t
  InvalidBitcoinCashTx t -> CashTx.rejectReason t

-- | Why a block is refused, by the rules of the chain of the network.
data InvalidBlock
  = -- | by Bitcoin Core
    InvalidBitcoinBlock !Core.BlockError
  | -- | by Bitcoin Cash Node
    InvalidBitcoinCashBlock !Cash.BlockError
  | -- | by this library, not by a node, and only for a caller that carries
    -- the hash of its coins ('withUtxoHash'): the network pins a
    -- commitment at the height of the block ('pinnedCommitment'), and the
    -- block is not the pinned one. Holds the height, the hash pinned and
    -- the hash of the block. The chain of the caller has left the chain
    -- whose coins were pinned, far below its tip.
    PinnedBlockMismatch !BlockHeight !BlockHash !BlockHash
  | -- | by this library, not by a node, and only for a caller that carries
    -- the hash of its coins: after the block at a pinned height, the set
    -- of the caller is not the pinned one. Holds the height, the
    -- commitment pinned and that of the set of the caller. The block may
    -- well be valid: what is wrong is the set the caller started from (a
    -- snapshot, a database), or a coin it changed since.
    PinnedCommitmentMismatch !BlockHeight !UtxoCommitment !UtxoCommitment
  deriving (Eq, Show)

-- | The reject string of the node, such as @bad-txnmrklroot@. For a refusal
-- of this library alone ('isNodeBlockReason' is 'False'), a string in the
-- same style that no node sends: @pinned-block-mismatch@,
-- @utxo-commitment-mismatch@.
invalidBlockReason :: InvalidBlock -> Text
invalidBlockReason e = case e of
  InvalidBitcoinBlock b -> CoreTx.rejectReason b
  InvalidBitcoinCashBlock b -> Cash.blockRejectReason b
  PinnedBlockMismatch {} -> "pinned-block-mismatch"
  PinnedCommitmentMismatch {} -> "utxo-commitment-mismatch"

-- | Is the refusal one the node of the chain gives? 'False' for the checks
-- of the pinned commitments, which no node makes, and on Bitcoin Cash for a
-- transaction refused because the caller did not give a fact the rules need
-- ('Haskoin.Validation.BitcoinCashNode.Transaction.isNodeReason'). A peer
-- should not be punished for a block refused for a reason that is not the
-- node's.
isNodeBlockReason :: InvalidBlock -> Bool
isNodeBlockReason e = case e of
  InvalidBitcoinBlock _ -> True
  InvalidBitcoinCashBlock (Cash.BlockTx _ t) -> CashTx.isNodeReason t
  InvalidBitcoinCashBlock _ -> True
  PinnedBlockMismatch {} -> False
  PinnedCommitmentMismatch {} -> False

-- | The settings of relay of both nodes. A network uses the one of its
-- chain; the other is ignored. One record for both, rather than one type for
-- each chain, so that a program that follows any network keeps one value.
data RelayPolicy = RelayPolicy
  { -- | the settings of Bitcoin Core
    bitcoin :: !CorePolicy.Policy,
    -- | the settings of Bitcoin Cash Node
    bitcoinCash :: !CashPolicy.Policy
  }
  deriving (Eq, Show)

-- | The defaults of both nodes, those of a node started with no option on
-- the main network. The nodes accept non-standard transactions by default
-- on some test networks; this policy refuses them everywhere, the safe
-- choice for a transaction to publish.
defaultRelayPolicy :: RelayPolicy
defaultRelayPolicy = RelayPolicy CorePolicy.defaultPolicy CashPolicy.defaultPolicy

-- | A transaction that the mempool of the node would take.
data AcceptedTx = AcceptedTx
  { -- | its fee, in satoshis
    fee :: !Word64,
    -- | the coin that each input spends, in order
    coins :: ![Utxo],
    -- | what the node of the chain found
    details :: !AcceptedDetails
  }
  deriving (Eq, Show)

-- | The result of the module of the chain, with what only that chain has:
-- the virtual size and the signature operation cost on Bitcoin, the
-- signature checks and the metrics of each script on Bitcoin Cash.
data AcceptedDetails
  = AcceptedOnBitcoin !CorePolicy.RelayResult
  | AcceptedOnBitcoinCash !CashPolicy.Accepted
  deriving (Eq, Show)

-- | 'validateTransactionWith' the 'defaultRelayPolicy'.
validateTransaction :: Network -> ChainContext -> UtxoView -> Tx -> Either InvalidTx AcceptedTx
validateTransaction = validateTransactionWith defaultRelayPolicy

-- | Whether the mempool of the node would take this transaction, as far as
-- that can be told without a mempool: the relay rules, then the script of
-- every input. 'Haskoin.Validation.BitcoinCore.Policy.acceptTransaction' on
-- Bitcoin, 'Haskoin.Validation.BitcoinCashNode.Policy.acceptToMemoryPool'
-- on Bitcoin Cash: their headers list the steps.
--
-- The context is that of the next block (see 'transactionContext'). The
-- view holds the coins of the chain and those of unconfirmed transactions
-- that the caller holds, the latter at the height of the next block.
validateTransactionWith :: RelayPolicy -> Network -> ChainContext -> UtxoView -> Tx -> Either InvalidTx AcceptedTx
validateTransactionWith policy net ctx view tx = case net.chain of
  Bitcoin -> do
    r <- either (Left . InvalidBitcoinTx) Right (CorePolicy.acceptTransaction policy.bitcoin ctx view tx)
    return AcceptedTx {fee = fromIntegral r.fee, coins = r.coins, details = AcceptedOnBitcoin r}
  BitcoinCash -> do
    r <- either (Left . InvalidBitcoinCashTx) Right (CashPolicy.acceptToMemoryPool policy.bitcoinCash net ctx view tx)
    return AcceptedTx {fee = r.fee, coins = r.coins, details = AcceptedOnBitcoinCash r}

-- | What the rules of a block carry from one block to the next, besides the
-- coins: on Bitcoin Cash, the state of the adaptive block size limit
-- ("Haskoin.Validation.BitcoinCashNode.Abla"); on Bitcoin, nothing. The
-- caller keeps the state that 'processBlock' returns for a block with that
-- block, and hands it to 'processBlock' for its child.
--
-- It may also carry, if the caller asks ('withUtxoHash'), the running
-- hash of the coin set ("Haskoin.Validation.UtxoHash"). Then 'processBlock'
-- and its variants update it with each block, below the anchor too, and at
-- a height where the network pins a commitment ('pinnedCommitment') they
-- refuse the block if the set differs ('PinnedCommitmentMismatch'). The
-- hash costs 10 to 18 µs for each coin spent or made, more than the rest of
-- the work of a block below the anchor, so it is a choice: without it,
-- nothing is checked and nothing costs more.
--
-- Opaque, so that a program can carry it without knowing the chain. It
-- starts at the genesis block ('genesisState'), or at the anchor
-- ('anchorState', 'anchorStateFromSnapshot') for a caller that starts from a
-- snapshot of the coins there. 'chainStateAbla' and 'chainStateFromAbla'
-- store and restore the state of the limit; 'chainStateUtxoHash' and
-- 'withUtxoHash' the hash, which has a 'Data.Bytes.Serial.Serial' instance.
data ChainState = ChainState !(Maybe AblaState) !(Maybe UtxoHash)
  deriving (Eq, Show)

-- | The state after the genesis block. On Bitcoin Cash the adaptive block
-- size limit starts at the genesis block of regtest, so its state there is
-- the initial one; elsewhere it starts later, and there is none yet. No
-- hash of the coins: add @'emptyUtxoHash' net@ with 'withUtxoHash' to carry
-- one from the genesis block (whose coinbase is no coin).
genesisState :: Network -> ChainState
genesisState net = case net.chain of
  Bitcoin -> ChainState Nothing Nothing
  BitcoinCash -> ChainState (blockAblaState net 0 Nothing (Cash.blockSize (genesisBlock net))) Nothing

-- | The state after the parent of the anchor: what 'processBlock' takes to
-- validate the anchor, for a caller whose coins are those of the chain up
-- to that parent. Where the anchor is the genesis block, the state after
-- it, to validate block 1 ('genesisState'). 'Nothing' on a network of
-- Bitcoin Cash whose state at the anchor the library does not know (see
-- 'Haskoin.Validation.Anchor.anchorAblaState'): the caller replays its
-- chain, or gives the state with 'chainStateFromAbla'. No hash of the
-- coins: 'anchorStateFromSnapshot' checks a snapshot and adds its hash.
anchorState :: Network -> Maybe ChainState
anchorState net
  | anchorHeight net == 0 = Just (genesisState net)
  | otherwise = case net.chain of
      Bitcoin -> Just (ChainState Nothing Nothing)
      BitcoinCash -> (\s -> ChainState (Just s) Nothing) <$> anchorAblaState net

-- | The state of the adaptive block size limit within, 'Nothing' on
-- Bitcoin, and on Bitcoin Cash before the activation of the algorithm.
chainStateAbla :: ChainState -> Maybe AblaState
chainStateAbla (ChainState s _) = s

-- | A state from that of the adaptive block size limit, as stored, without
-- a hash of the coins. On Bitcoin any state is the same: give 'Nothing'.
chainStateFromAbla :: Maybe AblaState -> ChainState
chainStateFromAbla s = ChainState s Nothing

-- | Carry this hash of the coin set from now on: it must be the hash of the
-- set after the block whose state this is (@'emptyUtxoHash' net@ after the
-- genesis block, 'hashCoins' of a snapshot, or a hash stored from
-- 'chainStateUtxoHash'). It replaces any hash the state carried.
withUtxoHash :: UtxoHash -> ChainState -> ChainState
withUtxoHash h (ChainState s _) = ChainState s (Just h)

-- | Stop carrying the hash: 'processBlock' then checks no pinned
-- commitment and costs nothing more.
withoutUtxoHash :: ChainState -> ChainState
withoutUtxoHash (ChainState s _) = ChainState s Nothing

-- | The hash of the coin set that the state carries, if any.
chainStateUtxoHash :: ChainState -> Maybe UtxoHash
chainStateUtxoHash (ChainState _ h) = h

-- | Undo a block: the state to hand again to a child of its parent, with
-- the hash carried back to the set before the block. Takes the height and
-- hash of the block, its t'CoinChanges' (from its t'ProcessedBlock'), the
-- state kept with its parent, and the state after the block. The state of
-- the adaptive block size limit cannot be computed backwards, so it comes
-- from the state of the parent; the hash comes from the state after the
-- block, with the block taken out
-- ('Haskoin.Validation.UtxoHash.disconnectCoins'). A caller that kept the
-- state of the parent with its hash needs only that state; this lets one
-- keep the states without their hash (769 bytes for MuHash3072) and carry
-- one hash down a reorganisation.
undoBlockState :: BlockHeight -> BlockHash -> CoinChanges -> ChainState -> ChainState -> ChainState
undoBlockState height hash changes (ChainState parent _) (ChainState _ carried) =
  ChainState parent (disconnectCoins height hash changes <$> carried)

-- | A block connected to the coins.
data ProcessedBlock = ProcessedBlock
  { -- | what to do to the coins, and to undo
    changes :: !CoinChanges,
    -- | the fees of its transactions, in satoshis
    fees :: !Word64,
    -- | the state to hand to 'processBlock' for its child
    state :: !ChainState,
    -- | whether every rule of the block was checked, its scripts included:
    -- @'level' == 'AllRules'@. 'False' below the anchor, and for a block
    -- whose scripts 'processBlockHybrid' did not run
    validated :: !Bool,
    -- | which checks were made: see t'ValidationLevel'
    level :: !ValidationLevel
  }
  deriving (Eq, Show)

-- | Connect a block to the coins, as the node of the chain of the network
-- connects a block that extends its best chain.
--
-- * The genesis block changes nothing, as in the nodes: its coinbase cannot
--   be spent.
-- * Below the anchor ('isBelowAnchor' at the height of the context): its
--   Merkle root is checked, so that its transactions are those of its
--   header, and its coins are applied: every input must spend a coin of
--   the view or of the block. No other rule is checked: the work of the
--   chain that reaches the anchor vouches for it.
-- * At the anchor and above: every rule of a block, the scripts included,
--   in the order of the node, so that the reason is the one the node gives.
--   On the regtest of Bitcoin Cash, the rules that the node starts late
--   apply from its heights ('Haskoin.Network.Data.lateRules').
--
-- Takes the network, the state after the parent, the context of the block
-- (its height and the median time past of its parent, from 'blockContext'),
-- and a view of the coins of earlier blocks that it spends. On Bitcoin and
-- on the regtest of Bitcoin Cash the view must also answer 'Nothing' for
-- the outputs that the block makes, unless they are unspent (BIP 30; a
-- t'Haskoin.Validation.UtxoMap.UtxoMap' does).
processBlock :: Network -> ChainState -> ChainContext -> UtxoView -> Block -> Either InvalidBlock ProcessedBlock
processBlock = processBlockSkipping noKnownScripts

-- | The transactions whose scripts the caller has verified already with the
-- flags of a block, most often when they entered its mempool, as the script
-- cache of the node knows them: for such a transaction, the number of its
-- signature checks; 'Nothing' for any other, whose scripts are run.
--
-- On Bitcoin the number is not used, and a transaction must be known by its
-- witness id: its witness is part of what was verified. On Bitcoin Cash the
-- number is that of 'Haskoin.Validation.BitcoinCashNode.Policy.Accepted'
-- (@sigChecks@), which counts against the limit of the block. A transaction
-- that 'validateTransaction' took passed the flags of relay, which hold
-- those of a block.
type KnownScripts = Tx -> Maybe Int

-- | No transaction known: every script is run.
noKnownScripts :: KnownScripts
noKnownScripts = const Nothing

-- | 'processBlock' that does not run again the scripts of the transactions
-- that the caller knows (see 'KnownScripts').
processBlockSkipping ::
  KnownScripts ->
  Network ->
  ChainState ->
  ChainContext ->
  UtxoView ->
  Block ->
  Either InvalidBlock ProcessedBlock
processBlockSkipping known net st ctx view block =
  prepareBlock known net st ctx view block >>= finishPreparedBlock

-- | 'processBlockSkipping' with the script checks run in parallel, as
-- sparks of the runtime ('GHC.Conc.par'): one for each input. A program
-- built with @-threaded@ and run with @+RTS -N@ checks them on every core;
-- otherwise this is 'processBlockSkipping'. The result is the same.
processBlockParallel ::
  KnownScripts ->
  Network ->
  ChainState ->
  ChainContext ->
  UtxoView ->
  Block ->
  Either InvalidBlock ProcessedBlock
processBlockParallel known net st ctx view block = do
  p <- prepareBlock known net st ctx view block
  foldr (\j rest -> forceScriptJob j `par` rest) () (preparedJobs p) `pseq` finishPreparedBlock p

-- | A block whose rules have been checked but its scripts: 'prepareBlock'
-- makes it, 'finishPreparedBlock' runs or reads its script checks. Between
-- the two, a caller may force the 'preparedJobs' in parallel by any means
-- (threads with 'Control.Exception.evaluate', sparks), and
-- 'finishPreparedBlock' reads their results instead of computing them
-- again.
data PreparedBlock = PreparedBlock
  { processed :: !ProcessedBlock,
    -- | lazy: the checks are computed when read
    pending :: Pending,
    -- | lazy: the check of a pinned commitment, made after the scripts
    pinned :: Either InvalidBlock ()
  }

-- | The script checks of a block, as the module of its chain gives them.
data Pending
  = NoScripts
  | BitcoinScripts [CoreTx.ScriptCheck]
  | BitcoinCashScripts Cash.BlockResult [[Either CashScript.ScriptError CashScript.ScriptMetrics]]

-- | The check of the script of one input, computed when forced.
data ScriptJob
  = BitcoinJob CoreTx.ScriptCheck
  | BitcoinCashJob (Either CashScript.ScriptError CashScript.ScriptMetrics)

-- | Compute a check. Its result is kept, and 'finishPreparedBlock' reads it.
forceScriptJob :: ScriptJob -> ()
forceScriptJob j = case j of
  BitcoinJob c -> c.result `seq` ()
  BitcoinCashJob r -> r `seq` ()

-- | The script checks of a prepared block, one for each input whose script
-- is still to run, in the order of the block. None below the anchor.
preparedJobs :: PreparedBlock -> [ScriptJob]
preparedJobs p = case p.pending of
  NoScripts -> []
  BitcoinScripts cs -> map BitcoinJob cs
  BitcoinCashScripts _ rs -> map BitcoinCashJob (concat rs)

-- | Every rule of 'processBlockSkipping' but the scripts. A refusal here is
-- the refusal of the block; a block that passes is valid when its script
-- checks pass too ('finishPreparedBlock').
prepareBlock ::
  KnownScripts ->
  Network ->
  ChainState ->
  ChainContext ->
  UtxoView ->
  Block ->
  Either InvalidBlock PreparedBlock
prepareBlock known net (ChainState parent carried) ctx view block = do
  (done, pending) <- prepareRules known net parent ctx view block
  let hash = headerHash block.header
  return $ case carried of
    Nothing -> PreparedBlock done pending (Right ())
    Just h ->
      let h' = connectCoins ctx.height hash done.changes h
          tracked = ProcessedBlock done.changes done.fees (withUtxoHash h' done.state) done.validated done.level
       in PreparedBlock tracked pending (checkPinned net ctx.height hash h')

-- | Whether the set after the block at this height, of this hash, is the
-- one the network pins there, if it pins one.
checkPinned :: Network -> BlockHeight -> BlockHash -> UtxoHash -> Either InvalidBlock ()
checkPinned net height hash h = case pinnedCommitment net height of
  Nothing -> Right ()
  Just (pinnedHash, pinned)
    | pinnedHash /= hash -> Left (PinnedBlockMismatch height pinnedHash hash)
    | ours /= pinned -> Left (PinnedCommitmentMismatch height pinned ours)
    | otherwise -> Right ()
  where
    ours = utxoCommitment h

-- | The rules of 'prepareBlock', with the state of the adaptive block size
-- limit after the parent; the state of the result carries no hash.
prepareRules ::
  KnownScripts ->
  Network ->
  Maybe AblaState ->
  ChainContext ->
  UtxoView ->
  Block ->
  Either InvalidBlock (ProcessedBlock, Pending)
prepareRules known net parent ctx view block
  | headerHash block.header == headerHash net.genesisHeader =
      Right (ProcessedBlock (CoinChanges [] []) 0 (genesisState net) True AllRules, NoScripts)
  | isBelowAnchor net ctx.height = case net.chain of
      Bitcoin -> do
        coins <- either (Left . InvalidBitcoinBlock) Right (Core.applyBlock view ctx.height block)
        let changes = CoinChanges coins.spent coins.created
            done = ProcessedBlock changes (feesBelowAnchor changes block) (ChainState Nothing Nothing) False CoinsOnly
        return (done, NoScripts)
      BitcoinCash -> do
        ch <- either (Left . InvalidBitcoinCashBlock) Right (Cash.applyBlockBelowAnchor ctx.height view block)
        let changes = CoinChanges ch.spent ch.created
            next = blockAblaState net ctx.height parent (Cash.blockSize block)
            done = ProcessedBlock changes (feesBelowAnchor changes block) (ChainState next Nothing) False CoinsOnly
        return (done, NoScripts)
  | otherwise = case net.chain of
      Bitcoin -> do
        r <- either (Left . InvalidBitcoinBlock) Right (Core.validateBlockWithoutScripts net ctx view block)
        let skip = HashSet.fromList [txWitnessHash t | t <- block.txs, isJust (known t)]
            changes = CoinChanges r.coins.spent r.coins.created
        return
          ( ProcessedBlock changes r.fees (ChainState Nothing Nothing) True AllRules,
            BitcoinScripts (Core.blockScriptChecks skip r)
          )
      BitcoinCash -> do
        let cached = Map.fromList [(txHash t, n) | t <- block.txs, Just n <- [known t]]
            limit = nextBlockLimit net parent
        r <-
          either (Left . InvalidBitcoinCashBlock) Right $
            Cash.checkBlockRules (`Map.lookup` cached) net ctx limit view block
        let changes = CoinChanges r.changes.spent r.changes.created
            next = blockAblaState net ctx.height parent r.size
        return
          ( ProcessedBlock changes r.fees (ChainState next Nothing) True AllRules,
            BitcoinCashScripts r (Cash.scriptChecks r)
          )

-- | The end of 'processBlockSkipping': the verdict of the script checks of
-- a prepared block, in the order of the block, as the node of the chain
-- gives it; then, for a caller that carries the hash of its coins, the
-- check of a pinned commitment; then the block. The refusals of the node
-- come first, so that a block that breaks a rule is refused for that rule.
finishPreparedBlock :: PreparedBlock -> Either InvalidBlock ProcessedBlock
finishPreparedBlock p = do
  case p.pending of
    NoScripts -> Right ()
    BitcoinScripts cs -> either (Left . InvalidBitcoinBlock) (const (Right ())) (Core.runScriptChecks cs)
    BitcoinCashScripts r rs -> either (Left . InvalidBitcoinCashBlock) (const (Right ())) (Cash.finishBlock r rs)
  p.pinned
  return p.processed

-- $hybrid
-- A program that imports a chain whose blocks are long buried (Haskoin
-- Store importing from the files of a node) may choose to run no script
-- where the chain itself vouches for them. The rule of this library, which
-- its owner set: __no validation of the scripts of a block under more than
-- 'hybridDepth' (100) blocks of valid proof of work__. Every other check
-- stays: such a block keeps its header chain and proof of work (checked
-- before, by 'Haskoin.Block.Headers.connectBlocks'), its Merkle root,
-- every rule of the block and of its transactions that runs no script (the
-- sizes, the coinbase, the lock times, the fees and the amounts, the
-- signature operations counted from the scripts on Bitcoin), the coin flow
-- (every input spends a coin that exists and is unspent), and the check of
-- a pinned commitment to the coin set for a caller that carries its hash.
-- 'validationLevel' says which checks apply to a block, and
-- 'processBlockHybrid' applies them.
--
-- __What it accepts that a fully validating node would not.__ A block,
-- buried under more than 100 blocks of the best valid header chain, whose
-- scripts would fail: a spend without a valid signature, or of a coin
-- whose script it does not satisfy. For that, miners with the majority of
-- the work would have had to build 100 blocks on a block that every node
-- refuses, at the cost of their rewards: the attack that the work of the
-- chain makes expensive, and that a node following this rule notices only
-- if it later sees a valid chain with more work. On Bitcoin Cash the limits
-- on signature checks of a transaction and of a block are counted while
-- the scripts run, so a buried block is not held to them either (no count
-- is taken from the caller's cache of scripts, so that the verdict does
-- not depend on it); on Bitcoin the limit on signature operations is
-- counted from the scripts without running them, and holds.
--
-- __How it compares with assumevalid.__ Bitcoin Core skips the scripts of
-- the blocks below a block named in its source (@-assumevalid@), when that
-- block is in the best header chain and buried under two weeks of work,
-- and its chain has the minimum work of the network; everything else is
-- checked. Its trust rests on the reviewers of the source, and it stops at
-- a fixed block. This rule names no block: it skips the scripts of every
-- block deep enough, so it follows the chain however long, and trusts only
-- the work on top of a block, 100 blocks (the maturity of a coinbase,
-- about 17 hours on Bitcoin) where assumevalid asks for a block that
-- reviewers saw and two weeks. It is weaker against a miner with the
-- majority of the work, and needs no release to move. Bitcoin Cash Node
-- has the same @-assumevalid@. Below the anchor this library checks less
-- again, the coins only (see 'processBlock').
--
-- The tip is that of the best header chain whose headers are valid, as the
-- caller's 'Haskoin.Block.Headers.connectBlocks' keeps it: not a height
-- that a peer claims. A chain of headers without the work would not bury
-- anything. The block must be on the chain of that tip: a block of another
-- branch is buried only by the blocks of its own branch.
--
-- __The minimum chain work.__ The work on top of a block vouches for it
-- only on a chain that has at least the minimum chain work of the network
-- ('Haskoin.Network.Data.minimumChainWork'), as Bitcoin Core and Bitcoin
-- Cash Node ask of their tip before they skip a script under
-- @-assumevalid@. A node that has not yet seen such a chain may be fed one
-- by its peers alone, and on Bitcoin Cash the difficulty of a branch from a
-- block of months ago falls to the minimum within a few blocks (aserti3-2d
-- halves it for every two days that its blocks are late), so that 100
-- blocks on top of a block cost nothing. Below the minimum chain work every
-- block above the anchor gets every rule.

-- | The depth beyond which the scripts of a block are not run by
-- 'processBlockHybrid': 100 blocks of valid proof of work on top of it.
hybridDepth :: BlockHeight
hybridDepth = 100

-- | Which checks a block gets, from the weakest to the strongest.
data ValidationLevel
  = -- | Below the anchor ('isBelowAnchor'): the Merkle root, and the coins
    -- applied (every input spends a coin that exists); no other rule. The
    -- work of the chain that reaches the anchor vouches for the rest.
    CoinsOnly
  | -- | At or above the anchor and under more than 'hybridDepth' blocks
    -- of a chain with the minimum chain work of the network:
    -- every rule of 'processBlock' but running the scripts, and on Bitcoin
    -- Cash the limits on signature checks, which are counted by running
    -- them. See the section "Hybrid validation".
    AllButScripts
  | -- | Every rule, the scripts included, in the order of the node.
    AllRules
  deriving (Eq, Ord, Show, Read, Enum, Bounded)

-- | The checks for a block at this height, given the tip of the best
-- valid header chain of the caller, a chain that holds the block:
-- 'CoinsOnly' below the anchor of the network; 'AllButScripts' at or above
-- it when more than 'hybridDepth' blocks are on top of the block (the tip
-- at least 101 above it) and the tip has at least the minimum chain work of
-- the network; 'AllRules' otherwise, a tip below the block included.
--
-- The depth counts the blocks on top of the block, not the block itself:
-- with the tip 100 above, the block is under 100 blocks and gets every
-- rule; with the tip 101 above, under 101, and its scripts are not run.
-- Of the two readings of "buried by more than 100 blocks", this is the one
-- that checks more.
validationLevel :: Network -> BlockHeight -> BlockNode -> ValidationLevel
validationLevel net height tip
  | isBelowAnchor net height = CoinsOnly
  | tip.work < net.minimumChainWork = AllRules
  | toInteger tip.height - toInteger height > toInteger hybridDepth = AllButScripts
  | otherwise = AllRules

-- | 'processBlock' by the rule of hybrid validation: given, before the
-- other arguments of 'processBlock', the tip of the best valid header
-- chain, which holds the block, it checks the block at the
-- 'validationLevel' of its
-- height, which the t'ChainContext' gives, and says which in 'level'. At
-- 'CoinsOnly' and 'AllRules' it is 'processBlock'. At 'AllButScripts' it
-- is 'prepareBlock' with no script cache, then the check of a pinned
-- commitment for a caller that carries the hash of its coins, and no
-- script; 'validated' is then 'False'. The refusals are those of
-- 'processBlock', in the same order, but those of a script and of a limit
-- on signature checks of Bitcoin Cash.
processBlockHybrid ::
  Network ->
  -- | the tip of the best valid header chain, which holds the block
  BlockNode ->
  ChainState ->
  ChainContext ->
  UtxoView ->
  Block ->
  Either InvalidBlock ProcessedBlock
processBlockHybrid net tip st ctx view block = case validationLevel net ctx.height tip of
  AllButScripts -> do
    p <- prepareBlock noKnownScripts net st ctx view block
    p.pinned
    let done = p.processed
    return done {validated = False, level = AllButScripts}
  _ -> processBlock net st ctx view block

-- | The fees of a block below the anchor, whose rules are not checked: what
-- the inputs of its transactions but the coinbase spend, less what their
-- outputs pay. The coins come from those it spent of earlier blocks and
-- from its own outputs. The coins were applied without a missing one, and
-- the anchor vouches for the block, so a missing coin or a negative total
-- is a broken invariant: an error, where 0 would have been a fee made up.
feesBelowAnchor :: CoinChanges -> Block -> Word64
feesBelowAnchor changes block
  | total < 0 = error "feesBelowAnchor: a block below the anchor pays out more than it spends"
  | otherwise = fromInteger total
  where
    total = sum (map fee block.txs)
    own = [(OutPoint (txHash t) i, o.value) | t <- block.txs, (i, o) <- zip [0 ..] t.outputs]
    values = HashMap.fromList ([(op, u.output.value) | (op, u) <- changes.spent] <> own)
    valueOf op = case HashMap.lookup op values of
      Just v -> toInteger v
      Nothing -> error ("feesBelowAnchor: the coin " <> show op <> " that the block spent is not among its changes")
    fee :: Tx -> Integer
    fee t
      | CoreTx.isCoinBase t = 0
      | otherwise = sum [valueOf i.outpoint | i <- t.inputs] - sum (map (toInteger . (.value)) t.outputs)

-- | The hash of the coins of a t'UtxoMap', of the kind of the network
-- ('hashCoins').
hashUtxoMap :: Network -> UtxoMap -> UtxoHash
hashUtxoMap net = hashCoins net . utxoMapToList

-- | The commitment that the network pins after the block at this height,
-- with the hash of that block ('Haskoin.Network.Data.utxoCommitments'):
-- the first entry of that height.
pinnedCommitment :: Network -> BlockHeight -> Maybe (BlockHash, UtxoCommitment)
pinnedCommitment net height = case [(b, c) | (h, b, c) <- net.utxoCommitments, h == height] of
  x : _ -> Just x
  [] -> Nothing

-- | The height of the parent of the anchor: a caller that starts
-- validation at the anchor starts from the coin set after this block, and
-- the commitment pinned at this height is the one its snapshot must match
-- ('anchorStateFromSnapshot'). 0 where the anchor is the genesis block,
-- which has no parent: the set after the genesis block is empty, and the
-- caller starts at block 1.
anchorParentHeight :: Network -> BlockHeight
anchorParentHeight net = if anchorHeight net == 0 then 0 else anchorHeight net - 1

-- | Why a snapshot of the coin set is not taken.
data SnapshotError
  = -- | the network pins no commitment at this height: the snapshot
    -- cannot be checked there
    NoPinnedCommitment !BlockHeight
  | -- | the network pins a commitment at this height, and the snapshot has
    -- another: holds the height, the commitment pinned and that of the
    -- snapshot
    SnapshotMismatch !BlockHeight !UtxoCommitment !UtxoCommitment
  | -- | the snapshot matches, but the library does not know the state of
    -- the adaptive block size limit at the anchor of this network of
    -- Bitcoin Cash ('anchorState'): check with 'verifySnapshot' and give
    -- the state with 'chainStateFromAbla' and 'withUtxoHash'
    NoAnchorState
  deriving (Eq, Show)

-- | Check the hash of a snapshot, the coin set after the block at this
-- height ('hashCoins' or 'hashUtxoMap'), against the commitment that the
-- network pins there. 'Right' with the hash of the pinned block, which the
-- header chain of the caller must hold at that height. At height 0, with
-- no entry pinned, the set after the genesis block is empty by the rules
-- of both nodes, and the snapshot is checked against that.
--
-- What a match proves: the set is the one from which whoever pinned the
-- value computed it, at that block; for the networks of the library, its
-- maintainers, and anyone can compute the value again from a node of their
-- own (@scripts\/utxo-commitments.sh@). What it does not prove: that the
-- blocks below were valid, which rests on the work of the chain and on
-- whoever pinned the value; and nothing at all about a set at another
-- height.
verifySnapshot :: Network -> BlockHeight -> UtxoHash -> Either SnapshotError BlockHash
verifySnapshot net height h = case pinnedCommitment net height of
  Just (hash, pinned)
    | ours == pinned -> Right hash
    | otherwise -> Left (SnapshotMismatch height pinned ours)
  Nothing
    | height == 0 && ours == empty -> Right (headerHash net.genesisHeader)
    | height == 0 -> Left (SnapshotMismatch 0 empty ours)
    | otherwise -> Left (NoPinnedCommitment height)
  where
    ours = utxoCommitment h
    empty = utxoCommitment (emptyUtxoHash net)

-- | The state to validate the anchor from, for a snapshot of the coin set
-- after the parent of the anchor ('anchorParentHeight'), given by its hash:
-- the snapshot is checked against the commitment pinned there
-- ('verifySnapshot'), and the state is 'anchorState' (with, on Bitcoin
-- Cash, the pinned state of the adaptive block size limit) carrying the
-- hash, so that 'processBlock' checks the set again at each later pinned
-- height.
anchorStateFromSnapshot :: Network -> UtxoHash -> Either SnapshotError ChainState
anchorStateFromSnapshot net h = do
  _ <- verifySnapshot net (anchorParentHeight net) h
  st <- maybe (Left NoAnchorState) Right (anchorState net)
  return (withUtxoHash h st)
