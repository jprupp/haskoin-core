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
-- Module      : Haskoin.Validation.BitcoinCashNode.Transaction
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The rules of Bitcoin Cash for one transaction that do not run a script,
-- as Bitcoin Cash Node 29.2.0 enforces them in a block since the upgrade of
-- May 2026 (upgrade 12).
--
-- Each function ports one function of the node, check by check and in the
-- order of the node, so that the first refusal is the one the node gives:
--
-- * 'checkRegularTransaction' and 'checkCoinbase': @consensus\/tx_check.cpp@,
--   the rules that need nothing but the transaction.
-- * 'contextualCheckTransaction' and 'isFinalTx': @consensus\/tx_verify.cpp@,
--   the rules that need the height and the median time past.
-- * 'sequenceLocks': BIP 68 relative lock times (@SequenceLocks@).
-- * 'checkTxInputs': @Consensus::CheckTxInputs@, the coins spent: there,
--   mature, spendable, and worth at least what is paid out.
-- * 'checkTxTokens': @consensus\/tokens.cpp@, the CashTokens rules.
--
-- = Only the rules of today
--
-- The node switches each rule on at the height of its upgrade. Here every
-- rule of upgrade 12 is always on: a transaction is held to the minimum size
-- of 65 bytes, to versions 1 and 2, to commitments of at most 128 bytes, to
-- BIP 68 and BIP 113. See @doc\/validation\/README.md@ for why. One rule
-- still looks back: a coin with tokens made before tokens existed cannot be
-- spent ('firstTokenHeight'), and such coins are still in the set of coins.
--
-- = The scripts
--
-- The node runs the script of each input after the rules of this module. A
-- t'ScriptInput' holds what that check needs, with the context of the
-- interpreter that all inputs of a transaction share, and
-- 'checkScriptInput' runs it with the flags given. The mempool
-- ("Haskoin.Validation.BitcoinCashNode.Policy") and a block
-- ("Haskoin.Validation.BitcoinCashNode.Block") each run the scripts the way
-- the node does there, and count the signature checks against
-- 'maxTxSigChecks'.
--
-- The token prefix of an output is read by the interpreter's
-- 'unwrapScriptPubKey', and a locking script that no input can spend is
-- the interpreter's 'isUnspendable': this module re-exports both, so that
-- the rules and the scripts see the same locking script.
--
-- = Errors
--
-- 'TxError' has one constructor for each reject reason of the node, relay,
-- mempool ("Haskoin.Validation.BitcoinCashNode.Mempool.Accept") and script
-- reasons included, and 'rejectReason' gives the string of the node. One
-- constructor is not a reason of the node: 'TxUnknownMedianTime'
-- says that the caller did not give a fact the rules need ('isNodeReason').
-- Reasons that no transaction can reach once its outputs are read by
-- "Haskoin.Script.CashToken" have no constructor: a token amount that is
-- negative or zero, a bit field that does not match the data. The reader of
-- the prefix refuses those, and the node reads such an output as one with an
-- unreadable prefix, which 'TxVoutTokenPrefix' and 'TxVinTokenPrefix' cover.
module Haskoin.Validation.BitcoinCashNode.Transaction
  ( -- * Errors
    TxError (..),
    rejectReason,
    RejectCode (..),
    rejectCode,
    dosScore,
    isNodeReason,

    -- * Rules of the transaction alone
    checkRegularTransaction,
    checkCoinbase,
    isCoinbase,

    -- * Rules of height and time
    contextualCheckTransaction,
    isFinalTx,
    sequenceLocks,
    calculateSequenceLocks,

    -- * Rules of the coins spent
    checkTxInputs,

    -- * Tokens
    checkTxTokens,
    firstTokenHeight,
    OutputTokens (..),
    outputTokens,
    lockingScript,
    isUnspendable,

    -- * The scripts
    ScriptInput (..),
    scriptInputs,
    checkScriptInput,

    -- * Sizes and amounts
    txSize,
    txId,
    txIdKey,
    valueOut,

    -- * Constants of the node
    maxTxSize,
    minTxSize,
    maxMoney,
    coinbaseMaturity,
    maxCoinbaseScriptSigSize,
    maxTxSigChecks,
    locktimeThreshold,
    minConsensusVersion,
    maxConsensusVersion,
    maxConsensusCommitmentLength,
    maxScriptSize,
    sequenceFinal,
  )
where

import Control.Monad (forM_, unless, when)
import Data.Bits (shiftL, testBit, (.&.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short qualified as SBS
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.Int (Int32, Int64)
import Data.List (sort)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Word (Word32, Word64)
import Haskoin.Block.Common (BlockHeight)
import Haskoin.Crypto.Hash (Hash256 (..), doubleSHA256)
import Haskoin.Network.Data (Network (..))
import Data.Text qualified as T
import Haskoin.Script.CashToken
  ( NFToken (..),
    TokenCapability (..),
    TokenData (..),
  )
import Haskoin.Transaction.Common
  ( OutPoint (..),
    Tx (..),
    TxHash (..),
    TxIn (..),
    TxOut (..),
    hasWitness,
    nullOutPoint,
    txHash,
  )
import Haskoin.Util.Direct (sizeDirect)
import Haskoin.Validation.BitcoinCashNode.Interpreter
  ( OutputTokens (..),
    ScriptError (ErrUnknown),
    ScriptFlags,
    ScriptMetrics,
    TxContext,
    isUnspendable,
    maxScriptSize,
    scriptErrorString,
    txContext,
    unwrapScriptPubKey,
    verifyScript,
  )
import Haskoin.Validation.Amount (maxMoney, signedAmount, toMoney)
import Haskoin.Validation.Common (ChainContext (..), Utxo (..), UtxoView)

-- | Why the node refuses a transaction. One constructor for each reject
-- reason; 'rejectReason' gives the string of the node.
data TxError
  = -- | @bad-txns-vin-empty@: no input.
    TxInputsEmpty
  | -- | @bad-txns-vout-empty@: no output.
    TxOutputsEmpty
  | -- | @bad-txns-oversize@: over 'maxTxSize' bytes. Holds the size.
    TxOversize !Int
  | -- | @bad-txns-vout-negative@: an output worth 2^63 or more, which the
    -- node reads as a negative amount. Holds the index of the output.
    TxOutputNegative !Int
  | -- | @bad-txns-vout-toolarge@: an output worth more than 'maxMoney'.
    TxOutputTooLarge !Int
  | -- | @bad-txns-txouttotal-toolarge@: outputs worth more than 'maxMoney'
    -- together.
    TxOutputTotalTooLarge
  | -- | @bad-cb-missing@: 'checkCoinbase' of a transaction that is not a
    -- coinbase.
    TxNotCoinbase
  | -- | @bad-cb-length@: a coinbase script under 2 or over 100 bytes.
    TxCoinbaseLength !Int
  | -- | @bad-tx-coinbase@: 'checkRegularTransaction' of a coinbase.
    TxIsCoinbase
  | -- | @bad-txns-prevout-null@: an input spends the null output.
    TxPrevoutNull !Int
  | -- | @bad-txns-inputs-duplicate@: two inputs spend the same output.
    TxInputsDuplicate !OutPoint
  | -- | @bad-txns-nonfinal@: the lock time has not passed.
    TxNonFinal
  | -- | @bad-txns-undersize@: under 'minTxSize' bytes. Holds the size.
    TxUndersize !Int
  | -- | @bad-txns-version@: a version other than 1 or 2.
    TxVersion !Word32
  | -- | @bad-txns-nonfinal@: a relative lock time (BIP 68) has not passed,
    -- in a block. The node does not say which input.
    TxSequenceLocked
  | -- | @non-BIP68-final@ (relay): the same, for the next block.
    TxNotBip68Final
  | -- | @bad-txns-nonfinal@ (relay): 'TxNonFinal' from the mempool. The
    -- node gives the three checks of 'contextualCheckTransaction' the
    -- reject code of a transaction that is not standard there, and does
    -- not punish the peer (@AcceptToMemoryPoolWorker@).
    TxRelayNonFinal
  | -- | @bad-txns-undersize@ (relay): 'TxUndersize' from the mempool.
    TxRelayUndersize !Int
  | -- | @bad-txns-version@ (relay): 'TxVersion' from the mempool, which
    -- only gives it when it takes transactions that are not standard.
    TxRelayVersion !Word32
  | -- | NOT a reason of the node. A relative lock time in seconds counts
    -- from the block at this height, whose median time past 'medianTimeAt'
    -- of the caller's t'ChainContext' does not know. The node always knows
    -- its own chain, so it has no such refusal: the transaction is neither
    -- valid nor invalid until the caller gives the fact. 'rejectReason'
    -- names it @haskoin-unknown-median-time-past@, a string no node sends,
    -- 'isNodeReason' is 'False' for it, and 'rejectCode' is 'RejectNone':
    -- never relay it to a peer as the node's verdict.
    TxUnknownMedianTime !BlockHeight
  | -- | @bad-txns-inputs-missingorspent@: a coin that is not there.
    TxInputsMissingOrSpent !OutPoint
  | -- | @bad-txns-premature-spend-of-coinbase@: a coin of a coinbase spent
    -- before 'coinbaseMaturity' blocks. Holds the depth.
    TxPrematureCoinbaseSpend !OutPoint !Int64
  | -- | @bad-txns-input-scriptpubkey-unspendable@: a coin whose script can
    -- never run ('isUnspendable').
    TxInputUnspendable !OutPoint
  | -- | @bad-txns-inputvalues-outofrange@: a coin, or all coins together,
    -- worth more than 'maxMoney'.
    TxInputValuesOutOfRange
  | -- | @bad-txns-in-belowout@: outputs worth more than the coins.
    TxInBelowOut
  | -- | @bad-txns-fee-outofrange@: a fee over 'maxMoney'.
    TxFeeOutOfRange
  | -- | @bad-txns-vout-tokenprefix@: an output starts with the token prefix
    -- byte but has no valid token prefix.
    TxVoutTokenPrefix
  | -- | @bad-txns-coinbase-has-tokens@
    TxCoinbaseHasTokens
  | -- | @bad-txns-vin-tokenprefix@: a coin with an unreadable token prefix.
    TxVinTokenPrefix
  | -- | @bad-txns-vin-token-created-pre-activation@: a coin with tokens
    -- made before tokens existed.
    TxVinTokenPreActivation
  | -- | @bad-txns-token-commitment-oversized@: a commitment over
    -- 'maxConsensusCommitmentLength' bytes.
    TxTokenCommitmentOversized
  | -- | @bad-txns-token-dupe-genesis@: a new category equal to one spent.
    TxTokenDupeGenesis
  | -- | @bad-txns-token-invalid-category@: tokens of a category that no
    -- input holds or creates.
    TxTokenInvalidCategory
  | -- | @bad-txns-token-in-belowout@: more fungible tokens out than in.
    TxTokenInBelowOut
  | -- | @bad-txns-token-nft-ex-nihilo@: a non-fungible token that no input
    -- allows.
    TxTokenNftExNihilo
  | -- | @bad-txns-token-amount-overflow@: token amounts that add up to over
    -- 2^63 - 1.
    TxTokenAmountOverflow
  | -- | @version@ (relay): a version other than 1 or 2.
    TxNonstandardVersion !Word32
  | -- | @tx-size@ (relay): over 100,000 bytes.
    TxNonstandardSize !Int
  | -- | @scriptsig-size@ (relay)
    TxScriptSigSize !Int
  | -- | @scriptsig-not-pushonly@ (relay)
    TxScriptSigNotPushOnly !Int
  | -- | @scriptpubkey@ (relay): an output of no standard form.
    TxScriptPubKeyNonstandard !Int
  | -- | @bare-multisig@ (relay)
    TxBareMultisig !Int
  | -- | @dust@ (relay)
    TxDust !Int
  | -- | @oversize-op-return@ (relay)
    TxOversizeOpReturn
  | -- | @bad-txns-nonstandard-inputs@ (relay)
    TxNonstandardInputs
  | -- | @missing-inputs@ (relay): a coin is not known. The mempool of the
    -- node keeps such a transaction as an orphan, with no reject reason;
    -- this is the string of its RPC @testmempoolaccept@.
    TxMissingInputs !OutPoint
  | -- | @min relay fee not met@ (relay). Holds the fee and the minimum.
    TxMinRelayFeeNotMet !Word64 !Word64
  | -- | @non-mandatory-script-verify-flag (...)@ (relay): the script of
    -- the input at this index fails with the flags of relay, but passes with
    -- the flags that a block also enforces (@CheckInputs@ runs it again to
    -- tell). The error is that of the first run, which may be
    -- 'Haskoin.Validation.BitcoinCashNode.Interpreter.ErrSigChecksLimitExceeded'
    -- when the transaction goes over 'maxTxSigChecks'.
    TxScriptNonMandatory !Int !ScriptError
  | -- | @mandatory-script-verify-flag-failed (...)@: the script of the
    -- input at this index fails even with the mandatory flags; the error is
    -- that of the second run. The node bans the peer for it.
    TxScriptMandatory !Int !ScriptError
  | -- | @txn-already-in-mempool@ (mempool): the mempool has the
    -- transaction.
    TxAlreadyInMempool
  | -- | @txn-mempool-conflict@ (mempool): a transaction of the mempool
    -- spends an input. Bitcoin Cash Node has no replacement: the first
    -- spend stays, and the mempool may make a double-spend proof.
    TxMempoolConflict
  | -- | @txn-already-known@ (mempool): an input is missing and an output
    -- of the transaction is a coin of the chain.
    TxAlreadyKnown
  | -- | @absurdly-high-fee@ (an argument of the RPC): the fee and the most
    -- the call allows.
    TxAbsurdlyHighFee !Word64 !Word64
  | -- | @mempool min fee not met@ (mempool): the modified fee and what a
    -- full mempool asks for its virtual size.
    TxMempoolMinFeeNotMet !Int64 !Int64
  | -- | @mempool full@ (mempool): the transaction went in, and the size
    -- limit evicted it at once.
    TxMempoolFull
  deriving (Eq, Show)

-- | The reject reason of the node, as its log, its peers and its RPC show
-- it.
rejectReason :: TxError -> Text
rejectReason = \case
  TxInputsEmpty -> "bad-txns-vin-empty"
  TxOutputsEmpty -> "bad-txns-vout-empty"
  TxOversize _ -> "bad-txns-oversize"
  TxOutputNegative _ -> "bad-txns-vout-negative"
  TxOutputTooLarge _ -> "bad-txns-vout-toolarge"
  TxOutputTotalTooLarge -> "bad-txns-txouttotal-toolarge"
  TxNotCoinbase -> "bad-cb-missing"
  TxCoinbaseLength _ -> "bad-cb-length"
  TxIsCoinbase -> "bad-tx-coinbase"
  TxPrevoutNull _ -> "bad-txns-prevout-null"
  TxInputsDuplicate _ -> "bad-txns-inputs-duplicate"
  TxNonFinal -> "bad-txns-nonfinal"
  TxUndersize _ -> "bad-txns-undersize"
  TxVersion _ -> "bad-txns-version"
  TxSequenceLocked -> "bad-txns-nonfinal"
  TxNotBip68Final -> "non-BIP68-final"
  TxRelayNonFinal -> "bad-txns-nonfinal"
  TxRelayUndersize _ -> "bad-txns-undersize"
  TxRelayVersion _ -> "bad-txns-version"
  TxUnknownMedianTime _ -> "haskoin-unknown-median-time-past"
  TxInputsMissingOrSpent _ -> "bad-txns-inputs-missingorspent"
  TxPrematureCoinbaseSpend _ _ -> "bad-txns-premature-spend-of-coinbase"
  TxInputUnspendable _ -> "bad-txns-input-scriptpubkey-unspendable"
  TxInputValuesOutOfRange -> "bad-txns-inputvalues-outofrange"
  TxInBelowOut -> "bad-txns-in-belowout"
  TxFeeOutOfRange -> "bad-txns-fee-outofrange"
  TxVoutTokenPrefix -> "bad-txns-vout-tokenprefix"
  TxCoinbaseHasTokens -> "bad-txns-coinbase-has-tokens"
  TxVinTokenPrefix -> "bad-txns-vin-tokenprefix"
  TxVinTokenPreActivation -> "bad-txns-vin-token-created-pre-activation"
  TxTokenCommitmentOversized -> "bad-txns-token-commitment-oversized"
  TxTokenDupeGenesis -> "bad-txns-token-dupe-genesis"
  TxTokenInvalidCategory -> "bad-txns-token-invalid-category"
  TxTokenInBelowOut -> "bad-txns-token-in-belowout"
  TxTokenNftExNihilo -> "bad-txns-token-nft-ex-nihilo"
  TxTokenAmountOverflow -> "bad-txns-token-amount-overflow"
  TxNonstandardVersion _ -> "version"
  TxNonstandardSize _ -> "tx-size"
  TxScriptSigSize _ -> "scriptsig-size"
  TxScriptSigNotPushOnly _ -> "scriptsig-not-pushonly"
  TxScriptPubKeyNonstandard _ -> "scriptpubkey"
  TxBareMultisig _ -> "bare-multisig"
  TxDust _ -> "dust"
  TxOversizeOpReturn -> "oversize-op-return"
  TxNonstandardInputs -> "bad-txns-nonstandard-inputs"
  TxMissingInputs _ -> "missing-inputs"
  TxMinRelayFeeNotMet _ _ -> "min relay fee not met"
  TxScriptNonMandatory _ e ->
    "non-mandatory-script-verify-flag (" <> T.pack (scriptErrorString e) <> ")"
  TxScriptMandatory _ e ->
    "mandatory-script-verify-flag-failed (" <> T.pack (scriptErrorString e) <> ")"
  TxAlreadyInMempool -> "txn-already-in-mempool"
  TxMempoolConflict -> "txn-mempool-conflict"
  TxAlreadyKnown -> "txn-already-known"
  TxAbsurdlyHighFee _ _ -> "absurdly-high-fee"
  TxMempoolMinFeeNotMet _ _ -> "mempool min fee not met"
  TxMempoolFull -> "mempool full"

-- | Is the refusal one the node gives? Every constructor of 'TxError' but
-- 'TxUnknownMedianTime', which says that the caller did not give a fact.
isNodeReason :: TxError -> Bool
isNodeReason = \case
  TxUnknownMedianTime _ -> False
  _ -> True

-- | The class of a refusal, as the node sends it in a @reject@ message
-- (@consensus\/validation.h@).
data RejectCode
  = -- | @REJECT_INVALID@: against the rules of the chain.
    RejectInvalid
  | -- | @REJECT_NONSTANDARD@: against the rules of relay only.
    RejectNonstandard
  | -- | @REJECT_INSUFFICIENTFEE@
    RejectInsufficientFee
  | -- | @REJECT_DUPLICATE@: the mempool has the transaction, or one that
    -- spends the same coin, or the chain has its outputs.
    RejectDuplicate
  | -- | @REJECT_HIGHFEE@ (0x100): a fee over the limit of the RPC. Never
    -- sent to a peer: it does not fit in the byte of a @reject@ message.
    RejectHighFee
  | -- | No reject at all: the transaction waits for its parents
    -- ('TxMissingInputs'), or the caller did not give a fact the rules need
    -- ('TxUnknownMedianTime').
    RejectNone
  deriving (Eq, Show, Enum, Bounded)

-- | The class of the refusal where the node gives it in the function this
-- module ports. The mempool of the node reports the failures of
-- 'contextualCheckTransaction' as 'RejectNonstandard', since they may pass
-- later.
rejectCode :: TxError -> RejectCode
rejectCode = \case
  TxNonstandardVersion _ -> RejectNonstandard
  TxNonstandardSize _ -> RejectNonstandard
  TxScriptSigSize _ -> RejectNonstandard
  TxScriptSigNotPushOnly _ -> RejectNonstandard
  TxScriptPubKeyNonstandard _ -> RejectNonstandard
  TxBareMultisig _ -> RejectNonstandard
  TxDust _ -> RejectNonstandard
  TxOversizeOpReturn -> RejectNonstandard
  TxNonstandardInputs -> RejectNonstandard
  TxScriptNonMandatory _ _ -> RejectNonstandard
  TxNotBip68Final -> RejectNonstandard
  TxRelayNonFinal -> RejectNonstandard
  TxRelayUndersize _ -> RejectNonstandard
  TxRelayVersion _ -> RejectNonstandard
  TxMissingInputs _ -> RejectNone
  TxUnknownMedianTime _ -> RejectNone
  TxMinRelayFeeNotMet _ _ -> RejectInsufficientFee
  TxAlreadyInMempool -> RejectDuplicate
  TxMempoolConflict -> RejectDuplicate
  TxAlreadyKnown -> RejectDuplicate
  TxAbsurdlyHighFee _ _ -> RejectHighFee
  TxMempoolMinFeeNotMet _ _ -> RejectInsufficientFee
  TxMempoolFull -> RejectInsufficientFee
  _ -> RejectInvalid

-- | How much the node holds the refusal against the peer that sent the
-- transaction (its @DoS@ score; 100 disconnects). Relay refusals score 0.
dosScore :: TxError -> Int
dosScore = \case
  TxInputsEmpty -> 10
  TxOutputsEmpty -> 10
  TxPrevoutNull _ -> 10
  TxNonFinal -> 10
  TxPrematureCoinbaseSpend _ _ -> 0
  TxUnknownMedianTime _ -> 0
  e
    | rejectCode e == RejectInvalid -> 100
    | otherwise -> 0

-- | @MAX_TX_SIZE@: the largest transaction, in bytes.
maxTxSize :: Int
maxTxSize = 1000000

-- | @MIN_TX_SIZE_UPGRADE9@: the smallest transaction, in bytes, since May
-- 2023.
minTxSize :: Int
minTxSize = 65

-- | @COINBASE_MATURITY@
coinbaseMaturity :: Int64
coinbaseMaturity = 100

-- | @MAX_COINBASE_SCRIPTSIG_SIZE@
maxCoinbaseScriptSigSize :: Int
maxCoinbaseScriptSigSize = 100

-- | @MAX_TX_SIGCHECKS@: signature checks of one transaction, in a block
-- and in the mempool.
maxTxSigChecks :: Int
maxTxSigChecks = 3000

-- | @LOCKTIME_THRESHOLD@: a lock time below is a height, above a time.
locktimeThreshold :: Word32
locktimeThreshold = 500000000

-- | @CTransaction::MIN_CONSENSUS_VERSION@
minConsensusVersion :: Int64
minConsensusVersion = 1

-- | @CTransaction::MAX_CONSENSUS_VERSION@
maxConsensusVersion :: Int64
maxConsensusVersion = 2

-- | @token::MAX_CONSENSUS_COMMITMENT_LENGTH_UPGRADE12@
maxConsensusCommitmentLength :: Int
maxConsensusCommitmentLength = 128

-- | @CTxIn::SEQUENCE_FINAL@
sequenceFinal :: Word32
sequenceFinal = 0xffffffff

-- | The size of the transaction as the node reads it (@GetSerializeSize@):
-- the size of its bytes. Bitcoin Cash has one format, the old one. A
-- transaction with a witness is counted with it: see 'txId'.
txSize :: Tx -> Int
txSize tx = sizeDirect (serialize tx)

-- | The transaction id, as the node computes it: the hash of the bytes of
-- the transaction.
--
-- Bitcoin Cash has no witness. The bytes that Bitcoin reads as a transaction
-- with a witness (a zero where the count of inputs is, then a one) are, to a
-- node of Bitcoin Cash, a transaction with no input, which it refuses. The
-- reader of t'Tx' is the one of Bitcoin on every network, so such bytes
-- reach this module as a transaction that has inputs and a witness. To give
-- the answers of the node, the rules here take a transaction with a witness
-- for what the node sees: its id is the hash of all its bytes, the witness
-- included, as the node hashes them, its size is that of all its bytes, it
-- is no coinbase, and it has no input ('TxInputsEmpty').
txId :: Tx -> TxHash
txId tx
  | hasWitness tx = TxHash (doubleSHA256 (runPutS (serialize tx)))
  | otherwise = txHash tx

-- | A key that sorts transaction ids as the node does: as numbers, the most
-- significant byte first, which is the order of their hexadecimal form
-- (@base_blob::Compare@). The derived 'Ord' of t'TxHash' compares the bytes
-- in the order they are stored, least significant first, and is not the
-- order of the canonical transaction order.
txIdKey :: TxHash -> ByteString
txIdKey (TxHash h) = B.reverse (SBS.fromShort h.get)

-- | The sum of the outputs (@GetValueOut@), as an unbounded number.
valueOut :: Tx -> Integer
valueOut tx = sum (map (signedAmount . (.value)) tx.outputs)

-- | @IsCoinBase@: one input, which spends the null output.
isCoinbase :: Tx -> Bool
isCoinbase tx = case tx.inputs of
  [i] -> i.outpoint == nullOutPoint && not (hasWitness tx)
  _ -> False

-- | @CheckTransactionCommon@ of @tx_check.cpp@.
checkTransactionCommon :: Tx -> Either TxError ()
checkTransactionCommon tx = do
  -- a transaction with a witness has no input for the node: see 'txId'
  when (null tx.inputs || hasWitness tx) $ Left TxInputsEmpty
  when (null tx.outputs) $ Left TxOutputsEmpty
  let size = txSize tx
  when (size > maxTxSize) $ Left (TxOversize size)
  -- the running total is checked after each output, as the node does
  let go :: Integer -> (Int, TxOut) -> Either TxError Integer
      go total (i, o) = do
        let v = signedAmount o.value
        when (v < 0) $ Left (TxOutputNegative i)
        when (v > maxMoney) $ Left (TxOutputTooLarge i)
        let total' = total + v
        when (total' > maxMoney) $ Left TxOutputTotalTooLarge
        return total'
  _ <- foldlM' go 0 (zip [0 ..] tx.outputs)
  return ()

-- | A strict left fold in 'Either' that stops at the first 'Left'.
foldlM' :: (b -> a -> Either e b) -> b -> [a] -> Either e b
foldlM' f = go
  where
    go !acc [] = Right acc
    go !acc (x : xs) = f acc x >>= \acc' -> go acc' xs

-- | @CheckCoinbase@ of @tx_check.cpp@: the first transaction of a block.
checkCoinbase :: Tx -> Either TxError ()
checkCoinbase tx = do
  unless (isCoinbase tx) $ Left TxNotCoinbase
  checkTransactionCommon tx
  case tx.inputs of
    [i] -> do
      let n = B.length i.script
      when (n < 2 || n > maxCoinbaseScriptSigSize) $ Left (TxCoinbaseLength n)
    _ -> return ()

-- | @CheckRegularTransaction@ of @tx_check.cpp@: any transaction but the
-- coinbase. The node has two loops, and the first error differs between
-- them. Under 120 inputs it walks the inputs once: input @i@ is refused if
-- it spends the null output, then if a later input spends the same output
-- as it, so that a pair of duplicates before a null input is reported as
-- the duplicate. From 120 inputs on, it checks every input for the null
-- output first, then sorts the outputs spent and reports the smallest one
-- spent twice.
checkRegularTransaction :: Tx -> Either TxError ()
checkRegularTransaction tx = do
  when (isCoinbase tx) $ Left TxIsCoinbase
  checkTransactionCommon tx
  let outs = map (.outpoint) tx.inputs
  if length outs < 120
    then pairwise 0 outs
    else do
      forM_ (zip [0 ..] outs) $ \(i, o) ->
        when (o == nullOutPoint) $ Left (TxPrevoutNull i)
      mapM_ (Left . TxInputsDuplicate) (firstAdjacent (sort outs))
  where
    -- the loop of the node under 120 inputs, quadratic as it is
    pairwise :: Int -> [OutPoint] -> Either TxError ()
    pairwise _ [] = Right ()
    pairwise i (o : rest) = do
      when (o == nullOutPoint) $ Left (TxPrevoutNull i)
      when (o `elem` rest) $ Left (TxInputsDuplicate o)
      pairwise (i + 1) rest
    -- @std::adjacent_find@ over the sorted outputs
    firstAdjacent :: [OutPoint] -> Maybe OutPoint
    firstAdjacent (a : b : rest)
      | a == b = Just a
      | otherwise = firstAdjacent (b : rest)
    firstAdjacent _ = Nothing

-- | @IsFinalTx@ of @tx_verify.cpp@: the lock time has passed at this height
-- and time, or every input has the final sequence number.
isFinalTx :: BlockHeight -> Int64 -> Tx -> Bool
isFinalTx height time tx
  | tx.locktime == 0 = True
  | lockTime < limit = True
  | otherwise = all ((== sequenceFinal) . (.sequence)) tx.inputs
  where
    lockTime = fromIntegral tx.locktime :: Int64
    limit
      | tx.locktime < locktimeThreshold = fromIntegral height
      | otherwise = time

-- | @ContextualCheckTransaction@ of @tx_verify.cpp@, as it is since upgrade
-- 9: the lock time against the height and the median time past of the
-- parent (BIP 113), the minimum size, and the version. The mempool calls
-- it with the height of the next block and the median time past of the
-- tip, which is what a t'ChainContext' for a transaction holds.
contextualCheckTransaction :: ChainContext -> Tx -> Either TxError ()
contextualCheckTransaction ctx tx = do
  unless (isFinalTx ctx.height (fromIntegral ctx.medianTimePast) tx) $ Left TxNonFinal
  let size = txSize tx
  when (size < minTxSize) $ Left (TxUndersize size)
  -- the version is a signed 32-bit number in the node
  let v = fromIntegral (fromIntegral tx.version :: Int32) :: Int64
  when (v > maxConsensusVersion || v < minConsensusVersion) $ Left (TxVersion tx.version)

-- | @CalculateSequenceLocks@ of @tx_verify.cpp@, with BIP 68 on: the last
-- height and the last median time past at which the transaction is not yet
-- final, -1 for none. Takes the height of the coin of each input.
calculateSequenceLocks :: ChainContext -> Tx -> [BlockHeight] -> Either TxError (Int64, Int64)
calculateSequenceLocks ctx tx heights
  -- the version is compared as an unsigned number, as the node does
  | tx.version < 2 = Right (-1, -1)
  | otherwise = foldlM' step (-1, -1) (zip tx.inputs heights)
  where
    step :: (Int64, Int64) -> (TxIn, BlockHeight) -> Either TxError (Int64, Int64)
    step (!minHeight, !minTime) (i, coinHeight)
      | testBit i.sequence 31 = Right (minHeight, minTime)
      | testBit i.sequence 22 = do
          let at = fromIntegral (max (fromIntegral coinHeight - 1 :: Int64) 0)
          coinTime <- maybe (Left (TxUnknownMedianTime at)) Right (ctx.medianTimeAt at)
          let t =
                fromIntegral coinTime
                  + (fromIntegral (i.sequence .&. 0xffff) `shiftL` 9)
                  - 1
          Right (minHeight, max minTime t)
      | otherwise = do
          let h = fromIntegral coinHeight + fromIntegral (i.sequence .&. 0xffff) - 1
          Right (max minHeight h, minTime)

-- | @SequenceLocks@ of @tx_verify.cpp@: the relative lock times (BIP 68) of
-- the inputs have passed at the height of the context, against the median
-- time past of its parent. Takes the coins spent, in the order of the
-- inputs.
sequenceLocks :: ChainContext -> Tx -> [Utxo] -> Either TxError ()
sequenceLocks ctx tx coins = do
  (h, t) <- calculateSequenceLocks ctx tx (map (.height) coins)
  when (h >= fromIntegral ctx.height || t >= fromIntegral ctx.medianTimePast) $
    Left TxSequenceLocked

-- | @Consensus::CheckTxInputs@ of @tx_verify.cpp@, for a transaction that
-- is not a coinbase: each coin is there, mature at the height given (the
-- height of the block that would hold the transaction), spendable, and in
-- range; then the coins are worth at least the outputs. Returns the coins,
-- in the order of the inputs, and the fee.
checkTxInputs :: UtxoView -> BlockHeight -> Tx -> Either TxError ([Utxo], Word64)
checkTxInputs view height tx = do
  (coinsRev, valueIn) <- foldlM' step ([], 0) tx.inputs
  let out = valueOut tx
  when (valueIn < out) $ Left TxInBelowOut
  fee <- maybe (Left TxFeeOutOfRange) Right (toMoney (valueIn - out))
  return (reverse coinsRev, fee)
  where
    step :: ([Utxo], Integer) -> TxIn -> Either TxError ([Utxo], Integer)
    step (acc, !total) i = do
      let op = i.outpoint
      coin <- maybe (Left (TxInputsMissingOrSpent op)) Right (view op)
      let depth = fromIntegral height - fromIntegral coin.height :: Int64
      when (coin.coinbase && depth < coinbaseMaturity) $
        Left (TxPrematureCoinbaseSpend op depth)
      when (isUnspendable (lockingScript coin.output)) $ Left (TxInputUnspendable op)
      let v = signedAmount coin.output.value
          total' = total + v
      when (v < 0 || v > maxMoney || total' < 0 || total' > maxMoney) $
        Left TxInputValuesOutOfRange
      return (coin : acc, total')

-- | The tokens of an output, as the node reads them.
outputTokens :: TxOut -> OutputTokens
outputTokens o = fst (unwrapScriptPubKey o.script)

-- | The locking script of an output: the script field without its token
-- prefix, or all of it when the prefix cannot be read.
lockingScript :: TxOut -> ByteString
lockingScript o = snd (unwrapScriptPubKey o.script)

-- | The height of the first block where a coin may hold tokens, one above
-- the height @upgrade9Height@ of the node, on each network of the library.
-- A coin with valid tokens from a lower block cannot be spent. Networks
-- without tokens give 0.
firstTokenHeight :: Network -> BlockHeight
firstTokenHeight net = case net.name of
  "bch" -> 792773
  "bchtest3" -> 1552788
  "bchtest4" -> 148044
  "bchreg" -> 1
  _ -> 0

-- | @CheckTxTokens@ of @consensus\/tokens.cpp@, with tokens on and the
-- limit of upgrade 12 on commitments. Takes the height of the first block
-- with tokens ('firstTokenHeight') and the coins spent, in the order of
-- the inputs (none for a coinbase).
checkTxTokens :: BlockHeight -> Tx -> [Utxo] -> Either TxError ()
checkTxTokens firstHeight tx coins = do
  let outs = map outputTokens tx.outputs
  when (BadTokenPrefix `elem` outs) $ Left TxVoutTokenPrefix
  if isCoinbase tx
    then when (any isTokens outs) $ Left TxCoinbaseHasTokens
    else do
      ins <- foldlM' scanInput emptyInputs (zip tx.inputs coins)
      _ <- foldlM' scanOutput (ins, Map.empty) [t | Tokens t <- outs]
      return ()
  where
    isTokens = \case
      Tokens _ -> True
      _ -> False
    scanInput :: InputTokens -> (TxIn, Utxo) -> Either TxError InputTokens
    scanInput acc (i, coin) = do
      tokens <- case outputTokens coin.output of
        BadTokenPrefix -> Left TxVinTokenPrefix
        Tokens t -> do
          when (coin.height < firstHeight) $ Left TxVinTokenPreActivation
          return (Just t)
        NoTokens -> return Nothing
      genesis <-
        if i.outpoint.index == 0
          then do
            let h = i.outpoint.hash
            when (h `Set.member` acc.genesis) $ Left (TxInputsDuplicate i.outpoint)
            return (Set.insert h acc.genesis)
          else return acc.genesis
      case tokens of
        Nothing -> return acc {genesis}
        Just t -> do
          checkTokenData t
          let c = t.category
              old = Map.findWithDefault 0 c acc.amounts
              new = old + toInteger t.amount
          when (new > maxTokenTotal) $ Left TxTokenAmountOverflow
          let acc' = acc {genesis, amounts = Map.insert c new acc.amounts}
          return $ case t.nft of
            Nothing -> acc'
            Just n -> case n.capability of
              NoCapability ->
                acc' {immutables = Map.insertWith (+) (c, n.commitment) (1 :: Int) acc'.immutables}
              MutableCapability ->
                acc' {mutables = Map.insertWith (+) c (1 :: Int) acc'.mutables}
              MintingCapability ->
                acc' {minting = Set.insert c acc'.minting}
    scanOutput ::
      (InputTokens, Map TxHash Integer) ->
      TokenData ->
      Either TxError (InputTokens, Map TxHash Integer)
    scanOutput (ins, genesisAmounts) t = do
      checkTokenData t
      let c = t.category
          amt = toInteger t.amount
          spent = Map.lookup c ins.amounts
          isGenesis = c `Set.member` ins.genesis
      (ins', genesisAmounts') <- case (spent, isGenesis) of
        (Just _, True) -> Left TxTokenDupeGenesis
        (Nothing, True) -> do
          let total = Map.findWithDefault 0 c genesisAmounts + amt
          when (total > maxTokenTotal) $ Left TxTokenAmountOverflow
          return (ins, Map.insert c total genesisAmounts)
        (Just left, False) -> do
          let left' = left - amt
          when (left' < 0) $ Left TxTokenInBelowOut
          return (ins {amounts = Map.insert c left' ins.amounts}, genesisAmounts)
        (Nothing, False) -> Left TxTokenInvalidCategory
      case t.nft of
        Just n | not isGenesis -> do
          ins'' <- spendNft ins' c n
          return (ins'', genesisAmounts')
        _ -> return (ins', genesisAmounts')
    -- immutable tokens first, then mutable ones, then minting ones, as the
    -- node spends them
    spendNft :: InputTokens -> TxHash -> NFToken -> Either TxError InputTokens
    spendNft ins c n
      | n.capability == NoCapability,
        Just k <- Map.lookup (c, n.commitment) ins.immutables,
        k > 0 =
          Right ins {immutables = Map.insert (c, n.commitment) (k - 1) ins.immutables}
      | n.capability /= MintingCapability,
        Just k <- Map.lookup c ins.mutables,
        k > 0 =
          Right ins {mutables = Map.insert c (k - 1) ins.mutables}
      | c `Set.member` ins.minting = Right ins
      | otherwise = Left TxTokenNftExNihilo

-- | The largest sum of token amounts (@token::SafeAmount@).
maxTokenTotal :: Integer
maxTokenTotal = toInteger (maxBound :: Int64)

-- | @CheckTokenData@ of @tokens.cpp@: of its checks, only the length of the
-- commitment can fail for a t'TokenData' that "Haskoin.Script.CashToken"
-- read. A fungible token holds no commitment, so the node does not check it.
checkTokenData :: TokenData -> Either TxError ()
checkTokenData t = case t.nft of
  Just n
    | B.length n.commitment > maxConsensusCommitmentLength ->
        Left TxTokenCommitmentOversized
  _ -> Right ()

-- | What the inputs of a transaction hold, as @CheckTxTokens@ tallies it.
data InputTokens = InputTokens
  { genesis :: !(Set.Set TxHash),
    amounts :: !(Map TxHash Integer),
    immutables :: !(Map (TxHash, ByteString) Int),
    mutables :: !(Map TxHash Int),
    minting :: !(Set.Set TxHash)
  }

emptyInputs :: InputTokens
emptyInputs = InputTokens Set.empty Map.empty Map.empty Map.empty Set.empty

-- | What the script check of one input needs: the transaction, the index
-- of the input, and every coin the transaction spends, in the order of the
-- inputs (the introspection opcodes and the signature hash with
-- @SIGHASH_UTXOS@ read them all), with the context of the interpreter.
--
-- The context is shared by all the inputs of one transaction, as the node
-- shares its @PrecomputedTransactionData@: the hashes that every signature
-- of the transaction signs are computed once, by the first input that
-- needs them. It is a lazy field, so that a t'ScriptInput' that is never
-- checked costs nothing. Equality and 'Show' leave it out: it is a
-- function of the other fields.
data ScriptInput = ScriptInput
  { tx :: !Tx,
    index :: !Int,
    coins :: ![Utxo],
    -- | 'Nothing' only if there is not one coin for each input, which
    -- 'scriptInputs' never builds
    context :: Maybe TxContext
  }

instance Eq ScriptInput where
  a == b = (a.tx, a.index, a.coins) == (b.tx, b.index, b.coins)

instance Show ScriptInput where
  showsPrec d si =
    showParen (d > 10) $
      showString "ScriptInput "
        . showsPrec 11 si.tx
        . showChar ' '
        . showsPrec 11 si.index
        . showChar ' '
        . showsPrec 11 si.coins

-- | One t'ScriptInput' for each input of the transaction, all with the same
-- context. Takes the coins in the order of the inputs.
scriptInputs :: Tx -> [Utxo] -> [ScriptInput]
scriptInputs tx coins =
  [ScriptInput {tx, index = i, coins, context} | i <- [0 .. length tx.inputs - 1]]
  where
    context = txContext tx (map (.output) coins)

-- | Run the script of one input with these flags (@CScriptCheck@ without
-- its limiters of SigChecks, which the caller applies to the metrics).
-- Pure and independent of every other input: a caller may run the inputs
-- of a block in parallel, and fold the results in order after.
checkScriptInput :: ScriptFlags -> ScriptInput -> Either ScriptError ScriptMetrics
checkScriptInput flags si = case si.context of
  Just ctx -> verifyScript flags ctx si.index
  Nothing -> Left ErrUnknown
