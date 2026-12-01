{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE PatternSynonyms #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Transaction
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The block rules ("consensus") of one Bitcoin transaction that run no
-- script, as Bitcoin Core 32.1 has them: what a transaction must be on its
-- own ('checkTransaction', @consensus\/tx_check.cpp@), what it must be
-- against the coins it spends ('checkTxInputs', @consensus\/tx_verify.cpp@),
-- when it may be mined ('isFinalTx' and the sequence locks of BIP 68 and
-- 113), and what its signature operations cost ('transactionSigOpCost').
--
-- = Two passes, as in the node
--
-- A node checks a transaction in two passes: first everything that needs
-- no script, which is cheap, and then the script of every input
-- (@CheckInputScripts@ of @validation.cpp@), which is where the time goes.
-- Both are here: the rules without scripts, and 'scriptChecks' and
-- 'checkInputScripts', which run the interpreter of
-- "Haskoin.Validation.BitcoinCore.Interpreter" on each input. The functions
-- that check a whole transaction or block
-- ("Haskoin.Validation.BitcoinCore.Policy" and
-- "Haskoin.Validation.BitcoinCore.Block") run the first pass, then the
-- second, in the order of the node.
--
-- The script checks of a transaction are independent of each other, and a
-- t'ScriptCheck' is one of them, a pure value whose result is computed only
-- when asked for. A caller can evaluate a list of them in parallel, as the
-- node hands its @CScriptCheck@ objects to a queue of threads: see
-- t'ScriptCheck'.
--
-- = Only the rules of today
--
-- The node takes flags that switch rules on by height (@SCRIPT_VERIFY_P2SH@,
-- @SCRIPT_VERIFY_WITNESS@, @LOCKTIME_VERIFY_SEQUENCE@). Every one of them
-- is on for any block that this library validates in full (see
-- @doc\/validation\/README.md@), so the functions here take no flags: they
-- are the node with those flags set.
--
-- = Errors
--
-- 'TxError' has one constructor for each reason of refusal that the node
-- can give for a transaction, block rules and relay rules alike, the
-- failure of a script included, so that "Haskoin.Validation.BitcoinCore.Policy" and
-- "Haskoin.Validation.BitcoinCore.Block" share it. 'rejectReason' gives
-- the string of the node (@bad-txns-vin-empty@) and 'txResult' its class
-- of failure (@TxValidationResult@), which tells a caller whether to blame
-- the peer that sent the transaction.
--
-- = Scripts as bytes
--
-- Counting signature operations reads scripts as the node does, one
-- operation at a time with @GetOp@, and stops at the first that cannot be
-- read; the parser of "Haskoin.Script.Common" refuses such a script whole,
-- which would count differently. So this module reads scripts with the
-- reader of the interpreter
-- ('Haskoin.Validation.BitcoinCore.Interpreter.Script.readOp'), the one
-- reader of raw script bytes of the Bitcoin rules.
module Haskoin.Validation.BitcoinCore.Transaction
  ( -- * Errors
    TxError (..),
    NonStandardInput (..),
    TxValidationResult (..),
    RejectReason (..),
    txResult,
    rejectDetails,
    txStateString,

    -- * Constants of the node
    maxBlockWeight,
    maxBlockSigOpsCost,
    coinbaseMaturity,
    witnessScaleFactor,
    maxMoney,
    moneyRange,
    locktimeThreshold,
    sequenceFinal,
    sequenceLocktimeDisableFlag,
    sequenceLocktimeTypeFlag,
    sequenceLocktimeMask,
    sequenceLocktimeGranularity,
    maxPubKeysPerMultisig,
    maxScriptSize,

    -- * One transaction on its own
    checkTransaction,
    isCoinBase,

    -- * The coins it spends
    CheckedInputs (..),
    checkTxInputs,

    -- * When it may be mined
    isFinalTx,
    SequenceLock (..),
    calculateSequenceLocks,
    evaluateSequenceLocks,
    sequenceLocks,

    -- * Signature operations
    legacySigOpCount,
    p2shSigOpCount,
    countWitnessSigOps,
    transactionSigOpCost,
    scriptSigOpCount,
    p2shScriptSigOpCount,

    -- * Sizes
    txStrippedSize,
    txTotalSize,
    transactionWeight,
    inputWitnesses,

    -- * The scripts of the inputs
    PendingScripts (..),
    ScriptCheck (..),
    scriptChecks,
    checkInputScripts,
    standardNotMandatoryFlags,

    -- * Scripts as bytes
    lastPushData,
    isPayToAnchorScript,
    isUnspendable,
  )
where

import Control.Monad (foldM, unless, when)
import Data.Bits (complement, shiftL, (.&.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Serial (serialize)
import Data.HashSet qualified as HashSet
import Data.Int (Int64)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64, Word8)
import Haskoin.Block.Common (BlockHeight)
import Haskoin.Transaction.Common
  ( OutPoint (..),
    Tx (..),
    TxHash,
    TxIn (..),
    TxOut (..),
    WitnessStack,
    nullOutPoint,
    txHash,
    txHashToHex,
    txWeight,
    txWitnessHash,
  )
import Haskoin.Util.Direct (sizeDirect)
import Haskoin.Validation.BitcoinCore.Interpreter
  ( ScriptError (..),
    ScriptFlags,
    consensusFlags,
    scriptErrorString,
    standardFlags,
    txContext,
    verifyScript,
  )
import Haskoin.Validation.BitcoinCore.Interpreter.Flags (flagsFromWord, flagsToWord)
import Haskoin.Validation.BitcoinCore.Interpreter.Script
  ( OpResult (..),
    isPayToAnchor,
    isPayToScriptHash,
    isPushOnly,
    isWitnessProgram,
    maxPubKeysPerMultisig,
    maxScriptSize,
    readOp,
    pattern OP_1,
    pattern OP_16,
    pattern OP_CHECKMULTISIG,
    pattern OP_CHECKMULTISIGVERIFY,
    pattern OP_CHECKSIG,
    pattern OP_CHECKSIGVERIFY,
    pattern OP_RETURN,
  )
import Haskoin.Validation.Amount (maxMoney, moneyRange, signedAmount, toMoney)
import Haskoin.Validation.Common (ChainContext (..), Utxo (..), UtxoView)

-- | Why the node refuses a transaction, for every reason that it can tell
-- from the transaction, its coins, its scripts and its mempool. Each
-- constructor is one reject string of Bitcoin Core 32.1 ('rejectReason'),
-- and 'rejectDetails' gives the debug message that goes with it. Where two
-- checks of the node give the same string, there are two constructors, and
-- their comments say so. The refusals that need a mempool are given by
-- "Haskoin.Validation.BitcoinCore.Mempool.Accept".
data TxError
  = -- | @bad-txns-vin-empty@: no input ('checkTransaction')
    VinEmpty
  | -- | @bad-txns-vout-empty@: no output ('checkTransaction')
    VoutEmpty
  | -- | @bad-txns-oversize@: four times the size without witness is over
    -- 'maxBlockWeight' ('checkTransaction')
    Oversize
  | -- | @bad-txns-vout-negative@: an output of a negative value, read as a
    -- signed 64-bit number as the node reads it ('checkTransaction')
    VoutNegative
  | -- | @bad-txns-vout-toolarge@: an output over 'maxMoney'
    VoutTooLarge
  | -- | @bad-txns-txouttotal-toolarge@: the outputs together over
    -- 'maxMoney'
    TxoutTotalTooLarge
  | -- | @bad-txns-inputs-duplicate@: two inputs spend the same output
    InputsDuplicate
  | -- | @bad-cb-length@: the input script of a coinbase is shorter than 2
    -- bytes or longer than 100
    CoinbaseLength
  | -- | @bad-txns-prevout-null@: an input of a transaction that is not a
    -- coinbase spends the null outpoint
    PrevoutNull
  | -- | @bad-txns-inputs-missingorspent@: an output that the transaction
    -- spends does not exist or is spent ('checkTxInputs', and the
    -- check of the inputs of @MemPoolAccept::PreChecks@)
    InputsMissingOrSpent
  | -- | @bad-txns-premature-spend-of-coinbase@: an output of a coinbase
    -- spent fewer than 'coinbaseMaturity' blocks after it, with the depth
    -- that it was spent at
    PrematureSpendOfCoinbase !Integer
  | -- | @bad-txns-inputvalues-outofrange@: a spent output, or the spent
    -- outputs together, out of 'moneyRange'
    InputValuesOutOfRange
  | -- | @bad-txns-in-belowout@: the outputs are worth more than the inputs,
    -- with both sums
    InBelowOut !Integer !Integer
  | -- | @bad-txns-fee-outofrange@: the fee out of 'moneyRange', which the
    -- node itself states cannot happen after the checks before it
    FeeOutOfRange
  | -- | @coinbase@: a coinbase sent as a loose transaction (relay)
    LooseCoinbase
  | -- | @version@: a version that is not standard (relay, @IsStandardTx@)
    NonStandardVersion
  | -- | @tx-size@: over the standard weight (relay, @IsStandardTx@)
    NonStandardTxSize
  | -- | @scriptsig-size@: an input script over the standard size, with the
    -- index of the input
    ScriptSigSize !Int
  | -- | @scriptsig-not-pushonly@: an input script that does more than push
    -- data, with the index of the input
    ScriptSigNotPushOnly !Int
  | -- | @scriptpubkey@: an output script of no standard form, with the
    -- index of the output
    NonStandardScriptPubKey !Int
  | -- | @datacarrier@: the @OP_RETURN@ outputs together over the limit, with
    -- the index of the output that went over
    DataCarrier !Int
  | -- | @bare-multisig@: a bare multisig output where the policy does not
    -- permit one, with the index of the output
    BareMultisig !Int
  | -- | @dust@: more than one output below the dust threshold (relay,
    -- @IsStandardTx@)
    Dust
  | -- | @dust@: an output below the dust threshold in a transaction that
    -- pays a fee (relay, @PreCheckEphemeralTx@: dust is allowed only in a
    -- transaction of no fee, which its child must pay for)
    DustWithFee
  | -- | @tx-size-small@: under 65 bytes without witness (relay)
    TxSizeSmall
  | -- | @non-final@: the lock time has not passed for the next block (relay)
    NonFinal
  | -- | @non-BIP68-final@: a relative lock time (BIP 68) has not passed for
    -- the next block (relay)
    NonBip68Final
  | -- | @bad-txns-nonstandard-inputs@: an input that spends an output in a
    -- way that the node does not relay, with the reason
    NonStandardInputs !NonStandardInput
  | -- | @bad-witness-nonstandard@: a witness that the node does not relay
    -- (@IsWitnessStandard@)
    WitnessNonStandard
  | -- | @bad-txns-too-many-sigops@: the signature operation cost over the
    -- standard limit, with the cost
    TooManySigOps !Int
  | -- | @min relay fee not met@: the fee, then the fee that the minimum
    -- relay fee rate asks for the size
    MinRelayFeeNotMet !Int64 !Int64
  | -- | @TRUC-violation@: a transaction of version 3 larger than the TRUC
    -- limit, with its virtual size
    TrucTooBig !Int64
  | -- | @mempool-script-verify-flag-failed (...)@: the script of the input
    -- of this index fails, under flags that hold a relay rule
    -- ('checkInputScripts' with 'standardFlags'), with the error of the
    -- interpreter, whose message is in the parentheses. The transaction
    -- may still be valid in a block.
    MempoolScriptVerifyFlagFailed !Int !ScriptError
  | -- | @mempool-script-verify-flag-failed (...)@ as well, for a transaction
    -- with no witness at all that spends a witness program: its witness may
    -- have been stripped on the way, so that the transaction with it may be
    -- good (@PolicyScriptChecks@, @TX_WITNESS_STRIPPED@)
    ScriptWitnessStripped !Int !ScriptError
  | -- | @block-script-verify-flag-failed (...)@: the script of the input of
    -- this index fails under the flags of a block ('checkInputScripts' with
    -- 'consensusFlags'), with the error of the interpreter. No block may
    -- hold the transaction.
    BlockScriptVerifyFlagFailed !Int !ScriptError
  | -- | @txn-already-in-mempool@: the mempool holds this transaction, of the
    -- same witness id (@MemPoolAccept::PreChecks@)
    TxnAlreadyInMempool
  | -- | @txn-same-nonwitness-data-in-mempool@: the mempool holds a
    -- transaction of the same id and another witness
    TxnSameNonwitnessDataInMempool
  | -- | @txn-already-known@: an input is missing, and an output of the
    -- transaction is in the coin set, which says it is in the chain
    TxnAlreadyKnown
  | -- | @bip125-replacement-disallowed@: the transaction spends what one of
    -- the mempool spends where no replacement is allowed (a package given
    -- to @testmempoolaccept@)
    Bip125ReplacementDisallowed
  | -- | @mempool min fee not met@: the fee, then the fee that the rate of a
    -- full mempool asks for the size
    MempoolMinFeeNotMet !Int64 !Int64
  | -- | @TRUC-violation@: a rule of version 3 transactions that needs the
    -- mempool, with the debug message of the node
    MempoolTrucViolation !Text
  | -- | @too many potential replacements@, with @ (including sibling
    -- eviction)@ when the replacement is of a sibling: rule 5 of BIP 125
    -- (whether it is, and the debug message)
    TooManyPotentialReplacements !Bool !Text
  | -- | @insufficient fee@, with @ (including sibling eviction)@ when the
    -- replacement is of a sibling: rules 3 and 4 of BIP 125 (whether it
    -- is, and the debug message)
    InsufficientFee !Bool !Text
  | -- | @too-large-cluster@: a cluster of the mempool would be over its
    -- limits of count or size
    TooLargeCluster
  | -- | @replacement-failed@: the replacement does not improve the feerate
    -- diagram, with the debug message
    ReplacementFailed !Text
  | -- | @bad-txns-spends-conflicting-tx@: the transaction spends an output
    -- of one it replaces, with the debug message
    SpendsConflictingTx !Text
  | -- | @max feerate exceeded@: over the fee rate the caller allows
    -- (@submitpackage@ with @maxfeerate@)
    MaxFeerateExceeded
  | -- | @missing-ephemeral-spends@: a child leaves the dust of a parent
    -- unspent, with the debug message
    EphemeralSpendsMissing !Text
  | -- | @mempool full@: the transaction entered, and was trimmed out at
    -- once (@AcceptSingleTransaction@: it may pass in a package)
    MempoolFullReconsiderable
  | -- | @mempool full@: a transaction of a package that was trimmed out at
    -- once (@AcceptPackage@)
    MempoolFull
  deriving (Eq, Show)

-- | Why an input is not standard (@ValidateInputsStandardness@). The node
-- gives one reject string for all of them, @bad-txns-nonstandard-inputs@,
-- and tells them apart in its debug message only.
data NonStandardInput
  = -- | the signature operations of the input scripts and of the outputs
    -- they spend, counted as BIP 54 counts them, over the limit
    Bip54SigOps
  | -- | the input of this index spends an output of no known form
    UnknownScript !Int
  | -- | the input of this index spends a witness program of a version that
    -- has no meaning yet
    UndefinedWitnessProgram !Int
  | -- | the input script of this index, for a P2SH output, cannot be run to
    -- a stack, with the error of the interpreter (the node writes its
    -- message in its debug message)
    P2shScriptSigMalformed !Int !ScriptError
  | -- | the input script of this index, for a P2SH output, leaves nothing
    -- on the stack
    RedeemScriptMissing !Int
  | -- | the redeem script of this index has this many signature
    -- operations, over the limit of 15
    RedeemScriptSigOps !Int !Int
  deriving (Eq, Show)

-- | The class of a failure, as the node tells it to its peer logic
-- (@TxValidationResult@ of @consensus\/validation.h@): whether the
-- transaction breaks the rules of the chain, only the policy of the node,
-- or may be good later.
data TxValidationResult
  = -- | invalid by the rules of the chain
    TxConsensus
  | -- | an input breaks the policy, and the inputs are covered by the id
    TxInputsNotStandard
  | -- | the transaction breaks the policy
    TxNotStandard
  | -- | an input is missing
    TxMissingInputs
  | -- | a coinbase spent too early, or a lock time not passed
    TxPrematureSpend
  | -- | the witness may have been changed by a third party
    TxWitnessMutated
  | -- | the witness is missing
    TxWitnessStripped
  | -- | already in the mempool or the chain
    TxConflict
  | -- | a limit of the mempool
    TxMempoolPolicy
  | -- | the node has no mempool
    TxNoMempool
  | -- | fails the policy alone, may pass in a package
    TxReconsiderable
  | -- | not looked at, as its package failed
    TxUnknown
  deriving (Eq, Show, Enum, Bounded)

-- | The reject string of the node for a refusal: what Bitcoin Core logs and
-- returns over RPC (@testmempoolaccept@, @submitblock@).
class RejectReason e where
  rejectReason :: e -> Text

instance RejectReason TxError where
  rejectReason e = case e of
    VinEmpty -> "bad-txns-vin-empty"
    VoutEmpty -> "bad-txns-vout-empty"
    Oversize -> "bad-txns-oversize"
    VoutNegative -> "bad-txns-vout-negative"
    VoutTooLarge -> "bad-txns-vout-toolarge"
    TxoutTotalTooLarge -> "bad-txns-txouttotal-toolarge"
    InputsDuplicate -> "bad-txns-inputs-duplicate"
    CoinbaseLength -> "bad-cb-length"
    PrevoutNull -> "bad-txns-prevout-null"
    InputsMissingOrSpent -> "bad-txns-inputs-missingorspent"
    PrematureSpendOfCoinbase _ -> "bad-txns-premature-spend-of-coinbase"
    InputValuesOutOfRange -> "bad-txns-inputvalues-outofrange"
    InBelowOut _ _ -> "bad-txns-in-belowout"
    FeeOutOfRange -> "bad-txns-fee-outofrange"
    LooseCoinbase -> "coinbase"
    NonStandardVersion -> "version"
    NonStandardTxSize -> "tx-size"
    ScriptSigSize _ -> "scriptsig-size"
    ScriptSigNotPushOnly _ -> "scriptsig-not-pushonly"
    NonStandardScriptPubKey _ -> "scriptpubkey"
    DataCarrier _ -> "datacarrier"
    BareMultisig _ -> "bare-multisig"
    Dust -> "dust"
    DustWithFee -> "dust"
    TxSizeSmall -> "tx-size-small"
    NonFinal -> "non-final"
    NonBip68Final -> "non-BIP68-final"
    NonStandardInputs _ -> "bad-txns-nonstandard-inputs"
    WitnessNonStandard -> "bad-witness-nonstandard"
    TooManySigOps _ -> "bad-txns-too-many-sigops"
    MinRelayFeeNotMet _ _ -> "min relay fee not met"
    TrucTooBig _ -> "TRUC-violation"
    MempoolScriptVerifyFlagFailed _ err -> withError "mempool-script-verify-flag-failed" err
    ScriptWitnessStripped _ err -> withError "mempool-script-verify-flag-failed" err
    BlockScriptVerifyFlagFailed _ err -> withError "block-script-verify-flag-failed" err
    TxnAlreadyInMempool -> "txn-already-in-mempool"
    TxnSameNonwitnessDataInMempool -> "txn-same-nonwitness-data-in-mempool"
    TxnAlreadyKnown -> "txn-already-known"
    Bip125ReplacementDisallowed -> "bip125-replacement-disallowed"
    MempoolMinFeeNotMet _ _ -> "mempool min fee not met"
    MempoolTrucViolation _ -> "TRUC-violation"
    TooManyPotentialReplacements sibling _ -> "too many potential replacements" <> siblingNote sibling
    InsufficientFee sibling _ -> "insufficient fee" <> siblingNote sibling
    TooLargeCluster -> "too-large-cluster"
    ReplacementFailed _ -> "replacement-failed"
    SpendsConflictingTx _ -> "bad-txns-spends-conflicting-tx"
    MaxFeerateExceeded -> "max feerate exceeded"
    EphemeralSpendsMissing _ -> "missing-ephemeral-spends"
    MempoolFullReconsiderable -> "mempool full"
    MempoolFull -> "mempool full"
    where
      siblingNote sibling = if sibling then " (including sibling eviction)" else ""
      withError prefix err = prefix <> " (" <> scriptErrorString err <> ")"

-- | The class of a refusal, as the node gives it with its reject string.
txResult :: TxError -> TxValidationResult
txResult e = case e of
  InputsMissingOrSpent -> TxMissingInputs
  PrematureSpendOfCoinbase _ -> TxPrematureSpend
  NonStandardVersion -> TxNotStandard
  NonStandardTxSize -> TxNotStandard
  ScriptSigSize _ -> TxNotStandard
  ScriptSigNotPushOnly _ -> TxNotStandard
  NonStandardScriptPubKey _ -> TxNotStandard
  DataCarrier _ -> TxNotStandard
  BareMultisig _ -> TxNotStandard
  Dust -> TxNotStandard
  DustWithFee -> TxNotStandard
  TxSizeSmall -> TxNotStandard
  TooManySigOps _ -> TxNotStandard
  NonFinal -> TxPrematureSpend
  NonBip68Final -> TxPrematureSpend
  NonStandardInputs _ -> TxInputsNotStandard
  WitnessNonStandard -> TxWitnessMutated
  MinRelayFeeNotMet _ _ -> TxReconsiderable
  TrucTooBig _ -> TxMempoolPolicy
  MempoolScriptVerifyFlagFailed _ _ -> TxNotStandard
  ScriptWitnessStripped _ _ -> TxWitnessStripped
  BlockScriptVerifyFlagFailed _ _ -> TxConsensus
  VinEmpty -> TxConsensus
  VoutEmpty -> TxConsensus
  Oversize -> TxConsensus
  VoutNegative -> TxConsensus
  VoutTooLarge -> TxConsensus
  TxoutTotalTooLarge -> TxConsensus
  InputsDuplicate -> TxConsensus
  CoinbaseLength -> TxConsensus
  PrevoutNull -> TxConsensus
  InputValuesOutOfRange -> TxConsensus
  InBelowOut _ _ -> TxConsensus
  FeeOutOfRange -> TxConsensus
  LooseCoinbase -> TxConsensus
  TxnAlreadyInMempool -> TxConflict
  TxnSameNonwitnessDataInMempool -> TxConflict
  TxnAlreadyKnown -> TxConflict
  Bip125ReplacementDisallowed -> TxMempoolPolicy
  MempoolMinFeeNotMet _ _ -> TxReconsiderable
  MempoolTrucViolation _ -> TxMempoolPolicy
  TooManyPotentialReplacements _ _ -> TxMempoolPolicy
  InsufficientFee _ _ -> TxReconsiderable
  TooLargeCluster -> TxMempoolPolicy
  ReplacementFailed _ -> TxReconsiderable
  SpendsConflictingTx _ -> TxConsensus
  MaxFeerateExceeded -> TxMempoolPolicy
  EphemeralSpendsMissing _ -> TxMempoolPolicy
  MempoolFullReconsiderable -> TxReconsiderable
  MempoolFull -> TxMempoolPolicy

-- | The debug message that the node gives with a refusal of this
-- transaction, empty where it gives none: what @testmempoolaccept@ shows
-- after the reject string in @reject-details@, and @sendrawtransaction@ in
-- its error. Amounts are written by @FormatMoney@.
rejectDetails :: Tx -> TxError -> Text
rejectDetails tx e = case e of
  PrematureSpendOfCoinbase depth -> "tried to spend coinbase at depth " <> showT depth
  InBelowOut vin vout -> "value in (" <> money vin <> ") < value out (" <> money vout <> ")"
  NonStandardInputs why -> case why of
    Bip54SigOps -> "non-witness sigops exceed bip54 limit"
    UnknownScript i -> "input " <> showT i <> " script unknown"
    UndefinedWitnessProgram i -> "input " <> showT i <> " witness program is undefined"
    P2shScriptSigMalformed i err ->
      "p2sh scriptsig malformed (input " <> showT i <> ": " <> scriptErrorString err <> ")"
    RedeemScriptMissing i -> "input " <> showT i <> " P2SH redeemscript missing"
    RedeemScriptSigOps i n -> "p2sh redeemscript sigops exceed limit (input " <> showT i <> ": " <> showT n <> " > 15)"
  DustWithFee -> "tx with dust output must be 0-fee"
  TooManySigOps n -> showT n
  MinRelayFeeNotMet fee needed -> showT fee <> " < " <> showT needed
  MempoolMinFeeNotMet fee needed -> showT fee <> " < " <> showT needed
  TrucTooBig size ->
    "version=3 tx " <> txHashToHex (txHash tx) <> " (wtxid=" <> txHashToHex (txWitnessHash tx)
      <> ") is too big: " <> showT size <> " > 10000 virtual bytes"
  MempoolScriptVerifyFlagFailed i _ -> inputNote i
  ScriptWitnessStripped i _ -> inputNote i
  BlockScriptVerifyFlagFailed i _ -> inputNote i
  MempoolTrucViolation m -> m
  TooManyPotentialReplacements _ m -> m
  InsufficientFee _ m -> m
  ReplacementFailed m -> m
  SpendsConflictingTx m -> m
  EphemeralSpendsMissing m -> m
  _ -> ""
  where
    showT :: (Show a) => a -> Text
    showT = T.pack . show
    inputNote i = case drop i tx.inputs of
      input : _ ->
        T.concat
          [ "input ",
            showT i,
            " of ",
            txHashToHex (txHash tx),
            " (wtxid ",
            txHashToHex (txWitnessHash tx),
            "), spending ",
            txHashToHex input.outpoint.hash,
            ":",
            showT input.outpoint.index
          ]
      [] -> ""
    money :: Integer -> Text
    money n =
      let q = abs n `div` 100000000
          r = abs n `mod` 100000000
          digits = T.justifyRight 8 '0' (showT r)
          trimmed = T.dropWhileEnd (== '0') (T.drop 2 digits)
       in (if n < 0 then "-" else "") <> showT q <> "." <> T.take 2 digits <> trimmed

-- | @ValidationState::ToString@: the reject string, then the debug message
-- after a comma if there is one.
txStateString :: Tx -> TxError -> Text
txStateString tx e = case rejectDetails tx e of
  "" -> rejectReason e
  d -> rejectReason e <> ", " <> d

-- | @MAX_BLOCK_WEIGHT@: the most that a block may weigh (BIP 141).
maxBlockWeight :: Int
maxBlockWeight = 4000000

-- | @MAX_BLOCK_SIGOPS_COST@: the most signature operation cost that a block
-- may have.
maxBlockSigOpsCost :: Int
maxBlockSigOpsCost = 80000

-- | @COINBASE_MATURITY@: how many blocks after its own an output of a
-- coinbase may be spent.
coinbaseMaturity :: Integer
coinbaseMaturity = 100

-- | @WITNESS_SCALE_FACTOR@: what a byte outside the witness weighs, against
-- one inside.
witnessScaleFactor :: Int
witnessScaleFactor = 4

-- | @LOCKTIME_THRESHOLD@: a lock time below it is a height, and from it a
-- time.
locktimeThreshold :: Word32
locktimeThreshold = 500000000

-- | @CTxIn::SEQUENCE_FINAL@: the sequence of an input that waives the lock
-- time.
sequenceFinal :: Word32
sequenceFinal = 0xffffffff

-- | @SEQUENCE_LOCKTIME_DISABLE_FLAG@: a sequence with this bit is no
-- relative lock time (BIP 68).
sequenceLocktimeDisableFlag :: Word32
sequenceLocktimeDisableFlag = 0x80000000

-- | @SEQUENCE_LOCKTIME_TYPE_FLAG@: a relative lock time with this bit counts
-- units of 512 seconds, and blocks without it.
sequenceLocktimeTypeFlag :: Word32
sequenceLocktimeTypeFlag = 0x00400000

-- | @SEQUENCE_LOCKTIME_MASK@: the bits of a sequence that hold the relative
-- lock time.
sequenceLocktimeMask :: Word32
sequenceLocktimeMask = 0x0000ffff

-- | @SEQUENCE_LOCKTIME_GRANULARITY@: a relative lock time in time counts
-- units of two to this power of seconds.
sequenceLocktimeGranularity :: Int
sequenceLocktimeGranularity = 9

-- | @CTransaction::IsCoinBase@: one input, which spends the null outpoint.
isCoinBase :: Tx -> Bool
isCoinBase tx = case tx.inputs of
  [i] -> i.outpoint == nullOutPoint
  _ -> False

-- | @CheckTransaction@ of @consensus\/tx_check.cpp@: what a transaction must
-- be whatever its context, in the order of the node, so that the first
-- error is the one the node gives. It does not look at the witness, which
-- a third party can change without changing the id of the transaction:
-- the size checked is the size without it.
--
-- The values of the outputs are read as signed 64-bit numbers, as the node
-- reads them, so that a value of @0xffffffffffffffff@ is negative.
checkTransaction :: Tx -> Either TxError ()
checkTransaction tx = do
  when (null tx.inputs) $ Left VinEmpty
  when (null tx.outputs) $ Left VoutEmpty
  when (txStrippedSize tx * witnessScaleFactor > maxBlockWeight) $ Left Oversize
  _ <- foldM addOutput 0 tx.outputs
  noDuplicate HashSet.empty tx.inputs
  if isCoinBase tx
    then do
      let size = case tx.inputs of
            (i : _) -> B.length i.script
            [] -> 0
      when (size < 2 || size > 100) $ Left CoinbaseLength
    else when (any ((== nullOutPoint) . (.outpoint)) tx.inputs) $ Left PrevoutNull
  where
    addOutput :: Integer -> TxOut -> Either TxError Integer
    addOutput total o = do
      let v = signedAmount o.value
      when (v < 0) $ Left VoutNegative
      when (v > maxMoney) $ Left VoutTooLarge
      let total' = total + v
      unless (moneyRange total') $ Left TxoutTotalTooLarge
      return total'
    noDuplicate :: HashSet.HashSet OutPoint -> [TxIn] -> Either TxError ()
    noDuplicate _ [] = Right ()
    noDuplicate seen (i : is)
      | HashSet.member i.outpoint seen = Left InputsDuplicate
      | otherwise = noDuplicate (HashSet.insert i.outpoint seen) is

-- | What 'checkTxInputs' found: the coin that each input spends, in the
-- order of the inputs, and the fee.
data CheckedInputs = CheckedInputs
  { coins :: ![Utxo],
    fee :: !Word64
  }
  deriving (Eq, Show)

-- | A transaction and the output that each of its inputs spends, in
-- order: what its scripts need ('scriptChecks'). The functions of a whole
-- transaction or block find the spent outputs as they check the inputs,
-- and give them back in this form.
data PendingScripts = PendingScripts
  { tx :: !Tx,
    spent :: ![TxOut]
  }
  deriving (Eq, Show)

-- | The check of the script of one input: @CScriptCheck@ of
-- @validation.cpp@. It names the input, and holds the verdict of the
-- interpreter ('verifyScript') on it, which is not computed until it is
-- asked for: a list of checks costs nothing to build, and each check can be
-- run on its own.
--
-- = Running checks in parallel
--
-- The checks of a block do not depend on each other, and the node runs
-- them on a queue of threads (@CCheckQueue@). Here the field 'result' is
-- lazy, so a caller that wants the same evaluates the results with the
-- sparks of GHC, which @base@ has in "GHC.Conc", before it reads them in
-- order:
--
-- > import GHC.Conc (par, pseq)
-- >
-- > runParallel :: [ScriptCheck] -> [ScriptCheck]
-- > runParallel checks = foldr (\c rest -> c.result `par` rest) () checks `pseq` checks
--
-- and then hands the list to the function that reports the first failure
-- ('checkInputScripts' does it for a transaction,
-- @Haskoin.Validation.BitcoinCore.Block.runScriptChecks@ for a block).
-- A check takes some tens of microseconds, which is more than a spark
-- costs; group them in chunks of some tens when there are thousands. The
-- program must be built with @-threaded@ and run with @+RTS -N@. The
-- digests that the inputs of a transaction share are computed once, by
-- whichever check needs them first.
data ScriptCheck = ScriptCheck
  { -- | the id of the transaction
    txid :: !TxHash,
    -- | its witness id, by which a caller knows the transactions whose
    -- scripts it has verified already (as the script cache of the node)
    wtxid :: !TxHash,
    -- | the index of the input
    input :: !Int,
    -- | the flags it is verified with
    flags :: !ScriptFlags,
    -- | the verdict of the interpreter, computed when first asked for. Lazy
    -- on purpose: see the comment of the type. Comparing or showing a check
    -- computes it.
    result :: Either ScriptError ()
  }
  deriving (Eq, Show)

-- | The checks of the scripts of a transaction, one for each input, in
-- order, given the output that each input spends: @CheckInputScripts@ of
-- @validation.cpp@ with a vector for the checks (@pvChecks@). A coinbase
-- has none. The digests that the inputs share are computed once for the
-- transaction, by the first check that needs them, as the node computes
-- @PrecomputedTransactionData@ once.
--
-- Each input is checked whatever the result of the others. With fewer or
-- more spent outputs than inputs, which a caller of the rules of this
-- module cannot reach, every check fails with 'ErrUnknownError'.
scriptChecks :: ScriptFlags -> Tx -> [TxOut] -> [ScriptCheck]
scriptChecks flags tx spent
  | isCoinBase tx = []
  | otherwise = zipWith check [0 ..] tx.inputs
  where
    context = txContext tx spent
    txid = txHash tx
    wtxid = txWitnessHash tx
    check :: Int -> TxIn -> ScriptCheck
    check i _ =
      ScriptCheck
        { txid,
          wtxid,
          input = i,
          flags,
          result = maybe (Left ErrUnknownError) (\ctx -> verifyScript flags ctx i) context
        }

-- | @CheckInputScripts@ of @validation.cpp@: the script of every input of a
-- transaction, in order, under a set of flags, given the outputs that the
-- inputs spend. The first that fails is the error, with the reject string
-- that the node gives for those flags:
--
-- * flags with a rule of relay that is not a rule of blocks
--   ('standardNotMandatoryFlags'), as 'standardFlags':
--   'MempoolScriptVerifyFlagFailed', which does not say that the
--   transaction is invalid in a block;
-- * flags of blocks only, as 'consensusFlags': 'BlockScriptVerifyFlagFailed'.
--
-- Bitcoin Core 32.1 does not run a failed check again with fewer flags to
-- tell the two apart, as versions before 30 did (@non-mandatory-script-verify-flag@
-- and @mandatory-script-verify-flag-failed@): the reject string follows the
-- flags of the check alone. A coinbase passes.
checkInputScripts :: ScriptFlags -> Tx -> [TxOut] -> Either TxError ()
checkInputScripts flags tx spent = go (scriptChecks flags tx spent)
  where
    go :: [ScriptCheck] -> Either TxError ()
    go [] = Right ()
    go (c : cs) = case c.result of
      Right () -> go cs
      Left err
        | flagsToWord flags .&. flagsToWord standardNotMandatoryFlags /= 0 ->
            Left (MempoolScriptVerifyFlagFailed c.input err)
        | otherwise -> Left (BlockScriptVerifyFlagFailed c.input err)

-- | @STANDARD_NOT_MANDATORY_VERIFY_FLAGS@ of @policy\/policy.h@: the flags
-- of 'standardFlags' that are not in 'consensusFlags', the rules of relay
-- alone. A script that fails with one of them set may still be valid in a
-- block.
standardNotMandatoryFlags :: ScriptFlags
standardNotMandatoryFlags =
  flagsFromWord (flagsToWord standardFlags .&. complement (flagsToWord consensusFlags))

-- | @Consensus::CheckTxInputs@ of @consensus\/tx_verify.cpp@: every input
-- spends an output that is there; an output of a coinbase is
-- 'coinbaseMaturity' blocks deep; the inputs are in range, and worth at
-- least the outputs. Returns the coins spent and the fee.
--
-- The height is that of the block that would hold the transaction: the
-- block under validation, or one above the best block for the mempool. The
-- transaction must have passed 'checkTransaction', which bounds its
-- outputs; this function is not for a coinbase, which spends nothing.
checkTxInputs :: UtxoView -> BlockHeight -> Tx -> Either TxError CheckedInputs
checkTxInputs view spendHeight tx = do
  coins <- maybe (Left InputsMissingOrSpent) Right (mapM (view . (.outpoint)) tx.inputs)
  valueIn <- foldM addCoin 0 coins
  let valueOut = sum (map (signedAmount . (.value)) tx.outputs)
  when (valueIn < valueOut) $ Left (InBelowOut valueIn valueOut)
  fee <- maybe (Left FeeOutOfRange) Right (toMoney (valueIn - valueOut))
  return CheckedInputs {coins, fee}
  where
    addCoin :: Integer -> Utxo -> Either TxError Integer
    addCoin total coin = do
      let depth = toInteger spendHeight - toInteger coin.height
      when (coin.coinbase && depth < coinbaseMaturity) $ Left (PrematureSpendOfCoinbase depth)
      let v = signedAmount coin.output.value
          total' = total + v
      unless (moneyRange v && moneyRange total') $ Left InputValuesOutOfRange
      return total'

-- | @IsFinalTx@ of @consensus\/tx_verify.cpp@: whether a transaction may be
-- in a block of this height whose lock times are compared with this time.
-- Since BIP 113 that time is the median time past of the parent block.
-- The lock time is waived when every input has 'sequenceFinal'.
isFinalTx :: BlockHeight -> Int64 -> Tx -> Bool
isFinalTx height blockTime tx
  | tx.locktime == 0 = True
  | lockTime < cutoff = True
  | otherwise = all ((== sequenceFinal) . (.sequence)) tx.inputs
  where
    lockTime = fromIntegral tx.locktime :: Int64
    cutoff
      | tx.locktime < locktimeThreshold = fromIntegral height
      | otherwise = blockTime

-- | The relative lock times of a transaction, as the lock time of a
-- transaction is: the last height and the last median time past at which it
-- may not be mined yet. @-1@ is no lock. This is the pair that
-- @CalculateSequenceLocks@ returns.
data SequenceLock = SequenceLock
  { height :: !Int64,
    time :: !Int64
  }
  deriving (Eq, Show)

-- | @CalculateSequenceLocks@ of @consensus\/tx_verify.cpp@ (BIP 68), given
-- the height of the coin that each input spends, in order, and where the
-- chain stands. A lock in time counts from the median time past of the
-- block before the one that holds the coin ('medianTimeAt' of the
-- context, at the height of the coin less one, or 0).
--
-- 'Nothing' when the context does not know such a median time past: the
-- caller cannot tell whether the lock has passed, and the transaction is
-- refused ('sequenceLocks').
--
-- The node applies BIP 68 when its flag @LOCKTIME_VERIFY_SEQUENCE@ is set,
-- which it is for every block today and for the mempool; this function is
-- the node with the flag set. A transaction of version 1 has no relative
-- lock. Heights are computed as 'Int64', where the node uses @int@: the two
-- agree for every height below two to the 31st.
calculateSequenceLocks :: ChainContext -> Tx -> [BlockHeight] -> Maybe SequenceLock
calculateSequenceLocks ctx tx prevHeights
  | tx.version < 2 = Just none
  | otherwise = foldM step none (zip tx.inputs prevHeights)
  where
    none = SequenceLock {height = -1, time = -1}
    step :: SequenceLock -> (TxIn, BlockHeight) -> Maybe SequenceLock
    step acc (input, coinHeight)
      | input.sequence .&. sequenceLocktimeDisableFlag /= 0 = Just acc
      | input.sequence .&. sequenceLocktimeTypeFlag /= 0 = do
          coinTime <- ctx.medianTimeAt (if coinHeight == 0 then 0 else coinHeight - 1)
          let units = input.sequence .&. sequenceLocktimeMask
              wait = fromIntegral (units `shiftL` sequenceLocktimeGranularity) :: Int64
          Just (SequenceLock acc.height (max acc.time (fromIntegral coinTime + wait - 1)))
      | otherwise =
          let wait = fromIntegral (input.sequence .&. sequenceLocktimeMask) :: Int64
           in Just (SequenceLock (max acc.height (fromIntegral coinHeight + wait - 1)) acc.time)

-- | @EvaluateSequenceLocks@ of @consensus\/tx_verify.cpp@: whether the
-- locks have passed for the block of the context, whose parent has its
-- median time past.
evaluateSequenceLocks :: ChainContext -> SequenceLock -> Bool
evaluateSequenceLocks ctx lock =
  not (lock.height >= fromIntegral ctx.height || lock.time >= fromIntegral ctx.medianTimePast)

-- | @SequenceLocks@ of @consensus\/tx_verify.cpp@: 'calculateSequenceLocks'
-- then 'evaluateSequenceLocks'. A lock that the context cannot evaluate has
-- not passed.
sequenceLocks :: ChainContext -> Tx -> [BlockHeight] -> Bool
sequenceLocks ctx tx prevHeights =
  maybe False (evaluateSequenceLocks ctx) (calculateSequenceLocks ctx tx prevHeights)

-- | @GetLegacySigOpCount@ of @consensus\/tx_verify.cpp@: the signature
-- operations of the input and output scripts, counted the old way, which
-- counts 'maxPubKeysPerMultisig' for any @OP_CHECKMULTISIG@.
legacySigOpCount :: Tx -> Int
legacySigOpCount tx =
  sum (map (\i -> scriptSigOpCount False i.script) tx.inputs)
    + sum (map (\o -> scriptSigOpCount False o.script) tx.outputs)

-- | @GetP2SHSigOpCount@ of @consensus\/tx_verify.cpp@: the signature
-- operations of the redeem scripts of the inputs that spend P2SH outputs,
-- given the outputs that the inputs spend, in order. Zero for a coinbase.
p2shSigOpCount :: Tx -> [TxOut] -> Int
p2shSigOpCount tx spent
  | isCoinBase tx = 0
  | otherwise = sum (zipWith count tx.inputs spent)
  where
    count :: TxIn -> TxOut -> Int
    count input prev
      | isPayToScriptHash prev.script = p2shScriptSigOpCount prev.script input.script
      | otherwise = 0

-- | @CountWitnessSigOps@ of @script\/interpreter.cpp@: the signature
-- operations of the witness of an input, given its input script, the output
-- script that it spends and its witness stack. Only version 0 programs have
-- any: one for a key hash, and those of the witness script for a script
-- hash. The node with @SCRIPT_VERIFY_WITNESS@ set, as it is today.
countWitnessSigOps :: ByteString -> ByteString -> WitnessStack -> Int
countWitnessSigOps scriptSig scriptPubKey witness =
  case isWitnessProgram scriptPubKey of
    Just (version, program) -> witnessSigOps version program
    Nothing
      | isPayToScriptHash scriptPubKey && isPushOnly scriptSig ->
          case lastPushData scriptSig >>= isWitnessProgram of
            Just (version, program) -> witnessSigOps version program
            Nothing -> 0
      | otherwise -> 0
  where
    witnessSigOps :: Int -> ByteString -> Int
    witnessSigOps 0 program
      | B.length program == 20 = 1
      | B.length program == 32 = maybe 0 (scriptSigOpCount True) (lastOf witness)
    witnessSigOps _ _ = 0
    lastOf :: [a] -> Maybe a
    lastOf = foldl (\_ x -> Just x) Nothing

-- | @GetTransactionSigOpCost@ of @consensus\/tx_verify.cpp@: the signature
-- operation cost of a transaction, given the outputs that its inputs spend,
-- in order: four for each legacy and P2SH operation, one for each witness
-- operation. A coinbase counts its legacy operations only, and its spent
-- outputs are not looked at.
--
-- The node with @SCRIPT_VERIFY_P2SH@ and @SCRIPT_VERIFY_WITNESS@ set, as
-- they are for every block today and for the mempool.
transactionSigOpCost :: Tx -> [TxOut] -> Int
transactionSigOpCost tx spent
  | isCoinBase tx = legacy
  | otherwise =
      legacy
        + p2shSigOpCount tx spent * witnessScaleFactor
        + sum (zipWith3 witnessOps tx.inputs spent (inputWitnesses tx))
  where
    legacy = legacySigOpCount tx * witnessScaleFactor
    witnessOps :: TxIn -> TxOut -> WitnessStack -> Int
    witnessOps input prev = countWitnessSigOps input.script prev.script

-- | @CScript::GetSigOpCount(bool)@ of @script\/script.cpp@: the signature
-- operations of a script, read up to the first operation that cannot be
-- read. Accurate counting ('True') counts the keys of an
-- @OP_CHECKMULTISIG@ after @OP_1@ to @OP_16@; otherwise every one counts
-- 'maxPubKeysPerMultisig'.
scriptSigOpCount :: Bool -> ByteString -> Int
scriptSigOpCount accurate = go 0 0xff
  where
    go :: Int -> Word8 -> ByteString -> Int
    -- each step drops at least one byte, so the loop ends
    go !n lastOp s = case readOp s of
      OpNext op _ used
        | op == OP_CHECKSIG || op == OP_CHECKSIGVERIFY -> go (n + 1) op (B.drop used s)
        | op == OP_CHECKMULTISIG || op == OP_CHECKMULTISIGVERIFY -> go (n + multisig lastOp) op (B.drop used s)
        | otherwise -> go n op (B.drop used s)
      _ -> n
    multisig :: Word8 -> Int
    multisig lastOp
      | accurate && lastOp >= OP_1 && lastOp <= OP_16 = fromIntegral (lastOp - OP_1 + 1)
      | otherwise = maxPubKeysPerMultisig

-- | @CScript::GetSigOpCount(const CScript&)@ of @script\/script.cpp@: the
-- signature operations of an output script and the input script that
-- spends it. For a P2SH output, those of the redeem script, which is the
-- last push of the input script, counted accurately; zero if the input
-- script does more than push. For any other output, those of the output
-- script, counted accurately.
p2shScriptSigOpCount :: ByteString -> ByteString -> Int
p2shScriptSigOpCount scriptPubKey scriptSig
  | not (isPayToScriptHash scriptPubKey) = scriptSigOpCount True scriptPubKey
  | otherwise = maybe 0 (scriptSigOpCount True) (lastPushData scriptSig)

-- | The size of a transaction without its witness, as the node serializes
-- it with @TX_NO_WITNESS@.
txStrippedSize :: Tx -> Int
txStrippedSize tx = sizeDirect (serialize (tx {witness = []} :: Tx))

-- | The size of a transaction with its witness (@TX_WITH_WITNESS@).
txTotalSize :: Tx -> Int
txTotalSize tx = sizeDirect (serialize tx)

-- | @GetTransactionWeight@ of @consensus\/validation.h@: three times the size
-- without witness, plus the size with it. The library's 'txWeight'.
transactionWeight :: Tx -> Int
transactionWeight = txWeight

-- | The witness stack of each input, in order: empty for an input that the
-- witness list leaves out, and none for a stack beyond the inputs, as
-- t'Tx' explains.
inputWitnesses :: Tx -> [WitnessStack]
inputWitnesses tx = zipWith const (tx.witness ++ repeat []) tx.inputs

-- | The data of the last operation of a script that only pushes, empty if
-- that operation is a number or the script is empty: what the node takes as
-- the redeem script of a P2SH input. 'Nothing' if an operation cannot be
-- read or is not a push.
lastPushData :: ByteString -> Maybe ByteString
lastPushData = go B.empty
  where
    -- each step drops at least one byte, so the loop ends
    go :: ByteString -> ByteString -> Maybe ByteString
    go lastData s = case readOp s of
      OpEnd -> Just lastData
      OpBad _ -> Nothing
      OpNext op pushed used
        | op > OP_16 -> Nothing
        | otherwise -> go pushed (B.drop used s)

-- | @CScript::IsPayToAnchor()@: the output of a fee bump, @OP_1@ and a push
-- of the two bytes @4e73@. The interpreter has the form of the node that
-- takes the version and the program of a witness program
-- ('Haskoin.Validation.BitcoinCore.Interpreter.Script.isPayToAnchor').
isPayToAnchorScript :: ByteString -> Bool
isPayToAnchorScript s = maybe False (uncurry isPayToAnchor) (isWitnessProgram s)

-- | @CScript::IsUnspendable@: a script that starts with @OP_RETURN@, or is
-- larger than 'maxScriptSize'.
isUnspendable :: ByteString -> Bool
isUnspendable s = B.take 1 s == B.singleton OP_RETURN || B.length s > maxScriptSize
