{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Interpreter
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The script interpreter of Bitcoin Cash, a port of @interpreter.cpp@ of
-- Bitcoin Cash Node 29.2.0 and of what it needs, with the rules in force
-- since the upgrade of May 2026.
--
-- To check an input, build the t'TxContext' of its transaction with the
-- coins it spends, and call 'verifyScript' with 'blockFlags' (a block) or
-- 'standardFlags' (relay). The t'ScriptMetrics' it returns carry the
-- SigChecks of the input, which the limits of a transaction and of a block
-- count:
--
-- > ctx <- txContext tx coins
-- > metrics <- verifyScript standardFlags ctx 0
--
-- The interpreter keeps every flag of the node, one by one, so that the
-- test vectors of the node run as they run there, including the rules
-- before upgrades 11 and 12 behind 'enableMay2025' and 'enableMay2026'.
-- Only the two sets above are meant for use.
--
-- The rules of a transaction and of a block
-- ("Haskoin.Validation.BitcoinCashNode.Transaction", "...Policy",
-- "...Block") build on this module and not the other way round: they read
-- scripts with 'getScriptOp', templates with 'isPayToScriptHash' and
-- 'validPubKeySize', the token prefix of an output with
-- 'unwrapScriptPubKey', and spendability with 'isUnspendable', so that a
-- rule and a script always see the same bytes. To check whole
-- transactions and blocks, use those modules: they run 'verifyScript' the
-- way the node runs it in its mempool and in a block. See the submodules for each
-- part: "Haskoin.Validation.BitcoinCashNode.Interpreter.Eval" (the
-- machine), "...Number" (numbers), "...Metrics" (costs and budgets),
-- "...Context" (the transaction and the signature hash), "...Signature"
-- (rules of form), "...Script" (the reader of scripts), "...Opcode",
-- "...Flags" and "...Error".
module Haskoin.Validation.BitcoinCashNode.Interpreter
  ( -- * Verification
    verifyScript,
    evalScript,
    castToBool,

    -- * Context
    TxContext,
    txContext,
    signatureHash,
    OutputTokens (..),
    unwrapScriptPubKey,

    -- * Flags
    ScriptFlags (..),
    blockFlags,
    standardFlags,
    mandatoryFlags,
    standardNotMandatoryFlags,
    vmLimitsStandard,
    hasFlag,

    -- * Results
    ScriptError (..),
    scriptErrorString,
    ScriptMetrics (..),
    ScriptLimits (..),
    compositeOpCost,
    maxScriptSize,

    -- * Reading scripts
    ScriptOp (..),
    getScriptOp,
    scriptOps,
    checkMinimalPush,
    isPushOnly,
    isPayToScriptHash,
    isUnspendable,
    validPubKeySize,
  )
where

import Haskoin.Validation.BitcoinCashNode.Interpreter.Context
import Haskoin.Validation.BitcoinCashNode.Interpreter.Error
import Haskoin.Validation.BitcoinCashNode.Interpreter.Eval
import Haskoin.Validation.BitcoinCashNode.Interpreter.Flags
import Haskoin.Validation.BitcoinCashNode.Interpreter.Metrics
import Haskoin.Validation.BitcoinCashNode.Interpreter.Script
import Haskoin.Validation.BitcoinCashNode.Interpreter.Signature (validPubKeySize)
