{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Interpreter
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The script interpreter of Bitcoin Core 32.1: a port of
-- @script\/interpreter.cpp@, function by function and check by check, so
-- that an input passes here exactly when it passes in the node, and fails
-- with the error the node sets.
--
-- = Use
--
-- > ctx <- txContext tx spentOutputs   -- once for the transaction
-- > verifyScript consensusFlags ctx i  -- for each input i
--
-- 'txContext' takes the transaction and the output each of its inputs
-- spends, and computes the hashes that the signatures of all inputs share
-- once, when the first needs them. 'verifyScript' verifies one input:
-- 'Right' means that the input may be in a block ('consensusFlags') or
-- that a node relays it ('standardFlags').
--
-- __Only 'consensusFlags' and 'standardFlags' are meant for callers.__
-- Every flag of the node is there one by one ('ScriptFlag'), because the
-- test vectors of the node need them, but a spend that passes with fewer
-- flags than 'consensusFlags' can still be invalid in every block.
--
-- = What is not here
--
-- The rules of a transaction that are not scripts (the counts of
-- signature operations, amounts, lock times of the transaction itself) are
-- in @Haskoin.Validation.BitcoinCore.Transaction@. This module verifies
-- scripts only, and trusts the outputs it is given as the ones spent.
--
-- = Layout
--
-- * "Haskoin.Validation.BitcoinCore.Interpreter.Verify": @VerifyScript@,
--   witness programs, Taproot, and the checker of a transaction.
-- * "Haskoin.Validation.BitcoinCore.Interpreter.Eval": @EvalScript@.
-- * "Haskoin.Validation.BitcoinCore.Interpreter.SigHash": the context and
--   the digests of signatures.
-- * "Haskoin.Validation.BitcoinCore.Interpreter.Signature": the encoding of
--   signatures and keys, and ECDSA.
-- * "Haskoin.Validation.BitcoinCore.Interpreter.Script": the reading of
--   opcodes from bytes, and the opcodes.
-- * "Haskoin.Validation.BitcoinCore.Interpreter.Number": numbers.
-- * "Haskoin.Validation.BitcoinCore.Interpreter.Flags" and
--   "Haskoin.Validation.BitcoinCore.Interpreter.Error".
module Haskoin.Validation.BitcoinCore.Interpreter
  ( -- * Verifying an input
    TxContext,
    txContext,
    verifyScript,

    -- * Flags
    consensusFlags,
    standardFlags,
    ScriptFlag (..),
    ScriptFlags,
    noFlags,
    flagSet,
    hasFlag,
    addFlag,
    removeFlag,
    flagsToList,
    scriptFlagName,
    parseScriptFlag,

    -- * Errors
    ScriptError (..),
    scriptErrorString,
    scriptErrorCode,

    -- * Lower level
    verifyScriptWith,
    evalScript,
    SigVersion (..),
    Checker (..),
    nullChecker,
    txChecker,
    ExecData (..),
    emptyExecData,

    -- * Reading scripts
    OpResult (..),
    readOp,
    isPushOnly,
    isWitnessProgram,
    isPayToScriptHash,
  )
where

import Haskoin.Validation.BitcoinCore.Interpreter.Error
import Haskoin.Validation.BitcoinCore.Interpreter.Eval
import Haskoin.Validation.BitcoinCore.Interpreter.Flags
import Haskoin.Validation.BitcoinCore.Interpreter.Script
import Haskoin.Validation.BitcoinCore.Interpreter.SigHash
import Haskoin.Validation.BitcoinCore.Interpreter.Signature
import Haskoin.Validation.BitcoinCore.Interpreter.Verify
