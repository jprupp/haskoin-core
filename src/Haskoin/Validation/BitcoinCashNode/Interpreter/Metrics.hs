{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Interpreter.Metrics
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- What running a script costs, and how much an input may spend: a port of
-- @script_metrics.h@ and @vm_limits.h@ of Bitcoin Cash Node 29.2.0.
--
-- Since upgrade 11 (May 2025, the "VM limits" CHIP) an input has a budget
-- that grows with the size of its input script: 800 units of operation
-- cost for each byte, counting 41 bytes for the fixed part of an input, and
-- half an iteration of hashing for each such byte (seven times that in a
-- block). Every opcode costs 100, a push costs its size, hashing costs 64
-- for each block of 64 bytes (192 in relay), and each signature check
-- 26,000. A script that goes over its budget fails at the opcode that went
-- over.
--
-- The count of signature checks (SigChecks) is kept too: the node limits it
-- for an input ('Haskoin.Validation.BitcoinCashNode.Interpreter.Flags.verifyInputSigChecks'),
-- and for a transaction and a block, which are checked outside the
-- interpreter from the t'ScriptMetrics' it returns.
module Haskoin.Validation.BitcoinCashNode.Interpreter.Metrics
  ( -- * Metrics
    ScriptMetrics (..),
    emptyMetrics,
    compositeOpCost,
    tallyOp,
    tallyPushOp,
    tallyHashOp,
    tallySigChecks,

    -- * Limits
    ScriptLimits (..),
    scriptLimits,
    isOverOpCostLimit,
    isOverHashItersLimit,
    hashIterations,

    -- * Constants
    opcodeCost,
    sigCheckCostFactor,
    maxScriptElementSize,
    maxScriptElementSizeLegacy,
    maxOpsPerScriptLegacy,
    maxPubkeysPerMultisig,
    maxScriptSize,
    maxStackSize,
    maxConditionalStackDepth,
    maxControlStackDepth,
    maxFunctionIdentifierSize,
  )
where

import Control.DeepSeq (NFData)
import Data.Int (Int64)
import GHC.Generics (Generic)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Flags

-- | The largest push since upgrade 11 (@may2025::MAX_SCRIPT_ELEMENT_SIZE@).
maxScriptElementSize :: Int
maxScriptElementSize = 10000

-- | The largest push before upgrade 11 (@MAX_SCRIPT_ELEMENT_SIZE_LEGACY@).
maxScriptElementSizeLegacy :: Int
maxScriptElementSizeLegacy = 520

-- | The limit of operations of a script before upgrade 11
-- (@MAX_OPS_PER_SCRIPT_LEGACY@).
maxOpsPerScriptLegacy :: Int
maxOpsPerScriptLegacy = 201

-- | The most public keys of a multisig (@MAX_PUBKEYS_PER_MULTISIG@).
maxPubkeysPerMultisig :: Int
maxPubkeysPerMultisig = 20

-- | The largest script (@MAX_SCRIPT_SIZE@).
maxScriptSize :: Int
maxScriptSize = 10000

-- | The most items on the stack, the alternate stack and the table of
-- functions together (@MAX_STACK_SIZE@).
maxStackSize :: Int
maxStackSize = 1000

-- | The deepest nesting of @OP_IF@ in upgrade 11
-- (@MAX_CONDITIONAL_STACK_DEPTH@).
maxConditionalStackDepth :: Int
maxConditionalStackDepth = 100

-- | The deepest nesting of conditions, loops and calls since upgrade 12
-- (@MAX_CONTROL_STACK_DEPTH@).
maxControlStackDepth :: Int
maxControlStackDepth = 100

-- | The longest identifier of a function (@MAX_FUNCTION_IDENTIFIER_SIZE@).
maxFunctionIdentifierSize :: Int
maxFunctionIdentifierSize = 7

-- | The cost of each opcode read (@OPCODE_COST@).
opcodeCost :: Int64
opcodeCost = 100

-- | The cost of a signature check (@SIG_CHECK_COST_FACTOR@).
sigCheckCostFactor :: Int64
sigCheckCostFactor = 26000

-- | The budgets of an input (@may2025::ScriptLimits@).
data ScriptLimits = ScriptLimits
  { opCostLimit :: !Int64,
    hashItersLimit :: !Int64
  }
  deriving (Eq, Show, Generic, NFData)

-- | The budgets of an input whose input script has the given size, in
-- relay ('True') or in a block (@GetInputOpCostLimit@,
-- @GetInputHashItersLimit@).
scriptLimits :: Bool -> Int -> ScriptLimits
scriptLimits standard scriptSigSize =
  ScriptLimits
    { opCostLimit = credited * 800,
      hashItersLimit = (credited * factor) `quot` 2
    }
  where
    credited = fromIntegral scriptSigSize + 41
    factor = if standard then 1 else 7

-- | The counts of a run, over the input script, the output script and the
-- redeem script of an input (@ScriptExecutionMetrics@).
data ScriptMetrics = ScriptMetrics
  { -- | signature checks
    sigChecks :: !Int,
    -- | the base cost: opcodes, pushes and the work of some opcodes
    opCost :: !Int64,
    -- | iterations of the compression function of the hashes
    hashDigestIterations :: !Int64,
    -- | the budgets, set from the input script when upgrade 11 is active
    limits :: !(Maybe ScriptLimits)
  }
  deriving (Eq, Show, Generic, NFData)

-- | Nothing counted, and no limits.
emptyMetrics :: ScriptMetrics
emptyMetrics = ScriptMetrics 0 0 0 Nothing

-- | The cost against the budget (@GetCompositeOpCost@): the base cost,
-- 64 for each hash iteration (192 with 'vmLimitsStandard'), and 26,000 for
-- each signature check.
compositeOpCost :: ScriptFlags -> ScriptMetrics -> Int64
compositeOpCost flags m =
  m.opCost
    + m.hashDigestIterations * hashFactor
    + fromIntegral m.sigChecks * sigCheckCostFactor
  where
    hashFactor = if hasFlag flags vmLimitsStandard then 192 else 64

-- | Add to the base cost (@TallyOp@).
tallyOp :: Int64 -> ScriptMetrics -> ScriptMetrics
tallyOp cost m = m {opCost = m.opCost + cost}

-- | Add the size of an item pushed (@TallyPushOp@).
tallyPushOp :: Int -> ScriptMetrics -> ScriptMetrics
tallyPushOp size = tallyOp (fromIntegral size)

-- | The iterations of a hash of a message of a given size; 'True' for the
-- hashes of two rounds, @OP_HASH160@ and @OP_HASH256@ (@CalcHashIters@).
hashIterations :: Int -> Bool -> Int64
hashIterations len twoRounds =
  (if twoRounds then 1 else 0) + 1 + (fromIntegral len + 8) `quot` 64

-- | Count a hash (@TallyHashOp@).
tallyHashOp :: Int -> Bool -> ScriptMetrics -> ScriptMetrics
tallyHashOp len twoRounds m =
  m {hashDigestIterations = m.hashDigestIterations + hashIterations len twoRounds}

-- | Count signature checks (@TallySigChecks@).
tallySigChecks :: Int -> ScriptMetrics -> ScriptMetrics
tallySigChecks n m = m {sigChecks = m.sigChecks + n}

-- | Is the cost over the budget (@IsOverOpCostLimit@)? Never without
-- limits.
isOverOpCostLimit :: ScriptFlags -> ScriptMetrics -> Bool
isOverOpCostLimit flags m = case m.limits of
  Nothing -> False
  Just l -> compositeOpCost flags m > l.opCostLimit

-- | Are the hash iterations over the budget (@IsOverHashItersLimit@)?
isOverHashItersLimit :: ScriptMetrics -> Bool
isOverHashItersLimit m = case m.limits of
  Nothing -> False
  Just l -> m.hashDigestIterations > l.hashItersLimit
