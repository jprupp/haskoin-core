{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Policy
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The relay rules of Bitcoin Cash Node 29.2.0 ("standardness") that need no
-- mempool: what a node with default settings refuses to take into its
-- mempool and relay, although a block may hold it. A transaction to publish
-- should pass these, or no node will pass it on to a miner.
--
-- The ports, in the order the node applies them:
--
-- * 'isStandardTx' and 'areInputsStandard': @policy\/policy.cpp@, with the
--   output forms of 'solver' (@script\/standard.cpp@): pay to public key or
--   to its hash, pay to script hash with a 20 or a 32-byte hash, bare
--   multisig of at most 3 keys, data carrier, and since May 2026 any other
--   locking script of at most 201 bytes (pay to script).
-- * 'acceptToMemoryPool': the parts of @AcceptToMemoryPoolWorker@
--   (@validation.cpp@) that do not look at the mempool, in its order, with
--   the rules of "Haskoin.Validation.BitcoinCashNode.Transaction" between
--   them, up to and including the scripts: 'checkInputs' ports
--   @CheckInputs@ as the mempool calls it, with the flags of
--   'mempoolScriptFlags', the limit of 'maxTxSigChecks', and the second run
--   that tells a script that only breaks a rule of relay
--   (@non-mandatory-script-verify-flag@) from one that breaks a rule of
--   every block (@mandatory-script-verify-flag-failed@).
--
-- Every setting of the node that these rules read is a field of t'Policy',
-- and 'defaultPolicy' holds the defaults of the node, each a constant named
-- after the constant of the node.
--
-- = Left out, because it needs a mempool or the set of coins
--
-- "Haskoin.Validation.BitcoinCashNode.Mempool.Accept" runs these rules with
-- a mempool ("Haskoin.Validation.BitcoinCashNode.Mempool.Pool") and adds
-- what needs one:
--
-- * @txn-already-in-mempool@, @txn-mempool-conflict@, double-spend proofs.
-- * @txn-already-known@: the outputs of the transaction already in the set
--   of coins.
-- * @mempool min fee not met@ and @mempool full@: the fee rate a full
--   mempool asks for, by virtual size ('virtualTransactionSize').
-- * @absurdly-high-fee@: an argument of the RPC, not a rule.
--
-- The following are left out there too:
--
-- * The second run of the scripts with the flags of the next block
--   (@CheckInputsFromMempoolAndCache@), and the comparison of its SigChecks
--   with those of the first run. The node does it to fill its script cache,
--   and calls a failure there a bug: the flags of relay hold every flag of
--   a block, and the count of SigChecks does not depend on the flags. Here
--   it would only double the cost.
-- * The script cache and the signature cache: every script is run.
module Haskoin.Validation.BitcoinCashNode.Policy
  ( -- * Settings
    Policy (..),
    defaultPolicy,
    defaultMinRelayTxFeePerKb,
    dustRelayTxFee,
    maxOpReturnRelay,
    defaultPermitBareMultisig,
    defaultBytesPerSigCheck,
    maxStandardTxSize,
    maxP2sScriptSize,

    -- * The mempool without the mempool
    Accepted (..),
    acceptToMemoryPool,
    Relay (..),
    checkMempoolRules,
    mempoolScriptFlags,
    checkInputs,

    -- * Standard transactions
    isStandardTx,
    areInputsStandard,
    TxOutType (..),
    solver,
    isStandard,
    isPushOnly,

    -- * Fees and dust
    getFee,
    dustThreshold,
    isDust,
    virtualTransactionSize,
  )
where

import Control.Monad (forM_, unless, when)
import Data.Bits (complement, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Int (Int32, Int64)
import Data.Word (Word64, Word8)
import Haskoin.Network.Data (Network)
import Haskoin.Transaction.Common (Tx (..), TxIn (..), TxOut (..))
import Haskoin.Validation.BitcoinCashNode.Interpreter
  ( ScriptError (ErrSigChecksLimitExceeded),
    ScriptFlags,
    ScriptMetrics (..),
    ScriptOp (..),
    blockFlags,
    checkMinimalPush,
    isPayToScriptHash,
    isPushOnly,
    mandatoryFlags,
    scriptOps,
    standardNotMandatoryFlags,
    validPubKeySize,
    vmLimitsStandard,
  )
import Haskoin.Validation.BitcoinCashNode.Transaction
  ( ScriptInput (..),
    TxError (..),
    checkRegularTransaction,
    checkScriptInput,
    checkTxInputs,
    checkTxTokens,
    contextualCheckTransaction,
    firstTokenHeight,
    isUnspendable,
    lockingScript,
    maxScriptSize,
    maxTxSigChecks,
    scriptInputs,
    sequenceLocks,
    txSize,
  )
import Haskoin.Validation.Common (ChainContext (..), Utxo (..), UtxoView)

-- | The settings of the node that its relay rules read.
data Policy = Policy
  { -- | refuse transactions that are not standard (@fRequireStandard@,
    -- the opposite of @-acceptnonstdtxn@). The node turns it off by default
    -- on the test networks only. Off, 'isStandardTx' and
    -- 'areInputsStandard' are skipped.
    requireStandard :: !Bool,
    -- | relay outputs of bare multisig (@-permitbaremultisig@)
    permitBareMultisig :: !Bool,
    -- | the bytes of data carrier outputs that one transaction may hold
    -- (@-datacarriersize@)
    maxDatacarrierBytes :: !Int,
    -- | satoshis per 1000 bytes that define dust (@-dustrelayfee@)
    dustRelayFee :: !Word64,
    -- | satoshis per 1000 bytes that a transaction must pay
    -- (@-minrelaytxfee@). Zero takes any fee, as the node does for the
    -- transactions of a block it disconnects.
    minRelayTxFee :: !Word64,
    -- | bytes that one signature check weighs in the virtual size
    -- (@-bytespersigcheck@)
    bytesPerSigCheck :: !Int
  }
  deriving (Eq, Show)

-- | The defaults of the node on its main network.
defaultPolicy :: Policy
defaultPolicy =
  Policy
    { requireStandard = True,
      permitBareMultisig = defaultPermitBareMultisig,
      maxDatacarrierBytes = maxOpReturnRelay,
      dustRelayFee = dustRelayTxFee,
      minRelayTxFee = defaultMinRelayTxFeePerKb,
      bytesPerSigCheck = defaultBytesPerSigCheck
    }

-- | @DEFAULT_MIN_RELAY_TX_FEE_PER_KB@: 1000 satoshis per 1000 bytes.
defaultMinRelayTxFeePerKb :: Word64
defaultMinRelayTxFeePerKb = 1000

-- | @DUST_RELAY_TX_FEE@: 1000 satoshis per 1000 bytes.
dustRelayTxFee :: Word64
dustRelayTxFee = 1000

-- | @MAX_OP_RETURN_RELAY@: 223 bytes of data carrier outputs.
maxOpReturnRelay :: Int
maxOpReturnRelay = 223

-- | @DEFAULT_PERMIT_BAREMULTISIG@
defaultPermitBareMultisig :: Bool
defaultPermitBareMultisig = True

-- | @DEFAULT_BYTES_PER_SIGCHECK@
defaultBytesPerSigCheck :: Int
defaultBytesPerSigCheck = 50

-- | @MAX_STANDARD_TX_SIZE@: 100,000 bytes.
maxStandardTxSize :: Int
maxStandardTxSize = 100000

-- | @MAX_P2S_SCRIPT_SIZE@: the longest locking script of no other form
-- that is standard since May 2026.
maxP2sScriptSize :: Int
maxP2sScriptSize = 201

-- | @CFeeRate::GetFee@: the fee at this rate (satoshis per 1000 bytes) for
-- this size, rounded down, but at least one satoshi for a size and a rate
-- above zero.
getFee :: Word64 -> Int -> Word64
getFee rate size
  | fee == 0 && size /= 0 && rate > 0 = 1
  | otherwise = fromInteger fee
  where
    fee = toInteger size * toInteger rate `div` 1000

-- | The form of a locking script (@txnouttype@).
data TxOutType
  = NonStandard
  | PubKey
  | PubKeyHash
  | -- | pay to script hash, with a 20 or a 32-byte hash
    ScriptHash
  | -- | bare multisig: the keys required and the keys
    Multisig !Int !Int
  | NullData
  | -- | pay to script: any other script of at most 'maxP2sScriptSize'
    -- bytes, since May 2026
    PayToScript
  deriving (Eq, Show)

-- | @OP_1@ to @OP_16@, as a number.
smallInteger :: Word8 -> Maybe Int
smallInteger op
  | op >= 0x51 && op <= 0x60 = Just (fromIntegral op - 0x50)
  | otherwise = Nothing

-- | @MatchMultisig@ of @standard.cpp@, on the instructions that the
-- interpreter's reader can read from the start of the script.
matchMultisig :: ByteString -> Maybe (Int, Int)
matchMultisig script = do
  (_, lastByte) <- B.unsnoc script
  unless (lastByte == 0xae) Nothing
  let ops = [(op, d, next) | ScriptOp op d next <- scriptOps script]
  ((op0, _, _), rest) <- uncons' ops
  required <- smallInteger op0
  let (keys, others) = span (\(_, d, _) -> validPubKeySize d) rest
  forM_ keys $ \(op, d, _) ->
    unless (op <= 0x4e && checkMinimalPush d op) Nothing
  ((opN, _, end), _) <- uncons' others
  n <- smallInteger opN
  unless (length keys == n && n >= required) Nothing
  unless (end + 1 == B.length script) Nothing
  return (required, n)
  where
    uncons' (x : xs) = Just (x, xs)
    uncons' [] = Nothing

-- | @Solver@ of @standard.cpp@, with the flags of today: pay to script hash
-- with 32-byte hashes, and pay to script. It reads scripts with the reader
-- of the interpreter ("Haskoin.Validation.BitcoinCashNode.Interpreter"),
-- and takes the template of pay to script hash from it.
solver :: ByteString -> TxOutType
solver s
  | fst (isPayToScriptHash blockFlags s) = ScriptHash
  | Just (0x6a, rest) <- B.uncons s, isPushOnly rest = NullData
  | isP2pk = PubKey
  | isP2pkh = PubKeyHash
  | Just (m, n) <- matchMultisig s = Multisig m n
  | len <= maxP2sScriptSize = PayToScript
  | otherwise = NonStandard
  where
    len = B.length s
    at i = B.take 1 (B.drop i s)
    is i b = at i == B.singleton b
    isP2pk =
      ((len == 67 && is 0 65) || (len == 35 && is 0 33))
        && is (len - 1) 0xac
        && validPubKeySize (B.take (len - 2) (B.drop 1 s))
    isP2pkh = len == 25 && is 0 0x76 && is 1 0xa9 && is 2 20 && is 23 0x88 && is 24 0xac

-- | @IsStandard@ of @policy.cpp@: the form of a standard locking script,
-- with multisig of at most 3 keys.
isStandard :: ByteString -> Maybe TxOutType
isStandard s = case solver s of
  NonStandard -> Nothing
  Multisig m n
    | n < 1 || n > 3 || m < 1 || m > n -> Nothing
  t -> Just t

-- | @GetDustThreshold@ of @policy.cpp@: three times the fee, at the rate
-- given, of the output and of an input of 148 bytes to spend it. Zero for
-- an output that no input can spend. The output counts with its token
-- prefix.
dustThreshold :: Word64 -> TxOut -> Word64
dustThreshold rate o
  | isUnspendable (lockingScript o) = 0
  | otherwise = 3 * getFee rate (outSize + 32 + 4 + 1 + 107 + 4)
  where
    n = B.length o.script
    outSize = 8 + varIntSize n + n
    varIntSize k
      | k < 0xfd = 1
      | k <= 0xffff = 3
      | otherwise = 5

-- | @IsDust@ of @policy.cpp@.
isDust :: Word64 -> TxOut -> Bool
isDust rate o = toInteger (fromIntegral o.value :: Int64) < toInteger (dustThreshold rate o)

-- | @GetVirtualTransactionSize@ of @policy.cpp@: the size, or more for a
-- transaction with many signature checks. The mempool of the node orders
-- and limits by it; the minimum relay fee is on the size alone.
virtualTransactionSize :: Policy -> Int -> Int -> Int
virtualTransactionSize policy size sigChecks = max size (sigChecks * policy.bytesPerSigCheck)

-- | @IsStandardTx@ of @policy.cpp@, with the flags of today.
isStandardTx :: Policy -> Tx -> Either TxError ()
isStandardTx policy tx = do
  let v = fromIntegral tx.version :: Int32
  when (v > 2 || v < 1) $ Left (TxNonstandardVersion tx.version)
  let size = txSize tx
  when (size > maxStandardTxSize) $ Left (TxNonstandardSize size)
  forM_ (zip [0 ..] tx.inputs) $ \(i, input) -> do
    when (B.length input.script > maxScriptSize) $ Left (TxScriptSigSize i)
    unless (isPushOnly input.script) $ Left (TxScriptSigNotPushOnly i)
  dataSize <- go 0 (zip [0 ..] tx.outputs)
  when (dataSize > policy.maxDatacarrierBytes) $ Left TxOversizeOpReturn
  where
    go :: Int -> [(Int, TxOut)] -> Either TxError Int
    go !acc [] = Right acc
    go !acc ((i, o) : rest) = do
      let s = lockingScript o
      t <- maybe (Left (TxScriptPubKeyNonstandard i)) Right (isStandard s)
      case t of
        NullData -> go (acc + B.length s) rest
        Multisig _ _ | not policy.permitBareMultisig -> Left (TxBareMultisig i)
        _ -> do
          when (isDust policy.dustRelayFee o) $ Left (TxDust i)
          go acc rest

-- | @AreInputsStandard@ of @policy.cpp@: every coin spent has a locking
-- script of a known form. Since May 2026 that is any script of at most 201
-- bytes, so the rule refuses the spend of a longer script of no template.
-- Takes the coins in the order of the inputs.
areInputsStandard :: [Utxo] -> Either TxError ()
areInputsStandard coins =
  when (any ((== NonStandard) . solver . lockingScript . (.output)) coins) $
    Left TxNonstandardInputs

-- | What 'checkMempoolRules' found, for the script check and after it.
data Relay = Relay
  { -- | the fee
    fee :: !Word64,
    -- | the size, in bytes
    size :: !Int,
    -- | the coins spent, in the order of the inputs
    coins :: ![Utxo],
    -- | what the script check of each input needs
    scripts :: ![ScriptInput]
  }
  deriving (Eq, Show)

-- | A transaction that the mempool of the node would take, with what the
-- node keeps of it (@CTxMemPoolEntry@).
data Accepted = Accepted
  { -- | the fee
    fee :: !Word64,
    -- | the size, in bytes
    size :: !Int,
    -- | the coins spent, in the order of the inputs
    coins :: ![Utxo],
    -- | the metrics of the script of each input, in order, with the flags
    -- of 'mempoolScriptFlags'
    metrics :: ![ScriptMetrics],
    -- | the SigChecks of the transaction: the sum of those of 'metrics'
    sigChecks :: !Int,
    -- | 'virtualTransactionSize', by which the mempool orders and limits
    virtualSize :: !Int
  }
  deriving (Eq, Show)

-- | The rules of @AcceptToMemoryPoolWorker@ that need no mempool, in the
-- order of the node, up to the script check: 'acceptToMemoryPool' without
-- its last step. The view holds the coins of the chain and of the mempool
-- of the caller; a coin of the mempool has the height of the next block
-- (see t'Utxo'). The context is that of the next block.
checkMempoolRules :: Policy -> Network -> ChainContext -> UtxoView -> Tx -> Either TxError Relay
checkMempoolRules policy net ctx view tx = do
  checkRegularTransaction tx
  when policy.requireStandard $ isStandardTx policy tx
  -- the node gives these the reject code of a transaction that is not
  -- standard, whatever the policy
  case contextualCheckTransaction ctx tx of
    Left TxNonFinal -> Left TxRelayNonFinal
    Left (TxUndersize n) -> Left (TxRelayUndersize n)
    Left (TxVersion v) -> Left (TxRelayVersion v)
    other -> other
  coins0 <- mapM (\i -> maybe (Left (TxMissingInputs i.outpoint)) Right (view i.outpoint)) tx.inputs
  case sequenceLocks ctx tx coins0 of
    Left TxSequenceLocked -> Left TxNotBip68Final
    other -> other
  (coins, fee) <- checkTxInputs view ctx.height tx
  when policy.requireStandard $ areInputsStandard coins
  let size = txSize tx
      minimumFee = getFee policy.minRelayTxFee size
  when (fee < minimumFee) $ Left (TxMinRelayFeeNotMet fee minimumFee)
  checkTxTokens (firstTokenHeight net) tx coins
  return Relay {fee, size, coins, scripts = scriptInputs tx coins}

-- | @GetMemPoolScriptFlags@ of @validation.cpp@: the flags of the next
-- block, those of policy, and the stricter costs of relay of upgrade 11
-- ('vmLimitsStandard') when the policy requires standard transactions.
-- With the default policy this is
-- 'Haskoin.Validation.BitcoinCashNode.Interpreter.standardFlags'.
mempoolScriptFlags :: Policy -> ScriptFlags
mempoolScriptFlags policy
  | policy.requireStandard = base .|. vmLimitsStandard
  | otherwise = base
  where
    base = blockFlags .|. mandatoryFlags .|. standardNotMandatoryFlags

-- | @CheckInputs@ of @validation.cpp@ as the mempool calls it: the script
-- of each input in order, with these flags, and the SigChecks of the
-- transaction counted after each input against 'maxTxSigChecks'
-- (@TxSigCheckLimiter@), so that no script after the one that crosses the
-- limit is run. At the first failure the node runs that input again, with
-- the flags less those of policy alone
-- (@STANDARD_NOT_MANDATORY_VERIFY_FLAGS@) and without the limit. If it
-- passes, the refusal is 'TxScriptNonMandatory' with the error of the
-- first run; if not, 'TxScriptMandatory' with the error of the second run.
-- The stricter costs of relay of upgrade 11 ('vmLimitsStandard') are not
-- among the flags taken off, so a script over the budget of relay is a
-- mandatory failure, as in the node. Returns the metrics of each input.
checkInputs :: ScriptFlags -> [ScriptInput] -> Either TxError [ScriptMetrics]
checkInputs flags = go maxTxSigChecks []
  where
    mandatory = flags .&. complement standardNotMandatoryFlags
    go :: Int -> [ScriptMetrics] -> [ScriptInput] -> Either TxError [ScriptMetrics]
    go _ acc [] = Right (reverse acc)
    go !remaining acc (si : rest) = case checkScriptInput flags si of
      Left e -> failed si e
      Right m
        | remaining - m.sigChecks < 0 -> failed si ErrSigChecksLimitExceeded
        | otherwise -> go (remaining - m.sigChecks) (m : acc) rest
    failed :: ScriptInput -> ScriptError -> Either TxError [ScriptMetrics]
    failed si e
      | mandatory /= flags = case checkScriptInput mandatory si of
          Right _ -> Left (TxScriptNonMandatory si.index e)
          Left e2 -> Left (TxScriptMandatory si.index e2)
      | otherwise = Left (TxScriptMandatory si.index e)

-- | The rules of @AcceptToMemoryPoolWorker@ that need no mempool, in the
-- order of the node: 'checkMempoolRules', then 'checkInputs' with
-- 'mempoolScriptFlags'. The view holds the coins of the chain and of the
-- mempool of the caller; a coin of the mempool has the height of the next
-- block (see t'Utxo'). The context is that of the next block.
--
-- A 'Right' is a transaction that the node would take into a mempool that
-- has room for it and holds nothing it conflicts with; the node then
-- compares the fee with what its mempool asks for the 'virtualSize', which
-- is left out. Set 'minRelayTxFee' to zero to take any fee, as the node does
-- for the transactions of a block it disconnects (@bypass_limits@).
acceptToMemoryPool :: Policy -> Network -> ChainContext -> UtxoView -> Tx -> Either TxError Accepted
acceptToMemoryPool policy net ctx view tx = do
  relay <- checkMempoolRules policy net ctx view tx
  metrics <- checkInputs (mempoolScriptFlags policy) relay.scripts
  let sigChecks = sum (map (.sigChecks) metrics)
  return
    Accepted
      { fee = relay.fee,
        size = relay.size,
        coins = relay.coins,
        metrics,
        sigChecks,
        virtualSize = virtualTransactionSize policy relay.size sigChecks
      }
