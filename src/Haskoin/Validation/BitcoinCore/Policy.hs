{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Policy
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The relay rules ("policy", "standardness") of Bitcoin Core 32.1 that need
-- no mempool: what a node with default settings refuses to take into its
-- mempool and relay, although a block may hold it. A wallet that publishes
-- a transaction must meet these rules, or no node passes it on.
--
-- The rules are ports of @policy\/policy.cpp@, @policy\/policy.h@,
-- @script\/solver.cpp@ and of the checks of @MemPoolAccept::PreChecks@
-- (@validation.cpp@) that look at the transaction, the coins it spends and
-- the chain only. 'preChecks' runs them in the order of the node, so that
-- the first refusal is the one that @testmempoolaccept@ reports.
--
-- = Settings
--
-- Where the node has a setting, t'Policy' has a field, and 'defaultPolicy'
-- holds the defaults of the node. Where the node has a constant, so does
-- this module, under the name of the node in its comment.
--
-- = What is left out
--
-- What needs a mempool, which this library does not keep:
--
-- * a transaction already in the mempool (@txn-already-in-mempool@,
--   @txn-same-nonwitness-data-in-mempool@, @txn-already-known@);
-- * conflicts with transactions of the mempool and their replacement
--   (BIP 125, @bip125-replacement-disallowed@, @insufficient fee@ and the
--   rest of @ReplacementChecks@ and @PackageRBFChecks@);
-- * the fee rate that a full mempool asks for (@mempool min fee not met@):
--   only the minimum relay fee is checked;
-- * the limits on clusters, ancestors and descendants, and the TRUC rules
--   on parents and children (version 3): only the size of a version 3
--   transaction is checked;
-- * the spends of ephemeral dust by a child (@CheckEphemeralSpends@): only
--   the rule that a transaction with dust pays no fee is checked;
-- * packages.
--
-- What waits for the script interpreter: the scripts of the inputs, run
-- with the standard flags and then the mandatory ones
-- (@PolicyScriptChecks@, @ConsensusScriptChecks@). 'preChecks' returns them
-- as @PendingScripts@. The input scripts of P2SH inputs are turned into a
-- stack here by a small evaluator of pushes (@scriptSigStack@), which
-- stands in for @EvalScript@ and is to be replaced by the interpreter.
module Haskoin.Validation.BitcoinCore.Policy
  ( -- * Settings
    Policy (..),
    defaultPolicy,
    FeeRate (..),
    feeRateFee,

    -- * Constants of the node
    maxStandardTxWeight,
    minStandardTxNonWitnessSize,
    maxP2shSigOps,
    maxStandardTxSigOpsCost,
    maxTxLegacySigOps,
    defaultBytesPerSigOp,
    maxStandardP2wshStackItems,
    maxStandardP2wshStackItemSize,
    maxStandardTapscriptStackItemSize,
    maxStandardP2wshScriptSize,
    maxStandardScriptSigSize,
    dustRelayTxFee,
    defaultMinRelayTxFee,
    maxOpReturnRelay,
    maxDustOutputsPerTx,
    txMinStandardVersion,
    txMaxStandardVersion,
    trucVersion,
    trucMaxVSize,

    -- * Output scripts
    TxoutType (..),
    solver,
    isStandard,

    -- * Dust
    dustThreshold,
    isDust,
    getDust,

    -- * Rules
    isStandardTx,
    validateInputsStandardness,
    isWitnessStandard,
    sigOpsAdjustedWeight,
    virtualTransactionSize,
    checkFeeRate,

    -- * The checks before the mempool
    RelayResult (..),
    preChecks,
  )
where

import Control.Monad (foldM_, unless, when)
import Data.Bits ((.&.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Int (Int64)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Word (Word32, Word8)
import Haskoin.Transaction.Common (Tx (..), TxIn (..), TxOut (..), hasWitness)
import Haskoin.Validation.BitcoinCore.Transaction
import Haskoin.Validation.Common (ChainContext (..), Utxo (..), UtxoView)

-- | A fee rate in satoshi for each thousand virtual bytes, as the node
-- keeps a @CFeeRate@ built from an amount for each kilobyte.
newtype FeeRate = FeeRate {satsPerKvB :: Int64}
  deriving (Eq, Ord, Show)

-- | @CFeeRate::GetFee@: the fee at a rate for a size in virtual bytes,
-- rounded up, as the node rounds since version 29. A negative rate that
-- rounds to zero gives @-1@, as in the node.
feeRateFee :: FeeRate -> Int64 -> Int64
feeRateFee (FeeRate rate) size
  | fee == 0 && size /= 0 && rate < 0 = -1
  | otherwise = fromInteger fee
  where
    fee = negate ((negate (toInteger rate * toInteger size)) `div` 1000)

-- | The settings of the node that the relay rules read. Each field names
-- its option.
data Policy = Policy
  { -- | @-acceptnonstdtxn@, negated: whether the standard rules apply. The
    -- node refuses to turn them off on the main network.
    requireStandard :: !Bool,
    -- | @-permitbaremultisig@: whether an output may be a bare multisig
    permitBareMultisig :: !Bool,
    -- | @-datacarrier@ and @-datacarriersize@: the bytes of @OP_RETURN@
    -- output scripts that a transaction may hold in all, or 'Nothing' for
    -- none (@-datacarrier=0@)
    maxDatacarrierBytes :: !(Maybe Int),
    -- | @-dustrelayfee@: the fee rate that defines dust
    dustRelayFee :: !FeeRate,
    -- | @-minrelaytxfee@: the lowest fee rate relayed
    minRelayTxFee :: !FeeRate,
    -- | @-bytespersigop@: the virtual bytes that a signature operation
    -- counts for, in the size that fees are asked on
    bytesPerSigOp :: !Int
  }
  deriving (Eq, Show)

-- | The defaults of Bitcoin Core 32.1.
defaultPolicy :: Policy
defaultPolicy =
  Policy
    { requireStandard = True,
      permitBareMultisig = True,
      maxDatacarrierBytes = Just maxOpReturnRelay,
      dustRelayFee = dustRelayTxFee,
      minRelayTxFee = defaultMinRelayTxFee,
      bytesPerSigOp = defaultBytesPerSigOp
    }

-- | @MAX_STANDARD_TX_WEIGHT@
maxStandardTxWeight :: Int
maxStandardTxWeight = 400000

-- | @MIN_STANDARD_TX_NONWITNESS_SIZE@: one more than 64, so that no
-- transaction can pass for an inner node of a Merkle tree (CVE-2017-12842).
minStandardTxNonWitnessSize :: Int
minStandardTxNonWitnessSize = 65

-- | @MAX_P2SH_SIGOPS@: the signature operations of a standard redeem script
maxP2shSigOps :: Int
maxP2shSigOps = 15

-- | @MAX_STANDARD_TX_SIGOPS_COST@: a fifth of 'maxBlockSigOpsCost'
maxStandardTxSigOpsCost :: Int
maxStandardTxSigOpsCost = maxBlockSigOpsCost `div` 5

-- | @MAX_TX_LEGACY_SIGOPS@: the signature operations outside the witness
-- that a standard transaction may run, counted as BIP 54 counts them
maxTxLegacySigOps :: Int
maxTxLegacySigOps = 2500

-- | @DEFAULT_BYTES_PER_SIGOP@
defaultBytesPerSigOp :: Int
defaultBytesPerSigOp = 20

-- | @MAX_STANDARD_P2WSH_STACK_ITEMS@
maxStandardP2wshStackItems :: Int
maxStandardP2wshStackItems = 100

-- | @MAX_STANDARD_P2WSH_STACK_ITEM_SIZE@
maxStandardP2wshStackItemSize :: Int
maxStandardP2wshStackItemSize = 80

-- | @MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE@
maxStandardTapscriptStackItemSize :: Int
maxStandardTapscriptStackItemSize = 80

-- | @MAX_STANDARD_P2WSH_SCRIPT_SIZE@
maxStandardP2wshScriptSize :: Int
maxStandardP2wshScriptSize = 3600

-- | @MAX_STANDARD_SCRIPTSIG_SIZE@
maxStandardScriptSigSize :: Int
maxStandardScriptSigSize = 1650

-- | @DUST_RELAY_TX_FEE@: the default of @-dustrelayfee@
dustRelayTxFee :: FeeRate
dustRelayTxFee = FeeRate 3000

-- | @DEFAULT_MIN_RELAY_TX_FEE@: the default of @-minrelaytxfee@, a tenth
-- of a satoshi for each virtual byte since version 30
defaultMinRelayTxFee :: FeeRate
defaultMinRelayTxFee = FeeRate 100

-- | @MAX_OP_RETURN_RELAY@: the default of @-datacarriersize@, the standard
-- weight in virtual bytes
maxOpReturnRelay :: Int
maxOpReturnRelay = maxStandardTxWeight `div` witnessScaleFactor

-- | @MAX_DUST_OUTPUTS_PER_TX@
maxDustOutputsPerTx :: Int
maxDustOutputsPerTx = 1

-- | @TX_MIN_STANDARD_VERSION@
txMinStandardVersion :: Word32
txMinStandardVersion = 1

-- | @TX_MAX_STANDARD_VERSION@
txMaxStandardVersion :: Word32
txMaxStandardVersion = 3

-- | @TRUC_VERSION@
trucVersion :: Word32
trucVersion = 3

-- | @TRUC_MAX_VSIZE@
trucMaxVSize :: Int64
trucMaxVSize = 10000

-- | The forms of output scripts that @Solver@ of @script\/solver.cpp@ tells
-- apart (@TxoutType@).
data TxoutType
  = NonStandard
  | PubKey
  | PubKeyHash
  | ScriptHash
  | Multisig
  | NullData
  | Anchor
  | WitnessV0KeyHash
  | WitnessV0ScriptHash
  | WitnessV1Taproot
  | WitnessUnknown
  deriving (Eq, Show, Enum, Bounded)

-- | @Solver@ of @script\/solver.cpp@: the form of an output script, and what
-- the node reads out of it (the hash, the keys, the program; for a multisig
-- the number of signatures as one byte, the keys, and the number of keys as
-- one byte).
solver :: ByteString -> (TxoutType, [ByteString])
solver s
  | isPayToScriptHash s = (ScriptHash, [B.take 20 (B.drop 2 s)])
  | Just (version, program) <- witnessProgram s = witness version program
  | B.take 1 s == B.singleton 0x6a && isPushOnly (B.drop 1 s) = (NullData, [])
  | Just key <- matchPayToPubKey = (PubKey, [key])
  | Just hash <- matchPayToPubKeyHash = (PubKeyHash, [hash])
  | Just (required, keys) <- matchMultisig s =
      (Multisig, [B.singleton (fromIntegral required)] <> keys <> [B.singleton (fromIntegral (length keys))])
  | otherwise = (NonStandard, [])
  where
    witness :: Int -> ByteString -> (TxoutType, [ByteString])
    witness version program
      | version == 0 && B.length program == 20 = (WitnessV0KeyHash, [program])
      | version == 0 && B.length program == 32 = (WitnessV0ScriptHash, [program])
      | version == 1 && B.length program == 32 = (WitnessV1Taproot, [program])
      | isPayToAnchor s = (Anchor, [])
      | version /= 0 = (WitnessUnknown, [B.singleton (fromIntegral version), program])
      | otherwise = (NonStandard, [])
    matchPayToPubKey
      | B.length s == 67 && B.take 1 s == B.singleton 65 && endsWith 0xac = key
      | B.length s == 35 && B.take 1 s == B.singleton 33 && endsWith 0xac = key
      | otherwise = Nothing
      where
        key =
          let k = B.take (B.length s - 2) (B.drop 1 s)
           in if validPubKeySize k then Just k else Nothing
    matchPayToPubKeyHash
      | B.length s == 25
          && B.take 3 s == B.pack [0x76, 0xa9, 20]
          && B.drop 23 s == B.pack [0x88, 0xac] =
          Just (B.take 20 (B.drop 3 s))
      | otherwise = Nothing
    endsWith :: Word8 -> Bool
    endsWith b = B.drop (B.length s - 1) s == B.singleton b

-- | @CPubKey::ValidSize@: the size that the first byte of a public key
-- announces.
validPubKeySize :: ByteString -> Bool
validPubKeySize k = case B.uncons k of
  Just (h, _)
    | h == 2 || h == 3 -> B.length k == 33
    | h == 4 || h == 6 || h == 7 -> B.length k == 65
  _ -> False

-- | @MatchMultisig@ of @script\/solver.cpp@: a number of signatures, keys,
-- their number, @OP_CHECKMULTISIG@. Gives the number of signatures and the
-- keys.
matchMultisig :: ByteString -> Maybe (Int, [ByteString])
matchMultisig s = do
  unless (B.drop (B.length s - 1) s == B.singleton 0xae) Nothing
  (first, rest) <- getRawOp s
  required <- scriptNumber first 1 maxPubKeysPerMultisig
  (keys, lastOp, after) <- Just (collect [] rest)
  op <- lastOp
  count <- scriptNumber op required maxPubKeysPerMultisig
  unless (length keys == count) Nothing
  unless (B.length after == 1) Nothing
  return (required, keys)
  where
    -- the keys, then the operation after them ('Nothing' if it could not
    -- be read), and what follows it
    collect :: [ByteString] -> ByteString -> ([ByteString], Maybe RawOp, ByteString)
    collect acc r = case getRawOp r of
      Nothing -> (reverse acc, Nothing, r)
      Just (op, r')
        | validPubKeySize op.push -> collect (op.push : acc) r'
        | otherwise -> (reverse acc, Just op, r')

-- | @GetScriptNumber@ of @script\/solver.cpp@: a number from @OP_1@ to
-- @OP_16@, or pushed in its shortest form in at most four bytes, within a
-- range.
scriptNumber :: RawOp -> Int -> Int -> Maybe Int
scriptNumber op low high = do
  n <- value
  if n < low || n > high then Nothing else Just n
  where
    value
      | op.opcode >= 0x51 && op.opcode <= 0x60 = Just (fromIntegral op.opcode - 0x50)
      | op.opcode > 0 && op.opcode <= 0x4e = do
          unless (minimalPush op) Nothing
          decodeMinimalNumber op.push
      | otherwise = Nothing

-- | @CheckMinimalPush@ of @script\/script.cpp@, for an opcode that pushes.
minimalPush :: RawOp -> Bool
minimalPush op = case B.unpack op.push of
  [] -> op.opcode == 0
  [b] | b >= 1 && b <= 16 -> False
  [0x81] -> False
  _
    | n <= 75 -> fromIntegral op.opcode == n
    | n <= 255 -> op.opcode == 0x4c
    | n <= 65535 -> op.opcode == 0x4d
    | otherwise -> True
  where
    n = B.length op.push

-- | @CScriptNum@ of at most four bytes in its shortest form, as an 'Int'.
decodeMinimalNumber :: ByteString -> Maybe Int
decodeMinimalNumber bytes = case B.unsnoc bytes of
  Nothing -> Just 0
  Just (front, top) -> do
    let shortest = top .&. 0x7f /= 0 || maybe False (\(_, b) -> b .&. 0x80 /= 0) (B.unsnoc front)
    unless (B.length bytes <= 4 && shortest) Nothing
    let magnitude = B.foldr (\b acc -> acc * 256 + toInteger b) 0 (B.snoc front (top .&. 0x7f))
    Just (fromInteger (if top .&. 0x80 /= 0 then negate magnitude else magnitude))

-- | @IsStandard@ of @policy\/policy.cpp@: the form of an output script, if
-- it is a standard one. A bare multisig is standard up to three keys.
isStandard :: ByteString -> Maybe TxoutType
isStandard s = case solver s of
  (NonStandard, _) -> Nothing
  (Multisig, solutions) ->
    let m = firstByte solutions
        n = firstByte (reverse solutions)
     in if n < 1 || n > 3 || m < 1 || m > n then Nothing else Just Multisig
  (t, _) -> Just t
  where
    firstByte :: [ByteString] -> Word8
    firstByte (x : _) = maybe 0 fst (B.uncons x)
    firstByte [] = 0

-- | @GetDustThreshold@ of @policy\/policy.cpp@: the value under which an
-- output costs more to spend than it is worth, at a fee rate: the fee for
-- the output and an input that spends it. An output that cannot be spent
-- has none.
dustThreshold :: FeeRate -> TxOut -> Int64
dustThreshold rate o
  | isUnspendable o.script = 0
  | otherwise = feeRateFee rate (fromIntegral (outputSize + inputSize))
  where
    len = B.length o.script
    outputSize = 8 + compactSize len + len
    inputSize = case witnessProgram o.script of
      Just _ -> 32 + 4 + 1 + (107 `div` witnessScaleFactor) + 4
      Nothing -> 32 + 4 + 1 + 107 + 4
    compactSize :: Int -> Int
    compactSize n
      | n < 253 = 1
      | n <= 0xffff = 3
      | n <= 0xffffffff = 5
      | otherwise = 9

-- | @IsDust@ of @policy\/policy.cpp@, with the value read as a signed
-- 64-bit number as the node reads it.
isDust :: FeeRate -> TxOut -> Bool
isDust rate o = (fromIntegral o.value :: Int64) < dustThreshold rate o

-- | @GetDust@ of @policy\/policy.cpp@: the indices of the outputs that are
-- dust.
getDust :: FeeRate -> Tx -> [Int]
getDust rate tx = [i | (i, o) <- zip [0 ..] tx.outputs, isDust rate o]

-- | @IsStandardTx@ of @policy\/policy.cpp@: the version, the weight, the
-- input scripts and the outputs, in the order of the node.
isStandardTx :: Policy -> Tx -> Either TxError ()
isStandardTx policy tx = do
  when (tx.version > txMaxStandardVersion || tx.version < txMinStandardVersion) $ Left NonStandardVersion
  when (transactionWeight tx > maxStandardTxWeight) $ Left NonStandardTxSize
  mapM_ scriptSig (zip [0 ..] tx.inputs)
  foldM_ output (fromMaybe 0 policy.maxDatacarrierBytes) (zip [0 ..] tx.outputs)
  when (length (getDust policy.dustRelayFee tx) > maxDustOutputsPerTx) $ Left Dust
  where
    scriptSig :: (Int, TxIn) -> Either TxError ()
    scriptSig (i, input) = do
      when (B.length input.script > maxStandardScriptSigSize) $ Left (ScriptSigSize i)
      unless (isPushOnly input.script) $ Left (ScriptSigNotPushOnly i)
    output :: Int -> (Int, TxOut) -> Either TxError Int
    output left (i, o) = case isStandard o.script of
      Nothing -> Left (NonStandardScriptPubKey i)
      Just NullData
        | B.length o.script > left -> Left (DataCarrier i)
        | otherwise -> Right (left - B.length o.script)
      Just Multisig | not policy.permitBareMultisig -> Left (BareMultisig i)
      Just _ -> Right left

-- | @ValidateInputsStandardness@ of @policy\/policy.cpp@, given the outputs
-- that the inputs spend, in order: the signature operations outside the
-- witness within the limit of BIP 54, every spent output of a known form,
-- and a redeem script of at most 'maxP2shSigOps' for P2SH.
--
-- The input scripts must have passed 'isStandardTx', which makes them push
-- data only, as 'preChecks' does: see @scriptSigStack@.
validateInputsStandardness :: Tx -> [TxOut] -> Either TxError ()
validateInputsStandardness tx spent
  | isCoinBase tx = Right ()
  | otherwise = do
      foldM_ bip54 0 (zip tx.inputs spent)
      mapM_ input (zip3 [0 ..] tx.inputs spent)
  where
    bad = Left . NonStandardInputs
    bip54 :: Int -> (TxIn, TxOut) -> Either TxError Int
    bip54 total (i, prev) = do
      let total' = total + scriptSigOpCount True i.script + p2shScriptSigOpCount prev.script i.script
      when (total' > maxTxLegacySigOps) $ bad Bip54SigOps
      return total'
    input :: (Int, TxIn, TxOut) -> Either TxError ()
    input (n, i, prev) = case fst (solver prev.script) of
      NonStandard -> bad (UnknownScript n)
      WitnessUnknown -> bad (UndefinedWitnessProgram n)
      ScriptHash -> case scriptSigStack i.script of
        Left why -> bad (P2shScriptSigMalformed n why)
        Right stack -> case lastOf stack of
          Nothing -> bad (RedeemScriptMissing n)
          Just redeem -> do
            let count = scriptSigOpCount True redeem
            when (count > maxP2shSigOps) $ bad (RedeemScriptSigOps n count)
      _ -> Right ()

-- | @IsWitnessStandard@ of @policy\/policy.cpp@, given the outputs that the
-- inputs spend, in order: no witness for an output that is no witness
-- program (nor for a pay-to-anchor output), the limits of P2WSH on the
-- script and the stack, and for a Taproot spend no annex and the limit of
-- a stack item of Tapscript.
isWitnessStandard :: Tx -> [TxOut] -> Bool
isWitnessStandard tx spent =
  isCoinBase tx || and (zipWith3 standard tx.inputs spent (inputWitnesses tx))
  where
    standard :: TxIn -> TxOut -> [ByteString] -> Bool
    standard _ _ [] = True
    standard input prev stack
      | isPayToAnchor prev.script = False
      | isPayToScriptHash prev.script = case scriptSigStack input.script of
          Right items | Just redeem <- lastOf items -> program True redeem stack
          _ -> False
      | otherwise = program False prev.script stack
    program :: Bool -> ByteString -> [ByteString] -> Bool
    program p2sh script stack = case witnessProgram script of
      Nothing -> False
      Just (version, prog)
        | version == 0 && B.length prog == 32 -> p2wsh stack
        | version == 1 && B.length prog == 32 && not p2sh -> taproot stack
        | otherwise -> True
    p2wsh :: [ByteString] -> Bool
    p2wsh stack = case reverse stack of
      [] -> True
      (script : items) ->
        B.length script <= maxStandardP2wshScriptSize
          && length items <= maxStandardP2wshStackItems
          && all ((<= maxStandardP2wshStackItemSize) . B.length) items
    taproot :: [ByteString] -> Bool
    taproot stack = case reverse stack of
      (annex : _ : _) | B.take 1 annex == B.singleton 0x50 -> False
      (control : _script : items) -> case B.uncons control of
        Nothing -> False
        Just (leaf, _)
          | leaf .&. 0xfe == 0xc0 -> all ((<= maxStandardTapscriptStackItemSize) . B.length) items
          | otherwise -> True
      [_] -> True
      [] -> False

-- | The last element of a list.
lastOf :: [a] -> Maybe a
lastOf = foldl (\_ x -> Just x) Nothing

-- | The stack that @EvalScript@ of @script\/interpreter.cpp@ leaves after it
-- runs an input script with no flags, for an input script that only pushes
-- data: the node checks the size of the script, of each push and of the
-- stack, and refuses @OP_RESERVED@. 'Left' holds the message of the script
-- error, as the node writes it in its debug message.
--
-- This stands in for the script interpreter, which is ported apart, and is
-- to be replaced by it when the two are joined. It does not run an
-- operation other than a push: for such an input script, which
-- 'isStandardTx' refuses first, it answers 'Left' where the node would run
-- the script.
scriptSigStack :: ByteString -> Either Text [ByteString]
scriptSigStack script
  | B.length script > maxScriptSize = Left "Script is too big"
  | otherwise = go [] (0 :: Int) script
  where
    go :: [ByteString] -> Int -> ByteString -> Either Text [ByteString]
    go stack depth s
      | B.null s = Right (reverse stack)
      | otherwise = case getRawOp s of
          Nothing -> Left "Opcode missing or not understood"
          Just (op, rest)
            | B.length op.push > 520 -> Left "Push value size limit exceeded"
            | op.opcode <= 0x4e -> pushed (op.push : stack) depth rest
            | op.opcode == 0x4f -> pushed (B.singleton 0x81 : stack) depth rest
            | op.opcode == 0x50 -> Left "Opcode missing or not understood"
            | op.opcode <= 0x60 -> pushed (B.singleton (op.opcode - 0x50) : stack) depth rest
            | otherwise -> Left "not a push: the script interpreter decides (not joined yet)"
    pushed stack depth rest
      | depth + 1 > 1000 = Left "Stack size limit exceeded"
      | otherwise = go stack (depth + 1) rest

-- | @GetSigOpsAdjustedWeight@ of @policy\/policy.cpp@: the weight, or the
-- signature operation cost times the bytes for each, whichever is more.
sigOpsAdjustedWeight :: Int64 -> Int64 -> Int -> Int64
sigOpsAdjustedWeight weight sigOpCost bytes = max weight (sigOpCost * fromIntegral bytes)

-- | @GetVirtualTransactionSize@ of @policy\/policy.cpp@: the weight adjusted
-- for signature operations, divided by four and rounded up. This is the
-- size that the node asks fees on.
virtualTransactionSize :: Int64 -> Int64 -> Int -> Int64
virtualTransactionSize weight sigOpCost bytes =
  (sigOpsAdjustedWeight weight sigOpCost bytes + fromIntegral witnessScaleFactor - 1)
    `div` fromIntegral witnessScaleFactor

-- | The part of @MemPoolAccept::CheckFeeRate@ that needs no mempool: the
-- fee for a virtual size against a minimum relay fee rate. The node also
-- asks for the fee rate of its mempool when it is full; that part is left
-- to the caller.
checkFeeRate :: FeeRate -> Int64 -> Int64 -> Either TxError ()
checkFeeRate rate vsize fee = do
  let needed = feeRateFee rate vsize
  when (fee < needed) $ Left (MinRelayFeeNotMet fee needed)

-- | What 'preChecks' found out about a transaction that passes.
data RelayResult = RelayResult
  { -- | the coin that each input spends
    coins :: ![Utxo],
    -- | the fee
    fee :: !Int64,
    -- | the virtual size, adjusted for signature operations
    vsize :: !Int64,
    -- | the signature operation cost
    sigOpCost :: !Int,
    -- | the scripts still to run, with the standard flags of the node
    scripts :: !PendingScripts
  }
  deriving (Eq, Show)

-- | The checks of @MemPoolAccept::PreChecks@ (@validation.cpp@) that need
-- no mempool, in the order of the node, for a transaction that would go in
-- the next block: the context is that of the next block, and the coins of
-- unconfirmed transactions have its height.
--
-- 1. 'checkTransaction'; a coinbase is refused;
-- 2. 'isStandardTx'; under 65 bytes without witness;
-- 3. the lock time ('isFinalTx') against the next block;
-- 4. every input is there; the relative lock times ('sequenceLocks');
-- 5. 'checkTxInputs';
-- 6. 'validateInputsStandardness', 'isWitnessStandard';
-- 7. a transaction with dust pays no fee; the signature operation cost;
-- 8. the minimum relay fee ('checkFeeRate');
-- 9. the size of a version 3 transaction (TRUC).
--
-- The standard rules (2, 6 and the dust rule) apply when
-- 'requireStandard' is set. What needs a mempool is left out, as the
-- header of this module lists. The scripts are not run: they are in the
-- result, for the script interpreter.
preChecks :: Policy -> ChainContext -> UtxoView -> Tx -> Either TxError RelayResult
preChecks policy ctx view tx = do
  checkTransaction tx
  when (isCoinBase tx) $ Left LooseCoinbase
  when policy.requireStandard $ isStandardTx policy tx
  when (txStrippedSize tx < minStandardTxNonWitnessSize) $ Left TxSizeSmall
  unless (isFinalTx ctx.height (fromIntegral ctx.medianTimePast) tx) $ Left NonFinal
  found <- maybe (Left InputsMissingOrSpent) Right (mapM (\i -> view i.outpoint) tx.inputs)
  unless (sequenceLocks ctx tx (map (.height) found)) $ Left NonBip68Final
  checked <- checkTxInputs view ctx.height tx
  let spent = map (.output) checked.coins
  when policy.requireStandard $ validateInputsStandardness tx spent
  when (hasWitness tx && policy.requireStandard && not (isWitnessStandard tx spent)) $
    Left WitnessNonStandard
  let sigOpCost = transactionSigOpCost tx spent
      vsize =
        virtualTransactionSize
          (fromIntegral (transactionWeight tx))
          (fromIntegral sigOpCost)
          policy.bytesPerSigOp
      fee = fromIntegral checked.fee
  when (policy.requireStandard && fee /= 0 && not (null (getDust policy.dustRelayFee tx))) $
    Left DustWithFee
  when (sigOpCost > maxStandardTxSigOpsCost) $ Left (TooManySigOps sigOpCost)
  checkFeeRate policy.minRelayTxFee vsize fee
  when (tx.version == trucVersion && vsize > trucMaxVSize) $ Left (TrucTooBig vsize)
  return
    RelayResult
      { coins = checked.coins,
        fee,
        vsize,
        sigOpCost,
        scripts = PendingScripts {tx, spent}
      }
