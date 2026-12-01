{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE PatternSynonyms #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Interpreter.Context
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The transaction that a script runs in, and the digest its signatures
-- sign: a port of @script_execution_context.h@, of
-- @PrecomputedTransactionData@ and of @SignatureHash@ (@interpreter.cpp@)
-- of Bitcoin Cash Node 29.2.0.
--
-- = Why a context
--
-- Since 2022 a script of Bitcoin Cash can read the whole transaction that
-- spends it, and every coin that transaction spends (native introspection),
-- and since 2023 a signature can commit to all those coins
-- (@SIGHASH_UTXOS@). So the interpreter needs the transaction and all its
-- coins, not one coin. A t'TxContext' holds them, with the outputs and coins
-- split into their token prefix and their script once, and the hashes that
-- the digests of all inputs share, computed the first time one is needed
-- and then kept, as @PrecomputedTransactionData@ keeps them: without that,
-- checking every input would take time by the square of the transaction.
--
-- = Why the digest is ported here
--
-- "Haskoin.Script.SigHash" has the digests of Bitcoin Cash, but takes the
-- script to sign as a parsed 'Haskoin.Script.Common.Script', has no
-- @SIGHASH_UTXOS@, and does not say how many bytes it hashed, which the
-- operation cost of upgrade 11 counts. The node signs the raw bytes of the
-- script from the last @OP_CODESEPARATOR@ to the end, which need not parse.
-- 'signatureHash' ports @SignatureHash@ on those bytes, for both the digest
-- with @SIGHASH_FORKID@ and the legacy one, which the flags of the test
-- vectors still reach.
module Haskoin.Validation.BitcoinCashNode.Interpreter.Context
  ( -- * Context
    TxContext (..),
    Output (..),
    txContext,
    splitOutput,

    -- * Tokens of an output
    OutputTokens (..),
    unwrapScriptPubKey,

    -- * Signature hash
    signatureHash,
  )
where

import Data.Bits ((.&.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Put (putByteString, putWord32le, putWord64le, runPutS)
import Data.Bytes.Serial (serialize)
import Data.Serialize (Put)
import Data.Vector (Vector)
import Data.Vector qualified as V
import Data.Word (Word32)
import Haskoin.Crypto.Hash (Hash256, doubleSHA256)
import Haskoin.Network.Common (putVarInt)
import Haskoin.Script.CashToken (TokenData, splitTokenData)
import Haskoin.Transaction.Common (Tx (..), TxIn (..), TxOut (..))
import Haskoin.Validation.BitcoinCashNode.Interpreter.Flags
import Haskoin.Validation.BitcoinCashNode.Interpreter.Opcode
import Haskoin.Validation.BitcoinCashNode.Interpreter.Script

-- | An output, or a coin, as the node keeps it in memory (@CTxOut@ with its
-- @tokenDataPtr@).
data Output = Output
  { -- | the output as it is on the wire
    txOut :: !TxOut,
    -- | its tokens, when its script field starts with a token prefix that
    -- reads
    token :: !(Maybe TokenData),
    -- | the bytes of that prefix, from the byte 0xef on; empty without
    -- tokens
    tokenPrefix :: !ByteString,
    -- | the locking script after the prefix. When the prefix does not read,
    -- the whole field, as @UnwrapScriptPubKey@ leaves it.
    script :: !ByteString
  }
  deriving (Eq, Show)

-- | What the script field of an output holds besides its locking script,
-- as the node reads it. The rules of tokens of
-- "Haskoin.Validation.BitcoinCashNode.Transaction" tell the three apart;
-- the interpreter only sees the tokens of the first two.
data OutputTokens
  = -- | no token prefix
    NoTokens
  | -- | a valid token prefix
    Tokens !TokenData
  | -- | the token prefix byte, with no valid prefix after it. The node then
    -- takes the whole field as the locking script, and refuses the
    -- transaction that makes or spends such an output
    -- (@bad-txns-vout-tokenprefix@, @bad-txns-vin-tokenprefix@).
    BadTokenPrefix
  deriving (Eq, Show)

-- | Split the script field of an output into its tokens and its locking
-- script (@token::UnwrapScriptPubKey@). The one reader of the token prefix
-- for the interpreter and for the rules of a transaction, so that both see
-- the same locking script.
unwrapScriptPubKey :: ByteString -> (OutputTokens, ByteString)
unwrapScriptPubKey field = case splitTokenData field of
  Right (Just t, rest) -> (Tokens t, rest)
  Right (Nothing, rest) -> (NoTokens, rest)
  Left _ -> (BadTokenPrefix, field)

-- | Split an output into its tokens and its script (@UnwrapScriptPubKey@).
splitOutput :: TxOut -> Output
splitOutput out = case unwrapScriptPubKey out.script of
  (Tokens t, rest) ->
    Output
      { txOut = out,
        token = Just t,
        tokenPrefix = B.take (B.length out.script - B.length rest) out.script,
        script = rest
      }
  (_, rest) -> Output {txOut = out, token = Nothing, tokenPrefix = B.empty, script = rest}

-- | A transaction with every coin it spends, in the order of its inputs.
-- Build it with 'txContext'. The hashes are computed when first used.
data TxContext = TxContext
  { tx :: !Tx,
    inputs :: !(Vector TxIn),
    outputs :: !(Vector Output),
    coins :: !(Vector Output),
    -- | @hashPrevouts@ of BIP 143
    hashPrevouts :: Hash256,
    -- | @hashSequence@ of BIP 143
    hashSequence :: Hash256,
    -- | @hashOutputs@ of BIP 143
    hashOutputs :: Hash256,
    -- | the hash of all the coins spent, for @SIGHASH_UTXOS@
    hashUtxos :: Hash256
  }

-- | The context of a transaction and the coins of its inputs. 'Nothing'
-- unless there is one coin for each input.
txContext :: Tx -> [TxOut] -> Maybe TxContext
txContext tx coins
  | length coins /= length tx.inputs = Nothing
  | otherwise =
      Just
        TxContext
          { tx = tx,
            inputs = V.fromList tx.inputs,
            outputs = V.fromList (map splitOutput tx.outputs),
            coins = V.fromList (map splitOutput coins),
            hashPrevouts = hashOf (mapM_ (serialize . (.outpoint)) tx.inputs),
            hashSequence = hashOf (mapM_ (putWord32le . (.sequence)) tx.inputs),
            hashOutputs = hashOf (mapM_ serialize tx.outputs),
            hashUtxos = hashOf (mapM_ serialize coins)
          }
  where
    hashOf :: Put -> Hash256
    hashOf = doubleSHA256 . runPutS

-- | The digest that a signature of an input signs, and the number of bytes
-- hashed to make it (@SignatureHash@). The arguments are the context, the
-- index of the input, the script code (the bytes of the running script
-- from the last @OP_CODESEPARATOR@), the hash type and the flags. The
-- index must be one of an input: the interpreter only calls it so.
--
-- With @SIGHASH_FORKID@ and 'enableSigHashForkId' this is the digest of
-- BIP 143 as Bitcoin Cash extends it: with @SIGHASH_UTXOS@ and
-- 'enableTokens', the hash of all the coins spent after @hashPrevouts@, and
-- with tokens on the coin and 'enableTokens', its token prefix before the
-- script code. Otherwise it is the legacy digest, with its quirk: with
-- @SIGHASH_SINGLE@ and no output at the index of the input, the digest is
-- the number one, and nothing is hashed.
signatureHash :: TxContext -> Int -> ByteString -> Word32 -> ScriptFlags -> (Hash256, Int)
signatureHash ctx nIn scriptCode sigHashType flags
  | hasFork && hasFlag flags enableSigHashForkId = hashed forkIdPreimage
  | baseType == 3 && nIn >= V.length ctx.outputs = (one, 0)
  | otherwise = hashed legacyPreimage
  where
    hashed :: ByteString -> (Hash256, Int)
    hashed bytes = (doubleSHA256 bytes, B.length bytes)
    baseType = sigHashType .&. 0x1f
    hasFork = sigHashType .&. 0x40 /= 0
    anyoneCanPay = sigHashType .&. 0x80 /= 0
    hasUtxos = sigHashType .&. 0x20 /= 0
    singleOrNone = baseType == 2 || baseType == 3
    tokens = hasFlag flags enableTokens
    zeros = B.replicate 32 0
    -- The number one as a uint256 of the node: its first byte is 1.
    one = "0100000000000000000000000000000000000000000000000000000000000000"
    input = ctx.inputs V.!? nIn
    coin = ctx.coins V.!? nIn
    forkIdPreimage = runPutS $ do
      putWord32le ctx.tx.version
      if anyoneCanPay then putByteString zeros else serialize ctx.hashPrevouts
      if hasUtxos && tokens then serialize ctx.hashUtxos else return ()
      if not anyoneCanPay && not singleOrNone
        then serialize ctx.hashSequence
        else putByteString zeros
      mapM_ (serialize . (.outpoint)) input
      case coin of
        Just c | tokens -> putByteString c.tokenPrefix
        _ -> return ()
      putVarInt (B.length scriptCode)
      putByteString scriptCode
      mapM_ (putWord64le . (.txOut.value)) coin
      mapM_ (putWord32le . (.sequence)) input
      if not singleOrNone
        then serialize ctx.hashOutputs
        else case ctx.outputs V.!? nIn of
          Just o | baseType == 3 -> serialize (doubleSHA256 (runPutS (serialize o.txOut)))
          _ -> putByteString zeros
      putWord32le ctx.tx.locktime
      putWord32le sigHashType
    legacyPreimage = runPutS $ do
      putWord32le ctx.tx.version
      let ins = if anyoneCanPay then [nIn] else [0 .. V.length ctx.inputs - 1]
      putVarInt (length ins)
      mapM_ legacyInput ins
      let nOut
            | baseType == 2 = 0
            | baseType == 3 = nIn + 1
            | otherwise = V.length ctx.outputs
      putVarInt nOut
      mapM_ legacyOutput [0 .. nOut - 1]
      putWord32le ctx.tx.locktime
      putWord32le sigHashType
    legacyInput i = case ctx.inputs V.!? i of
      Nothing -> return ()
      Just txin -> do
        serialize txin.outpoint
        if i /= nIn then putVarInt (0 :: Int) else serializeScriptCode scriptCode
        if i /= nIn && singleOrNone
          then putWord32le 0
          else putWord32le txin.sequence
    legacyOutput i
      | baseType == 3 && i /= nIn = do
          putWord64le maxBound
          putVarInt (0 :: Int)
      | otherwise = mapM_ (serialize . (.txOut)) (ctx.outputs V.!? i)

-- | Write the script code of the legacy digest without its
-- @OP_CODESEPARATOR@s (@SerializeScriptCode@). The length written counts
-- every byte but those opcodes, while the bytes written stop where the
-- reader stopped: for a script that does not parse to the end, the two
-- disagree, as they do in the node.
serializeScriptCode :: ByteString -> Put
serializeScriptCode code = do
  putVarInt (B.length code - length separators)
  go 0 steps
  where
    steps = scriptOps code
    separators = [() | ScriptOp op _ _ <- steps, op == OP_CODESEPARATOR]
    slice from to = B.take (to - from) (B.drop from code)
    go :: Int -> [ScriptOp] -> Put
    go begin = \case
      ScriptOp op _ next : rest
        | op == OP_CODESEPARATOR -> do
            putByteString (slice begin (next - 1))
            go next rest
        | otherwise -> go begin rest
      ScriptBad stop : _ -> final begin stop
      _ -> final begin (B.length code)
    final begin stop
      | begin /= B.length code = putByteString (slice begin stop)
      | otherwise = return ()
