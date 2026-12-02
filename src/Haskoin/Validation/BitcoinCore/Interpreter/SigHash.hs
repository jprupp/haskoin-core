{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE PatternSynonyms #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Interpreter.SigHash
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The transaction a script runs in, and the digests its signatures sign:
-- @PrecomputedTransactionData@, @SignatureHash@ and @SignatureHashSchnorr@
-- of @script\/interpreter.cpp@ in Bitcoin Core.
--
-- = What is reused and what is not
--
-- The hashes that every input of a transaction shares come from the
-- library for BIP 341 ('Haskoin.Transaction.Taproot.taprootTxHashes'), and the
-- digest of BIP 341 itself is
-- 'Haskoin.Transaction.Taproot.taprootSigHashWith'. They are computed once
-- for a transaction, when the first signature needs them, as the node
-- computes them once in @PrecomputedTransactionData@.
--
-- The legacy digest and the digest of BIP 143 are written here, over the
-- bytes of the script code. 'Haskoin.Script.SigHash.txSigHash' gives the
-- same digests for a script code that parses, but it takes a parsed
-- 'Haskoin.Script.Common.Script', and the script code of a running script
-- need not parse: a script may sign before a push that its last bytes cut
-- short. The node hashes such a script code as it is, and removes its
-- @OP_CODESEPARATOR@ only up to where its reading stops (@SerializeScriptCode@).
module Haskoin.Validation.BitcoinCore.Interpreter.SigHash
  ( -- * The transaction
    TxContext,
    txContext,
    contextTx,
    contextInputCount,
    contextInput,
    contextSpent,
    contextWitness,

    -- * Digests
    legacySigHash,
    legacySigHashOf,
    witnessV0SigHash,
    witnessV0SigHashOf,
    schnorrSigHash,
    serializeScriptCode,
  )
where

import Crypto.Hash (Digest, SHA256)
import Data.Bits ((.&.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Put (MonadPut, putByteString, putWord32le, putWord64le, runPutS)
import Data.Bytes.Serial (serialize)
import Data.Vector (Vector)
import Data.Vector qualified as V
import Data.Word (Word32, Word64, Word8)
import Haskoin.Crypto.Hash (Hash256, doubleSHA256)
import Haskoin.Network.Common (putVarInt)
import Haskoin.Transaction.Common (Tx (..), TxIn (..), TxOut (..), WitnessStack)
import Haskoin.Transaction.Taproot (TaprootTxHashes, taprootSigHashWith, taprootTxHashes)
import Haskoin.Validation.BitcoinCore.Interpreter.Script (OpResult (..), pattern OP_CODESEPARATOR, readOp)

-- | A transaction, the output that each of its inputs spends, and the
-- hashes that the digests of its inputs share. This is the transaction
-- with @PrecomputedTransactionData@ of the node.
--
-- The shared hashes are computed when the first signature needs them, and
-- once: a transaction that has no witness never computes the hashes of
-- BIP 143 or 341, as the node skips them. Make it once for a transaction
-- and verify each of its inputs with it; making it again for each input
-- would hash the whole transaction once per input.
data TxContext = TxContext
  { tx :: !Tx,
    inputs :: !(Vector TxIn),
    outputs :: !(Vector TxOut),
    spent :: !(Vector TxOut),
    witnesses :: !(Vector WitnessStack),
    -- | the three hashes of BIP 143 (double SHA-256 of the outpoints, the
    -- sequences and the outputs), computed when first used. The type
    -- 'Haskoin.Script.SigHash.TxSigHashes' holds the same, but does not
    -- give them out.
    hashPrevouts :: Hash256,
    hashSequence :: Hash256,
    hashOutputs :: Hash256,
    -- | the hashes of BIP 341, computed when first used
    taproot :: TaprootTxHashes
  }

-- | The context of a transaction and the outputs its inputs spend, in the
-- order of the inputs. 'Nothing' unless there is one spent output for each
-- input: a Taproot digest commits to all of them, so the node, too, has
-- them all before it verifies a script (@CCoinsViewCache@ in
-- @CheckInputScripts@). 'Nothing' also unless the witness list of the
-- transaction is empty (a transaction without witnesses, as the decoder
-- gives it) or holds one stack for each input, as the decoder gives it too:
-- the node's transaction has a witness in each input.
txContext :: Tx -> [TxOut] -> Maybe TxContext
txContext tx spentOutputs = do
  taprootHashes <- either (const Nothing) Just (taprootTxHashes tx spentOutputs)
  let inputs = V.fromList tx.inputs
  witnesses <- case tx.witness of
    [] -> Just (V.replicate (V.length inputs) [])
    ws | length ws == V.length inputs -> Just (V.fromList ws)
    _ -> Nothing
  return
    TxContext
      { tx = tx,
        inputs = inputs,
        outputs = V.fromList tx.outputs,
        spent = V.fromList spentOutputs,
        witnesses = witnesses,
        hashPrevouts = hashOf (mapM_ (serialize . (.outpoint)) tx.inputs),
        hashSequence = hashOf (mapM_ (putWord32le . (.sequence)) tx.inputs),
        hashOutputs = hashOf (mapM_ serialize tx.outputs),
        taproot = taprootHashes
      }
  where
    hashOf = doubleSHA256 . runPutS

-- | The transaction of a context.
contextTx :: TxContext -> Tx
contextTx ctx = ctx.tx

-- | The number of inputs.
contextInputCount :: TxContext -> Int
contextInputCount ctx = V.length ctx.inputs

-- | An input, by its index.
contextInput :: TxContext -> Int -> Maybe TxIn
contextInput ctx i = ctx.inputs V.!? i

-- | The output an input spends, by the index of the input.
contextSpent :: TxContext -> Int -> Maybe TxOut
contextSpent ctx i = ctx.spent V.!? i

-- | The witness of an input, by the index of the input: empty when the
-- input has none, 'Nothing' for an index that is not that of an input.
contextWitness :: TxContext -> Int -> Maybe WitnessStack
contextWitness ctx i = ctx.witnesses V.!? i

-- | The hash of value one, which the legacy digest gives for
-- @SIGHASH_SINGLE@ without an output at the index of the input
-- (@uint256::ONE@). A signature of it is valid, as in the node.
oneHash :: Hash256
oneHash = "0100000000000000000000000000000000000000000000000000000000000000"

-- | The legacy digest, of scripts that are not witness scripts:
-- @SignatureHash@ with @SigVersion::BASE@ and
-- @CTransactionSignatureSerializer@. The hash type is the @int32_t@ of the
-- node, as bits: in a script it is the last byte of the signature, but the
-- function takes any value, as the test vectors of the node do. 'Nothing'
-- for an index that is not that of an input, where the node asserts: a
-- digest of no input would be a value made up.
legacySigHash :: TxContext -> Int -> ByteString -> Word32 -> Maybe Hash256
legacySigHash ctx nIn scriptCode hashType =
  (\signed -> legacySigHashOf ctx nIn signed scriptCode hashType) <$> ctx.inputs V.!? nIn

-- | 'legacySigHash' with the input at the index, which the caller has
-- found: it always has a digest.
legacySigHashOf :: TxContext -> Int -> TxIn -> ByteString -> Word32 -> Hash256
legacySigHashOf ctx nIn signed scriptCode hashType
  | single && nIn >= V.length ctx.outputs = oneHash
  | otherwise = doubleSHA256 . runPutS $ do
      putWord32le ctx.tx.version
      if anyoneCanPay
        then do
          putVarInt (1 :: Int)
          putInput nIn signed
        else do
          putVarInt (V.length ctx.inputs)
          V.imapM_ putInput ctx.inputs
      let nOutputs
            | none = 0
            | single = nIn + 1
            | otherwise = V.length ctx.outputs
      putVarInt nOutputs
      V.imapM_ putOutput (V.take nOutputs ctx.outputs)
      putWord32le ctx.tx.locktime
      putWord32le hashType
  where
    anyoneCanPay = hashType .&. 0x80 /= 0
    single = hashType .&. 0x1f == 3
    none = hashType .&. 0x1f == 2
    putInput :: (MonadPut m) => Int -> TxIn -> m ()
    putInput k input = do
      serialize input.outpoint
      if k /= nIn
        then putVarInt (0 :: Int)
        else serializeScriptCode scriptCode
      if k /= nIn && (single || none)
        then putWord32le 0
        else putWord32le input.sequence
    putOutput :: (MonadPut m) => Int -> TxOut -> m ()
    putOutput k output
      | single && k /= nIn = serialize (TxOut maxBound B.empty)
      | otherwise = serialize output

-- | Write a script code as the legacy digest takes it:
-- @SerializeScriptCode@. Each @OP_CODESEPARATOR@ is taken out, as far as
-- the opcodes of the script read; the length written is that of the script
-- less the separators found. Where a push is cut short, the node writes
-- the bytes up to where its reading stopped and not the rest, although the
-- length counts them: this function does the same.
serializeScriptCode :: (MonadPut m) => ByteString -> m ()
serializeScriptCode scriptCode = do
  putVarInt (B.length scriptCode - separators)
  mapM_ putByteString (reverse pieces)
  where
    (separators, pieces) = go 0 0 0 []
    slice from to = B.take (to - from) (B.drop from scriptCode)
    -- pos is where reading is, start where the bytes to write start
    go :: Int -> Int -> Int -> [ByteString] -> (Int, [ByteString])
    go pos start count acc = case readOp (B.drop pos scriptCode) of
      OpNext op _ used
        | op == OP_CODESEPARATOR ->
            let pos' = pos + used
             in go pos' pos' (count + 1) (slice start (pos' - 1) : acc)
        | otherwise -> go (pos + used) start count acc
      OpEnd -> finish pos
      OpBad used -> finish (pos + used)
      where
        finish end
          | start /= B.length scriptCode = (count, slice start end : acc)
          | otherwise = (count, acc)

-- | The digest of BIP 143, of witness scripts of version 0:
-- @SignatureHash@ with @SigVersion::WITNESS_V0@. The script code is
-- hashed whole, and the amount is that of the output spent. 'Nothing' for
-- an index that is not that of an input, as 'legacySigHash'.
witnessV0SigHash :: TxContext -> Int -> ByteString -> Word64 -> Word32 -> Maybe Hash256
witnessV0SigHash ctx nIn scriptCode amount hashType =
  (\signed -> witnessV0SigHashOf ctx nIn signed scriptCode amount hashType) <$> ctx.inputs V.!? nIn

-- | 'witnessV0SigHash' with the input at the index, which the caller has
-- found: it always has a digest.
witnessV0SigHashOf :: TxContext -> Int -> TxIn -> ByteString -> Word64 -> Word32 -> Hash256
witnessV0SigHashOf ctx nIn input scriptCode amount hashType = doubleSHA256 . runPutS $ do
  putWord32le ctx.tx.version
  serialize hashPrevouts
  serialize hashSequence
  serialize input.outpoint
  putVarInt (B.length scriptCode)
  putByteString scriptCode
  putWord64le amount
  putWord32le input.sequence
  serialize hashOutputs
  putWord32le ctx.tx.locktime
  putWord32le hashType
  where
    anyoneCanPay = hashType .&. 0x80 /= 0
    single = hashType .&. 0x1f == 3
    none = hashType .&. 0x1f == 2
    zeros = "0000000000000000000000000000000000000000000000000000000000000000" :: Hash256
    hashPrevouts
      | anyoneCanPay = zeros
      | otherwise = ctx.hashPrevouts
    hashSequence
      | anyoneCanPay || single || none = zeros
      | otherwise = ctx.hashSequence
    hashOutputs
      | not single && not none = ctx.hashOutputs
      | single, Just output <- ctx.outputs V.!? nIn = doubleSHA256 (runPutS (serialize output))
      | otherwise = zeros

-- | The digest of BIP 341 and 342: @SignatureHashSchnorr@. 'Nothing' for a
-- hash type that Taproot does not define, and for @SIGHASH_SINGLE@ without
-- an output at the index of the input, where the node fails the signature
-- with @SCRIPT_ERR_SCHNORR_SIG_HASHTYPE@.
schnorrSigHash ::
  TxContext ->
  -- | index of the input
  Int ->
  -- | hash type, 0 for a signature of 64 bytes
  Word8 ->
  -- | the annex, with its first byte @0x50@, if the witness has one
  Maybe ByteString ->
  -- | for a tapscript, the leaf hash and the position of the last
  -- @OP_CODESEPARATOR@ executed (@0xffffffff@ for none)
  Maybe (Digest SHA256, Word32) ->
  Maybe Hash256
schnorrSigHash ctx nIn hashType annex leaf =
  either (const Nothing) Just $
    taprootSigHashWith ctx.taproot nIn (fromIntegral hashType) annex leaf
