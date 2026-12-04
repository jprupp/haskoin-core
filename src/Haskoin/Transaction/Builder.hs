{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Transaction.Builder
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Code to simplify transaction creation, signing, fee calculation and coin
-- selection.
module Haskoin.Transaction.Builder
  ( -- * Transaction Builder
    buildAddrTx,
    buildTx,
    buildInput,
    SigInput (..),
    signTx,
    signNestedWitnessTx,
    makeSignature,
    makeSignatureWith,
    signInput,
    signNestedInput,
    signTaprootInput,
    mergeTxs,
    sigKeys,
    mergeTxInput,
    findSigInput,

    -- * Coin Selection
    Coin (..),
    chooseCoins,
    chooseCoinsSink,
    countMulSig,
    greedyAddSink,
    maxStandardTxWeight,

    -- * Size and fee estimation
    InputKind (..),
    OutputKind (..),
    guessTxWeight,
    guessTxSize,
    guessTxFee,
    inputWeight,
    outputSize,
    dustThreshold,
  )
where

import Control.Monad (foldM, unless, when)
import Data.Functor.Identity (runIdentity)
import Crypto.Secp256k1 hiding (sig)
import Data.ByteString qualified as B
import Data.Conduit (ConduitT, Void, await, runConduit, (.|))
import Data.Conduit.List (sourceList)
import Data.List (nub, transpose, zip4)
import Data.Maybe (catMaybes, fromMaybe)
import Data.String.Conversions (cs)
import Data.Text (Text)
import Data.Word (Word64)
import Haskoin.Address
import Haskoin.Crypto.Hash (Hash256)
import Haskoin.Crypto.Keys.Common
import Haskoin.Crypto.Signature
import Haskoin.Network.Data
import Haskoin.Script
import Haskoin.Transaction.Builder.Sign
  ( SigInput,
    buildInput,
    makeSignature,
    makeSignatureWith,
    sigKeys,
    signTaprootInput,
  )
import Haskoin.Transaction.Builder.Sign qualified as Sign
import Haskoin.Transaction.Common
import Haskoin.Util

-- | Any type can be used as a Coin if it can provide a value in Satoshi and
-- say how it is spent. The value and the kind of input are used in coin
-- selection algorithms, to reach the amount and to estimate the fee.
class Coin c where
  coinValue :: c -> Word64
  coinInputKind :: c -> InputKind

-- | The weight above which nodes do not relay a transaction: the
-- @MAX_STANDARD_TX_WEIGHT@ of Bitcoin Core (@policy\/policy.h@). A Bitcoin
-- Cash transaction has no witness, so its weight is four times its size,
-- and the limit is the 100,000 bytes of @MAX_STANDARD_TX_SIZE@ in Bitcoin
-- Cash Node.
maxStandardTxWeight :: Int
maxStandardTxWeight = 400000

-- | Coin selection algorithm. This function returns the selected coins
-- together with the amount of change to send back to yourself, taking the
-- fee into account. The fee is estimated from the kind of input each coin
-- is spent with and the kinds of the outputs, as 'guessTxFee' estimates it.
--
-- The coins are taken in the order of the list until they cover the target
-- and the fee. The selection fails when the coins do not suffice, when a
-- kind of input or output is not valid, and when the transaction would
-- weigh more than 'maxStandardTxWeight', which nodes do not relay.
--
-- The change can be any amount, including one below 'dustThreshold'. Nodes
-- do not relay a transaction with an output below that threshold, so leave
-- such a change to the fee instead of making an output for it.
chooseCoins ::
  (Coin c) =>
  -- | value to send
  Word64 ->
  -- | fee per virtual byte
  Word64 ->
  -- | outputs of the transaction, including the change
  [OutputKind] ->
  -- | try to find better solutions
  Bool ->
  -- | list of ordered coins to choose from
  [c] ->
  -- | coin selection and change
  Either String ([c], Word64)
chooseCoins target fee outputs continue coins =
  runIdentity . runConduit $
    sourceList coins .| chooseCoinsSink target fee outputs continue

-- | Coin selection algorithm. This function returns the selected coins
-- together with the amount of change to send back to yourself, taking the
-- fee into account. This version uses a Sink for conduit-based coin
-- selection. See 'chooseCoins'.
chooseCoinsSink ::
  (Monad m, Coin c) =>
  -- | value to send
  Word64 ->
  -- | fee per virtual byte
  Word64 ->
  -- | outputs of the transaction, including the change
  [OutputKind] ->
  -- | try to find better solution
  Bool ->
  -- | coin selection and change
  ConduitT c Void m (Either String ([c], Word64))
chooseCoinsSink target fee outputs continue
  | target == 0 = return $ Left "chooseCoins: Target must be > 0"
  | Left e <- mapM_ checkOutputKind outputs = return $ Left ("chooseCoins: " <> e)
  | otherwise = go emptySelection Nothing
  where
    outputBytes = varIntSize (length outputs) + sum (map outputSize outputs)
    -- What the coins of a selection must reach: the target and the fee of
    -- the transaction they make. Amounts are added as unbounded integers,
    -- so that no sum wraps around.
    goal sel = toInteger target + toInteger fee * toInteger ((selectionWeight outputBytes sel + 3) `div` 4)
    go sel previous =
      await >>= \case
        Nothing -> return $ maybe (Left "chooseCoins: No solution found") solution previous
        Just coin -> case addCoin coin sel of
          Left e -> return $ Left ("chooseCoins: " <> e)
          Right sel'
            -- A heavier transaction is not relayed. Coins only add weight,
            -- so nothing further in the stream can complete this selection.
            | selectionWeight outputBytes sel' > maxStandardTxWeight ->
                return $ maybe (Left tooHeavy) solution previous
            | sel'.total < goal sel' -> go sel' previous
            | not continue -> return (solution sel')
            -- This solution is the first one, or it takes less than the
            -- previous one: look for a better one in the rest of the stream
            | maybe True (\p -> sel'.total < p.total) previous -> go emptySelection (Just sel')
            | otherwise -> return $ maybe (Left "chooseCoins: No solution found") solution previous
    solution sel
      | change > toInteger (maxBound :: Word64) = Left "chooseCoins: The change does not fit in 64 bits"
      | otherwise = Right (sel.coins, fromInteger change)
      where
        change = sel.total - goal sel
    tooHeavy =
      "chooseCoins: The selection exceeds the standard transaction weight of " <> show maxStandardTxWeight

-- | The coins selected so far, with the sums that give the weight of the
-- transaction they make. The sums are kept as coins are added, so that
-- adding a coin does not walk over the coins before it.
data Selection c = Selection
  { -- | the coins, the last one added first
    coins :: [c],
    count :: !Int,
    -- | the sum of the values
    total :: !Integer,
    -- | the bytes of the inputs outside the witness
    baseBytes :: !Int,
    -- | the bytes of the witness stacks, an input without a witness
    -- counting the one byte of its empty stack
    stackBytes :: !Int,
    -- | whether an input has a witness
    hasStack :: !Bool
  }

emptySelection :: Selection c
emptySelection = Selection [] 0 0 0 0 False

addCoin :: (Coin c) => c -> Selection c -> Either String (Selection c)
addCoin coin sel = do
  let kind = coinInputKind coin
  checkInputKind kind
  let (base, stack) = inputWeight kind
  return
    Selection
      { coins = coin : sel.coins,
        count = sel.count + 1,
        total = sel.total + toInteger (coinValue coin),
        baseBytes = sel.baseBytes + base,
        stackBytes = sel.stackBytes + max 1 stack,
        hasStack = sel.hasStack || stack > 0
      }

-- | The weight of the transaction that spends the coins of a selection to
-- outputs of the size given, counted as 'guessTxWeight' counts it
selectionWeight :: Int -> Selection c -> Int
selectionWeight outputBytes sel = 4 * base + witness
  where
    base = 8 + varIntSize sel.count + sel.baseBytes + outputBytes
    witness
      | sel.hasStack = 2 + sel.stackBytes
      | otherwise = 0

-- | Select coins greedily by starting from an empty solution. If the @continue@
-- flag is set, the algorithm will try to find a better solution in the stream
-- after a solution is found. If the next solution found is not strictly better
-- than the previously found solution, the algorithm stops and returns the
-- previous solution. If the continue flag is not set, the algorithm will return
-- the first solution it finds in the stream.
--
-- The fee function is called on the coins taken so far each time a coin is
-- added. Amounts are added as unbounded integers, so that no sum wraps
-- around. The result is 'Nothing' when no selection covers the target and
-- its fee, or when the change does not fit in 64 bits. 'chooseCoinsSink'
-- does not use this function: it also bounds the weight of the selection.
greedyAddSink ::
  (Monad m, Coin c) =>
  -- | value to send
  Word64 ->
  -- | fee of a transaction that spends the coins given
  ([c] -> Word64) ->
  -- | try to find better solutions
  Bool ->
  -- | coin selection and change
  ConduitT c Void m (Maybe ([c], Word64))
greedyAddSink target guessFee continue =
  go [] 0 Nothing
  where
    -- The goal is the value we must reach (including the fee) for a certain
    -- selection of coins.
    goal coins = toInteger target + toInteger (guessFee coins)
    go acc aTot previous =
      await >>= \case
        -- A coin is available in the stream
        Just coin -> do
          let tot = aTot + toInteger (coinValue coin)
          if tot < goal (coin : acc)
            then -- We have not yet reached the goal. Add the coin to the
            -- accumulator
              go (coin : acc) tot previous
            else
              if not continue
                then return $ solution (coin : acc, tot)
                else -- This solution is the first one, or it is better than
                -- the previous one: continue searching for better solutions
                -- in the stream. Otherwise, stop here and return the
                -- previous solution.
                  if maybe True ((tot <) . snd) previous
                    then go [] 0 (Just (coin : acc, tot))
                    else return $ solution =<< previous
        -- We reached the end of the stream
        Nothing -> return $ solution =<< previous
    solution (coins, tot)
      | change > toInteger (maxBound :: Word64) = Nothing
      | otherwise = Just (coins, fromInteger change)
      where
        change = tot - goal coins

{- Size and fee estimation -}

-- | The kind of input a coin is spent with, which decides the bytes it
-- takes once signed. Keys are compressed, as every SegWit kind requires,
-- unless the kind says otherwise. A multisig kind is @m@ of @n@, with @m@
-- from 1 to @n@. A SegWit multisig has up to 'maxMultisigKeys' keys. A
-- pay-to-script-hash multisig has up to 15: its redeem script is at most
-- 'maxRedeemScriptSize' bytes, and 15 compressed keys make 513.
--
-- 'guessTxFee' and 'chooseCoins' refuse a kind outside these ranges.
-- 'inputWeight', 'guessTxWeight' and 'guessTxSize' do not check: on such a
-- kind their result means nothing.
--
-- Some inputs the library signs have no kind: bare multisig,
-- pay-to-script-hash or pay-to-witness-script-hash of a single key,
-- multisig with an uncompressed key, and Taproot spent by a script path.
data InputKind
  = -- | pay-to-public-key. Its input is the signature alone, so the
    -- compression of the key does not matter.
    InputPK
  | -- | pay-to-public-key-hash
    InputPKHash
  | -- | pay-to-public-key-hash with an uncompressed, 65-byte key
    InputUncompressedPKHash
  | -- | pay-to-script-hash multisig, @m@ of @n@
    InputMulSig Int Int
  | -- | pay-to-witness-public-key-hash
    InputWitnessPKHash
  | -- | pay-to-witness-script-hash multisig, @m@ of @n@
    InputWitnessMulSig Int Int
  | -- | pay-to-witness-public-key-hash nested in pay-to-script-hash
    InputNestedWitnessPKHash
  | -- | pay-to-witness-script-hash multisig nested in pay-to-script-hash
    InputNestedWitnessMulSig Int Int
  | -- | Taproot, spent by its key path
    InputTaproot
  deriving (Eq, Show, Read)

-- | The kind of an output, which decides its size. An output of any other
-- script is 'OutputScript' with the size of the script, so every output
-- has a kind.
data OutputKind
  = -- | pay-to-public-key-hash
    OutputPKHash
  | -- | pay-to-script-hash
    OutputScriptHash
  | -- | pay-to-script-hash of a 256-bit hash, the P2SH32 of Bitcoin Cash
    OutputScript32Hash
  | -- | pay-to-witness-public-key-hash
    OutputWitnessPKHash
  | -- | pay-to-witness-script-hash
    OutputWitnessScriptHash
  | -- | Taproot
    OutputTaproot
  | -- | any other script, of that many bytes: bare multisig, a data
    -- carrier, or a witness program of another version
    OutputScript Int
  deriving (Eq, Show, Read)

-- | Whether an input kind is one that can exist, see 'InputKind'
checkInputKind :: InputKind -> Either String ()
checkInputKind kind = case kind of
  InputMulSig m n -> multisig m n 15
  InputWitnessMulSig m n -> multisig m n maxMultisigKeys
  InputNestedWitnessMulSig m n -> multisig m n maxMultisigKeys
  _ -> Right ()
  where
    multisig m n most =
      unless (1 <= m && m <= n && n <= most) $
        Left $
          "The input kind " <> show kind <> " is not valid: m of n needs 1 <= m <= n <= " <> show most

-- | Whether an output kind is one that can exist: a script is from 0 to
-- 10,000 bytes long
checkOutputKind :: OutputKind -> Either String ()
checkOutputKind kind = case kind of
  OutputScript n
    | n < 0 || n > maxWitnessScriptSize ->
        Left $ "The output kind " <> show kind <> " is not valid: a script has from 0 to 10000 bytes"
  _ -> Right ()

-- | An upper bound on the weight, in weight units of BIP 141, of a signed
-- transaction with the inputs and outputs given. A signature is counted as
-- 72 bytes with its hash type, the most a low-S DER signature takes, and a
-- Taproot signature as 65 bytes.
guessTxWeight :: [InputKind] -> [OutputKind] -> Int
guessTxWeight inputs outputs = 4 * base + witness
  where
    base =
      8 -- version and lock time
        + varIntSize (length inputs)
        + sum (map (fst . inputWeight) inputs)
        + varIntSize (length outputs)
        + sum (map outputSize outputs)
    witnessBytes = map (snd . inputWeight) inputs
    -- A transaction with a witness has the marker and the flag, and a
    -- witness stack for every input. The stack of an input without a
    -- witness is one byte, its count of zero.
    witness
      | any (> 0) witnessBytes = 2 + sum (map (max 1) witnessBytes)
      | otherwise = 0

-- | An upper bound on the virtual size, in virtual bytes of BIP 141, of a
-- signed transaction with the inputs and outputs given: its weight divided
-- by four, rounded up. Nodes charge fees by virtual byte.
--
-- Bitcoin Core charges for signature operations as well: its size for fee
-- purposes is the larger of this size and 5 virtual bytes per signature
-- operation (@GetVirtualTransactionSize@ with @DEFAULT_BYTES_PER_SIGOP@ of
-- 20, in @policy\/policy.cpp@). That only exceeds the size for transactions
-- dense in signature operations, such as one that pays to many bare
-- multisig outputs. This estimate, like 'txVirtualSize', leaves it out.
guessTxSize :: [InputKind] -> [OutputKind] -> Int
guessTxSize inputs outputs = (guessTxWeight inputs outputs + 3) `div` 4

-- | Estimate the fee to pay, from a fee rate per virtual byte and the
-- inputs and outputs of the transaction. Fails for a kind of input or
-- output that cannot exist, see 'InputKind', and for a fee that does not
-- fit in 64 bits.
guessTxFee :: Word64 -> [InputKind] -> [OutputKind] -> Either String Word64
guessTxFee feeRate inputs outputs = do
  mapM_ (prefixed . checkInputKind) inputs
  mapM_ (prefixed . checkOutputKind) outputs
  -- Multiplied as unbounded integers, so that the fee cannot wrap around
  let fee = toInteger feeRate * toInteger (guessTxSize inputs outputs)
  when (fee > toInteger (maxBound :: Word64)) $
    Left "guessTxFee: The fee does not fit in 64 bits"
  return (fromInteger fee)
  where
    prefixed = either (Left . ("guessTxFee: " <>)) Right

-- | The amount below which nodes do not relay an output of the kind, at
-- the default dust relay fee of Bitcoin Core, 3,000 satoshi per 1,000
-- virtual bytes: three satoshi for each byte of the output and of the
-- smallest input that spends it. This is @GetDustThreshold@ of Bitcoin
-- Core (@policy\/policy.cpp@), which counts 148 bytes for the input of an
-- output without a witness and 67 for the input of a witness program. It
-- gives 546 satoshi for pay-to-public-key-hash, 294 for
-- pay-to-witness-public-key-hash, and 330 for pay-to-witness-script-hash
-- and Taproot. Bitcoin Cash Node gives the same amounts for the outputs
-- it has.
--
-- An 'OutputScript' is counted as an output without a witness. For a
-- witness program of another version this is more than Bitcoin Core asks,
-- which is the safe side. A data carrier output is never dust, whatever
-- this function says of its size.
dustThreshold :: OutputKind -> Word64
dustThreshold kind = 3 * fromIntegral (outputSize kind + spendSize)
  where
    spendSize = case kind of
      OutputWitnessPKHash -> witnessSpend
      OutputWitnessScriptHash -> witnessSpend
      OutputTaproot -> witnessSpend
      _ -> 32 + 4 + 1 + 107 + 4
    -- The script of the input counts a quarter in a witness
    witnessSpend = 32 + 4 + 1 + (107 `div` 4) + 4

-- | The bytes an input of the kind takes: in the transaction without its
-- witness, and in the witness. A kind without a witness counts no witness
-- bytes. Its empty stack takes one byte when another input has a witness,
-- which 'guessTxWeight' counts.
inputWeight :: InputKind -> (Int, Int)
inputWeight = \case
  InputPK -> (prefix + withSize sigPush, 0)
  InputPKHash -> (prefix + withSize (sigPush + keyPush), 0)
  InputUncompressedPKHash -> (prefix + withSize (sigPush + uncompressedKeyPush), 0)
  InputMulSig m n -> (prefix + withSize (1 + m * sigPush + push (multisig m n)), 0)
  InputWitnessPKHash -> (prefix + 1, pkhWitness)
  InputWitnessMulSig m n -> (prefix + 1, multisigWitness m n)
  InputNestedWitnessPKHash -> (prefix + withSize (push 22), pkhWitness)
  InputNestedWitnessMulSig m n -> (prefix + withSize (push 34), multisigWitness m n)
  InputTaproot -> (prefix + 1, 1 + withSize 65)
  where
    -- the outpoint and the sequence
    prefix = 36 + 4
    -- a signature with its hash type, pushed: 1 + 72
    sigPush = push 72
    -- a compressed key, pushed
    keyPush = push 33
    -- an uncompressed key, pushed
    uncompressedKeyPush = push 65
    -- bytes after their count
    withSize n = varIntSize n + n
    -- OP_m, the compressed keys pushed, OP_n and OP_CHECKMULTISIG
    multisig m n = count m + 34 * n + count n + 1
    -- a count of a multisig script: OP_1 to OP_16, or a one-byte push of
    -- one byte from 17 to 'maxMultisigKeys'
    count c
      | c <= 16 = 1
      | otherwise = 2
    -- the number of items, the signature and the key
    pkhWitness = 1 + withSize 72 + withSize 33
    -- the number of items, the empty item, the signatures and the script
    multisigWitness m n = 1 + 1 + m * withSize 72 + withSize (multisig m n)

-- | The bytes an output of the kind takes: its amount, and its script with
-- its size
outputSize :: OutputKind -> Int
outputSize = \case
  OutputPKHash -> 8 + withSize 25
  OutputScriptHash -> 8 + withSize 23
  OutputScript32Hash -> 8 + withSize 35
  OutputWitnessPKHash -> 8 + withSize 22
  OutputWitnessScriptHash -> 8 + withSize 34
  OutputTaproot -> 8 + withSize 34
  OutputScript n -> 8 + withSize n
  where
    withSize n = varIntSize n + n

-- | The bytes of a push of that many bytes
push :: Int -> Int
push n
  | n <= 75 = 1 + n
  | n <= 0xff = 2 + n
  | n <= 0xffff = 3 + n
  | otherwise = 5 + n

-- | The bytes of a count as a t'Haskoin.Network.Common.VarInt'
varIntSize :: Int -> Int
varIntSize n
  | n < 0xfd = 1
  | n <= 0xffff = 3
  | n <= 0xffffffff = 5
  | otherwise = 9

{- Build a new Tx -}

-- | Build a transaction by providing a list of outpoints as inputs
-- and a list of recipient addresses and amounts as outputs. The
-- transaction has version 1, no lock time, and final sequence numbers, so
-- it does not signal replacement (BIP 125).
--
-- Fails for an address that is not one of the network, and for an amount
-- above the 'maxSatoshi' of the network, as @createrawtransaction@ of
-- Bitcoin Core refuses an amount out of range. Like that call, it does not
-- check what needs the whole transaction: amounts that add up to more
-- than 'maxSatoshi', and an outpoint listed twice. Nodes refuse a
-- transaction with either.
--
-- Nothing is added for change: what the outputs do not spend is the fee.
buildAddrTx :: Network -> [OutPoint] -> [(Text, Word64)] -> Either String Tx
buildAddrTx net ops rcps = do
  when (any ((> net.maxSatoshi) . snd) rcps) $
    Left $
      "buildAddrTx: An amount is above the maximum of " <> show net.maxSatoshi <> " satoshi"
  buildTx ops <$> mapM f rcps
  where
    f (aTxt, v) =
      maybeToEither ("buildAddrTx: Invalid address " <> cs aTxt) $ do
        a <- textToAddr net aTxt
        o <- addressToOutput a
        return (o, v)

-- | Build a transaction by providing a list of outpoints as inputs
-- and a list of 'ScriptOutput' and amounts as outputs. It has no network
-- to check against, so it builds what it is given, whatever the amounts.
-- 'buildAddrTx' refuses an amount above the maximum of its network.
buildTx :: [OutPoint] -> [(ScriptOutput, Word64)] -> Tx
buildTx ops rcpts =
  Tx 1 (toIn <$> ops) (toOut <$> rcpts) [] 0
  where
    toIn op = TxIn op B.empty maxBound
    toOut (o, v) = TxOut v $ encodeSerial o

-- | Sign a transaction by providing the 'SigInput' signing parameters and a
-- list of private keys. The signature is computed deterministically as defined
-- in RFC-6979.
--
-- A 'SigInput' whose script is 'PayWitnessPKHash' or 'PayWitnessScriptHash'
-- is a native SegWit input: the signature goes in the witness and the input
-- script stays empty. For a SegWit program nested in pay-to-script-hash, use
-- 'signNestedWitnessTx'.
--
-- A 'SigInput' whose script is a Taproot output is signed by its key path,
-- with a key whose x-only public key is the output key, or whose tweak
-- without a script tree is the output key, as a wallet of BIP 86 spends. The
-- BIP 341 digest commits to the output every input spends, so every input
-- of the transaction must have a 'SigInput' then.
--
-- An input is signed with the keys of the list that its coin asks for. An
-- input whose coin asks for none of them is left as it is, so that several
-- parties can sign in turn. The result is then 'Right' with that input
-- unsigned. Whether the transaction is complete and valid is for a node
-- to say (@testmempoolaccept@ of Bitcoin Core).
--
-- The signer refuses, with the reason, what would make a transaction that
-- nodes do not accept: a hash type that is not defined, a redeem or a
-- witness script that does not hash to its coin or is too long, a SegWit
-- or Taproot coin on a network without SegWit, and a SegWit version 0 coin
-- whose key is uncompressed. See 'makeSignature' and 'sigKeys'. It signs
-- any defined hash type that a 'SigInput' asks for, 'sigHashNone' and
-- 'sigHashSingle' included, so check a 'SigInput' that comes from someone
-- else.
--
-- Example: P2WPKH
--
-- > sigIn = SigInput (PayWitnessPKHash h) 100000 op sigHashAll Nothing
-- > signedTx = signTx btc unsignedTx [sigIn] [key]
--
-- Example: P2SH-P2WSH multisig
--
-- > sigIn = SigInput (PayWitnessScriptHash h) 100000 op sigHashAll (Just $ PayMulSig [p1,p2,p3] 2)
-- > signedTx = signNestedWitnessTx btc unsignedTx [sigIn] [k1,k3]
signTx ::
  Network ->
  -- | transaction to sign
  Tx ->
  -- | signing parameters
  [SigInput] ->
  -- | private keys to sign with
  [SecKey] ->
  -- | signed transaction
  Either String Tx
signTx net tx si = Sign.signTx net tx $ notNested <$> si
  where
    notNested s = (s, False)

-- | This function differs from 'signTx' by assuming all segwit inputs are
-- P2SH-nested.  Use the same signing parameters for segwit inputs as in 'signTx'.
signNestedWitnessTx ::
  Network ->
  -- | transaction to sign
  Tx ->
  -- | signing parameters
  [SigInput] ->
  -- | private keys to sign with
  [SecKey] ->
  -- | signed transaction
  Either String Tx
signNestedWitnessTx net tx si = Sign.signTx net tx $ nested <$> si
  where
    -- NOTE: the nesting flag is ignored for non-segwit inputs
    nested s = (s, True)

-- | Sign a single input in a transaction deterministically (RFC-6979). A
-- Taproot input is signed with 'signTaprootInput' instead, since its
-- digest needs the output every input spends.
signInput ::
  Network -> Tx -> Int -> SigInput -> PrivateKey -> Either String Tx
signInput net tx i si =
  Sign.signInput net tx i (si, False)

-- | Like 'signInput' but treat segwit inputs as nested
signNestedInput ::
  Network -> Tx -> Int -> SigInput -> PrivateKey -> Either String Tx
signNestedInput net tx i si =
  Sign.signInput net tx i (si, True)

-- | Order the 'SigInput' with respect to the transaction inputs. This allows
-- the user to provide the 'SigInput' in any order. Users can also provide only
-- a partial set of 'SigInput' entries.
findSigInput :: [SigInput] -> [TxIn] -> [(SigInput, Int)]
findSigInput = Sign.findInputIndex (.outpoint)

{- Merge multisig transactions -}

-- | Merge partially-signed multisig transactions.  This function does not
-- support segwit and P2SH-segwit inputs.  Use PSBTs to merge transactions with
-- segwit inputs. An input that no transaction has signed stays unsigned.
-- The witness is not merged: the transactions must have the same one, and
-- the result keeps it, so that a SegWit input signed before the multisig
-- signers took their copies stays signed.
--
-- __Cost.__ Each input is merged on its own input scripts, and the
-- transaction is put together once. On a network with a fork id, the
-- hashes that the digests of the inputs share are computed once
-- ('txSigHashes'), and the time grows with the size of the transaction.
-- On Bitcoin the digest of a legacy input hashes a copy of the whole
-- transaction, in Bitcoin Core too, so the time grows with the square of
-- the number of inputs. The coins are best given in the order of the
-- inputs: each input looks for its coin from the start of the list.
mergeTxs ::
  Network ->
  [Tx] ->
  [(ScriptOutput, Word64, OutPoint)] ->
  Either String Tx
mergeTxs net txs os = case txs of
  [] -> Left "Transaction list is empty"
  [tx] -> return tx
  tx : _
    | length (nub (map cleared txs)) /= 1 -> Left "Transactions do not match"
    | otherwise -> do
        -- No digest commits to an input script, so the hashes of the
        -- first transaction hold for all of them
        let merged = mergedInput (txSigHashes tx)
            -- A left fold, and not 'mapM', which keeps a stack frame for
            -- each input while it works on the next ones: a call into
            -- libsecp256k1 takes longer on a deep stack
            next done item = (: done) <$> merged item
        inputs <- foldM next [] (zip4 [0 ..] tx.inputs (coinsOf tx) scriptsByInput)
        return tx {inputs = reverse inputs}
  where
    -- The coin of each input, when the caller gave one for its outpoint
    coinsOf tx = matchTemplate os tx.inputs (\(_, _, o) txin -> o == txin.outpoint)
    -- The transaction without the input scripts that are merged
    cleared tx = tx {inputs = zipWith (maybe id (const (withScript B.empty))) (coinsOf tx) tx.inputs}
    -- For each input, its input script in each transaction. The
    -- transactions match, so they have the same number of inputs.
    scriptsByInput = transpose (map (map (.script) . (.inputs)) txs)
    -- An input without coin stays as it is, and an input with a coin that
    -- nobody signed gets an empty input script
    mergedInput _ (_, input, Nothing, _) = Right input
    mergedInput sigHashes (i, input, Just (so, val, _), signed) = do
      script <- mergeScripts net sigHashes so val i signed
      return (withScript (fromMaybe B.empty script) input)

-- | Merge input from partially-signed multisig transactions.  This function
-- does not support segwit and P2SH-segwit inputs. When no transaction has a
-- script for the input, the input is left as it is. Fails when one of the
-- transactions has no input at the index. The witness of the transaction
-- is kept.
--
-- This is the function for one input. 'mergeTxs' merges every input of a
-- transaction and does the work that the inputs share once.
mergeTxInput ::
  Network ->
  [Tx] ->
  Tx ->
  ((ScriptOutput, Word64), Int) ->
  Either String Tx
mergeTxInput net txs tx ((so, val), i) = do
  -- the input at the index in each transaction, or the refusal of the index
  let inputAt t = case drop i t.inputs of
        inp : _ | i >= 0 -> Right inp
        _ -> Left "mergeTxInput: input index out of range"
  _ <- inputAt tx
  scripts <- mapM (fmap (.script) . inputAt) txs
  merged <- mergeScripts net (txSigHashes tx) so val i scripts
  return $ case merged of
    Nothing -> tx
    Just script -> tx {inputs = updateIndex i tx.inputs (withScript script)}

-- | The input with another input script
withScript :: B.ByteString -> TxIn -> TxIn
withScript newScript (TxIn o _ s) = TxIn o newScript s

-- | The input script of a multisig input with the signatures of the input
-- scripts given, which are those of the input in each transaction to
-- merge. An empty input script is passed over, and there is no result
-- when all of them are empty. The hashes are those of the transaction
-- that the signatures sign: see t'TxSigHashes'.
mergeScripts ::
  Network ->
  TxSigHashes ->
  ScriptOutput ->
  Word64 ->
  Int ->
  [B.ByteString] ->
  Either String (Maybe B.ByteString)
mergeScripts net sigHashes so val i scripts = do
  sigRes <- mapM extractSigs $ filter (not . B.null) scripts
  case sigRes of
    [] -> return Nothing
    (_, rdm) : _ -> do
      unless (all ((== rdm) . snd) sigRes) $ Left "Redeem scripts do not match"
      -- The script is computed here, and not when the caller reads it:
      -- what was read from the scripts to merge is not kept until then
      merged <- marshal net <$> go (nub $ concatMap fst sigRes) so rdm
      return $! Just $! merged
  where
    go allSigs out rdmM =
      case out of
        PayMulSig msPubs r ->
          let sigs =
                take r $
                  catMaybes $
                    matchTemplate allSigs msPubs $
                      f out
           in return $ RegularInput $ SpendMulSig sigs
        PayScriptHash _ ->
          case rdmM of
            Just rdm -> do
              si <- go allSigs rdm Nothing
              return $ ScriptHashInput si.get rdm
            _ -> Left "Invalid output script type"
        _ -> Left "Invalid output script type"
    extractSigs si =
      case unmarshal net si of
        Right (RegularInput (SpendMulSig sigs)) ->
          Right (sigs, Nothing)
        Right (ScriptHashInput (SpendMulSig sigs) rdm) ->
          Right (sigs, Just rdm)
        _ -> Left "Invalid script input type"
    f out (TxSignature x sh) p =
      either (const False) (\h -> verifyHashSig h x p.point) $
        encodeOutput out >>= \s -> txSigHashWith net sigHashes s val i sh
    f _ TxSignatureEmpty _ = False

-- | Count the signatures of a multisig input that verify against the keys
-- of its script, taken in the order of the keys. An empty item counts for
-- nothing and passes over one key.
--
-- The count is not a verdict. An input is valid when it has exactly the
-- signatures its script requires and all of them count, which only the
-- script interpreter of a node can say. An input with an item more, or with an empty
-- item, can count enough signatures and still fail @OP_CHECKMULTISIG@.
countMulSig ::
  Network ->
  Tx ->
  Script ->
  Word64 ->
  Int ->
  [PubKey] ->
  [TxSignature] ->
  Int
countMulSig net tx out val i =
  countMulSig' h
  where
    h = txSigHash net tx out val i

countMulSig' :: (SigHash -> Either String Hash256) -> [PubKey] -> [TxSignature] -> Int
countMulSig' _ [] _ = 0
countMulSig' _ _ [] = 0
countMulSig' h (_ : pubs) (TxSignatureEmpty : sigs) =
  countMulSig' h pubs sigs
countMulSig' h (pub : pubs) sigs@(TxSignature sig sh : sigs')
  | either (const False) (\m -> verifyHashSig m sig pub) (h sh) =
      1 + countMulSig' h pubs sigs'
  | otherwise = countMulSig' h pubs sigs
