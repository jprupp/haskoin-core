{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}

-- |
-- Module      : Haskoin.Util.Arbitrary.Transaction
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- QuickCheck generators of transactions, their inputs and outputs, signing
-- data, partially signed transactions (PSBT) and amounts.
module Haskoin.Util.Arbitrary.Transaction where

import Control.Monad
import Data.ByteString qualified as BS
import Data.Either (fromRight)
import Data.List (dropWhileEnd, findIndex, nub, nubBy, permutations)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Proxy (Proxy (..))
import Data.Word (Word32)
import Haskoin.Address
import Haskoin.Crypto.Hash (addressHash)
import Haskoin.Crypto.Keys.Common
import Haskoin.Crypto.Keys.Extended (XPubKey (..), listToPath)
import Haskoin.Network.Constants (KnownNetwork (..), networkOf)
import Haskoin.Network.Data
import Haskoin.Script
import Haskoin.Transaction
import Haskoin.Util
import Haskoin.Util.Arbitrary.Crypto
import Haskoin.Util.Arbitrary.Keys
import Haskoin.Util.Arbitrary.Script
import Haskoin.Util.Arbitrary.Util
import Test.QuickCheck

-- | A coin for testing: its value, and the kind of input it is spent with.
data TestCoin = TestCoin
  { getTestCoin :: Satoshi,
    getTestCoinKind :: InputKind
  }
  deriving (Eq, Show)

instance Coin TestCoin where
  coinValue = (.getTestCoin)
  coinInputKind = (.getTestCoinKind)

-- | Arbitrary transaction hash (for non-existent transaction).
arbitraryTxHash :: Gen TxHash
arbitraryTxHash = TxHash <$> arbitraryHash256

-- | Arbitrary witness transaction hash (for non-existent transaction).
arbitraryWTxHash :: Gen WTxHash
arbitraryWTxHash = WTxHash <$> arbitraryHash256

-- | Arbitrary lock time: any four bytes, so a height, a time or none
arbitraryLockTime :: Gen LockTime
arbitraryLockTime = LockTime <$> arbitrary

-- | Arbitrary sequence: any four bytes
arbitrarySequence :: Gen Sequence
arbitrarySequence = Sequence <$> arbitrary

-- | Arbitrary amount of t'Satoshi' (between 1 and 21e14), spent
-- with an arbitrary kind of input. A third of the amounts are below 10,000
-- satoshi, near the fees and the dust thresholds, a third below one coin,
-- and a third anywhere up to the 21 million coins.
arbitrarySatoshi :: forall n proxy. (KnownNetwork n) => proxy n -> Gen TestCoin
arbitrarySatoshi p = TestCoin <$> amount <*> arbitraryInputKind
  where
    amount = Satoshi <$> oneof [choose (1, 10000), choose (1, 100000000), choose (1, (networkOf p).maxSatoshi.get)]

-- | Arbitrary kind of input that can exist. A SegWit multisig has
-- parameters from 'arbitraryMSParam', up to 20 keys. A pay-to-script-hash
-- multisig has them from 'arbitraryP2SHMSParamC', up to the 15 compressed
-- keys that fit a redeem script.
arbitraryInputKind :: Gen InputKind
arbitraryInputKind = do
  (m, n) <- arbitraryMSParam
  (mP2SH, nP2SH) <- arbitraryP2SHMSParamC
  elements
    [ InputPK,
      InputPKHash,
      InputUncompressedPKHash,
      InputMulSig mP2SH nP2SH,
      InputWitnessPKHash,
      InputWitnessMulSig m n,
      InputNestedWitnessPKHash,
      InputNestedWitnessMulSig m n,
      InputTaproot
    ]

-- | Arbitrary kind of output. An 'OutputScript' is up to 10000 bytes, the
-- most a script may have.
arbitraryOutputKind :: Gen OutputKind
arbitraryOutputKind =
  oneof
    [ elements
        [ OutputPKHash,
          OutputScriptHash,
          OutputScript32Hash,
          OutputWitnessPKHash,
          OutputWitnessScriptHash,
          OutputTaproot
        ],
      OutputScript <$> choose (0, 10000)
    ]

-- | Arbitrary t'OutPoint'.
arbitraryOutPoint :: Gen OutPoint
arbitraryOutPoint = OutPoint <$> arbitraryTxHash <*> arbitrary

-- | Arbitrary t'TxOut'.
arbitraryTxOut :: forall n proxy. (KnownNetwork n) => proxy n -> Gen TxOut
arbitraryTxOut p =
  TxOut
    <$> (getTestCoin <$> arbitrarySatoshi p)
    <*> (encodeSerial <$> arbitraryScriptOutput p)

-- | Arbitrary t'TxIn'.
arbitraryTxIn :: forall n proxy. (KnownNetwork n) => proxy n -> Gen TxIn
arbitraryTxIn p =
  TxIn
    <$> arbitraryOutPoint
    <*> (marshal (networkOf p) <$> arbitraryScriptInput p)
    <*> arbitrarySequence

-- | Arbitrary transaction that the network reads: with or without a
-- witness on a network with SegWit, without one on another, whose readers
-- refuse a witness ('arbitraryWitnessTx' makes one there).
arbitraryTx :: forall n. (KnownNetwork n) => Gen (Tx n)
arbitraryTx
  | (network :: Network n).segWit = oneof [arbitraryLegacyTx @n, arbitraryWitnessTx @n]
  | otherwise = arbitraryLegacyTx @n

-- | Arbitrary regular transaction.
arbitraryLegacyTx :: forall n. (KnownNetwork n) => Gen (Tx n)
arbitraryLegacyTx = arbitraryWLTx False

-- | Arbitrary witness transaction (witness data is fake), on any network,
-- though one without SegWit does not read it back. At least one
-- input has a witness item, since a transaction whose stacks are all
-- empty has no witness.
arbitraryWitnessTx :: forall n. (KnownNetwork n) => Gen (Tx n)
arbitraryWitnessTx = arbitraryWLTx True

-- | Arbitrary witness or legacy transaction. One time in ten its witness
-- list is written another way, see 'arbitraryWitnessSpelling': a property
-- that holds for a transaction must hold for every list that stands for it.
arbitraryWLTx :: forall n. (KnownNetwork n) => Bool -> Gen (Tx n)
arbitraryWLTx wit = do
  ni <- choose (1, 5)
  no <- choose (1, 5)
  inps <- vectorOf ni (arbitraryTxIn (Proxy @n))
  outs <- vectorOf no (arbitraryTxOut (Proxy @n))
  let uniqueInps = nubBy (\a b -> a.outpoint == b.outpoint) inps
  w <-
    if wit
      then (:) <$> listOf1 arbitraryBS <*> vectorOf (length uniqueInps - 1) laterStack
      else return []
  tx <- Tx <$> arbitrary <*> pure uniqueInps <*> pure outs <*> pure w <*> arbitraryLockTime
  frequency [(9, return tx), (1, arbitraryWitnessSpelling tx)]
  where
    -- An input after the first has no witness one time in four
    laterStack = frequency [(1, return []), (3, listOf arbitraryBS)]

-- | The transaction with its witness list written another way. With a
-- witness: stacks added beyond the inputs, or the empty stacks at the end
-- left out. Without one: a list of empty stacks, of any length. The result
-- is the same transaction: it is written as the same bytes, and it is equal
-- to the one given.
arbitraryWitnessSpelling :: Tx n -> Gen (Tx n)
arbitraryWitnessSpelling tx
  | hasWitness tx = oneof [beyond, return (spelled (dropWhileEnd null stacks))]
  | otherwise = spelled . (`replicate` []) <$> choose (1, count + 2)
  where
    count = length tx.inputs
    -- One stack for each input
    stacks = take count (tx.witness <> repeat [])
    beyond = spelled . (stacks <>) <$> listOf1 (listOf arbitraryBS)
    spelled w = Tx tx.version tx.inputs tx.outputs w tx.locktime

-- | Arbitrary transaction with no inputs, and up to five outputs: what a
-- program hands to a funder. No other generator makes one, since
-- 'decodeTx' and the binary instances of t'Tx' do not read it back, by the
-- rule of BIP 144: 'decodeLegacyTx' and 'parseLegacyTx' do.
arbitraryNoInputTx :: forall n. (KnownNetwork n) => Gen (Tx n)
arbitraryNoInputTx = do
  no <- choose (0, 5)
  outs <- vectorOf no (arbitraryTxOut (Proxy @n))
  Tx <$> arbitrary <*> pure [] <*> pure outs <*> pure [] <*> arbitraryLockTime

-- | Arbitrary transaction containing only inputs of type 'SpendPKHash',
-- 'ScriptHashInput' (multisig) and outputs of type 'PayPKHash' and
-- 'PayScriptHash'. Only compressed public keys are used, and no signature
-- is empty.
arbitraryAddrOnlyTxFull :: forall n. (KnownNetwork n) => Gen (Tx n)
arbitraryAddrOnlyTxFull = do
  ni <- choose (1, 5)
  no <- choose (1, 5)
  inps <- vectorOf ni (arbitraryAddrOnlyTxInFull (Proxy @n))
  outs <- vectorOf no (arbitraryAddrOnlyTxOut (Proxy @n))
  Tx <$> arbitrary <*> pure inps <*> pure outs <*> pure [] <*> arbitraryLockTime

-- | Arbitrary t'TxIn' that can only be of type 'SpendPKHash' or
-- 'ScriptHashInput' (multisig). Only compressed public keys are used, and
-- no signature is empty.
arbitraryAddrOnlyTxInFull :: forall n proxy. (KnownNetwork n) => proxy n -> Gen TxIn
arbitraryAddrOnlyTxInFull p = do
  inp <-
    oneof [arbitraryPKHashInputFullC p, arbitraryMulSigSHInputFullC p]
  TxIn <$> arbitraryOutPoint <*> pure (marshal (networkOf p) inp) <*> arbitrarySequence

-- | Arbitrary t'TxOut' that can only be of type 'PayPKHash' or 'PayScriptHash'.
arbitraryAddrOnlyTxOut :: forall n proxy. (KnownNetwork n) => proxy n -> Gen TxOut
arbitraryAddrOnlyTxOut p = do
  v <- getTestCoin <$> arbitrarySatoshi p
  out <- oneof [arbitraryPKHashOutput, arbitrarySHOutput]
  return $ TxOut v $ encodeSerial out

-- | Arbitrary t'SigInput' with the corresponding private keys used
-- to generate the 'ScriptOutput' or 'RedeemScript'. On a network with
-- SegWit, it may be a SegWit version 0 output, or a Taproot output spent
-- by its key path. The signer refuses those on a network without SegWit.
arbitrarySigInput :: forall n proxy. (KnownNetwork n) => proxy n -> Gen (SigInput, [PrivateKey])
arbitrarySigInput p =
  oneof $
    legacySigInputs p
      <> concat [witnessSigInputs p <> [wrapKey <$> arbitraryTaprootSigInput p] | (networkOf p).segWit]

-- | Arbitrary t'SigInput' of a coin that is not a witness program: locked to
-- a key, to a key hash, to a multisig script, or to the hash of one of
-- those scripts.
arbitraryLegacySigInput :: forall n proxy. (KnownNetwork n) => proxy n -> Gen (SigInput, [PrivateKey])
arbitraryLegacySigInput = oneof . legacySigInputs

-- | Arbitrary t'SigInput' of a SegWit version 0 coin: a witness key hash or
-- a witness script hash. Only a network with SegWit has such coins.
arbitraryWitnessSigInput :: forall n proxy. (KnownNetwork n) => proxy n -> Gen (SigInput, [PrivateKey])
arbitraryWitnessSigInput = oneof . witnessSigInputs

-- | The generators that 'arbitraryLegacySigInput' draws from, one for each
-- kind of coin that is not a witness program, for a test that wants to pick
-- the kinds or to give each the same weight.
legacySigInputs :: forall n proxy. (KnownNetwork n) => proxy n -> [Gen (SigInput, [PrivateKey])]
legacySigInputs p =
  [ wrapKey <$> arbitraryPKSigInput p,
    wrapKey <$> arbitraryPKHashSigInput p,
    arbitraryMSSigInput p,
    arbitrarySHSigInput p
  ]

-- | The generators that 'arbitraryWitnessSigInput' draws from: a SegWit
-- version 0 key hash and script hash.
witnessSigInputs :: forall n proxy. (KnownNetwork n) => proxy n -> [Gen (SigInput, [PrivateKey])]
witnessSigInputs p =
  [ wrapKey <$> arbitraryWPKHSigInput p,
    arbitraryWSHSigInput p
  ]

-- | Arbitrary t'SigInput' of a coin of Bitcoin Cash that holds tokens: a
-- coin of 'arbitraryLegacySigInput' with tokens of 'arbitraryTokenData',
-- with the keys that sign it. Tokens exist only on a network with a fork
-- id, and the generator fails on another.
arbitraryTokenSigInput :: forall n proxy. (KnownNetwork n) => proxy n -> Gen (SigInput, [PrivateKey])
arbitraryTokenSigInput p
  | Nothing <- (networkOf p).sigHashForkId = error "arbitraryTokenSigInput: this network has no tokens"
  | otherwise = do
      (s, ks) <- arbitraryLegacySigInput p
      t <- arbitraryTokenData
      return (s {tokens = Just t}, ks)

-- | Arbitrary t'SigInput' of a Taproot output without a script tree, spent
-- by its key path with the key of the internal key, as a wallet of BIP 86
-- spends. The sighash is one a Taproot signature may use, other than
-- SIGHASH_SINGLE, which needs an output at the index of the input.
arbitraryTaprootSigInput :: forall n proxy. (KnownNetwork n) => proxy n -> Gen (SigInput, PrivateKey)
arbitraryTaprootSigInput p = do
  (k, pub) <- arbitraryKeyPair
  val <- getTestCoin <$> arbitrarySatoshi p
  op <- arbitraryOutPoint
  sh <- elements [sigHashDefault, sigHashAll, sigHashNone, setAnyoneCanPay sigHashAll, setAnyoneCanPay sigHashNone]
  -- An output without a script tree: no tree is refused
  let out = either error id (taprootScriptOutput (TaprootOutput pub.point Nothing))
  return (SigInput out val Nothing op sh Nothing, k)

-- | Arbitrary t'SigInput' with a 'ScriptOutput' of type 'PayPK'.
arbitraryPKSigInput :: forall n proxy. (KnownNetwork n) => proxy n -> Gen (SigInput, PrivateKey)
arbitraryPKSigInput p = arbitraryAnyInput p False

-- | Arbitrary t'SigInput' with a 'ScriptOutput' of type 'PayPKHash'.
arbitraryPKHashSigInput :: forall n proxy. (KnownNetwork n) => proxy n -> Gen (SigInput, PrivateKey)
arbitraryPKHashSigInput p = arbitraryAnyInput p True

-- | Arbitrary t'SigInput' of a key in either form.
arbitraryAnyInput :: forall n proxy. (KnownNetwork n) => proxy n -> Bool -> Gen (SigInput, PrivateKey)
arbitraryAnyInput p = arbitraryAnyInputOf arbitraryKeyPair (networkOf p)

-- | Arbitrary t'SigInput' with a 'ScriptOutput' of type 'PayPKHash', when
-- the flag is set, or 'PayPK', of a key from the generator given.
arbitraryAnyInputOf ::
  forall n proxy. (KnownNetwork n) => Gen (PrivateKey, PublicKey) -> proxy n -> Bool -> Gen (SigInput, PrivateKey)
arbitraryAnyInputOf keyPair p pkh = do
  (k, pub) <- keyPair
  let out
        | pkh = PayPKHash (addressHash (encodeSerial pub))
        | otherwise = PayPK pub
  (val, op, sh) <- arbitraryInputStuff p
  return (SigInput out val Nothing op sh Nothing, k)

-- | Arbitrary value, out point and sighash for an input.
arbitraryInputStuff :: forall n proxy. (KnownNetwork n) => proxy n -> Gen (Satoshi, OutPoint, SigHash)
arbitraryInputStuff p = do
  val <- getTestCoin <$> arbitrarySatoshi p
  op <- arbitraryOutPoint
  sh <- arbitraryValidSigHash p
  return (val, op, sh)

-- | Arbitrary t'SigInput' with a 'ScriptOutput' of type 'PayMulSig'.
arbitraryMSSigInput :: forall n proxy. (KnownNetwork n) => proxy n -> Gen (SigInput, [PrivateKey])
arbitraryMSSigInput = arbitraryMSSigInputOf arbitraryMSParam

-- | Arbitrary t'SigInput' with a 'ScriptOutput' of type 'PayMulSig', whose m
-- of n parameters come from the given generator.
arbitraryMSSigInputOf ::
  forall n proxy. (KnownNetwork n) => Gen (Int, Int) -> proxy n -> Gen (SigInput, [PrivateKey])
arbitraryMSSigInputOf params p = arbitraryMSSigInputWith arbitraryKeyPair params (networkOf p)

-- | Arbitrary t'SigInput' with a 'ScriptOutput' of type 'PayMulSig', whose
-- keys and m of n parameters come from the given generators.
arbitraryMSSigInputWith ::
  forall n proxy.
  (KnownNetwork n) =>
  Gen (PrivateKey, PublicKey) ->
  Gen (Int, Int) ->
  proxy n ->
  Gen (SigInput, [PrivateKey])
arbitraryMSSigInputWith keyPair params p = do
  (m, n) <- params
  ks <- vectorOf n keyPair
  let out = PayMulSig (map snd ks) m
  (val, op, sh) <- arbitraryInputStuff p
  perm <- choose (0, n - 1)
  let ksPerm = map fst . take m $ permutationAt "arbitraryMSSigInputWith" perm ks
  return (SigInput out val Nothing op sh Nothing, ksPerm)

-- | Arbitrary t'SigInput' with 'ScriptOutput' of type 'PayScriptHash' and a
-- 'RedeemScript'. A multisig redeem script has at most 7 keys, so that it
-- fits the 520 bytes of a pay-to-script-hash redeem script with keys of any
-- form.
arbitrarySHSigInput :: forall n proxy. (KnownNetwork n) => proxy n -> Gen (SigInput, [PrivateKey])
arbitrarySHSigInput p = do
  (SigInput rdm val _ op sh _, ks) <-
    oneof
      [ wrapKey <$> arbitraryPKSigInput p,
        wrapKey <$> arbitraryPKHashSigInput p,
        arbitraryMSSigInputOf arbitraryP2SHMSParam (networkOf p)
      ]
  let out = case either (const Nothing) addressHash160 (payToScriptAddress rdm) of
        Just h -> PayScriptHash h
        Nothing -> error "Could not get Hash160 from address"
  return (SigInput out val Nothing op sh $ Just rdm, ks)

-- | Arbitrary t'SigInput' with a 'ScriptOutput' of type 'PayWitnessPKHash'.
-- The key is compressed, as nodes require of a SegWit version 0 input.
arbitraryWPKHSigInput :: forall n proxy. (KnownNetwork n) => proxy n -> Gen (SigInput, PrivateKey)
arbitraryWPKHSigInput p = do
  (k, pub) <- arbitraryKeyPairC
  (val, op, sh) <- arbitraryInputStuff p
  let out = PayWitnessPKHash (addressHash (encodeSerial pub))
  return (SigInput out val Nothing op sh Nothing, k)

-- | Arbitrary t'SigInput' with a 'ScriptOutput' of type
-- 'PayWitnessScriptHash' and its witness script. The keys of the witness
-- script are compressed, as nodes require of a SegWit version 0 input.
arbitraryWSHSigInput :: forall n proxy. (KnownNetwork n) => proxy n -> Gen (SigInput, [PrivateKey])
arbitraryWSHSigInput p = do
  (SigInput rdm val _ op sh _, ks) <-
    oneof
      [ wrapKey <$> arbitraryAnyInputOf arbitraryKeyPairC (networkOf p) False,
        wrapKey <$> arbitraryAnyInputOf arbitraryKeyPairC (networkOf p) True,
        arbitraryMSSigInputWith arbitraryKeyPairC arbitraryMSParam (networkOf p)
      ]
  let out = case either (const Nothing) Just (p2wshScriptHash =<< encodeOutput rdm) of
        Just h -> PayWitnessScriptHash h
        Nothing -> error "Could not get Hash256 from address"
  return (SigInput out val Nothing op sh $ Just rdm, ks)

-- | Arbitrary t'Tx' (empty t'TxIn'), the t'SigInput' of each input, and private
-- keys that can be passed to 'signTx' to fully sign the t'Tx'. The outputs
-- spend no more than the inputs hold.
arbitrarySigningData :: forall n. (KnownNetwork n) => Gen (Tx n, [SigInput], [PrivateKey])
arbitrarySigningData = do
  ni <- choose (1, 5)
  arbitrarySigningDataOf @n =<< vectorOf ni (arbitrarySigInput (Proxy @n))

-- | 'arbitrarySigningData' for these coins and their keys, to choose what
-- the transaction spends. Of two coins with the same outpoint, the first is
-- kept. The inputs of the transaction are in an arbitrary order.
arbitrarySigningDataOf ::
  forall n.
  (KnownNetwork n) =>
  [(SigInput, [PrivateKey])] ->
  Gen (Tx n, [SigInput], [PrivateKey])
arbitrarySigningDataOf sigis = do
  v <- arbitrary
  let uSigis = nubBy (\(a, _) (b, _) -> a.outpoint == b.outpoint) sigis
  -- The signer refuses SIGHASH_SINGLE on an input without an output at
  -- its index, so every input gets an output when one asks for it
  no <- choose (if any (isSigHashSingle . (.sighash) . fst) uSigis then length uSigis else 1, 5)
  inps <- forM uSigis $ \(s, _) -> TxIn s.outpoint BS.empty <$> arbitrarySequence
  outs <- arbitraryOutputsWithin (Proxy @n) (mconcat (map ((.value) . fst) uSigis)) no
  l <- arbitraryLockTime
  perm <- choose (0, length inps - 1)
  let tx = Tx v (permutationAt "arbitrarySigningDataOf" perm inps) outs [] l
      keys = concatMap snd uSigis
  return (tx, map fst uSigis, keys)

-- | Arbitrary outputs whose values add up to at most the amount given
arbitraryOutputsWithin :: forall n proxy. (KnownNetwork n) => proxy n -> Satoshi -> Int -> Gen [TxOut]
arbitraryOutputsWithin p budget count =
  vectorOf count $
    TxOut
      <$> (Satoshi <$> choose (0, budget.get `div` fromIntegral count))
      <*> (encodeSerial <$> arbitraryScriptOutput p)

-- | Arbitrary transaction with empty inputs.
arbitraryEmptyTx :: forall n. (KnownNetwork n) => Gen (Tx n)
arbitraryEmptyTx = do
  v <- arbitrary
  no <- choose (1, 5)
  ni <- choose (1, 5)
  outs <- vectorOf no (arbitraryTxOut (Proxy @n))
  ops <- vectorOf ni arbitraryOutPoint
  t <- arbitraryLockTime
  s <- arbitrarySequence
  return $ Tx v (map (\op -> TxIn op BS.empty s) (nub ops)) outs [] t

-- | Arbitrary partially-signed transactions. The outputs spend no more
-- than the coins hold.
arbitraryPartialTxs ::
  forall n.
  (KnownNetwork n) =>
  Gen ([Tx n], [(ScriptOutput, Satoshi, OutPoint, Int, Int)])
arbitraryPartialTxs = do
  empty <- arbitraryEmptyTx @n
  coins <- forM (map (.outpoint) empty.inputs) $ \op -> (,) op <$> arbitraryData
  let held = mconcat [val | (_, (_, val, _, _, _, _)) <- coins]
  outs <- arbitraryOutputsWithin (Proxy @n) held (length empty.outputs)
  let tx = Tx empty.version empty.inputs outs [] empty.locktime
  res <-
    forM coins $ \(op, (so, val, rdmM, prvs, m, n)) -> do
      txs <- mapM (singleSig so val rdmM tx op . (.key)) prvs
      return (txs, (so, val, op, m, n))
  return (concatMap fst res, map snd res)
  where
    singleSig so val rdmM tx op prv = do
      -- The signer refuses SIGHASH_SINGLE on an input without an output
      -- at its index
      let index =
            fromMaybe (error "arbitraryPartialTxs: input not found") (findIndex ((== op) . (.outpoint)) tx.inputs)
          refused sh = index >= length tx.outputs && isSigHashSingle sh
      sh <- arbitraryValidSigHash (Proxy @n) `suchThat` (not . refused)
      let sigi = SigInput so val Nothing op sh rdmM
      return . fromRight (error "Could not decode transaction") $
        signTx tx [sigi] [prv]
    arbitraryData = do
      -- At most 7 keys, so that the script also fits a pay-to-script-hash
      -- redeem script
      (m, n) <- arbitraryP2SHMSParam
      val <- getTestCoin <$> arbitrarySatoshi (Proxy @n)
      nPrv <- choose (m, n)
      keys <- vectorOf n arbitraryKeyPair
      perm <- choose (0, length keys - 1)
      let pubKeys = map snd keys
          prvKeys = take nPrv $ permutationAt "arbitraryPartialTxs" perm (map fst keys)
      let so = PayMulSig pubKeys m
      let h =
            fromMaybe
              (error "Could not get Hash160 from address")
              (either (const Nothing) addressHash160 (payToScriptAddress so))
      elements
        [ (so, val, Nothing, prvKeys, m, n),
          ( PayScriptHash h,
            val,
            Just so,
            prvKeys,
            m,
            n
          )
        ]

-- | A coin to sign with its one key, as a coin with a list of keys, the form
-- that the generators of coins with several keys give.
wrapKey :: (SigInput, PrivateKey) -> (SigInput, [PrivateKey])
wrapKey (s, k) = (s, [k])

-- | Arbitrary PSBT of a transaction of the network, of version 0 or 2,
-- with fields of every kind: previous transactions, witness outputs,
-- partial signatures, sighash types, scripts, final scripts, derivation
-- records, extended public keys, the Taproot fields, proprietary fields,
-- and keys the spec does not define. An input that carries a previous
-- transaction spends an output of it, as 'decodePsbt' requires. One PSBT
-- in ten has no input. One of version 2 may have its flags, and lock
-- times its inputs require.
arbitraryPsbt :: forall n. (KnownNetwork n) => Gen (Psbt n)
arbitraryPsbt = do
  drawn <- arbitraryTx @n
  inputs0 <- frequency [(9, return drawn.inputs), (1, return [])]
  parents <- mapM (const (oneof [return Nothing, Just <$> spendable])) inputs0
  let spend input = maybe input (\(parent, index) -> TxIn (OutPoint (txHash parent) index) input.script input.sequence)
      base = psbtOf (Tx drawn.version (zipWith spend inputs0 parents) drawn.outputs [] drawn.locktime)
  globals <- globalFields
  inputs <- mapM inputFields parents
  outputs <- mapM (const outputFields) base.outputs
  let version0 = Psbt Version0 base.unsignedTx globals inputs outputs
  oneof [return version0, version2 version0]
  where
    -- A transaction with at least one output, and the index of one of them
    spendable = do
      parent <- arbitraryTx @n
      extra <- arbitraryTxOut (Proxy @n)
      let outputs = if null parent.outputs then [extra] else parent.outputs
      index <- choose (0, length outputs - 1)
      return (Tx parent.version parent.inputs outputs parent.witness parent.locktime, fromIntegral index)
    -- The same PSBT in version 2, with flags at times, and lock times the
    -- inputs require: all heights, all times, or both in every input, so
    -- that one fits them all. The PSBT is rebuilt from its maps for the
    -- lock time they determine.
    version2 version0 = do
      let converted = withVersion Version2 version0
      -- The bits the spec does not define are those from the fourth on: a multiple of 8
      flagsM <- oneof [return Nothing, Just <$> (Modifiable <$> arbitrary <*> arbitrary <*> arbitrary <*> ((8 *) <$> choose (0, 31)))]
      kind <- choose (0 :: Int, 2)
      inputs <- forM converted.inputs $ \m -> do
        asks <- arbitrary
        height <- choose (1, 499999999)
        time <- choose (500000000, maxBound)
        return $
          if not asks
            then m
            else case kind of
              0 -> insertRequiredHeightLockTime height m
              1 -> insertRequiredTimeLockTime time m
              _ -> insertRequiredHeightLockTime height (insertRequiredTimeLockTime time m)
      let globals = maybe id insertTxModifiable flagsM converted.globals
      either (error . ("arbitraryPsbt: " <>)) return (psbtOfMaps globals inputs converted.outputs)
    -- Types from 0x20 to 0x7f are none the spec defines for any map. A
    -- type from 253 on is written over three bytes: 0xfd, then the type
    -- over two bytes, little-endian, which are the start of the key data.
    unknownFields = Map.fromList <$> resize 3 (listOf (oneof [unknownField, wideTypeField, proprietaryField]))
    unknownField = (,) <$> (Key <$> choose (0x20, 0x7f) <*> arbitraryBS) <*> arbitraryBS
    wideTypeField = do
      wide <- choose (0xfd, 0xffff :: Int)
      rest <- arbitraryBS
      (,) (Key 0xfd (BS.pack [fromIntegral (wide `mod` 256), fromIntegral (wide `div` 256)] <> rest)) <$> arbitraryBS
    proprietaryField = (,) <$> (proprietaryKey <$> (Proprietary <$> arbitraryBS <*> arbitrary <*> arbitraryBS)) <*> arbitraryBS
    globalFields = do
      m <- unknownFields
      xpubs <- resize 2 (listOf xpubRecord)
      return (foldr ($) m xpubs)
    -- The path of an extended key has one index per level of its depth
    xpubRecord = do
      xpub <- arbitraryXPubKey
      path <- listToPath <$> vectorOf (fromIntegral xpub.depth) arbitrary
      (\fingerprint -> insertXpubRecord (network :: Network n) xpub (Derivation fingerprint path))
        <$> arbitraryFingerprint
    inputFields parentM = do
      m <- unknownFields
      fields <-
        sequence
          [ return (maybe id (insertNonWitnessUtxo . fst) parentM),
            maybeField (insertWitnessUtxo <$> arbitraryTxOut (Proxy @n)),
            maybeField (insertSigHashType . fromIntegral <$> (arbitrary :: Gen Word32)),
            maybeField (insertInputRedeemScript <$> arbitraryScript),
            maybeField (insertInputWitnessScript <$> arbitraryScript),
            maybeField (insertFinalScriptSig <$> arbitraryBS),
            maybeField (insertFinalScriptWitness <$> resize 3 (listOf arbitraryBS)),
            derivations insertInputDerivation,
            partialSigs,
            maybeField (insertInputTapInternalKey <$> point),
            maybeField (insertInputTapMerkleRoot <$> digest),
            maybeField (insertTapKeySig <$> arbitraryTapSig),
            maybeField (insertTapScriptSig <$> point <*> digest <*> arbitraryTapSig),
            maybeField (insertTapLeafScript <$> leafScript),
            maybeField (insertInputTapDerivation <$> point <*> tapDerivation)
          ]
      return (foldr ($) m fields)
    outputFields = do
      m <- unknownFields
      fields <-
        sequence
          [ maybeField (insertOutputRedeemScript <$> arbitraryScript),
            maybeField (insertOutputWitnessScript <$> arbitraryScript),
            derivations insertOutputDerivation,
            maybeField (insertOutputTapInternalKey <$> point),
            maybeField (insertOutputTapTree <$> scriptTree),
            maybeField (insertOutputTapDerivation <$> point <*> tapDerivation)
          ]
      return (foldr ($) m fields)
    maybeField gen = oneof [return id, gen]
    derivations insert = do
      records <- resize 2 (listOf ((,) <$> (snd <$> arbitraryKeyPair) <*> (Derivation <$> arbitraryFingerprint <*> arbitraryDerivPath)))
      return $ foldr (\(key, derivation) inserted -> insert key derivation . inserted) id records
    -- Signatures of a sighash type the network defines, under keys that
    -- need not be theirs: a PSBT is read without verifying them
    partialSigs = do
      let encoded (_, _, signature) = encodeTxSig (network :: Network n) signature
          signed = encoded <$> arbitraryTxSignature (Proxy @n)
      signatures <- resize 2 (listOf ((,) <$> (snd <$> arbitraryKeyPair) <*> signed))
      return $ foldr (\(key, signature) inserted -> insertPartialSignature key signature . inserted) id signatures
    point = (.point) . snd <$> arbitraryKeyPair
    digest = leafHash 0xc0 <$> arbitraryScript
    -- 64 bytes, alone or with one of the six sighash bytes of BIP 341
    arbitraryTapSig = do
      bytes <- arbitraryBSn 64
      sighash <- elements [[], [0x01], [0x02], [0x03], [0x81], [0x82], [0x83]]
      return (fromRight (error "arbitraryPsbt: Taproot signature") (decodeTaprootSig (bytes <> BS.pack sighash)))
    leafScript = do
      internal <- point
      nodes <- resize 3 (listOf digest)
      (\script -> TapLeafScript (encodeControlBlock 0xc0 internal nodes) script 0xc0) <$> arbitraryScript
    tapDerivation = TapDerivation <$> resize 2 (listOf digest) <*> (Derivation <$> arbitraryFingerprint <*> arbitraryDerivPath)
    -- The leaves of a whole tree: one leaf alone, or two under the root
    scriptTree =
      oneof
        [ (\script -> [TapLeaf 0 0xc0 script]) <$> arbitraryScript,
          (\a b -> [TapLeaf 1 0xc0 a, TapLeaf 1 0xc0 b]) <$> arbitraryScript <*> arbitraryScript
        ]

-- | The permutation of a list at a position of 'permutations', for a
-- position drawn below the length of the list, which is at most the number
-- of its permutations. A position past them is a bug of the generator that
-- names itself, and raises an error rather than give an empty list.
permutationAt :: String -> Int -> [a] -> [a]
permutationAt caller perm xs = case drop perm (permutations xs) of
  p : _ -> p
  [] -> error (caller <> ": no permutation at position " <> show perm)
