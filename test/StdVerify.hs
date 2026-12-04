{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | A test oracle for the signer: does each input of a transaction spend
-- its coin with a standard input whose signatures verify?
--
-- This is no validation, and it is not part of the library. It is the
-- verifier that the library exported as @verifyStdTx@ until the library
-- left the validation of transactions to a node: the tests of the signer
-- ('signTx', 'signInput', the Taproot spends and the PSBT finalizer) keep
-- it to check that what the library signs carries the signatures that it
-- should, for the kinds of input that the signer makes. A transaction that
-- passes may still be one that no node takes. Whether a transaction is
-- valid is for a node to say: the tests that need that answer ask Bitcoin
-- Core (see "BitcoinCore").
module StdVerify
  ( verifyStdTx,
    verifyStdInput,
  )
where

import Control.Monad (join, when)
import Crypto.Secp256k1 hiding (sig)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Serial (deserialize)
import Data.Either (fromRight, rights)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe, isJust)
import Data.Vector (Vector)
import Data.Vector qualified as V
import Data.Word (Word64)
import Haskoin hiding (sig)
import Haskoin.Transaction.Builder.Sign qualified as Sign

-- | Verify that every input of the transaction spends one of the coins
-- given with a standard input that verifies ('verifyStdInput'), that no
-- two inputs spend the same coin, and that the outputs do not spend more
-- than the coins hold. Other rules of @CheckTransaction@ in Bitcoin Core,
-- such as the limits on sizes and amounts, are not checked, and neither
-- are lock times.
--
-- This is not a script interpreter. It answers 'True' only for the
-- standard kinds of input listed at 'verifyStdInput', and 'False' for any
-- other script, valid or not. For those kinds it follows the rules by
-- which Bitcoin Core relays an input, which are stricter than those of a
-- block. It does not answer 'True' for an input that no block can
-- contain, nor for one that a block may hold and that nodes do not relay:
-- 'verifyStdInput' lists them. A caller that hands a transaction to its
-- peers needs that answer, and a miner is the only one who can use the
-- other.
--
-- 'True' is still no promise that nodes relay the transaction. The relay
-- policy also has rules on the whole transaction, such as its size, its
-- fee and its outputs, that are not looked at here.
--
-- __Cost.__ The time grows with the size of the transaction, and not with
-- its square: each coin is looked up once, and the hashes that the digests
-- of the inputs share are computed once ('TxSigHashes' for SegWit version 0
-- and for a network with a fork id, 'TaprootTxHashes' for Taproot). A
-- legacy input of Bitcoin is the exception: its digest hashes a copy of
-- the whole transaction, in Bitcoin Core too.
verifyStdTx ::
  Network -> Tx -> [(ScriptOutput, Word64, OutPoint)] -> Bool
verifyStdTx net tx coins =
  not (null tx.inputs)
    && Map.size (Map.fromList [(i.outpoint, ()) | i <- tx.inputs]) == length tx.inputs
    && all (verifyInput net spent) [0 .. length tx.inputs - 1]
    && maybe False (\outs -> toSpend <= sum (fmap (toInteger . snd) outs)) (sequence spent.coins)
  where
    -- The coins are looked up once for the whole transaction
    spent = spentCoins tx coins
    toSpend = sum (map (toInteger . (.value)) tx.outputs)

-- | The coin of each input of a transaction, what each input gives to
-- spend it, and the hashes that the digests of its inputs share.
-- 'verifyStdTx' computes this once for a transaction:
-- they look up each coin once, and the digests hash the inputs and the
-- outputs of the transaction once, and not once for each input. The legacy
-- digest of Bitcoin shares nothing. An input is read by its index in
-- constant time, where a list is walked up to it.
data SpentCoins = SpentCoins
  { -- | the coin of each input, in order, when it is among those given
    coins :: Vector (Maybe (ScriptOutput, Word64)),
    -- | the input script and the witness stack of each input, in order
    spends :: Vector (B.ByteString, WitnessStack),
    -- | the hashes of the BIP 143 digests: SegWit version 0, and every
    -- input on a network with a fork id
    sigHashes :: TxSigHashes,
    -- | the hashes of the Taproot digests, when every coin is given: the
    -- digest commits to the output that every input spends
    taproot :: Maybe TaprootTxHashes
  }

spentCoins :: Tx -> [(ScriptOutput, Word64, OutPoint)] -> SpentCoins
spentCoins tx given =
  SpentCoins
    { coins = V.fromList found,
      spends = V.fromList (Sign.inputSpends tx),
      sigHashes = txSigHashes tx,
      taproot = sharedHashes tx . map (\(so, val) -> TxOut val (encodeSerial so)) =<< sequence found
    }
  where
    -- The first coin given for an outpoint is its coin
    byOutPoint = Map.fromListWith (\_ first -> first) [(o, (so, val)) | (so, val, o) <- given]
    found = map (\i -> Map.lookup i.outpoint byOutPoint) tx.inputs

-- | The hashes that the Taproot digests of a transaction share, from the
-- output that each of its inputs spends
sharedHashes :: Tx -> [TxOut] -> Maybe TaprootTxHashes
sharedHashes tx = eitherToMaybe . taprootTxHashes tx

-- | Verify that an input spends one of the coins given with a standard
-- input that verifies: a signature of the right key and digest for
-- pay-to-public-key, pay-to-public-key-hash, multisig and pay-to-script-hash
-- inputs, their SegWit forms, native or nested in pay-to-script-hash, and
-- Taproot inputs spent by the key path or by a script path whose leaf is a
-- single key check or a multisig. The multisig of Taproot is @multi_a@ of
-- the output descriptors: a key and @OP_CHECKSIG@, then a key and
-- @OP_CHECKSIGADD@ for each other key, the number of signatures asked
-- for, and @OP_NUMEQUAL@; its witness has an item for every key, that of
-- the last key first, empty for a key that did not sign. An input that
-- is not a witness program must have no witness, as @VerifyScript@
-- requires in Bitcoin Core. Other script path spends need script
-- execution and are not verified: they are refused.
--
-- The answer is never 'True' for an input that no block can contain:
--
-- * A multisig input has exactly as many signatures as its script
--   requires, each of a key of the script, in the order of the keys, and
--   no other item. @OP_CHECKMULTISIG@ takes that many signatures from the
--   top of the stack, and the item below them, its dummy element, must be
--   empty (BIP 147). So an item more, after the signatures or among them,
--   makes the operation fail.
-- * The input script of a SegWit program nested in pay-to-script-hash is
--   the push of the program and nothing else (BIP 141).
-- * The witness script of a pay-to-witness-script-hash input is, byte for
--   byte, the script whose hash the coin holds (BIP 141). A multisig
--   script with the same keys pushed another way is another script:
--   'decodeWitnessInput' refuses it.
-- * A redeem script is at most 'maxRedeemScriptSize' bytes, and a witness
--   script at most 'maxWitnessScriptSize'. On Bitcoin Cash a block can
--   contain a longer redeem script since May 2025, and the answer is
--   'False' for it all the same: 'maxRedeemScriptSize' has the reason.
-- * A multisig of Taproot has at most 999 keys, the limit of @multi_a@ in
--   BIP 387. The stack holds at most 1000 items after each opcode (BIP
--   342). The witness puts an item there for each key, and the script
--   starts with the push of a key on top of them.
-- * A network without SegWit has no witness inputs.
-- * On Bitcoin Cash, the input script pushes each item by the shortest
--   push that holds it ('isMinimalPush'). Every block must keep the
--   @MINIMALDATA@ rule there.
-- * On Bitcoin Cash, no signature is 64 bytes long before its hash type
--   byte. A node reads that length as a Schnorr signature, also when the
--   bytes are a valid ECDSA signature in DER, and this function reads no
--   Schnorr signature ('decodeTxSig'). On Bitcoin a block may hold such an
--   ECDSA signature, and the answer is 'True' for it.
--
-- The answer is not 'True' either for an input that a block may hold and
-- that nodes do not relay. The rules are those by which Bitcoin Core 32.1
-- relays an input: @STANDARD_SCRIPT_VERIFY_FLAGS@ and @IsWitnessStandard@.
-- Up to version 2.0.1 the answer was 'True' for the last three of this
-- list:
--
-- * A signature is read with 'decodeTxSig', which applies the relay rules:
--   low S and a defined hash type.
-- * A key is read with 'decodePubKey': compressed or uncompressed. A key in
--   the hybrid form, 65 bytes that start with 0x06 or 0x07, is refused. On
--   Bitcoin a block may hold it, and the @STRICTENC@ rule of the relay
--   policy does not allow it. On Bitcoin Cash no block holds it.
-- * A legacy multisig input with an empty item before its signatures
--   leaves that item on the stack. Consensus allows it outside a witness,
--   and the @CLEANSTACK@ rule of the relay policy does not.
-- * A coin that commits to a multisig script whose keys are not direct
--   pushes, as a redeem script or as a witness script. Its spend breaks
--   the @MINIMALDATA@ rule of the relay policy. 'decodeInput' and
--   'decodeWitnessInput' do not read such a script. A coin locked to such
--   a script itself cannot be given here: 'decodeOutput' does not read it,
--   so that a 'PayMulSig' is always the script the signatures cover.
-- * On Bitcoin, an input script with a push longer than its data needs:
--   a signature, a key or a redeem script after @OP_PUSHDATA1@, @2@ or
--   @4@ where a shorter push holds it (@MINIMALDATA@).
-- * A SegWit version 0 input with a signature checked against an
--   uncompressed key (@WITNESS_PUBKEYTYPE@): the key of a witness key
--   hash, native or nested, and the key of a witness script. In a
--   multisig witness script, @OP_CHECKMULTISIG@ tries the keys from the
--   last one until every signature has its key. So the signatures must
--   verify against the compressed keys after the last uncompressed one,
--   and an uncompressed key before the first key that signs is not looked
--   at, as in Bitcoin Core.
-- * A Taproot input with an annex, by the key path or by a script path.
--   BIP 341 gives the annex no meaning yet, and Bitcoin Core does not
--   relay one (@IsWitnessStandard@).
--
-- 'signInput' can still make a SegWit input with an uncompressed key, for
-- one who has a miner to hand it to. The answer here is 'False' for it.
--
-- 'True' is still no promise that nodes relay the transaction: the relay
-- policy also has rules on the whole transaction, such as its size, its
-- fee and its outputs, that are not looked at here.
verifyStdInput :: Network -> Tx -> [(ScriptOutput, Word64, OutPoint)] -> Int -> Bool
verifyStdInput net tx coins = verifyInput net (spentCoins tx coins)

-- | 'verifyStdInput' on coins that are looked up already
verifyInput :: Network -> SpentCoins -> Int -> Bool
verifyInput net spent i = case join (spent.coins V.!? i) of
  Nothing -> False
  Just (so0, val)
    | isSegwit so0 ->
        net.segWit && fromRight False ((B.null inp &&) . verifySegwitInput so0 val <$> wp so0)
    | isTaproot so0 ->
        net.segWit && B.null inp && verifyTaprootInput so0
    | otherwise ->
        or $
          rights
            [ (\si -> null ws && minimalPushes inp && verifyLegacyInput so0 val si)
                <$> unmarshal net inp,
              nestedScriptOutput >>= \so -> verifyNestedInput so0 so val <$> wp so
            ]
  where
    (inp, ws) = fromMaybe (B.empty, []) (spent.spends V.!? i)
    theTxSigHash so val = Sign.makeSigHashWith net spent.sigHashes i so val
    legacyDigest out val = txSigHashWith net spent.sigHashes out val i

    -- A signature verifies only when its digest could be computed.
    checkSig :: Either String Hash256 -> Sig -> PubKey -> Bool
    checkSig h sig pub = either (const False) (\m -> verifyHashSig m sig pub) h

    wp :: ScriptOutput -> Either String (Maybe ScriptOutput, SimpleInput)
    wp so = decodeWitnessInput net =<< viewWitnessProgram net so ws

    -- The witness program of an input script that is its push and nothing
    -- else, on a network that has SegWit
    nestedScriptOutput :: Either String ScriptOutput
    nestedScriptOutput = case unmarshal net inp of
      Right (NestedWitnessInput so)
        | net.segWit && inp == marshal net (NestedWitnessInput so) -> Right so
      _ -> Left "nestedScriptOutput: not a nested output"

    -- OP_CHECKMULTISIG takes the signatures the script requires from the
    -- top of the stack, and each must verify against a later key than the
    -- one before. An empty item among them is no signature. An item more
    -- pushes a signature into the place of the dummy element, which must
    -- be empty. Only an empty item before the signatures does not fail the
    -- operation: it stays on the stack, which the relay rules refuse.
    multisigVerifies :: (SigHash -> Either String Hash256) -> [PubKey] -> Int -> [TxSignature] -> Bool
    multisigVerifies hashfun pubs r sigs =
      -- With exactly r items, r of them verify only when none is empty
      length sigs == r && countMulSig' hashfun pubs sigs == r

    verifyLegacyInput :: ScriptOutput -> Word64 -> ScriptInput -> Bool
    verifyLegacyInput so val si = case (so, si) of
      (PayPK pub, RegularInput (SpendPK (TxSignature sig sh))) ->
        checkSig (theTxSigHash so val sh Nothing) sig pub.point
      (PayPKHash h, RegularInput (SpendPKHash (TxSignature sig sh) pub)) ->
        pubKeyAddr pub == p2pkhAddr h
          && checkSig (theTxSigHash so val sh Nothing) sig pub.point
      (PayMulSig pubs r, RegularInput (SpendMulSig sigs)) ->
        either (const False) (\out -> multisigVerifies (legacyDigest out val) ((.point) <$> pubs) r sigs) $
          encodeOutput so
      (PayScriptHash h, ScriptHashInput si' rdm) ->
        payToScriptAddress rdm == Right (p2shAddr h) && verifyLegacyInput rdm val (RegularInput si')
      _ -> False

    -- A signature of a SegWit version 0 input verifies against a
    -- compressed key only: WITNESS_PUBKEYTYPE of the relay policy.
    verifySegwitInput ::
      ScriptOutput -> Word64 -> (Maybe ScriptOutput, SimpleInput) -> Bool
    verifySegwitInput so val (rdm, si) = case (so, rdm, si) of
      ( PayWitnessPKHash h,
        Nothing,
        SpendPKHash (TxSignature sig sh) pub
        ) ->
          let keytest = pub.compress && pubKeyAddr pub == p2pkhAddr h
              sighash = theTxSigHash so val sh Nothing
              pkpoint = pub.point
              verify = checkSig sighash sig pkpoint
           in keytest && verify
      ( PayWitnessScriptHash h,
        Just rdm'@(PayPK pub),
        SpendPK (TxSignature sig sh)
        ) ->
          let keytest = pub.compress && payToWitnessScriptAddress rdm' == Right (p2wshAddr h)
              sighash = theTxSigHash so val sh $ Just rdm'
              pkpoint = pub.point
              verify = checkSig sighash sig pkpoint
           in keytest && verify
      ( PayWitnessScriptHash h,
        Just rdm'@(PayPKHash kh),
        SpendPKHash (TxSignature sig sh) pub
        ) ->
          let keytest = payToWitnessScriptAddress rdm' == Right (p2wshAddr h)
              addrtest = pub.compress && addressHash (encodeSerial pub) == kh
              pkpoint = pub.point
              sighash = theTxSigHash so val sh $ Just rdm'
              verify = checkSig sighash sig pkpoint
           in keytest && addrtest && verify
      ( PayWitnessScriptHash h,
        Just rdm'@(PayMulSig pubs r),
        SpendMulSig sigs
        ) ->
          let keytest = payToWitnessScriptAddress rdm' == Right (p2wshAddr h)
              -- OP_CHECKMULTISIG tries the keys from the last one, until
              -- every signature has its key. The relay policy fails the
              -- script at an uncompressed key that is tried. So the
              -- signatures must verify against the compressed keys after
              -- the last uncompressed one.
              pkpoints = (.point) <$> reverse (takeWhile (.compress) (reverse pubs))
              hashfun sh = theTxSigHash so val sh $ Just rdm'
              verify = multisigVerifies hashfun pkpoints r sigs
           in keytest && verify
      _ -> False

    verifyNestedInput ::
      ScriptOutput -> ScriptOutput -> Word64 -> (Maybe RedeemScript, SimpleInput) -> Bool
    verifyNestedInput so so' val x = case so of
      PayScriptHash h -> payToScriptAddress so' == Right (p2shAddr h) && verifySegwitInput so' val x
      _ -> False

    verifyTaprootInput :: ScriptOutput -> Bool
    verifyTaprootInput so = fromRight False $ do
      outKey <- case so of
        PayWitness 1 program -> maybe (Left "not an output key") Right (importXOnlyPubKey program)
        _ -> Left "not a Taproot output"
      -- The digest commits to the output that every input spends
      hashes <- maybe (Left "a spent output is missing") Right spent.taproot
      spend <- maybe (Left "not a Taproot witness") Right (viewTaprootWitness ws)
      -- Bitcoin Core does not relay an annex, whatever is in it
      -- (@IsWitnessStandard@)
      when (isJust (annexOf spend)) $ Left "nodes do not relay an annex"
      let schnorr sigBytes leaf = do
            TaprootSignature sig sh <- decodeTaprootSig sigBytes
            h <- taprootSigHashWith hashes i sh Nothing leaf
            return (sig, h)
      case spend of
        KeyPathSpend sigBytes _ -> do
          (sig, h) <- schnorr sigBytes Nothing
          return (verifySchnorr outKey sig (hashToMsg h))
        ScriptPathSpend spd -> case (spd.script.ops, spd.stack) of
          ([OP_PUSHDATA keyBytes OPCODE, OP_CHECKSIG], [sigBytes])
            | spd.leafVersion == tapscriptLeafVersion -> do
                leafKey <- maybe (Left "not an x-only key") Right (importXOnlyPubKey keyBytes)
                (sig, h) <- schnorr sigBytes (Just (leafHash spd.leafVersion spd.script, 0xffffffff))
                return (verifyScriptPathData outKey spd && verifySchnorr leafKey sig (hashToMsg h))
          -- The multisig of Taproot, @multi_a@ of the output descriptors:
          -- a key and OP_CHECKSIG, then a key and OP_CHECKSIGADD for each
          -- other key, the number of signatures asked for, and
          -- OP_NUMEQUAL. The witness has an item for every key, that of
          -- the last key first: a signature, or nothing for a key that
          -- did not sign. A signature that does not verify fails the
          -- script, it does not count for nothing (BIP 342).
          (ops, items)
            | spd.leafVersion == tapscriptLeafVersion,
              Just (keys, asked) <- multiA ops,
              length items == length keys -> do
                let leaf = Just (leafHash spd.leafVersion spd.script, 0xffffffff)
                    signs keyBytes sigBytes
                      | B.null sigBytes = Right False
                      | otherwise = do
                          key <- maybe (Left "not an x-only key") Right (importXOnlyPubKey keyBytes)
                          (sig, h) <- schnorr sigBytes leaf
                          if verifySchnorr key sig (hashToMsg h)
                            then Right True
                            else Left "a signature that does not verify"
                signed <- sequence (zipWith signs keys (reverse items))
                return (verifyScriptPathData outKey spd && length (filter id signed) == asked)
          _ -> Left "script path spends other than key checks are not verified"

    annexOf :: TaprootWitness -> Maybe B.ByteString
    annexOf (KeyPathSpend _ annex) = annex
    annexOf (ScriptPathSpend spd) = spd.annex

-- | Does an input script only push data, each item by the shortest push
-- that holds it ('isMinimalPush')? These are the @SIGPUSHONLY@ and
-- @MINIMALDATA@ rules. Bitcoin Cash applies them to every block. On
-- Bitcoin they are rules of the relay policy: a block may hold a longer
-- push, and nodes do not relay it.
minimalPushes :: B.ByteString -> Bool
minimalPushes script = case runGetS deserialize script of
  Right (Script ops) -> all isMinimalPush ops
  Left _ -> False

-- | The most keys that a Taproot multisig script can have and still be
-- spent: @MAX_PUBKEYS_PER_MULTI_A@ of Bitcoin Core, and the limit of
-- @multi_a@ in BIP 387. The stack holds at most 1000 items after each
-- opcode (BIP 342). The witness puts an item there for each key, and the
-- script starts with the push of a key on top of them: 999 + 1 = 1000. A
-- limit of 1000 witness items would not do: with 1000 keys the witness is
-- allowed, and that first push is not.
maxTaprootMultisigKeys :: Int
maxTaprootMultisigKeys = 999

-- | The keys of a Taproot multisig script and the number of signatures it
-- asks for, if the script is one: see 'verifyStdInput'. A script of more
-- than 'maxTaprootMultisigKeys' keys is not one, since no block can hold
-- a spend of it.
multiA :: [ScriptOp] -> Maybe ([B.ByteString], Int)
multiA (OP_PUSHDATA first OPCODE : OP_CHECKSIG : rest) = go [first] rest
  where
    go keys (OP_PUSHDATA key OPCODE : OP_CHECKSIGADD : more) = go (key : keys) more
    go keys [number, OP_NUMEQUAL]
      | Right asked <- scriptOpToInt number,
        asked <= length keys,
        length keys <= maxTaprootMultisigKeys,
        all ((== 32) . B.length) keys =
          Just (reverse keys, asked)
    go _ _ = Nothing
multiA _ = Nothing

-- | Whether an output script is a Taproot output: a witness program of
-- version 1 that is 32 bytes long
isTaproot :: ScriptOutput -> Bool
isTaproot = \case
  PayWitness 1 program -> B.length program == 32
  _ -> False

-- | The signatures of a multisig input that verify against its keys, taken
-- in the order of the keys, as 'countMulSig' of the library counts them.
countMulSig' :: (SigHash -> Either String Hash256) -> [PubKey] -> [TxSignature] -> Int
countMulSig' _ [] _ = 0
countMulSig' _ _ [] = 0
countMulSig' h (_ : pubs) (TxSignatureEmpty : sigs) =
  countMulSig' h pubs sigs
countMulSig' h (pub : pubs) sigs@(TxSignature sig sh : sigs')
  | either (const False) (\m -> verifyHashSig m sig pub) (h sh) =
      1 + countMulSig' h pubs sigs'
  | otherwise = countMulSig' h pubs sigs
