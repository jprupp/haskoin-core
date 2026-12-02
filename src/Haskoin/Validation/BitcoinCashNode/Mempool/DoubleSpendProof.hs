{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Mempool.DoubleSpendProof
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- Double-spend proofs of Bitcoin Cash (@src\/dsproof\/dsproof*.cpp@ of
-- Bitcoin Cash Node 29.2.0): the evidence, small enough to relay to every
-- node, that two transactions spend the same coin.
--
-- Bitcoin Cash Node has no replace-by-fee: the first spend of a coin to
-- reach a mempool stays, and every later one is refused
-- (@txn-mempool-conflict@). A merchant who took the first transaction
-- wants to learn quickly that a second one exists, since a miner may still
-- take it. So when the mempool refuses a double spend of a coin locked by
-- pay to public key hash, it builds a proof from the two signatures and
-- what each signed, and announces it with the @dsproof-beta@ message. A
-- proof holds, for each spender, the fields of the signature hash of
-- Bitcoin Cash that are not the coin itself (the version, the sequence, the
-- lock time, and the hashes of the inputs, the sequences and the outputs)
-- and the signature. A node that has the coin and the first transaction
-- checks both signatures against the public key of the first transaction:
-- if both verify, the owner of the key signed two different spends.
--
-- The ports:
--
-- * t'DoubleSpendProof' and its serialization ('encodeProof',
--   'decodeProof'), with its id ('proofId', @SerializeHash@).
-- * 'createProof': @DoubleSpendProof::create@, the two spenders sorted so
--   that the proof does not depend on which transaction came first.
-- * 'validateProof': @DoubleSpendProof::validate@ with its four results.
-- * 'proofPossible': @checkIsProofPossibleForAllInputsOfTx@.
--
-- Only pay to public key hash is supported, as in the node: the proof
-- carries one signature per spender and takes the public key from the
-- transaction in the mempool. A signature with @SIGHASH_UTXOS@ cannot be
-- proven, since the proof does not carry the coins.
--
-- The mempool ("Haskoin.Validation.BitcoinCashNode.Mempool.Pool") stores
-- the proofs; this module needs neither the pool nor the chain: the caller
-- gives the coin and the spending transaction.
module Haskoin.Validation.BitcoinCashNode.Mempool.DoubleSpendProof
  ( -- * Proofs
    DspId (..),
    DoubleSpendProof (..),
    Spender (..),
    proofId,
    isEmptyProof,
    nullDspId,

    -- * Serialization
    encodeProof,
    decodeProof,
    putProof,
    getProof,

    -- * Creation
    createProof,
    createProofUnverified,
    p2pkhSignature,

    -- * Validation
    Validity (..),
    validateProof,
    checkProofSanity,
    proofPossible,
    isPayToPubKeyHash,
  )
where

import Control.DeepSeq (NFData (..))
import Control.Monad (forM_, unless, when)
import Data.Bits ((.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short qualified as SBS
import Data.Bytes.Get (MonadGet, getBytes, getWord16le, getWord32le, getWord64le, getWord8, runGetS)
import Data.Bytes.Put (MonadPut, putByteString, putWord16le, putWord32le, putWord64le, putWord8, runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.Hashable (Hashable)
import Data.String (fromString)
import Data.List (findIndex)
import Data.Maybe (fromMaybe)
import Data.Word (Word32, Word64)
import Haskoin.Crypto.Hash (Hash256, addressHash, doubleSHA256)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash (..), TxIn (..), TxOut (..), txHash)
import Haskoin.Validation.BitcoinCashNode.Interpreter
  ( OutputTokens (..),
    ScriptFlags,
    ScriptOp (..),
    hasFlag,
    scriptOps,
    standardFlags,
    txContext,
    unwrapScriptPubKey,
    verifyScript,
  )
import Haskoin.Validation.BitcoinCashNode.Interpreter.Flags (enableTokens)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Signature
  ( checkPubKeyEncoding,
    checkTransactionSignatureEncoding,
    verifySignature,
  )
import Haskoin.Validation.Common (Utxo (..))

-- | The id of a proof: the double SHA-256 of its serialization
-- (@DspId@, a @uint256@).
newtype DspId = DspId {get :: Hash256}
  deriving stock (Eq, Ord, Show)
  deriving newtype (Hashable, NFData)

-- | The id of no proof, all zeros (@DspId::IsNull@).
nullDspId :: DspId
nullDspId = DspId (fromString (replicate 64 '0'))

-- | What a proof keeps of one spend (@DoubleSpendProof::Spender@): the
-- parts of the signature hash of Bitcoin Cash that depend on the spending
-- transaction, and the signature. A hash that the hash type of the
-- signature leaves out is all zeros.
data Spender = Spender
  { txVersion :: !Word32,
    -- | the sequence of the input that spends the coin
    outSequence :: !Word32,
    lockTime :: !Word32,
    hashPrevOutputs :: !Hash256,
    hashSequence :: !Hash256,
    hashOutputs :: !Hash256,
    -- | the pushes of the input script that the proof keeps: one
    -- signature, with its hash type, in a valid proof
    pushData :: ![ByteString]
  }
  deriving (Eq, Show)

-- | A double-spend proof: the coin, and its two spenders in canonical
-- order. The id is computed when the proof is built or read.
data DoubleSpendProof = DoubleSpendProof
  { outPoint :: !OutPoint,
    spender1 :: !Spender,
    spender2 :: !Spender,
    -- | 'proofId' of the other fields
    dspId :: !DspId
  }
  deriving (Eq, Show)

instance NFData DoubleSpendProof where
  rnf p = rnf p.dspId

-- | Is the hash all zeros (@uint256::IsNull@)?
isNullHash :: Hash256 -> Bool
isNullHash h = SBS.all (== 0) h.get

-- | The 32 zero bytes of an absent hash.
zeroHash :: Hash256
zeroHash = nullDspId.get

-- | The id of a proof: the double SHA-256 of its serialization
-- (@DoubleSpendProof::setHash@).
proofId :: OutPoint -> Spender -> Spender -> DspId
proofId op s1 s2 = DspId (doubleSHA256 (runPutS (putFields op s1 s2)))

-- | A proof with its id.
withId :: OutPoint -> Spender -> Spender -> DoubleSpendProof
withId op s1 s2 = DoubleSpendProof {outPoint = op, spender1 = s1, spender2 = s2, dspId = proofId op s1 s2}

-- | @DoubleSpendProof::isEmpty@: an outpoint index over 2^31 - 1, a null
-- previous transaction, or a null id.
isEmptyProof :: DoubleSpendProof -> Bool
isEmptyProof p =
  p.outPoint.index > 0x7fffffff || isNullHash p.outPoint.hash.get || isNullHash p.dspId.get

-- | The serialization of a proof, as the payload of @dsproof-beta@.
encodeProof :: DoubleSpendProof -> ByteString
encodeProof p = runPutS (putProof p)

-- | Write a proof.
putProof :: (MonadPut m) => DoubleSpendProof -> m ()
putProof p = putFields p.outPoint p.spender1 p.spender2

putFields :: (MonadPut m) => OutPoint -> Spender -> Spender -> m ()
putFields op s1 s2 = do
  serialize op
  putSpender s1
  putSpender s2

putSpender :: (MonadPut m) => Spender -> m ()
putSpender s = do
  putWord32le s.txVersion
  putWord32le s.outSequence
  putWord32le s.lockTime
  serialize s.hashPrevOutputs
  serialize s.hashSequence
  serialize s.hashOutputs
  putCompactSize (length s.pushData)
  forM_ s.pushData $ \d -> do
    putCompactSize (B.length d)
    putByteString d

-- | @WriteCompactSize@.
putCompactSize :: (MonadPut m) => Int -> m ()
putCompactSize n
  | n < 0xfd = putWord8 (fromIntegral n)
  | n <= 0xffff = putWord8 0xfd >> putWord16le (fromIntegral n)
  | n <= 0xffffffff = putWord8 0xfe >> putWord32le (fromIntegral n)
  | otherwise = putWord8 0xff >> putWord64le (fromIntegral n)

-- | @ReadCompactSize@ of the node: the shortest form only, and at most
-- @MAX_SIZE@ (2^25).
getCompactSize :: (MonadGet m) => m Int
getCompactSize = do
  b <- getWord8
  n <- case b of
    0xfd -> do
      v <- fromIntegral <$> getWord16le
      when (v < 0xfd) $ fail "non-canonical ReadCompactSize()"
      return (v :: Word64)
    0xfe -> do
      v <- fromIntegral <$> getWord32le
      when (v < 0x10000) $ fail "non-canonical ReadCompactSize()"
      return v
    0xff -> do
      v <- getWord64le
      when (v < 0x100000000) $ fail "non-canonical ReadCompactSize()"
      return v
    _ -> return (fromIntegral b)
  when (n > 0x02000000) $ fail "ReadCompactSize(): size too large"
  return (fromIntegral n)

-- | Read a proof, and compute its id.
getProof :: (MonadGet m) => m DoubleSpendProof
getProof = do
  op <- deserialize
  s1 <- getSpender
  s2 <- getSpender
  return (withId op s1 s2)

getSpender :: (MonadGet m) => m Spender
getSpender = do
  txVersion <- getWord32le
  outSequence <- getWord32le
  lockTime <- getWord32le
  hashPrevOutputs <- deserialize
  hashSequence <- deserialize
  hashOutputs <- deserialize
  n <- getCompactSize
  pushData <- mapM (const (getCompactSize >>= getBytes)) [1 .. n]
  return Spender {txVersion, outSequence, lockTime, hashPrevOutputs, hashSequence, hashOutputs, pushData}

-- | Read the payload of a @dsproof-beta@ message, as the node does with
-- @vRecv >> dsp@: bytes after the proof are not read. The id is that of the
-- proof as written again, so they do not change it.
decodeProof :: ByteString -> Either String DoubleSpendProof
decodeProof = runGetS getProof

-- | @CScript::IsPayToPubKeyHash@, on a locking script without its token
-- prefix.
isPayToPubKeyHash :: ByteString -> Bool
isPayToPubKeyHash s =
  B.length s == 25
    && B.index s 0 == 0x76
    && B.index s 1 == 0xa9
    && B.index s 2 == 20
    && B.index s 23 == 0x88
    && B.index s 24 == 0xac

-- | The hash type of a signature: its last byte, or 0 for the empty
-- signature, as @GetHashType@ of @src\/script\/sigencoding.h@ in Bitcoin
-- Cash Node 29.2.0, which the proof code calls. Every caller here tests
-- for the empty signature first, as the node does.
hashTypeOf :: ByteString -> Word32
hashTypeOf sig = maybe 0 (fromIntegral . snd) (B.unsnoc sig)

-- | @DoubleSpendProof::getP2PKHSignature@: the signature of the input at
-- this index, which spends this coin. The coin must be pay to public key
-- hash, and the input script must verify against it with the flags of
-- relay and tokens (@DataFromTransaction@); the signature must use
-- @SIGHASH_FORKID@ and not @SIGHASH_UTXOS@.
--
-- The node verifies the input with a context that holds this coin only;
-- the other coins are given here as empty outputs, which no step of a pay
-- to public key hash reads.
p2pkhSignature :: Tx -> Int -> TxOut -> Either String ByteString
p2pkhSignature tx i coin = do
  unless (isPayToPubKeyHash (snd (unwrapScriptPubKey coin.script))) $
    Left "TxOut destination is not P2PKH"
  let coins = [if j == i then coin else TxOut 0 B.empty | j <- [0 .. length tx.inputs - 1]]
  ctx <- maybe (Left "Specified tx input is not properly signed") Right (txContext tx coins)
  case verifyScript (standardFlags .|. enableTokens) ctx i of
    Left _ -> Left "Specified tx input is not properly signed"
    Right _ -> return ()
  input <- maybe (Left "Specified tx input is not properly signed") Right (lookupList i tx.inputs)
  sig <- case scriptOps input.script of
    ScriptOp _ d _ : _ -> Right d
    _ -> Left "Not a P2PKH signature"
  checkSigHashType sig
  return sig

-- | The hash type rules of the getters: not empty, @SIGHASH_FORKID@, no
-- @SIGHASH_UTXOS@.
checkSigHashType :: ByteString -> Either String ()
checkSigHashType sig = do
  when (B.null sig) $ Left "scriptSig has no signature"
  let h = hashTypeOf sig
  when (h .&. 0x40 == 0) $ Left "Tx is not a Bitcoin Cash P2PKH transaction"
  when (h .&. 0x20 /= 0) $ Left "SIGHASH_UTXOS is not currently supported by dsproof"

-- | The non-verifying getter of the tests of the node: the data of the
-- first instruction of the input script.
firstPush :: ByteString -> Either String ByteString
firstPush script = do
  let d = case scriptOps script of
        ScriptOp _ x _ : _ -> x
        _ -> B.empty
  checkSigHashType d
  return d

lookupList :: Int -> [a] -> Maybe a
lookupList i xs
  | i < 0 = Nothing
  | otherwise = case drop i xs of
      x : _ -> Just x
      [] -> Nothing

-- | @hashTx@ of @dsproof_create.cpp@: the hashes of a spender, as its hash
-- type asks for them.
spenderOf :: Tx -> Int -> ByteString -> Spender
spenderOf tx i sig =
  Spender
    { txVersion = tx.version,
      outSequence = (input :: TxIn).sequence,
      lockTime = tx.locktime,
      hashPrevOutputs = if anyoneCanPay then zeroHash else hashOf (mapM_ (serialize . (.outpoint)) tx.inputs),
      hashSequence =
        if not anyoneCanPay && not single && not none
          then hashOf (mapM_ (putWord32le . (.sequence)) tx.inputs)
          else zeroHash,
      hashOutputs,
      pushData = [sig]
    }
  where
    -- the node takes @tx.vin[inputIndex]@ of an index that it found
    input = fromMaybe (error ("spenderOf: the transaction has no input " <> show i)) (lookupList i tx.inputs)
    -- the node asserts that the signature is not empty (@hashTx@)
    h = case B.unsnoc sig of
      Just (_, b) -> fromIntegral b :: Word32
      Nothing -> error "spenderOf: an empty signature"
    base = h .&. 0x1f
    anyoneCanPay = h .&. 0x80 /= 0
    single = base == 3
    none = base == 2
    hashOf = doubleSHA256 . runPutS
    hashOutputs
      | not single && not none = hashOf (mapM_ serialize tx.outputs)
      | single, Just o <- lookupList i tx.outputs = hashOf (serialize o)
      | otherwise = zeroHash

-- | @base_blob::Compare@: as numbers, the most significant byte first.
compareHash :: Hash256 -> Hash256 -> Ordering
compareHash a b = compare (B.reverse (SBS.fromShort a.get)) (B.reverse (SBS.fromShort b.get))

-- | Are the spenders in canonical order: by their hash of outputs, then of
-- inputs?
canonical :: Spender -> Spender -> Bool
canonical s1 s2 =
  (compareHash s1.hashOutputs s2.hashOutputs <> compareHash s1.hashPrevOutputs s2.hashPrevOutputs) /= GT

-- | @DoubleSpendProof::create@: the proof that the two transactions spend
-- this outpoint, checked with these flags. The coin is that outpoint's
-- output: each input script must verify against it ('p2pkhSignature').
-- Fails as the node throws: the same transaction twice, one of them that
-- does not spend the outpoint, a coin that is not pay to public key hash,
-- an input that is not properly signed, or a proof that breaks a rule of
-- 'checkProofSanity'.
createProof :: ScriptFlags -> Tx -> Tx -> OutPoint -> TxOut -> Either String DoubleSpendProof
createProof flags tx1 tx2 op coin = create flags tx1 tx2 op (\tx i -> p2pkhSignature tx i coin)

-- | @DoubleSpendProof::create@ without a coin, as the tests of the node
-- call it: the signature is the first push of each input, not verified.
createProofUnverified :: ScriptFlags -> Tx -> Tx -> OutPoint -> Either String DoubleSpendProof
createProofUnverified flags tx1 tx2 op = create flags tx1 tx2 op getter
  where
    getter :: Tx -> Int -> Either String ByteString
    getter tx i = maybe (Left "no input") (firstPush . (.script)) (lookupList i tx.inputs)

create ::
  ScriptFlags ->
  Tx ->
  Tx ->
  OutPoint ->
  (Tx -> Int -> Either String ByteString) ->
  Either String DoubleSpendProof
create flags tx1 tx2 op getSig = do
  when (txHash tx1 == txHash tx2) $
    Left "DSProof create: CTransaction arguments must point to different transactions"
  let find :: Tx -> Maybe Int
      find tx = findIndex ((== op) . (.outpoint)) tx.inputs
  (i1, i2) <- case (find tx1, find tx2) of
    (Just a, Just b) -> Right (a, b)
    _ -> Left "Transactions do not double spend each other with the specified COutPoint"
  sig1 <- getSig tx1 i1
  sig2 <- getSig tx2 i2
  let s1 = spenderOf tx1 i1 sig1
      s2 = spenderOf tx2 i2 sig2
      (a, b) = if canonical s1 s2 then (s1, s2) else (s2, s1)
      proof = withId op a b
  checkProofSanity flags proof
  return proof

-- | @DoubleSpendProof::checkSanityOrThrow@: not empty, one non-empty push
-- for each spender that is a valid signature for these flags without
-- @SIGHASH_UTXOS@, and two different spenders.
checkProofSanity :: ScriptFlags -> DoubleSpendProof -> Either String ()
checkProofSanity flags p = do
  when (isEmptyProof p) $ Left "DSProof is empty"
  forM_ [p.spender1.pushData, p.spender2.pushData] $ \case
    [sig] -> do
      when (B.null sig) $ Left "DSProof signature is empty"
      case checkTransactionSignatureEncoding flags sig of
        Left e -> Left ("DSProof contains an invalid signature: " <> show e)
        Right () -> return ()
      when (hashTypeOf sig .&. 0x20 /= 0) $
        Left "DSProof signature uses SIGHASH_UTXOS, which is unsupported for dsproofs"
    _ -> Left "DSProof must contain exactly 1 pushData"
  when (p.spender1 == p.spender2) $ Left "DSProof both spenders are the same"

-- | The result of 'validateProof' (@DoubleSpendProof::Validity@).
data Validity
  = Valid
  | -- | no transaction of the mempool spends the coin
    MissingTransaction
  | -- | the coin is not known, in the chain or in the mempool
    MissingUTXO
  | Invalid
  deriving (Eq, Show, Enum, Bounded)

-- | @DoubleSpendProof::validate@, with the flags of the mempool
-- (@GetMemPoolScriptFlags@). The caller gives the coin of the outpoint
-- (from the chain and the mempool, @CCoinsViewMemPool@) and the
-- transaction of the mempool that spends it. In the order of the node:
--
-- 1. 'checkProofSanity', and the canonical order of the spenders, or
--    'Invalid';
-- 2. the coin, or 'MissingUTXO';
-- 3. a coin of pay to public key hash, or 'Invalid';
-- 4. the spending transaction, or 'MissingTransaction';
-- 5. the public key: the second push of its input that spends the coin,
--    or 'Invalid';
-- 6. each signature with that key, as @VerifyScript@ of the input script
--    @\<sig\> \<pubkey\>@ against the coin with a checker that builds the
--    signature hash from the spender: the encoding of the signature and
--    of the key, the hash of the key, and the signature. Any failure is
--    'Invalid'.
validateProof :: ScriptFlags -> Maybe Utxo -> Maybe Tx -> DoubleSpendProof -> Validity
validateProof flags mcoin mspending p
  | Left _ <- checkProofSanity flags p = Invalid
  | not (canonical p.spender1 p.spender2) = Invalid
  | otherwise = case mcoin of
      Nothing -> MissingUTXO
      Just coin ->
        let (tokens, locking) = unwrapScriptPubKey coin.output.script
         in if not (isPayToPubKeyHash locking)
              then Invalid
              else case mspending of
                Nothing -> MissingTransaction
                Just spending ->
                  let pub = pubKeyOf spending
                      ok s = checkSpender flags p.outPoint coin.output tokens locking pub s
                   in if B.null pub || not (ok p.spender1) || not (ok p.spender2)
                        then Invalid
                        else Valid
  where
    pubKeyOf :: Tx -> ByteString
    pubKeyOf tx = case [i | i <- tx.inputs, i.outpoint == p.outPoint] of
      i : _ -> case scriptOps i.script of
        _ : ScriptOp _ d _ : _ -> d
        _ -> B.empty
      [] -> B.empty

-- | One signature of a proof, as @VerifyScript@ runs @\<sig\> \<pubkey\>@
-- against a pay to public key hash with @DSPSignatureChecker@.
checkSpender :: ScriptFlags -> OutPoint -> TxOut -> OutputTokens -> ByteString -> ByteString -> Spender -> Bool
checkSpender flags op coin tokens locking pub s = case s.pushData of
  [sig] ->
    addressHash pub == hashInScript
      && isRight' (checkTransactionSignatureEncoding flags sig)
      && isRight' (checkPubKeyEncoding flags pub)
      && checkSig sig
  _ -> False
  where
    hashInScript = case runGetS deserialize (B.take 20 (B.drop 3 locking)) of
      Right h -> h
      Left _ -> addressHash B.empty
    isRight' = either (const False) (const True)
    prefix = case tokens of
      Tokens _ -> B.take (B.length coin.script - B.length locking) coin.script
      _ -> B.empty
    checkSig sig = case B.unsnoc sig of
      Nothing -> False
      Just (raw, ht) ->
        let digest = doubleSHA256 . runPutS $ do
              putWord32le s.txVersion
              serialize s.hashPrevOutputs
              serialize s.hashSequence
              serialize op
              when (not (B.null prefix) && hasFlag flags enableTokens) $ putByteString prefix
              putCompactSize (B.length locking)
              putByteString locking
              putWord64le coin.value
              putWord32le s.outSequence
              serialize s.hashOutputs
              putWord32le s.lockTime
              putWord32le (fromIntegral ht)
         in verifySignature raw pub digest

-- | @DoubleSpendProof::checkIsProofPossibleForAllInputsOfTx@: whether a
-- proof could be made for a double spend of any input of the transaction,
-- and if so whether every input is "protected" (signed with
-- @SIGHASH_ALL@ and without @SIGHASH_ANYONECANPAY@). Takes the coin of each
-- input (chain and mempool). A coinbase, a missing coin, a coin that is
-- not pay to public key hash, or an input whose signature cannot be read
-- makes it impossible: @(False, False)@.
proofPossible :: (OutPoint -> Maybe Utxo) -> Tx -> (Bool, Bool)
proofPossible view tx
  | null tx.inputs || isCoinbaseTx = (False, False)
  | otherwise = go False (zip [0 ..] tx.inputs)
  where
    isCoinbaseTx = case tx.inputs of
      [i] -> i.outpoint.index == 0xffffffff && isNullHash i.outpoint.hash.get
      _ -> False
    go :: Bool -> [(Int, TxIn)] -> (Bool, Bool)
    go unprotected [] = (True, not unprotected)
    go unprotected ((n, i) : rest) = case view i.outpoint of
      Nothing -> (False, False)
      Just coin
        | not (isPayToPubKeyHash (snd (unwrapScriptPubKey coin.output.script))) -> (False, False)
        | otherwise ->
            -- a signature that cannot be had counts as the hash type 0, as
            -- @checkIsProofPossibleForAllInputsOfTx@ of @dsproof_validate.cpp@
            let h = either (const 0) hashTypeOf (p2pkhSignature tx n coin.output)
             in if h .&. 0x40 == 0
                  then (False, False)
                  else go (unprotected || h .&. 0x80 /= 0 || h .&. 0x1f /= 1) rest
