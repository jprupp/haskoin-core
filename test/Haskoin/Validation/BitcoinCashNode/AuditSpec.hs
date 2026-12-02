{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE PatternSynonyms #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The cases of the audit of the port of Bitcoin Cash Node 29.2.0
-- (@doc\/validation\/audit-bitcoin-cash-node.md@): several hundred
-- transactions at the edges that the test vectors of the node do not reach,
-- each with the verdict that a real node gave for it.
--
-- = How a case is settled
--
-- A case is a transaction that spends coins of one funding transaction.
-- "Haskoin.Validation.BitcoinCashNode.AuditNodeSpec" funds them on a regtest
-- node and asks the node for its verdict on each, in its mempool
-- (@testmempoolaccept@) and in a block (@getblocktemplate@ in proposal
-- mode). The answers are kept in @data\/bchn_audit_verdicts.json@. This
-- module builds the same transactions on a chain of its own and holds the
-- library to the recorded answers, so the cases run without a node.
--
-- = How a script case pins its result
--
-- A reject reason says little about a script that the node accepts. So a
-- script case does not only run a script: the test first runs it with the
-- library, and has the input script push every item the library left on the
-- stack. The locking script then runs the script and compares each item it
-- leaves with the one pushed. The node accepts the spend only if its own
-- interpreter leaves the same stack, item for item, and when the library
-- fails the node must fail with the same error.
--
-- A cost case does the same for the budget of an input: it adds to a script
-- the padding that brings the cost the library counts to the limit exactly,
-- which the node must accept, and to one unit more, which it must refuse.
module Haskoin.Validation.BitcoinCashNode.AuditSpec
  ( spec,
    Case (..),
    cases,
    BlockCase (..),
    blockCases,
    planBlock,
    Verdict,
    verdictFile,
    readVerdicts,
    caseDigest,
    auditFunding,
    fundingFees,
    auditCoins,
    mempoolVerdictOf,
    blockVerdictOf,
    auditBlock,
  )
where

import Crypto.Secp256k1 (derivePubKey, exportPubKey, secKey)
import Data.Aeson (eitherDecodeFileStrict')
import Data.Bits qualified as Bits
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.Int (Int64)
import Data.List (isPrefixOf)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Word (Word32, Word64, Word8)
import Haskoin.Block.Common (Block (..), BlockHeader (..), BlockHeight, headerHash)
import Haskoin.Block.Headers (mineBlock)
import Haskoin.Crypto.Hash (Hash256, doubleSHA256, sha256)
import Haskoin.Network.Constants (bchRegTest)
import Haskoin.Network.Data (Network (..))
import Haskoin.Script.CashToken (NFToken (..), TokenCapability (..), TokenData (..), encodeTokenPrefix)
import Haskoin.Transaction.Common
  ( OutPoint (..),
    Tx (..),
    TxHash (..),
    TxIn (..),
    TxOut (..),
    hasWitness,
    nullOutPoint,
  )
import Haskoin.Util.Helpers (bsToInteger, encodeHex, integerToBS)
import Haskoin.Validation.BitcoinCashNode.Block (blockMerkleRoot, blockRejectReason, blockSubsidy, validateBlock)
import Haskoin.Validation.BitcoinCashNode.Interpreter
  ( OutputTokens (..),
    ScriptError (..),
    ScriptFlags,
    ScriptLimits (..),
    ScriptMetrics (..),
    ScriptOp (..),
    blockFlags,
    compositeOpCost,
    getScriptOp,
    scriptOps,
    signatureHash,
    standardFlags,
    txContext,
    unwrapScriptPubKey,
    verifyScript,
  )
import Haskoin.Validation.BitcoinCashNode.Interpreter.Eval (evalScript)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Metrics (emptyMetrics)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Number
  ( NumberSize (..),
    decodeNumber,
    encodeNumber,
    isMinimallyEncoded,
    minimallyEncode,
  )
import Haskoin.Validation.BitcoinCashNode.Interpreter.Opcode
import Haskoin.Validation.BitcoinCashNode.Interpreter.Script (pushDataScript)
import Haskoin.Validation.BitcoinCashNode.Policy (Policy (..), acceptToMemoryPool, defaultPolicy)
import Haskoin.Validation.BitcoinCashNode.ScenarioSpec
  ( blockAt,
    coinbaseAt,
    ctorOrder,
    p2pkhOf,
    pubOf,
    secretOf,
  )
import Haskoin.Validation.BitcoinCashNode.Transaction
  ( RejectCode (..),
    TxError (..),
    checkCoinbase,
    checkRegularTransaction,
    checkTxTokens,
    dosScore,
    isCoinbase,
    rejectCode,
    rejectReason,
    txId,
    txSize,
  )
import Haskoin.Validation.Common (ChainContext (..), Utxo (..))
import Test.Hspec (Spec, describe, it, runIO, shouldBe, shouldSatisfy)
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck
  ( Gen,
    arbitrary,
    choose,
    conjoin,
    counterexample,
    elements,
    forAll,
    frequency,
    listOf,
    oneof,
    property,
    resize,
    shuffle,
    vectorOf,
    (.&&.),
    (===),
    (==>),
  )

-- | What the node answers: 'Nothing' when it takes the transaction or the
-- block, or its reject reason (for the mempool, with the reject code in
-- front, as @testmempoolaccept@ prints it).
type Verdict = Maybe Text

-- | One case: the outputs of the funding transaction that it spends, given
-- the category of the tokens that the funding transaction creates, and the
-- transaction under test, given those coins.
data Case = Case
  { name :: !String,
    needs :: TxHash -> [TxOut],
    spend :: [(OutPoint, Utxo)] -> Tx,
    -- | the first coin is output 0 of a transaction of its own, so that
    -- the case can create a category of tokens
    genesis :: !Bool
  }

-- | The recorded verdicts of the node: for each case, the mempool and a
-- block.
verdictFile :: FilePath
verdictFile = "data/bchn_audit_verdicts.json"

readVerdicts :: IO (Map String (Verdict, Verdict, Maybe Text))
readVerdicts = either error id <$> eitherDecodeFileStrict' verdictFile

-- | What stands for the input scripts of the transaction of a case, as hex
-- of their SHA-256: the scripts hold what the library computed (the items
-- a script case pins, the padding of a cost case), so the same digest in
-- the run against the node and in the run without it says that the node
-- judged the transaction that the library makes today. The ids of the
-- funding transactions and the category of their tokens, which differ from
-- one chain to another, are replaced by constants first. 'Nothing' for a
-- case whose input scripts hold signatures, which sign those ids.
caseDigest :: [Tx] -> Case -> Tx -> Maybe Text
caseDigest funding c tx
  | any (`isPrefixOf` c.name) ["signature:", "multisig:"] = Nothing
  | otherwise = Just (encodeHex (hash32 (sha256 (B.concat (map (scrub . (.script)) tx.inputs)))))
  where
    variable =
      [hash32t (txId f) | f <- funding] <> [hash32t i.outpoint.hash | f <- take 1 funding, i <- take 1 f.inputs]
    scrub s = foldl replaceAll s variable
    replaceAll s needle = case B.breakSubstring needle s of
      (before, rest)
        | B.null rest -> before
        | otherwise -> before <> B.replicate 32 0xcc <> replaceAll (B.drop 32 rest) needle

-- The chain: a coinbase coin of key 0 at height 1, the funding transaction
-- in block 1402, the case in block 1403: above 1351, the last height at
-- which the regtest of the node starts a rule of today ('lateRules'), so
-- that every case meets the rules of today.

fundHeight, caseHeight :: BlockHeight
fundHeight = 1402
caseHeight = 1403

-- | The funding transactions, the first spending a coinbase coin of block
-- 1 that pays to the hash of key 0, and paying the 'needs' of every case.
-- Tokens are of the category of that coin. Each case of 'genesis' has a
-- transaction more, which moves its first coin to an output 0. The first
-- transaction is made again, with a little less change, until byte 7 of
-- its id suits 'witnessCase'.
auditFunding :: (OutPoint, Utxo) -> [Tx]
auditFunding (op, coin) = first : movers first
  where
    first = case filter suits (map attempt [0 .. 2000]) of
      tx : _ -> tx
      [] -> error "no funding transaction suits"
    suits :: Tx -> Bool
    suits tx = let b = B.index (hash32t (txId tx)) 7 in b >= 80 && b <= 200
    outs :: [TxOut]
    outs = concat [routed c (c.needs op.hash) | c <- slots]
    routed :: Slot -> [TxOut] -> [TxOut]
    routed c ns = case ns of
      n : rest | c.genesis -> TxOut (n.value + 2000) (ops [OP_1]) : rest
      _ -> ns
    attempt :: Word64 -> Tx
    attempt k =
      signInput0 (mkTx [op] (outs <> [TxOut (coin.output.value - sum (map (.value) outs) - 1000000 - k) (p2pkhOf 0)]))
    signInput0 :: Tx -> Tx
    signInput0 tx =
      let h = digest blockFlags tx [coin] 0 0x41 coin.output.script
       in setScripts [bytes (schnorrSig 0 h <> B.singleton 0x41) <> bytes (pubOf 0)] tx
    movers :: Tx -> [Tx]
    movers tx =
      [ mkTx [OutPoint (txId tx) k] [n, TxOut 0 (ops [OP_RETURN] <> bytes "to an output 0")]
      | (c, k) <- zip slots (offsets op.hash),
        c.genesis,
        n : _ <- [c.needs op.hash]
      ]

-- | The index of the first output of each case in the first funding
-- transaction.
offsets :: TxHash -> [Word32]
offsets category = scanl (+) 0 [fromIntegral (length (c.needs category)) | c <- slots]

hash32t :: TxHash -> ByteString
hash32t (TxHash h) = hash32 h

-- | The fees that the funding transactions pay.
fundingFees :: [Tx] -> Word64
fundingFees txs = 1000000 + 2000 * fromIntegral (length txs - 1)

-- | The coins of each case, then of each case of a block, from the funding
-- transactions.
auditCoins :: [Tx] -> [[(OutPoint, Utxo)]]
auditCoins txs = case txs of
  [] -> []
  first : movers -> go first movers (zip slots (offsets (category first)))
  where
    category :: Tx -> TxHash
    category tx = case tx.inputs of
      i : _ -> i.outpoint.hash
      [] -> error "no input"
    go :: Tx -> [Tx] -> [(Slot, Word32)] -> [[(OutPoint, Utxo)]]
    go _ _ [] = []
    go first movers ((c, k) : rest) =
      let outs = c.needs (category first)
          plain = [(OutPoint (txId first) j, Utxo o fundHeight False) | (j, o) <- zip [k ..] outs]
       in case (c.genesis, movers, plain) of
            (True, m : ms, _ : others) ->
              ([(OutPoint (txId m) 0, Utxo o fundHeight False) | o <- take 1 outs] <> others) : go first ms rest
            _ -> plain : go first movers rest

contextAt :: Integer -> ChainContext
contextAt mtp =
  ChainContext
    { height = caseHeight,
      medianTimePast = fromInteger mtp,
      -- the blocks of the node are all of one moment
      medianTimeAt = const (Just (fromInteger mtp))
    }

-- | The verdict of the library on a transaction for the mempool, as the
-- node prints its own.
mempoolVerdictOf :: Integer -> [(OutPoint, Utxo)] -> Tx -> Verdict
mempoolVerdictOf mtp coins tx =
  case acceptToMemoryPool defaultPolicy bchRegTest (contextAt mtp) (`lookup` coins) tx of
    Right _ -> Nothing
    Left e -> Just $ case rejectCode e of
      RejectNone -> rejectReason e
      code -> codeOf code <> ": " <> rejectReason e
  where
    codeOf = \case
      RejectInvalid -> "16"
      RejectNonstandard -> "64"
      RejectInsufficientFee -> "66"
      RejectDuplicate -> "18"
      RejectHighFee -> "256"
      RejectNone -> "0"

-- | Block 103 with the transaction, over a tip.
auditBlock :: BlockHeader -> [(OutPoint, Utxo)] -> Tx -> Block
auditBlock tip coins tx = blockAt bchRegTest tip caseHeight fee [tx]
  where
    paid = sum [maybe 0 (.output.value) (lookup x.outpoint coins) | x <- tx.inputs]
    spent = sum (map (.value) tx.outputs)
    fee = if paid >= spent then paid - spent else 0

-- | The verdict of the library on a block over the funding block.
blockVerdictOf :: Integer -> [(OutPoint, Utxo)] -> Block -> Verdict
blockVerdictOf mtp coins blk =
  either (Just . blockRejectReason) (const Nothing) $
    validateBlock bchRegTest (contextAt mtp) Nothing (`lookup` coins) blk

spec :: Spec
spec = do
  caseSpec
  propertySpec

caseSpec :: Spec
caseSpec = describe "the cases of the audit against Bitcoin Cash Node 29.2.0" $ do
  verdicts <- runIO readVerdicts
  let seed = (OutPoint (TxHash (sha256 ("audit" :: ByteString))) 0, Utxo (TxOut 5000000000 (p2pkhOf 0)) 1 True)
      funding = auditFunding seed
      mtp = 1700000000
  it "has a verdict of the node for every case, and no two cases of one name" $ do
    let names = [c.name | c <- cases] <> [b.name | b <- blockCases]
    filter (not . (`Map.member` verdicts)) names `shouldBe` []
    Map.size (Map.fromList [(n, ()) | n <- names]) `shouldBe` length names
  it "funds every case in a block that the library takes" $ do
    let blk = blockAt bchRegTest bchRegTest.genesisHeader fundHeight (fundingFees funding) funding
        ctx = ChainContext {height = fundHeight, medianTimePast = fromInteger mtp, medianTimeAt = const Nothing}
    either (Just . blockRejectReason) (const Nothing) (validateBlock bchRegTest ctx Nothing (`lookup` [seed]) blk)
      `shouldBe` Nothing
  it "gives the verdict of the node for every case, in the mempool and in a block" $ do
    let run :: (Case, [(OutPoint, Utxo)]) -> (String, (Verdict, Verdict, Maybe Text))
        run (c, coins) =
          let tx = c.spend coins
              blk = auditBlock bchRegTest.genesisHeader coins tx
           in (c.name, (mempoolVerdictOf mtp coins tx, blockVerdictOf mtp coins blk, caseDigest funding c tx))
        ours = map run (zip cases (auditCoins funding))
    [(n, v, Map.lookup n verdicts) | (n, v) <- ours, Map.lookup n verdicts /= Just v] `shouldBe` []
  it "takes a transaction with a witness for one with no input, as the node reads its bytes" $ do
    let coins = case auditCoins funding of
          first : _ -> first
          [] -> []
        tx = witnessCase.spend coins
        raw = runPutS (serialize tx)
    hasWitness tx `shouldBe` True
    runGetS deserialize raw `shouldBe` Right tx
    -- the node reads no input: the byte after the version
    B.index raw 4 `shouldBe` 0
    txId tx `shouldBe` TxHash (doubleSHA256 raw)
    txSize tx `shouldBe` B.length raw
    isCoinbase tx `shouldBe` False
    checkRegularTransaction tx `shouldBe` Left TxInputsEmpty
    checkCoinbase tx `shouldBe` Left TxNotCoinbase
    -- without its witness it is a transaction that the rules take
    checkRegularTransaction (tx {witness = []} :: Tx) `shouldBe` Right ()
    mempoolVerdictOf mtp coins (tx {witness = []} :: Tx) `shouldBe` Nothing
  it "gives the three checks of the context the class of the mempool, and that of a block" $ do
    map rejectCode [TxRelayNonFinal, TxRelayUndersize 64, TxRelayVersion 3]
      `shouldBe` [RejectNonstandard, RejectNonstandard, RejectNonstandard]
    map rejectCode [TxNonFinal, TxUndersize 64, TxVersion 3] `shouldBe` [RejectInvalid, RejectInvalid, RejectInvalid]
    map rejectReason [TxRelayNonFinal, TxRelayUndersize 64, TxRelayVersion 3]
      `shouldBe` map rejectReason [TxNonFinal, TxUndersize 64, TxVersion 3]
    map dosScore [TxRelayNonFinal, TxRelayUndersize 64, TxRelayVersion 3] `shouldBe` [0, 0, 0]
    let coin = (dummyOut, Utxo (TxOut fund (ops [OP_1])) fundHeight False)
        relaxed = defaultPolicy {requireStandard = False}
        tx = versioned 3 (mkTx [dummyOut] [pay (fund - feePaid)])
    acceptToMemoryPool relaxed bchRegTest (contextAt mtp) (`lookup` [coin]) tx
      `shouldSatisfy` (== Just (TxRelayVersion 3)) . either Just (const Nothing)
  it "gives the verdict of the node for every block" $ do
    let run :: (BlockCase, [(OutPoint, Utxo)]) -> (String, (Verdict, Verdict, Maybe Text))
        run (b, coins) =
          (b.name, (Nothing, blockVerdictOf mtp coins (planBlock bchRegTest.genesisHeader (b.plan coins)), Nothing))
        ours = map run (zip blockCases (drop (length cases) (auditCoins funding)))
    [(n, v, Map.lookup n verdicts) | (n, v) <- ours, Map.lookup n verdicts /= Just v] `shouldBe` []

-- Building blocks

fund, feePaid :: Word64
fund = 100000
feePaid = 30000

mkTx :: [OutPoint] -> [TxOut] -> Tx
mkTx ins outs =
  Tx
    { version = 2,
      inputs = [TxIn {outpoint = op, script = B.empty, sequence = 0xfffffffe} | op <- ins],
      outputs = outs,
      witness = [],
      locktime = 0
    }

-- | The transaction with another version.
versioned :: Word32 -> Tx -> Tx
versioned v (Tx _ ins outs wit lock) = Tx v ins outs wit lock

setScripts :: [ByteString] -> Tx -> Tx
setScripts scripts tx = tx {inputs = zipWith (\s (TxIn o _ q) -> TxIn o s q) (scripts <> repeat B.empty) tx.inputs}

-- | The minimal push of some bytes.
bytes :: ByteString -> ByteString
bytes d = case B.unpack d of
  [] -> B.singleton OP_0
  [b]
    | b >= 1 && b <= 16 -> B.singleton (OP_1 + b - 1)
    | b == 0x81 -> B.singleton OP_1NEGATE
  _ -> pushDataScript d

-- | The minimal push of a number.
num :: Integer -> ByteString
num = bytes . encodeNumber

ops :: [Word8] -> ByteString
ops = B.pack

hash32 :: Hash256 -> ByteString
hash32 = runPutS . serialize

p2sh32 :: ByteString -> ByteString
p2sh32 redeem = ops [OP_HASH256] <> bytes (hash32 (doubleSHA256 redeem)) <> ops [OP_EQUAL]

p2sh20 :: ByteString -> ByteString
p2sh20 redeem = ops [OP_HASH160] <> bytes (hash160 redeem) <> ops [OP_EQUAL]

-- | RIPEMD-160 of SHA-256, through the interpreter, which needs no context
-- for it.
hash160 :: ByteString -> ByteString
hash160 d = case dummyContext of
  Just ctx -> case evalScript blockFlags ctx 0 emptyMetrics [d] (ops [OP_HASH160]) of
    Right (h : _, _) -> h
    _ -> error "hash160"
  Nothing -> error "hash160"
  where
    dummyContext = txContext (mkTx [dummyOut] [TxOut 0 B.empty]) [TxOut 0 B.empty]

dummyOut :: OutPoint
dummyOut = OutPoint (TxHash (sha256 ("dummy" :: ByteString))) 7

digest :: ScriptFlags -> Tx -> [Utxo] -> Int -> Word32 -> ByteString -> Hash256
digest flags tx coins i hashType code = case txContext tx (map (.output) coins) of
  Just ctx -> fst (signatureHash ctx i code hashType flags)
  Nothing -> error "context"

orderN, fieldP :: Integer
orderN = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
fieldP = 2 ^ (256 :: Int) - 2 ^ (32 :: Int) - 977

word256 :: Integer -> ByteString
word256 v = let b = integerToBS (fromInteger v) in B.replicate (32 - B.length b) 0 <> b

powMod :: Integer -> Integer -> Integer -> Integer
powMod _ 0 _ = 1
powMod b p m
  | even p = let half = powMod b (p `div` 2) m in half * half `mod` m
  | otherwise = b * powMod b (p - 1) m `mod` m

-- | The x and y of the public key of a secret number.
pointOf :: Integer -> (Integer, Integer)
pointOf k =
  let p = exportPubKey False (derivePubKey (fromMaybe (error "secret") (secKey (word256 k))))
   in (bsToInteger (B.take 32 (B.drop 1 p)), bsToInteger (B.drop 33 p))

-- | A Schnorr signature of Bitcoin Cash by key n, without a hash type.
schnorrSig :: Int -> Hash256 -> ByteString
schnorrSig n h = word256 rx <> word256 ((k + e * x) `mod` orderN)
  where
    x = bsToInteger (secretOf n)
    m = hash32 h
    k0 = bsToInteger (hash32 (sha256 (secretOf n <> m))) `mod` orderN
    (rx, ry) = pointOf k0
    k = if powMod ry ((fieldP - 1) `div` 2) fieldP == 1 then k0 else orderN - k0
    e = bsToInteger (hash32 (sha256 (word256 rx <> pubOf n <> m))) `mod` orderN

-- | The DER form of an ECDSA signature.
der :: Integer -> Integer -> ByteString
der r s = B.pack [0x30, fromIntegral (B.length body)] <> body
  where
    body = int r <> int s
    int v =
      let raw = integerToBS (fromInteger v)
          padded = if maybe False ((>= 0x80) . fst) (B.uncons raw) then B.cons 0 raw else raw
       in B.pack [0x02, fromIntegral (B.length padded)] <> padded

-- | An ECDSA signature by a secret number with a nonce, low S or high S.
ecdsaWith :: Bool -> Integer -> Integer -> Hash256 -> ByteString
ecdsaWith highS x k h = der r (if highS then orderN - low else low)
  where
    z = bsToInteger (hash32 h)
    r = fst (pointOf k) `mod` orderN
    s0 = (z + r * x) * powMod k (orderN - 2) orderN `mod` orderN
    low = min s0 (orderN - s0)

-- | An ECDSA signature by key n, with a low S.
ecdsaSig :: Int -> Hash256 -> ByteString
ecdsaSig n h = ecdsaWith False x k h
  where
    x = bsToInteger (secretOf n)
    k = bsToInteger (hash32 (sha256 ("nonce" <> secretOf n <> hash32 h))) `mod` orderN

-- | A key and an ECDSA signature by it of a digest, whose DER form is 64
-- bytes long, the length of a Schnorr signature: r is the x of the point of
-- the nonce 1/2, 21 bytes long, s is a chosen number of 37 bytes, and the
-- key is the one that makes them a signature.
shortEcdsa :: Hash256 -> (ByteString, ByteString)
shortEcdsa h = (exportPubKey True (derivePubKey (fromMaybe (error "key") (secKey (word256 x)))), sig)
  where
    z = bsToInteger (hash32 h)
    k = (orderN + 1) `div` 2
    r = fst (pointOf k) `mod` orderN
    s = bsToInteger (B.cons 0x11 (B.replicate 36 0x22))
    x = (s * k - z) * powMod r (orderN - 2) orderN `mod` orderN
    sig
      | B.length (der r s) == 64 = der r s
      | otherwise = error "shortEcdsa"

-- Script cases

-- | A locking script as an output: bare when relay takes it (at most 201
-- bytes), else behind its 32-byte hash.
data Lock = Lock {output :: !ByteString, redeem :: !(Maybe ByteString)}

lockOf :: ByteString -> Lock
lockOf script
  | B.length script <= 201 = Lock script Nothing
  | otherwise = Lock (p2sh32 script) (Just script)

unlockOf :: Lock -> ByteString -> ByteString
unlockOf l pushes = pushes <> maybe B.empty bytes l.redeem

payOut :: TxOut
payOut = TxOut (fund - feePaid) (p2pkhOf 0)

-- | The padding that a script case pushes first, and that is left on the
-- stack at the end as the true value: its size buys the budget.
padding :: Int -> ByteString
padding n = B.replicate (max 1 n) 0x01

-- | The stack after a body runs over the padding and some items, top
-- first, by the library, with the flags of relay and no budget.
runBody :: Tx -> [Utxo] -> [ByteString] -> ByteString -> Maybe [ByteString]
runBody tx0 coins stack body = case txContext tx (map (.output) coins) of
  Just ctx -> either (const Nothing) (Just . fst) (evalScript blockFlags ctx 0 emptyMetrics stack body)
  Nothing -> Nothing
  where
    -- the budget of the run is that of a long input script: the real
    -- budget is that of the real spend
    tx = case tx0.inputs of
      TxIn o _ q : rest -> tx0 {inputs = TxIn o (B.replicate 9000 0) q : rest}
      [] -> tx0

-- | The comparisons after a body that leaves n items over n expected ones.
compares :: Int -> ByteString
compares n = B.concat [num (toInteger k) <> ops [OP_ROLL, OP_EQUALVERIFY] | k <- [n, n - 1 .. 1]]

-- | A case that runs a body, with a padding of some bytes in the input
-- script, and pins what the body leaves on the stack (see the header). The
-- extra coins and outputs let a body look at them.
scriptCaseWith ::
  String -> Int -> (TxHash -> [TxOut]) -> ([(OutPoint, Utxo)] -> Tx -> Tx) -> ByteString -> Case
scriptCaseWith name pad extra shape body = Case {name, needs, spend, genesis = False}
  where
    dummyCoins =
      [ (OutPoint dummyOut.hash k, Utxo o fundHeight False)
      | (k, o) <- zip [0 ..] (TxOut fund B.empty : extra (categoryOf []))
      ]
    dummyTx = shape dummyCoins (mkTx (map fst dummyCoins) [payOut])
    -- how many items the body leaves
    count = case runBody dummyTx (map snd dummyCoins) [padding pad] body of
      Just stack -> length stack - 1
      Nothing -> 0
    lock = lockOf (body <> compares count)
    needs category = TxOut fund lock.output : extra category
    spend coins =
      let tx0 = shape coins (mkTx (map fst coins) [payOut])
          us = map snd coins
          below = replicate count B.empty <> [padding pad]
          expected = case runBody tx0 us below body of
            Just stack -> reverse (take count stack)
            Nothing -> []
       in setScripts [unlockOf lock (bytes (padding pad) <> B.concat (map bytes expected))] tx0

scriptCase :: String -> ByteString -> Case
scriptCase name = scriptCaseWith name 1 (const []) (const id)

-- | A script case with a padding of 1200 bytes, for the scripts that work
-- on large items.
heavyCase :: String -> ByteString -> Case
heavyCase name = scriptCaseWith name 1200 (const []) (const id)

-- | A case that spends a locking script with an input script, as they are.
rawCase :: String -> ByteString -> ByteString -> Case
rawCase name lockScript unlock =
  Case
    { name,
      needs = const [TxOut fund lockScript],
      spend = \coins -> setScripts [unlock] (mkTx (map fst coins) [payOut]),
      genesis = False
    }

-- | A pair of cases around the budget of an input: a body that leaves the
-- stack as it found it, then a padding made in the script, sized so that
-- the cost the library counts is the limit exactly, or one more.
costCases :: String -> ScriptFlags -> ByteString -> [Case]
costCases name flags = costCasesWith name flags (\_ _ _ -> B.empty)

-- | 'costCases' for a body that checks signatures of the transaction: the
-- pushes that go first in the input script are made from the transaction,
-- its coins and the script that is signed. The signatures must be of one
-- length whatever they sign, as those of Schnorr are, for the cost to be
-- the one measured.
costCasesWith :: String -> ScriptFlags -> (Tx -> [Utxo] -> ByteString -> ByteString) -> ByteString -> [Case]
costCasesWith name flags prefix body =
  [ one (name <> ", at the budget") filler,
    one (name <> ", one over the budget") (filler + 1)
  ]
  where
    -- an item of 10,000 bytes made and dropped: it spends most of the budget
    burner = ops [OP_1] <> num 10000 <> ops [OP_NUM2BIN, OP_DROP]
    redeemOf :: Int -> Int -> ByteString
    redeemOf k m = ops [OP_DROP] <> body <> rep k burner <> ops [OP_1] <> num (toInteger m) <> ops [OP_NUM2BIN]
    unlockAt :: Int -> Int -> Int -> ByteString
    unlockAt p k m = bytes (padding p) <> bytes (redeemOf k m)
    spendAt :: Int -> Int -> Int -> [(OutPoint, Utxo)] -> Tx
    spendAt p k m coins =
      let tx = mkTx (map fst coins) [payOut]
       in setScripts [prefix tx (map snd coins) (redeemOf k m) <> unlockAt p k m] tx
    -- the cost without the filler, and the limit, with a padding of p bytes
    -- and k burners
    measure :: Int -> Int -> Maybe (Int64, Int64)
    measure p k = do
      let coin = (dummyOut, Utxo (TxOut fund (p2sh32 (redeemOf k 128))) fundHeight False)
          tx = spendAt p k 128 [coin]
      ctx <- txContext tx [(snd coin).output]
      m <- either (const Nothing) Just (verifyScript flags ctx 0)
      l <- m.limits
      return (compositeOpCost flags m - 128, l.opCostLimit)
    -- a burner costs about 5,600 more than the six bytes of it buy
    guess :: Int
    guess = maybe 0 (\(c, l) -> fromIntegral ((l - c) `div` 5600)) (measure 2 0)
    found =
      [ (q, k, fromIntegral (l - c))
      | k <- [max 0 (guess - 4) .. guess + 3],
        q <- [2, 9, 16, 23],
        Just (c, l) <- [measure q k],
        ok (l - c)
      ]
    (pad, burners, filler) = case found of
      x : _ -> x
      [] -> error ("no padding brings " <> name <> " to its budget")
    ok d = d >= 200 && d <= 9000
    one :: String -> Int -> Case
    one n m =
      Case
        { name = n,
          needs = const [TxOut fund (p2sh32 (redeemOf burners m))],
          spend = spendAt pad burners m,
          genesis = False
        }

-- Numbers made in a script

-- | The largest number: 2^79999 - 1, in 10,000 bytes.
bigMax :: ByteString
bigMax = ops [OP_0] <> num 9999 <> ops [OP_NUM2BIN, OP_INVERT] <> bytes "\x7f" <> ops [OP_CAT]

-- | 2^k.
pow2 :: Int -> ByteString
pow2 k = ops [OP_1] <> num (toInteger k) <> ops [OP_LSHIFTNUM]

-- | The size of the item on top and its SHA-256, in its place.
sizeAndHash :: ByteString
sizeAndHash = ops [OP_SIZE, OP_SWAP, OP_SHA256]

two63, two64 :: Integer
two63 = 2 ^ (63 :: Int)
two64 = 2 ^ (64 :: Int)

numberCases :: [Case]
numberCases =
  [ heavyCase "number: the largest plus one" (bigMax <> ops [OP_1ADD]),
    heavyCase "number: the largest minus one" (bigMax <> ops [OP_1SUB] <> sizeAndHash),
    heavyCase "number: the largest negated" (bigMax <> ops [OP_NEGATE] <> sizeAndHash),
    heavyCase "number: the smallest minus one" (bigMax <> ops [OP_NEGATE, OP_1SUB]),
    heavyCase "number: the smallest plus one" (bigMax <> ops [OP_NEGATE, OP_1ADD] <> sizeAndHash),
    heavyCase "number: the largest plus the largest" (bigMax <> ops [OP_DUP, OP_ADD]),
    heavyCase "number: the largest minus the largest" (bigMax <> ops [OP_DUP, OP_SUB]),
    heavyCase "number: the largest plus the smallest" (bigMax <> ops [OP_DUP, OP_NEGATE, OP_ADD]),
    heavyCase "number: the smallest minus the largest" (bigMax <> ops [OP_DUP, OP_NEGATE, OP_SWAP, OP_SUB]),
    heavyCase "number: the largest minus the smallest" (bigMax <> ops [OP_DUP, OP_NEGATE, OP_SUB]),
    heavyCase "number: the absolute value of the smallest" (bigMax <> ops [OP_NEGATE, OP_ABS] <> sizeAndHash),
    heavyCase "number: 2^39999 times 2^39999" (pow2 39999 <> ops [OP_DUP, OP_MUL] <> sizeAndHash),
    heavyCase "number: 2^40000 times 2^39999" (pow2 40000 <> pow2 39999 <> ops [OP_MUL]),
    heavyCase "number: 2^79998 times 2" (pow2 79998 <> ops [OP_2, OP_MUL]),
    heavyCase "number: 2^79998 times -1" (pow2 79998 <> ops [OP_1NEGATE, OP_MUL] <> sizeAndHash),
    heavyCase "number: the largest times the largest" (bigMax <> ops [OP_DUP, OP_MUL]),
    heavyCase "number: the largest times zero" (bigMax <> ops [OP_0, OP_MUL]),
    heavyCase "number: the largest divided by itself" (bigMax <> ops [OP_DUP, OP_DIV]),
    heavyCase "number: the smallest divided by -1" (bigMax <> ops [OP_NEGATE, OP_1NEGATE, OP_DIV] <> sizeAndHash),
    heavyCase "number: the largest modulo -1" (bigMax <> ops [OP_1NEGATE, OP_MOD]),
    heavyCase "number: the largest modulo 2^79998" (bigMax <> pow2 79998 <> ops [OP_MOD] <> sizeAndHash),
    heavyCase "number: the smallest modulo 2^79998" $
      bigMax <> ops [OP_NEGATE] <> pow2 79998 <> ops [OP_MOD] <> sizeAndHash,
    heavyCase "number: the largest divided by zero" (bigMax <> ops [OP_0, OP_DIV]),
    heavyCase "number: the largest modulo zero" (bigMax <> ops [OP_0, OP_MOD]),
    heavyCase "number: the largest compared with the smallest" $
      bigMax <> ops [OP_DUP, OP_NEGATE, OP_2DUP, OP_LESSTHAN, OP_ROT, OP_ROT, OP_2DUP, OP_MIN, OP_SIZE, OP_NIP]
        <> ops [OP_ROT, OP_ROT, OP_GREATERTHAN],
    heavyCase "number: a number of 10,000 bytes that is not minimal" $
      ops [OP_1] <> num 10000 <> ops [OP_NUM2BIN, OP_1ADD],
    heavyCase "number: BIN2NUM of 10,000 bytes that hold 1" $
      ops [OP_1] <> num 10000 <> ops [OP_NUM2BIN, OP_BIN2NUM],
    heavyCase "number: BIN2NUM of 10,000 bytes that hold -1" $
      ops [OP_1NEGATE] <> num 10000 <> ops [OP_NUM2BIN, OP_BIN2NUM],
    heavyCase "number: BIN2NUM of 10,000 bytes of zero with a sign" $
      ops [OP_0] <> num 9999 <> ops [OP_NUM2BIN] <> bytes "\x80" <> ops [OP_CAT, OP_BIN2NUM],
    heavyCase "number: BIN2NUM of the largest number" (bigMax <> ops [OP_BIN2NUM] <> sizeAndHash),
    heavyCase "number: NUM2BIN of the largest number to 10,000 bytes" $
      bigMax <> num 10000 <> ops [OP_NUM2BIN] <> sizeAndHash,
    heavyCase "number: NUM2BIN of the largest number to 9,999 bytes" (bigMax <> num 9999 <> ops [OP_NUM2BIN]),
    heavyCase "number: NUM2BIN to 10,001 bytes" (ops [OP_1] <> num 10001 <> ops [OP_NUM2BIN]),
    heavyCase "number: a count of 10,000 bytes for OP_PICK" (ops [OP_1] <> bigMax <> ops [OP_PICK]),
    heavyCase "number: a position of 10,000 bytes for OP_SPLIT" (ops [OP_1] <> bigMax <> ops [OP_SPLIT]),
    heavyCase "number: a size of 10,000 bytes for OP_NUM2BIN" (ops [OP_1] <> bigMax <> ops [OP_NUM2BIN]),
    heavyCase "number: OP_WITHIN at the largest numbers" $
      bigMax <> ops [OP_DUP, OP_NEGATE, OP_OVER, OP_WITHIN] <> bigMax <> ops [OP_DUP, OP_1SUB, OP_OVER, OP_WITHIN]
  ]
    <> [ scriptCase ("number: " <> show a <> " " <> label <> " " <> show b) (num a <> num b <> ops [op])
         | (label, op) <- [("divided by", OP_DIV), ("modulo", OP_MOD)],
           a <- [7, -7, two64 + 3, -(two64 + 3), two63 - 1, -(two63 - 1), two63, -two63],
           b <- [2, -2, two64 + 1, -(two64 + 1), -1, two63, -two63]
       ]
    <> [ scriptCase ("number: " <> label <> " around 2^63") body
         | (label, body) <-
             [ ("the largest of 8 bytes plus one", num (two63 - 1) <> ops [OP_1ADD]),
               ("the smallest of 8 bytes minus one", num (-(two63 - 1)) <> ops [OP_1SUB]),
               ("-2^63 negated", num (-two63) <> ops [OP_NEGATE]),
               ("-2^63 made by a subtraction, then negated", num (-(two63 - 1)) <> ops [OP_1SUB, OP_NEGATE]),
               ("the absolute value of -2^63", num (-two63) <> ops [OP_ABS]),
               ("-2^63 plus one", num (-two63) <> ops [OP_1ADD]),
               ("-2^63 divided by -1", num (-two63) <> ops [OP_1NEGATE, OP_DIV]),
               ("-2^63 modulo -1", num (-two63) <> ops [OP_1NEGATE, OP_MOD]),
               ("2^64 minus itself is zero", num two64 <> ops [OP_DUP, OP_SUB, OP_NOT]),
               ( "a small difference of large numbers",
                 num two64 <> num (two64 - 5) <> ops [OP_SUB, OP_5, OP_NUMEQUAL]
               ),
               ("a product over 64 bits", num (two63 - 1) <> ops [OP_DUP, OP_MUL]),
               ("a product of -1 and the smallest of 8 bytes", num (-(two63 - 1)) <> ops [OP_1NEGATE, OP_MUL]),
               ("the smaller of 2^63 and one less", num two63 <> num (two63 - 1) <> ops [OP_MIN]),
               ("the larger of -2^63 and one more", num (-two63) <> num (-(two63 - 1)) <> ops [OP_MAX]),
               ( "2^63 within 2^63 - 1 and 2^63 + 1",
                 num two63 <> num (two63 - 1) <> num (two63 + 1) <> ops [OP_WITHIN]
               ),
               ("2^63 is true", num two63 <> ops [OP_0NOTEQUAL]),
               ("2^63 and zero", num two63 <> ops [OP_0, OP_BOOLAND]),
               ("2^63 or zero", num two63 <> ops [OP_0, OP_BOOLOR])
             ]
       ]
    <> [ scriptCase ("number: " <> label) body
         | (label, body) <-
             [ ("1 in two bytes is no number", ops [OP_1, OP_2, OP_NUM2BIN, OP_1ADD]),
               ("negative zero is no number", bytes "\x80" <> ops [OP_1ADD]),
               ("BIN2NUM of negative zero", bytes "\x80" <> ops [OP_BIN2NUM]),
               ("BIN2NUM of -1 in three bytes", bytes "\x01\x00\x80" <> ops [OP_BIN2NUM]),
               ("BIN2NUM of 255 in three bytes", bytes "\xff\x00\x00" <> ops [OP_BIN2NUM]),
               ("BIN2NUM of -255 in four bytes", bytes "\xff\x00\x00\x80" <> ops [OP_BIN2NUM]),
               ("NUM2BIN of zero to no byte", ops [OP_0, OP_0, OP_NUM2BIN]),
               ("NUM2BIN of one to no byte", ops [OP_1, OP_0, OP_NUM2BIN]),
               ("NUM2BIN of negative zero to three bytes", bytes "\x80" <> ops [OP_3, OP_NUM2BIN]),
               ("NUM2BIN of -1 to two bytes", ops [OP_1NEGATE, OP_2, OP_NUM2BIN]),
               ("NUM2BIN of -255 to two bytes", num (-255) <> ops [OP_2, OP_NUM2BIN]),
               ("NUM2BIN of -255 to one byte", num (-255) <> ops [OP_1, OP_NUM2BIN]),
               ("NUM2BIN of a padded number to its minimal size", bytes "\x05\x00\x00\x80" <> ops [OP_1, OP_NUM2BIN]),
               ("NUM2BIN to a negative size", ops [OP_1, OP_1NEGATE, OP_NUM2BIN]),
               ("NUM2BIN to a size of nine bytes", ops [OP_1] <> num two64 <> ops [OP_NUM2BIN]),
               ("NUM2BIN to a size that is not minimal", ops [OP_1] <> bytes "\x02\x00" <> ops [OP_NUM2BIN]),
               ("OP_PICK of the depth", ops [OP_5, OP_6, OP_2, OP_PICK]),
               ("OP_PICK of the depth plus one", ops [OP_5, OP_6, OP_3, OP_PICK]),
               ("OP_ROLL of a negative count", ops [OP_5, OP_6, OP_1NEGATE, OP_ROLL]),
               ("OP_ROLL of a count of nine bytes", ops [OP_5, OP_6] <> num two64 <> ops [OP_ROLL]),
               ("OP_SPLIT at the end", bytes "abc" <> ops [OP_3, OP_SPLIT]),
               ("OP_SPLIT past the end", bytes "abc" <> ops [OP_4, OP_SPLIT]),
               ("OP_SPLIT at a negative position", bytes "abc" <> ops [OP_1NEGATE, OP_SPLIT]),
               ("OP_SPLIT at zero of nothing", ops [OP_0, OP_0, OP_SPLIT]),
               ( "OP_IF takes any true value",
                 ops [OP_2, OP_IF, OP_7, OP_ENDIF] <> bytes "\x00\x01" <> ops [OP_NOTIF, OP_8, OP_ENDIF]
               ),
               ("OP_IF takes negative zero as false", bytes "\x00\x80" <> ops [OP_IF, OP_7, OP_ELSE, OP_8, OP_ENDIF]),
               ("a lock time of five bytes", bytes "\xff\xff\xff\xff\x7f" <> ops [OP_CHECKLOCKTIMEVERIFY]),
               ("a lock time of six bytes", bytes "\xff\xff\xff\xff\xff\x7f" <> ops [OP_CHECKLOCKTIMEVERIFY]),
               ("a negative lock time", ops [OP_1NEGATE, OP_CHECKLOCKTIMEVERIFY]),
               ("a sequence with the disable flag", num (2 ^ (31 :: Int)) <> ops [OP_CHECKSEQUENCEVERIFY]),
               ( "a sequence of five bytes over the disable flag",
                 num (2 ^ (32 :: Int)) <> ops [OP_CHECKSEQUENCEVERIFY]
               ),
               ("a sequence above that of the input", num 5 <> ops [OP_CHECKSEQUENCEVERIFY]),
               ("a sequence of zero blocks", ops [OP_0, OP_CHECKSEQUENCEVERIFY]),
               ("a lock time of zero", ops [OP_0, OP_CHECKLOCKTIMEVERIFY])
             ]
       ]

-- | Shifts of numbers and of bytes, by every kind of count.
shiftCases :: [Case]
shiftCases =
  [ scriptCase (unwords ["shift:", label, show v, "by", show c]) (num v <> num c <> ops [op])
    | (label, op) <- [("OP_LSHIFTNUM", OP_LSHIFTNUM), ("OP_RSHIFTNUM", OP_RSHIFTNUM)],
      v <- [0, 1, -1, 3, -3, 255, -256, two63 - 1, -(two63 - 1), two64 + 5, -(two64 + 5)],
      c <- counts
  ]
    <> [ scriptCase (unwords ["shift:", label, show (B.unpack v), "by", show c]) (bytes v <> num c <> ops [op])
         | (label, op) <- [("OP_LSHIFTBIN", OP_LSHIFTBIN), ("OP_RSHIFTBIN", OP_RSHIFTBIN)],
           v <- blobs,
           c <- counts <> [9, 71, 72, 73, 135, 136, 137]
       ]
    <> [ heavyCase ("shift: " <> label) body
         | (label, body) <-
             [ ("1 left by 79,998", ops [OP_1] <> num 79998 <> ops [OP_LSHIFTNUM] <> sizeAndHash),
               ("1 left by 79,999", ops [OP_1] <> num 79999 <> ops [OP_LSHIFTNUM]),
               ("-1 left by 79,998", ops [OP_1NEGATE] <> num 79998 <> ops [OP_LSHIFTNUM] <> sizeAndHash),
               ("-1 left by 79,999", ops [OP_1NEGATE] <> num 79999 <> ops [OP_LSHIFTNUM]),
               ("3 left by 79,997", ops [OP_3] <> num 79997 <> ops [OP_LSHIFTNUM] <> sizeAndHash),
               ("3 left by 79,998", ops [OP_3] <> num 79998 <> ops [OP_LSHIFTNUM]),
               ("the largest left by 1", bigMax <> ops [OP_1, OP_LSHIFTNUM]),
               ("the largest left by 0", bigMax <> ops [OP_0, OP_LSHIFTNUM] <> sizeAndHash),
               ("the largest right by 79,998", bigMax <> num 79998 <> ops [OP_RSHIFTNUM]),
               ("the largest right by 79,999", bigMax <> num 79999 <> ops [OP_RSHIFTNUM]),
               ("the smallest right by 79,998", bigMax <> ops [OP_NEGATE] <> num 79998 <> ops [OP_RSHIFTNUM]),
               ("the smallest right by 79,999", bigMax <> ops [OP_NEGATE] <> num 79999 <> ops [OP_RSHIFTNUM]),
               ("the smallest right by 7", bigMax <> ops [OP_NEGATE, OP_7, OP_RSHIFTNUM] <> sizeAndHash),
               ("the largest right by itself", bigMax <> ops [OP_DUP, OP_RSHIFTNUM]),
               ("1 left by the largest", ops [OP_1] <> bigMax <> ops [OP_LSHIFTNUM]),
               ("0 left by the largest", ops [OP_0] <> bigMax <> ops [OP_LSHIFTNUM]),
               ("1 left by the smallest", ops [OP_1] <> bigMax <> ops [OP_NEGATE, OP_LSHIFTNUM]),
               ( "10,000 bytes that are no number, left by 0",
                 ops [OP_1] <> num 10000 <> ops [OP_NUM2BIN, OP_0, OP_LSHIFTNUM]
               ),
               ( "10,000 bytes that are no number, right by 0",
                 ops [OP_1] <> num 10000 <> ops [OP_NUM2BIN, OP_0, OP_RSHIFTNUM]
               ),
               ("10,000 bytes of bits left by 79,999", bigMax <> num 79999 <> ops [OP_LSHIFTBIN] <> sizeAndHash),
               ("10,000 bytes of bits left by 80,000", bigMax <> num 80000 <> ops [OP_LSHIFTBIN] <> sizeAndHash),
               ("10,000 bytes of bits right by 79,999", bigMax <> num 79999 <> ops [OP_RSHIFTBIN] <> sizeAndHash),
               ("10,000 bytes of bits right by 3", bigMax <> ops [OP_3, OP_RSHIFTBIN] <> sizeAndHash),
               ("10,000 bytes of bits left by 13", bigMax <> ops [OP_13, OP_LSHIFTBIN] <> sizeAndHash),
               ("bytes right by the largest", bytes "abc" <> bigMax <> ops [OP_RSHIFTBIN]),
               ("bytes left by the smallest", bytes "abc" <> bigMax <> ops [OP_NEGATE, OP_LSHIFTBIN])
             ]
       ]
    <> [ scriptCase ("shift: " <> label) body
         | (label, body) <-
             [ ("a count that is no number", ops [OP_1] <> bytes "\x01\x00" <> ops [OP_LSHIFTNUM]),
               ("a count of negative zero", ops [OP_1] <> bytes "\x80" <> ops [OP_RSHIFTNUM]),
               ("a value that is no number, by 0", bytes "\x01\x00" <> ops [OP_0, OP_LSHIFTNUM]),
               ("a value that is no number, by 1", bytes "\x01\x00" <> ops [OP_1, OP_RSHIFTNUM]),
               ("bytes by a count that is no number", bytes "abc" <> bytes "\x01\x00" <> ops [OP_LSHIFTBIN]),
               ("one item only for OP_LSHIFTNUM", ops [OP_DROP, OP_1, OP_LSHIFTNUM]),
               ("one item only for OP_RSHIFTBIN", ops [OP_DROP, OP_1, OP_RSHIFTBIN]),
               ("OP_INVERT of nothing", ops [OP_0, OP_INVERT]),
               ("OP_INVERT of bytes", bytes "\x00\xff\x0f" <> ops [OP_INVERT])
             ]
       ]
  where
    counts = [0, 1, 7, 8, 62, 63, 64, 65, 2 ^ (31 :: Int) - 1, 2 ^ (31 :: Int), two63, two64 + 1, -1, -(two64 + 1)]
    blobs = [B.empty, "\x80", "\x01", "\x81\x00\xff\x01\x80\x7f\x00\x01\x81", B.pack [1 .. 17]]

fn :: ByteString -> Integer -> ByteString
fn code ident = bytes code <> num ident <> ops [OP_DEFINE]

call :: Integer -> ByteString
call ident = num ident <> ops [OP_INVOKE]

rep :: Int -> ByteString -> ByteString
rep n = B.concat . replicate n

-- | Conditions, loops and functions.
controlCases :: [Case]
controlCases =
  [ scriptCase ("control: " <> label) body
    | (label, body) <-
        [ ("an undefined opcode in a branch not taken", ops [OP_0, OP_IF, 0xd4, 0xff, OP_RESERVED, OP_VER, OP_ENDIF]),
          ("OP_RETURN in a branch not taken", ops [OP_0, OP_IF, OP_RETURN, OP_ENDIF]),
          ("a loop in a branch not taken", ops [OP_0, OP_IF, OP_BEGIN, OP_UNTIL, OP_ENDIF]),
          ("a loop opened in a branch not taken and not closed", ops [OP_0, OP_IF, OP_BEGIN, OP_ENDIF]),
          ("OP_UNTIL alone in a branch not taken", ops [OP_0, OP_IF, OP_UNTIL, OP_ENDIF]),
          ("OP_UNTIL alone", ops [OP_1, OP_UNTIL]),
          ("a loop that is not closed", ops [OP_BEGIN, OP_1]),
          ("a condition closed inside a loop", ops [OP_1, OP_IF, OP_BEGIN, OP_ENDIF, OP_1, OP_UNTIL]),
          ("OP_ELSE inside a loop of a condition", ops [OP_1, OP_IF, OP_BEGIN, OP_ELSE, OP_1, OP_UNTIL, OP_ENDIF]),
          ("a condition opened in a loop and closed after it", ops [OP_BEGIN, OP_1, OP_IF, OP_1, OP_UNTIL, OP_ENDIF]),
          ("a loop closed in a branch not taken", ops [OP_BEGIN, OP_0, OP_IF, OP_UNTIL, OP_ENDIF]),
          ( "a loop whose end is in a branch not taken",
            ops [OP_BEGIN, OP_0, OP_IF, OP_1, OP_UNTIL, OP_ELSE, OP_1, OP_UNTIL, OP_ENDIF]
          ),
          ("a loop of five turns", ops [OP_0, OP_BEGIN, OP_1ADD, OP_DUP, OP_5, OP_NUMEQUAL, OP_UNTIL]),
          ( "a loop with a condition inside",
            ops [OP_0, OP_BEGIN, OP_1ADD, OP_DUP, OP_3, OP_GREATERTHAN, OP_IF]
              <> ops [OP_1, OP_ELSE, OP_0, OP_ENDIF, OP_UNTIL]
          ),
          ( "two nested loops",
            ops [OP_0, OP_BEGIN, OP_0, OP_BEGIN, OP_1ADD, OP_DUP, OP_3]
              <> ops [OP_NUMEQUAL, OP_UNTIL, OP_ADD, OP_DUP, OP_9, OP_NUMEQUAL, OP_UNTIL]
          ),
          ("OP_UNTIL with nothing on the stack", ops [OP_DROP, OP_BEGIN, OP_UNTIL]),
          ("a loop that never ends", ops [OP_BEGIN, OP_0, OP_UNTIL]),
          ("a loop that fills the stack", ops [OP_BEGIN, OP_1, OP_0, OP_UNTIL]),
          ("a loop that fills the alternate stack", ops [OP_BEGIN, OP_1, OP_TOALTSTACK, OP_0, OP_UNTIL]),
          ("100 loops nested", rep 100 (ops [OP_BEGIN]) <> rep 100 (ops [OP_1, OP_UNTIL])),
          ("101 loops nested", rep 101 (ops [OP_BEGIN]) <> rep 101 (ops [OP_1, OP_UNTIL])),
          ("100 conditions nested", rep 100 (ops [OP_1, OP_IF]) <> rep 100 (ops [OP_ENDIF])),
          ("101 conditions nested", rep 101 (ops [OP_1, OP_IF]) <> rep 101 (ops [OP_ENDIF])),
          ("101 conditions nested, not taken", ops [OP_0] <> rep 101 (ops [OP_IF]) <> rep 101 (ops [OP_ENDIF])),
          ( "50 conditions in 50 loops",
            rep 50 (ops [OP_BEGIN, OP_1, OP_IF]) <> rep 50 (ops [OP_ENDIF, OP_1, OP_UNTIL])
          ),
          ( "51 conditions in 50 loops",
            rep 50 (ops [OP_BEGIN, OP_1, OP_IF]) <> ops [OP_1, OP_IF, OP_ENDIF]
              <> rep 50 (ops [OP_ENDIF, OP_1, OP_UNTIL])
          ),
          ( "a call under 99 conditions",
            fn (ops [OP_7]) 0 <> rep 99 (ops [OP_1, OP_IF]) <> call 0 <> rep 99 (ops [OP_ENDIF])
          ),
          ( "a call under 100 conditions",
            fn (ops [OP_7]) 0 <> rep 100 (ops [OP_1, OP_IF]) <> call 0 <> rep 100 (ops [OP_ENDIF])
          ),
          ( "a condition in a call under 98 conditions",
            fn (ops [OP_1, OP_IF, OP_7, OP_ENDIF]) 0 <> rep 98 (ops [OP_1, OP_IF]) <> call 0
              <> rep 98 (ops [OP_ENDIF])
          ),
          ( "a condition in a call under 99 conditions",
            fn (ops [OP_1, OP_IF, OP_7, OP_ENDIF]) 0 <> rep 99 (ops [OP_1, OP_IF]) <> call 0
              <> rep 99 (ops [OP_ENDIF])
          ),
          ( "a loop in a call in a call under 97 conditions",
            fn (ops [OP_BEGIN, OP_1, OP_UNTIL]) 0 <> fn (call 0) 1 <> rep 97 (ops [OP_1, OP_IF]) <> call 1
              <> rep 97 (ops [OP_ENDIF])
          ),
          ( "a loop in a call in a call under 98 conditions",
            fn (ops [OP_BEGIN, OP_1, OP_UNTIL]) 0 <> fn (call 0) 1 <> rep 98 (ops [OP_1, OP_IF]) <> call 1
              <> rep 98 (ops [OP_ENDIF])
          ),
          ("a function that calls itself for ever", fn (call 0) 0 <> call 0),
          ( "a function that counts down by calling itself",
            fn (ops [OP_1SUB, OP_DUP, OP_IF] <> call 0 <> ops [OP_ENDIF]) 0 <> num 90 <> call 0
          ),
          ( "a function that counts down 100 calls deep",
            fn (ops [OP_1SUB, OP_DUP, OP_IF] <> call 0 <> ops [OP_ENDIF]) 0 <> num 100 <> call 0
          ),
          ( "a function that counts down 101 calls deep",
            fn (ops [OP_1SUB, OP_DUP, OP_IF] <> call 0 <> ops [OP_ENDIF]) 0 <> num 101 <> call 0
          ),
          ( "a function with an empty identifier and one of a zero byte",
            fn (ops [OP_7]) 0 <> bytes (ops [OP_8]) <> bytes "\x00" <> ops [OP_DEFINE] <> call 0 <> bytes "\x00"
              <> ops [OP_INVOKE]
          ),
          ( "an identifier of seven bytes",
            bytes (ops [OP_7]) <> bytes "1234567" <> ops [OP_DEFINE] <> bytes "1234567" <> ops [OP_INVOKE]
          ),
          ("an identifier of eight bytes defined", bytes (ops [OP_7]) <> bytes "12345678" <> ops [OP_DEFINE]),
          ("an identifier of eight bytes called", bytes "12345678" <> ops [OP_INVOKE]),
          ("a function defined twice", fn (ops [OP_7]) 1 <> fn (ops [OP_7]) 1),
          ( "a function defined in a loop",
            ops [OP_0, OP_BEGIN] <> fn (ops [OP_7]) 1 <> ops [OP_1ADD, OP_DUP, OP_2, OP_NUMEQUAL, OP_UNTIL]
          ),
          ( "a function defined in a branch not taken",
            ops [OP_0, OP_IF] <> fn (ops [OP_7]) 1 <> ops [OP_ENDIF] <> call 1
          ),
          ("a function that is not defined", call 1),
          ("a call in a branch not taken", ops [OP_0, OP_IF] <> call 1 <> ops [OP_ENDIF]),
          ("OP_DEFINE with one item", ops [OP_DROP, OP_1, OP_DEFINE]),
          ("OP_INVOKE with no item", ops [OP_DROP, OP_INVOKE]),
          ("an empty function", fn B.empty 1 <> call 1 <> call 1),
          ("a function that ends inside a push", fn (ops [OP_7, 0x05, 0x01]) 1 <> ops [OP_9] <> call 1),
          ("a function that ends inside a push, not called", fn (ops [OP_7, 0x05, 0x01]) 1 <> ops [OP_9]),
          ("a function with a condition left open", fn (ops [OP_1, OP_IF, OP_7]) 1 <> call 1 <> ops [OP_ENDIF]),
          ("a function that closes the condition of its caller", fn (ops [OP_ENDIF]) 1 <> ops [OP_1, OP_IF] <> call 1),
          ("a function that ends the loop of its caller", fn (ops [OP_1, OP_UNTIL]) 1 <> ops [OP_BEGIN] <> call 1),
          ("a function with a loop left open", fn (ops [OP_BEGIN, OP_7]) 1 <> call 1 <> ops [OP_1, OP_UNTIL]),
          ("a function that returns", fn (ops [OP_RETURN]) 1 <> call 1),
          ("a function that fails a verification", fn (ops [OP_0, OP_VERIFY]) 1 <> call 1),
          ("a function with an undefined opcode", fn (ops [0xd4]) 1 <> call 1),
          ( "a function that uses the alternate stack",
            fn (ops [OP_TOALTSTACK]) 1 <> ops [OP_7] <> call 1 <> ops [OP_FROMALTSTACK, OP_FROMALTSTACK]
          ),
          ("a function that defines a function", fn (fn (ops [OP_9]) 2) 1 <> call 1 <> call 2),
          ( "a function called in a loop",
            fn (ops [OP_1ADD]) 1 <> ops [OP_0, OP_BEGIN] <> call 1 <> ops [OP_DUP, OP_4, OP_NUMEQUAL, OP_UNTIL]
          ),
          ( "the active code of a function, after a separator",
            fn (ops [OP_1, OP_CODESEPARATOR, OP_ACTIVEBYTECODE]) 1 <> call 1
              <> ops [OP_ACTIVEBYTECODE, OP_SIZE, OP_NIP]
          ),
          ( "the active code after a separator in a branch not taken",
            ops [OP_0, OP_IF, OP_CODESEPARATOR, OP_ENDIF, OP_ACTIVEBYTECODE, OP_SIZE, OP_NIP]
          ),
          ( "an identifier that is the number -1",
            fn (ops [OP_7]) (-1) <> call (-1) <> bytes "\x81" <> ops [OP_INVOKE]
          ),
          ("a function made of the stack", ops [OP_7, OP_8, OP_CAT] <> ops [OP_1, OP_DEFINE] <> call 1),
          ("OP_VERIFY of negative zero", bytes "\x00\x00\x80" <> ops [OP_VERIFY]),
          ("OP_IFDUP of negative zero", bytes "\x00\x80" <> ops [OP_IFDUP]),
          ("OP_NOT of a number of 9 bytes", num two64 <> ops [OP_NOT]),
          ("OP_CAT to nothing", ops [OP_0, OP_0, OP_CAT]),
          ("OP_REVERSEBYTES", bytes "abc" <> ops [OP_REVERSEBYTES] <> ops [OP_0, OP_REVERSEBYTES]),
          ("bit operations on unequal sizes", bytes "ab" <> bytes "abc" <> ops [OP_XOR]),
          ("bit operations on nothing", ops [OP_0, OP_0, OP_AND]),
          ( "OP_2ROT and its friends",
            ops [OP_1, OP_2, OP_3, OP_4, OP_5, OP_6, OP_2ROT]
              <> ops [OP_2SWAP, OP_2OVER, OP_ROT, OP_TUCK, OP_NIP, OP_3DUP]
          ),
          ("OP_DEPTH counts what is below", ops [OP_DEPTH, OP_DEPTH]),
          ( "an opcode that was disabled, in a branch not taken",
            ops [OP_0, OP_IF, OP_INVERT, OP_LSHIFTNUM, OP_RSHIFTBIN, OP_ENDIF]
          )
        ]
  ]
    <> [ scriptCaseWith ("control: " <> label) 1500 (const []) (const id) body
         | (label, body) <-
             [ ("999 functions and one item", manyFunctions 999),
               ("1000 functions and one item", manyFunctions 1000),
               ( "a stack of 1000 items",
                 ops [OP_1, OP_BEGIN, OP_DUP, OP_DEPTH] <> num 1000 <> ops [OP_NUMEQUAL, OP_UNTIL]
                   <> rep 499 (ops [OP_2DROP]) <> ops [OP_DROP]
               ),
               ( "a stack of 1001 items",
                 ops [OP_1, OP_BEGIN, OP_DUP, OP_DEPTH] <> num 1001 <> ops [OP_NUMEQUAL, OP_UNTIL]
               ),
               ("OP_CAT to 10,000 bytes", ops [OP_1] <> num 5000 <> ops [OP_NUM2BIN, OP_DUP, OP_CAT] <> sizeAndHash),
               ("OP_CAT to 10,001 bytes", ops [OP_1] <> num 5000 <> ops [OP_NUM2BIN, OP_DUP, OP_1, OP_CAT, OP_CAT]),
               ( "a function of 10,000 bytes",
                 ops [OP_NOP, OP_NOP] <> num 5000 <> ops [OP_NUM2BIN, OP_DUP, OP_CAT]
                   <> ops [OP_1, OP_DEFINE, OP_1, OP_INVOKE]
               )
             ]
       ]
  where
    -- define the functions 1 to n in a loop, each of the code OP_NOP
    manyFunctions :: Integer -> ByteString
    manyFunctions n =
      ops [OP_0, OP_BEGIN, OP_1ADD] <> bytes (ops [OP_NOP]) <> ops [OP_OVER, OP_DEFINE, OP_DUP] <> num n
        <> ops [OP_NUMEQUAL, OP_UNTIL, OP_DROP]

-- Introspection

tokenOut :: Word64 -> TokenData -> ByteString -> TxOut
tokenOut v t s = TxOut v (fromMaybe (error "token") (encodeTokenPrefix t) <> s)

nft :: TokenCapability -> ByteString -> Maybe NFToken
nft c commitment = Just (NFToken c commitment)

-- | The coins a case of introspection spends besides its own: tokens of
-- each kind, each locked by @OP_1@.
introCoins :: TxHash -> [TxOut]
introCoins category =
  [ tokenOut 3000 (TokenData category 1000 (nft MintingCapability (B.replicate 128 0xaa))) (ops [OP_1]),
    tokenOut 3000 (TokenData category 0 (nft NoCapability B.empty)) (ops [OP_1]),
    tokenOut 3000 (TokenData category 7 Nothing) (ops [OP_1]),
    tokenOut 3000 (TokenData category 0 (nft MutableCapability "m")) (ops [OP_1]),
    TxOut 3000 (ops [OP_1])
  ]

-- | The transaction of a case of introspection: version 1, a lock time,
-- tokens of each kind in its outputs, of the category of the coins, and a
-- data output.
introShape :: [(OutPoint, Utxo)] -> Tx -> Tx
introShape coins tx =
  tx
    { version = 1,
      locktime = 77,
      outputs =
        [ TxOut 50000 (p2pkhOf 0),
          tokenOut 3000 (TokenData category 900 (nft MutableCapability (B.replicate 40 0xbb))) (p2pkhOf 1),
          tokenOut 3000 (TokenData category 107 Nothing) (p2pkhOf 2),
          tokenOut 3000 (TokenData category 0 (nft NoCapability B.empty)) (p2pkhOf 3),
          tokenOut 3000 (TokenData category 0 (nft MintingCapability "x")) (p2pkhOf 4),
          TxOut 0 (ops [OP_RETURN] <> bytes "audit")
        ]
    }
  where
    category = categoryOf coins

-- | The category of the tokens among some coins, or one made up when
-- there is none.
categoryOf :: [(OutPoint, Utxo)] -> TxHash
categoryOf coins = case [t.category | (_, u) <- coins, (Tokens t, _) <- [unwrapScriptPubKey u.output.script]] of
  c : _ -> c
  [] -> TxHash (sha256 ("no category" :: ByteString))

introCases :: [Case]
introCases =
  [ introCase (unwords ["introspection:", label, "of", show i]) (num i <> ops [op])
    | (label, op) <- unary,
      i <- [-1, 0, 1, 2, 3, 4, 5, 6, 7]
  ]
    <> [ introCase ("introspection: " <> label) body
         | (label, body) <-
             [ ( "the opcodes without an argument",
                 ops [OP_INPUTINDEX, OP_TXVERSION, OP_TXINPUTCOUNT, OP_TXOUTPUTCOUNT, OP_TXLOCKTIME]
               ),
               ("the active code", ops [OP_ACTIVEBYTECODE, OP_SIZE, OP_NIP]),
               ("an index of nine bytes", num two64 <> ops [OP_UTXOVALUE]),
               ("an index that is no number", bytes "\x01\x00" <> ops [OP_OUTPUTVALUE]),
               ("no index", ops [OP_DROP, OP_OUTPUTVALUE])
             ]
       ]
  where
    unary =
      [ ("OP_UTXOVALUE", OP_UTXOVALUE),
        ("OP_UTXOBYTECODE", OP_UTXOBYTECODE),
        ("OP_OUTPOINTINDEX", OP_OUTPOINTINDEX),
        ("OP_INPUTBYTECODE", OP_INPUTBYTECODE),
        ("OP_INPUTSEQUENCENUMBER", OP_INPUTSEQUENCENUMBER),
        ("OP_OUTPUTVALUE", OP_OUTPUTVALUE),
        ("OP_OUTPUTBYTECODE", OP_OUTPUTBYTECODE),
        ("OP_UTXOTOKENCATEGORY", OP_UTXOTOKENCATEGORY),
        ("OP_UTXOTOKENCOMMITMENT", OP_UTXOTOKENCOMMITMENT),
        ("OP_UTXOTOKENAMOUNT", OP_UTXOTOKENAMOUNT),
        ("OP_OUTPUTTOKENCATEGORY", OP_OUTPUTTOKENCATEGORY),
        ("OP_OUTPUTTOKENCOMMITMENT", OP_OUTPUTTOKENCOMMITMENT),
        ("OP_OUTPUTTOKENAMOUNT", OP_OUTPUTTOKENAMOUNT),
        ("OP_OUTPOINTTXHASH", OP_OUTPOINTTXHASH)
      ]
    introCase name = scriptCaseWith name 1 introCoins introShape

-- Signatures

-- | A case whose input scripts are made from the transaction.
signedCase :: String -> (TxHash -> [TxOut]) -> ([(OutPoint, Utxo)] -> Tx) -> (Signer -> [ByteString]) -> Case
signedCase name needs shape unlocks =
  Case
    { name,
      needs,
      spend = \coins ->
        let tx = shape coins
            signer schnorr key hashType i code =
              let h = digest standardFlags tx (map snd coins) i (fromIntegral hashType) code
               in (if schnorr then schnorrSig key h else ecdsaSig key h) <> B.singleton hashType
         in setScripts (unlocks signer) tx,
      genesis = False
    }

-- | Sign with Schnorr or ECDSA, by a key, with a hash type, for an input
-- and its script code.
type Signer = Bool -> Int -> Word8 -> Int -> ByteString -> ByteString

p2pk :: Int -> ByteString
p2pk n = bytes (pubOf n) <> ops [OP_CHECKSIG]

anyone :: TxOut
anyone = TxOut 20000 (ops [OP_1])

twoOutputs :: [(OutPoint, Utxo)] -> Tx
twoOutputs coins = mkTx (map fst coins) [TxOut 40000 (p2pkhOf 1), TxOut 40000 (p2pkhOf 2)]

hashTypes :: [Word8]
hashTypes =
  [0x41, 0x42, 0x43, 0xc1, 0xc2, 0xc3, 0x61, 0x62, 0x63, 0xe1, 0xe3]
    <> [0x01, 0x21, 0x40, 0x44, 0x5f, 0x60, 0x00, 0x81, 0x7f]

sigHashCases :: [Case]
sigHashCases =
  [ signedCase
      (unwords ["signature:", kind, "with the hash type", show t, "by", if schnorr then "Schnorr" else "ECDSA"])
      needs
      shape
      (unlock t schnorr)
    | t <- hashTypes,
      schnorr <- [False, True],
      (kind, needs, shape, unlock) <- kinds
  ]
    <> [ signedCase ("signature: " <> label) (const [TxOut fund lockScript]) onePayment unlock
         | (label, lockScript, unlock) <- others
       ]
    <> [ Case
           { name = "signature: an ECDSA signature of 64 bytes in " <> label,
             needs = const [TxOut fund lockScript],
             spend = \coins ->
               let tx = mkTx (map fst coins) [payOut]
                   (pub, sig) = shortEcdsa (digest standardFlags tx (map snd coins) 0 0x41 lockScript)
                in setScripts [unlock (sig <> "\x41") pub] tx,
             genesis = False
           }
         | (label, lockScript, unlock) <- shorts
       ]
    <> [ rawCase ("signature: OP_CHECKDATASIG " <> label) (lockScript <> ops tailOps) (ops [OP_1])
         | (label, lockScript, tailOps) <- dataSigs
       ]
  where
    onePayment coins = mkTx (map fst coins) [payOut]
    kinds ::
      [ ( String,
          TxHash -> [TxOut],
          [(OutPoint, Utxo)] -> Tx,
          Word8 -> Bool -> Signer -> [ByteString]
        )
      ]
    kinds =
      [ ( "first of two inputs",
          const [TxOut fund (p2pk 0), anyone],
          twoOutputs,
          \t m sign -> [bytes (sign m 0 t 0 (p2pk 0))]
        ),
        ( "second of two inputs, with one output",
          const [anyone, TxOut fund (p2pk 0)],
          \coins -> mkTx (map fst coins) [TxOut 80000 (p2pkhOf 1)],
          \t m sign -> [B.empty, bytes (sign m 0 t 1 (p2pk 0))]
        ),
        ( "a coin with tokens",
          \c -> [tokenOut fund (TokenData c 5 (nft MutableCapability "sig")) (p2pk 0), anyone],
          \coins ->
            mkTx
              (map fst coins)
              [ tokenOut 40000 (TokenData (categoryOf coins) 5 (nft MutableCapability "sig")) (p2pkhOf 1),
                TxOut 40000 (p2pkhOf 2)
              ],
          \t m sign -> [bytes (sign m 0 t 0 (p2pk 0))]
        )
      ]
    separated = ops [OP_NOP, OP_CODESEPARATOR] <> p2pk 0
    inFunction = fn (p2pk 0) 1 <> call 1
    keyScript k = bytes k <> ops [OP_CHECKSIG]
    others :: [(String, ByteString, Signer -> [ByteString])]
    others =
      [ ("after a code separator", separated, \sign -> [bytes (sign True 0 0x41 0 (p2pk 0))]),
        ("of the whole script, with a code separator", separated, \sign -> [bytes (sign True 0 0x41 0 separated)]),
        ("in a function, of the code of the function", inFunction, \sign -> [bytes (sign True 0 0x41 0 (p2pk 0))]),
        ("in a function, of the code of the script", inFunction, \sign -> [bytes (sign True 0 0x41 0 inFunction)]),
        ("an empty signature", p2pk 0, const [ops [OP_0]]),
        ("an empty signature, negated", p2pk 0 <> ops [OP_NOT], const [ops [OP_0]]),
        ("a signature by another key", p2pk 0, \sign -> [bytes (sign True 1 0x41 0 (p2pk 0))]),
        ("an ECDSA signature by another key", p2pk 0, \sign -> [bytes (sign False 1 0x41 0 (p2pk 0))]),
        ( "a Schnorr signature without its hash type",
          p2pk 0,
          \sign -> [bytes (B.take 64 (sign True 0 0x41 0 (p2pk 0)))]
        ),
        ( "an ECDSA signature with a byte added",
          p2pk 0,
          \sign -> [bytes (let g = sign False 0 0x41 0 (p2pk 0) in B.init g <> "\x00\x41")]
        ),
        ( "an uncompressed key",
          keyScript (uncompressed 0),
          \sign -> [bytes (sign True 0 0x41 0 (keyScript (uncompressed 0)))]
        ),
        ("a hybrid key", keyScript (hybrid 0), \sign -> [bytes (sign True 0 0x41 0 (keyScript (hybrid 0)))]),
        ( "a key of 32 bytes",
          keyScript (B.drop 1 (pubOf 0)),
          \sign -> [bytes (sign True 0 0x41 0 (p2pk 0))]
        ),
        ("a key of 32 bytes and no signature", keyScript (B.drop 1 (pubOf 0)) <> ops [OP_NOT], const [ops [OP_0]])
      ]
    oneOfOne = ops [OP_1, OP_SWAP, OP_1, OP_CHECKMULTISIG]
    shorts :: [(String, ByteString, ByteString -> ByteString -> ByteString)]
    shorts =
      [ ("OP_CHECKSIG", ops [OP_CHECKSIG], \sig pub -> bytes sig <> bytes pub),
        ("OP_CHECKMULTISIG", oneOfOne, \sig pub -> ops [OP_0] <> bytes sig <> bytes pub),
        ("OP_CHECKMULTISIG with a field of bits", oneOfOne, \sig pub -> bytes "\x01" <> bytes sig <> bytes pub)
      ]
    msg = "a message" :: ByteString
    h = sha256 msg
    (shortPub, shortSig) = shortEcdsa h
    highS = ecdsaWith True (bsToInteger (secretOf 0)) 12345 h
    data3 sig m pub = ops [OP_DROP] <> bytes sig <> bytes m <> bytes pub
    dataSigs :: [(String, ByteString, [Word8])]
    dataSigs =
      [ ("of an ECDSA signature", data3 (ecdsaSig 0 h) msg (pubOf 0), [OP_CHECKDATASIG]),
        ("of a Schnorr signature", data3 (schnorrSig 0 h) msg (pubOf 0), [OP_CHECKDATASIG]),
        ("of a Schnorr signature of another message", data3 (schnorrSig 0 h) "other" (pubOf 0), [OP_CHECKDATASIG]),
        ("of no signature", data3 B.empty msg (pubOf 0), [OP_CHECKDATASIG, OP_NOT]),
        ("of no signature, verified", data3 B.empty msg (pubOf 0), [OP_CHECKDATASIGVERIFY, OP_1]),
        ("of an ECDSA signature of 64 bytes", data3 shortSig msg shortPub, [OP_CHECKDATASIG]),
        ("of an ECDSA signature with a high S", data3 highS msg (pubOf 0), [OP_CHECKDATASIG]),
        ("of a signature with a hash type", data3 (ecdsaSig 0 h <> "\x41") msg (pubOf 0), [OP_CHECKDATASIG]),
        ("of an empty message", data3 (schnorrSig 0 (sha256 B.empty)) B.empty (pubOf 0), [OP_CHECKDATASIG]),
        ("with a hybrid key", data3 (schnorrSig 0 h) msg (hybrid 0), [OP_CHECKDATASIG]),
        ("with an uncompressed key", data3 (schnorrSig 0 h) msg (uncompressed 0), [OP_CHECKDATASIG]),
        ("with no key and no signature", data3 B.empty msg B.empty, [OP_CHECKDATASIG, OP_NOT]),
        ("with two items", ops [OP_DROP] <> bytes msg <> bytes (pubOf 0), [OP_CHECKDATASIG])
      ]
    uncompressed n = exportPubKey False (derivePubKey (fromMaybe (error "key") (secKey (secretOf n))))
    hybrid n = let u = uncompressed n in B.cons (if odd (B.last u) then 7 else 6) (B.drop 1 u)

multisigCases :: [Case]
multisigCases =
  [ signedCase ("multisig: " <> label) (const [TxOut fund l.output]) (\coins -> mkTx (map fst coins) [payOut]) $
      \sign -> [unlockOf l (unlock (\schnorr key -> bytes (sign schnorr key 0x41 0 script)))]
    | (label, script, unlock) <- table,
      let l = lockOf script
  ]
  where
    multi :: Int -> [Int] -> ByteString
    multi m keys =
      num (toInteger m)
        <> B.concat [bytes (pubOf k) | k <- keys]
        <> num (toInteger (length keys))
        <> ops [OP_CHECKMULTISIG]
    oneOf3 = multi 1 [1, 2, 3]
    twoOf3 = multi 2 [1, 2, 3]
    noKeyFirst = ops [OP_1] <> bytes "nokey" <> bytes (pubOf 1) <> ops [OP_2, OP_CHECKMULTISIG]
    noKeyLast = ops [OP_1] <> bytes (pubOf 1) <> bytes "nokey" <> ops [OP_2, OP_CHECKMULTISIG]
    table :: [(String, ByteString, (Bool -> Int -> ByteString) -> ByteString)]
    table =
      [ ("1 of 3 by ECDSA", oneOf3, \s -> ops [OP_0] <> s False 2),
        ("1 of 3 by Schnorr with a field of bits", oneOf3, \s -> bytes "\x02" <> s True 2),
        ("1 of 3 by Schnorr with the bit of another key", oneOf3, \s -> bytes "\x04" <> s True 2),
        ("1 of 3 by Schnorr with a field of two bytes", oneOf3, \s -> bytes "\x02\x00" <> s True 2),
        ("1 of 3 by Schnorr with a bit out of range", oneOf3, \s -> bytes "\x08" <> s True 2),
        ("1 of 3 by Schnorr with two bits", oneOf3, \s -> bytes "\x03" <> s True 2),
        ("1 of 3 by Schnorr with no bit", oneOf3, \s -> bytes "\x00" <> s True 2),
        ("1 of 3 by ECDSA with a field of bits", oneOf3, \s -> bytes "\x02" <> s False 2),
        ("1 of 3 by Schnorr without a field of bits", oneOf3, \s -> ops [OP_0] <> s True 2),
        ("1 of 3 with no signature", oneOf3, const (ops [OP_0, OP_0])),
        ("1 of 3 with no signature and a field of bits", oneOf3, const (bytes "\x02" <> ops [OP_0])),
        ("2 of 3 by ECDSA", twoOf3, \s -> ops [OP_0] <> s False 1 <> s False 3),
        ("2 of 3 by ECDSA in the wrong order", twoOf3, \s -> ops [OP_0] <> s False 3 <> s False 1),
        ("2 of 3 by ECDSA with one signature missing", twoOf3, \s -> ops [OP_0, OP_0] <> s False 3),
        ("2 of 3 by Schnorr, keys 1 and 3", twoOf3, \s -> bytes "\x05" <> s True 1 <> s True 3),
        ("2 of 3 by Schnorr in the wrong order", twoOf3, \s -> bytes "\x05" <> s True 3 <> s True 1),
        ("2 of 3 by Schnorr and ECDSA with a field of bits", twoOf3, \s -> bytes "\x05" <> s True 1 <> s False 3),
        ("2 of 3 by ECDSA and Schnorr without a field of bits", twoOf3, \s -> ops [OP_0] <> s False 1 <> s True 3),
        ("0 of 3", multi 0 [1, 2, 3], const (ops [OP_0])),
        ("0 of 3 with a field of no bit", multi 0 [1, 2, 3], const (bytes "\x00")),
        ("0 of 0", ops [OP_0, OP_0, OP_CHECKMULTISIG], const (ops [OP_0])),
        ("0 of 0 with a field of bits", ops [OP_0, OP_0, OP_CHECKMULTISIG], const (bytes "\x00")),
        ("1 of 20 by ECDSA", multi 1 [1 .. 20], \s -> ops [OP_0] <> s False 20),
        ("1 of 20 by Schnorr", multi 1 [1 .. 20], \s -> bytes "\x00\x00\x08" <> s True 20),
        ("1 of 20 by Schnorr with a field of two bytes", multi 1 [1 .. 20], \s -> bytes "\x00\x08" <> s True 12),
        ("1 of 20 by Schnorr with a bit out of range", multi 1 [1 .. 20], \s -> bytes "\x00\x00\x10" <> s True 20),
        ("1 of 21", multi 1 [1 .. 21], \s -> ops [OP_0] <> s False 21),
        ("3 of 2", multi 3 [1, 2], \s -> ops [OP_0] <> s False 1 <> s False 2 <> s False 2),
        ("a negative count of keys", ops [OP_0, OP_0, OP_1NEGATE, OP_CHECKMULTISIG], const (ops [OP_0])),
        ( "a negative count of signatures",
          ops [OP_0, OP_1NEGATE] <> bytes (pubOf 1) <> ops [OP_1, OP_CHECKMULTISIG],
          const B.empty
        ),
        ("no item for the field of bits", ops [OP_0, OP_0, OP_CHECKMULTISIG], const B.empty),
        ("a key that is not one, never checked", noKeyLast, \s -> ops [OP_0] <> s False 1),
        ("a key that is not one, checked first", noKeyFirst, \s -> ops [OP_0] <> s False 1),
        ("a key that is not one, skipped by the field of bits", noKeyFirst, \s -> bytes "\x02" <> s True 1)
      ]

payToScriptHashCases :: [Case]
payToScriptHashCases =
  [ rawCase ("pay to script hash: " <> label) lockScript unlock
    | (label, lockScript, unlock) <- table
  ]
  where
    witness20 = "\x00\x14" <> B.replicate 20 0x55
    witness32 = "\x51\x20" <> B.replicate 32 0x66
    witness41 = "\x60\x27" <> B.replicate 39 0x77
    one = ops [OP_1]
    table :: [(String, ByteString, ByteString)]
    table =
      [ ("a witness program behind 20 bytes", p2sh20 witness20, bytes witness20),
        ("a witness program of 32 bytes behind 20 bytes", p2sh20 witness32, bytes witness32),
        ("a witness program of 2 bytes behind 20 bytes", p2sh20 "\x00\x02\xaa\xbb", bytes "\x00\x02\xaa\xbb"),
        ("a witness program of 41 bytes behind 20 bytes", p2sh20 witness41, bytes witness41),
        ("a witness program behind 32 bytes", p2sh32 witness20, bytes witness20),
        ("a witness program behind 20 bytes, with an item more", p2sh20 witness20, one <> bytes witness20),
        ("a witness program as the script itself", witness20, B.empty),
        ("an input script with an opcode, behind 20 bytes", p2sh20 one, ops [OP_1, OP_DROP] <> bytes one),
        ("an input script with an opcode, behind 32 bytes", p2sh32 one, ops [OP_NOP] <> bytes one),
        ("a script behind 32 bytes", p2sh32 (ops [OP_7, OP_7, OP_EQUAL]), bytes (ops [OP_7, OP_7, OP_EQUAL])),
        ("a script behind 20 bytes that leaves false", p2sh20 (ops [OP_0]), bytes (ops [OP_0])),
        ("the wrong script behind 32 bytes", p2sh32 one, bytes (ops [OP_2])),
        ( "a hash of 32 bytes by OP_HASH160",
          ops [OP_HASH160] <> bytes (B.replicate 32 7) <> ops [OP_EQUAL],
          bytes one
        ),
        ("an input script with an opcode, to a plain script", one, ops [OP_NOP]),
        ("a push that is not minimal in the input script", ops [OP_DROP, OP_1], "\x01\x07"),
        ("an input script that leaves two items", one, ops [OP_2])
      ]

-- | The cost of every kind of opcode, to the unit: each body leaves the
-- stack as it found it.
costBodies :: [(String, ByteString)]
costBodies =
  [ ("a push and a drop", ops [OP_1, OP_DROP]),
    ( "pushes of every form",
      bytes (B.replicate 75 9) <> bytes (B.replicate 76 9) <> bytes (B.replicate 300 9)
        <> ops [OP_1NEGATE, OP_2DROP, OP_2DROP]
    ),
    ("opcodes that do nothing", ops [OP_NOP, OP_NOP, OP_CODESEPARATOR]),
    ( "opcodes not executed",
      ops [OP_0, OP_IF, OP_1, OP_DUP, OP_HASH256, OP_ELSE, OP_ENDIF] <> ops [OP_1, OP_NOTIF, OP_2, OP_ENDIF]
    ),
    ("a loop of three turns", ops [OP_0, OP_BEGIN, OP_1ADD, OP_DUP, OP_3, OP_NUMEQUAL, OP_UNTIL, OP_DROP]),
    ("a function defined and called twice", fn (ops [OP_1, OP_DROP]) 5 <> call 5 <> call 5),
    ("the alternate stack", ops [OP_7, OP_TOALTSTACK, OP_FROMALTSTACK, OP_DROP]),
    ( "copies of items",
      item <> ops [OP_DUP, OP_2DUP, OP_3DUP, OP_OVER, OP_2OVER, OP_IFDUP, OP_TUCK] <> rep 6 (ops [OP_2DROP])
    ),
    ( "moves of items",
      item
        <> ops [OP_1, OP_2, OP_3, OP_4, OP_5, OP_2ROT, OP_2SWAP, OP_ROT, OP_SWAP, OP_NIP]
        <> ops [OP_DROP, OP_2DROP, OP_2DROP]
    ),
    ( "OP_PICK and OP_ROLL",
      item
        <> ops [OP_1, OP_2, OP_3, OP_3, OP_PICK, OP_3, OP_ROLL, OP_0, OP_ROLL, OP_0, OP_PICK]
        <> ops [OP_2DROP, OP_2DROP, OP_2DROP]
    ),
    ("OP_DEPTH and OP_SIZE", item <> ops [OP_SIZE, OP_DEPTH, OP_2DROP, OP_DROP]),
    ("OP_CAT and OP_SPLIT", item <> item <> ops [OP_CAT, OP_7, OP_SPLIT, OP_0, OP_SPLIT, OP_2DROP, OP_DROP]),
    ("OP_REVERSEBYTES", item <> ops [OP_REVERSEBYTES, OP_DROP]),
    ( "OP_NUM2BIN and OP_BIN2NUM",
      ops [OP_5] <> num 300 <> ops [OP_NUM2BIN, OP_BIN2NUM, OP_1, OP_NUM2BIN, OP_DROP]
    ),
    ("bit operations", item <> item <> ops [OP_2DUP, OP_AND, OP_OR, OP_XOR, OP_INVERT, OP_DROP]),
    ("OP_EQUAL and OP_EQUALVERIFY", item <> item <> ops [OP_2DUP, OP_EQUAL, OP_DROP, OP_EQUALVERIFY]),
    ( "OP_1ADD and its kind",
      number <> ops [OP_1ADD, OP_1SUB, OP_NEGATE, OP_ABS, OP_NOT, OP_0NOTEQUAL, OP_DROP]
    ),
    ("OP_ADD and OP_SUB", number <> number <> ops [OP_2DUP, OP_ADD, OP_SUB, OP_DROP, OP_DROP]),
    ("OP_MUL", number <> number <> ops [OP_MUL, OP_DROP]),
    ("OP_DIV", number <> number <> ops [OP_1ADD, OP_DIV, OP_DROP]),
    ("OP_MOD", number <> num 12345678901234567890 <> ops [OP_MOD, OP_DROP]),
    ( "comparisons",
      ops [OP_5, OP_6]
        <> B.concat
          [ ops [OP_2DUP, o, OP_DROP]
          | o <- [OP_BOOLAND, OP_BOOLOR, OP_NUMEQUAL, OP_NUMNOTEQUAL, OP_LESSTHAN, OP_GREATERTHAN, OP_LESSTHANOREQUAL]
          ]
        <> ops [OP_GREATERTHANOREQUAL, OP_DROP]
    ),
    ( "OP_MIN, OP_MAX, OP_WITHIN and OP_NUMEQUALVERIFY",
      number
        <> number
        <> ops [OP_2DUP, OP_MIN, OP_MAX, OP_MAX, OP_DUP, OP_DUP, OP_1ADD, OP_WITHIN, OP_1, OP_NUMEQUALVERIFY]
    ),
    ( "shifts of numbers",
      number
        <> ops [OP_9, OP_LSHIFTNUM, OP_0, OP_LSHIFTNUM, OP_3, OP_RSHIFTNUM, OP_0, OP_RSHIFTNUM]
        <> num 5000
        <> ops [OP_RSHIFTNUM, OP_DROP]
    ),
    ( "shifts of bytes",
      item
        <> ops [OP_9, OP_LSHIFTBIN, OP_0, OP_LSHIFTBIN, OP_3, OP_RSHIFTBIN]
        <> num 5000
        <> ops [OP_RSHIFTBIN, OP_DROP]
    ),
    ( "OP_VERIFY and a lock time",
      ops [OP_1, OP_VERIFY, OP_0, OP_CHECKLOCKTIMEVERIFY, OP_DROP]
    ),
    ( "introspection without an argument",
      ops [OP_INPUTINDEX, OP_ACTIVEBYTECODE, OP_TXVERSION, OP_TXINPUTCOUNT, OP_TXOUTPUTCOUNT, OP_TXLOCKTIME]
        <> rep 3 (ops [OP_2DROP])
    ),
    ( "introspection of an input",
      B.concat
        [ ops [OP_0, o, OP_DROP]
        | o <-
            [ OP_UTXOVALUE,
              OP_UTXOBYTECODE,
              OP_OUTPOINTTXHASH,
              OP_INPUTSEQUENCENUMBER,
              OP_UTXOTOKENCATEGORY,
              OP_UTXOTOKENCOMMITMENT,
              OP_UTXOTOKENAMOUNT
            ]
        ]
    ),
    ( "introspection of an output",
      B.concat
        [ ops [OP_0, o, OP_DROP]
        | o <-
            [OP_OUTPUTVALUE, OP_OUTPUTBYTECODE, OP_OUTPUTTOKENCATEGORY, OP_OUTPUTTOKENCOMMITMENT, OP_OUTPUTTOKENAMOUNT]
        ]
    ),
    ( "OP_CHECKDATASIG by ECDSA",
      bytes (ecdsaSig 0 (sha256 message)) <> bytes message <> bytes (pubOf 0) <> ops [OP_CHECKDATASIGVERIFY]
    ),
    ( "OP_CHECKDATASIG by Schnorr, of 120 bytes",
      bytes (schnorrSig 0 (sha256 long)) <> bytes long <> bytes (pubOf 0) <> ops [OP_CHECKDATASIG, OP_DROP]
    ),
    ( "OP_CHECKDATASIG of no signature",
      ops [OP_0] <> bytes message <> bytes (pubOf 0) <> ops [OP_CHECKDATASIG, OP_DROP]
    ),
    ("OP_CHECKSIG of no signature", ops [OP_0] <> bytes (pubOf 0) <> ops [OP_CHECKSIG, OP_DROP]),
    ( "OP_CHECKMULTISIG of no signature",
      ops [OP_0, OP_0] <> bytes (pubOf 0) <> ops [OP_1, OP_CHECKMULTISIG, OP_DROP]
    ),
    ( "OP_CHECKMULTISIG of no signature asked for",
      ops [OP_0, OP_0] <> bytes (pubOf 0) <> bytes (pubOf 1) <> ops [OP_2, OP_CHECKMULTISIG, OP_DROP]
    )
  ]
    <> [ (unwords [label, "of", show n, "bytes"], bytes (B.replicate n 3) <> ops [o, OP_DROP])
         | (label, o) <-
             [ ("OP_RIPEMD160", OP_RIPEMD160),
               ("OP_SHA1", OP_SHA1),
               ("OP_SHA256", OP_SHA256),
               ("OP_HASH160", OP_HASH160),
               ("OP_HASH256", OP_HASH256)
             ],
           n <- [0, 55, 56, 119, 120]
       ]
  where
    item = bytes "0123456789abcdef"
    number = num 123456789012345678901234567890
    message = "a message" :: ByteString
    long = B.replicate 120 0x4d

allCostCases :: [Case]
allCostCases =
  concat
    [ costCases (unwords ["cost:", label <> ",", mode]) flags body
    | (label, body) <- costBodies,
      (mode, flags) <- modes
    ]
    <> concat
      [ costCasesWith (unwords ["signature: the cost of", label <> ",", mode]) flags prefix body
      | (label, prefix, body) <- signed,
        (mode, flags) <- modes
      ]
  where
    modes = [("in relay", standardFlags), ("in a block", blockFlags)]
    sigOf tx coins code = bytes (schnorrSig 0 (digest standardFlags tx coins 0 0x41 code) <> "\x41")
    signed :: [(String, Tx -> [Utxo] -> ByteString -> ByteString, ByteString)]
    signed =
      [ ("OP_CHECKSIG", sigOf, bytes (pubOf 0) <> ops [OP_CHECKSIGVERIFY]),
        ( "OP_CHECKMULTISIG with a field of bits",
          \tx coins code -> bytes "\x01" <> sigOf tx coins code,
          ops [OP_1] <> bytes (pubOf 0) <> bytes (pubOf 1) <> ops [OP_2, OP_CHECKMULTISIGVERIFY]
        )
      ]

-- Transactions

-- | A case of a transaction that spends coins anyone can spend.
txCase :: String -> Int -> ([OutPoint] -> Tx) -> Case
txCase name coins shape =
  Case {name, needs = const (replicate coins (TxOut fund (ops [OP_1]))), spend = shape . map fst, genesis = False}

pay :: Word64 -> TxOut
pay v = TxOut v (p2pkhOf 0)

dataOut :: Int -> TxOut
dataOut n = TxOut 0 (ops [OP_RETURN] <> pushDataScript (B.replicate n 0x64))

transactionCases :: [Case]
transactionCases =
  [ txCase ("transaction: " <> label) coins shape
  | (label, coins, shape) <- table
  ]
  where
    plain ins = mkTx ins [pay (fund - feePaid)]
    withSequence q tx = tx {inputs = [TxIn o s q | TxIn o s _ <- tx.inputs]}
    bare :: Int -> [Int] -> ByteString
    bare m keys =
      num (toInteger m)
        <> B.concat (map (bytes . pubOf) keys)
        <> num (toInteger (length keys))
        <> ops [OP_CHECKMULTISIG]
    long n = bytes (B.replicate 9000 1) <> ops [OP_DROP, OP_1] <> B.replicate n OP_NOP
    notKey = ops [OP_1] <> bytes "nokey" <> B.concat (map (bytes . pubOf) [1, 2, 3]) <> ops [OP_4, OP_CHECKMULTISIG]
    longKey =
      ops [OP_1, OP_PUSHDATA1, 33]
        <> pubOf 1
        <> B.concat (map (bytes . pubOf) [2, 3, 4])
        <> ops [OP_4, OP_CHECKMULTISIG]
    table :: [(String, Int, [OutPoint] -> Tx)]
    table =
      [ ("version 0", 1, versioned 0 . plain),
        ("version 1", 1, versioned 1 . plain),
        ("version 3", 1, versioned 3 . plain),
        ("version -1", 1, versioned 0xffffffff . plain),
        ("version -2^31", 1, versioned 0x80000000 . plain),
        ("a lock time of the height", 1, \ins -> (plain ins) {locktime = 1403}),
        ("a lock time below the height", 1, \ins -> (plain ins) {locktime = 1402}),
        ("a lock time in seconds long past", 1, \ins -> (plain ins) {locktime = 500000000}),
        ("a lock time in seconds far ahead", 1, \ins -> (plain ins) {locktime = 4000000000}),
        ( "a lock time ahead with final sequences",
          1,
          \ins -> withSequence 0xffffffff (plain ins) {locktime = 4000000000}
        ),
        ("61 bytes", 1, \ins -> mkTx ins [TxOut 0 (ops [OP_RETURN])]),
        ("64 bytes", 1, \ins -> mkTx ins [TxOut 0 (ops [OP_RETURN, 0x02, 0x61, 0x62])]),
        ("65 bytes", 1, \ins -> mkTx ins [TxOut 0 (ops [OP_RETURN, 0x03, 0x61, 0x62, 0x63])]),
        ("a relative lock of 1 block", 1, withSequence 1 . plain),
        ("a relative lock of 2 blocks", 1, withSequence 2 . plain),
        ("a relative lock of 2 blocks, version 1", 1, withSequence 2 . versioned 1 . plain),
        ("a relative lock of 2 blocks, disabled", 1, withSequence 0x80000002 . plain),
        ("a relative lock of no time", 1, withSequence 0x00400000 . plain),
        ("a relative lock of 512 seconds", 1, withSequence 0x00400001 . plain),
        ("the same coin twice", 1, \ins -> mkTx (ins <> ins) [pay 150000]),
        ("the null coin among its inputs", 1, \ins -> mkTx (ins <> [nullOutPoint]) [pay 50000]),
        ( "a coin that is not there",
          1,
          \ins -> mkTx (ins <> [OutPoint (TxHash (sha256 ("nowhere" :: ByteString))) 1]) [pay 50000]
        ),
        ("an output of 2^63", 1, \ins -> mkTx ins [pay (2 ^ (63 :: Int))]),
        ("an output over all the money", 1, \ins -> mkTx ins [pay 2100000000000001]),
        ("outputs over all the money together", 1, \ins -> mkTx ins [pay 2100000000000000, pay 1]),
        ("outputs worth more than the coins", 1, \ins -> mkTx ins [pay (fund + 1)]),
        ("no fee", 1, \ins -> mkTx ins [pay fund]),
        ("a fee of one satoshi a byte, less one", 1, \ins -> mkTx ins [pay (fund - 84)]),
        ("a fee of one satoshi a byte", 1, \ins -> mkTx ins [pay (fund - 85)]),
        ("no output", 1, \ins -> mkTx ins []),
        ("100,000 bytes", 1, \ins -> mkTx ins [pay 1000, TxOut 0 (B.replicate 99890 0x6a)]),
        ("100,001 bytes", 1, \ins -> mkTx ins [pay 1000, TxOut 0 (B.replicate 99891 0x6a)]),
        ("an input script of 10,000 bytes", 2, \ins -> setScripts [long 9993] (mkTx ins [pay 100000])),
        ("an input script of 10,001 bytes", 2, \ins -> setScripts [long 9994] (mkTx ins [pay 100000])),
        ("223 bytes of data", 1, \ins -> mkTx ins [pay 50000, dataOut 220]),
        ("224 bytes of data", 1, \ins -> mkTx ins [pay 50000, dataOut 221]),
        ("224 bytes of data in two outputs", 1, \ins -> mkTx ins [pay 50000, dataOut 100, dataOut 120]),
        ("223 bytes of data in two outputs", 1, \ins -> mkTx ins [pay 50000, dataOut 100, dataOut 119]),
        ( "a data output with an opcode",
          1,
          \ins -> mkTx ins [pay 50000, TxOut 0 (ops [OP_RETURN, OP_NOP] <> B.replicate 150 OP_NOP)]
        ),
        ( "a data output with an opcode, over 201 bytes",
          1,
          \ins -> mkTx ins [pay 50000, TxOut 0 (ops [OP_RETURN, OP_NOP] <> B.replicate 200 OP_NOP)]
        ),
        ("a data output that pays", 1, \ins -> mkTx ins [pay 50000, TxOut 1 (ops [OP_RETURN] <> bytes "paid")]),
        ("an output script of 201 bytes", 1, \ins -> mkTx ins [TxOut 50000 (B.replicate 201 OP_NOP)]),
        ("an output script of 202 bytes", 1, \ins -> mkTx ins [TxOut 50000 (B.replicate 202 OP_NOP)]),
        ("an empty output script", 1, \ins -> mkTx ins [TxOut 50000 B.empty]),
        ("an empty output script of 470 satoshis", 1, \ins -> mkTx ins [pay 50000, TxOut 470 B.empty]),
        ("an empty output script of 471 satoshis", 1, \ins -> mkTx ins [pay 50000, TxOut 471 B.empty]),
        ("an output of 545 satoshis", 1, \ins -> mkTx ins [pay 50000, pay 545]),
        ("an output of 546 satoshis", 1, \ins -> mkTx ins [pay 50000, pay 546]),
        ("a script hash output of 539 satoshis", 1, \ins -> mkTx ins [pay 50000, TxOut 539 (p2sh20 "x")]),
        ("a script hash output of 540 satoshis", 1, \ins -> mkTx ins [pay 50000, TxOut 540 (p2sh20 "x")]),
        ("a multisig output of 3 keys", 1, \ins -> mkTx ins [TxOut 50000 (bare 1 [1, 2, 3])]),
        ("a multisig output of 4 keys", 1, \ins -> mkTx ins [TxOut 50000 (bare 1 [1, 2, 3, 4])]),
        ("a multisig output of 3 keys that asks for 4", 1, \ins -> mkTx ins [TxOut 50000 (bare 4 [1, 2, 3])]),
        ("a multisig output of 4 keys, one not a key", 1, \ins -> mkTx ins [TxOut 50000 notKey]),
        ("a multisig output of 4 keys, one pushed the long way", 1, \ins -> mkTx ins [TxOut 50000 longKey]),
        ("a multisig output of 16 keys", 1, \ins -> mkTx ins [TxOut 50000 (bare 1 [1 .. 16])]),
        ("an output that starts with the token byte", 1, \ins -> mkTx ins [TxOut 50000 "\xef\x01\x02"]),
        ("an output of the token byte alone", 1, \ins -> mkTx ins [TxOut 50000 "\xef"]),
        ( "an output that starts with the token byte, of 250 bytes",
          1,
          \ins -> mkTx ins [TxOut 50000 (B.replicate 250 0xef)]
        ),
        ("two coins and two outputs", 2, \ins -> mkTx ins [pay 90000, pay 90000])
      ]

-- Tokens

-- | A case that spends coins with tokens of the category of the funding
-- transaction, each locked by @OP_1@, and makes outputs with tokens.
tokenCase :: String -> [(Word64, Maybe NFToken)] -> (TxHash -> [TxOut]) -> Case
tokenCase name ins outs =
  Case
    { name,
      needs = \c -> [tokenOut 30000 (TokenData c a n) (ops [OP_1]) | (a, n) <- ins] <> [TxOut fund (ops [OP_1])],
      spend = \coins -> mkTx (map fst coins) (outs (categoryOf coins) <> [pay 20000]),
      genesis = False
    }

-- | A case that creates a category: its first coin is an output 0.
genesisCase :: String -> (TxHash -> [TxOut]) -> Case
genesisCase name outs =
  Case
    { name,
      needs = const [TxOut fund (ops [OP_1])],
      spend = \coins -> mkTx (map fst coins) (outs (firstHash coins) <> [pay 20000]),
      genesis = True
    }
  where
    firstHash :: [(OutPoint, Utxo)] -> TxHash
    firstHash coins = case coins of
      (op, _) : _ -> op.hash
      [] -> error "no coin"

tok :: TxHash -> Word64 -> Maybe NFToken -> TxOut
tok c a n = tokenOut 3000 (TokenData c a n) (p2pkhOf 1)

-- | An output whose token prefix is these bytes after the category.
rawToken :: TxHash -> ByteString -> TxOut
rawToken c rest = TxOut 3000 ("\xef" <> hash32t c <> rest <> p2pkhOf 1)

maxAmount :: Word64
maxAmount = 0x7fffffffffffffff

tokenCases :: [Case]
tokenCases =
  [genesisCase ("tokens: a new category " <> label) outs | (label, outs) <- created]
    <> [tokenCase ("tokens: " <> label) ins outs | (label, ins, outs) <- moved]
  where
    none = TxHash (sha256 ("none" :: ByteString))
    created :: [(String, TxHash -> [TxOut])]
    created =
      [ ( "of the largest amount and a minting token of 128 bytes",
          \c -> [tok c maxAmount (nft MintingCapability (B.replicate 128 1))]
        ),
        ("of the largest amount and one more in two outputs", \c -> [tok c maxAmount Nothing, tok c 1 Nothing]),
        ("of the largest amount in two outputs", \c -> [tok c (maxAmount - 1) Nothing, tok c 1 Nothing]),
        ("with a commitment of 129 bytes", \c -> [tok c 0 (nft NoCapability (B.replicate 129 1))]),
        ( "with tokens of every kind",
          \c ->
            [ tok c 5 (nft MintingCapability "a"),
              tok c 0 (nft MutableCapability "b"),
              tok c 0 (nft NoCapability "c"),
              tok c 0 (nft NoCapability "c"),
              tok c 9 Nothing
            ]
        ),
        ("and tokens of a category that is no input", \c -> [tok c 5 Nothing, tok none 5 Nothing]),
        ( "burnt in a data output",
          \c -> [tokenOut 0 (TokenData c 5 Nothing) (ops [OP_RETURN] <> bytes "burn")]
        ),
        ("in an output of too little value", \c -> [tokenOut 500 (TokenData c 5 Nothing) (p2pkhOf 1)])
      ]
    ft a = [(a, Nothing)]
    one c n = [(0 :: Word64, nft c n)]
    out c cap n = tok c 0 (nft cap n)
    moved :: [(String, [(Word64, Maybe NFToken)], TxHash -> [TxOut])]
    moved =
      [ ("7 in and 7 out", ft 7, \c -> [tok c 7 Nothing]),
        ("7 in and 8 out", ft 7, \c -> [tok c 8 Nothing]),
        ("7 in and 6 out", ft 7, \c -> [tok c 6 Nothing]),
        ("7 in and none out", ft 7, const []),
        ("7 in, 3 and 4 out", ft 7, \c -> [tok c 3 Nothing, tok c 4 Nothing]),
        ("7 in, 3 and 5 out", ft 7, \c -> [tok c 3 Nothing, tok c 5 Nothing]),
        ("3 and 4 in, 7 out", ft 3 <> ft 4, \c -> [tok c 7 Nothing]),
        ("7 in, and a token made of nothing", ft 7, \c -> [tok c 7 (nft NoCapability B.empty)]),
        ("7 in, and 7 of another category out", ft 7, \_ -> [tok none 7 Nothing]),
        ("an immutable token moved", one NoCapability "x", \c -> [out c NoCapability "x"]),
        ("an immutable token changed", one NoCapability "x", \c -> [out c NoCapability "y"]),
        ("an immutable token made mutable", one NoCapability "x", \c -> [out c MutableCapability "x"]),
        ( "an immutable token copied",
          one NoCapability "x",
          \c -> [out c NoCapability "x", out c NoCapability "x"]
        ),
        ( "two immutable tokens alike moved",
          one NoCapability "x" <> one NoCapability "x",
          \c -> [out c NoCapability "x", out c NoCapability "x"]
        ),
        ("a mutable token changed", one MutableCapability "x", \c -> [out c MutableCapability "y"]),
        ( "a mutable token made immutable and changed",
          one MutableCapability "x",
          \c -> [out c NoCapability (B.replicate 128 2)]
        ),
        ( "a mutable token given 129 bytes",
          one MutableCapability "x",
          \c -> [out c MutableCapability (B.replicate 129 2)]
        ),
        ("a mutable token made minting", one MutableCapability "x", \c -> [out c MintingCapability "x"]),
        ( "a mutable token copied",
          one MutableCapability "x",
          \c -> [out c MutableCapability "x", out c NoCapability "x"]
        ),
        ( "a mutable and an immutable token, the immutable one spent first",
          one MutableCapability "m" <> one NoCapability "i",
          \c -> [out c NoCapability "i", out c NoCapability "z"]
        ),
        ( "a mutable and an immutable token, both changed",
          one MutableCapability "m" <> one NoCapability "i",
          \c -> [out c NoCapability "y", out c NoCapability "z"]
        ),
        ( "a minting token that makes tokens of every kind",
          one MintingCapability B.empty,
          \c ->
            [ out c MintingCapability "a",
              out c MintingCapability "b",
              out c MutableCapability "c",
              out c NoCapability (B.replicate 128 3)
            ]
        ),
        ( "a minting token that makes fungible tokens",
          one MintingCapability B.empty,
          \c -> [tok c 1 (nft MintingCapability B.empty)]
        ),
        ( "a minting token with 1000 that pays 1001",
          [(1000, nft MintingCapability B.empty)],
          \c -> [tok c 1001 Nothing]
        ),
        ( "a minting token that makes a commitment of 129 bytes",
          one MintingCapability B.empty,
          \c -> [out c NoCapability (B.replicate 129 3)]
        ),
        ( "a token output at its dust threshold",
          ft 7,
          \c -> [tokenOut 654 (TokenData c 7 Nothing) (p2pkhOf 1)]
        ),
        ( "a token output under its dust threshold",
          ft 7,
          \c -> [tokenOut 653 (TokenData c 7 Nothing) (p2pkhOf 1)]
        ),
        ( "a token output to a script of 201 bytes",
          ft 7,
          \c -> [tokenOut 3000 (TokenData c 7 Nothing) (B.replicate 201 OP_NOP)]
        ),
        ( "a token output to a script of 202 bytes",
          ft 7,
          \c -> [tokenOut 3000 (TokenData c 7 Nothing) (B.replicate 202 OP_NOP)]
        ),
        ("a token output to a script hash", ft 7, \c -> [tokenOut 3000 (TokenData c 7 Nothing) (p2sh32 "x")]),
        ("a prefix with an amount of zero", ft 7, \c -> [rawToken c "\x10\x00"]),
        ("a prefix with no token", ft 7, \c -> [rawToken c "\x00"]),
        ("a prefix with the reserved bit", ft 7, \c -> [rawToken c "\x90\x07"]),
        ("a prefix with a capability and no token", ft 7, \c -> [rawToken c "\x11\x07"]),
        ("a prefix with a commitment and no token", ft 7, \c -> [rawToken c "\x50\x01\x61\x07"]),
        ("a prefix with a capability of 3", ft 7, \c -> [rawToken c "\x23"]),
        ("a prefix with an empty commitment", ft 7, \c -> [rawToken c "\x60\x00"]),
        ("a prefix with an amount written the long way", ft 7, \c -> [rawToken c "\x10\xfd\x07\x00"]),
        ( "a prefix with an amount of 2^63",
          ft 7,
          \c -> [rawToken c "\x10\xff\x00\x00\x00\x00\x00\x00\x00\x80"]
        ),
        ("a prefix with an amount of 252", ft 1000, \c -> [rawToken c "\x10\xfc"]),
        ("a prefix with an amount of 253", ft 1000, \c -> [rawToken c "\x10\xfd\xfd\x00"]),
        ("a prefix with a commitment longer than the output", ft 7, \c -> [rawToken c "\x60\xfc"]),
        ("a prefix cut after the category", ft 7, \c -> [TxOut 3000 ("\xef" <> hash32t c)]),
        ("a prefix and no script", ft 7, \c -> [TxOut 3000 ("\xef" <> hash32t c <> "\x10\x07")])
      ]

-- | The transaction that reads two ways (see the audit): the bytes of a
-- transaction with a witness, as Bitcoin writes it, which are also those of
-- a transaction of Bitcoin Cash with no input and one output. The node
-- reads the second; the library is given the first.
witnessCase :: Case
witnessCase =
  Case
    { name = "transaction: the bytes of a transaction with a witness",
      needs = const [TxOut fund (ops [OP_1])],
      spend = \coins ->
        let tx = mkTx (map fst coins) [TxOut 50000 (p2pkhOf 0)]
            byte7 = case coins of
              (op, _) : _ -> fromIntegral (B.index (hash32t op.hash) 7)
              [] -> 60
         in -- the node reads byte 7 of the hash as the length of the script
            -- of its one output: the item of the witness fills it
            tx {witness = [[B.replicate (byte7 - 70) 0x77]]},
      genesis = False
    }

cases :: [Case]
cases =
  witnessCase
    : numberCases
      <> shiftCases
      <> controlCases
      <> introCases
      <> sigHashCases
      <> multisigCases
      <> payToScriptHashCases
      <> allCostCases
      <> transactionCases
      <> tokenCases

-- Blocks

-- | One case of a block over the funding block: the coins it spends, and
-- the block, given those coins and the header of the tip.
data BlockCase = BlockCase
  { name :: !String,
    needs :: TxHash -> [TxOut],
    plan :: [(OutPoint, Utxo)] -> Plan
  }

-- | A block to build: what its coinbase claims over the subsidy, the
-- outputs its coinbase has besides, the transactions after the coinbase,
-- given the coinbase, and whether to put them in the canonical order.
data Plan = Plan
  { claim :: !Word64,
    extraOutputs :: ![TxOut],
    after :: Tx -> [Tx],
    canonical :: !Bool
  }

-- | The block of a plan, over a tip.
planBlock :: BlockHeader -> Plan -> Block
planBlock tip p = Block {header = fromMaybe (error "mineBlock") (mineBlock bchRegTest 0 header), txs = all'}
  where
    cb0 = coinbaseAt caseHeight (blockSubsidy bchRegTest caseHeight + p.claim)
    cb = cb0 {outputs = cb0.outputs <> p.extraOutputs}
    rest = (if p.canonical then ctorOrder else id) (p.after cb)
    all' = cb : rest
    header =
      BlockHeader
        { version = 0x20000000,
          prev = headerHash tip,
          merkle = fst (blockMerkleRoot all'),
          timestamp = tip.timestamp + 600,
          bits = 0x207fffff,
          nonce = 0
        }

blockCases :: [BlockCase]
blockCases =
  [ simple "a child and its parent, in the canonical order" 1 0 True $ \ins ->
      let parent = mkTx ins [TxOut 60000 (ops [OP_1]), pay 30000]
       in [parent, mkTx [OutPoint (txId parent) 0] [pay 50000]],
    simple "two transactions out of the canonical order" 2 0 False $ \ins ->
      reverse (ctorOrder [mkTx [i] [pay 90000] | i <- ins]),
    simple "a transaction twice" 1 0 False $ \ins ->
      let tx = mkTx ins [pay 90000] in [tx, tx],
    simple "a transaction three times" 1 0 False $ \ins ->
      let tx = mkTx ins [pay 90000] in [tx, tx, tx],
    simple "two transactions that spend one coin" 1 0 True $ \ins ->
      [mkTx ins [pay 90000], mkTx ins [pay 80000]],
    simple "a coinbase that takes the fees" 1 10000 True $ \ins -> [mkTx ins [pay 90000]],
    simple "a coinbase that takes one satoshi over the fees" 1 10001 True $ \ins -> [mkTx ins [pay 90000]],
    simple "a coinbase that takes too much, and a script that fails" 1 10001 True $ \ins ->
      [setScripts [ops [OP_0]] (mkTx ins [pay 90000])],
    simple "a transaction that spends a data output of the block" 1 0 True $ \ins ->
      let parent = mkTx ins [pay 90000, TxOut 0 (ops [OP_RETURN] <> bytes "data")]
          child = mkTx [OutPoint (txId parent) 1] [TxOut 0 (ops [OP_RETURN] <> bytes "more data, to be long enough")]
       in [parent, child],
    BlockCase
      { name = "block: a transaction that spends the coinbase of the block",
        needs = const [],
        plan = \_ ->
          Plan
            { claim = 1000,
              extraOutputs = [],
              after = \cb -> [mkTx [OutPoint (txId cb) 0] [pay (blockSubsidy bchRegTest caseHeight)]],
              canonical = True
            }
      },
    BlockCase
      { name = "block: a coinbase with tokens",
        needs = \c -> [tokenOut 30000 (TokenData c 7 Nothing) (ops [OP_1])],
        plan = \coins ->
          Plan
            { claim = 0,
              extraOutputs = [tok (categoryOf coins) 7 Nothing],
              after = const [mkTx (map fst coins) [pay 20000]],
              canonical = True
            }
      },
    BlockCase
      { name = "block: a coinbase with an output that starts with the token byte",
        needs = const [],
        plan = const Plan {claim = 0, extraOutputs = [TxOut 0 "\xef\x01"], after = const [], canonical = True}
      },
    sigChecks "3000 signature checks in a transaction" 270,
    sigChecks "3001 signature checks in a transaction" 271
  ]
  where
    simple :: String -> Int -> Word64 -> Bool -> ([OutPoint] -> [Tx]) -> BlockCase
    simple label coins claim canonical txs =
      BlockCase
        { name = "block: " <> label,
          needs = const (replicate coins (TxOut fund (ops [OP_1]))),
          plan = \cs -> Plan {claim, extraOutputs = [], after = const (txs (map fst cs)), canonical}
        }
    message = "a message" :: ByteString
    -- a script that checks one signature n times, and leaves what it found
    checks :: Integer -> ByteString
    checks n =
      ops [OP_0, OP_BEGIN]
        <> bytes (schnorrSig 0 (sha256 message))
        <> bytes message
        <> bytes (pubOf 0)
        <> ops [OP_CHECKDATASIGVERIFY, OP_1ADD, OP_DUP]
        <> num n
        <> ops [OP_NUMEQUAL, OP_UNTIL, OP_DROP]
    -- ten inputs of 273 checks and one of some more
    sigChecks :: String -> Integer -> BlockCase
    sigChecks label lastOne =
      BlockCase
        { name = "block: " <> label,
          needs = const ([TxOut fund (checks 273) | _ <- [1 :: Int .. 10]] <> [TxOut fund (checks lastOne)]),
          plan = \cs ->
            Plan
              { claim = 0,
                extraOutputs = [],
                after =
                  const [setScripts (replicate 11 (bytes (B.replicate 9300 1))) (mkTx (map fst cs) [pay 1000000])],
                canonical = True
              }
        }

-- | What the funding transactions pay for: the coins of every case.
data Slot = Slot {needs :: TxHash -> [TxOut], genesis :: !Bool}

slots :: [Slot]
slots = [Slot c.needs c.genesis | c <- cases] <> [Slot b.needs False | b <- blockCases]

-- Properties: two independent paths that must agree

-- | A number of some size, up to the largest: small ones, ones around the
-- powers of two where encodings change length, and large ones.
genNumber :: Gen Integer
genNumber =
  oneof
    [ choose (-70000, 70000),
      around =<< choose (0, 600),
      around =<< choose (79000, 79999),
      wide =<< choose (1, 2000)
    ]
  where
    around :: Int -> Gen Integer
    around k = do
      d <- choose (-3, 3)
      s <- elements [1, -1]
      return (s * (2 ^ k + d))
    wide :: Int -> Gen Integer
    wide n = do
      bs <- vectorOf n arbitrary
      s <- elements [1, -1]
      return (s * bsToInteger (B.pack bs))

-- | The operations that 'model' knows.
modelled :: [Word8]
modelled =
  [OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_MOD, OP_MIN, OP_MAX, OP_LESSTHAN, OP_GREATERTHANOREQUAL, OP_NUMEQUAL]
    <> [OP_LSHIFTNUM, OP_RSHIFTNUM]

largest :: Integer
largest = 2 ^ (79999 :: Int) - 1

-- | Run a script with no context to speak of, a large budget, and the
-- flags of a block.
runFree :: [ByteString] -> ByteString -> Either ScriptError ([ByteString], ScriptMetrics)
runFree stack script = case txContext tx [TxOut 0 B.empty] of
  Just ctx -> evalScript blockFlags ctx 0 emptyMetrics stack script
  Nothing -> Left ErrUnknown
  where
    tx = setScripts [B.replicate 10000 0] (mkTx [dummyOut] [TxOut 0 B.empty])

-- | What an operation of two numbers gives, by the arithmetic of 'Integer'
-- alone: 'Nothing' when the node refuses it.
model :: Word8 -> Integer -> Integer -> Maybe Integer
model op a b = case op of
  OP_ADD -> ranged (a + b)
  OP_SUB -> ranged (a - b)
  OP_MUL -> ranged (a * b)
  OP_DIV -> if b == 0 then Nothing else Just (signum a * signum b * (abs a `div` abs b))
  OP_MOD -> if b == 0 then Nothing else Just (signum a * (abs a `mod` abs b))
  OP_MIN -> Just (min a b)
  OP_MAX -> Just (max a b)
  OP_LESSTHAN -> Just (if a < b then 1 else 0)
  OP_GREATERTHANOREQUAL -> Just (if a >= b then 1 else 0)
  OP_NUMEQUAL -> Just (if a == b then 1 else 0)
  OP_LSHIFTNUM
    | b < 0 -> Nothing
    | a == 0 -> Just 0
    | b > 80000 -> Nothing
    | otherwise -> ranged (a * 2 ^ b)
  OP_RSHIFTNUM
    | b < 0 -> Nothing
    | b > 80000 -> Just (if a < 0 then -1 else 0)
    | otherwise -> Just (floorDiv a (2 ^ b))
  _ -> Nothing
  where
    ranged n = if abs n <= largest then Just n else Nothing
    -- rounded down, by the absolute values only
    floorDiv n d
      | n >= 0 = n `div` d
      | otherwise = negate ((negate n + d - 1) `div` d)

-- | A reader of one instruction written from the format alone: the opcode,
-- its data and the next position, or 'Nothing' at the end and for a push
-- that runs past it.
readOp :: [Word8] -> Maybe (Word8, [Word8], [Word8])
readOp script = case script of
  [] -> Nothing
  op : rest
    | op < 0x4c -> pushOf (fromIntegral op) rest
    | op == 0x4c -> sized 1 rest
    | op == 0x4d -> sized 2 rest
    | op == 0x4e -> sized 4 rest
    | otherwise -> Just (op, [], rest)
    where
      pushOf :: Int -> [Word8] -> Maybe (Word8, [Word8], [Word8])
      pushOf n xs
        | length xs < n = Nothing
        | otherwise = Just (op, take n xs, drop n xs)
      sized :: Int -> [Word8] -> Maybe (Word8, [Word8], [Word8])
      sized k xs
        | length xs < k = Nothing
        | otherwise = pushOf (foldr (\x acc -> acc * 256 + fromIntegral x) 0 (take k xs)) (drop k xs)

-- | Bytes that are often a script: opcodes and short pushes, with now and
-- then any byte at all.
genScriptBytes :: Gen [Word8]
genScriptBytes = concat <$> listOf piece
  where
    piece =
      frequency
        [ (6, (: []) <$> choose (0x4f, 0xb9)),
          (4, do n <- choose (0, 8); d <- vectorOf n arbitrary; return (fromIntegral n : d)),
          (1, do n <- choose (0, 80); d <- vectorOf n arbitrary; return (0x4c : fromIntegral n : d)),
          (1, long),
          (1, vectorOf 3 arbitrary)
        ]
    long = do
      n <- choose (0, 300)
      d <- vectorOf n arbitrary
      return (0x4d : fromIntegral (n `mod` 256) : fromIntegral (n `div` 256) : d)

-- | Opcodes that only move, copy and compute, of which a script can be
-- made that fails or not but always ends.
genPlainScript :: Gen ByteString
genPlainScript =
  B.concat
    <$> listOf (oneof [num <$> choose (-3, 40), bytes . B.pack <$> listOf arbitrary, ops . (: []) <$> elements plain])
  where
    plain =
      [ OP_DUP, OP_DROP, OP_SWAP, OP_OVER, OP_ROT, OP_TUCK, OP_NIP, OP_2DUP, OP_3DUP, OP_2DROP, OP_DEPTH, OP_SIZE,
        OP_CAT, OP_ADD, OP_SUB, OP_MUL, OP_1ADD, OP_NEGATE, OP_ABS, OP_NOT, OP_MIN, OP_MAX, OP_SHA256, OP_HASH160,
        OP_EQUAL, OP_BIN2NUM, OP_REVERSEBYTES, OP_TOALTSTACK, OP_FROMALTSTACK, OP_IFDUP, OP_NOP, OP_INVERT, OP_PICK,
        OP_ROLL, OP_SPLIT, OP_NUM2BIN, OP_LSHIFTNUM, OP_RSHIFTBIN, OP_TXVERSION, OP_INPUTINDEX
      ]

-- | Tokens of two categories, of every kind, with small amounts.
genTokens :: Gen [(Bool, Word64, Maybe NFToken)]
genTokens = resize 6 . listOf $ do
  first <- arbitrary
  amount <- frequency [(2, return 0), (3, choose (1, 6))]
  token <-
    oneof
      [ return Nothing,
        nft <$> elements [NoCapability, MutableCapability, MintingCapability] <*> elements ["", "a", "b"]
      ]
  return (first, amount, if amount == 0 && token == Nothing then nft NoCapability "a" else token)

propertySpec :: Spec
propertySpec = describe "properties of the port of Bitcoin Cash Node, one path against another" $ do
  prop "a number written and read back is the same number, in its shortest form" $
    forAll genNumber $ \n ->
      abs n <= largest ==>
        let e = encodeNumber n
         in decodeNumber True NumberSizeBigInt e === Right n
              .&&. isMinimallyEncoded NumberSizeBigInt e === True
              .&&. minimallyEncode e === e
  prop "padding a number leaves its value, and OP_BIN2NUM takes the padding off" $
    forAll genNumber $ \n -> forAll (choose (1, 5)) $ \extra ->
      abs n <= largest && B.length (encodeNumber n) + extra <= 10000 ==>
        let e = encodeNumber n
            padded = case B.unsnoc e of
              Nothing -> B.replicate (extra - 1) 0 <> B.singleton 0x80
              Just (body, top) ->
                body
                  <> B.singleton (top Bits..&. 0x7f)
                  <> B.replicate (extra - 1) 0
                  <> B.singleton (top Bits..&. 0x80)
         in decodeNumber False NumberSizeBigInt padded === Right n
              .&&. minimallyEncode padded === e
              .&&. (fst <$> runFree [padded] (ops [OP_BIN2NUM])) === Right [e]
  prop "the arithmetic of the interpreter is that of Integer" $
    forAll genNumber $ \a -> forAll (oneof [genNumber, choose (-5, 90000)]) $ \b ->
      forAll (elements modelled) $ \op ->
        -- within the budget of the run: a product costs the product of the sizes
        abs a <= largest && abs b <= largest && B.length (encodeNumber a) * B.length (encodeNumber b) < 7000000 ==>
          let result = fst <$> runFree [encodeNumber b, encodeNumber a] (ops [op])
              got = either (const Nothing) Just result
           in counterexample (take 200 (show result)) (got === fmap (\r -> [encodeNumber r]) (model op a b))
  prop "the reader of scripts reads random bytes as a reader written from the format does" $
    forAll genScriptBytes $ \ws ->
      let script = B.pack ws
          walk pos rest = case (getScriptOp script pos, readOp rest) of
            (ScriptOp op d next, Just (op', d', rest')) ->
              op == op' && B.unpack d == d' && next == B.length script - length rest' && next > pos && walk next rest'
            (ScriptEnd, Nothing) -> null rest
            (ScriptBad _, Nothing) -> not (null rest)
            _ -> False
       in walk 0 ws
  prop "a script costs at least 100 for each instruction, and no less than any of its starts" $
    forAll genPlainScript $ \script ->
      let steps = [next | ScriptOp _ _ next <- scriptOps script]
          costOf s = either (const Nothing) (Just . (.opCost) . snd) (runFree [] s)
          costs = [(length (takeWhile (<= n) steps), c) | n <- steps, Just c <- [costOf (B.take n script)]]
       in conjoin
            [ counterexample (show (k, c)) (c >= 100 * fromIntegral k) | (k, c) <- costs
            ]
            .&&. conjoin
              [ counterexample (show (c1, c2)) (c1 <= c2)
              | (c1, c2) <- zip (map snd costs) (drop 1 (map snd costs))
              ]
  prop "a script that passes with a budget passes with a larger one, at the same cost" $
    forAll genPlainScript $ \script -> forAll (choose (0, 300)) $ \small -> forAll (choose (0, 300)) $ \more ->
      let spendOf n = setScripts [B.replicate n 0] (mkTx [dummyOut] [TxOut 0 B.empty])
          run n = case txContext (spendOf n) [TxOut 0 B.empty] of
            Just ctx ->
              either (const Nothing) (Just . (.opCost) . snd) (evalScript blockFlags ctx 0 emptyMetrics [] script)
            Nothing -> Nothing
       in case run small of
            Nothing -> property True
            Just c -> run (small + more) === Just c
  prop "tokens are conserved, whatever the order of the inputs and of the outputs" $
    forAll ((,) <$> genTokens <*> genTokens) $ \(ins, outs) ->
      forAll ((,) <$> shuffle ins <*> shuffle outs) $ \(ins', outs') ->
      let cat first = TxHash (sha256 (if first then "one" else "two" :: ByteString))
          coinsOf xs = [Utxo (tokenOut 1000 (TokenData (cat f) a n) (ops [OP_1])) 5 False | (f, a, n) <- xs]
          txOf is os =
            mkTx
              [OutPoint (TxHash (sha256 ("coin" :: ByteString))) k | (k, _) <- zip [1 ..] is]
              ([tokenOut 1000 (TokenData (cat f) a n) (ops [OP_1]) | (f, a, n) <- os] <> [pay 1])
          verdict is os = checkTxTokens 1 (txOf is os) (coinsOf is)
          accepted = verdict ins outs == Right ()
          total :: [(Bool, Word64, Maybe NFToken)] -> Bool -> Integer
          total xs f = sum [toInteger a | (g, a, _) <- xs, g == f]
          count :: (TokenCapability -> Bool) -> [(Bool, Word64, Maybe NFToken)] -> Bool -> Int
          count p xs f = length [() | (g, _, Just (NFToken c _)) <- xs, g == f, p c]
          conserved f =
            total outs f <= total ins f
              && (count (== MintingCapability) outs f == 0 || count (== MintingCapability) ins f > 0)
              && ( count (== MintingCapability) ins f > 0
                     || count (const True) outs f <= count (const True) ins f
                 )
       in (verdict ins' outs' == Right ()) === accepted
            .&&. (not accepted || (conserved True && conserved False))
