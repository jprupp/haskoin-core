{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | Blocks and transactions built by hand on the regression test network,
-- with real signatures, through the functions a caller uses:
-- 'acceptToMemoryPool' for the mempool and 'validateBlock' for a block.
--
-- Each scenario spends coins of some form (pay to public key hash with
-- ECDSA and with Schnorr signatures, pay to script hash of 20 and of 32
-- bytes, bare multisig in both of its modes, tokens made, moved and burnt,
-- a covenant that reads the transaction, a loop and a function of the
-- opcodes of 2026, and the edges where relay and blocks part), once as the
-- node takes it and once with one thing broken, and says what the mempool
-- and a block of the node answer to each. The coins come from one funding
-- transaction, itself checked in a block, so that the same scenarios can
-- run on a real node ("Haskoin.Validation.BitcoinCashNode.NodeSpec").
module Haskoin.Validation.BitcoinCashNode.ScenarioSpec
  ( spec,

    -- * Scenarios
    Scenario (..),
    scenarios,
    Verdict,
    fundingTx,
    spendFunding,

    -- * Keys and scripts
    secretOf,
    pubOf,
    p2pkhOf,
    signP2pkh,
    coinbaseAt,
    blockAt,
    ctorOrder,
  )
where

import Data.Bits (xor)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (Serial, serialize)
import Data.Either (isRight)
import Data.List (sortOn)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Word (Word64, Word8)
import Crypto.Secp256k1 (SecKey, derivePubKey, exportPubKey, exportSig, secKey)
import Haskoin.Block.Common (Block (..), BlockHeader (..), BlockHeight, headerHash)
import Haskoin.Block.Headers (mineBlock)
import Haskoin.Crypto.Hash (Hash256, addressHash, doubleSHA256, sha256)
import Haskoin.Crypto.Signature (signHash, verifyCashSchnorr)
import Haskoin.Network.Constants (bchRegTest)
import Haskoin.Network.Data (Network (..))
import Haskoin.Script.CashToken (NFToken (..), TokenCapability (..), TokenData (..), encodeTokenPrefix)
import Haskoin.Transaction.Common (OutPoint (..), Tx (..), TxHash (..), TxIn (..), TxOut (..), nullOutPoint)
import Haskoin.Util.Helpers (bsToInteger, integerToBS)
import Haskoin.Validation.BitcoinCashNode.Abla (AblaState (..), ablaConfig, initialState, nextBlockState)
import Haskoin.Validation.BitcoinCashNode.Block
import Haskoin.Validation.BitcoinCashNode.Interpreter (ScriptError (..), blockFlags, signatureHash, txContext)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Opcode
import Haskoin.Validation.BitcoinCashNode.Interpreter.Script (pushDataScript)
import Haskoin.Validation.BitcoinCashNode.Policy (Accepted (..), Policy (..), acceptToMemoryPool, defaultPolicy)
import Haskoin.Validation.BitcoinCashNode.Transaction
import Haskoin.Validation.BitcoinCashNode.TransactionSpec (ctxAt)
import Haskoin.Validation.Common (Utxo (..), UtxoView)
import Test.Hspec

-- | What the node answers: 'Nothing' for a transaction or block it takes,
-- or its reject reason.
type Verdict = Maybe Text

-- | One scenario: the coins it needs, and the transactions that spend them.
data Scenario = Scenario
  { name :: !String,
    -- | the outputs of the funding transaction that it spends, given the
    -- category of the tokens that the funding transaction makes
    needs :: TxHash -> [TxOut],
    -- | the transaction the node takes, and the one with a fault, from the
    -- coins of 'needs' and their outpoints
    spends :: [(OutPoint, Utxo)] -> (Tx, Tx),
    -- | what the mempool, then a block, answer to the transaction with a
    -- fault
    broken :: !(Verdict, Verdict)
  }

-- | The secret key number n, 32 bytes.
secretOf :: Int -> ByteString
secretOf n = runPutS (serialize (sha256 (B.pack (map (fromIntegral . fromEnum) ("key " <> show n)))))

keyOf :: Int -> SecKey
keyOf n = fromMaybe (error "key") (secKey (secretOf n))

-- | The compressed public key number n.
pubOf :: Int -> ByteString
pubOf n = exportPubKey True (derivePubKey (keyOf n))

bytesOf :: (Serial a) => a -> ByteString
bytesOf = runPutS . serialize

-- | The minimal push of some data, as a script.
push :: ByteString -> ByteString
push d = case B.unpack d of
  [] -> B.singleton OP_0
  [b] | b >= 1 && b <= 16 -> B.singleton (OP_1 + b - 1)
  _ -> pushDataScript d

-- | A script of opcodes.
ops :: [Word8] -> ByteString
ops = B.pack

-- | Pay to the hash of public key n.
p2pkhOf :: Int -> ByteString
p2pkhOf n = ops [OP_DUP, OP_HASH160] <> push (bytesOf (addressHash (pubOf n))) <> ops [OP_EQUALVERIFY, OP_CHECKSIG]

p2sh20 :: ByteString -> ByteString
p2sh20 redeem = ops [OP_HASH160] <> push (bytesOf (addressHash redeem)) <> ops [OP_EQUAL]

p2sh32 :: ByteString -> ByteString
p2sh32 redeem = ops [OP_HASH256] <> push (bytesOf (doubleSHA256 redeem)) <> ops [OP_EQUAL]

-- | The digest an input signs with @SIGHASH_ALL | SIGHASH_FORKID@, for this
-- script code.
digestOf :: Tx -> [Utxo] -> Int -> ByteString -> Hash256
digestOf tx coins i code = case txContext tx (map (.output) coins) of
  Just ctx -> fst (signatureHash ctx i code 0x41 blockFlags)
  Nothing -> error "context"

-- | An ECDSA signature with its hash type.
ecdsa :: Int -> Hash256 -> ByteString
ecdsa n h = exportSig (signHash (keyOf n) h) <> B.singleton 0x41

-- | A Schnorr signature of Bitcoin Cash (@secp256k1_schnorr_sign@ of the
-- node, with a nonce from the key and the digest) with its hash type. The
-- library verifies these but does not make them, so the test does: R = kG,
-- k negated when y(R) is not a square, e = SHA-256(r || P || m), s = k + ex.
schnorr :: Int -> Hash256 -> ByteString
schnorr n h
  | verifyCashSchnorr (derivePubKey (keyOf n)) sig h = sig <> B.singleton 0x41
  | otherwise = error "schnorr"
  where
    order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141 :: Integer
    fieldP = 2 ^ (256 :: Int) - 2 ^ (32 :: Int) - 977 :: Integer
    x = bsToInteger (secretOf n)
    m = bytesOf h
    k0 = bsToInteger (bytesOf (sha256 (secretOf n <> m))) `mod` order
    point = exportPubKey False (derivePubKey (fromMaybe (error "nonce") (secKey (word256 k0))))
    rx = bsToInteger (B.take 32 (B.drop 1 point))
    ry = bsToInteger (B.drop 33 point)
    k = if powMod ry ((fieldP - 1) `div` 2) fieldP == 1 then k0 else order - k0
    e = bsToInteger (bytesOf (sha256 (word256 rx <> pubOf n <> m))) `mod` order
    sig = word256 rx <> word256 ((k + e * x) `mod` order)
    word256 v = let b = integerToBS (fromInteger v) in B.replicate (32 - B.length b) 0 <> b
    powMod :: Integer -> Integer -> Integer -> Integer
    powMod _ 0 _ = 1
    powMod b p md
      | even p = let half = powMod b (p `div` 2) md in half * half `mod` md
      | otherwise = b * powMod b (p - 1) md `mod` md

data Mode = Ecdsa | Schnorr

sign :: Mode -> Int -> Hash256 -> ByteString
sign Ecdsa = ecdsa
sign Schnorr = schnorr

-- | A transaction of version 2 with these inputs and outputs.
mkTx :: [OutPoint] -> [TxOut] -> Tx
mkTx ins outs =
  Tx
    { version = 2,
      inputs = [TxIn {outpoint = op, script = B.empty, sequence = 0xffffffff} | op <- ins],
      outputs = outs,
      witness = [],
      locktime = 0
    }

-- | Fill in the input scripts, each made from the transaction without them
-- (the digests of Bitcoin Cash do not cover input scripts).
unlockWith :: (Tx -> Int -> ByteString) -> Tx -> Tx
unlockWith f tx = tx {inputs = zipWith (\i txin -> setScript (f tx i) txin) [0 ..] tx.inputs}

-- | The input with this script.
setScript :: ByteString -> TxIn -> TxIn
setScript s (TxIn o _ q) = TxIn o s q

-- | Sign the inputs of pay to public key hash of key n, with Schnorr
-- signatures ('True') or ECDSA ones.
signP2pkh :: Bool -> Int -> [Utxo] -> Tx -> Tx
signP2pkh mode n coins =
  unlockWith $ \tx i ->
    push (sign (fromMode mode) n (digestOf tx coins i (lockingScript (coinAt coins i).output))) <> push (pubOf n)

fromMode :: Bool -> Mode
fromMode schnorrMode = if schnorrMode then Schnorr else Ecdsa

coinAt :: [Utxo] -> Int -> Utxo
coinAt coins i = case drop i coins of
  c : _ -> c
  [] -> error "coin"

-- | Flip the last byte of the signature in an input script that starts with
-- a push of a signature and its hash type: a byte of @s@, which leaves the
-- encoding valid and the signature wrong.
flipSig :: Tx -> Tx
flipSig tx = case tx.inputs of
  i : rest -> tx {inputs = setScript (flipped i.script) i : rest}
  [] -> tx
  where
    flipped s = case B.unpack s of
      len : body
        | len >= 9 && len <= 75,
          (sig, rest) <- splitAt (fromIntegral len) body,
          (front, [b, hashType]) <- splitAt (fromIntegral len - 2) sig ->
            B.pack (len : front <> [b `xor` 1, hashType] <> rest)
      _ -> s

-- | The value of each funded output, and the fee of each spend.
fund, fee :: Word64
fund = 100000
fee = 2000

-- | A token output.
tokenOut :: Word64 -> TokenData -> ByteString -> TxOut
tokenOut v t s = TxOut v (fromMaybe (error "token") (encodeTokenPrefix t) <> s)

-- | Every scenario, the token genesis first, so that its coin is output 0
-- of the funding transaction.
scenarios :: [Scenario]
scenarios =
  [ tokenGenesis,
    p2pkhScenario "pay to public key hash, ECDSA" False 1,
    p2pkhScenario "pay to public key hash, Schnorr" True 2,
    p2shScenario "pay to script hash, 20 bytes" p2sh20 False 3,
    p2shScenario "pay to script hash, 32 bytes" p2sh32 True 5,
    multisigScenario "bare multisig, ECDSA" False,
    multisigScenario "bare multisig, Schnorr" True,
    tokenTransfer,
    tokenBurn,
    covenant,
    loop,
    function,
    dust,
    upgradableNop,
    longPayToScript,
    hashBudget,
    notPushOnly
  ]

nullFail, evalFalse :: Text
nullFail = "mandatory-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG operation)"
evalFalse =
  "mandatory-script-verify-flag-failed \
  \(Script evaluated without error but finished with a false/empty top stack element)"

-- | Pay one coin of pay to public key hash to key 99, less the fee.
payOn :: [(OutPoint, Utxo)] -> [TxOut] -> Tx
payOn coins outs = mkTx (map fst coins) outs

p2pkhScenario :: String -> Bool -> Int -> Scenario
p2pkhScenario name schnorrMode n =
  Scenario
    { name,
      needs = const [TxOut fund (p2pkhOf n)],
      spends = \coins ->
        let good = signP2pkh schnorrMode n (map snd coins) (payOn coins [TxOut (fund - fee) (p2pkhOf 99)])
         in (good, flipSig good),
      broken = (Just nullFail, Just "blk-bad-inputs")
    }

-- | A redeem script that checks a signature of key n, in a script hash of
-- either size: the good spend reveals it, the bad one reveals that of key
-- n + 1 with a signature of that key.
p2shScenario :: String -> (ByteString -> ByteString) -> Bool -> Int -> Scenario
p2shScenario name wrap schnorrMode n =
  Scenario
    { name,
      needs = const [TxOut fund (wrap (redeem n))],
      spends = \coins ->
        let base = payOn coins [TxOut (fund - fee) (p2pkhOf 99)]
            spendWith k =
              unlockWith $ \tx i ->
                push (sign (fromMode schnorrMode) k (digestOf tx (map snd coins) i (redeem k))) <> push (redeem k)
         in (spendWith n base, spendWith (n + 1) base),
      broken = (Just evalFalse, Just "blk-bad-inputs")
    }
  where
    redeem k = push (pubOf k) <> ops [OP_CHECKSIG]

-- | One of keys 6 and 7, in bare multisig: in the legacy mode with a null
-- dummy and ECDSA, or in the Schnorr mode whose dummy is a field of bits.
-- The bad spend signs with key 8 in the legacy mode, and points at key 6
-- with the signature of key 7 in the Schnorr mode.
multisigScenario :: String -> Bool -> Scenario
multisigScenario name schnorrMode =
  Scenario
    { name,
      needs = const [TxOut fund lock],
      spends = \coins ->
        let base = payOn coins [TxOut (fund - fee) (p2pkhOf 99)]
            with dummy =
              unlockWith $ \tx i ->
                dummy <> push (sign (fromMode schnorrMode) 7 (digestOf tx (map snd coins) i lock))
            with8 =
              unlockWith $ \tx i ->
                ops [OP_0] <> push (ecdsa 8 (digestOf tx (map snd coins) i lock))
         in if schnorrMode
              then (with (ops [OP_2]) base, with (ops [OP_1]) base)
              else (with (ops [OP_0]) base, with8 base),
      broken = (Just nullFail, Just "blk-bad-inputs")
    }
  where
    lock = ops [OP_1] <> push (pubOf 6) <> push (pubOf 7) <> ops [OP_2, OP_CHECKMULTISIG]

-- | Make tokens: the category is the transaction whose output 0 the first
-- input spends. The bad one names another category.
tokenGenesis :: Scenario
tokenGenesis =
  Scenario
    { name = "token genesis",
      needs = const [TxOut fund (p2pkhOf 10)],
      spends = \coins ->
        let mint cat =
              signP2pkh True 10 (map snd coins) $
                payOn coins [tokenOut (fund - fee) (TokenData cat 1000 (Just minting)) (p2pkhOf 11)]
            minting = NFToken MintingCapability "a"
            category = case coins of
              (op, _) : _ -> op.hash
              [] -> error "coin"
         in (mint category, mint (TxHash (sha256 ("another category" :: ByteString)))),
      broken = (Just "bad-txns-token-invalid-category", Just "bad-txns-token-invalid-category")
    }

-- | Move fungible tokens; the bad one pays more than it has.
tokenTransfer :: Scenario
tokenTransfer =
  Scenario
    { name = "token transfer",
      needs = \cat -> [tokenOut fund (TokenData cat 500 Nothing) (p2pkhOf 12)],
      spends = \coins ->
        let cat = categoryOf coins
            move amount =
              signP2pkh False 12 (map snd coins) $
                payOn coins [tokenOut (fund - fee) (TokenData cat amount Nothing) (p2pkhOf 13)]
         in (move 500, move 600),
      broken = (Just "bad-txns-token-in-belowout", Just "bad-txns-token-in-belowout")
    }

categoryOf :: [(OutPoint, Utxo)] -> TxHash
categoryOf coins = case [t.category | (_, u) <- coins, Tokens t <- [outputTokens u.output]] of
  c : _ -> c
  [] -> error "no tokens"

-- | Burn fungible tokens and an immutable token by paying no token out; the
-- bad one makes an immutable token that no input holds.
tokenBurn :: Scenario
tokenBurn =
  Scenario
    { name = "token burn",
      needs = \cat -> [tokenOut fund (TokenData cat 300 (Just (NFToken NoCapability "ab"))) (p2pkhOf 14)],
      spends = \coins ->
        let cat = categoryOf coins
            burn outs = signP2pkh True 14 (map snd coins) (payOn coins outs)
         in ( burn [TxOut (fund - fee) (p2pkhOf 15)],
              burn [tokenOut (fund - fee) (TokenData cat 0 (Just (NFToken NoCapability "cd"))) (p2pkhOf 15)]
            ),
      broken = (Just "bad-txns-token-nft-ex-nihilo", Just "bad-txns-token-nft-ex-nihilo")
    }

-- | A covenant: output 0 must pay to the same script, at most 'fee' less.
covenant :: Scenario
covenant =
  Scenario
    { name = "introspection covenant",
      needs = const [TxOut fund lock],
      spends = \coins ->
        ( payOn coins [TxOut (fund - fee) lock],
          payOn coins [TxOut (fund - fee) (p2pkhOf 16)]
        ),
      broken =
        ( Just "mandatory-script-verify-flag-failed (Script failed an OP_EQUALVERIFY operation)",
          Just "blk-bad-inputs"
        )
    }
  where
    lock =
      ops [OP_0, OP_OUTPUTBYTECODE, OP_INPUTINDEX, OP_UTXOBYTECODE, OP_EQUALVERIFY]
        <> ops [OP_0, OP_OUTPUTVALUE, OP_INPUTINDEX, OP_UTXOVALUE]
        <> push (B.pack [0xd0, 0x07])
        <> ops [OP_SUB, OP_GREATERTHANOREQUAL]

-- | A loop of 2026 that counts to 3, compared with the number the input
-- script gives.
loop :: Scenario
loop =
  Scenario
    { name = "loop (OP_BEGIN, OP_UNTIL)",
      needs = const [TxOut fund lock],
      spends = \coins ->
        let base = payOn coins [TxOut (fund - fee) (p2pkhOf 17)]
            with n = base {inputs = map (setScript (ops [n])) base.inputs}
         in (with OP_3, with OP_4),
      broken = (Just evalFalse, Just "blk-bad-inputs")
    }
  where
    lock = ops [OP_0, OP_BEGIN, OP_1ADD, OP_DUP, OP_3, OP_NUMEQUAL, OP_UNTIL, OP_NUMEQUAL]

-- | A function of 2026 that doubles a number, called twice: the input
-- script must give a quarter of 8.
function :: Scenario
function =
  Scenario
    { name = "function (OP_DEFINE, OP_INVOKE)",
      needs = const [TxOut fund lock],
      spends = \coins ->
        let base = payOn coins [TxOut (fund - fee) (p2pkhOf 18)]
            with n = base {inputs = map (setScript (ops [n])) base.inputs}
         in (with OP_2, with OP_3),
      broken = (Just evalFalse, Just "blk-bad-inputs")
    }
  where
    lock =
      push (ops [OP_DUP, OP_ADD])
        <> ops [OP_1, OP_DEFINE, OP_1, OP_INVOKE, OP_1, OP_INVOKE, OP_8, OP_NUMEQUAL]

-- | Relay only: an output under the dust threshold.
dust :: Scenario
dust =
  Scenario
    { name = "dust output (relay only)",
      needs = const [TxOut fund (p2pkhOf 19)],
      spends = \coins ->
        let pay outs = signP2pkh True 19 (map snd coins) (payOn coins outs)
         in ( pay [TxOut (fund - fee - 546) (p2pkhOf 98), TxOut 546 (p2pkhOf 99)],
              pay [TxOut (fund - fee - 545) (p2pkhOf 98), TxOut 545 (p2pkhOf 99)]
            ),
      broken = (Just "dust", Nothing)
    }

-- | Relay only: an opcode kept for upgrades (@OP_NOP1@) in a locking
-- script. The good spend is of a script without it.
upgradableNop :: Scenario
upgradableNop =
  Scenario
    { name = "OP_NOP1 (relay only)",
      needs = const [TxOut fund (ops [OP_1]), TxOut fund (ops [OP_NOP1, OP_1])],
      spends = \coins -> case coins of
        [a, b] ->
          (payOn [a] [TxOut (fund - fee) (p2pkhOf 99)], payOn [b] [TxOut (fund - fee) (p2pkhOf 99)])
        _ -> error "coins",
      broken = (Just "non-mandatory-script-verify-flag (NOPx reserved for soft-fork upgrades)", Nothing)
    }

-- | Relay only: a coin of a locking script of no template over 201 bytes.
-- The good spend is of one of exactly 201 bytes.
longPayToScript :: Scenario
longPayToScript =
  Scenario
    { name = "pay to script over 201 bytes (relay only)",
      needs = const [TxOut fund (long 197), TxOut fund (long 198)],
      spends = \coins -> case coins of
        [a, b] ->
          (payOn [a] [TxOut (fund - fee) (p2pkhOf 99)], payOn [b] [TxOut (fund - fee) (p2pkhOf 99)])
        _ -> error "coins",
      broken = (Just "bad-txns-nonstandard-inputs", Nothing)
    }
  where
    long n = pushDataScript (B.replicate n 0x5a) <> ops [OP_DROP, OP_1]

-- | Relay only: hashing within the budget of a block but over the budget
-- of relay (upgrade 11), which the node still reports as mandatory, since
-- the rerun keeps the costs of relay.
hashBudget :: Scenario
hashBudget =
  Scenario
    { name = "hash iterations over the budget of relay (relay only)",
      needs = const [TxOut fund (hashes 20), TxOut fund (hashes 21)],
      spends = \coins -> case coins of
        [a, b] ->
          (payOn [a] [TxOut (fund - fee) (p2pkhOf 99)], payOn [b] [TxOut (fund - fee) (p2pkhOf 99)])
        _ -> error "coins",
      broken = (Just "mandatory-script-verify-flag-failed (Hash iteration limit exceeded)", Nothing)
    }
  where
    hashes n = ops (OP_1 : replicate n OP_SHA256)

-- | An input script that is not only pushes: relay says so before it runs
-- any script, a block fails it in the script (@SIGPUSHONLY@).
notPushOnly :: Scenario
notPushOnly =
  Scenario
    { name = "input script not push only",
      needs = const [TxOut fund (p2pkhOf 20)],
      spends = \coins ->
        let good = signP2pkh False 20 (map snd coins) (payOn coins [TxOut (fund - fee) (p2pkhOf 99)])
         in (good, good {inputs = map (\i -> setScript (i.script <> ops [OP_NOP]) i) good.inputs}),
      broken = (Just "scriptsig-not-pushonly", Just "blk-bad-inputs")
    }

-- | The funding transaction: spends coins of pay to public key hash of key
-- 0, given with their outpoints, and pays the 'needs' of every scenario in
-- order, the rest back to key 0. Tokens are of the category of its first
-- input, which must spend an output 0.
fundingTx :: [(OutPoint, Utxo)] -> Tx
fundingTx coins = signP2pkh True 0 (map snd coins) (mkTx (map fst coins) (outs <> [change]))
  where
    category = case coins of
      (op, _) : _ -> op.hash
      [] -> error "no coin"
    outs = concat [s.needs category | s <- scenarios]
    total = sum [u.output.value | (_, u) <- coins]
    change = TxOut (total - sum (map (.value) outs) - 10000) (p2pkhOf 0)

-- | The coins of the funding transaction for each scenario, at a height.
spendFunding :: Tx -> BlockHeight -> [[(OutPoint, Utxo)]]
spendFunding tx h = go 0 scenarios
  where
    category = case tx.inputs of
      i : _ -> i.outpoint.hash
      [] -> error "no input"
    go :: Int -> [Scenario] -> [[(OutPoint, Utxo)]]
    go _ [] = []
    go k (s : rest) =
      let n = length (s.needs category)
          mine =
            [ (OutPoint (txId tx) (fromIntegral j), Utxo {output = o, height = h, coinbase = False})
            | (j, o) <- zip [k ..] (s.needs category)
            ]
       in mine : go (k + n) rest

-- | A coinbase at a height, paying this much to key 0.
coinbaseAt :: BlockHeight -> Word64 -> Tx
coinbaseAt h v =
  Tx
    { version = 2,
      inputs = [TxIn nullOutPoint (coinbaseHeightPrefix h <> "\x00\x00\x00\x00") 0xffffffff],
      outputs = [TxOut v (p2pkhOf 0)],
      witness = [],
      locktime = 0
    }

-- | The transactions after the coinbase in the canonical order.
ctorOrder :: [Tx] -> [Tx]
ctorOrder = sortOn (txIdKey . txId)

-- | A mined block on the regression test network over a parent, with a
-- coinbase that takes the subsidy and these fees, and the transactions in
-- the canonical order.
blockAt :: Network -> BlockHeader -> BlockHeight -> Word64 -> [Tx] -> Block
blockAt network parent h fees txs =
  Block {header = fromMaybe (error "mineBlock") (mineBlock network 0 header), txs = all'}
  where
    all' = coinbaseAt h (blockSubsidy network h + fees) : ctorOrder txs
    header =
      BlockHeader
        { version = 0x20000000,
          prev = headerHash parent,
          merkle = fst (blockMerkleRoot all'),
          timestamp = parent.timestamp + 600,
          bits = 0x207fffff,
          nonce = 0
        }

-- The synthetic chain of the spec: a coin of key 0 at height 100, the
-- funding transaction in block 190, the scenarios in block 200.

net :: Network
net = bchRegTest

seedCoin :: (OutPoint, Utxo)
seedCoin = (OutPoint (TxHash (sha256 ("seed" :: ByteString))) 0, Utxo (TxOut 5000000000 (p2pkhOf 0)) 100 False)

funding :: Tx
funding = fundingTx [seedCoin]

fundingHeight, height :: BlockHeight
fundingHeight = 190
height = 200

viewWith :: [(OutPoint, Utxo)] -> UtxoView
viewWith cs op = lookup op cs

-- | The mempool of the node at block 200, with the funding confirmed.
mempool :: [(OutPoint, Utxo)] -> Tx -> Verdict
mempool = mempoolWith defaultPolicy

parentState :: AblaState
parentState = initialState (ablaConfig net) 1000

-- | The mempool with another policy.
mempoolWith :: Policy -> [(OutPoint, Utxo)] -> Tx -> Verdict
mempoolWith policy coins tx =
  either (Just . rejectReason) (const Nothing) (acceptToMemoryPool policy net (ctxAt height) (viewWith coins) tx)

-- | Block 200 of these transactions, as the node checks it.
inBlock :: [(OutPoint, Utxo)] -> [Tx] -> Either BlockError BlockValid
inBlock coins txs =
  validateBlock net (ctxAt height) (Just parentState) (viewWith coins) (blockAt net net.genesisHeader height fees txs)
  where
    fees = sum (map (feeOf coins) txs)

-- | The fee of a transaction that spends these coins.
feeOf :: [(OutPoint, Utxo)] -> Tx -> Word64
feeOf coins tx =
  sum [maybe 0 (.output.value) (lookup i.outpoint coins) | i <- tx.inputs] - sum (map (.value) tx.outputs)

blockVerdict :: [(OutPoint, Utxo)] -> [Tx] -> Verdict
blockVerdict coins txs = either (Just . blockRejectReason) (const Nothing) (inBlock coins txs)

spec :: Spec
spec = describe "BCHN scenarios on regtest" $ do
  let coinsFor = spendFunding funding fundingHeight
  it "takes the funding transaction in block 190" $ do
    let r =
          validateBlock
            net
            (ctxAt fundingHeight)
            Nothing
            (viewWith [seedCoin])
            (blockAt net net.genesisHeader fundingHeight 10000 [funding])
    r `shouldSatisfy` isRight
    -- no state for the parent, above the activation: none for the block
    fmap (.abla) r `shouldBe` Right Nothing
    -- it pays to a locking script of over 201 bytes, which relay refuses
    mempoolAt fundingHeight [seedCoin] funding `shouldBe` Just "scriptpubkey"
  mapM_ (scenarioSpec coinsFor) (zip [0 ..] scenarios)
  it "takes every good spend in one block, and counts its signature checks" $ do
    let coins = concat coinsFor
        goods = [fst (s.spends c) | (s, c) <- zip scenarios coinsFor]
        r = inBlock coins goods
    -- one for each signature, two for the legacy multisig of two keys
    fmap (.sigChecks) r `shouldBe` Right 12
    fmap (.abla) r `shouldBe` fmap (\v -> Just (nextBlockState (ablaConfig net) v.size parentState)) r
    fmap (.limit) r `shouldBe` Right 32000000
  it "refuses a transaction over 3000 signature checks, in the mempool and in a block" $ do
    -- 13 inputs of 233 checks each, the most that the rule of density of
    -- relay lets an input script of 10,000 bytes make: the 13th crosses
    -- the limit. Relay refuses the size of such a transaction first, so
    -- the mempool here does not require standard transactions.
    let datasig = exportSig (signHash (keyOf 21) (sha256 B.empty))
        lock =
          ops [OP_DROP]
            <> push (B.pack [0xe9, 0x00])
            <> ops [OP_BEGIN]
            <> push datasig
            <> ops [OP_0]
            <> push (pubOf 21)
            <> ops [OP_CHECKDATASIGVERIFY, OP_1SUB, OP_DUP, OP_NOT, OP_UNTIL, OP_DROP, OP_1]
        coins =
          [ (OutPoint (TxHash (sha256 (B.pack [fromIntegral k]))) 0, Utxo (TxOut fund lock) fundingHeight False)
          | k <- [1 .. 13 :: Int]
          ]
        blob = pushDataScript (B.replicate 9990 0x5a)
        tx = (payOn coins [TxOut 1000000 (p2pkhOf 99)]) {inputs = [TxIn op blob 0xffffffff | (op, _) <- coins]}
        relaxed = defaultPolicy {requireStandard = False}
    mempoolWith relaxed coins tx
      `shouldBe` Just "non-mandatory-script-verify-flag (Validation resources exceeded (SigChecks))"
    fmap (const ()) (acceptToMemoryPool relaxed net (ctxAt height) (viewWith coins) tx)
      `shouldBe` Left (TxScriptNonMandatory 12 ErrSigChecksLimitExceeded)
    -- twelve inputs pass, with 233 checks each
    let twelve = tx {inputs = take 12 tx.inputs, outputs = [TxOut 900000 (p2pkhOf 99)]}
    fmap (.sigChecks) (acceptToMemoryPool relaxed net (ctxAt height) (viewWith coins) twelve) `shouldBe` Right 2796
    fmap (const ()) (inBlock coins [tx]) `shouldBe` Left (BlockTxSigChecks 1)
    fmap (.sigChecks) (inBlock coins [twelve]) `shouldBe` Right 2796
  it "trusts the script cache as the node does" $ do
    let s = scenarioAt 1
        c = coinsFor !! 1
        (_, bad) = s.spends c
        cached n h = if h == txId bad then Just n else Nothing
        blk = blockAt net net.genesisHeader height (feeOf c bad) [bad]
        run cache = validateBlockCached cache net (ctxAt height) (Just parentState) (viewWith c) blk
    fmap (.sigChecks) (run (cached 1)) `shouldBe` Right 1
    fmap (const ()) (run (cached 3001)) `shouldBe` Left (BlockTooManySigChecks 1)
    blockRejectReason (BlockTooManySigChecks 1) `shouldBe` "too-many-sigchecks"
    fmap (const ()) (run noScriptCache) `shouldBe` Left (BlockBadInputs 1 0 ErrSigNullFail)
  where
    scenarioAt i = scenarios !! i
    mempoolAt h coins tx =
      either (Just . rejectReason) (const Nothing) (acceptToMemoryPool defaultPolicy net (ctxAt h) (viewWith coins) tx)

scenarioSpec :: [[(OutPoint, Utxo)]] -> (Int, Scenario) -> Spec
scenarioSpec coinsFor (i, s) = describe s.name $ do
  let coins = coinsFor !! i
      (good, bad) = s.spends coins
  it "takes the good spend in the mempool and in a block" $ do
    mempool coins good `shouldBe` Nothing
    blockVerdict coins [good] `shouldBe` Nothing
  it "answers the bad spend as the node does" $
    (mempool coins bad, blockVerdict coins [bad]) `shouldBe` s.broken
