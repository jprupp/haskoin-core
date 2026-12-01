{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The cases that scripts decide, against a regtest node of Bitcoin Core
-- 32.1: a spend of every standard kind of output (P2PK, P2PKH, bare
-- multisig, P2SH, P2WPKH, P2WSH, both nested in P2SH, Taproot by the key
-- and by a script, with @OP_CHECKSIGADD@), signed here, good and with one
-- thing broken. Each is compared, verdict and reject string, with
-- @testmempoolaccept@ (through 'acceptTransaction') and in a block with
-- @getblocktemplate@ in proposal mode (through 'validateBlock'), and a
-- refused block also with @submitblock@. Where the relay rules and the
-- block rules differ, both sides are tested: the mempool refuses the spend
-- and a block takes it.
--
-- The signatures are made over the digests of the interpreter of the
-- library ("Haskoin.Validation.BitcoinCore.Interpreter.SigHash"): the node
-- checks them, so a wrong digest would show as a refusal by the node.
--
-- The node checks the scripts of a block on a queue of threads (@-par=4@),
-- as a node with several cores does by default, so that a failure of a
-- script comes after every other refusal of the block.
module Haskoin.Validation.BitcoinCore.CoreScriptSpec (spec) where

import BitcoinCore
import Control.Exception (try)
import Control.Lens ((^?))
import Data.Aeson (Value (..))
import Data.Aeson.Lens (_String)
import Data.Bits (xor, (.|.))
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short (fromShort)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Word (Word32, Word64, Word8)
import Crypto.Secp256k1
  ( CompactSig (..),
    SchnorrSig (..),
    SecKey,
    compactSig,
    derivePubKey,
    exportCompactSig,
    exportPubKey,
    exportSig,
    exportXOnlyPubKey,
    importCompactSig,
    importSig,
    msg,
    secKey,
    signMsg,
    signSchnorr,
    tweak,
    tweakAddXOnlyPubKey,
    tweakAddXOnlySecKey,
  )
import Haskoin.Block.Common
import Haskoin.Block.Headers (isValidPOW)
import Haskoin.Network.Constants (btcRegTest)
import Haskoin.Crypto (addressHash, doubleSHA256)
import Haskoin.Crypto.Hash (Hash256 (..), sha256)
import Haskoin.Transaction.Common
import Haskoin.Transaction.Taproot (keyParity)
import Haskoin.Util (encodeHex)
import Haskoin.Validation.BitcoinCore.CoreSpec hiding (spec)
import Haskoin.Validation.BitcoinCore.Interpreter (ScriptError (..), scriptErrorString)
import Haskoin.Validation.BitcoinCore.Interpreter.Number (encodeNum)
import Haskoin.Validation.BitcoinCore.Interpreter.Script (pushData)
import Haskoin.Validation.BitcoinCore.Interpreter.SigHash
  ( TxContext,
    legacySigHash,
    schnorrSigHash,
    txContext,
    witnessV0SigHash,
  )
import Haskoin.Validation.BitcoinCore.Interpreter.Verify (tapbranchHash, tapleafHash)
import Haskoin.Validation.BitcoinCore.Block (blockWitnessMerkleRoot)
import Test.Hspec

{- Keys and scripts -}

-- | The secret key of a small number.
key :: Word8 -> SecKey
key n = fromMaybe (error "bad key") (secKey (B.replicate 31 0 <> B.singleton n))

pub, pubU, xonly :: SecKey -> ByteString
pub = exportPubKey True . derivePubKey
pubU = exportPubKey False . derivePubKey
xonly = exportXOnlyPubKey . derivePubKey

hash160, hash256 :: ByteString -> ByteString
hash160 = runPutS . serialize . addressHash
hash256 b = fromShort (sha256 b).get

checksig, checkmultisig, checksigadd :: Word8
checksig = 0xac
checkmultisig = 0xae
checksigadd = 0xba

p2pkh, p2wpkh, p2sh, p2wsh, p2pk :: ByteString -> ByteString
p2pk k = pushData k <> B.singleton checksig
p2pkh k = B.pack [0x76, 0xa9] <> pushData (hash160 k) <> B.pack [0x88, checksig]
p2wpkh k = B.singleton 0 <> pushData (hash160 k)
p2sh s = B.singleton 0xa9 <> pushData (hash160 s) <> B.singleton 0x87
p2wsh s = B.singleton 0 <> pushData (hash256 s)

-- | m of the keys, with @OP_CHECKMULTISIG@.
multisig :: Int -> [ByteString] -> ByteString
multisig m ks =
  B.concat [small m, B.concat (map pushData ks), small (length ks), B.singleton checkmultisig]
  where
    small n = B.singleton (0x50 + fromIntegral n)

-- | A push of a number, as @CScript() << n@ writes it.
pushNum :: Int -> ByteString
pushNum n
  | n == 0 = B.singleton 0
  | n >= 1 && n <= 16 = B.singleton (0x50 + fromIntegral n)
  | otherwise = pushData (encodeNum (fromIntegral n))

-- | A witness script that a lock time (CLTV) or a sequence (CSV) guards.
lockScript :: Word8 -> Int -> ByteString
lockScript op n = pushNum n <> B.pack [op, 0x75] <> p2pk (pub (key 1))

{- Taproot -}

-- | A Taproot output: its script, and how to spend it by a script.
data Taproot = Taproot
  { script :: !ByteString,
    -- | the secret key of the key path
    secret :: !SecKey,
    -- | each leaf: its version, its script and its control block
    leaves :: ![(Word8, ByteString, ByteString)]
  }

-- | The output of the internal key 1 and a tree of one or two leaves.
taprootOf :: [(Word8, ByteString)] -> Taproot
taprootOf leafList =
  Taproot
    { script = B.pack [0x51, 32] <> exportXOnlyPubKey outputKey,
      secret = fromMaybe (error "tweak") (tweakAddXOnlySecKey internal t),
      leaves = [(v, s, control v path) | ((v, s), path) <- zip leafList paths]
    }
  where
    internal = key 1
    hashes = [BA.convert (tapleafHash v s) :: ByteString | (v, s) <- leafList]
    (root, paths) = case hashes of
      [a] -> (a, [B.empty])
      [a, b] -> (tapbranchHash a b, [b, a])
      _ -> error "one or two leaves"
    t = fromMaybe (error "tweak") (tweak (tagged "TapTweak" (xonly internal <> root)))
    outputKey = fromMaybe (error "tweak") (tweakAddXOnlyPubKey (derivePubKey internal) t)
    control v path = B.cons (v .|. keyParity outputKey) (xonly internal) <> path

tagged :: ByteString -> ByteString -> ByteString
tagged tag m = hash256 (t <> t <> m)
  where
    t = hash256 tag

-- | A tree of two tapscripts: key 2 alone, and keys 1 and 2 with
-- @OP_CHECKSIGADD@.
tapTree :: Taproot
tapTree =
  taprootOf
    [ (0xc0, pushData (xonly (key 2)) <> B.singleton checksig),
      ( 0xc0,
        B.concat
          [ pushData (xonly (key 1)),
            B.singleton checksig,
            pushData (xonly (key 2)),
            B.pack [checksigadd, 0x52, 0x9c]
          ]
      )
    ]

-- | A tapscript of @OP_SUCCESS80@, and one of an unknown leaf version.
tapSuccess, tapUnknownLeaf :: Taproot
tapSuccess = taprootOf [(0xc0, B.pack [0x50, 0x6a])]
tapUnknownLeaf = taprootOf [(0xc2, B.singleton 0x51)]

{- The outputs that the tests spend -}

-- | The output scripts that the funding transaction pays, in order.
fundedScripts :: [ByteString]
fundedScripts =
  [ p2pk (pub (key 1)),
    p2pkh (pub (key 1)),
    multisig 1 [pub (key 1), pub (key 2)],
    p2sh msig2,
    p2wpkh (pub (key 1)),
    p2wsh (p2pk (pub (key 1))),
    p2wsh (p2pk (pubU (key 1))),
    p2wsh (lockScript 0xb1 100),
    p2wsh (lockScript 0xb2 1),
    p2sh (p2wpkh (pub (key 1))),
    p2sh (p2wsh (p2pk (pub (key 1)))),
    tapTree.script,
    tapSuccess.script,
    tapUnknownLeaf.script,
    B.pack [0x52, 32] <> B.replicate 32 7
  ]

msig2 :: ByteString
msig2 = multisig 2 [pub (key 1), pub (key 2)]

-- | The index of each kind of output in 'fundedScripts'.
oP2pk, oP2pkh, oBare, oP2sh, oP2wpkh, oP2wsh, oP2wshU, oCltv, oCsv, oNestedWpkh, oNestedWsh :: Int
oP2pk = 0
oP2pkh = 1
oBare = 2
oP2sh = 3
oP2wpkh = 4
oP2wsh = 5
oP2wshU = 6
oCltv = 7
oCsv = 8
oNestedWpkh = 9
oNestedWsh = 10

oTapTree, oTapSuccess, oTapUnknown, oWitnessV2 :: Int
oTapTree = 11
oTapSuccess = 12
oTapUnknown = 13
oWitnessV2 = 14

amount :: Word64
amount = 1000000

fee :: Word64
fee = 2000

-- | The chain after a block that holds the funding transaction, and the
-- outpoint of each funded output.
data Funded = Funded
  { chain :: !Chain,
    coins :: ![OutPoint]
  }

-- | Mine, then fund one output of each kind from a coinbase, and mine it.
fund :: Node -> IO Funded
fund node = do
  chain0 <- mine node
  let total = subsidy - fromIntegral (length fundedScripts) * amount - 10000
      funding =
        Tx
          2
          [TxIn (coinbaseOut chain0 1) anyoneSig 0xffffffff]
          (map (TxOut amount) fundedScripts <> [TxOut total anyoneScript])
          []
          0
  _ <- rpc node "sendrawtransaction" [String (encodeHex (runPutS (serialize funding)))]
  chain1 <- mineMore node 1
  let coins = [OutPoint (txHash funding) (fromIntegral i) | (i, _) <- zip [0 :: Int ..] fundedScripts]
  return Funded {chain = chain1, coins}

{- Spending -}

-- | How an input is spent: its sequence, the lock time of the transaction,
-- and its input script and witness made from the context of the
-- transaction without them.
data Spend = Spend
  { coin :: !Int,
    sequence :: !Word32,
    locktime :: !Word32,
    unlock :: TxContext -> (ByteString, [ByteString])
  }

spendOf :: Int -> (TxContext -> (ByteString, [ByteString])) -> Spend
spendOf c = Spend c 0xfffffffd 0

-- | The transaction of a spend, which pays the coin less 'fee' to
-- 'anyoneScript'.
spendTx :: Funded -> Spend -> Tx
spendTx f s = Tx 2 [TxIn outpoint scriptSig s.sequence] outputs [witness | not (null witness)] s.locktime
  where
    outputs = [TxOut (amount - fee) anyoneScript]
    outpoint = f.coins !! s.coin
    unsigned = Tx 2 [TxIn outpoint B.empty s.sequence] outputs [] s.locktime
    ctx = fromMaybe (error "no context") (txContext unsigned [TxOut amount (fundedScripts !! s.coin)])
    (scriptSig, witness) = s.unlock ctx

hashBytes :: Hash256 -> ByteString
hashBytes h = fromShort h.get

ecdsa :: SecKey -> Hash256 -> ByteString
ecdsa k h = exportSig (signMsg k (fromMaybe (error "msg") (msg (hashBytes h))))

-- | A legacy signature of input 0 over a script code, with the hash type
-- byte that the digest is made with.
legacySig :: SecKey -> ByteString -> Word8 -> TxContext -> ByteString
legacySig k code ht ctx = B.snoc (ecdsa k (legacySigHash ctx 0 code (fromIntegral ht))) ht

-- | A signature of BIP 143 of input 0.
v0Sig :: SecKey -> ByteString -> Word8 -> TxContext -> ByteString
v0Sig k code ht ctx = B.snoc (ecdsa k (witnessV0SigHash ctx 0 code amount (fromIntegral ht))) ht

-- | A signature of BIP 341 of input 0: of the key path, or of a leaf.
schnorr :: SecKey -> Word8 -> Maybe ByteString -> Maybe (Word8, ByteString) -> TxContext -> ByteString
schnorr k ht annex leaf ctx =
  let h = fromMaybe (error "sighash") (schnorrSigHash ctx 0 ht annex leafData)
      leafData = (\(v, s) -> (tapleafHash v s, 0xffffffff)) <$> leaf
      body = (.get) (signSchnorr k (fromMaybe (error "msg") (msg (hashBytes h))))
   in if ht == 0 then body else B.snoc body ht

-- | The same ECDSA signature with S replaced by the order of the curve
-- less S: as valid, but not low S.
highS :: ByteString -> ByteString
highS sigWithType = case B.unsnoc sigWithType of
  Just (der, ht) -> case importDer der of
    Just compact ->
      let (r, s) = B.splitAt 32 compact
          s' = integerBytes (order - bytesInteger s)
       in B.snoc (maybe der exportSig (compactSig (r <> s') >>= importCompactSig)) ht
    Nothing -> error "bad signature"
  Nothing -> error "empty signature"
  where
    importDer der = (.get) . exportCompactSig <$> importSig der
    order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
    bytesInteger = B.foldl' (\acc b -> acc * 256 + toInteger b) 0
    integerBytes n = B.pack [fromInteger ((n `div` (256 ^ i)) `mod` 256) | i <- [31, 30 .. 0 :: Int]]

-- | One byte of a signature flipped, inside R, which keeps the encoding.
flipped :: ByteString -> ByteString
flipped s = B.take 10 s <> B.singleton (B.index s 10 `xor` 1) <> B.drop 11 s

{- The verdicts -}

mem, blk :: ScriptError -> Maybe Text
mem e = Just ("mempool-script-verify-flag-failed (" <> scriptErrorString e <> ")")
blk e = Just ("block-script-verify-flag-failed (" <> scriptErrorString e <> ")")

-- | A block on the tip with these transactions, a coinbase that claims
-- the subsidy and the fees and more, and a witness commitment.
blockWith :: Chain -> Word64 -> [Tx] -> Block
blockWith c extra txs = committed (onTip c (coinbaseFor c (subsidy + fee * fromIntegral (length txs) + extra) : txs))

committed :: Block -> Block
committed block = case block.txs of
  (Tx v ins outs _ l : rest) ->
    let root = blockWitnessMerkleRoot block
        commitment = doubleSHA256 (runPutS (serialize root) <> B.replicate 32 0)
        script = B.pack [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed] <> runPutS (serialize commitment)
        coinbase = Tx v ins (outs <> [TxOut 0 script]) [[B.replicate 32 0]] l
     in rooted (Block block.header (coinbase : rest))
  [] -> block

-- | The answer of @submitblock@ for a block with the proof of work of
-- regtest: 'Nothing' when the block is taken.
submitBlock :: Chain -> Block -> IO (Maybe Text)
submitBlock c (Block h txs) = do
  -- half of the hashes meet the target of regtest
  let solved = case [h' | n <- [0 .. 1000], let h' = h {nonce = n}, isValidPOW btcRegTest h'] of
        h' : _ -> Block h' txs
        [] -> Block h txs
  r <- try (rpc c.node "submitblock" [String (encodeHex (runPutS (serialize solved)))])
  return $ case r of
    Right Null -> Nothing
    Right v -> Just (fromMaybe "unexpected answer" (v ^? _String))
    Left (RpcError _ e) -> Just ("error: " <> fromMaybe "" (e ^? _String))

spec :: Spec
spec = describe "Bitcoin Core scripts, against Bitcoin Core" $
  aroundNodeWith ["-par=4"] fund $ do
    let -- a spend, its verdict in the mempool, and in a block
        same :: String -> Spend -> Maybe Text -> Maybe Text -> SpecWith Funded
        same name s inPool inBlock = it name $ \f -> do
          let tx = spendTx f s
              block = blockWith f.chain 0 [tx]
          n <- nodeTx f.chain tx
          l <- libraryTx f.chain tx
          (n, l) `shouldBe` (inPool, inPool)
          nb <- nodeBlock f.chain block
          lb <- libraryBlock f.chain block
          (nb, lb) `shouldBe` (inBlock, inBlock)
          -- a refused block, also when submitted
          case inBlock of
            Just _ -> submitBlock f.chain block `shouldReturn` inBlock
            Nothing -> return ()
        valid name s = same name s Nothing Nothing
        k1 = key 1
        k2 = key 2
        pk1 = pub k1
        sig1 = pushData
    describe "P2PK and P2PKH" $ do
      valid "P2PK" $ spendOf oP2pk $ \ctx -> (sig1 (legacySig k1 (fundedScripts !! oP2pk) 1 ctx), [])
      same
        "P2PK with a bad signature"
        (spendOf oP2pk $ \ctx -> (pushData (flipped (legacySig k1 (fundedScripts !! oP2pk) 1 ctx)), []))
        (mem ErrSigNullFail)
        (blk ErrEvalFalse)
      let pkh = fundedScripts !! oP2pkh
          pkhSpend f = spendOf oP2pkh $ \ctx -> let (a, b) = f ctx in (a, b)
      valid "P2PKH" $ pkhSpend $ \ctx -> (pushData (legacySig k1 pkh 1 ctx) <> pushData pk1, [])
      same
        "P2PKH signed with an undefined hash type"
        (pkhSpend $ \ctx -> (pushData (legacySig k1 pkh 5 ctx) <> pushData pk1, []))
        (mem ErrSigHashType)
        Nothing
      same
        "P2PKH signed with SIGHASH_ALL and marked SIGHASH_SINGLE"
        ( pkhSpend $ \ctx ->
            let s = legacySig k1 pkh 1 ctx in (pushData (B.snoc (B.take (B.length s - 1) s) 3) <> pushData pk1, [])
        )
        (mem ErrSigNullFail)
        (blk ErrEvalFalse)
      same
        "P2PKH with a push that is not minimal"
        ( pkhSpend $ \ctx ->
            let s = legacySig k1 pkh 1 ctx
             in (B.pack [0x4c, fromIntegral (B.length s)] <> s <> pushData pk1, [])
        )
        (mem ErrMinimalData)
        Nothing
      same
        "P2PKH with an item left on the stack"
        (pkhSpend $ \ctx -> (B.singleton 0x51 <> pushData (legacySig k1 pkh 1 ctx) <> pushData pk1, []))
        (mem ErrCleanStack)
        Nothing
      same
        "P2PKH with an input script that does more than push"
        (pkhSpend $ \ctx -> (B.singleton 0x61 <> pushData (legacySig k1 pkh 1 ctx) <> pushData pk1, []))
        (Just "scriptsig-not-pushonly")
        Nothing
      same
        "P2PKH with a witness"
        (pkhSpend $ \ctx -> (pushData (legacySig k1 pkh 1 ctx) <> pushData pk1, [B.singleton 1]))
        (Just "bad-witness-nonstandard")
        (blk ErrWitnessUnexpected)
    describe "multisig" $ do
      let bare = fundedScripts !! oBare
      valid "bare 1 of 2" $ spendOf oBare $ \ctx -> (B.singleton 0 <> pushData (legacySig k1 bare 1 ctx), [])
      same
        "bare 1 of 2 with a dummy that is not null"
        (spendOf oBare $ \ctx -> (B.singleton 0x51 <> pushData (legacySig k1 bare 1 ctx), []))
        (mem ErrSigNullDummy)
        (blk ErrSigNullDummy)
      let sigs a b ctx =
            B.concat [B.singleton 0, pushData (legacySig a msig2 1 ctx), pushData (legacySig b msig2 1 ctx)]
      valid "P2SH 2 of 2" $ spendOf oP2sh $ \ctx -> (sigs k1 k2 ctx <> pushData msig2, [])
      same
        "P2SH 2 of 2 with the signatures in the wrong order"
        (spendOf oP2sh $ \ctx -> (sigs k2 k1 ctx <> pushData msig2, []))
        (mem ErrSigNullFail)
        (blk ErrEvalFalse)
    describe "SegWit version 0" $ do
      let wpkhCode = p2pkh pk1
          wpkh f = spendOf oP2wpkh f
      valid "P2WPKH" $ wpkh $ \ctx -> (B.empty, [v0Sig k1 wpkhCode 1 ctx, pk1])
      same
        "P2WPKH with a high S"
        (wpkh $ \ctx -> (B.empty, [highS (v0Sig k1 wpkhCode 1 ctx), pk1]))
        (mem ErrSigHighS)
        Nothing
      same
        "P2WPKH with an input script"
        (wpkh $ \ctx -> (B.pack [2, 1, 1], [v0Sig k1 wpkhCode 1 ctx, pk1]))
        (mem ErrWitnessMalleated)
        (blk ErrWitnessMalleated)
      same
        "P2WPKH with its witness stripped"
        (wpkh $ \_ -> (B.empty, []))
        (mem ErrWitnessProgramMismatch)
        (blk ErrWitnessProgramMismatch)
      let ws = p2pk pk1
          wsU = p2pk (pubU k1)
      valid "P2WSH" $ spendOf oP2wsh $ \ctx -> (B.empty, [v0Sig k1 ws 1 ctx, ws])
      same
        "P2WSH of an uncompressed key"
        (spendOf oP2wshU $ \ctx -> (B.empty, [v0Sig k1 wsU 1 ctx, wsU]))
        (mem ErrWitnessPubKeyType)
        Nothing
      let cltv = lockScript 0xb1 100
          csv = lockScript 0xb2 1
          locked c s sq lt = Spend c sq lt $ \ctx -> (B.empty, [v0Sig k1 s 1 ctx, s])
      valid "P2WSH with a lock time that has passed" (locked oCltv cltv 0xfffffffe 111)
      same
        "P2WSH with a lock time that has not passed"
        (locked oCltv cltv 0xfffffffe 99)
        (mem ErrUnsatisfiedLockTime)
        (blk ErrUnsatisfiedLockTime)
      valid "P2WSH with a relative lock time that has passed" (locked oCsv csv 1 0)
      same
        "P2WSH with a relative lock time that the sequence does not meet"
        (locked oCsv csv 0 0)
        (mem ErrUnsatisfiedLockTime)
        (blk ErrUnsatisfiedLockTime)
      let nestedWpkh = p2wpkh pk1
      valid "P2WPKH in P2SH" $ spendOf oNestedWpkh $ \ctx -> (pushData nestedWpkh, [v0Sig k1 wpkhCode 1 ctx, pk1])
      same
        "P2WPKH in P2SH with more than the redeem script in the input script"
        (spendOf oNestedWpkh $ \ctx -> (B.singleton 0 <> pushData nestedWpkh, [v0Sig k1 wpkhCode 1 ctx, pk1]))
        (mem ErrWitnessMalleatedP2SH)
        (blk ErrWitnessMalleatedP2SH)
      same
        "P2WPKH in P2SH pushed with OP_PUSHDATA1"
        ( spendOf oNestedWpkh $ \ctx ->
            (B.pack [0x4c, fromIntegral (B.length nestedWpkh)] <> nestedWpkh, [v0Sig k1 wpkhCode 1 ctx, pk1])
        )
        (mem ErrMinimalData)
        (blk ErrWitnessMalleatedP2SH)
      valid "P2WSH in P2SH" $ spendOf oNestedWsh $ \ctx -> (pushData (p2wsh ws), [v0Sig k1 ws 1 ctx, ws])
    describe "Taproot" $ do
      let tap f = spendOf oTapTree f
          sk = tapTree.secret
      valid "key path" $ tap $ \ctx -> (B.empty, [schnorr sk 0 Nothing Nothing ctx])
      valid "key path with SIGHASH_ALL" $ tap $ \ctx -> (B.empty, [schnorr sk 1 Nothing Nothing ctx])
      same
        "key path with a bad signature"
        (tap $ \ctx -> (B.empty, [flipped (schnorr sk 0 Nothing Nothing ctx)]))
        (mem ErrSchnorrSig)
        (blk ErrSchnorrSig)
      same
        "key path with a hash type byte of 0"
        (tap $ \ctx -> (B.empty, [B.snoc (schnorr sk 0 Nothing Nothing ctx) 0]))
        (mem ErrSchnorrSigHashType)
        (blk ErrSchnorrSigHashType)
      let annex = B.pack [0x50, 1, 2, 3]
      same
        "key path with an annex"
        (tap $ \ctx -> (B.empty, [schnorr sk 0 (Just annex) Nothing ctx, annex]))
        (Just "bad-witness-nonstandard")
        Nothing
      let (vA, scriptA, controlA) = leafAt 0 tapTree
          (vB, scriptB, controlB) = leafAt 1 tapTree
          leafA = Just (vA, scriptA)
          leafB = Just (vB, scriptB)
      valid "script path" $ tap $ \ctx -> (B.empty, [schnorr k2 0 Nothing leafA ctx, scriptA, controlA])
      valid "script path with OP_CHECKSIGADD" $ tap $ \ctx ->
        (B.empty, [schnorr k2 0 Nothing leafB ctx, schnorr k1 0 Nothing leafB ctx, scriptB, controlB])
      same
        "script path with OP_CHECKSIGADD and one signature empty"
        (tap $ \ctx -> (B.empty, [B.empty, schnorr k1 0 Nothing leafB ctx, scriptB, controlB]))
        (mem ErrEvalFalse)
        (blk ErrEvalFalse)
      same
        "script path with an undefined hash type"
        (tap $ \ctx -> (B.empty, [B.snoc (schnorr k2 0 Nothing leafA ctx) 4, scriptA, controlA]))
        (mem ErrSchnorrSigHashType)
        (blk ErrSchnorrSigHashType)
      same
        "script path with the internal key of another"
        ( tap $ \ctx ->
            let control = B.take 1 controlA <> xonly (key 3) <> B.drop 33 controlA
             in (B.empty, [schnorr k2 0 Nothing leafA ctx, scriptA, control])
        )
        (mem ErrWitnessProgramMismatch)
        (blk ErrWitnessProgramMismatch)
      same
        "script path with a control block of a wrong size"
        (tap $ \ctx -> (B.empty, [schnorr k2 0 Nothing leafA ctx, scriptA, B.snoc controlA 0]))
        (mem ErrTaprootWrongControlSize)
        (blk ErrTaprootWrongControlSize)
      let (_, successScript, successControl) = leafAt 0 tapSuccess
          (_, unknownScript, unknownControl) = leafAt 0 tapUnknownLeaf
      same
        "a tapscript with OP_SUCCESS80"
        (spendOf oTapSuccess $ \_ -> (B.empty, [successScript, successControl]))
        (mem ErrDiscourageOpSuccess)
        Nothing
      same
        "a leaf of an unknown version"
        (spendOf oTapUnknown $ \_ -> (B.empty, [unknownScript, unknownControl]))
        (mem ErrDiscourageUpgradableTaprootVersion)
        Nothing
      same
        "a witness program of version 2"
        (spendOf oWitnessV2 $ \_ -> (B.empty, []))
        (Just "bad-txns-nonstandard-inputs")
        Nothing
    describe "blocks" $ do
      it "takes a block with a good spend of every kind" $ \f -> do
        let spends =
              [ spendOf oP2pk $ \ctx -> (sig1 (legacySig k1 (fundedScripts !! oP2pk) 1 ctx), []),
                spendOf oP2wpkh $ \ctx -> (B.empty, [v0Sig k1 (p2pkh pk1) 1 ctx, pk1]),
                spendOf oTapTree $ \ctx -> (B.empty, [schnorr tapTree.secret 0 Nothing Nothing ctx]),
                spendOf oTapSuccess $ \_ -> let (_, s, c) = leafAt 0 tapSuccess in (B.empty, [s, c]),
                spendOf oWitnessV2 $ \_ -> (B.empty, [])
              ]
            block = blockWith f.chain 0 (map (spendTx f) spends)
        nb <- nodeBlock f.chain block
        lb <- libraryBlock f.chain block
        (nb, lb) `shouldBe` (Nothing, Nothing)
      it "gives the claim of the coinbase before a bad script, as a node with threads" $ \f -> do
        let bad = spendOf oTapTree $ \ctx -> (B.empty, [flipped (schnorr tapTree.secret 0 Nothing Nothing ctx)])
            block = blockWith f.chain 1 [spendTx f bad]
        nb <- nodeBlock f.chain block
        lb <- libraryBlock f.chain block
        (nb, lb) `shouldBe` (Just "bad-cb-amount", Just "bad-cb-amount")
  where
    leafAt :: Int -> Taproot -> (Word8, ByteString, ByteString)
    leafAt i t = t.leaves !! i
