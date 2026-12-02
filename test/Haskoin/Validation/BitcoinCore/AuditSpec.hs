{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The audit of the rules of Bitcoin beside Bitcoin Core 32.1
-- (@doc\/validation\/audit-bitcoin-core.md@): the cases that the test
-- vectors of the node do not reach, each settled against a regtest node,
-- and properties that pit two ways to the same answer against each other.
--
-- * Without a node: script numbers against a model on 'Integer' over the
--   whole range of 64 bits; the reader of opcodes, @FindAndDelete@ and the
--   counters of signature operations against models written from the C++
--   on lists of bytes; the lax DER parser against libsecp256k1.
-- * Against the node, a transaction for the mempool: every dust threshold
--   at and below it, the standard forms of an output script and the forms
--   one byte away from them, the limits of sizes, of versions, of
--   signature operations and of fees, each at and above it, the lock
--   times at their boundaries, and what the node says of the size and the
--   fee of what it takes.
-- * Against the node, a block: the coinbase, the witness commitment in
--   every form the search for it can meet, the weight and the size at the
--   limit, the lock times of BIP 68 on coins of the block itself.
-- * Against the node, bytes: transactions changed at random, read inside
--   a block by both, which must fail together or give the same ids.
-- * Against the node, the count of signature operations of random
--   scripts, of which the node only says whether a block is over the
--   limit: a block is made to land on the limit, and one above.
-- * Against the node, the form of an output script (@decodescript@).
module Haskoin.Validation.BitcoinCore.AuditSpec (spec) where

import BitcoinCore
import Control.Exception (try)
import Control.Lens ((^?))
import Control.Monad (forM, forM_)
import Crypto.Secp256k1
  ( derivePubKey,
    exportCompactSig,
    exportPubKey,
    exportSig,
    exportXOnlyPubKey,
    importSig,
    msg,
    secKey,
    signMsg,
    tweak,
    tweakAddXOnlyPubKey,
  )
import Data.Aeson (Value (..), object, (.=))
import Data.Aeson.Lens (key, values, _Integer, _Number, _String)
import Data.Bits (xor, (.&.), (.|.))
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short (fromShort)
import Data.Bytes.Get (runGetS)
import Data.Bytes.Put (putWord32le, runPutS)
import Data.Bytes.Serial (deserialize, serialize)
import Data.Int (Int64)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64, Word8)
import Haskoin.Block.Common
import Haskoin.Crypto (addressHash, doubleSHA256)
import Haskoin.Crypto.Hash (sha256)
import Haskoin.Network.Common (putVarInt)
import Haskoin.Network.Constants (btcRegTest)
import Haskoin.Transaction.Common
import Haskoin.Transaction.Taproot (keyParity)
import Haskoin.Util (encodeHex)
import Haskoin.Validation.BitcoinCore.Block
import Haskoin.Validation.BitcoinCore.CoreSpec hiding (spec)
import Haskoin.Validation.BitcoinCore.Interpreter
  ( ScriptError (..),
    SigVersion (..),
    emptyExecData,
    evalScript,
    noFlags,
    nullChecker,
  )
import Haskoin.Validation.BitcoinCore.Interpreter.Number
import Haskoin.Validation.BitcoinCore.Interpreter.Script
  ( OpResult (..),
    findAndDelete,
    isPushOnly,
    pushData,
    readOp,
  )
import Haskoin.Validation.BitcoinCore.Interpreter.Signature (checkLowS, isValidSignatureEncoding, parseDerLax)
import Haskoin.Validation.BitcoinCore.Interpreter.Verify (tapleafHash)
import Haskoin.Validation.BitcoinCore.Policy
import Haskoin.Validation.BitcoinCore.Transaction
import Haskoin.Validation.Common
import Test.Hspec hiding (after)
import Test.Hspec.QuickCheck (modifyMaxSuccess, prop)
import Test.QuickCheck hiding (sized, witness, (.&.))
import Test.QuickCheck.Gen (unGen)
import Test.QuickCheck.Random (mkQCGen)

spec :: Spec
spec = do
  describe "Audit of the rules of Bitcoin Core, models" $ do
    modifyMaxSuccess (const 3000) $ do
      numberModelSpec
      readerModelSpec
      sigOpModelSpec
    derSpec
    stackLimitSpec
  describe "Audit of the rules of Bitcoin Core, against Bitcoin Core: transactions" $
    aroundNodeWith ["-par=4"] fund transactionSpec
  describe "Audit of the rules of Bitcoin Core, against Bitcoin Core: blocks" $
    aroundNodeWith ["-par=4"] fund blockSpec
  describe "Audit of the rules of Bitcoin Core, against Bitcoin Core: bytes and counts" $
    aroundNodeWith ["-par=4"] fund bytesSpec
  describe "Audit of the rules of Bitcoin Core, against Bitcoin Core: time" $
    aroundNodeWith ["-par=4"] return timeSpec
  describe "Audit of the rules of Bitcoin Core, against Bitcoin Core: coins of the mempool" $
    aroundNodeWith ["-par=4"] fund mempoolSpec
  describe "Audit of the rules of Bitcoin Core, against Bitcoin Core: the height in the coinbase" $
    aroundNodeWith ["-par=4"] return heightSpec

{- Models, without a node -}

-- | @CScriptNum::serialize@ on 'Integer': the magnitude in bytes, least
-- first, and the sign in the top bit of the last, in a byte of its own when
-- that bit is taken.
modelEncode :: Integer -> [Word8]
modelEncode 0 = []
modelEncode n =
  let digits = bytesOf (abs n)
      top = last digits
      signBit = if n < 0 then 0x80 else 0x00
   in if top .&. 0x80 /= 0 then digits <> [signBit] else init digits <> [top .|. signBit]
  where
    bytesOf 0 = []
    bytesOf m = fromInteger (m `mod` 256) : bytesOf (m `div` 256)

-- | @CScriptNum::set_vch@ on 'Integer'.
modelDecode :: [Word8] -> Integer
modelDecode [] = 0
modelDecode bytes =
  let magnitude = sum [toInteger b * 256 ^ i | (i, b) <- zip [0 :: Int ..] (init bytes <> [last bytes .&. 0x7f])]
   in if last bytes .&. 0x80 /= 0 then negate magnitude else magnitude

numberModelSpec :: Spec
numberModelSpec = describe "script numbers, against a model on Integer" $ do
  let wide =
        oneof
          [ arbitrary,
            choose (minBound, maxBound),
            (\k s -> s * (2 ^ k) + 1) <$> choose (0, 62 :: Int) <*> elements [1, -1]
          ]
      edges = [s * (2 ^ k) + d | k <- [0 .. 63 :: Int], s <- [1, -1], d <- [-1, 0, 1]] :: [Integer]
      inRange n = n >= toInteger (minBound :: Int64) && n <= toInteger (maxBound :: Int64)
  prop "writes any number of 64 bits as the model" $
    forAll wide $ \n -> B.unpack (encodeNum n) === modelEncode (toInteger (n :: Int64))
  it "writes every power of two, one less and one more, of both signs, as the model" $
    forM_ (filter inRange edges) $ \n -> B.unpack (encodeNum (fromInteger n)) `shouldBe` modelEncode n
  prop "reads back what it writes, up to 5 bytes" $
    forAll (choose (-(2 ^ (39 :: Int)) + 1, 2 ^ (39 :: Int) - 1)) $ \n ->
      decodeNum True NumSize5 (encodeNum n) === Right n
  prop "reads any bytes as the model, up to 5" $
    forAll (chooseInt (0, 5) >>= \k -> vectorOf k arbitrary) $ \bytes ->
      fmap toInteger (decodeNum False NumSize5 (B.pack bytes)) === Right (modelDecode bytes)
  prop "takes as minimal exactly what the model writes" $
    let byte = frequency [(3, elements [0, 0x80, 0x7f, 0xff, 1]), (1, arbitrary)]
     in forAll (chooseInt (0, 5) >>= (`vectorOf` byte)) $ \bytes ->
      let minimal = modelEncode (modelDecode bytes) == bytes
       in either (const False) (const True) (decodeNum True NumSize5 (B.pack bytes)) === minimal
  prop "refuses a number longer than the limit, whatever its value" $
    forAll ((,) <$> arbitraryBoundedEnum <*> chooseInt (0, 9)) $ \(limit, size) ->
      let bytes = B.replicate size 1
       in either (const False) (const True) (decodeNum False limit bytes) === (size <= numSizeBytes limit)
  prop "clamps to 32 bits as getint" $
    forAll wide $ \n ->
      toInteger (numToInt n) === max (-2147483648) (min 2147483647 (toInteger n))
  prop "CastToBool: false for zero bytes and a last byte of 0x80 only" $
    forAll (chooseInt (0, 6) >>= (`vectorOf` frequency [(4, pure 0), (1, pure 0x80), (1, arbitrary)])) $ \bytes ->
      let model = case reverse bytes of
            [] -> False
            (l : rest) -> any (/= 0) rest || (l /= 0 && l /= 0x80)
       in castToBool (B.pack bytes) === model

-- | @GetScriptOp@ on a list: whether it read an opcode, the opcode, its
-- data, and what is left, which is where the iterator of the node stands,
-- also after a failure.
modelGetOp :: [Word8] -> (Bool, Word8, [Word8], [Word8])
modelGetOp [] = (False, 0xff, [], [])
modelGetOp (o : rest)
  | o < 0x4c = sized (fromIntegral o) rest
  | o == 0x4c = lengthOf 1
  | o == 0x4d = lengthOf 2
  | o == 0x4e = lengthOf 4
  | otherwise = (True, o, [], rest)
  where
    lengthOf n
      | length rest < n = (False, 0xff, [], rest)
      | otherwise =
          let (l, rest') = splitAt n rest
           in sized (sum [fromIntegral b * 256 ^ i | (i, b) <- zip [0 :: Int ..] l]) rest'
    sized :: Integer -> [Word8] -> (Bool, Word8, [Word8], [Word8])
    sized n r
      | toInteger (length r) < n = (False, 0xff, [], r)
      | otherwise = let (d, r') = splitAt (fromInteger n) r in (True, o, d, r')

-- | @FindAndDelete@ on lists, as the C++ is written: two iterators, the
-- copies taken at an opcode boundary, the reading that goes on after them.
modelFindAndDelete :: [Word8] -> [Word8] -> (Int, [Word8])
modelFindAndDelete script [] = (0, script)
modelFindAndDelete script needle = go 0 [] script script
  where
    -- pc2 is where the bytes not yet copied start, pc where the reading is
    go found result pc2 pc =
      let result' = result <> take (length pc2 - length pc) pc2
          (found', pc') = skip found pc
          (ok, _, _, after) = modelGetOp pc'
       in if ok
            then go found' result' pc' after
            else if found' > 0 then (found', result' <> pc') else (0, script)
    skip found pc
      | needle == take (length needle) pc = skip (found + 1) (drop (length needle) pc)
      | otherwise = (found, pc)

-- | @GetSigOpCount(fAccurate)@ on a list.
modelSigOps :: Bool -> [Word8] -> Int
modelSigOps accurate = go 0xff
  where
    go lastOp s = case modelGetOp s of
      (False, _, _, _) -> 0
      (True, o, _, rest)
        | o == 0xac || o == 0xad -> 1 + go o rest
        | o == 0xae || o == 0xaf ->
            (if accurate && lastOp >= 0x51 && lastOp <= 0x60 then fromIntegral lastOp - 0x50 else 20) + go o rest
        | otherwise -> go o rest

-- | Bytes that read as scripts often: opcodes that count, small pushes,
-- the three long pushes, and anything.
genScriptBytes :: Gen [Word8]
genScriptBytes = do
  n <- frequency [(6, chooseInt (0, 12)), (3, chooseInt (12, 60)), (1, chooseInt (60, 300))]
  vectorOf n $
    frequency
      [ (6, elements [0xac, 0xad, 0xae, 0xaf, 0xba, 0xab]),
        (4, choose (0x51, 0x60)),
        (4, choose (0, 5)),
        (2, elements [0x4c, 0x4d, 0x4e, 0x00, 0x4f, 0x50, 0x61]),
        (3, arbitrary)
      ]

readerModelSpec :: Spec
readerModelSpec = describe "the reader of opcodes and FindAndDelete, against models on lists" $ do
  prop "readOp reads what GetScriptOp reads, and stops where it stops" $
    forAll genScriptBytes $ \bytes ->
      let (ok, o, d, rest) = modelGetOp bytes
          used = length bytes - length rest
       in case readOp (B.pack bytes) of
            OpEnd -> null bytes
            OpBad n -> not ok && n == used
            OpNext o' d' n -> ok && o' == o && B.unpack d' == d && n == used
  prop "isPushOnly is the model" $
    forAll genScriptBytes $ \bytes ->
      let model s = case modelGetOp s of
            (False, _, _, _) -> null s
            (True, o, _, rest) -> o <= 0x60 && model rest
       in isPushOnly (B.pack bytes) === model bytes
  prop "findAndDelete is the model, for a needle that the script holds" $
    forAll ((,,) <$> genScriptBytes <*> chooseInt (0, 20) <*> chooseInt (1, 4)) $ \(bytes, from, size) ->
      let needle = take size (drop from bytes)
          (count, left) = findAndDelete (B.pack bytes) (B.pack needle)
       in (count, B.unpack left) === modelFindAndDelete bytes needle
  prop "findAndDelete is the model, for the push of an item of the script" $
    forAll ((,) <$> listOf (resize 6 (listOf arbitrary)) <*> chooseInt (0, 5)) $ \(pieces, pick) ->
      let pushes = map (B.unpack . pushData . B.pack) pieces
          needle = if null pushes then [] else pushes !! (pick `mod` length pushes)
          bytes = concat pushes
          (count, left) = findAndDelete (B.pack bytes) (B.pack needle)
       in (count, B.unpack left) === modelFindAndDelete bytes needle

sigOpModelSpec :: Spec
sigOpModelSpec = describe "the counters of signature operations, against a model on lists" $ do
  prop "scriptSigOpCount, both ways of counting" $
    forAll ((,) <$> genScriptBytes <*> arbitrary) $ \(bytes, accurate) ->
      scriptSigOpCount accurate (B.pack bytes) === modelSigOps accurate bytes
  prop "p2shScriptSigOpCount of a P2SH output: the last push, or nothing" $
    forAll genScriptBytes $ \bytes ->
      let lastData s acc = case modelGetOp s of
            (False, _, _, _) -> if null s then Just acc else Nothing
            (True, o, d, rest) -> if o > 0x60 then Nothing else lastData rest d
          model = maybe 0 (modelSigOps True) (lastData bytes [])
          spent = B.pack [0xa9, 0x14] <> B.replicate 20 0 <> B.singleton 0x87
       in p2shScriptSigOpCount spent (B.pack bytes) === model
  prop "countWitnessSigOps of a P2WSH output: the last item, counted accurately" $
    forAll ((,) <$> genScriptBytes <*> genScriptBytes) $ \(a, b) ->
      let program = B.pack [0x00, 0x20] <> B.replicate 32 0
       in (countWitnessSigOps B.empty program [B.pack a, B.pack b], countWitnessSigOps B.empty program [])
            === (modelSigOps True b, 0)

derSpec :: Spec
derSpec = describe "signatures in DER" $ do
  let secret = fromMaybe (error "key") (secKey (B.replicate 31 0 <> B.singleton 9))
      sign digest = exportSig (signMsg secret (fromMaybe (error "msg") (msg digest)))
      digests = B.pack <$> vectorOf 32 arbitrary
  prop "the lax parser reads R and S of a strict signature as libsecp256k1" $
    forAll digests $ \digest ->
      let der = sign digest
       in fmap (uncurry (<>)) (parseDerLax der) === fmap ((.get) . exportCompactSig) (importSig der)
  prop "a signature of libsecp256k1 with a hash type is strict DER, with a low S" $
    forAll digests $ \digest ->
      let der = sign digest in isValidSignatureEncoding (B.snoc der 1) .&&. checkLowS der
  prop "a strict signature with one byte changed is refused or reads as other numbers" $
    forAll ((,,) <$> digests <*> chooseInt (0, 80) <*> choose (1, 255)) $ \(digest, at', change) ->
      let der = sign digest
          i = at' `mod` B.length der
          changed = B.take i der <> B.singleton (B.index der i `xor` change) <> B.drop (i + 1) der
       in not (isValidSignatureEncoding (B.snoc changed 1)) .||. parseDerLax changed =/= parseDerLax der

-- | The limit of a thousand items is on both stacks together, and the
-- machine keeps the size of the alternate stack beside it.
stackLimitSpec :: Spec
stackLimitSpec = describe "the limit on both stacks together" $ do
  let ones n = B.replicate n 0x51
      toAlt n = B.concat (replicate n (B.pack [0x51, 0x6b]))
      fromAlt n = B.replicate n 0x6c
      run script = fmap (length . fst) (evalScript noFlags nullChecker SigTapscript emptyExecData [] script)
  it "takes 500 items on each stack" $ run (toAlt 500 <> ones 500) `shouldBe` Right 500
  it "refuses one more on the stack" $ run (toAlt 500 <> ones 501) `shouldBe` Left ErrStackSize
  it "refuses one more on the alternate stack" $ run (ones 500 <> toAlt 501) `shouldBe` Left ErrStackSize
  it "counts an item once when it comes back from the alternate stack" $
    run (toAlt 1000 <> fromAlt 1000 <> B.replicate 1000 0x6b <> fromAlt 500) `shouldBe` Right 500
  it "counts the items that come back and those that go again" $
    run (toAlt 600 <> fromAlt 300 <> ones 400 <> B.pack [0x51]) `shouldBe` Left ErrStackSize

{- Keys and scripts -}

pubOf, pubUOf, xonlyOf :: Word8 -> ByteString
pubOf n = exportPubKey True (derivePubKey (fromMaybe (error "key") (secKey (B.replicate 31 0 <> B.singleton n))))
pubUOf n = exportPubKey False (derivePubKey (fromMaybe (error "key") (secKey (B.replicate 31 0 <> B.singleton n))))
xonlyOf n = exportXOnlyPubKey (derivePubKey (fromMaybe (error "key") (secKey (B.replicate 31 0 <> B.singleton n))))

hash160, hash256 :: ByteString -> ByteString
hash160 = runPutS . serialize . addressHash
hash256 b = fromShort (sha256 b).get

p2sh, p2wsh :: ByteString -> ByteString
p2sh s = B.singleton 0xa9 <> pushData (hash160 s) <> B.singleton 0x87
p2wsh s = B.singleton 0 <> pushData (hash256 s)

-- | The output script and the control block of a tapscript alone in its
-- tree, under the internal key 1.
tapOutput :: ByteString -> (ByteString, ByteString)
tapOutput s = (B.pack [0x51, 32] <> exportXOnlyPubKey out, B.cons (0xc0 .|. keyParity out) (xonlyOf 1))
  where
    leaf = BA.convert (tapleafHash 0xc0 s) :: ByteString
    tagged tag m = let h = hash256 tag in hash256 (h <> h <> m)
    internal = derivePubKey (fromMaybe (error "key") (secKey (B.replicate 31 0 <> B.singleton 1)))
    t = fromMaybe (error "tweak") (tweak (tagged "TapTweak" (xonlyOf 1 <> leaf)))
    out = fromMaybe (error "tweak") (tweakAddXOnlyPubKey internal t)

-- | m of keys, with the opcodes for the counts.
multisig :: Int -> [ByteString] -> ByteString
multisig m ks = B.concat [small m, B.concat (map pushData ks), small (length ks), B.singleton 0xae]
  where
    small n = B.singleton (0x50 + fromIntegral n)

-- | A script of a given size that leaves one true item: pushes that are
-- dropped, and @OP_1@.
padScript :: Int -> ByteString
padScript size = go (size - 1) <> B.singleton 0x51
  where
    go n
      | n <= 0 = B.empty
      | n == 1 = B.singleton 0x61
      | n == 2 = B.pack [0x00, 0x75]
      | n <= 77 = pushData (B.replicate (n - 2) 1) <> B.singleton 0x75
      | n == 78 = go 76 <> go 2
      | otherwise = go 77 <> go (n - 77)

-- | A redeem script that leaves one true item and counts for the opcodes
-- of a branch that never runs.
sigOpsRedeem :: ByteString -> ByteString
sigOpsRedeem counted = B.pack [0x00, 0x63] <> counted <> B.pack [0x68, 0x51]

redeem15, redeem16, redeemMs15, redeemMs16, redeemMsPush :: ByteString
redeem15 = sigOpsRedeem (B.replicate 15 0xac)
redeem16 = sigOpsRedeem (B.replicate 16 0xac)
redeemMs15 = sigOpsRedeem (B.pack [0x5f, 0xae])
redeemMs16 = sigOpsRedeem (B.pack [0x60, 0xae])
redeemMsPush = sigOpsRedeem (B.pack [0x01, 0x0f, 0xae])

wshBig, wshTooBig, wsh100, wsh101, dropOne :: ByteString
wshBig = padScript 3600
wshTooBig = padScript 3601
wsh100 = B.replicate 100 0x75 <> B.singleton 0x51
wsh101 = B.replicate 101 0x75 <> B.singleton 0x51
dropOne = B.pack [0x75, 0x51]

anchorScript :: ByteString
anchorScript = B.pack [0x51, 0x02, 0x4e, 0x73]

{- The node and its coins -}

-- | The outputs of the funding transaction that the cases name, then many
-- of three kinds for the cases that spend many.
namedOutputs :: [(Text, ByteString)]
namedOutputs =
  [ ("v2", B.pack [0x52, 32] <> B.replicate 32 7),
    ("true", B.singleton 0x51),
    ("redeem15", p2sh redeem15),
    ("redeem16", p2sh redeem16),
    ("redeemMs15", p2sh redeemMs15),
    ("redeemMs16", p2sh redeemMs16),
    ("redeemMsPush", p2sh redeemMsPush),
    ("anchor", anchorScript),
    ("wshBig", p2wsh wshBig),
    ("wshTooBig", p2wsh wshTooBig),
    ("wsh100", p2wsh wsh100),
    ("wsh101", p2wsh wsh101),
    ("wshDrop", p2wsh dropOne),
    ("tapDrop", fst (tapOutput dropOne)),
    ("v1short", B.pack [0x51, 0x03, 1, 2, 3]),
    ("p2shOfV1", p2sh (B.pack [0x51, 32] <> B.replicate 32 7))
  ]

manyCount :: Int
manyCount = 170

coinValue :: Word64
coinValue = 1000000

data Funded = Funded
  { chain :: !Chain,
    named :: !(Map.Map Text OutPoint),
    -- | P2SH outputs of 'redeem15'
    sigOpCoins :: ![OutPoint],
    -- | P2SH outputs of @OP_TRUE@
    anyoneCoins :: ![OutPoint],
    -- | P2WSH outputs of a program that is the hash of nothing known
    witnessCoins :: ![OutPoint],
    -- | every coin of the funding transaction, as the library is given them
    coins :: !(Map.Map OutPoint Utxo)
  }

unknownProgram :: ByteString
unknownProgram = B.pack [0x00, 0x20] <> B.replicate 32 0x33

descriptorOf :: Node -> IO Text
descriptorOf node =
  rpc node "getdescriptorinfo" [String ("raw(" <> encodeHex anyoneScript <> ")")] >>= textAt "descriptor"

-- | Mine, pay every output the cases spend in one transaction that is not
-- standard, mined in a block of its own, and mine five blocks more.
fund :: Node -> IO Funded
fund node = do
  chain0 <- mine node
  let scripts =
        map snd namedOutputs
          <> replicate manyCount (p2sh redeem15)
          <> replicate manyCount anyoneScript
          <> replicate manyCount unknownProgram
      outs = map (TxOut coinValue) scripts
      change = subsidy - sum (map (.value) outs) - 100000
      tx = Tx 2 [TxIn (coinbaseOut chain0 1) anyoneSig 0xffffffff] (outs <> [TxOut change anyoneScript]) [] 0
      txid = txHash tx
      at' i = OutPoint txid (fromIntegral i)
      base = length namedOutputs
  descriptor <- descriptorOf node
  _ <- rpc node "generateblock" [String descriptor, Array (pure (String (encodeHex (runPutS (serialize tx)))))]
  chain1 <- mineMore node 5
  return
    Funded
      { chain = chain1,
        named = Map.fromList [(name, at' i) | (i, (name, _)) <- zip [0 :: Int ..] namedOutputs],
        sigOpCoins = map at' [base .. base + manyCount - 1],
        anyoneCoins = map at' [base + manyCount .. base + 2 * manyCount - 1],
        witnessCoins = map at' [base + 2 * manyCount .. base + 3 * manyCount - 1],
        coins =
          Map.fromList
            [(at' i, Utxo o (chain0.tip + 1) False) | (i, o) <- zip [0 :: Int ..] outs, not (isUnspendable o.script)]
      }

coin :: Funded -> Text -> OutPoint
coin f name = fromMaybe (error ("no coin " <> T.unpack name)) (Map.lookup name f.named)

-- | The coins of the funding transaction, and the coinbases of the node,
-- which pay P2SH of @OP_TRUE@.
viewOf :: Funded -> UtxoView
viewOf f o = case Map.lookup o f.coins of
  Just c -> Just c
  Nothing -> case [h | (h, t) <- Map.toList f.chain.coinbases, t == o.hash, o.index == 0, h > 1] of
    (h : _) -> Just (Utxo (TxOut (blockSubsidy btcRegTest h) anyoneScript) h True)
    [] -> Nothing

-- | The verdict of the node on a transaction, and for one it takes its
-- virtual size and its fee. No limit on the fee rate, which is the wallet's
-- and not the mempool's.
nodeVerdict :: Funded -> Tx -> IO (Maybe Text, Maybe (Int64, Int64))
nodeVerdict f tx = do
  r <-
    try (rpc f.chain.node "testmempoolaccept" [Array (pure (String (encodeHex (runPutS (serialize tx))))), Number 0])
  case r of
    Left (RpcError _ e) -> return (Just ("error: " <> fromMaybe "" (e ^? key "message" . _String)), Nothing)
    Right v -> case v ^? values of
      Just o
        | o ^? key "allowed" == Just (Bool True) ->
            let vsize = maybe 0 fromInteger (o ^? key "vsize" . _Integer)
                fee = maybe 0 (\x -> round (x * 100000000)) (o ^? key "fees" . key "base" . _Number)
             in return (Nothing, Just (vsize, fee))
        | otherwise -> return (o ^? key "reject-reason" . _String, Nothing)
      Nothing -> fail "no answer"

libraryVerdict :: Funded -> Tx -> (Maybe Text, Maybe (Int64, Int64))
libraryVerdict f tx = case acceptTransaction defaultPolicy (nextBlock f.chain) (viewOf f) tx of
  Right r -> (Nothing, Just (r.vsize, r.fee))
  Left InputsMissingOrSpent -> (Just "missing-inputs", Nothing)
  Left e -> (Just (rejectReason e), Nothing)

-- | What a case must give: only that the node and the library agree, or
-- also what they say.
data Expect = Taken | Refused !Text

sameTx :: String -> Expect -> (Funded -> Tx) -> SpecWith Funded
sameTx name expect make = it name $ \f -> do
  let tx = make f
  n <- nodeVerdict f tx
  let l = libraryVerdict f tx
  l `shouldBe` n
  case expect of
    Taken -> fst n `shouldBe` Nothing
    Refused why -> fst n `shouldBe` Just why

libraryBlockVerdict :: Funded -> Block -> Maybe Text
libraryBlockVerdict f block =
  either (Just . rejectReason) (const Nothing) (validateBlock btcRegTest (nextBlock f.chain) (viewOf f) block)

sameBlock :: String -> Expect -> (Funded -> Block) -> SpecWith Funded
sameBlock name expect make = it name $ \f -> do
  let block = make f
  n <- nodeBlock f.chain block
  libraryBlockVerdict f block `shouldBe` n
  case expect of
    Taken -> n `shouldBe` Nothing
    Refused why -> n `shouldBe` Just why

{- Building transactions -}

-- | The coinbase of a height above 1, which the node paid to P2SH of
-- @OP_TRUE@.
matureCoin :: Funded -> Word32 -> OutPoint
matureCoin f = coinbaseOut f.chain

anyoneIn :: OutPoint -> TxIn
anyoneIn o = TxIn o anyoneSig 0xfffffffe

-- | Spend the coinbase of height 2, 50 coins, to these outputs and a
-- change that leaves this fee.
paying :: Funded -> Word64 -> [TxOut] -> Tx
paying f fee outs = Tx 2 [anyoneIn (matureCoin f 2)] (TxOut change anyoneScript : outs) [] 0
  where
    change = subsidy - fee - sum (map (.value) outs)

-- | Spend one named coin with an input script and a witness, to one
-- output, with a fee of 5000.
spendNamed :: Funded -> Text -> ByteString -> [ByteString] -> Tx
spendNamed f name scriptSig witness =
  Tx
    2
    [TxIn (coin f name) scriptSig 0xfffffffe]
    [TxOut (coinValue - 5000) anyoneScript]
    [witness | not (null witness)]
    0

mem :: Text -> Expect
mem e = Refused ("mempool-script-verify-flag-failed (" <> e <> ")")

{- Transactions -}

transactionSpec :: SpecWith Funded
transactionSpec = do
  describe "dust, at the threshold and one below" $ do
    let dust name script threshold = do
          sameTx (name <> ": " <> show threshold <> " is not dust") Taken $ \f ->
            paying f 10000 [TxOut threshold script]
          sameTx (name <> ": " <> show (threshold - 1) <> " is dust") (Refused "dust") $ \f ->
            paying f 10000 [TxOut (threshold - 1) script]
    dust "P2PKH" (B.pack [0x76, 0xa9, 20] <> B.replicate 20 1 <> B.pack [0x88, 0xac]) 546
    dust "P2SH" anyoneScript 540
    dust "P2WPKH" (B.pack [0x00, 20] <> B.replicate 20 1) 294
    dust "P2WSH" (p2wsh dropOne) 330
    dust "Taproot" (fst (tapOutput dropOne)) 330
    dust "pay to anchor" anchorScript 240
    dust "a witness program of version 2 and 40 bytes" (B.pack [0x52, 40] <> B.replicate 40 1) 354
    dust "P2PK" (pushData (pubOf 1) <> B.singleton 0xac) 576
    dust "P2PK of an uncompressed key" (pushData (pubUOf 1) <> B.singleton 0xac) 672
    dust "bare multisig, 1 of 1" (multisig 1 [pubOf 1]) 582
    dust "bare multisig, 1 of 3" (multisig 1 [pubOf 1, pubOf 2, pubOf 3]) 786
    sameTx "OP_RETURN with nothing is never dust" Taken $ \f -> paying f 10000 [TxOut 0 (B.singleton 0x6a)]
    sameTx "one dust output and no fee: the fee is asked first" (Refused "min relay fee not met") $ \f ->
      paying f 0 [TxOut 1 anyoneScript]
  describe "the form of an output script" $ do
    let form name expect script = sameTx name expect (\f -> paying f 10000 [TxOut 10000 script])
        nonStandard = Refused "scriptpubkey"
        hybrid = B.cons (6 + (B.last (pubUOf 1) .&. 1)) (B.drop 1 (pubUOf 1))
    form "P2PK of a hybrid key" Taken (pushData hybrid <> B.singleton 0xac)
    form "P2PK of 65 bytes that start with 5" nonStandard $
      pushData (B.cons 5 (B.drop 1 (pubUOf 1))) <> B.singleton 0xac
    form "P2PK of 33 bytes that start with 4" nonStandard $
      pushData (B.cons 4 (B.drop 1 (pubOf 1))) <> B.singleton 0xac
    form "P2PK pushed with OP_PUSHDATA1" nonStandard (B.pack [0x4c, 33] <> pubOf 1 <> B.singleton 0xac)
    form "P2PKH with an opcode more" nonStandard $
      B.pack [0x76, 0xa9, 20] <> B.replicate 20 1 <> B.pack [0x88, 0xac, 0x61]
    form "P2SH with a hash of 21 bytes" nonStandard (B.pack [0xa9, 21] <> B.replicate 21 1 <> B.singleton 0x87)
    form "multisig, 3 of 3" Taken (multisig 3 [pubOf 1, pubOf 2, pubOf 3])
    form "multisig, 1 of 4" nonStandard (multisig 1 [pubOf 1, pubOf 2, pubOf 3, pubOf 4])
    form "multisig, 2 of 1" nonStandard (multisig 2 [pubOf 1])
    form "multisig, 0 of 1" nonStandard (multisig 0 [pubOf 1])
    form "multisig with a hybrid key" Taken (multisig 1 [hybrid])
    form "multisig with a key pushed with OP_PUSHDATA1" Taken $
      B.singleton 0x51 <> B.pack [0x4c, 33] <> pubOf 1 <> B.pack [0x51, 0xae]
    form "multisig with the count of signatures as a push of one byte" nonStandard $
      B.pack [0x01, 0x01] <> pushData (pubOf 1) <> B.pack [0x51, 0xae]
    form "multisig with a key of a wrong first byte" nonStandard (multisig 1 [B.cons 5 (B.drop 1 (pubOf 1))])
    form "multisig with an opcode after it" nonStandard (multisig 1 [pubOf 1] <> B.singleton 0xae)
    form "multisig with no key" nonStandard (B.pack [0x51, 0x00, 0xae])
    form "OP_RETURN and a push of 80 bytes" Taken (B.singleton 0x6a <> pushData (B.replicate 80 1))
    form "OP_RETURN and OP_RESERVED" Taken (B.pack [0x6a, 0x50])
    form "OP_RETURN and a long push of one byte" Taken (B.pack [0x6a, 0x4e, 1, 0, 0, 0, 7])
    form "OP_RETURN and an opcode that is no push" nonStandard (B.pack [0x6a, 0x76])
    form "OP_RETURN and a push cut short" nonStandard (B.pack [0x6a, 0x05, 1, 2])
    form "a witness program of version 0 and 2 bytes" nonStandard (B.pack [0x00, 2, 1, 2])
    form "a witness program of version 0 and 33 bytes" nonStandard (B.pack [0x00, 33] <> B.replicate 33 1)
    form "a witness program of version 1 and 2 bytes that is no anchor" Taken (B.pack [0x51, 2, 1, 2])
    form "a witness program of version 1 and 33 bytes" Taken (B.pack [0x51, 33] <> B.replicate 33 1)
    form "a witness program of version 16 and 40 bytes" Taken (B.pack [0x60, 40] <> B.replicate 40 1)
    form "a program of 41 bytes" nonStandard (B.pack [0x51, 41] <> B.replicate 41 1)
    form "a program of one byte" nonStandard (B.pack [0x51, 1, 1])
    form "OP_1NEGATE and a push" nonStandard (B.pack [0x4f, 2, 1, 2])
    form "version 1 and 32 bytes pushed with OP_PUSHDATA1" nonStandard (B.pack [0x51, 0x4c, 32] <> B.replicate 32 1)
    form "an empty script" nonStandard B.empty
    sameTx "two OP_RETURN outputs" Taken $ \f ->
      paying f 10000 [TxOut 0 (B.pack [0x6a, 0x01, 0x01]), TxOut 0 (B.pack [0x6a, 0x01, 0x02])]
    sameTx "an OP_RETURN output with a value" Taken $ \f -> paying f 10000 [TxOut 1000 (B.pack [0x6a, 0x01, 0x01])]
    form "OP_TRUE" nonStandard (B.singleton 0x51)
  describe "the transaction on its own" $ do
    let big = 0x8000000000000000 :: Word64
        money = 2100000000000000 :: Word64
    sameTx "an output of a negative value" (Refused "bad-txns-vout-negative") $ \f ->
      Tx 2 [anyoneIn (matureCoin f 2)] [TxOut big anyoneScript] [] 0
    sameTx "an output of all the money and one satoshi" (Refused "bad-txns-vout-toolarge") $ \f ->
      Tx 2 [anyoneIn (matureCoin f 2)] [TxOut (money + 1) anyoneScript] [] 0
    sameTx "an output of all the money" (Refused "bad-txns-in-belowout") $ \f ->
      Tx 2 [anyoneIn (matureCoin f 2)] [TxOut money anyoneScript] [] 0
    sameTx "two outputs of more than all the money" (Refused "bad-txns-txouttotal-toolarge") $ \f ->
      Tx 2 [anyoneIn (matureCoin f 2)] [TxOut money anyoneScript, TxOut 1 anyoneScript] [] 0
    sameTx "an input twice" (Refused "bad-txns-inputs-duplicate") $ \f ->
      Tx 2 [anyoneIn (matureCoin f 2), anyoneIn (matureCoin f 2)] [TxOut 1000 anyoneScript] [] 0
    sameTx "a null outpoint among two inputs" (Refused "bad-txns-prevout-null") $ \f ->
      Tx 2 [anyoneIn (matureCoin f 2), anyoneIn nullOutPoint] [TxOut 1000 anyoneScript] [] 0
    sameTx "a coinbase" (Refused "coinbase") $ \_ ->
      Tx 2 [TxIn nullOutPoint (B.pack [1, 2, 3]) 0xffffffff] [TxOut 1000 anyoneScript] [] 0
    sameTx "a coinbase with an input script of one byte" (Refused "bad-cb-length") $ \_ ->
      Tx 2 [TxIn nullOutPoint (B.pack [1]) 0xffffffff] [TxOut 1000 anyoneScript] [] 0
    sameTx "a size of 1000001 bytes without witness" (Refused "bad-txns-oversize") $ \f ->
      let with n = Tx 2 [anyoneIn (matureCoin f 2)] [TxOut 0 (B.replicate n 0x61)] [] 0
       in with (1000001 - txStrippedSize (with 100000) + 100000)
    sameTx "no output" (Refused "bad-txns-vout-empty") $ \f -> Tx 2 [anyoneIn (matureCoin f 2)] [] [] 0
    forM_ [(0, Refused "version"), (1, Taken), (3, Taken), (4, Refused "version"), (0xffffffff, Refused "version")] $
      \(v, expect) ->
        sameTx ("version " <> show v) expect $ \f ->
          let Tx _ i o w l = paying f 10000 [] in Tx v i o w l
  describe "sizes" $ do
    -- one input of 43 bytes with its script, an output of 9 bytes and its
    -- script: 62 bytes and the script
    let tiny script f = Tx 2 [anyoneIn (matureCoin f 2)] [TxOut 0 script] [] 0
    sameTx "64 bytes without witness" (Refused "tx-size-small") (tiny (B.pack [0x6a, 0x00]))
    sameTx "65 bytes without witness" Taken (tiny (B.pack [0x6a, 0x01, 0x07]))
    -- an OP_RETURN output whose push brings the transaction to a size
    let padded version size f =
          let with n =
                Tx
                  version
                  [anyoneIn (matureCoin f 2)]
                  [TxOut (subsidy - 50000) anyoneScript, TxOut 0 (B.singleton 0x6a <> pushData (B.replicate n 1))]
                  []
                  0
              -- the push and the count of the script grow with the data
              closer n = n + size - txStrippedSize (with n)
              n3 = closer (closer (closer 1000))
           in if txStrippedSize (with n3) == size then with n3 else error "no padding fits"
    sameTx "a weight of 400000" Taken (padded 2 100000)
    sameTx "a weight of 400004" (Refused "tx-size") (padded 2 100001)
    sameTx "version 3 of 10000 virtual bytes" Taken (padded 3 10000)
    sameTx "version 3 of 10001 virtual bytes" (Refused "TRUC-violation") (padded 3 10001)
    let longSig n f =
          let filler =
                B.concat (replicate 21 (pushData (B.replicate 75 1)))
                  <> pushData (B.replicate (n - 21 * 76 - 1 - 2) 1)
           in Tx 2 [TxIn (matureCoin f 2) (filler <> anyoneSig) 0xfffffffe] [TxOut (subsidy - 10000) anyoneScript] [] 0
    sameTx "an input script of 1650 bytes" (mem "Stack size must be exactly one after execution") (longSig 1650)
    sameTx "an input script of 1651 bytes" (Refused "scriptsig-size") (longSig 1651)
  describe "fees and signature operations" $ do
    -- 85 bytes: nine satoshis at a tenth of a satoshi a byte, rounded up
    sameTx "a fee one satoshi under the rate, rounded up" (Refused "min relay fee not met") $ \f -> paying f 8 []
    sameTx "the fee of the rate, rounded up" Taken $ \f -> paying f 9 []
    let bare = multisig 1 [pubOf 1, pubOf 2, pubOf 3]
        withBare n fee f = paying f fee (replicate n (TxOut 1000 bare))
    -- 50 outputs of 20 operations: a cost of 4000, counted as 20000
    -- virtual bytes
    sameTx "a fee under the rate for the size that signature operations give" (Refused "min relay fee not met") $
      withBare 50 1999
    sameTx "the fee of the rate for the size that signature operations give" Taken (withBare 50 2000)
    sameTx "a signature operation cost of 16000" Taken (withBare 200 20000)
    sameTx "a signature operation cost of 16080" (Refused "bad-txns-too-many-sigops") (withBare 201 20000)
  describe "the outputs that the inputs spend" $ do
    let nonStandard = Refused "bad-txns-nonstandard-inputs"
    sameTx "a witness program of version 2" nonStandard $ \f -> spendNamed f "v2" B.empty []
    sameTx "a witness program of version 1 and 3 bytes" nonStandard $ \f -> spendNamed f "v1short" B.empty []
    sameTx "an output script of no known form" nonStandard $ \f -> spendNamed f "true" B.empty []
    sameTx "a redeem script of 15 signature operations" Taken $ \f -> spendNamed f "redeem15" (pushData redeem15) []
    sameTx "a redeem script of 16 signature operations" nonStandard $ \f ->
      spendNamed f "redeem16" (pushData redeem16) []
    sameTx "a redeem script of OP_15 OP_CHECKMULTISIG" Taken $ \f -> spendNamed f "redeemMs15" (pushData redeemMs15) []
    sameTx "a redeem script of OP_16 OP_CHECKMULTISIG" nonStandard $ \f ->
      spendNamed f "redeemMs16" (pushData redeemMs16) []
    sameTx "a redeem script of a pushed 15 and OP_CHECKMULTISIG, which counts 20" nonStandard $ \f ->
      spendNamed f "redeemMsPush" (pushData redeemMsPush) []
    sameTx
      "a redeem script that is a Taproot program: no Taproot in P2SH"
      (mem "Witness version reserved for soft-fork upgrades")
      (\f -> spendNamed f "p2shOfV1" (pushData (B.pack [0x51, 32] <> B.replicate 32 7)) [])
    let many :: Int -> Funded -> Tx
        many n f =
          Tx
            2
            [TxIn o (pushData redeem15) 0xfffffffe | o <- take n f.sigOpCoins]
            [TxOut (fromIntegral n * coinValue - 50000) anyoneScript]
            []
            0
    sameTx "2490 signature operations outside the witness (BIP 54)" Taken (many 166)
    sameTx "2505 signature operations outside the witness (BIP 54)" nonStandard (many 167)
    sameTx "pay to anchor, spent with nothing" Taken $ \f -> spendNamed f "anchor" B.empty []
    sameTx "pay to anchor, spent with a witness" (Refused "bad-witness-nonstandard") $ \f ->
      spendNamed f "anchor" B.empty [B.singleton 1]
    sameTx "pay to anchor, spent with an input script" (mem "Witness requires empty scriptSig") $ \f ->
      spendNamed f "anchor" (B.singleton 0x51) []
  describe "the witness of a standard spend" $ do
    let nonStandard = Refused "bad-witness-nonstandard"
    sameTx "a witness script of 3600 bytes" Taken $ \f -> spendNamed f "wshBig" B.empty [wshBig]
    sameTx "a witness script of 3601 bytes" nonStandard $ \f -> spendNamed f "wshTooBig" B.empty [wshTooBig]
    sameTx "100 items before the witness script" Taken $ \f ->
      spendNamed f "wsh100" B.empty (replicate 100 B.empty <> [wsh100])
    sameTx "101 items before the witness script" nonStandard $ \f ->
      spendNamed f "wsh101" B.empty (replicate 101 B.empty <> [wsh101])
    sameTx "an item of 80 bytes" Taken $ \f -> spendNamed f "wshDrop" B.empty [B.replicate 80 1, dropOne]
    sameTx "an item of 81 bytes" nonStandard $ \f -> spendNamed f "wshDrop" B.empty [B.replicate 81 1, dropOne]
    let control = snd (tapOutput dropOne)
    sameTx "an item of 80 bytes for a tapscript" Taken $ \f ->
      spendNamed f "tapDrop" B.empty [B.replicate 80 1, dropOne, control]
    sameTx "an item of 81 bytes for a tapscript" nonStandard $ \f ->
      spendNamed f "tapDrop" B.empty [B.replicate 81 1, dropOne, control]
    sameTx "a control block that starts like an annex, with no annex after it" nonStandard $ \f ->
      spendNamed f "tapDrop" B.empty [B.replicate 8 1, dropOne, B.cons 0x50 (B.drop 1 control)]
  describe "lock times at their boundaries" $ do
    let locked sequences locktime f =
          Tx
            2
            [TxIn (matureCoin f (2 + k)) anyoneSig s | (k, s) <- zip [0 ..] sequences]
            [TxOut (fromIntegral (length sequences) * subsidy - 10000) anyoneScript]
            []
            (locktime f)
        tipOf :: Funded -> Word32
        tipOf f = f.chain.tip
        mtp :: Funded -> Word32
        mtp f = (nextBlock f.chain).medianTimePast
    sameTx "a lock time of the height of the next block" (Refused "non-final") (locked [0] (\f -> tipOf f + 1))
    sameTx "a lock time of the height of the tip" Taken (locked [0] tipOf)
    sameTx "a lock time not passed, with every sequence final" Taken $
      locked [0xffffffff, 0xffffffff] (\f -> tipOf f + 1)
    sameTx "a lock time not passed, with one sequence not final" (Refused "non-final") $
      locked [0xffffffff, 0xfffffffe] (\f -> tipOf f + 1)
    sameTx "a lock time of the median time past of the tip" (Refused "non-final") (locked [0] mtp)
    sameTx "a lock time one second before the median time past of the tip" Taken (locked [0] (\f -> mtp f - 1))
    sameTx "a lock time of the greatest height" (Refused "non-final") (locked [0] (const 499999999))
    sameTx "a lock time of the least time" Taken (locked [0] (const 500000000))
    -- the coinbase of height 2 can be spent in the block of height 2 + s
    -- when its sequence is s
    let relative s f = Tx 2 [TxIn (matureCoin f 2) anyoneSig (s f)] [TxOut (subsidy - 10000) anyoneScript] [] 0
    sameTx "a relative lock that the next block meets" Taken (relative (\f -> tipOf f - 1))
    sameTx "a relative lock one block longer" (Refused "non-BIP68-final") (relative tipOf)
    sameTx "a relative lock in a transaction of version 1" Taken $ \f ->
      let Tx _ i o w l = locked [0xffff] (const 0) f in Tx 1 i o w l
    sameTx "a relative lock with the bit that disables it" Taken (locked [0x8000ffff] (const 0))
    sameTx "a relative lock in time of 512 seconds" (Refused "non-BIP68-final") (locked [0x00400001] (const 0))
    sameTx "a relative lock in time of no second" Taken (locked [0x00400000] (const 0))
    sameTx "a relative lock that reads bits above the sixteen" Taken (locked [0x00010000] (const 0))
    sameTx "a coinbase spent at a depth of 100" Taken $ \f ->
      Tx 2 [anyoneIn (matureCoin f (tipOf f - 99))] [TxOut (subsidy - 10000) anyoneScript] [] 0
    sameTx "a coinbase spent at a depth of 99" (Refused "bad-txns-premature-spend-of-coinbase") $ \f ->
      Tx 2 [anyoneIn (matureCoin f (tipOf f - 98))] [TxOut (subsidy - 10000) anyoneScript] [] 0

{- Blocks -}

-- | A block on the tip with a coinbase of this input script after the
-- height, these outputs after the first, this witness, and these
-- transactions after it; the first output claims the subsidy and a fee.
data BlockPlan = BlockPlan
  { coinbaseScript :: !ByteString,
    claim :: !Word64,
    extraOutputs :: ![TxOut],
    coinbaseWitness :: ![ByteString],
    body :: ![Tx]
  }

plan :: Funded -> Word64 -> [Tx] -> BlockPlan
plan f fees body =
  BlockPlan
    { coinbaseScript = coinbaseHeightPrefix (f.chain.tip + 1) <> B.pack [0, 0],
      claim = blockSubsidy btcRegTest (f.chain.tip + 1) + fees,
      extraOutputs = [],
      coinbaseWitness = [],
      body
    }

build :: Funded -> BlockPlan -> Block
build f p = onTip f.chain (coinbase : p.body)
  where
    coinbase =
      Tx
        2
        [TxIn nullOutPoint p.coinbaseScript 0xffffffff]
        (TxOut p.claim anyoneScript : p.extraOutputs)
        [p.coinbaseWitness | not (null p.coinbaseWitness)]
        0

-- | The commitment output for a block and a reserved value.
commitmentFor :: Block -> ByteString -> ByteString
commitmentFor block reserved =
  B.pack [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]
    <> runPutS (serialize (doubleSHA256 (runPutS (serialize (blockWitnessMerkleRoot block)) <> reserved)))

-- | A plan with the commitment to its witnesses as the last output of the
-- coinbase, and the reserved value as its witness.
committedPlan :: Funded -> ByteString -> BlockPlan -> BlockPlan
committedPlan f reserved p =
  p {extraOutputs = p.extraOutputs <> [TxOut 0 (commitmentFor (build f p) reserved)], coinbaseWitness = [reserved]}

zeros32 :: ByteString
zeros32 = B.replicate 32 0

-- | A transaction with a witness that the node takes in a block: P2WSH of
-- a drop and @OP_1@.
witnessTx :: Funded -> Tx
witnessTx f = spendNamed f "wshDrop" B.empty [B.singleton 7, dropOne]

blockSpec :: SpecWith Funded
blockSpec = do
  describe "the coinbase" $ do
    let withScript s f = build f (plan f 0 []) {coinbaseScript = s f}
        prefix :: Funded -> ByteString
        prefix f = coinbaseHeightPrefix (f.chain.tip + 1)
    sameBlock "an input script of 100 bytes" Taken $
      withScript (\f -> prefix f <> B.replicate (100 - B.length (prefix f)) 0)
    sameBlock "an input script of 101 bytes" (Refused "bad-cb-length") $
      withScript (\f -> prefix f <> B.replicate (101 - B.length (prefix f)) 0)
    sameBlock "an input script that is the height and nothing else" Taken (withScript prefix)
    sameBlock "an input script of one byte" (Refused "bad-cb-length") (withScript (const (B.singleton 0x51)))
    sameBlock "the height in four bytes" (Refused "bad-cb-height") $
      withScript (\f -> pushData (runPutS (putWord32le (f.chain.tip + 1))))
    sameBlock "the height pushed with OP_PUSHDATA1" (Refused "bad-cb-height") $
      withScript (\f -> let p = prefix f in B.cons 0x4c p <> B.pack [0, 0])
    sameBlock "the height of the block after" (Refused "bad-cb-height") $
      withScript (\f -> coinbaseHeightPrefix (f.chain.tip + 2) <> B.pack [0, 0])
    sameBlock "a claim of the subsidy and the fees" Taken $ \f -> build f (plan f 10000 [paying f 10000 []])
    sameBlock "a claim of one satoshi more" (Refused "bad-cb-amount") $ \f ->
      build f (plan f 10001 [paying f 10000 []])
    sameBlock "a claim of less" Taken $ \f -> build f (plan f 0 [paying f 10000 []])
    sameBlock "a negative output" (Refused "bad-txns-vout-negative") $ \f ->
      build f (plan f 0 []) {extraOutputs = [TxOut 0x8000000000000000 anyoneScript]}
    sameBlock "two inputs, the first null" (Refused "bad-cb-missing") $ \f ->
      let Block h ts = build f (plan f 0 [])
       in case ts of
            (Tx v i o w l : rest) -> rooted (Block h (Tx v (i <> [anyoneIn (matureCoin f 2)]) o w l : rest))
            [] -> Block h ts
  describe "the witness commitment" $ do
    let committed reserved f = committedPlan f reserved (plan f 5000 [witnessTx f])
    sameBlock "a commitment and a reserved value of zeros" Taken $ \f -> build f (committed zeros32 f)
    sameBlock "a commitment and a reserved value of other bytes" Taken $ \f -> build f (committed (B.replicate 32 9) f)
    sameBlock "no commitment for a block with a witness" (Refused "unexpected-witness") $ \f ->
      build f (plan f 5000 [witnessTx f])
    sameBlock "no commitment and no witness" Taken $ \f -> build f (plan f 10000 [paying f 10000 []])
    sameBlock "a commitment and no witness at all" (Refused "bad-witness-nonce-size") $ \f ->
      let p = committed zeros32 f in build f p {coinbaseWitness = []}
    sameBlock "a reserved value of 31 bytes" (Refused "bad-witness-nonce-size") $ \f ->
      let p = committed zeros32 f in build f p {coinbaseWitness = [B.replicate 31 0]}
    sameBlock "a reserved value of 33 bytes" (Refused "bad-witness-nonce-size") $ \f ->
      let p = committed zeros32 f in build f p {coinbaseWitness = [B.replicate 33 0]}
    sameBlock "two items in the witness of the coinbase" (Refused "bad-witness-nonce-size") $ \f ->
      let p = committed zeros32 f in build f p {coinbaseWitness = [zeros32, zeros32]}
    sameBlock "another reserved value than the one committed to" (Refused "bad-witness-merkle-match") $ \f ->
      let p = committed zeros32 f in build f p {coinbaseWitness = [B.replicate 32 1]}
    sameBlock "two commitments, the last one right" Taken $ \f ->
      let p = plan f 5000 [witnessTx f]
          wrong = TxOut 0 (B.pack [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed] <> B.replicate 32 1)
       in build f (committedPlan f zeros32 p {extraOutputs = [wrong]})
    sameBlock "two commitments, the first one right" (Refused "bad-witness-merkle-match") $ \f ->
      let p = committed zeros32 f
          wrong = TxOut 0 (B.pack [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed] <> B.replicate 32 1)
       in build f p {extraOutputs = p.extraOutputs <> [wrong]}
    sameBlock "a commitment with bytes after it" Taken $ \f ->
      let p = committed zeros32 f
       in build f p {extraOutputs = [TxOut 0 (o.script <> B.pack [1, 2, 3]) | o <- p.extraOutputs]}
    sameBlock "a commitment cut by one byte is none" (Refused "unexpected-witness") $ \f ->
      let p = committed zeros32 f
       in build f p {extraOutputs = [TxOut 0 (B.take 37 o.script) | o <- p.extraOutputs]}
    sameBlock "a commitment pushed with OP_PUSHDATA1 is none" (Refused "unexpected-witness") $ \f ->
      let p = committed zeros32 f
       in build f p {extraOutputs = [TxOut 0 (B.pack [0x6a, 0x4c] <> B.drop 1 o.script) | o <- p.extraOutputs]}
    sameBlock "a commitment in another transaction is none" (Refused "unexpected-witness") $ \f ->
      let p = committed zeros32 f
          Tx v i o w l = witnessTx f
          carrier = Tx v i (o <> p.extraOutputs) w l
       in build f (plan f 5000 [carrier]) {coinbaseWitness = [zeros32]}
    sameBlock "a commitment to the witnesses in another order" (Refused "bad-witness-merkle-match") $ \f ->
      let p = committedPlan f zeros32 (plan f 15000 [witnessTx f, paying f 10000 []])
       in build f p {body = reverse p.body}
    sameBlock "a witness left out of a transaction that is committed to" (Refused "bad-witness-merkle-match") $ \f ->
      let p = committed zeros32 f
          Tx v i o _ l = witnessTx f
       in build f p {body = [Tx v i o [] l]}
  describe "sizes and counts" $ do
    -- a transaction with an output script that fills the block: no
    -- witness but that of the coinbase, 36 bytes that count once
    let filled stripped withWitness f =
          let filler n = Tx 2 [anyoneIn (matureCoin f 2)] [TxOut 0 (B.replicate n 0x61)] [] 0
              p n = (if withWitness then committedPlan f zeros32 else id) (plan f 0 [filler n])
              first = blockStrippedSize (build f (p 0))
           in build f (p (stripped - first - 4))
    sameBlock "a weight of 4000000, with the witness of the coinbase" Taken (filled 999991 True)
    sameBlock "a weight of 4000004, with the witness of the coinbase" (Refused "bad-blk-weight") (filled 999992 True)
    sameBlock "a size of 1000000 without witness" Taken (filled 1000000 False)
    sameBlock "a size of 1000001 without witness" (Refused "bad-blk-length") (filled 1000001 False)
    let counted n f = build f (plan f 0 []) {extraOutputs = [TxOut 0 (B.replicate n 0xac)]}
    sameBlock "20000 signature operations in the output scripts" Taken (counted 20000)
    sameBlock "20001 signature operations in the output scripts" (Refused "bad-blk-sigops") (counted 20001)
    let countedBoth n f =
          let Block h ts = build f (plan f 0 []) {extraOutputs = [TxOut 0 (B.replicate n 0xac)]}
           in case ts of
                (Tx v [TxIn o script q] outs w l : rest) ->
                  rooted (Block h (Tx v [TxIn o (B.take 10 script <> B.replicate 90 0xac) q] outs w l : rest))
                _ -> Block h ts
    sameBlock "20000 signature operations, 90 of them in the input script of the coinbase" Taken (countedBoth 19910)
    sameBlock "20001 signature operations, 90 of them in the input script of the coinbase" (Refused "bad-blk-sigops") $
      countedBoth 19911
    -- the Merkle tree pairs the hashes of the third and the fourth pair
    -- (CVE-2012-2459 one level above the leaves)
    let spendAnyone :: Int -> Funded -> Tx
        spendAnyone k f = case drop k f.anyoneCoins of
          (o : _) -> Tx 2 [anyoneIn o] [TxOut (coinValue - 5000) anyoneScript] [] 0
          [] -> error "no coin"
    sameBlock "two transactions repeated as a pair" (Refused "bad-txns-duplicate") $ \f ->
      let each = map (`spendAnyone` f) [0 .. 4]
       in build f (plan f 0 (each <> drop 3 each))
    sameBlock "the same transactions, each once" Taken $ \f -> build f (plan f 0 (map (`spendAnyone` f) [0 .. 4]))
    sameBlock "a transaction of 64 bytes" Taken $ \f ->
      build f (plan f 0 [Tx 2 [anyoneIn (matureCoin f 2)] [TxOut 0 (B.pack [0x6a, 0x00])] [] 0])
  describe "the coins of the block itself" $ do
    let first f = paying f 10000 []
        second sequence' f =
          Tx 2 [TxIn (OutPoint (txHash (first f)) 0) anyoneSig sequence'] [TxOut 1000 anyoneScript] [] 0
    sameBlock "a coin spent after the transaction that makes it" Taken $ \f ->
      build f (plan f 10000 [first f, second 0xffffffff f])
    sameBlock "a coin spent before the transaction that makes it" (Refused "bad-txns-inputs-missingorspent") $ \f ->
      build f (plan f 10000 [second 0xffffffff f, first f])
    sameBlock "a coin of the block spent with no relative lock" Taken $ \f ->
      build f (plan f 10000 [first f, second 0 f])
    sameBlock "a coin of the block spent with a relative lock of one block" (Refused "bad-txns-nonfinal") $ \f ->
      build f (plan f 10000 [first f, second 1 f])
    sameBlock "a coin of the block spent with a relative lock in time of no second" Taken $ \f ->
      build f (plan f 10000 [first f, second 0x00400000 f])
    sameBlock "the coinbase of the block spent in it" (Refused "bad-txns-premature-spend-of-coinbase") $ \f ->
      let block = build f (plan f 0 [])
          spender = case block.txs of
            (cb : _) -> Tx 2 [anyoneIn (OutPoint (txHash cb) 0)] [TxOut 1000 anyoneScript] [] 0
            [] -> error "no coinbase"
       in build f (plan f 0 [spender])
    sameBlock "an output that cannot be spent is no coin" (Refused "bad-txns-inputs-missingorspent") $ \f ->
      let maker = paying f 10000 [TxOut 1000 (B.pack [0x6a, 0x51])]
          spender = Tx 2 [TxIn (OutPoint (txHash maker) 1) B.empty 0xffffffff] [TxOut 500 anyoneScript] [] 0
       in build f (plan f 10000 [maker, spender])
  describe "lock times" $ do
    let locked sequence' locktime f =
          Tx 2 [TxIn (matureCoin f 2) anyoneSig sequence'] [TxOut (subsidy - 10000) anyoneScript] [] (locktime f)
        height :: Funded -> Word32
        height f = f.chain.tip + 1
        mtp :: Funded -> Word32
        mtp f = (nextBlock f.chain).medianTimePast
        with t f = build f (plan f 10000 [t f])
    sameBlock "a lock time of the height of the block" (Refused "bad-txns-nonfinal") (with (locked 0 height))
    sameBlock "a lock time of the height before" Taken (with (locked 0 (\f -> height f - 1)))
    sameBlock "a lock time of the height of the block, with a final sequence" Taken (with (locked 0xffffffff height))
    sameBlock "a lock time of the median time past of the parent" (Refused "bad-txns-nonfinal") (with (locked 0 mtp))
    sameBlock "a lock time one second before" Taken (with (locked 0 (\f -> mtp f - 1)))

{- Bytes, and the count of signature operations -}

-- | The verdict of the node on the bytes of a block: 'Left' when it cannot
-- read them.
nodeBytes :: Funded -> ByteString -> IO (Either Text (Maybe Text))
nodeBytes f bytes = do
  let proposal = object ["mode" .= String "proposal", "data" .= String (encodeHex bytes)]
  r <- try (rpc f.chain.node "getblocktemplate" [proposal])
  return $ case r of
    Left (RpcError _ e) -> Left (fromMaybe "" (e ^? key "message" . _String))
    Right Null -> Right Nothing
    Right (String t) -> Right (Just t)
    Right _ -> Right (Just "unexpected answer")

-- | The bytes of a block that holds a coinbase and then these bytes, where
-- a transaction should be: the coinbase commits to the witnesses and the
-- header to the transactions as the library reads the bytes, so that a
-- node that reads another transaction refuses the roots.
blockAround :: Funded -> ByteString -> (ByteString, Maybe Block)
blockAround f raw = case runGetS deserialize raw :: Either String Tx of
  Left _ ->
    -- what the library cannot read: any block around it, whose roots do
    -- not matter
    let block = build f (plan f 0 [])
     in (blockBytes block.header (take 1 block.txs), Nothing)
  Right tx ->
    let block = build f (committedPlan f zeros32 (plan f 0 [tx]))
     in (blockBytes block.header (take 1 block.txs), Just block)
  where
    blockBytes header coinbase =
      runPutS (serialize header >> putVarInt (2 :: Int) >> mapM_ serialize coinbase) <> raw

-- | Transactions to change: with and without a witness, with empty and
-- full stacks.
seedTxs :: Funded -> [Tx]
seedTxs f =
  [ paying f 10000 [],
    witnessTx f,
    Tx
      2
      [anyoneIn a, TxIn (coin f "wshDrop") B.empty 0xfffffffe, anyoneIn b]
      [TxOut 1000 anyoneScript, TxOut 2000 (B.pack [0x6a, 0x01, 0x07])]
      [[], [B.singleton 7, dropOne], []]
      7,
    Tx 1 [anyoneIn a] [TxOut 1000 B.empty] [[B.empty, B.replicate 300 1]] 0xffffffff
  ]
  where
    (a, b) = case f.anyoneCoins of
      (x : y : _) -> (x, y)
      _ -> error "no coins"

-- | A change of some bytes.
data Mutation
  = SetByte !Int !Word8
  | DropByte !Int
  | AddByte !Int !Word8
  | Cut !Int
  | Append ![Word8]
  deriving (Show)

genMutation :: Gen Mutation
genMutation =
  frequency
    [ (6, SetByte <$> position <*> frequency [(3, elements [0, 1, 2, 3, 0xfc, 0xfd, 0xfe, 0xff]), (1, arbitrary)]),
      (2, DropByte <$> position),
      (2, AddByte <$> position <*> elements [0, 1, 0xfd, 0xfe, 0xff]),
      (1, Cut <$> position),
      (1, Append <$> listOf1 arbitrary)
    ]
  where
    -- the first bytes hold the marker, the flag and the counts
    position = frequency [(3, chooseInt (0, 12)), (2, chooseInt (0, 400))]

mutate :: Mutation -> ByteString -> ByteString
mutate m b = case m of
  SetByte i v -> let j = at' i in B.take j b <> B.singleton v <> B.drop (j + 1) b
  DropByte i -> let j = at' i in B.take j b <> B.drop (j + 1) b
  AddByte i v -> let j = at' i in B.take j b <> B.singleton v <> B.drop j b
  Cut i -> B.take (at' i) b
  Append extra -> b <> B.pack extra
  where
    at' i = i `mod` max 1 (B.length b)

-- | Bytes in the place of a transaction that are made by hand: the forms
-- of the marker and the flag, counts that are not canonical, counts that
-- are too large.
handBytes :: Funded -> [(String, ByteString)]
handBytes f =
  [ ("the witness form with every stack empty", version <> B.pack [0, 1] <> body <> B.replicate inputs 0 <> lock),
    ("the witness form with a flag of 0", version <> B.pack [0, 0] <> lock),
    ("the witness form with a flag of 2", version <> B.pack [0, 2] <> body <> lock),
    ("the witness form with a flag of 3", version <> B.pack [0, 3] <> body <> B.replicate inputs 0 <> lock),
    ("the witness form with a flag of 3 and a witness", version <> B.pack [0, 3] <> body <> B.pack [1, 0] <> lock),
    ("the witness form of no input and a witness", version <> B.pack [0, 1, 0, 0] <> lock),
    ("the witness form of a transaction with a witness", runPutS (serialize (witnessTx f))),
    ("a count of inputs in three bytes", version <> B.pack [0xfd, 1, 0] <> B.drop 1 body <> lock),
    ("a count of inputs in five bytes", version <> B.pack [0xfe, 1, 0, 0, 0] <> B.drop 1 body <> lock),
    ("a count of inputs in nine bytes", version <> B.pack [0xff, 1, 0, 0, 0, 0, 0, 0, 0] <> B.drop 1 body <> lock),
    ("a count of inputs above the limit of a size", version <> B.pack [0xfe, 1, 0, 0, 2] <> B.drop 1 body <> lock),
    ("a count of inputs of the limit of a size", version <> B.pack [0xfe, 0, 0, 0, 2] <> B.drop 1 body <> lock),
    ("a count of inputs of 64 bits", version <> B.pack [0xff, 0, 0, 0, 0, 1, 0, 0, 0] <> B.drop 1 body <> lock),
    ("no lock time", version <> body),
    ("nothing", B.empty)
  ]
  where
    tx = paying f 10000 []
    whole = runPutS (serialize tx)
    version = B.take 4 whole
    lock = B.drop (B.length whole - 4) whole
    body = B.drop 4 (B.take (B.length whole - 4) whole)
    inputs = length tx.inputs

-- | Whether the node and the library read the same in the place of a
-- transaction, and if they read, give the same verdict on the block.
sameBytes :: Funded -> ByteString -> IO (Maybe String)
sameBytes f raw = do
  let (bytes, block) = blockAround f raw
  n <- nodeBytes f bytes
  let l = case block of
        Nothing -> Left ()
        Just b -> Right (libraryBlockVerdict f b)
      agree = case (n, l) of
        (Left _, Left ()) -> True
        (Right a, Right b) -> a == b
        _ -> False
  return $
    if agree
      then Nothing
      else Just ("node " <> show n <> ", library " <> show l <> ", bytes " <> T.unpack (encodeHex raw))

-- | Bytes that count for signature operations often, as a script.
genCounted :: Gen ByteString
genCounted = B.pack <$> genScriptBytes

-- | A block whose signature operation cost the library counts as the
-- limit and this much more, made of random scripts in every place that
-- counts: output scripts, input scripts, redeem scripts and witness
-- scripts, behind P2SH and not. No script of it is valid, which the node
-- finds only after it has counted.
countedBlock :: Funded -> Int -> Int -> Block
countedBlock f seed over =
  build f (committedPlan f zeros32 (plan f 0 [counted]) {extraOutputs = [TxOut 0 (B.replicate fill 0xac)]})
  where
    -- of the input scripts, some do more than push: nothing counts
    -- behind those
    gen =
      (,,,,)
        <$> vectorOf 40 genCounted
        <*> vectorOf 60 genCounted
        <*> vectorOf 20 genCounted
        <*> vectorOf 60 ((,) <$> genCounted <*> genCounted)
        <*> vectorOf 20 genCounted
    (outs, redeems, loose, witnesses, nested) = unGenSeed gen seed
    anyone = f.anyoneCoins
    inputs =
      [(TxIn o (pushData (B.take 400 r)) 0xfffffffe, []) | (o, r) <- zip anyone redeems]
        <> [(TxIn o r 0xfffffffe, []) | (o, r) <- zip (drop 60 anyone) loose]
        <> [(TxIn o (pushData unknownProgram) 0xfffffffe, [B.empty, w]) | (o, w) <- zip (drop 80 anyone) nested]
        <> [(TxIn o B.empty 0xfffffffe, [a, b]) | (o, (a, b)) <- zip f.witnessCoins witnesses]
    -- the last input brings the units that four do not divide
    unit = TxIn (f.witnessCoins !! 100) B.empty 0xfffffffe
    tx extra =
      Tx
        2
        (map fst inputs <> [unit])
        [TxOut 0 o | o <- outs]
        (map snd inputs <> [[B.replicate extra 0xac]])
        0
    spent :: Tx -> [TxOut]
    spent t = [maybe (TxOut 0 B.empty) (.output) (viewOf f i.outpoint) | i <- t.inputs]
    cost :: Tx -> Int
    cost t = transactionSigOpCost t (spent t)
    target = maxBlockSigOpsCost + over
    units = (target - cost (tx 0)) `mod` 4
    counted = tx units
    fill = (target - cost counted) `div` 4

unGenSeed :: Gen a -> Int -> a
unGenSeed g seed = unGen g (mkQCGen seed) 30

bytesSpec :: SpecWith Funded
bytesSpec = do
  describe "bytes in the place of a transaction of a block" $ do
    it "reads the forms made by hand as the node" $ \f -> do
      found <- forM (handBytes f) $ \(name, raw) -> fmap ((name <> ": ") <>) <$> sameBytes f raw
      [x | Just x <- found] `shouldBe` []
    it "reads the bytes of a block as the node" $ \f -> do
      let block = build f (plan f 0 [])
          header = runPutS (serialize block.header)
          coinbase = B.concat (map (runPutS . serialize) block.txs)
          empty = runPutS (serialize block.header {merkle = (nullOutPoint.hash).get})
          library bytes = case runGetS deserialize bytes :: Either String Block of
            Left _ -> Left ()
            Right b -> Right (libraryBlockVerdict f b)
          cases =
            [ ("a block", header <> B.singleton 1 <> coinbase, Right Nothing),
              ("a block and bytes after it", header <> B.singleton 1 <> coinbase <> B.pack [1, 2, 3], Right Nothing),
              ("a count of transactions in three bytes", header <> B.pack [0xfd, 1, 0] <> coinbase, Left ()),
              ("a count of two for one transaction", header <> B.singleton 2 <> coinbase, Left ()),
              ("a count of none", header <> B.singleton 0 <> coinbase, Right (Just "bad-txnmrklroot")),
              ("no transaction, and the root of none", empty <> B.singleton 0, Right (Just "bad-blk-length")),
              ("a header alone", header, Left ()),
              ("a header cut short", B.take 79 header, Left ())
            ]
      found <- forM cases $ \(name, bytes, expected) -> do
        n <- nodeBytes f bytes
        let n' = either (const (Left ())) Right n
        let l = library bytes
        return [name <> ": node " <> show n <> ", library " <> show l | n' /= expected || l /= expected]
      concat found `shouldBe` []
    it "reads transactions changed at random as the node" $ \f -> do
      let cases =
            [ foldr mutate (runPutS (serialize tx)) ms
            | (k, tx) <- zip [0 ..] (concat (replicate 100 (seedTxs f))),
              let ms = unGenSeed (chooseInt (1, 2) >>= \n -> vectorOf n genMutation) k
            ]
      found <- mapM (sameBytes f) cases
      [x | Just x <- found] `shouldBe` []
  describe "the count of signature operations of random scripts" $
    forM_ [1 .. 6 :: Int] $ \seed ->
      it ("is that of the node, for the scripts of seed " <> show seed) $ \f -> do
        let atLimit = countedBlock f seed 0
            above = countedBlock f seed 1
        n0 <- nodeBlock f.chain atLimit
        n1 <- nodeBlock f.chain above
        -- at the limit the node goes on to the scripts, which fail; its
        -- threads report the failure of any input, so only its kind is
        -- compared
        let scripts = maybe False ("block-script-verify-flag-failed" `T.isPrefixOf`)
        (scripts n0, n1) `shouldBe` (True, Just "bad-blk-sigops")
        (scripts (libraryBlockVerdict f atLimit), libraryBlockVerdict f above) `shouldBe` (True, n1)
  describe "the form of an output script" $ do
    it "is what decodescript says, for scripts near the standard forms" $ \f -> do
      let scripts = [unGenSeed genNearStandard k | k <- [0 .. 599]]
      found <- forM scripts $ \s -> do
        r <- rpc f.chain.node "decodescript" [String (encodeHex s)]
        t <- textAt "type" r
        let l = typeName (fst (solver s))
        return [T.unpack (encodeHex s) <> ": node " <> T.unpack t <> ", library " <> T.unpack l | t /= l]
      concat found `shouldBe` []

typeName :: TxoutType -> Text
typeName = \case
  NonStandard -> "nonstandard"
  PubKey -> "pubkey"
  PubKeyHash -> "pubkeyhash"
  ScriptHash -> "scripthash"
  Multisig -> "multisig"
  NullData -> "nulldata"
  Anchor -> "anchor"
  WitnessV0KeyHash -> "witness_v0_keyhash"
  WitnessV0ScriptHash -> "witness_v0_scripthash"
  WitnessV1Taproot -> "witness_v1_taproot"
  WitnessUnknown -> "witness_unknown"

-- | A standard output script, as it is or with a change, or random bytes.
genNearStandard :: Gen ByteString
genNearStandard = do
  base <-
    oneof
      [ pure (B.pack [0x76, 0xa9, 20] <> B.replicate 20 1 <> B.pack [0x88, 0xac]),
        pure anyoneScript,
        (\v n -> B.pack [v, fromIntegral n] <> B.replicate n 1)
          <$> elements (0 : [0x4f .. 0x61])
          <*> chooseInt (0, 42),
        pure anchorScript,
        (\k -> pushData k <> B.singleton 0xac) <$> genKey,
        genMultisigScript,
        (B.singleton 0x6a <>) . B.pack <$> genScriptBytes,
        B.pack <$> genScriptBytes
      ]
  changes <- frequency [(3, pure []), (2, vectorOf 1 genMutation), (1, vectorOf 2 genMutation)]
  return (foldr mutate base changes)
  where
    genKey =
      elements
        [ pubOf 1,
          pubUOf 1,
          B.cons 6 (B.drop 1 (pubUOf 1)),
          B.cons 7 (B.drop 1 (pubUOf 1)),
          B.cons 5 (B.drop 1 (pubOf 1)),
          B.take 32 (pubOf 1),
          B.cons 2 (B.replicate 32 0)
        ]
    genCount =
      oneof
        [ B.singleton . (0x50 +) <$> choose (0, 16),
          pushData . encodeNum <$> choose (0, 22),
          pure (B.pack [1, 1])
        ]
    genMultisigScript = do
      n <- chooseInt (0, 4)
      m <- frequency [(5, B.singleton . (0x50 +) <$> choose (1, fromIntegral (max 1 n))), (1, genCount)]
      keys <- vectorOf n (frequency [(8, elements [pubOf 1, pubUOf 1, B.cons 6 (B.drop 1 (pubUOf 1))]), (1, genKey)])
      encoded <- forM keys $ \k -> elements [pushData k, pushData k, B.pack [0x4c, fromIntegral (B.length k)] <> k]
      count <-
        frequency
          [ (6, pure (B.singleton (0x50 + fromIntegral n))),
            (1, genCount),
            (1, pure (pushData (encodeNum (fromIntegral n))))
          ]
      end <- elements [B.singleton 0xae, B.singleton 0xae, B.pack [0xae, 0xae], B.singleton 0xaf, B.pack [0x61, 0xae]]
      return (m <> B.concat encoded <> count <> end)

{- Time -}

-- | Relative locks in time at the second: the blocks are mined at times
-- set here, so that the median time past moves by what the case needs.
timeSpec :: SpecWith Node
timeSpec =
  it "a relative lock of 512 seconds passes when the median time past has moved by 512, not by 511" $ \node -> do
    chain0 <- mine node
    descriptor <- descriptorOf node
    let start = chain0.tipTime + 100000
        setTime t = rpc node "setmocktime" [Number (fromIntegral t)]
        -- the coin, made in the block after six at the first time
        funding = Tx 2 [anyoneIn (coinbaseOut chain0 2)] [TxOut (subsidy - 10000) anyoneScript] [] 0
        coinHeight = chain0.tip + 7
        lock = 0x00400001
        tx = Tx 2 [TxIn (OutPoint (txHash funding) 0) anyoneSig lock] [TxOut (subsidy - 20000) anyoneScript] [] 0
        moved c = (nextBlock c).medianTimePast - fromMaybe 0 (Map.lookup (coinHeight - 1) c.mtps)
        verdicts c = do
          let block = onTip c [coinbaseFor c (blockSubsidy btcRegTest (c.tip + 1)), tx]
          view <- viewFor c [i.outpoint | i <- tx.inputs]
          let reason :: (RejectReason e) => Either e a -> Maybe Text
              reason = either (Just . rejectReason) (const Nothing)
              inPool = reason (acceptTransaction defaultPolicy (nextBlock c) view tx)
              inBlock = reason (validateBlock btcRegTest (nextBlock c) view block)
          n <- nodeTx c tx
          nb <- nodeBlock c block
          return ((n, inPool), (nb, inBlock))
    -- six blocks at one time: the median time past of the last is that
    -- time. A seventh at that time would be given a second more.
    _ <- setTime start
    _ <- mineMore node 6
    -- the block of the coin and five more, 511 seconds later
    _ <- setTime (start + 511)
    _ <- rpc node "generateblock" [String descriptor, Array (pure (String (encodeHex (runPutS (serialize funding)))))]
    chain1 <- mineMore node 5
    moved chain1 `shouldBe` 511
    verdicts chain1
      `shouldReturn` ( (Just "non-BIP68-final", Just "non-BIP68-final"),
                       (Just "bad-txns-nonfinal", Just "bad-txns-nonfinal")
                     )
    -- six blocks one second later
    _ <- setTime (start + 512)
    chain2 <- mineMore node 6
    moved chain2 `shouldBe` 512
    verdicts chain2 `shouldReturn` ((Nothing, Nothing), (Nothing, Nothing))

{- Coins of the mempool -}

-- | A transaction that spends the output of one in the mempool of the
-- node: the library is given that output as a coin of the next block.
mempoolSpec :: SpecWith Funded
mempoolSpec =
  it "takes the coin of a transaction in the mempool as one of the next block" $ \f -> do
    let parent = paying f 10000 [TxOut 50000 anyoneScript, TxOut 50000 anyoneScript]
        child sequence' version =
          Tx version [TxIn (OutPoint (txHash parent) 1) anyoneSig sequence'] [TxOut 40000 anyoneScript] [] 0
        view o
          | o.hash == txHash parent, Just out <- lookup o.index (zip [0 ..] parent.outputs) =
              Just (Utxo out (f.chain.tip + 1) False)
          | otherwise = viewOf f o
        library t = case acceptTransaction defaultPolicy (nextBlock f.chain) view t of
          Right r -> (Nothing, Just (r.vsize, r.fee))
          Left InputsMissingOrSpent -> (Just "missing-inputs", Nothing)
          Left e -> (Just (rejectReason e), Nothing)
        same t = do
          n <- nodeVerdict f t
          library t `shouldBe` n
          return (fst n)
    _ <- rpc f.chain.node "sendrawtransaction" [String (encodeHex (runPutS (serialize parent)))]
    same (child 0xfffffffe 2) `shouldReturn` Nothing
    -- the coin is in the next block at the earliest: a relative lock of
    -- one block asks for the block after
    same (child 0 2) `shouldReturn` Nothing
    same (child 1 2) `shouldReturn` Just "non-BIP68-final"
    same (child 1 1) `shouldReturn` Nothing
    -- in seconds, from the median time past of the tip
    same (child 0x00400000 2) `shouldReturn` Nothing
    same (child 0x00400001 2) `shouldReturn` Just "non-BIP68-final"

{- The height in the coinbase -}

-- | The height at the start of the input script of the coinbase (BIP 34),
-- where its form changes: an opcode up to 16, then a push of one byte, of
-- two from 128.
heightSpec :: SpecWith Node
heightSpec =
  it "is the opcode or the shortest push of the number, at 16, 17 and 128" $ \node -> do
    let verdicts c script = do
          let coinbase =
                Tx
                  2
                  [TxIn nullOutPoint (script <> B.pack [0, 0]) 0xffffffff]
                  [TxOut (blockSubsidy btcRegTest (c.tip + 1)) anyoneScript]
                  []
                  0
              block = onTip c [coinbase]
              library = either (Just . rejectReason) (const Nothing)
          n <- nodeBlock c block
          return (n, library (validateBlock btcRegTest (nextBlock c) (const Nothing) block))
        taken = (Nothing, Nothing)
        refused = (Just "bad-cb-height", Just "bad-cb-height")
    c15 <- mineMore node 15
    c15.tip `shouldBe` 15
    verdicts c15 (B.singleton 0x60) `shouldReturn` taken
    verdicts c15 (B.pack [0x01, 0x10]) `shouldReturn` refused
    verdicts c15 (B.pack [0x02, 0x10, 0x00]) `shouldReturn` refused
    c16 <- mineMore node 1
    verdicts c16 (B.pack [0x01, 0x11]) `shouldReturn` taken
    verdicts c16 (B.pack [0x02, 0x11, 0x00]) `shouldReturn` refused
    verdicts c16 (B.singleton 0x60) `shouldReturn` refused
    c127 <- mineMore node 111
    c127.tip `shouldBe` 127
    verdicts c127 (B.pack [0x02, 0x80, 0x00]) `shouldReturn` taken
    verdicts c127 (B.pack [0x01, 0x80]) `shouldReturn` refused
    verdicts c127 (B.pack [0x03, 0x80, 0x00, 0x00]) `shouldReturn` refused
    verdicts c127 (coinbaseHeightPrefix 128) `shouldReturn` taken
