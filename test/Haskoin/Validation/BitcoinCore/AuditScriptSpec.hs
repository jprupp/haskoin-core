{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The audit of the interpreter against a regtest node of Bitcoin Core
-- 32.1, by random scripts: the part of
-- @doc\/validation\/audit-bitcoin-core.md@ that a machine repeats.
--
-- A case is a script, the stack it starts from, and the transaction that
-- spends it. The script is locked in an output of one of eleven kinds
-- ('Kind'): a witness script of version 0 and P2WPKH, bare and nested in
-- P2SH, a redeem script of P2SH, an output script, an input script that
-- checks a signature of itself, a tapscript, the key path of Taproot, and
-- any witness program, bare and nested. The scripts are random strings of
-- opcodes and pushes, and templates around the rules that test vectors
-- reach least: signatures of every hash type over every script code that
-- @OP_CODESEPARATOR@ can make, @OP_CHECKMULTISIG@ with its counts at the
-- limits, the budget of a tapscript, numbers at the limits of their sizes,
-- and the lock time opcodes against the fields of the transaction.
--
-- The node is the oracle. For each case the reject string of the library
-- is compared with that of the node, both for the mempool
-- (@testmempoolaccept@, the flags of relay) and for a block
-- (@getblocktemplate@ in proposal mode, the flags of a block).
--
-- Most random scripts fail at once, with the same few errors. So many
-- more cases are made than are sent to the node: the library gives its
-- verdict on each, and a few are kept of each kind, of each name ('tag':
-- the template and the faults of its signatures) and of each pair of
-- verdicts, so that the rare ones are compared as well as the common
-- ones. The choice cannot hide a divergence: a case goes to the node
-- whatever verdict the library gives it, as long as few others of its
-- name had the same.
--
-- The cases come from a fixed seed, so a run repeats. Set
-- @HASKOIN_AUDIT_FUZZ@ to @candidates,seed,cases@ to run others, as the
-- audit did with some hundreds of thousands of candidates; the last number
-- is how many cases are kept of a kind, a name and a pair of verdicts.
module Haskoin.Validation.BitcoinCore.AuditScriptSpec (spec) where

import BitcoinCore
import Control.Monad (forM, replicateM, unless, when)
import Crypto.Secp256k1
  ( SecKey,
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
import Data.Aeson (Value (..))
import Data.Bits (xor, (.&.), (.|.))
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short (fromShort)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.Int (Int64)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64, Word8)
import Haskoin.Block.Common
import Haskoin.Crypto (addressHash, doubleSHA256)
import Haskoin.Crypto.Hash (Hash256, sha256)
import Haskoin.Network.Constants (btcRegTest)
import Haskoin.Transaction.Common
import Haskoin.Transaction.Taproot (keyParity)
import Haskoin.Util (encodeHex)
import Haskoin.Validation.BitcoinCore.Block (blockSubsidy, blockWitnessMerkleRoot, validateBlock)
import Haskoin.Validation.BitcoinCore.CoreSpec hiding (spec)
import Haskoin.Validation.BitcoinCore.Interpreter
  ( SigVersion (..),
    consensusFlags,
    emptyExecData,
    evalScript,
    txChecker,
  )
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
import Haskoin.Validation.BitcoinCore.Policy (acceptTransaction, defaultPolicy)
import Haskoin.Validation.BitcoinCore.Transaction
  ( TxError (..),
    isUnspendable,
    legacySigOpCount,
    rejectReason,
  )
import Haskoin.Validation.Common (ChainContext (..), Utxo (..), UtxoView)
import System.Environment (lookupEnv)
import Test.Hspec
import Test.QuickCheck (Gen, choose, chooseInt, elements, frequency, oneof, vectorOf)
import Test.QuickCheck.Gen (unGen)
import Test.QuickCheck.Random (mkQCGen)

{- Cases -}

-- | Where the script under test is.
data Kind
  = -- | the witness script of a P2WSH output
    Wsh
  | -- | the redeem script of a P2SH output
    Sh
  | -- | the output script itself, which no relay rule knows
    Bare
  | -- | the input script, which spends an empty output script: it may
    -- check a signature of itself, which @FindAndDelete@ takes out of what
    -- is signed
    SelfSig
  | -- | a leaf of a Taproot output
    Tap
  | -- | the witness script of P2WSH, nested in P2SH
    ShWsh
  | -- | P2WPKH: the script is the public key
    Wpkh
  | -- | P2WPKH nested in P2SH
    ShWpkh
  | -- | the key path of a Taproot output with no script
    TapKey
  | -- | any witness program as the output script: the script is the program
    Program
  | -- | any witness program as a redeem script of P2SH
    ShProgram
  deriving (Eq, Ord, Show, Enum, Bounded)

-- | The kinds that run a script under the rules of witness version 0.
isV0 :: Kind -> Bool
isV0 k = k `elem` [Wsh, ShWsh, Wpkh, ShWpkh]

-- | What is done to a signature after it is made.
data SigMut
  = MutNone
  | -- | S replaced by the order less S
    MutHighS
  | -- | one bit of R flipped
    MutFlip
  | -- | the hash type byte replaced, after signing
    MutType !Word8
  | -- | a zero byte added before R (not strict DER)
    MutPad
  | -- | the last byte before the hash type dropped
    MutTrunc
  deriving (Eq, Show)

-- | An item of the first stack: bytes, or a signature made once the
-- transaction is known.
data Item
  = Raw !ByteString
  | -- | ECDSA: the key, the hash type signed, the chunk of the script that
    -- the script code starts at, and whether the digest is the hash of one
    -- (what @SIGHASH_SINGLE@ signs without an output, outside a witness)
    Ecdsa !Word8 !Word8 !Int !Bool !SigMut
  | -- | Schnorr: the key, the hash type, the position of the last
    -- @OP_CODESEPARATOR@
    Schnorr !Word8 !Word8 !Word32 !SigMut
  deriving (Eq, Show)

-- | A piece of a script: bytes, or the push of a signature of the script
-- itself (in a 'SelfSig' case), in the form of @CScript() << sig@ or with
-- @OP_PUSHDATA1@, which @FindAndDelete@ does not take out.
data Chunk
  = Bytes !ByteString
  | SigPush !Bool !Item
  deriving (Eq, Show)

data Case = Case
  { kind :: !Kind,
    code :: ![Chunk],
    -- | the first stack, bottom first
    items :: ![Item],
    -- | whether an input script pushes the items in the shortest form
    minimal :: !Bool,
    -- | the annex of a Taproot witness
    annex :: !(Maybe ByteString),
    leafVersion :: !Word8,
    -- | 0: the control block as it should be; 1: a byte more; 2: another
    -- internal key; 3: the other parity
    control :: !Int,
    -- | the hashes beside the path from the leaf to the root of the tree
    path :: ![ByteString],
    -- | what is done to the input script and the witness once they are
    -- made: 0 nothing; 1 the witness dropped; 2 @OP_1@ added to the input
    -- script; 3 a witness given where none belongs, or an item more; 4
    -- @OP_NOP@ before the input script; 5 the last item of the witness
    -- changed
    decor :: !Int,
    -- | what made the case, and what is wrong with its signatures: cases
    -- are chosen for the node by this and by the verdicts of the library
    tag :: !String,
    version :: !Word32,
    locktime :: !Word32,
    sequence :: !Word32,
    -- | the inputs, the index of the one under test, and the outputs
    inputs :: !Int,
    index :: !Int,
    outputs :: !Int
  }
  deriving (Eq, Show)

{- Keys and signatures -}

key :: Word8 -> SecKey
key n = fromMaybe (error "bad key") (secKey (B.replicate 31 0 <> B.singleton (max 1 n)))

pub, pubU, xonly :: Word8 -> ByteString
pub = exportPubKey True . derivePubKey . key
pubU = exportPubKey False . derivePubKey . key
xonly = exportXOnlyPubKey . derivePubKey . key

-- | A hybrid key: the uncompressed key with the first byte 6 or 7, by the
-- parity of its y.
pubH :: Word8 -> ByteString
pubH n =
  let u = pubU n
      parity = B.last u .&. 1
   in B.cons (6 + parity) (B.drop 1 u)

hashBytes :: Hash256 -> ByteString
hashBytes h = fromShort h.get

hash160, hash256 :: ByteString -> ByteString
hash160 = runPutS . serialize . addressHash
hash256 = hashBytes . sha256

oneHash :: ByteString
oneHash = B.cons 1 (B.replicate 31 0)

ecdsaOver :: Word8 -> ByteString -> ByteString
ecdsaOver k digest = exportSig (signMsg (key k) (fromMaybe (error "msg") (msg digest)))

schnorrOver :: Word8 -> ByteString -> ByteString
schnorrOver k digest = (.get) (signSchnorr (key k) (fromMaybe (error "msg") (msg digest)))

-- | An ECDSA signature in DER with S replaced by the order less S.
highS :: ByteString -> ByteString
highS der = case (.get) . exportCompactSig <$> importSig der of
  Just compact ->
    let (r, s) = B.splitAt 32 compact
        s' = integerBytes (order - bytesInteger s)
     in maybe der exportHigh (compactSig (r <> s') >>= importCompactSig)
  Nothing -> der
  where
    exportHigh = exportSig
    order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141 :: Integer
    bytesInteger = B.foldl' (\acc b -> acc * 256 + toInteger b) 0
    integerBytes n = B.pack [fromInteger ((n `div` (256 ^ i)) `mod` 256) | i <- [31, 30 .. 0 :: Int]]

-- | A change to an ECDSA signature with its hash type byte.
mutateEcdsa :: SigMut -> ByteString -> ByteString
mutateEcdsa m sig = case B.unsnoc sig of
  Nothing -> sig
  Just (der, ht) -> case m of
    MutNone -> sig
    MutHighS -> B.snoc (highS der) ht
    MutFlip -> B.snoc (flipAt 10 der) ht
    MutType t -> B.snoc der t
    -- 30 len 02 lenR R ... becomes 30 len+1 02 lenR+1 00 R ...
    MutPad -> case B.unpack (B.take 4 der) of
      [a, l, b, lr] -> B.snoc (B.pack [a, l + 1, b, lr + 1, 0] <> B.drop 4 der) ht
      _ -> sig
    MutTrunc -> B.snoc (B.take (B.length der - 1) der) ht

flipAt :: Int -> ByteString -> ByteString
flipAt i s
  | i < B.length s = B.take i s <> B.singleton (B.index s i `xor` 1) <> B.drop (i + 1) s
  | otherwise = s

{- From a case to a transaction -}

amount, extraAmount, fee :: Word64
amount = 100000
extraAmount = 100000
fee = 3000

-- | The bytes of a script whose signatures are given.
scriptBytes :: (Item -> ByteString) -> [Chunk] -> ByteString
scriptBytes sigOf = B.concat . map chunk
  where
    chunk (Bytes b) = b
    chunk (SigPush canonical item) =
      let s = sigOf item
       in if canonical then pushData s else B.pack [0x4c, fromIntegral (B.length s)] <> s

-- | The bytes of a script without the signatures that sign it.
strippedFrom :: Int -> [Chunk] -> ByteString
strippedFrom c chunks = B.concat [b | Bytes b <- drop c chunks]

-- | The output script and the control block of a tapscript, given its leaf
-- version and the hashes beside its path to the root.
tapOutput :: Word8 -> ByteString -> [ByteString] -> (ByteString, ByteString)
tapOutput v s siblings =
  (B.pack [0x51, 32] <> exportXOnlyPubKey out, B.cons (v .|. keyParity out) (xonly 1) <> B.concat siblings)
  where
    leaf = BA.convert (tapleafHash v s) :: ByteString
    root = foldl tapbranchHash leaf siblings
    t = fromMaybe (error "tweak") (tweak (tagged "TapTweak" (xonly 1 <> root)))
    out = fromMaybe (error "tweak") (tweakAddXOnlyPubKey (derivePubKey (key 1)) t)

tagged :: ByteString -> ByteString -> ByteString
tagged tag m = let h = hash256 tag in hash256 (h <> h <> m)

-- | The output script and the secret key of a Taproot output of the
-- internal key 1 with no script.
keyOnly :: (ByteString, SecKey)
keyOnly = (B.pack [0x51, 32] <> exportXOnlyPubKey out, secret)
  where
    t = fromMaybe (error "tweak") (tweak (tagged "TapTweak" (xonly 1)))
    out = fromMaybe (error "tweak") (tweakAddXOnlyPubKey (derivePubKey (key 1)) t)
    secret = fromMaybe (error "tweak") (tweakAddXOnlySecKey (key 1) t)

p2pkhOf :: ByteString -> ByteString
p2pkhOf k = B.pack [0x76, 0xa9] <> pushData (hash160 k) <> B.pack [0x88, 0xac]

p2shOf :: ByteString -> ByteString
p2shOf r = B.singleton 0xa9 <> pushData (hash160 r) <> B.singleton 0x87

-- | The shortest push of an item, as MINIMALDATA asks.
minimalPush :: ByteString -> ByteString
minimalPush b = case B.unpack b of
  [] -> B.singleton 0
  [n] | n >= 1 && n <= 16 -> B.singleton (0x50 + n)
  [0x81] -> B.singleton 0x4f
  _ -> pushData b

-- | The output script that a case spends. The script of a 'SelfSig' case
-- is its input script, and the output script is empty.
lockOf :: Case -> ByteString
lockOf c = case c.kind of
  Wsh -> wsh
  ShWsh -> p2shOf wsh
  Wpkh -> wpkh
  ShWpkh -> p2shOf wpkh
  Sh -> p2shOf s
  Bare -> s
  SelfSig -> B.empty
  Tap -> fst (tapOutput (c.leafVersion .&. 0xfe) s c.path)
  TapKey -> fst keyOnly
  Program -> s
  ShProgram -> p2shOf s
  where
    -- no other kind has a signature in its script
    s = scriptBytes (const B.empty) c.code
    wsh = B.singleton 0 <> pushData (hash256 s)
    wpkh = B.singleton 0 <> pushData (hash160 s)

-- | The transaction of a case, and the outputs it spends, given the
-- outpoint under test and those of the other inputs.
realise :: Case -> OutPoint -> [OutPoint] -> (Tx, [TxOut])
realise c own others = (tx, spent)
  where
    lock = lockOf c
    n = max 1 c.inputs
    i = min (n - 1) (max 0 c.index)
    prevouts = take i others <> [own] <> take (n - 1 - i) (drop i others)
    spent = [if k == i then TxOut amount lock else TxOut extraAmount anyoneScript | k <- [0 .. n - 1]]
    total = amount + fromIntegral (n - 1) * extraAmount - fee
    m = max 1 c.outputs
    outs = [TxOut (total `div` fromIntegral m) anyoneScript | _ <- [1 .. m]]
    seqOf k = if k == i then c.sequence else 0xfffffffe
    unsigned = Tx c.version [TxIn o B.empty (seqOf k) | (k, o) <- zip [0 ..] prevouts] outs [] c.locktime
    ctx = fromMaybe (error "context") (txContext unsigned spent)
    plain = scriptBytes (const B.empty) c.code
    sigOf = signature c ctx i plain
    stack = map sigOf c.items
    pushes = B.concat (map (if c.minimal then minimalPush else pushData) stack)
    (scriptSig0, witness0) = case c.kind of
      Wsh -> (B.empty, stack <> [plain])
      ShWsh -> (pushData (B.singleton 0 <> pushData (hash256 plain)), stack <> [plain])
      Wpkh -> (B.empty, stack)
      ShWpkh -> (pushData (B.singleton 0 <> pushData (hash160 plain)), stack)
      Sh -> (pushes <> pushData plain, [])
      Bare -> (pushes, [])
      SelfSig -> (scriptBytes sigOf c.code, [])
      Tap ->
        let (_, good) = tapOutput (c.leafVersion .&. 0xfe) plain c.path
            block = case c.control of
              1 -> B.snoc good 0
              2 -> B.take 1 good <> xonly 3 <> B.drop 33 good
              3 -> B.cons (B.head good `xor` 1) (B.drop 1 good)
              _ -> good
         in (B.empty, stack <> [plain, block] <> maybe [] pure c.annex)
      TapKey -> (B.empty, stack <> maybe [] pure c.annex)
      Program -> (B.empty, stack)
      ShProgram -> (pushData plain, stack)
    (scriptSig, witness) = case c.decor of
      1 -> (scriptSig0, [])
      2 -> (scriptSig0 <> B.singleton 0x51, witness0)
      3 -> (scriptSig0, witness0 <> [B.singleton 1])
      4 -> (B.singleton 0x61 <> scriptSig0, witness0)
      5 -> case reverse witness0 of
        (w : rest) -> (scriptSig0, reverse (flipAt 0 (w <> B.singleton 0) : rest))
        [] -> (scriptSig0, witness0)
      _ -> (scriptSig0, witness0)
    sigFor k
      | k == i = scriptSig
      | otherwise = anyoneSig
    tx =
      Tx
        c.version
        [TxIn o (sigFor k) (seqOf k) | (k, o) <- zip [0 ..] prevouts]
        outs
        (if null witness then [] else [if k == i then witness else [] | k <- [0 .. n - 1]])
        c.locktime

-- | The size of the witness of the input under test, as it is written: its
-- count, and each item with its length.
witnessSize :: Case -> Int
witnessSize c = compact (length stack) + sum [compact (B.length item) + B.length item | item <- stack]
  where
    (tx, _) = realise c dummyOwn dummyOthers
    stack = concat (take 1 (drop (min (max 1 c.inputs - 1) (max 0 c.index)) tx.witness))
    compact :: Int -> Int
    compact n
      | n < 253 = 1
      | n <= 0xffff = 3
      | otherwise = 5

-- | The bytes of an item of a case.
signature :: Case -> TxContext -> Int -> ByteString -> Item -> ByteString
signature c ctx i plain item = case item of
  Raw b -> b
  Ecdsa k ht start one mut ->
    let code = case c.kind of
          SelfSig -> strippedFrom start c.code
          Wpkh -> p2pkhOf plain
          ShWpkh -> p2pkhOf plain
          _ -> B.drop (offsetOf start) plain
        digest
          | one = oneHash
          | isV0 c.kind = hashBytes (inRange (witnessV0SigHash ctx i code amount (fromIntegral ht)))
          | otherwise = hashBytes (inRange (legacySigHash ctx i code (fromIntegral ht)))
        inRange = fromMaybe (error ("AuditScriptSpec: the context has no input " <> show i))
     in mutateEcdsa mut (B.snoc (ecdsaOver k digest) ht)
  Schnorr k ht pos mut ->
    let leaf
          | c.kind == TapKey = Nothing
          | otherwise = Just (tapleafHash (c.leafVersion .&. 0xfe) plain, pos)
        digest = maybe (B.replicate 32 7) hashBytes (schnorrSigHash ctx i ht c.annex leaf)
        signer
          | c.kind == TapKey && k == 0 = snd keyOnly
          | otherwise = key k
        body = (.get) (signSchnorr signer (fromMaybe (error "msg") (msg digest)))
        sig = if ht == 0 then body else B.snoc body ht
     in case mut of
          MutNone -> sig
          MutHighS -> sig
          MutFlip -> flipAt 10 sig
          MutType t -> B.snoc body t
          MutPad -> B.snoc sig 1
          MutTrunc -> B.take 63 sig
  where
    offsetOf start = B.length (scriptBytes (const B.empty) (take start c.code))

{- Generators -}

op :: Word8 -> Chunk
op = Bytes . B.singleton

push :: ByteString -> Chunk
push = Bytes . pushData

-- | Numbers at the limits of the sizes of script numbers and of the fields
-- that lock times are compared with.
edgeNumbers :: [Int64]
edgeNumbers =
  [0, 1, -1, 2, 3, 15, 16, 17, 20, 21, 127, 128, 129, 255, 256, 32767, 32768, 65535, 65536]
    <> [8388607, 8388608, 2147483647, 2147483648, -2147483647, -2147483648, 4294967295, 4294967296]
    <> [499999999, 500000000, 500000001, 4194304, 4194305, 65537, 549755813887, 549755813888]
    <> [-127, -128, -32768, 100, 150, 155, 156, 157, 158, 160, 165]

genNumber :: Gen ByteString
genNumber =
  frequency
    [ (6, encodeNum <$> elements edgeNumbers),
      (4, encodeNum <$> choose (-20, 130)),
      (1, encodeNum <$> choose (-5000000000, 5000000000)),
      -- not minimal: a zero byte more, or a negative zero
      (1, (`B.snoc` 0) . encodeNum <$> elements edgeNumbers),
      (1, elements [B.singleton 0x80, B.pack [0, 0x80], B.pack [0], B.pack [1, 0], B.pack [0, 0, 0, 0, 0]])
    ]

genBlob :: Gen ByteString
genBlob = do
  n <-
    frequency
      [ (8, chooseInt (0, 6)),
        (3, elements [20, 32, 33, 64, 65]),
        (2, chooseInt (70, 82)),
        (1, elements [255, 256, 519, 520, 521])
      ]
  B.pack <$> vectorOf n (frequency [(3, elements [0, 1, 0x80, 0xff]), (1, choose (0, 255))])

genPubKey :: Kind -> Gen ByteString
genPubKey k = elements [1, 1, 2, 3] >>= genPubKeyOf k

-- | A public key of a secret key, in a form that the rules of the kind
-- take most of the time.
genPubKeyOf :: Kind -> Word8 -> Gen ByteString
genPubKeyOf k n =
  frequency
    [ (if k == Tap then 1 else 8, pure (pub n)),
      (if k == Tap then 8 else 1, pure (xonly n)),
      (2, pure (pubU n)),
      (1, pure (pubH n)),
      (1, pure (B.cons 4 (B.drop 1 (pub n)))),
      (1, pure B.empty),
      (1, pure (B.take 32 (pub n))),
      (1, pure (B.cons 5 (B.drop 1 (pub n))))
    ]

-- | A signature of something else: well formed, and wrong unless the
-- digest is the hash of one.
genForeignSig :: Kind -> Gen ByteString
genForeignSig k
  | k == Tap =
      oneof
        [ pure B.empty,
          (`schnorrOver` oneHash) <$> elements [1, 2],
          B.pack <$> vectorOf 64 (choose (0, 255))
        ]
  | otherwise = do
      n <- elements [1, 2]
      ht <- genHashType k
      mut <- genMut
      frequency
        [ (5, pure (mutateEcdsa mut (B.snoc (ecdsaOver n oneHash) ht))),
          (1, pure B.empty),
          (1, pure (B.singleton ht)),
          (2, (`B.snoc` ht) <$> genEdgeDer)
        ]

-- | A signature in strict DER whose numbers are at the limits that the
-- node tests: half the order of the curve, where S turns high, and the
-- order, from which the node reads both numbers as zero.
genEdgeDer :: Gen ByteString
genEdgeDer = der <$> elements edges <*> elements edges
  where
    order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141 :: Integer
    half = order `div` 2
    edges = [1, half, half + 1, order - 1, order, order + 1, 2 ^ (256 :: Int) - 1, 2 ^ (256 :: Int), 0]
    der r v =
      let body = B.cons 0x02 (lengthed (number r)) <> B.cons 0x02 (lengthed (number v))
       in B.cons 0x30 (lengthed body)
    lengthed b = B.cons (fromIntegral (B.length b)) b
    -- the shortest positive number of DER: no zero byte first, but one
    -- before a byte with its top bit set
    number :: Integer -> ByteString
    number 0 = B.singleton 0
    number i =
      let bytes = B.pack (reverse (digits i))
       in if B.head bytes >= 0x80 then B.cons 0 bytes else bytes
    digits :: Integer -> [Word8]
    digits 0 = []
    digits i = fromInteger (i `mod` 256) : digits (i `div` 256)

genHashType :: Kind -> Gen Word8
genHashType k
  | k == Tap =
      frequency
        [ (6, pure 0),
          (6, elements [1, 2, 3, 0x81, 0x82, 0x83]),
          (1, elements [4, 0x80, 0x41, 0x84, 0xff])
        ]
  | otherwise =
      frequency
        [ (6, pure 1),
          (6, elements [2, 3, 0x81, 0x82, 0x83]),
          (2, elements [0, 4, 0x80, 0x23, 0x22, 0x41, 0x1f, 0x9f, 0xa3, 0xff, 0x43, 0xc3])
        ]

genMut :: Gen SigMut
genMut =
  frequency
    [ (12, pure MutNone),
      (1, pure MutHighS),
      (1, pure MutFlip),
      (1, MutType <$> elements [0, 1, 2, 3, 4, 0x81, 0x83, 0x80]),
      (1, pure MutPad),
      (1, pure MutTrunc)
    ]

-- | A push of data in a form that may not be the shortest.
genPushOf :: ByteString -> Gen Chunk
genPushOf b =
  frequency $
    [ (8, pure (Bytes (minimalPush b))),
      (3, pure (push b))
    ]
      <> [(1, pure (Bytes (B.pack [0x4c, fromIntegral (B.length b)] <> b))) | B.length b < 256]

commonOps :: [Word8]
commonOps =
  [0x61, 0x69, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78]
    <> [0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x82, 0x87, 0x88, 0x8b, 0x8c, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94]
    <> [0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa]
    <> [0x4f, 0x51, 0x52, 0x60, 0x00]

rareOps :: [Word8]
rareOps =
  [0x50, 0x62, 0x65, 0x66, 0x6a, 0x7e, 0x7f, 0x80, 0x81, 0x83, 0x84, 0x85, 0x86, 0x89, 0x8a, 0x8d, 0x8e]
    <> [0x95, 0x96, 0x97, 0x98, 0x99, 0xb0, 0xb3, 0xb9, 0xba, 0xbb, 0xbc, 0xfd, 0xfe, 0xff]

genChunk :: Kind -> Gen Chunk
genChunk k =
  frequency
    [ (22, genNumber >>= genPushOf),
      (8, genBlob >>= genPushOf),
      (4, genPubKey k >>= genPushOf),
      (4, genForeignSig k >>= genPushOf),
      (40, op <$> elements commonOps),
      (8, op <$> elements [0x63, 0x64, 0x67, 0x68, 0x68]),
      (5, op <$> elements [0xac, 0xad, 0xae, 0xaf, 0xba]),
      (2, pure (op 0xab)),
      (3, op <$> elements [0xb1, 0xb2]),
      (2, op <$> elements rareOps),
      (1, op <$> choose (0, 255)),
      -- a push that the script may cut short
      (1, do n <- chooseInt (1, 75); m <- chooseInt (0, n); pure (Bytes (B.cons (fromIntegral n) (B.replicate m 1)))),
      (1, Bytes . B.pack <$> elements [[0x4c], [0x4d, 1], [0x4e, 1, 0, 0], [0x4c, 3, 1]])
    ]

genRandomScript :: Kind -> Gen [Chunk]
genRandomScript k = do
  n <- frequency [(8, chooseInt (0, 10)), (5, chooseInt (10, 30)), (1, chooseInt (30, 80))]
  replicateM n (genChunk k)

genItem :: Kind -> Int -> Gen Item
genItem k chunks =
  frequency
    [ (6, Raw <$> genNumber),
      (3, Raw <$> genBlob),
      (2, Raw <$> genPubKey k),
      (2, Raw <$> genForeignSig k),
      (4, genSig k chunks)
    ]

-- | A signature of the transaction, over a script code that starts at a
-- chunk of the script, or for a tapscript with a position of
-- @OP_CODESEPARATOR@ among the first opcodes.
genSig :: Kind -> Int -> Gen Item
genSig k chunks
  | k == Tap = do
      n <- elements [1, 1, 2, 3]
      ht <- genHashType k
      pos <- frequency [(6, pure 0xffffffff), (3, fromIntegral <$> chooseInt (0, max 0 chunks))]
      Schnorr n ht pos <$> genSchnorrMut
  | otherwise = do
      n <- elements [1, 1, 2, 3]
      ht <- genHashType k
      start <- frequency [(6, pure 0), (3, chooseInt (0, max 0 chunks))]
      one <- frequency [(12, pure False), (1, pure True)]
      Ecdsa n ht start one <$> genMut

-- | 'genMut', and more often a hash type byte of zero after 64 bytes, which
-- no signature may have.
genSchnorrMut :: Gen SigMut
genSchnorrMut = frequency [(12, genMut), (1, pure (MutType 0))]

genTxShape :: Gen (Word32, Word32, Word32, Int, Int, Int)
genTxShape = do
  version <- frequency [(10, pure 2), (3, pure 1), (1, pure 3)]
  locktime <-
    frequency
      [ (10, pure 0),
        (3, elements ([1, 100] <> [150 .. 165])),
        (1, elements [499999999, 500000000, 500000001, 1600000000, 4294967295])
      ]
  sequence' <-
    frequency
      [ (8, pure 0xfffffffe),
        (3, pure 0xffffffff),
        (3, elements [0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 0xffff]),
        (1, elements [0x400000, 0x400001, 0x40ffff, 0x80000000, 0x80000001, 0x80400000, 0x00410000, 0x10000])
      ]
  n <- frequency [(8, pure 1), (2, pure 2), (1, pure 3)]
  i <- chooseInt (0, n - 1)
  m <- frequency [(8, pure 1), (2, pure 2), (1, pure 3)]
  return (version, locktime, sequence', n, i, m)

baseCase :: Kind -> [Chunk] -> [Item] -> Gen Case
baseCase k s its = do
  (version, locktime, sequence', n, i, m) <- genTxShape
  minimal <- frequency [(4, pure True), (1, pure False)]
  annex <- frequency [(12, pure Nothing), (1, Just . B.cons 0x50 <$> genBlob)]
  leafVersion <- frequency [(20, pure 0xc0), (1, elements [0xc2, 0x50, 0x00, 0xfe])]
  control <- frequency [(30, pure 0), (1, elements [1, 2, 3])]
  let hash = B.pack <$> vectorOf 32 (choose (0, 255))
  path <-
    if k == Tap
      then
        frequency
          [ (10, pure []),
            (4, chooseInt (1, 3) >>= (`vectorOf` hash)),
            (1, vectorOf 128 hash),
            (1, vectorOf 129 hash)
          ]
      else pure []
  decor <- frequency [(25, pure 0), (1, elements [1, 2, 3, 4, 5])]
  return
    Case
      { kind = k,
        code = s,
        items = its,
        minimal,
        annex = if k == Tap || k == TapKey then annex else Nothing,
        leafVersion,
        control,
        path,
        decor,
        tag = "",
        version,
        locktime,
        sequence = sequence',
        inputs = n,
        index = i,
        outputs = m
      }

-- | A random script on a random stack.
genRandom :: Kind -> Gen Case
genRandom k = do
  s <- genRandomScript k
  n <- frequency [(4, pure 0), (6, chooseInt (1, 4)), (1, chooseInt (5, 12))]
  its <- replicateM n (genItem k (length s))
  baseCase k s its

-- | A script that checks signatures of the transaction, with
-- @OP_CODESEPARATOR@ before, between and in branches not taken.
genChecksig :: Kind -> Gen Case
genChecksig k = do
  count <- frequency [(6, pure (1 :: Int)), (3, pure 2), (1, pure 3)]
  parts <- forM [1 .. count] $ \j -> do
    n <- elements [1, 1, 2, 3]
    pk <- genPubKeyOf k n
    -- the chunks, where the script code starts after them, counted from
    -- their first, and which of them is the last separator that runs
    sep <-
      frequency
        [ (6, pure ([], Nothing)),
          (3, pure ([op 0xab], Just (1, 0))),
          -- in a branch not taken, and in one taken
          (1, pure ([op 0x00, op 0x63, op 0xab, op 0x68], Nothing)),
          (1, pure ([op 0x51, op 0x63, op 0xab, op 0x68], Just (3, 2))),
          (1, pure ([op 0xab, op 0xab], Just (2, 1)))
        ]
    check <- if j == count then elements [[op 0xac], [op 0xac], [op 0xad, op 0x51]] else pure [op 0xad]
    pkPush <- genPushOf pk
    return (n, sep, [pkPush] <> check)
  noise <- frequency [(6, pure []), (1, replicateM 2 (genChunk k))]
  let s = concat [fst sep <> rest | (_, sep, rest) <- parts] <> noise
      -- for each part, the start of the script code and the position of
      -- the last separator when its signature is checked
      places = drop 1 (scanl place (0, 0, 0xffffffff) parts)
      place :: (Int, Int, Word32) -> (Word8, ([Chunk], Maybe (Int, Int)), [Chunk]) -> (Int, Int, Word32)
      place (at', start, pos) (_, (chunks, moved), rest) =
        let next = at' + length chunks + length rest
         in case moved of
              Nothing -> (next, start, pos)
              Just (begin, separator) -> (next, at' + begin, fromIntegral (at' + separator))
  sigs <- forM (zip parts places) $ \((n, _, _), (_, start, pos)) -> do
    ht <- genHashType k
    right <-
      if k == Tap
        then Schnorr n ht pos <$> genSchnorrMut
        else Ecdsa n ht start False <$> genMut
    frequency [(10, pure right), (2, genSig k (length s)), (1, Raw <$> genForeignSig k), (1, pure (Raw B.empty))]
  -- the first check takes the top of the stack
  baseCase k s (reverse sigs)

-- | @OP_CHECKMULTISIG@: the counts, the order of the signatures, the dummy,
-- and opcodes before it up to the limit.
genMultisig :: Kind -> Gen Case
genMultisig k = do
  n <- frequency [(8, chooseInt (1, 4)), (2, elements [0, 15, 16, 17, 19, 20, 21])]
  m <- frequency [(8, chooseInt (0, min n 3)), (1, pure n), (1, pure (n + 1))]
  keys <- replicateM n (frequency [(8, pub <$> elements [1, 2, 3]), (1, genPubKey k)])
  keyPushes <- mapM genPushOf keys
  mPush <- genPushOf (encodeNum (fromIntegral m))
  nPush <- genPushOf (encodeNum (fromIntegral n))
  nops <- frequency [(8, pure 0), (2, chooseInt (170, 201))]
  verify <- elements [[op 0xae], [op 0xae], [op 0xaf, op 0x51], [op 0xae, op 0x91]]
  sep <- frequency [(8, pure []), (1, pure [op 0xab])]
  let s = replicate nops (op 0x61) <> sep <> [mPush] <> keyPushes <> [nPush] <> verify
  sigCount <- frequency [(8, pure m), (1, pure (max 0 (m - 1))), (1, pure (m + 1))]
  sigs <-
    replicateM sigCount $
      frequency [(10, genSig k (length s)), (1, pure (Raw B.empty)), (1, Raw <$> genForeignSig k)]
  dummy <- frequency [(10, pure [Raw B.empty]), (1, pure [Raw (B.singleton 1)]), (1, pure [])]
  baseCase k s (dummy <> sigs)

-- | A tapscript that checks one signature many times, around its budget,
-- or adds signatures with @OP_CHECKSIGADD@.
genTapBudget :: Gen Case
genTapBudget = do
  variant <- chooseInt (0, 2)
  case variant of
    0 -> do
      -- each check of a signature that is not empty takes 50 from a budget
      -- of the size of the witness and 50: a push that is dropped brings
      -- the size to where the last check takes the budget to zero, or one
      -- under, or leaves one
      n <- chooseInt (9, 15)
      pk <- frequency [(6, pure (xonly 1)), (1, pure (pub 1)), (1, pure (B.singleton 1))]
      spare <- elements [-1, 0, 1]
      exact <- frequency [(4, pure True), (1, pure False)]
      sig <- genSig Tap 0
      let body = concat (replicate n [op 0x76, push pk, op 0xad])
          padded z = [push (B.replicate z 0), op 0x75] <> body <> [op 0x75, op 0x51]
      c <- baseCase Tap (padded 20) [sig]
      let z = 20 + 50 * n - 50 + spare - witnessSize c
      return (if exact && z >= 0 && z <= 75 then c {code = padded z} else c)
    1 -> do
      n <- chooseInt (1, 5)
      t <- chooseInt (0, n)
      let s =
            [op 0x00]
              <> concat [[op 0x7c, push (xonly (fromIntegral j)), op 0xba] | j <- [1 .. n]]
              <> [Bytes (minimalPush (encodeNum (fromIntegral t))), op 0x9c]
      sigs <- forM [n, n - 1 .. 1] $ \j ->
        frequency
          [ (6, Schnorr (fromIntegral j) <$> genHashType Tap <*> pure 0xffffffff <*> genMut),
            (3, pure (Raw B.empty))
          ]
      baseCase Tap s sigs
    _ -> do
      -- OP_SUCCESS somewhere, also behind a push cut short
      s <- genRandomScript Tap
      success <- elements [0x50, 0x62, 0x7e, 0x89, 0x8d, 0x95, 0xbb, 0xfe]
      at' <- chooseInt (0, length s)
      its <- replicateM 1 (genItem Tap (length s))
      baseCase Tap (take at' s <> [op success] <> drop at' s) its

-- | Two or three numbers and an opcode that reads them.
genArithmetic :: Kind -> Gen Case
genArithmetic k = do
  a <- genNumber
  b <- genNumber
  c <- genNumber
  o <- elements ([0x8b .. 0x94] <> [0x9a .. 0xa5] <> [0x79, 0x7a, 0xb1, 0xb2, 0x63, 0x64, 0x69, 0x73])
  again <- frequency [(3, pure []), (1, pure [op 0x8b]), (1, pure [op 0x93]), (1, pure [op 0x76, op o])]
  pushes <- mapM genPushOf [a, b, c]
  inWitness <- elements [True, False]
  let tail' = [op o] <> again
  if inWitness
    then baseCase k tail' (map Raw [a, b, c])
    else baseCase k (pushes <> tail') []

-- | Limits: the stack, an item, the count of opcodes, the size of a script.
genLimits :: Kind -> Gen Case
genLimits k = do
  variant <- chooseInt (0, 4)
  case variant of
    0 -> do
      -- a first stack of a thousand items, less or more, and some moved to
      -- the other stack
      n <- elements [998, 999, 1000, 1001]
      alt <- chooseInt (0, 3)
      s <- elements [[], [op 0x51], [op 0x74], [op 0x75], [op 0x76], [op 0x00, op 0x63, op 0x68]]
      if k == Wsh || k == ShWsh || k == Tap
        then sub ("stack " <> show n) <$> baseCase k (replicate alt (op 0x6b) <> s) (replicate n (Raw (B.singleton 1)))
        else sub ("stack " <> show n) <$> baseCase k (replicate n (op 0x51) <> replicate alt (op 0x6b) <> s) []
    1 -> do
      size <- elements [519, 520, 521]
      inWitness <- elements [True, False]
      let blob = B.replicate size 1
      sub ("item " <> show size)
        <$> if inWitness then baseCase k [op 0x82, op 0x69] [Raw blob] else baseCase k [push blob, op 0x82, op 0x69] []
    2 -> do
      -- OP_16 and what is below it do not count, nor OP_RESERVED where
      -- it does not run
      n <- chooseInt (197, 202)
      extra <-
        elements
          [ [],
            [op 0x51, op 0x50],
            [op 0x00, op 0x63, op 0x61, op 0x68],
            [op 0x60, op 0x75],
            [op 0x60, op 0x60, op 0x6d],
            [op 0x00, op 0x63, op 0x50, op 0x68]
          ]
      sub (unwords ["opcodes", show n, show (length extra), show (sum (map chunkByte extra))])
        <$> baseCase k (replicate n (op 0x61) <> extra <> [op 0x51]) []
    3 -> do
      -- a script of ten thousand bytes, less or more
      size <- elements [9999, 10000, 10001]
      let piece = [push (B.replicate 75 1), op 0x75]
          count = (size - 1) `div` 77
          rest = size - 1 - count * 77
          filler = replicate rest (op 0x00) <> replicate rest (op 0x75)
      sub ("size " <> show size) <$> baseCase k (concat (replicate count piece) <> take rest filler <> [op 0x51]) []
    _ -> do
      -- OP_IF nested, and OP_ELSE repeated
      depth <- chooseInt (1, 120)
      elses <- chooseInt (0, 3)
      arg <- elements [op 0x51, op 0x00, push (B.singleton 2), push (B.pack [1, 0]), push (B.singleton 0x80)]
      let s =
            concat (replicate depth [arg, op 0x63])
              <> replicate elses (op 0x67)
              <> replicate depth (op 0x68)
              <> [op 0x51]
      baseCase k s []

-- | Name what a case is about, for 'named'.
sub :: String -> Case -> Case
sub name c = c {tag = name}

-- | The first byte of a chunk, to tell chunks apart in a name.
chunkByte :: Chunk -> Int
chunkByte (Bytes b) = maybe 0 (fromIntegral . fst) (B.uncons b)
chunkByte (SigPush _ _) = 0

-- | An input script that signs itself: pushes of its own signatures and
-- the opcodes that check them, with @OP_CODESEPARATOR@.
genSelfSig :: Gen Case
genSelfSig = do
  variant <- chooseInt (0, 2)
  canonical <- frequency [(6, pure True), (1, pure False)]
  ht <- genHashType SelfSig
  mut <- genMut
  n <- elements [1, 2]
  case variant of
    0 -> do
      sepBefore <- elements [[], [], [op 0xab]]
      sepBetween <- elements [[], [], [op 0xab]]
      -- the script code starts after the last OP_CODESEPARATOR, which is
      -- before the push of the signature or after it
      let chunks start = sepBefore <> [SigPush canonical (Ecdsa n ht start False mut)] <> sepBetween <> tail'
          tail' = [push (pub n), op 0xac]
          right
            | not (null sepBetween) = length sepBefore + 1 + length sepBetween
            | otherwise = length sepBefore
      start <- frequency [(6, pure right), (1, pure 0)]
      baseCase SelfSig (chunks start) []
    1 -> do
      -- one of two, both signatures taken out of what is signed
      let sig start k' = SigPush canonical (Ecdsa k' ht start False mut)
          s = [op 0x00, sig 0 1, op 0x51, push (pub 1), push (pub 2), op 0x52, op 0xae]
      baseCase SelfSig s []
    _ -> do
      s <- genRandomScript SelfSig
      at' <- chooseInt (0, length s)
      let sig = SigPush canonical (Ecdsa n ht 0 False mut)
      baseCase SelfSig (take at' s <> [sig, push (pub n), op 0xac] <> drop at' s) []

-- | P2WPKH: a signature and the key, or not quite.
genWpkh :: Kind -> Gen Case
genWpkh k = do
  n <- elements [1, 2]
  pk <- frequency [(8, pure (pub n)), (1, pure (pubU n)), (1, pure (pubH n))]
  sig <-
    frequency
      [ (8, Ecdsa n <$> genHashType k <*> pure 0 <*> pure False <*> genMut),
        (1, Ecdsa 3 <$> genHashType k <*> pure 0 <*> pure False <*> genMut),
        (1, pure (Raw B.empty)),
        (1, Raw <$> genForeignSig k)
      ]
  its <-
    frequency
      [ (12, pure [sig, Raw pk]),
        (1, pure [sig]),
        (1, pure [Raw pk, sig]),
        (1, pure [sig, Raw pk, Raw B.empty]),
        (1, pure [sig, Raw (pub 3)]),
        (1, pure [])
      ]
  baseCase k [Bytes pk] its

-- | The key path of Taproot: one signature of the output key, or not quite.
genTapKey :: Gen Case
genTapKey = do
  sig <-
    frequency
      [ (10, Schnorr 0 <$> genHashType Tap <*> pure 0 <*> genMut),
        (1, Schnorr 1 <$> genHashType Tap <*> pure 0 <*> genMut),
        (1, Raw . B.pack <$> vectorOf 64 (choose (0, 255))),
        (1, pure (Raw B.empty))
      ]
  its <-
    frequency
      [ (12, pure [sig]),
        (1, pure []),
        (1, (\b -> [sig, Raw b]) <$> genBlob),
        (1, pure [sig, Raw B.empty, Raw (B.replicate 33 2)])
      ]
  baseCase TapKey [] its

-- | A witness program of any version and size, and any witness.
genProgram :: Kind -> Gen Case
genProgram k = do
  v <- frequency [(2, pure 0), (3, pure 0x51), (3, choose (0x52, 0x60))]
  size <- frequency [(3, elements [2, 20, 32, 40]), (1, chooseInt (2, 40))]
  body <-
    frequency
      [ (6, B.pack <$> vectorOf size (choose (0, 255))),
        (1, pure (B.pack [0x4e, 0x73])),
        (1, pure (xonly 1))
      ]
  count <- frequency [(3, pure 0), (3, chooseInt (1, 3))]
  its <- vectorOf count (Raw <$> genBlob)
  baseCase k [Bytes (B.cons v (pushData body))] its

-- | A signature of the hash of one: what @SIGHASH_SINGLE@ signs outside a
-- witness for an input that has no output at its index. It is valid for
-- any transaction of that shape.
genSingleBug :: Kind -> Gen Case
genSingleBug k = do
  n <- elements [1, 2]
  ht <- frequency [(6, elements [0x03, 0x83, 0x23, 0x43, 0xc3, 0xe3]), (1, elements [0x01, 0x02, 0x13])]
  mut <- frequency [(8, pure MutNone), (1, genMut)]
  c <- baseCase k [push (pub n), op 0xac] [Ecdsa n ht 0 True mut]
  shape <-
    frequency
      [ (6, pure (3, 2, 1)),
        (3, pure (2, 1, 1)),
        (1, pure (2, 1, 2)),
        (1, pure (2, 0, 1)),
        (1, pure (3, 2, 3))
      ]
  return (reshape shape c)
  where
    reshape :: (Int, Int, Int) -> Case -> Case
    reshape (a, b, m) c = c {inputs = a, index = b, outputs = m}

genCase :: Kind -> Gen Case
genCase k
  | k == Wpkh || k == ShWpkh = named "wpkh" (genWpkh k)
  | k == TapKey = named "key" genTapKey
  | k == Program || k == ShProgram = named "program" (genProgram k)
  | otherwise = do
      c <-
        frequency $
          [ (10, named "random" (genRandom k)),
            (5, named "checksig" (genChecksig k)),
            (3, named "arithmetic" (genArithmetic k)),
            (2, named "limits" (genLimits k)),
            (1, named "single" (genSingleBug k))
          ]
            <> [(4, named "multisig" (genMultisig k)) | k /= Tap]
            <> [(4, named "budget" genTapBudget) | k == Tap]
            <> [(8, named "self" genSelfSig) | k == SelfSig]
      complete c

-- | Name a case after what made it, what was done to its signatures, and
-- what was done to its input script, its witness and its control block.
named :: String -> Gen Case -> Gen Case
named name gen = do
  c <- gen
  let items = c.items <> [i | SigPush _ i <- c.code]
      muts = concatMap mutOf items
      mutOf (Raw _) = ""
      mutOf (Ecdsa _ _ _ one m) = (if one then "1" else "") <> mutName m
      mutOf (Schnorr _ _ _ m) = mutName m
      mutName m = case m of
        MutNone -> ""
        MutHighS -> "H"
        MutFlip -> "F"
        MutType t -> "T" <> show t
        MutPad -> "P"
        MutTrunc -> "X"
  return c {tag = unwords [name, c.tag, muts, show c.decor, show c.control]}

-- | Make a script that runs to its end leave one true item, so that the
-- rules after the script are reached as well: the opcodes that drop what
-- it left and @OP_1@ are added, for most cases. The stack that it leaves
-- is that of the interpreter of the library, with a made-up coin: a wrong
-- stack would only add the wrong number of drops.
complete :: Case -> Gen Case
complete c = do
  how <- frequency [(3, pure (0 :: Int)), (6, pure 1)]
  let (tx, spent) = realise c dummyOwn dummyOthers
      i = min (max 1 c.inputs - 1) (max 0 c.index)
      ctx = fromMaybe (error "context") (txContext tx spent)
      plain = scriptBytes (const B.empty) c.code
      first = map (signature c ctx i plain) c.items
      sigVersion = case c.kind of
        Wsh -> SigWitnessV0
        ShWsh -> SigWitnessV0
        Tap -> SigTapscript
        _ -> SigBase
      checker = case txChecker ctx i of
        Just ch -> ch
        Nothing -> error ("AuditScriptSpec: the context has no input " <> show i)
      run = evalScript consensusFlags checker sigVersion emptyExecData first plain
  return $ case (how, run, c.kind) of
    (1, Right (stack, _), k) | k /= SelfSig -> c {code = c.code <> replicate (length stack) (op 0x75) <> [op 0x51]}
    _ -> c

dummyOwn :: OutPoint
dummyOwn = OutPoint (TxHash (doubleSHA256 ("own" :: ByteString))) 0

dummyOthers :: [OutPoint]
dummyOthers = [OutPoint (TxHash (doubleSHA256 ("other" :: ByteString))) k | k <- [0, 1]]

{- The verdicts of the library -}

-- | The coins of a case: its own, and those of its other inputs. An
-- output that cannot be spent is no coin, as in the node.
viewOf :: BlockHeight -> Case -> OutPoint -> [OutPoint] -> UtxoView
viewOf height c own others o
  | o == own = if isUnspendable (lockOf c) then Nothing else Just (Utxo (TxOut amount (lockOf c)) height False)
  | o `elem` others = Just (Utxo (TxOut extraAmount anyoneScript) height False)
  | otherwise = Nothing

-- | The block that holds the transaction of a case alone.
blockOf :: Chain -> Tx -> Block
blockOf chain tx = rooted (Block block.header (coinbase : rest))
  where
    block = onTip chain [coinbaseFor chain (blockSubsidy btcRegTest (chain.tip + 1) + fee), tx]
    (cb, rest) = case block.txs of
      (a : b) -> (a, b)
      [] -> error "no coinbase"
    root = blockWitnessMerkleRoot block
    commitment = doubleSHA256 (runPutS (serialize root) <> B.replicate 32 0)
    commit = B.pack [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed] <> runPutS (serialize commitment)
    coinbase = case cb of
      Tx v ins outs _ l -> Tx v ins (outs <> [TxOut 0 commit]) [[B.replicate 32 0]] l

libraryVerdicts :: ChainContext -> BlockHeight -> Chain -> Case -> OutPoint -> [OutPoint] -> (Maybe Text, Maybe Text)
libraryVerdicts ctx coinHeight chain c own others = (inPool, inBlock)
  where
    (tx, _) = realise c own others
    view = viewOf coinHeight c own others
    inPool = case acceptTransaction defaultPolicy ctx view tx of
      Right _ -> Nothing
      Left InputsMissingOrSpent -> Just "missing-inputs"
      Left e -> Just (rejectReason e)
    inBlock = either (Just . rejectReason) (const Nothing) (validateBlock btcRegTest ctx view (blockOf chain tx))

{- Against the node -}

-- | Candidates from a seed, and the first few of each kind, each name and
-- each pair of verdicts that the library gives.
select :: Chain -> Int -> Int -> Int -> [Case]
select chain candidates seed perBucket = reverse picked
  where
    ctx = nextBlock chain
    kinds = [minBound .. maxBound] :: [Kind]
    cases =
      [ unGen (genCase k) (mkQCGen (seed * 1000003 + j)) 30
      | j <- [0 .. candidates - 1],
        let k = kinds !! (j `mod` length kinds)
      ]
    (_, picked) = foldl' pick (Map.empty, []) cases
    pick (seen, acc) c =
      let verdict = libraryVerdicts ctx chain.tip chain c dummyOwn dummyOthers
          bucket = (c.kind, c.tag, verdict)
          count = Map.findWithDefault 0 bucket seen :: Int
       in if count >= perBucket then (seen, acc) else (Map.insert bucket (count + 1) seen, c : acc)

-- | Transactions that pay the output of each case and two more for its
-- other inputs, each within the limits of a block, mined one block each.
fundCases :: Node -> Chain -> [Case] -> IO [(Case, OutPoint, [OutPoint])]
fundCases node chain cases = concat <$> mapM fundGroup (zip [1 ..] (groups cases))
  where
    outputsOf c = [TxOut amount (lockOf c), TxOut extraAmount anyoneScript, TxOut extraAmount anyoneScript]
    -- a group pays less than a coinbase, weighs a tenth of a block and has
    -- few signature operations in its output scripts
    groups [] = []
    groups cs = let (g, rest) = takeGroup 0 0 [] cs in g : groups rest
    takeGroup :: Int -> Int -> [Case] -> [Case] -> ([Case], [Case])
    takeGroup _ _ acc [] = (reverse acc, [])
    takeGroup size sigops acc (c : cs)
      | not (null acc) && (length acc >= 2000 || size' > 300000 || sigops' > 4000) = (reverse acc, c : cs)
      | otherwise = takeGroup size' sigops' (c : acc) cs
      where
        size' = size + B.length (lockOf c) + 100
        sigops' = sigops + legacySigOpCount (Tx 2 [] (outputsOf c) [] 0)
    fundGroup :: (Word32, [Case]) -> IO [(Case, OutPoint, [OutPoint])]
    fundGroup (j, group) = do
      let outs = concatMap outputsOf group
          paid = sum (map (.value) outs)
          change = TxOut (subsidy - paid - 100000) anyoneScript
          tx = Tx 2 [TxIn (coinbaseOut chain j) anyoneSig 0xffffffff] (outs <> [change]) [] 0
          txid = txHash tx
      info <- rpc node "getdescriptorinfo" [String ("raw(" <> encodeHex anyoneScript <> ")")]
      descriptor <- textAt "descriptor" info
      _ <-
        rpc
          node
          "generateblock"
          [String descriptor, Array (pure (String (encodeHex (runPutS (serialize tx)))))]
      return
        [ (c, OutPoint txid (3 * k), [OutPoint txid (3 * k + 1), OutPoint txid (3 * k + 2)])
        | (k, c) <- zip [0 ..] group
        ]

-- | The chain after the cases are funded, and each case with its coin,
-- those of its other inputs, and the height of the block that holds them:
-- a relative lock counts from it.
data Funded = Funded
  { chain :: !Chain,
    cases :: ![(Case, OutPoint, [OutPoint], BlockHeight)]
  }

fundAll :: Int -> Int -> Int -> Node -> IO Funded
fundAll candidates seed perBucket node = do
  _ <- mine node
  -- more coinbases that can be spent, one for each funding transaction
  chain0 <- mineMore node 40
  let chosen = select chain0 candidates seed perBucket
  funded <- fundCases node chain0 chosen
  chain1 <- readChain node
  -- the height of each funding block, by its transaction: one group a block
  let heights = Map.fromList (zip (dedup [o.hash | (_, o, _) <- funded]) [chain0.tip + 1 ..])
      cases = [(c, o, os, Map.findWithDefault chain1.tip o.hash heights) | (c, o, os) <- funded]
  -- five blocks more, so that short relative locks have passed
  chain2 <- mineMore node 5
  return Funded {chain = chain2, cases}
  where
    dedup (x : y : rest)
      | x == y = dedup (y : rest)
      | otherwise = x : dedup (y : rest)
    dedup xs = xs

-- | The cases where the node and the library differ, each with what both
-- said.
differences :: Funded -> IO [String]
differences f = concat <$> mapM one f.cases
  where
    ctx = nextBlock f.chain
    one (c, own, others, height) = do
      let (tx, _) = realise c own others
          view = viewOf height c own others
          inPool = case acceptTransaction defaultPolicy ctx view tx of
            Right _ -> Nothing
            Left InputsMissingOrSpent -> Just "missing-inputs"
            Left e -> Just (rejectReason e)
          block = blockOf f.chain tx
          inBlock = either (Just . rejectReason) (const Nothing) (validateBlock btcRegTest ctx view block)
      nodePool <- nodeTx f.chain tx
      nodeBlk <- nodeBlock f.chain block
      return
        [ unlines
            [ "mempool: node " <> show nodePool <> ", library " <> show inPool,
              "block: node " <> show nodeBlk <> ", library " <> show inBlock,
              show c,
              "tx " <> T.unpack (encodeHex (runPutS (serialize tx))),
              "spends " <> T.unpack (encodeHex (lockOf c))
            ]
        | nodePool /= inPool || nodeBlk /= inBlock
        ]

spec :: Spec
spec = do
  setting <- runIO (lookupEnv "HASKOIN_AUDIT_FUZZ")
  logFile <- runIO (lookupEnv "HASKOIN_AUDIT_LOG")
  let (candidates, seed, perBucket) = case fmap (map read . words . map commaToSpace) setting of
        Just [a, b] -> (a, b, 12)
        Just [a, b, c] -> (a, b, c)
        _ -> (2000, 1, 1)
      commaToSpace ch = if ch == ',' then ' ' else ch
  describe "Bitcoin Core scripts, random, against Bitcoin Core" $
    aroundNodeWith ["-par=4"] (fundAll candidates seed perBucket) $
      it ("gives the verdicts of the node, of " <> show candidates <> " candidates from seed " <> show seed) $ \f -> do
        found <- differences f
        -- for the audit: every verdict that was compared, and the cases
        -- that differ, in a file
        case logFile of
          Nothing -> return ()
          Just path -> do
            let ctx = nextBlock f.chain
                verdicts =
                  Map.toList . Map.fromListWith (+) $
                    [ ((c.kind, libraryVerdicts ctx h f.chain c own others), 1 :: Int)
                    | (c, own, others, h) <- f.cases
                    ]
            appendFile path . unlines $
              ["seed " <> show seed <> ": " <> show (length f.cases) <> " cases, " <> show (length found) <> " differ"]
                <> [show n <> " " <> show v | (v, n) <- verdicts]
                <> found
        when (length f.cases < 50) $ expectationFailure "too few cases"
        unless (null found) $
          expectationFailure
            (show (length found) <> " of " <> show (length f.cases) <> " cases differ:\n" <> unlines (take 20 found))
