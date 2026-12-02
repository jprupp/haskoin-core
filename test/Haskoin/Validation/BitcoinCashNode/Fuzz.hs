{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The differential fuzzer of the validation of Bitcoin Cash Node 29.2.0:
-- cases generated from a seed, each answered by the library and by a
-- regtest node of Bitcoin Cash Node in Podman ("BitcoinCashNode"), and the
-- two answers compared, the verdict and the reject reason. It is built as
-- "Haskoin.Validation.BitcoinCore.Fuzz" is (read its header first), with the
-- rules of Bitcoin Cash in place of those of Bitcoin:
--
-- * no witness; signatures with @SIGHASH_FORKID@, in ECDSA or Schnorr, and
--   both modes of @OP_CHECKMULTISIG@ (the Schnorr mode takes a field of
--   bits in place of the dummy);
-- * CashTokens: coins funded with fungible and non-fungible tokens of a
--   category made for the case, and outputs that move, mint, burn or
--   invent tokens, with amounts at their bounds;
-- * the opcodes of Bitcoin Cash: @OP_CHECKDATASIG@, the opcodes of bytes
--   (@OP_CAT@, @OP_SPLIT@, @OP_NUM2BIN@ and the others), numbers of up to
--   10,000 bytes, the opcodes that read the transaction with indices out of
--   range, loops and functions (May 2026) near the limits of the budget of
--   each input;
-- * blocks in the canonical order of transactions, with spends inside the
--   block in either order.
module Haskoin.Validation.BitcoinCashNode.Fuzz
  ( -- * Running
    Kind (..),
    Harness,
    startHarness,
    cashTarget,
  )
where

import BitcoinCashNode
import Control.Lens ((^?))
import Control.Monad (forM, forM_, unless)
import Crypto.Hash (RIPEMD160 (..), SHA1 (..), hashWith)
import Crypto.Secp256k1 (SecKey, derivePubKey, exportPubKey, exportSig, msg, secKey, signMsg)
import Data.Aeson (Value (..), object, (.=))
import Data.Aeson.Lens (key, values, _Integer, _String)
import Data.Bits (shiftL, xor, (.&.), (.|.))
import Data.ByteArray qualified as BA
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.ByteString.Short (fromShort)
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.IORef (IORef, newIORef, readIORef, writeIORef)
import Data.List (sort, sortOn)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe, isJust)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64, Word8)
import Haskoin.Address (addrToText, p2shAddr)
import Haskoin.Block.Common (Block (..), BlockHash (..), BlockHeader (..), headerHash, hexToBlockHash)
import Haskoin.Block.Headers (mineBlock)
import Haskoin.Crypto (addressHash, doubleSHA256)
import Haskoin.Crypto.Hash (Hash256, sha256)
import Haskoin.Crypto.Signature (verifyCashSchnorr)
import Haskoin.Network.Constants (bchRegTest)
import Haskoin.Script.CashToken (NFToken (..), TokenCapability (..), TokenData (..), encodeTokenPrefix, splitTokenData)
import Haskoin.Transaction.Common
  ( OutPoint (..),
    Tx (..),
    TxHash (..),
    TxIn (..),
    TxOut (..),
    hexToTxHash,
    nullOutPoint,
    txHash,
  )
import Haskoin.Util (encodeHex)
import Haskoin.Util.Helpers (bsToInteger, integerToBS)
import Haskoin.Validation.BitcoinCashNode.Block
  ( blockMerkleRoot,
    blockRejectReason,
    blockSize,
    maxBlockSigChecks,
    blockSubsidy,
    coinbaseHeightPrefix,
    validateBlock,
  )
import Haskoin.Validation.BitcoinCashNode.Interpreter (TxContext, blockFlags, signatureHash, txContext)
import Haskoin.Validation.BitcoinCashNode.Policy (acceptToMemoryPool, defaultPolicy, dustRelayTxFee, dustThreshold)
import Haskoin.Validation.BitcoinCashNode.Transaction
  ( RejectCode (..),
    TxError (..),
    rejectCode,
    rejectReason,
    txIdKey,
  )
import Haskoin.Validation.Common (ChainContext (..), Utxo (..))
import Haskoin.Validation.Fuzz
import System.Environment (lookupEnv)
import Test.QuickCheck (Gen, choose, elements, frequency, vectorOf)
import Text.Read (readMaybe)

{- The kinds of case -}

-- | What a case is, and how it reaches the two sides.
data Kind
  = -- | a transaction for the mempool
    Relay
  | -- | a transaction alone in a block
    InBlock
  | -- | a block of several transactions
    WholeBlock
  | -- | a transaction of CashTokens at the edges of their rules
    -- ('genTokenTx'), alone in a block
    Tokens
  | -- | the same, through the mempool
    TokensMempool
  | -- | a block at a limit of the node: its size (32,000,000 bytes on
    -- regtest), the signature checks of a block (226,950 for that size) and
    -- of a transaction (3,000)
    Limits
  deriving (Eq, Show)

{- Keys -}

-- | A key of the tests, by its number (1 to 8): its public key is always
-- compressed, but for the cases that ask for an uncompressed one.
data KeyRef = KeyRef !Word8 !Bool
  deriving (Eq, Show)

-- | How a signature is made.
data Mode = Ecdsa | Schnorr
  deriving (Eq, Show)

secretBytes :: Word8 -> ByteString
secretBytes n = B.replicate 31 0 <> B.singleton (max 1 n)

secretOf :: Word8 -> SecKey
secretOf n = fromMaybe (error "bad key") (secKey (secretBytes n))

pubBytes :: KeyRef -> ByteString
pubBytes (KeyRef n c) = exportPubKey c (derivePubKey (secretOf n))

hash160 :: ByteString -> ByteString
hash160 = runPutS . serialize . addressHash

sha256Bytes :: ByteString -> ByteString
sha256Bytes b = fromShort (sha256 b).get

ecdsaOf :: Word8 -> Hash256 -> ByteString
ecdsaOf n h = exportSig (signMsg (secretOf n) (fromMaybe (error "msg") (msg (fromShort h.get))))

-- | A Schnorr signature of Bitcoin Cash (@secp256k1_schnorr_sign@ of the
-- node: a nonce from the key and the digest, R = kG with k negated when
-- y(R) is not a square, e = SHA-256(r || P || m), s = k + ex), as the
-- scenarios of "Haskoin.Validation.BitcoinCashNode.ScenarioSpec" make it.
schnorrOf :: Word8 -> Hash256 -> ByteString
schnorrOf n h
  | verifyCashSchnorr (derivePubKey (secretOf n)) sig h = sig
  | otherwise = error "schnorr"
  where
    order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141 :: Integer
    fieldP = 2 ^ (256 :: Int) - 2 ^ (32 :: Int) - 977 :: Integer
    x = bsToInteger (secretBytes n)
    m = fromShort h.get
    k0 = bsToInteger (sha256Bytes (secretBytes n <> m)) `mod` order
    point = exportPubKey False (derivePubKey (fromMaybe (error "nonce") (secKey (word256 k0))))
    rx = bsToInteger (B.take 32 (B.drop 1 point))
    ry = bsToInteger (B.drop 33 point)
    k = if powMod ry ((fieldP - 1) `div` 2) fieldP == 1 then k0 else order - k0
    e = bsToInteger (sha256Bytes (word256 rx <> pubBytes (KeyRef n True) <> m)) `mod` order
    sig = word256 rx <> word256 ((k + e * x) `mod` order)
    word256 v = let b = integerToBS (fromInteger v) in B.replicate (32 - B.length b) 0 <> b
    powMod :: Integer -> Integer -> Integer -> Integer
    powMod _ 0 _ = 1
    powMod b p md
      | even p = let half = powMod b (p `div` 2) md in half * half `mod` md
      | otherwise = b * powMod b (p - 1) md `mod` md

signWith :: Mode -> Word8 -> Hash256 -> ByteString
signWith Ecdsa = ecdsaOf
signWith Schnorr = schnorrOf

{- The cases -}

-- | Something to push on a stack, resolved when the transaction is built.
data Item
  = IData !ByteString
  | INum !Integer
  | INonMinimal !Integer
  | IHeight !Int
  | ITime !Int
  | ILockTime !Int
  | ISequence !Int
  | IPub !KeyRef
  | -- | a signature of the transaction by a key, with a hash type and a
    -- mode, checked by the signature opcode of this number in the script
    ISig !KeyRef !Word8 !Mode !Int
  | -- | a signature of @OP_CHECKDATASIG@ of a message
    IDataSig !Word8 !Mode !ByteString
  deriving (Eq, Show)

data Tok = TOp !Word8 | TPush !Item | TBytes !ByteString
  deriving (Eq, Show)

-- | A script and the stack that should satisfy it (bottom first).
data Prog = Prog {toks :: ![Tok], stack :: ![Item]}
  deriving (Eq, Show)

-- | Where a script of 'LScript' is: the locking script itself, or the
-- redeem script of pay to script hash of 20 or of 32 bytes.
data Wrap = WBare | WP2sh20 | WP2sh32
  deriving (Eq, Show)

data Lock
  = LPk !KeyRef !Word8 !Mode
  | LPkh !KeyRef !Word8 !Mode
  | LScript !Wrap !Prog
  | LRaw !ByteString ![ByteString]
  deriving (Eq, Show)

-- | The tokens of a funded coin, all of the category of the case.
data FundTok = FundTok {amount :: !Word64, nft :: !(Maybe (TokenCapability, ByteString))}
  deriving (Eq, Show)

data Fund = Fund {value :: !Word64, lock :: !Lock, token :: !(Maybe FundTok)}
  deriving (Eq, Show)

data Source = SFund !Int | SCoinbase !Int | SMissing | SNull | SDup !Int | SPrev !Int !Int
  deriving (Eq, Show)

data SeqSpec = SeqAbs !Word32 | SeqAge !Int | SeqTime !Int
  deriving (Eq, Show)

-- | A change to the pushes of an input script after signing; the indices
-- wrap around.
data UMut
  = UFlip !Int !Int
  | UHashType !Int !Word8
  | USwap !Int
  | UDrop !Int
  | UInsert !Int !ByteString
  | UTruncate !Int
  | UNonMinimal !Int !PushStyle
  | UAppendOp !Word8
  deriving (Eq, Show)

data InSpec = InSpec {source :: !Source, sequence :: !SeqSpec, muts :: ![UMut]}
  deriving (Eq, Show)

data OutVal = VExact !Word64 | VShare | VDust !Int
  deriving (Eq, Show)

-- | The category of the tokens of an output: that of the coins of the
-- case, a new one (the id of the transaction whose output 0 the first
-- input that spends one spends), one of nothing, or the id of the
-- transaction of the coin of an input (a genesis when some input spends
-- output 0 of that transaction, and no category otherwise).
data CatSpec = CatOwn | CatGenesis | CatOther | CatInput !Int
  deriving (Eq, Show)

-- | The fungible amount of a token output: what the inputs hold, plus
-- this, or an amount.
data AmtSpec = AmtAll !Integer | AmtExact !Word64
  deriving (Eq, Show)

data OutTok = OutTok {category :: !CatSpec, amount :: !AmtSpec, nft :: !(Maybe (TokenCapability, ByteString))}
  deriving (Eq, Show)

-- | An output, with tokens or with a prefix of tokens that is not one.
data OutSpec = OutSpec
  { value :: !OutVal,
    script :: !ByteString,
    token :: !(Maybe OutTok),
    badPrefix :: !(Maybe ByteString)
  }
  deriving (Eq, Show)

data LockSpec = LtAbs !Word32 | LtHeight !Int | LtTime !Int
  deriving (Eq, Show)

data FeeSpec = FeeAbs !Integer | FeeAtRate !Int !Integer
  deriving (Eq, Show)

data TxMut
  = MVersion !Word32
  | MLockTime !Word32
  | MSequence !Int !Word32
  | MAddOutput !Word64 !ByteString
  | MDropOutput !Int
  deriving (Eq, Show)

data TxSpec = TxSpec
  { version :: !Word32,
    funds :: ![Fund],
    inputs :: ![InSpec],
    outputs :: ![OutSpec],
    locktime :: !LockSpec,
    fee :: !FeeSpec,
    post :: ![TxMut]
  }
  deriving (Eq, Show)

-- | The coinbase of a block of 'WholeBlock': how the height is written (0
-- right, 1 the height less one, 2 none, 3 a push larger than needed), the
-- claim against the subsidy and the fees, the bytes after the height, and
-- more outputs.
data CbSpec = CbSpec {heightForm :: !Int, claimDelta :: !Integer, padding :: !Int, extra :: ![OutSpec]}
  deriving (Eq, Show)

data BlkMut
  = BBadRoot
  | BDupLast
  | BDupTx !Int
  | -- | the transactions after the coinbase in the order of the case, not
    -- the canonical one
    BUnsorted
  | BSwap !Int !Int
  | BNoCoinbase
  | BSecondCoinbase
  | -- | the size of the block made 32,000,000 plus this, by the outputs of
    -- the transactions of 'sizePadSpec'
    BSize !Int
  | -- | a block of the transactions of 'sigCheckSpecs', of 226,950 plus
    -- this signature checks in all
    BSigChecks !Int
  | -- | a transaction of 'sigCheckSpecs' of 3,000 plus this signature checks
    BTxSigChecks !Int
  deriving (Eq, Show)

data BlockSpec = BlockSpec {txs :: ![TxSpec], coinbase :: !CbSpec, muts :: ![BlkMut]}
  deriving (Eq, Show)

data Case = CTx !TxSpec | CBlock !BlockSpec
  deriving (Eq, Show)

{- The chain of the node -}

data State = State
  { tip :: !Word32,
    tipHash :: !BlockHash,
    tipTime :: !Word32,
    times :: !(Map.Map Word32 Word32),
    coinbases :: !(Map.Map Word32 (OutPoint, Word64)),
    spent :: !(Set.Set Word32),
    change :: !(Maybe (OutPoint, Word64))
  }

data Harness = Harness {node :: !Node, state :: !(IORef State)}

-- | P2SH of @OP_TRUE@: every coin of the harness is locked by it.
anyoneScript :: ByteString
anyoneScript = B.concat [B.pack [0xa9, 0x14], hash160 (B.singleton 0x51), B.singleton 0x87]

anyoneSig :: ByteString
anyoneSig = B.pack [0x01, 0x51]

startTime :: Word32
startTime = 1700000000

walletAge :: Word32
walletAge = 200

-- | The height of the chain the harness starts from, by default. The
-- regtest of Bitcoin Cash Node enforces some old rules only from a height
-- (@CSVHeight@ 576, @BIP66Height@ 1251, @BIP65Height@ 1351 of its
-- @chainparams.cpp@), and BIP 34 never; the library follows those heights
-- ('lateRules' of 'bchRegTest'). @HASKOIN_FUZZ_START@ sets another start,
-- to fuzz the chain below a height (it must be 250 or more, for the coins
-- of the harness): the cases of a run are at heights from the start up,
-- one more for each batch.
defaultStartHeight :: Int
defaultStartHeight = 1400

-- | Mine the blocks to the start height to 'anyoneScript' on a fixed clock,
-- and read them.
startHarness :: Node -> IO Harness
startHarness node = do
  start <- maybe defaultStartHeight (max 250) . (>>= readMaybe) <$> lookupEnv "HASKOIN_FUZZ_START"
  _ <- rpc node "setmocktime" [Number (fromIntegral startTime)]
  addr <- maybe (fail "no address") return (addrToText bchRegTest (p2shAddr (addressHash (B.singleton 0x51))))
  _ <- rpc node "generatetoaddress" [Number (fromIntegral start), String addr]
  hashes <- rpcBatch node [("getblockhash", [Number (fromIntegral h)]) | h <- [0 .. start]]
  blocks <- rpcBatch node [("getblock", [h]) | Right h <- hashes]
  rows <- forM (zip [0 ..] blocks) $ \(h, b) -> case b of
    Right v -> do
      let text k = maybe (fail ("no " <> show k)) return (v ^? key k . _String)
          int k = maybe (fail ("no " <> show k)) (return . fromInteger) (v ^? key k . _Integer)
      hashText <- text "hash"
      time <- int "time"
      cb <- maybe (fail "no coinbase") return (v ^? key "tx" . values . _String)
      txid <- maybe (fail "bad txid") return (hexToTxHash cb)
      return (h :: Word32, hashText, time, txid)
    Left e -> fail ("getblock: " <> show e)
  let (tipH, tipText, tipT, _) = last rows
  tipHash <- maybe (fail "bad hash") return (hexToBlockHash tipText)
  let st =
        State
          { tip = tipH,
            tipHash,
            tipTime = tipT,
            times = Map.fromList [(h, t) | (h, _, t, _) <- rows],
            coinbases = Map.fromList [(h, (OutPoint c 0, blockSubsidy bchRegTest h)) | (h, _, _, c) <- rows, h > 0],
            spent = Set.empty,
            change = Nothing
          }
  header <- rpc node "getblockheader" [String tipText]
  mtp <- maybe (fail "no mediantime") (return . fromInteger) (header ^? key "mediantime" . _Integer)
  unless (mtp == medianTime st tipH) $ fail "the median time past of the harness is not that of the node"
  ref <- newIORef st
  return Harness {node, state = ref}

medianTime :: State -> Word32 -> Word32
medianTime st h =
  let ts = sort [t | k <- [h - min h 10 .. h], Just t <- [Map.lookup k st.times]]
   in case drop (length ts `div` 2) ts of
        t : _ -> t
        [] -> 0

nextContext :: State -> ChainContext
nextContext st =
  ChainContext
    { height = st.tip + 1,
      medianTimePast = medianTime st st.tip,
      medianTimeAt = \h -> if h <= st.tip then Just (medianTime st h) else Nothing
    }

{- Scripts of the locks -}

data ItemEnv = ItemEnv
  { nextHeight :: !Word32,
    mtp :: !Word32,
    envLockTime :: !Word32,
    envSequence :: !Word32
  }

-- | The signature opcodes of Bitcoin Cash that sign the transaction: each
-- has a number, in the order of the script, by which an 'ISig' names it.
isSigOp :: Word8 -> Bool
isSigOp o = o `elem` [0xac, 0xad, 0xae, 0xaf]

resolveItem :: ItemEnv -> (KeyRef -> Word8 -> Mode -> Int -> ByteString) -> Item -> ByteString
resolveItem env signer = \case
  IData b -> b
  INum n -> scriptNum n
  INonMinimal n -> nonMinimal n
  IHeight d -> scriptNum (toInteger env.nextHeight + toInteger d)
  ITime d -> scriptNum (toInteger env.mtp + toInteger d)
  ILockTime d -> scriptNum (toInteger env.envLockTime + toInteger d)
  ISequence d -> scriptNum (toInteger env.envSequence + toInteger d)
  IPub k -> pubBytes k
  ISig k ht mode j -> signer k ht mode j
  IDataSig n mode m -> signWith mode n (sha256 m)

nonMinimal :: Integer -> ByteString
nonMinimal 0 = B.singleton 0x80
nonMinimal n
  | n > 0 = scriptNum n <> B.singleton 0x00
  | otherwise = case B.unsnoc (scriptNum (negate n)) of
      Just (rest, top) | top .&. 0x80 == 0 -> B.snoc (B.snoc rest top) 0x80
      _ -> scriptNum (negate n) <> B.singleton 0x80

-- | The bytes of a script, and for each signature opcode the script code
-- its signatures cover: after the last code separator before it. A script
-- that would begin with the byte of a token prefix (0xef) begins with
-- @OP_NOP@ first: an output that starts with that byte and no prefix is
-- refused (@bad-txns-vout-tokenprefix@), so no coin could hold it.
encodeToks :: ItemEnv -> [Tok] -> (ByteString, [ByteString])
encodeToks env toks0 = (script, map codeFor sigOps)
  where
    toks = if B.take 1 (B.concat (map piece toks0)) == B.singleton 0xef then TOp 0x61 : toks0 else toks0
    dummySigner _ _ _ _ = B.replicate 72 0x30
    pieces = map piece toks
    piece = \case
      TOp o -> B.singleton o
      TPush i -> pushMinimal (resolveItem env dummySigner i)
      TBytes b -> b
    script = B.concat pieces
    offsets = scanl (+) 0 (map B.length pieces)
    indexed = zip3 [0 :: Int ..] toks offsets
    seps = [(i, off + 1) | (i, TOp 0xab, off) <- indexed]
    sigOps = [i | (i, TOp o, _) <- indexed, isSigOp o]
    codeFor i = case reverse [after | (k, after) <- seps, k < i] of
      after : _ -> B.drop after script
      [] -> script

p2sh20Of, p2sh32Of, p2pkhOf :: ByteString -> ByteString
p2sh20Of s = B.singleton 0xa9 <> pushMinimal (hash160 s) <> B.singleton 0x87
p2sh32Of s = B.singleton 0xaa <> pushMinimal (runPutS (serialize (doubleSHA256 s))) <> B.singleton 0x87
p2pkhOf k = B.pack [0x76, 0xa9] <> pushMinimal (hash160 k) <> B.pack [0x88, 0xac]

-- | The locking script of a lock, without a token prefix.
lockScript :: ItemEnv -> Lock -> ByteString
lockScript env = \case
  LPk k _ _ -> pushMinimal (pubBytes k) <> B.singleton 0xac
  LPkh k _ _ -> p2pkhOf (pubBytes k)
  LScript w p ->
    let s = fst (encodeToks env p.toks)
     in case w of
          WBare -> s
          WP2sh20 -> p2sh20Of s
          WP2sh32 -> p2sh32Of s
  LRaw s _ -> if B.take 1 s == B.singleton 0xef then B.cons 0x61 s else s

anyoneLock :: Lock
anyoneLock = LScript WP2sh20 (Prog [TOp 0x51] [])

-- | The pushes of the input script that unlock a coin, before the changes
-- of the case.
unlockOf :: ItemEnv -> Maybe TxContext -> Int -> Lock -> [ByteString]
unlockOf env ctx i = \case
  LPk k ht mode -> [sig k ht mode (lockScript env (LPk k ht mode))]
  LPkh k ht mode -> [sig k ht mode (p2pkhOf (pubBytes k)), pubBytes k]
  LScript w p ->
    let (s, codes) = encodeToks env p.toks
        codeOf j = case drop j codes of
          c : _ -> c
          [] -> s
        items = map (resolveItem env (\k ht mode j -> sig k ht mode (codeOf j))) p.stack
     in case w of
          WBare -> items
          _ -> items <> [s]
  LRaw _ pushes -> pushes
  where
    sig (KeyRef n _) ht mode code = case ctx of
      Just c -> B.snoc (signWith mode n (fst (signatureHash c i code (fromIntegral ht) blockFlags))) ht
      Nothing -> B.replicate 72 0x30

-- | The pushes of an input, to change before they are written.
data Unlocked = Unlocked {uPushes :: ![(PushStyle, ByteString)], uSuffix :: !ByteString}

applyUMut :: Unlocked -> UMut -> Unlocked
applyUMut u = \case
  UFlip i b -> onList (atIndex i (flipBit b))
  UHashType i ht -> onList (atIndex i (\x -> maybe x (\(r, _) -> B.snoc r ht) (B.unsnoc x)))
  USwap i -> onList (swapAt i)
  UDrop i -> onList (dropAt i)
  UInsert i b -> onList (insertAt i b)
  UTruncate i -> onList (atIndex i (\x -> B.take (B.length x - 1) x))
  UNonMinimal i style -> u {uPushes = atIndex i (\(_, d) -> (style, d)) u.uPushes}
  UAppendOp o -> u {uSuffix = B.snoc u.uSuffix o}
  where
    onList f = u {uPushes = keepStyles (f (map snd u.uPushes))}
    keepStyles ds = zip (map fst u.uPushes <> repeat PushShortest) ds
    flipBit b x
      | B.null x = B.singleton 0x01
      | otherwise =
          let k = (b `div` 8) `mod` B.length x
           in B.take k x <> B.singleton (B.index x k `xor` (1 `shiftL` (b `mod` 8))) <> B.drop (k + 1) x

encodeScriptSig :: Unlocked -> ByteString
encodeScriptSig u = B.concat [enc st d | (st, d) <- u.uPushes] <> u.uSuffix
  where
    enc PushShortest d = pushMinimal d
    enc st d = pushWith st d

atIndex :: Int -> (a -> a) -> [a] -> [a]
atIndex _ _ [] = []
atIndex i f xs = let k = i `mod` length xs in [if j == k then f x else x | (j, x) <- zip [0 ..] xs]

swapAt :: Int -> [a] -> [a]
swapAt i xs = case splitAt (i `mod` max 1 (length xs - 1)) xs of
  (front, a : b : rest) -> front <> (b : a : rest)
  _ -> xs

dropAt :: Int -> [a] -> [a]
dropAt _ [] = []
dropAt i xs = let k = i `mod` length xs in take k xs <> drop (k + 1) xs

insertAt :: Int -> a -> [a] -> [a]
insertAt i x xs = let k = i `mod` (length xs + 1) in take k xs <> [x] <> drop k xs

{- Building the transaction of a case -}

data Spent = Spent {outpoint :: !OutPoint, coin :: !(Maybe Utxo), lock :: !Lock}

lockTimeOf :: State -> LockSpec -> Word32
lockTimeOf st = \case
  LtAbs w -> w
  LtHeight d -> clamp32 (toInteger (st.tip + 1) + toInteger d)
  LtTime d -> clamp32 (toInteger (medianTime st st.tip) + toInteger d)

spentOf :: State -> [(OutPoint, Utxo)] -> [Tx] -> TxSpec -> [Spent]
spentOf st funded before spec = go 0 [] spec.inputs
  where
    next = st.tip + 1
    go :: Int -> [Spent] -> [InSpec] -> [Spent]
    go _ acc [] = reverse acc
    go k acc (i : rest) = go (k + 1) (source k acc i.source : acc) rest
    source :: Int -> [Spent] -> Source -> Spent
    source k acc = \case
      SFund j
        | not (null funded) && not (null spec.funds) ->
            let n = j `mod` min (length funded) (length spec.funds)
                (op, u) = funded !! n
             in Spent op (Just u) (spec.funds !! n).lock
        | otherwise -> missing k
      SCoinbase age ->
        let h = fromInteger (max 1 (min (toInteger next - 1) (toInteger next - toInteger (max 1 age))))
         in case Map.lookup h st.coinbases of
              Just (op, v)
                | Set.member h st.spent -> Spent op Nothing anyoneLock
                | otherwise -> Spent op (Just (Utxo (TxOut v anyoneScript) h True)) anyoneLock
              Nothing -> missing k
      SMissing -> missing k
      SNull -> Spent nullOutPoint Nothing anyoneLock
      SDup j -> case reverse acc of
        [] -> missing k
        xs -> xs !! (j `mod` length xs)
      SPrev t o
        | null before -> missing k
        | otherwise ->
            let tx = before !! (t `mod` length before)
             in case tx.outputs of
                  [] -> Spent (OutPoint (txHash tx) 0) Nothing anyoneLock
                  outs ->
                    let n = o `mod` length outs
                        out = outs !! n
                     in Spent
                          (OutPoint (txHash tx) (fromIntegral n))
                          (Just (Utxo out next False))
                          (lockOfScript out.script)
    missing k = Spent (OutPoint (TxHash (sha256 ("missing" <> B.singleton (fromIntegral k)))) 0) Nothing anyoneLock

sequenceOf :: State -> Spent -> SeqSpec -> Word32
sequenceOf st s = \case
  SeqAbs w -> w
  SeqAge d ->
    let age = maybe 0 (\u -> toInteger (st.tip + 1) - toInteger u.height) s.coin
     in fromInteger (max 0 (min 0xffff (age + toInteger d)))
  SeqTime d ->
    let mtpTip = medianTime st st.tip
        start = maybe mtpTip (\u -> medianTime st (u.height - min u.height 1)) s.coin
        units = (toInteger mtpTip - toInteger start) `div` 512 + toInteger d
     in 0x00400000 .|. fromInteger (max 0 (min 0xffff units))

itemEnv :: State -> Word32 -> Word32 -> ItemEnv
itemEnv st lt q = ItemEnv {nextHeight = st.tip + 1, mtp = medianTime st st.tip, envLockTime = lt, envSequence = q}

-- | The locking script of each coin of a spec (without its tokens),
-- against the chain it will be spent on, as in the harness of Bitcoin
-- Core.
fundScripts :: State -> Word32 -> TxSpec -> [ByteString]
fundScripts st h spec = [lockScript (envOf j) f.lock | (j, f) <- zip [0 ..] spec.funds]
  where
    lt = lockTimeOf st spec.locktime
    n = length spec.funds
    dummy = [(nullOutPoint, Utxo (TxOut f.value B.empty) h False) | f <- spec.funds]
    spents = spentOf st dummy [] spec
    envOf j =
      case [(i, s) | (i@(InSpec (SFund k) _ _), s) <- zip spec.inputs spents, k `mod` n == j] of
        (i, s) : _ -> itemEnv st lt (sequenceOf st s i.sequence)
        [] -> itemEnv st lt 0xffffffff

-- | The tokens of the coins of a transaction, with the fungible amounts cut
-- so that they add up to no more than a genesis may make (2^63 - 1).
fundTokens :: [Fund] -> [Maybe FundTok]
fundTokens = go 0x7fffffffffffffff
  where
    go :: Word64 -> [Fund] -> [Maybe FundTok]
    go _ [] = []
    go left (f : rest) = case f.token of
      Nothing -> Nothing : go left rest
      Just t ->
        let a = min left t.amount
            -- a commitment of the most bytes a block takes
            nft' = fmap (fmap (B.take 128)) t.nft
            t' = if a == 0 && t.nft == Nothing then Nothing else Just (FundTok a nft')
         in t' : go (left - a) rest

-- | The token prefix of a coin of a category.
fundPrefix :: TxHash -> Maybe FundTok -> ByteString
fundPrefix _ Nothing = B.empty
fundPrefix cat (Just t) =
  fromMaybe B.empty (encodeTokenPrefix (TokenData cat t.amount (uncurry NFToken <$> t.nft)))

maxMoneySat :: Integer
maxMoneySat = 2100000000000000

-- | The tokens of a coin.
tokensOf :: Utxo -> Maybe TokenData
tokensOf u = case splitTokenDataOf u.output.script of
  Just t -> Just t
  Nothing -> Nothing
  where
    splitTokenDataOf s = if B.take 1 s == B.singleton 0xef then readPrefix s else Nothing
    readPrefix s = either (const Nothing) fst (splitTokenData s)

buildTx :: State -> [(OutPoint, Utxo)] -> [Tx] -> TxSpec -> (Tx, [Spent])
buildTx st funded before spec = (final, spents)
  where
    locktime = lockTimeOf st spec.locktime
    spents = spentOf st funded before spec
    sequences = zipWith (\i s -> sequenceOf st s i.sequence) spec.inputs spents
    coins = [u | Just u <- map (.coin) spents]
    totalIn = sum [toInteger u.output.value | u <- coins]
    held = [t | u <- coins, Just t <- [tokensOf u]]
    ownCat = case held of
      t : _ -> t.category
      [] -> TxHash (sha256 ("no category" :: ByteString))
    genesisCat = case [s.outpoint.hash | s <- spents, s.outpoint.index == 0] of
      c : _ -> c
      [] -> TxHash (sha256 ("no genesis" :: ByteString))
    catOf = \case
      CatOwn -> ownCat
      CatGenesis -> genesisCat
      CatOther -> TxHash (sha256 ("another category" :: ByteString))
      CatInput k -> case spents of
        [] -> TxHash (sha256 ("no input" :: ByteString))
        ss -> (ss !! (k `mod` length ss)).outpoint.hash
    amountOf cat = \case
      AmtAll d -> clamp64 (sum [toInteger t.amount | t <- held, t.category == cat] + d)
      AmtExact a -> a
    prefixOf o = case (o.badPrefix, o.token) of
      (Just b, _) -> b
      (_, Just t) ->
        let cat = catOf t.category
            td = TokenData cat (amountOf cat t.amount) (uncurry NFToken <$> t.nft)
         in fromMaybe (runPutS (serialize td)) (encodeTokenPrefix td)
      _ -> B.empty
    exact =
      sum [toInteger v | OutSpec (VExact v) _ _ _ <- spec.outputs]
        + sum [dustOf o + toInteger d | o@(OutSpec (VDust d) _ _ _) <- spec.outputs]
    shares = length [() | OutSpec VShare _ _ _ <- spec.outputs]
    dustOf o = toInteger (dustThreshold dustRelayTxFee (TxOut 0 (prefixOf o <> o.script)))
    outputsWith fee =
      let left = totalIn - exact - fee
          share = if shares == 0 then 0 else max 0 (left `div` toInteger shares)
       in [ TxOut (clamp64 v) (prefixOf o <> o.script)
          | o <- spec.outputs,
            let v = case o.value of
                  VExact x -> toInteger x
                  VShare -> share
                  VDust d -> dustOf o + toInteger d
          ]
    unsignedWith fee =
      Tx spec.version [TxIn s.outpoint B.empty q | (s, q) <- zip spents sequences] (outputsWith fee) [] locktime
    signedWith fee =
      let tx0 = unsignedWith fee
          spentOuts = [maybe (TxOut 0 B.empty) (.output) s.coin | s <- spents]
          ctx = txContext tx0 spentOuts
          unlockFor k (s, q, i) =
            let ps = unlockOf (itemEnv st locktime q) ctx k s.lock
             in foldl applyUMut (Unlocked [(PushShortest, p) | p <- ps] B.empty) i.muts
          unlocked = zipWith unlockFor [0 ..] (zip3 spents sequences spec.inputs)
          ins = [TxIn s.outpoint (encodeScriptSig u) q | (s, q, u) <- zip3 spents sequences unlocked]
       in Tx tx0.version ins tx0.outputs [] tx0.locktime
    firstFee = case spec.fee of
      FeeAbs f -> f
      FeeAtRate r d -> rateFee r (unsignedWith 0) + d
    signed1 = signedWith firstFee
    signed = case spec.fee of
      FeeAbs _ -> signed1
      FeeAtRate r d -> signedWith (rateFee r signed1 + d)
    final = foldl applyTxMut signed spec.post

-- | The fee of a rate in satoshis per 1000 bytes for the size of a
-- transaction, rounded up.
rateFee :: Int -> Tx -> Integer
rateFee r tx = (toInteger (B.length (runPutS (serialize tx))) * toInteger r + 999) `div` 1000

clamp32 :: Integer -> Word32
clamp32 = fromInteger . max 0 . min 0xffffffff

clamp64 :: Integer -> Word64
clamp64 = fromInteger . max 0 . min 0xffffffffffffffff

lockOfScript :: ByteString -> Lock
lockOfScript s
  | s == anyoneScript = anyoneLock
  | otherwise = LRaw s []

applyTxMut :: Tx -> TxMut -> Tx
applyTxMut tx = \case
  MVersion v -> Tx v tx.inputs tx.outputs tx.witness tx.locktime
  MLockTime l -> Tx tx.version tx.inputs tx.outputs tx.witness l
  MSequence i q -> Tx tx.version (atIndex i (\(TxIn o s _) -> TxIn o s q) tx.inputs) tx.outputs tx.witness tx.locktime
  MAddOutput v s -> Tx tx.version tx.inputs (tx.outputs <> [TxOut v s]) tx.witness tx.locktime
  MDropOutput i -> Tx tx.version tx.inputs (dropAt i tx.outputs) tx.witness tx.locktime

viewOf :: [Spent] -> Map.Map OutPoint Utxo
viewOf ss = Map.fromList [(s.outpoint, u) | s <- ss, Just u <- [s.coin], stored u]

-- | Whether the node keeps a coin in its set: not one whose locking script
-- begins with @OP_RETURN@ or is over 10,000 bytes, which can never be
-- spent (@CScript::IsUnspendable@, which @AddCoins@ skips). The harness
-- funds such coins, but they do not exist for the node.
stored :: Utxo -> Bool
stored u = not (B.take 1 s == B.singleton 0x6a || B.length s > 10000)
  where
    s = either (const u.output.script) snd (splitTokenData u.output.script)

feeOf :: [Spent] -> Tx -> Integer
feeOf ss tx
  | any (\s -> s.coin == Nothing) ss = 0
  | otherwise =
      let f = sum [toInteger u.output.value | Just u <- map (.coin) ss] - sum (map (toInteger . (.value)) tx.outputs)
       in if f < 0 || f > maxMoneySat then 0 else f

{- Funding the coins of a batch -}

caseSpecs :: Case -> [TxSpec]
caseSpecs = \case
  CTx t -> [t]
  CBlock b -> b.txs

fundingBytes :: Int
fundingBytes = 800000

-- | An output that only fills a transaction to the smallest size of a
-- block (65 bytes).
padOutput :: TxOut
padOutput = TxOut 0 (B.pack [0x6a, 0x08] <> B.replicate 8 0x5a)

-- | The transactions after the coinbase in the canonical order of Bitcoin
-- Cash: by id, as a number.
ctor :: [Tx] -> [Tx]
ctor = sortOn (txIdKey . txHash)

-- | Plan the funding of a batch, as the harness of Bitcoin Core does. A
-- transaction of a case whose coins hold tokens gets them from a genesis:
-- a transaction of one output pays its funding transaction, which spends
-- output 0 of it and so may make tokens of its id.
planFunding :: State -> [[TxSpec]] -> ([Block], State, [[[(OutPoint, Utxo)]]])
planFunding st0 cases = (reverse blocks, stEnd, map snd (Map.toAscList (Map.fromList coinsOf)))
  where
    groups = groupBySize (zip [0 :: Int ..] cases)
    count = fromIntegral (length groups)
    newTimes = Map.fromList [(st0.tip + k, st0.tipTime + 600 * k) | k <- [1 .. count]]
    stFinal = st0 {tip = st0.tip + count, tipTime = st0.tipTime + 600 * count, times = Map.union newTimes st0.times}
    (blocks, stLast, coinsOf) = foldl fundGroup ([], st0, []) (zip [1 ..] groups)
    stEnd = stLast {times = stFinal.times}
    fundGroup (bs, st, acc) (k, grp) =
      let h = st0.tip + k
          needs =
            [ (c, t, spec, fundScripts stFinal h spec)
            | (c, specs) <- grp,
              (t, spec) <- zip [0 :: Int ..] specs,
              not (null spec.funds)
            ]
          amountOf spec = sum (map (.value) spec.funds)
          total = sum [amountOf spec | (_, _, spec, _) <- needs]
          (walletIns, used, inValue) = pickWallet st h total
          split =
            Tx
              2
              [TxIn op anyoneSig 0xffffffff | op <- walletIns]
              (TxOut (inValue - total) anyoneScript : [TxOut (amountOf spec) anyoneScript | (_, _, spec, _) <- needs])
              []
              0
          splitId = txHash split
          chainOf j (c, t, spec, scripts) =
            let fromSplit = OutPoint splitId j
                hasTokens = any (isJust . (.token)) spec.funds
                genesis =
                  Tx 2 [TxIn fromSplit anyoneSig 0xffffffff] [TxOut (amountOf spec) anyoneScript, padOutput] [] 0
                (source, extra) =
                  if hasTokens then (OutPoint (txHash genesis) 0, [genesis]) else (fromSplit, [])
                cat = txHash genesis
                outs =
                  [ TxOut f.value (fundPrefix cat ft <> s)
                  | (f, ft, s) <- zip3 spec.funds (fundTokens spec.funds) scripts
                  ]
                funder = Tx 2 [TxIn source anyoneSig 0xffffffff] (outs <> [padOutput]) [] 0
                coins =
                  [ (OutPoint (txHash funder) (fromIntegral i), Utxo o h False) | (i, o) <- zip [0 :: Int ..] outs
                  ]
             in (extra <> [funder], ((c, t), coins))
          chains = zipWith chainOf [1 ..] needs
          cb =
            Tx
              2
              [TxIn nullOutPoint (coinbaseHeightPrefix h <> B.pack [0, 0]) 0xffffffff]
              [TxOut (blockSubsidy bchRegTest h) anyoneScript]
              []
              0
          txs = cb : ctor (split : concatMap fst chains)
          block = minedBlock st.tipHash (st0.tipTime + 600 * k) txs
          funded = map snd chains
          st' =
            st
              { tip = h,
                tipHash = headerHash block.header,
                tipTime = st0.tipTime + 600 * k,
                coinbases = Map.insert h (OutPoint (txHash cb) 0, blockSubsidy bchRegTest h) st.coinbases,
                spent = Set.union (Set.fromList used) st.spent,
                change = Just (OutPoint splitId 0, inValue - total)
              }
          perCase =
            [ (c, [fromMaybe [] (lookup (c, t) funded) | (t, _) <- zip [0 :: Int ..] specs])
            | (c, specs) <- grp
            ]
       in (block : bs, st', acc <> perCase)

minedBlock :: BlockHash -> Word32 -> [Tx] -> Block
minedBlock parent time txs = Block (fromMaybe header (mineBlock bchRegTest 0 header)) txs
  where
    header = BlockHeader 0x20000000 parent (fst (blockMerkleRoot txs)) time 0x207fffff 0

groupBySize :: [(Int, [TxSpec])] -> [[(Int, [TxSpec])]]
groupBySize = go [] 0
  where
    go acc _ [] = [reverse acc | not (null acc)]
    go acc size (c@(_, specs) : rest)
      | not (null acc) && size + cost > fundingBytes = reverse acc : go [c] cost rest
      | otherwise = go (c : acc) (size + cost) rest
      where
        cost = sum [200 + sum [80 + lockSize f.lock | f <- spec.funds] | spec <- specs]
    lockSize = \case
      LScript WBare p -> 40 * length p.toks
      LRaw s _ -> B.length s
      _ -> 40

pickWallet :: State -> Word32 -> Word64 -> ([OutPoint], [Word32], Word64)
pickWallet st h total = go (maybe [] (\c -> [(Nothing, c)]) st.change <> coinbaseCoins) [] [] 0
  where
    coinbaseCoins =
      [ (Just height, (op, v))
      | (height, (op, v)) <- Map.toAscList st.coinbases,
        h - height >= walletAge,
        not (Set.member height st.spent),
        v > 0
      ]
    go _ ops used acc | acc >= total && not (null ops) = (reverse ops, used, acc)
    go [] ops used acc
      | acc >= total = (reverse ops, used, acc)
      | otherwise = error "the harness has no coins left to fund the cases"
    go ((height, (op, v)) : rest) ops used acc = go rest (op : ops) (maybe used (: used) height) (acc + v)

submitBlocks :: Harness -> State -> [Block] -> IO ()
submitBlocks h st blocks = do
  forM_ blocks $ \b -> do
    r <- rpc h.node "submitblock" [String (encodeHex (runPutS (serialize b)))]
    case r of
      Null -> return ()
      other -> fail ("the node refused a funding block: " <> show other)
  _ <- rpc h.node "setmocktime" [Number (fromIntegral st.tipTime)]
  writeIORef h.state st

{- Blocks of the cases -}

-- | The coinbase of a block of cases around its transactions, in the
-- canonical order unless the case says otherwise.
--
-- A change of 'BSize' fills the transactions of 'sizePadSpec' first
-- ('tuneSize').
assembleBlock :: State -> CbSpec -> [BlkMut] -> [(Tx, [Spent])] -> Block
assembleBlock st cb muts built = assembleWith st cb muts (tuneSize st cb muts built)

assembleWith :: State -> CbSpec -> [BlkMut] -> [(Tx, [Spent])] -> Block
assembleWith st cb muts built = Block header {merkle = root} finalTxs
  where
    h = st.tip + 1
    fees = sum [feeOf ss tx | (tx, ss) <- built]
    claim = clamp64 (toInteger (blockSubsidy bchRegTest h) + fees + cb.claimDelta)
    heightPart = case cb.heightForm of
      1 -> coinbaseHeightPrefix (h - 1)
      2 -> B.empty
      3 -> pushWith PushData1 (scriptNum (toInteger h))
      _ -> coinbaseHeightPrefix h
    cbScript = heightPart <> B.replicate cb.padding 0
    extras =
      [ TxOut
          (case o.value of VExact v -> v; _ -> 0)
          ( fromMaybe B.empty o.badPrefix
              <> o.script
          )
      | o <- cb.extra
      ]
    base = Tx 2 [TxIn nullOutPoint cbScript 0xffffffff] (TxOut claim anyoneScript : extras) [] 0
    sorted = if BUnsorted `elem` muts then map fst built else ctor (map fst built)
    body = foldl mutateBody sorted muts
    withCoinbase = base : body
    finalTxs
      | BNoCoinbase `elem` muts = body
      | BSecondCoinbase `elem` muts = withCoinbase <> [secondCoinbase base]
      | otherwise = withCoinbase
    header = BlockHeader 0x20000000 st.tipHash (fst (blockMerkleRoot [])) (st.tipTime + 1) 0x207fffff 0
    rootOf txs = fst (blockMerkleRoot txs)
    root
      | BBadRoot `elem` muts = rootOf (reverse finalTxs <> [base])
      | BDupLast `elem` muts = rootOf (take (length finalTxs - 1) finalTxs)
      | otherwise = rootOf finalTxs

{- Blocks at the limits -}

-- | The size limit of a block of regtest: @DEFAULT_CONSENSUS_BLOCK_SIZE@,
-- which the adaptive limit keeps as its floor.
regtestBlockLimit :: Int
regtestBlockLimit = 32000000

-- | The lock of the coins of 'sizePadSpec': @OP_DROP OP_TRUE@ in P2SH.
sizePadLock :: Lock
sizePadLock = LScript WP2sh20 (Prog [TOp 0x75, TOp 0x51] [IData (B.singleton 1)])

-- | How many transactions of 'sizePadSpec' a block of 'BSize' holds: each
-- under the 1,000,000 bytes of a transaction once filled.
sizePads :: Int
sizePads = 33

-- | A transaction that 'tuneSize' fills with an output of @OP_RETURN@ and
-- zeros; as generated, a valid transaction of one input and one output.
sizePadSpec :: TxSpec
sizePadSpec =
  TxSpec
    { version = 2,
      funds = [Fund 20000 sizePadLock Nothing],
      inputs = [InSpec (SFund 0) (SeqAbs 0xffffffff) []],
      outputs = [OutSpec VShare anyoneScript Nothing Nothing],
      locktime = LtAbs 0,
      fee = FeeAbs 1000,
      post = []
    }

-- | Fill the transactions of 'sizePadSpec' so that the block is of the
-- size that 'BSize' asks, by the size of the library: an output of
-- @OP_RETURN@ and zeros in each, the bytes shared between them. A block
-- already past it is left as it is.
tuneSize :: State -> CbSpec -> [BlkMut] -> [(Tx, [Spent])] -> [(Tx, [Spent])]
tuneSize st cb muts built = case [d | BSize d <- muts] of
  d : _ | not (null pads) ->
    let size0 = fromIntegral (blockSize (assembleWith st cb muts (fill (const 1))))
        room = regtestBlockLimit + d - size0
        n = length pads
        share = room `div` n
        extra k = if k == n - 1 then room - share * (n - 1) else share
        lens = Map.fromList [(i, fromMaybe 1 (lengthFor (extra k + 2))) | (k, i) <- zip [0 ..] pads]
     in if room < 0 then built else fill (\i -> Map.findWithDefault 1 i lens)
  _ -> built
  where
    pads = [i | (i, (_, [s])) <- zip [0 :: Int ..] built, s.lock == sizePadLock]
    fill len = [if i `elem` pads then (padded (len i) tx, ss) else (tx, ss) | (i, (tx, ss)) <- zip [0 ..] built]
    padded l tx = case tx.outputs of
      o : _ -> Tx tx.version tx.inputs [o, TxOut 0 (B.cons 0x6a (B.replicate (l - 1) 0))] tx.witness tx.locktime
      [] -> tx

-- | The length of a script whose bytes and length prefix take this many
-- bytes, if there is one.
lengthFor :: Int -> Maybe Int
lengthFor n = case [l | (l, w) <- [(n - 1, 1), (n - 3, 3), (n - 5, 5)], l >= 1, varIntLen l == w] of
  l : _ -> Just l
  [] -> Nothing
  where
    varIntLen :: Int -> Int
    varIntLen l
      | l < 0xfd = 1
      | l <= 0xffff = 3
      | otherwise = 5

-- | The lock of a coin whose input makes this many signature checks: a
-- redeem script of P2SH that keeps the signature of its input script and
-- checks it by @OP_CHECKMULTISIGVERIFY@ against 20 copies of one key, 20
-- checks each (@nKeysCount@, though one key is tried), then by
-- @OP_CHECKSIGVERIFY@, one each. The input script holds an item of
-- padding that the redeem script drops, so that it is near the 10,000
-- bytes of a script, whose operation cost budget pays for the checks.
sigCheckLock :: Int -> Int -> Lock
sigCheckLock multis singles = LScript WP2sh20 (Prog toks [IData (B.replicate padLen 0), ISig signer 0x41 Ecdsa 0])
  where
    signer = KeyRef 1 True
    multi =
      [TOp 0x00, TOp 0x78, TOp 0x51, TPush (IPub signer)]
        <> replicate 19 (TOp 0x76)
        <> [TBytes (B.pack [0x01, 0x14]), TOp 0xaf]
    single = [TOp 0x76, TPush (IPub signer), TOp 0xad]
    toks = TOp 0x77 : concat (replicate multis multi) <> concat (replicate singles single)
    redeemLen = 1 + 59 * multis + 36 * singles
    padLen = max 0 (10000 - (redeemLen + 3) - 74 - 3 - 8)

-- | The signature checks of an input of 'sigCheckLock' of the most
-- @OP_CHECKMULTISIGVERIFY@: 14, since 15 would pass its budget of cost.
inputChecks :: Int
inputChecks = 280

-- | Transactions whose inputs make this many signature checks in all,
-- each input 'inputChecks' or fewer, ten inputs to a transaction (2,800
-- checks, under the 3,000 of a transaction).
sigCheckSpecs :: Int -> [TxSpec]
sigCheckSpecs total = map specOf (chunks inputs)
  where
    (full, left) = total `divMod` inputChecks
    inputs = replicate full (inputChecks `div` 20, 0) <> [left `divMod` 20 | left > 0]
    chunks xs = case splitAt 10 xs of
      ([], _) -> []
      (c, rest) -> c : chunks rest

-- | A transaction of the coins of 'sigCheckLock' of these checks.
specOf :: [(Int, Int)] -> TxSpec
specOf ins =
  TxSpec
    { version = 2,
      funds = [Fund 20000 (sigCheckLock m r) Nothing | (m, r) <- ins],
      inputs = [InSpec (SFund k) (SeqAbs 0xffffffff) [] | k <- [0 .. length ins - 1]],
      outputs = [OutSpec VShare anyoneScript Nothing Nothing],
      locktime = LtAbs 0,
      fee = FeeAbs 2000,
      post = []
    }

-- | A block at one limit of the node: 'BSize' (with a transaction of
-- 'genTx' at times), 'BSigChecks' (the transactions of 'sigCheckSpecs'
-- alone, so that the count is known), 'BTxSigChecks'; each at the limit,
-- under and over it.
genLimitBlock :: Gen BlockSpec
genLimitBlock = do
  d <- choose (-2, 2)
  frequency
    [ ( 3,
        do
          n <- frequency [(3, pure 0), (2, pure 1)]
          txs0 <- vectorOf n (genTx WholeBlock)
          let txs = [specOutputs (OutSpec VShare anyoneScript Nothing Nothing : t.outputs) t | t <- txs0]
          return (BlockSpec (txs <> replicate sizePads sizePadSpec) defaultCb [BSize d])
      ),
      (2, pure (BlockSpec (sigCheckSpecs (fromIntegral (maxBlockSigChecks 32000000) + d)) defaultCb [BSigChecks d])),
      ( 2,
        pure
          ( BlockSpec
              [specOf (replicate 10 (inputChecks `div` 20, 0) <> [(200 + d) `divMod` 20])]
              defaultCb
              [BTxSigChecks d]
          )
      )
    ]

secondCoinbase :: Tx -> Tx
secondCoinbase (Tx v _ o w l) = Tx v [TxIn nullOutPoint (B.pack [1, 2, 3]) 0] o w l

mutateBody :: [Tx] -> BlkMut -> [Tx]
mutateBody txs = \case
  BDupLast -> case reverse txs of
    t : _ -> txs <> [t]
    [] -> txs
  BDupTx i -> case txs of
    [] -> txs
    _ -> txs <> [txs !! (i `mod` length txs)]
  BSwap i j -> case txs of
    [] -> txs
    _ ->
      let n = length txs
          a = i `mod` n
          b = j `mod` n
       in [if k == a then txs !! b else if k == b then txs !! a else t | (k, t) <- zip [0 ..] txs]
  _ -> txs

data Built
  = BuiltTx !Tx ![Spent]
  | BuiltBlock !Block !(Map.Map OutPoint Utxo)

buildCase :: State -> Kind -> Case -> [[(OutPoint, Utxo)]] -> Built
buildCase st kind c coins = case (kind, c) of
  (Relay, CTx spec) -> let (tx, ss) = buildTx st (firstOr coins) [] spec in BuiltTx tx ss
  (TokensMempool, CTx spec) -> let (tx, ss) = buildTx st (firstOr coins) [] spec in BuiltTx tx ss
  (_, CTx spec) ->
    let (tx, ss) = buildTx st (firstOr coins) [] spec
     in BuiltBlock (assembleBlock st defaultCb [] [(tx, ss)]) (viewOf ss)
  (_, CBlock b) ->
    let built = buildAll [] (zip b.txs (coins <> repeat []))
        ids = Set.fromList [txHash tx | (tx, _) <- built]
        spentView = Map.unions [viewOf ss | (_, ss) <- built]
        view = Map.filterWithKey (\op _ -> not (Set.member op.hash ids)) (Map.union spentView (chainCoinbases st))
     in BuiltBlock (assembleBlock st b.coinbase b.muts built) view
  where
    firstOr = \case
      x : _ -> x
      [] -> []
    buildAll acc [] = reverse acc
    buildAll acc ((spec, cs) : rest) =
      let r = buildTx st cs (map fst (reverse acc)) spec in buildAll (r : acc) rest

-- | The coins of the coinbases of the chain that are still unspent, as the
-- node holds them. A block of cases is checked against them too: a coinbase
-- that repeats one of the chain has its transaction id, and the node, which
-- checks BIP 30 on every block of regtest, refuses it (@bad-txns-BIP30@).
chainCoinbases :: State -> Map.Map OutPoint Utxo
chainCoinbases st =
  Map.fromList
    [ (op, Utxo (TxOut v anyoneScript) h True)
    | (h, (op, v)) <- Map.toAscList st.coinbases,
      not (Set.member h st.spent)
    ]

defaultCb :: CbSpec
defaultCb = CbSpec {heightForm = 0, claimDelta = 0, padding = 2, extra = []}

{- The two answers -}

-- | The answer of the library, as the node writes it: the class of a
-- refusal of the mempool before its reason, as in
-- "Haskoin.Validation.BitcoinCashNode.NodeSpec".
libraryAnswer :: State -> Built -> Text
libraryAnswer st = \case
  BuiltTx tx ss ->
    case acceptToMemoryPool defaultPolicy bchRegTest (nextContext st) (`Map.lookup` viewOf ss) tx of
      Right _ -> ""
      Left (TxMissingInputs _) -> "missing-inputs"
      Left e -> codeOf (rejectCode e) <> ": " <> rejectReason e
  BuiltBlock block view ->
    case validateBlock bchRegTest (nextContext st) Nothing (`Map.lookup` view) block of
      Right _ -> ""
      Left e -> blockRejectReason e
  where
    codeOf = \case
      RejectInvalid -> "16"
      RejectNonstandard -> "64"
      RejectInsufficientFee -> "66"
      RejectDuplicate -> "18"
      RejectHighFee -> "256"
      RejectNone -> "0"

nodeCall :: Built -> (Text, [Value])
nodeCall = \case
  BuiltTx tx _ -> ("testmempoolaccept", [Array (pure (String (hexOf tx))), Bool True])
  BuiltBlock b _ -> ("getblocktemplate", [object ["mode" .= String "proposal", "data" .= String (hexOfBlock b)]])

hexOf :: Tx -> Text
hexOf = encodeHex . runPutS . serialize

hexOfBlock :: Block -> Text
hexOfBlock = encodeHex . runPutS . serialize

rawOf :: Built -> Text
rawOf = \case
  BuiltTx tx _ -> hexOf tx
  BuiltBlock b _ -> T.take 20000 (hexOfBlock b)

nodeAnswer :: Built -> Either Value Value -> Text
nodeAnswer b = \case
  Left e -> "rpc-error: " <> fromMaybe (T.pack (show e)) (e ^? key "message" . _String)
  Right v -> case b of
    BuiltTx _ _ -> case v ^? values of
      Just o
        | o ^? key "allowed" == Just (Bool True) -> ""
        | otherwise -> fromMaybe "?" (o ^? key "reject-reason" . _String)
      Nothing -> "no answer"
    BuiltBlock {} -> case v of
      Null -> ""
      String t -> t
      other -> T.pack (show other)

-- | The rules that exclude a difference, each documented in
-- @doc/validation/fuzzing.md@: none on Bitcoin Cash. (BIP 34, which the
-- node never asks of a block of regtest, was excluded until the library
-- took the heights of regtest from 'lateRules' of the network.)
exclusion :: Text -> Text -> Maybe Text
exclusion _ _ = Nothing

{- The target -}

cashTarget :: Harness -> Kind -> Target Case
cashTarget h kind =
  Target
    { name = "Bitcoin Cash Node, " <> kindName kind,
      generate = genCase kind,
      shrinkCase = shrinkCaseOf,
      evaluate = evaluateCases h kind,
      describeCase = T.take 6000 . T.pack . show
    }
  where
    kindName = \case
      Relay -> "transactions in the mempool"
      InBlock -> "transactions in a block"
      WholeBlock -> "blocks"
      Tokens -> "tokens in a block"
      TokensMempool -> "tokens in the mempool"
      Limits -> "blocks at the limits"

evaluateCases :: Harness -> Kind -> [Case] -> IO [Compared]
evaluateCases h kind cases = do
  st0 <- readIORef h.state
  let (blocks, st1, coins) = planFunding st0 (map caseSpecs cases)
  submitBlocks h st1 blocks
  let built = zipWith (buildCase st1 kind) cases coins
  -- a block at the limits is up to 64 MB of hex: one to a request
  answers <-
    if kind == Limits
      then concat <$> mapM (\b -> rpcBatch h.node [nodeCall b]) built
      else rpcBatch h.node (map nodeCall built)
  return
    [ let n = nodeAnswer b a
          l = libraryAnswer st1 b
       in Compared {node = n, library = l, excluded = if n == l then Nothing else exclusion n l, raw = rawOf b}
    | (b, a) <- zip built answers
    ]

{- Generators -}

genCase :: Kind -> Gen Case
genCase = \case
  WholeBlock -> CBlock <$> genBlock
  Tokens -> CTx <$> genTokenTx
  TokensMempool -> CTx <$> genTokenTx
  Limits -> CBlock <$> genLimitBlock
  kind -> CTx <$> genTx kind

genKey :: Gen KeyRef
genKey = KeyRef <$> choose (1, 8) <*> frequency [(12, pure True), (1, pure False)]

genMode :: Gen Mode
genMode = elements [Ecdsa, Schnorr]

-- | A hash type: with @SIGHASH_FORKID@ mostly, and the others at times
-- (@SIGHASH_UTXOS@ is 0x20).
genHashType :: Gen Word8
genHashType =
  frequency
    [ (12, pure 0x41),
      (3, elements [0x42, 0x43, 0xc1, 0xc2, 0xc3, 0x61, 0xe1]),
      (1, elements [0x01, 0x00, 0x40, 0x44, 0x21, 0xff, 0x63])
    ]

data Shape = Clean | Normal | Tiny | Wide | LargeTx
  deriving (Eq)

genTx :: Kind -> Gen TxSpec
genTx _ = do
  shape <- frequency [(55, pure Clean), (30, pure Normal), (5, pure Tiny), (4, pure Wide), (3, pure LargeTx)]
  let clean = shape == Clean
  case shape of
    Tiny -> genTiny
    _ -> do
      nIn <- case shape of
        Wide -> choose (5, 30)
        Clean -> frequency [(6, pure 1), (3, pure 2), (1, choose (3, 5))]
        -- no input at all: Bitcoin Cash Node reads such a transaction
        _ -> frequency [(60, pure 1), (30, pure 2), (10, choose (3, 5)), (1, pure 0)]
      inputsAndFunds <- mapM (genInput clean) [0 .. nIn - 1]
      let funds = concat [maybe [] pure f | (_, f) <- inputsAndFunds]
          hasTokens = any (isJust . (.token)) funds
      nOut <- case shape of
        Wide -> choose (3, 30)
        Clean -> frequency [(5, pure 1), (4, pure 2), (1, pure 3)]
        _ -> frequency [(5, pure 1), (4, pure 2), (2, pure 3), (1, pure 0)]
      outs <- vectorOf nOut (if clean then genCleanOutput else genOutput)
      -- the tokens of the coins go somewhere, mostly
      tokOut <-
        if hasTokens || not clean
          then
            frequency
              [ (if hasTokens then 6 else 1, (: []) <$> genTokenOutput hasTokens),
                -- two outputs of tokens: their amounts may add up past
                -- the bound
                (1, vectorOf 2 (genTokenOutput hasTokens)),
                (1, replicate 2 <$> (bound <$> genTokenOutput hasTokens)),
                (2, pure [])
              ]
          else pure []
      large <- case shape of
        LargeTx -> (: []) <$> genLargeOutput
        _ -> pure []
      version <- if clean then frequency [(8, pure 2), (1, pure 1)] else genVersion
      locktime <-
        if clean
          then frequency [(8, pure (LtAbs 0)), (2, LtHeight <$> choose (-3, -1)), (1, pure (LtTime (-1)))]
          else genLockTime
      fee <- if clean then FeeAbs <$> choose (1000, 20000) else genFee
      post <- if clean then pure [] else frequency [(12, pure []), (1, (: []) <$> genTxMut)]
      return
        TxSpec
          { version,
            funds,
            inputs = renumber (map fst inputsAndFunds),
            outputs = tokOut <> outs <> large,
            locktime,
            fee,
            post
          }
  where
    renumber = go 0
      where
        go _ [] = []
        go k (i : rest) = case i.source of
          SFund _ -> InSpec (SFund k) i.sequence i.muts : go (k + 1) rest
          _ -> i : go k rest

-- | A transaction of 64 to 66 bytes, around the smallest size of a
-- transaction (65 bytes, a rule of blocks on Bitcoin Cash).
genTiny :: Gen TxSpec
genTiny = do
  len <- elements [0, 1, 2, 3]
  value <- elements [1000, 50000]
  fee <- elements [FeeAbs 200, FeeAbs 0, FeeAbs 1000]
  let script = B.replicate len 0x51
  return
    TxSpec
      { version = 2,
        funds = [Fund value (LScript WBare (Prog [TOp 0x51] [])) Nothing],
        inputs = [InSpec (SFund 0) (SeqAbs 0xffffffff) []],
        outputs = [OutSpec VShare script Nothing Nothing],
        locktime = LtAbs 0,
        fee,
        post = []
      }

genVersion :: Gen Word32
genVersion = frequency [(12, pure 2), (4, pure 1), (2, elements [0, 3, 4, 0x7fffffff, 0x80000000, 0xffffffff])]

genLockTime :: Gen LockSpec
genLockTime =
  frequency
    [ (10, pure (LtAbs 0)),
      (3, LtHeight <$> choose (-3, 2)),
      (2, LtTime <$> elements [-1, 0, 1, -600, 600]),
      (1, LtAbs . fromInteger <$> elements [499999999, 500000000, 500000001, 0xffffffff, 1])
    ]

genFee :: Gen FeeSpec
genFee =
  frequency
    [ (8, FeeAbs <$> choose (500, 20000)),
      (3, FeeAtRate <$> elements [1000, 999, 1001] <*> elements [-1, 0, 1]),
      (1, FeeAbs <$> elements [0, 1, -1, -1000, maxMoneySat, 100000000])
    ]

genSequence :: Source -> Gen SeqSpec
genSequence src =
  frequency
    [ (10, pure (SeqAbs 0xffffffff)),
      (4, SeqAbs <$> elements [0xfffffffe, 0xfffffffd, 0]),
      (3, SeqAge <$> ageDelta),
      (1, SeqTime <$> elements [-1, 0, 1]),
      (1, SeqAbs <$> elements [0x80000000, 0x80400001, 0x00400000, 0x0040ffff, 0xffff, 0x00010000, 1])
    ]
  where
    ageDelta = case src of
      SCoinbase _ -> choose (-2, 2)
      _ -> choose (-1, 1)

genInput :: Bool -> Int -> Gen (InSpec, Maybe Fund)
genInput clean k = do
  src <-
    if clean
      then pure (SFund k)
      else
        frequency
          [ (85, pure (SFund k)),
            (6, SCoinbase <$> frequency [(3, choose (98, 102)), (2, choose (1, 199)), (1, choose (200, 300))]),
            (3, pure SMissing),
            (1, pure SNull),
            (3, SDup <$> choose (0, 3))
          ]
  sq <-
    if clean
      then frequency [(6, pure (SeqAbs 0xffffffff)), (3, pure (SeqAbs 0xfffffffd)), (1, SeqAge <$> choose (-1, 0))]
      else genSequence src
  case src of
    SFund _ -> do
      f <- genFund
      muts <- frequency [(14, pure []), (5, (: []) <$> genUMut), (1, vectorOf 2 genUMut)]
      return (InSpec src sq muts, Just f)
    _ -> do
      muts <- frequency [(9, pure []), (1, (: []) <$> genUMut)]
      return (InSpec src sq muts, Nothing)

genFund :: Gen Fund
genFund = do
  value <-
    frequency
      [ (8, choose (10000, 1000000)),
        (1, elements [0, 1, 545, 546, 547, 1000]),
        (1, choose (2000000, 10000000))
      ]
  lock <- genLock
  token <- frequency [(5, pure Nothing), (1, Just <$> genFundTok)]
  return (Fund value lock token)

genFundTok :: Gen FundTok
genFundTok = do
  amount <- frequency [(4, choose (1, 1000000)), (1, elements [0, 1, 0x7fffffffffffffff, 0x7ffffffffffffffe])]
  nft <- frequency [(2, pure Nothing), (1, Just <$> genNft)]
  -- a coin of no tokens at all cannot be made
  return (if amount == 0 && nft == Nothing then FundTok 1 Nothing else FundTok amount nft)

genNft :: Gen (TokenCapability, ByteString)
genNft = do
  cap <- elements [NoCapability, MutableCapability, MintingCapability]
  len <- frequency [(5, choose (0, 40)), (1, elements [40, 41, 127, 128, 129])]
  c <- bytesOf len
  return (cap, c)

genLock :: Gen Lock
genLock =
  frequency
    [ (6, LPk <$> genKey <*> genHashType <*> genMode),
      (10, LPkh <$> genKey <*> genHashType <*> genMode),
      (14, LScript WP2sh20 <$> genProg),
      (8, LScript WP2sh32 <$> genProg),
      (14, LScript WBare <$> genProg),
      (2, genRaw)
    ]

genRaw :: Gen Lock
genRaw = do
  script <- frequency [(3, pure (B.singleton 0x51)), (1, pure B.empty), (2, choose (1, 30) >>= bytesOf)]
  n <- choose (0, 3)
  pushes <- vectorOf n (edgeLength >>= bytesOf)
  return (LRaw script pushes)

genUMut :: Gen UMut
genUMut = do
  i <- choose (0, 4)
  frequency
    [ (5, UFlip i <$> choose (0, 600)),
      (3, UHashType i <$> elements [0x00, 0x01, 0x41, 0x42, 0x43, 0xc1, 0x61, 0x81, 0xff]),
      (2, pure (USwap i)),
      (2, pure (UDrop i)),
      (2, UInsert i <$> (edgeLength >>= bytesOf)),
      (1, UInsert i <$> elements [B.empty, B.singleton 1, B.singleton 0x80]),
      (2, pure (UTruncate i)),
      (2, UNonMinimal i <$> elements [PushData1, PushData2, PushData4]),
      (1, UAppendOp <$> elements [0x61, 0x51, 0x00, 0x75, 0x6a, 0xab])
    ]

genTxMut :: Gen TxMut
genTxMut =
  frequency
    [ (1, MVersion <$> elements [1, 2, 3]),
      (1, MLockTime <$> elements [0, 1, 500000000]),
      (1, MSequence <$> choose (0, 3) <*> elements [0, 0xfffffffe]),
      (1, MAddOutput <$> elements [0, 1000] <*> pure anyoneScript),
      (1, MDropOutput <$> choose (0, 3))
    ]

-- | A locking script of any form: since May 2026 every script of at most
-- 201 bytes is standard.
genOutScript :: Gen ByteString
genOutScript =
  frequency
    [ (6, pure anyoneScript),
      (4, p2pkhOf . pubBytes <$> genKey),
      (2, p2sh32Of <$> bytesOf 10),
      (1, (\k -> pushMinimal (pubBytes k) <> B.singleton 0xac) <$> genKey),
      (2, genMultisigOut),
      (3, genNullData),
      (2, (\n -> B.replicate n 0x51) <$> elements [1, 200, 201, 202]),
      (1, frequency [(1, pure B.empty), (2, choose (1, 40) >>= bytesOf)])
    ]

genMultisigOut :: Gen ByteString
genMultisigOut = do
  n <- frequency [(5, choose (1, 3)), (1, elements [4, 20])]
  m <- choose (1, n)
  keys <- vectorOf n genKey
  return
    ( pushMinimal (scriptNum (toInteger m))
        <> B.concat (map (pushMinimal . pubBytes) keys)
        <> pushMinimal (scriptNum (toInteger n))
        <> B.singleton 0xae
    )

-- | Data outputs around the limit of relay of 223 bytes in all.
genNullData :: Gen ByteString
genNullData = do
  n <-
    frequency
      [ (5, choose (0, 80)),
        (2, elements [217, 218, 219, 220, 221, 222, 223]),
        (1, elements [255, 256, 520])
      ]
  pieces <- frequency [(4, pure 1), (1, choose (2, 3))]
  datas <- vectorOf pieces (bytesOf n)
  return (B.singleton 0x6a <> B.concat (map pushMinimal datas))

genOutput :: Gen OutSpec
genOutput = do
  script <- genOutScript
  value <-
    if B.take 1 script == B.singleton 0x6a
      then frequency [(8, pure (VExact 0)), (1, pure VShare)]
      else
        frequency
          [ (10, pure VShare),
            (2, VDust <$> elements [-1, 0, 1]),
            ( 1,
              VExact
                <$> elements
                  [ 0,
                    1,
                    2099999999999999,
                    2100000000000000,
                    2100000000000001,
                    0x8000000000000000,
                    maxBound
                  ]
            )
          ]
  bad <-
    frequency
      [ (30, pure Nothing),
        ( 1,
          Just
            <$> elements
              [ B.singleton 0xef,
                B.pack [0xef, 1, 2],
                B.pack [0xef] <> B.replicate 32 1 <> B.singleton 0x10
              ]
        )
      ]
  return (OutSpec value script Nothing bad)

genCleanOutput :: Gen OutSpec
genCleanOutput = do
  script <-
    frequency
      [ (6, pure anyoneScript),
        (4, p2pkhOf . pubBytes <$> genKey),
        (2, p2sh32Of <$> bytesOf 10),
        (1, genMultisigOut)
      ]
  return (OutSpec VShare script Nothing Nothing)

-- | An output of the most fungible tokens one output may hold.
bound :: OutSpec -> OutSpec
bound (OutSpec v sc t bad) = OutSpec v sc ((\(OutTok c _ n) -> OutTok c (AmtExact 0x7fffffffffffffff) n) <$> t) bad

-- | An output of tokens: those of the coins (all, one more, one less),
-- new ones of a genesis, or of a category of nothing.
genTokenOutput :: Bool -> Gen OutSpec
genTokenOutput hasTokens = do
  cat <- frequency [(if hasTokens then 8 else 1, pure CatOwn), (2, pure CatGenesis), (1, pure CatOther)]
  amount <-
    frequency
      [ (8, pure (AmtAll 0)),
        (2, AmtAll <$> elements [1, -1]),
        (1, AmtExact <$> elements [0, 1, 0x7fffffffffffffff, 0x8000000000000000])
      ]
  nft <- frequency [(3, pure Nothing), (1, Just <$> genNft)]
  return (OutSpec VShare anyoneScript (Just (OutTok cat amount nft)) Nothing)

-- | A transaction of tokens at the edges of the rules of CashTokens
-- (@CheckTxTokens@ of @consensus/tokens.cpp@): coins of one category
-- (fungible amounts up to 2^63 - 1 in all, NFTs of each capability),
-- spent all or but the coin at output 0 of their funding transaction, and
-- at times a mature coinbase, so that a genesis can or cannot be made from
-- the id of that transaction; outputs of the category of the coins, of a
-- genesis from the id of the coin of an input (index 0 or not), of no
-- category; fungible amounts whose sum in one category is 2^63 - 1, one
-- more, or past the inputs; commitments of NFTs around 40 and 128 bytes.
--
-- A genesis whose category is that of a token among the inputs
-- (@bad-txns-token-dupe-genesis@) cannot be made: the category of a token
-- is the id of a transaction whose output 0 is spent.
genTokenTx :: Gen TxSpec
genTokenTx = do
  nFund <- choose (1, 4)
  funds <- vectorOf nFund genFundOfTokens
  order <-
    frequency
      [ (4, pure [0 .. nFund - 1]),
        (2, pure (if nFund > 1 then [1 .. nFund - 1] else [0])),
        (1, pure (reverse [0 .. nFund - 1]))
      ]
  coinbase <- frequency [(5, pure []), (1, (: []) . SCoinbase <$> choose (100, 150))]
  let inputs =
        [InSpec (SFund k) (SeqAbs 0xffffffff) [] | k <- order]
          <> [InSpec c (SeqAbs 0xffffffff) [] | c <- coinbase]
  nOut <- frequency [(3, pure 1), (3, pure 2), (2, pure 3), (1, pure 5)]
  outs <- vectorOf nOut genTokenEdge
  plain <- frequency [(3, pure [OutSpec VShare anyoneScript Nothing Nothing]), (1, pure [])]
  return
    TxSpec
      { version = 2,
        funds,
        inputs,
        outputs = outs <> plain,
        locktime = LtAbs 0,
        fee = FeeAbs 2000,
        post = []
      }

-- | A coin of 'genTokenTx': tokens mostly, at the edges of their amounts.
genFundOfTokens :: Gen Fund
genFundOfTokens = do
  value <- choose (10000, 200000)
  token <-
    frequency
      [ (1, pure Nothing),
        ( 3,
          do
            amount <-
              frequency
                [ (2, choose (1, 1000000)),
                  (2, elements [0, 1, 0x3fffffffffffffff, 0x4000000000000000, 0x7ffffffffffffffe, 0x7fffffffffffffff])
                ]
            nft <- frequency [(2, pure Nothing), (1, Just <$> genNftEdge)]
            return (Just (if amount == 0 && nft == Nothing then FundTok 1 Nothing else FundTok amount nft))
        )
      ]
  return (Fund value anyoneLock token)

-- | An NFT, with a commitment around the limits of 40 and 128 bytes.
genNftEdge :: Gen (TokenCapability, ByteString)
genNftEdge = do
  cap <- elements [NoCapability, MutableCapability, MintingCapability]
  len <- elements [0, 1, 39, 40, 41, 127, 128, 129, 200]
  c <- bytesOf len
  return (cap, c)

-- | An output of 'genTokenTx'.
genTokenEdge :: Gen OutSpec
genTokenEdge = do
  cat <- frequency [(4, pure CatOwn), (3, CatInput <$> choose (0, 4)), (1, pure CatGenesis), (1, pure CatOther)]
  nft <- frequency [(2, pure Nothing), (1, Just <$> genNftEdge)]
  -- what the inputs hold is nothing of a new category: an amount then;
  -- an output of no amount and no NFT has no prefix of tokens at all
  -- (@bad-txns-vout-tokenprefix@), at times
  let held = if cat == CatOwn then 6 else 0
  amount <-
    frequency
      [ (held, pure (AmtAll 0)),
        (held, AmtAll <$> elements [-1, 1]),
        (if isJust nft then 2 else 0, pure (AmtExact 0)),
        (1, pure (AmtAll 0)),
        ( 6,
          AmtExact
            <$> elements [1, 1000, 0x3fffffffffffffff, 0x4000000000000000, 0x7ffffffffffffffe, 0x7fffffffffffffff]
        )
      ]
  return (OutSpec VShare anyoneScript (Just (OutTok cat amount nft)) Nothing)

genLargeOutput :: Gen OutSpec
genLargeOutput =
  frequency
    [ (2, (\n -> OutSpec (VExact 0) (nullData n) Nothing Nothing) <$> elements [99990, 100000, 999900]),
      (1, (\n -> OutSpec VShare (B.replicate n 0x51) Nothing Nothing) <$> elements [9999, 10000, 10001])
    ]

{- Scripts by their grammar -}

data Snippet = Snippet {sToks :: ![Tok], sItems :: ![Item]}

sigOpCount :: [Tok] -> Int
sigOpCount ts = length [() | TOp o <- ts, isSigOp o]

shiftSigs :: Int -> [Item] -> [Item]
shiftSigs k = map $ \case
  ISig kr ht mode j -> ISig kr ht mode (j + k)
  i -> i

genProg :: Gen Prog
genProg = do
  n <- frequency [(4, pure 1), (4, pure 2), (2, pure 3), (1, choose (4, 6))]
  snips <- vectorOf n (genSnippet 2)
  let joined = joinSnippets snips
  frequency [(3, pure joined), (1, genProgMut joined)]

joinSnippets :: [Snippet] -> Prog
joinSnippets snips = Prog toks stack
  where
    offsets = scanl (+) 0 (map (sigOpCount . (.sToks)) snips)
    shifted = [Snippet s.sToks (shiftSigs o s.sItems) | (s, o) <- zip snips offsets]
    toks = concat (intersperse' [TOp 0x69] (map (.sToks) shifted))
    stack = concatMap (.sItems) (reverse shifted)

intersperse' :: a -> [a] -> [a]
intersperse' _ [] = []
intersperse' _ [x] = [x]
intersperse' s (x : xs) = x : s : intersperse' s xs

genSnippet :: Int -> Gen Snippet
genSnippet depth =
  frequency $
    [ (10, sigSnip),
      (5, pkhSnip),
      (5, multiSnip),
      (4, dataSigSnip),
      (4, hashSnip),
      (3, cltvSnip),
      (3, csvSnip),
      (8, arithSnip),
      (6, bytesSnip),
      (6, introSnip),
      (5, loopSnip),
      (5, funcSnip),
      (3, stackSnip),
      (4, noiseSnip),
      (2, bigSnip),
      (2, limitSnip)
    ]
      <> [(4, ifSnip depth) | depth > 0]

sigSnip :: Gen Snippet
sigSnip = do
  k <- genKey
  signer <- frequency [(9, pure k), (1, genKey)]
  ht <- genHashType
  mode <- genMode
  verify <- frequency [(3, pure False), (1, pure True)]
  empty <- frequency [(12, pure False), (1, pure True)]
  let op = if verify then [TOp 0xad, TOp 0x51] else [TOp 0xac]
      sig = if empty then IData B.empty else ISig signer ht mode 0
  return (Snippet (TPush (IPub k) : op) [sig])

pkhSnip :: Gen Snippet
pkhSnip = do
  k <- genKey
  ht <- genHashType
  mode <- genMode
  return
    ( Snippet
        [ TOp 0x76,
          TOp 0xa9,
          TPush (IData (hash160 (pubBytes k))),
          TOp 0x88,
          TOp 0xac
        ]
        [ISig k ht mode 0, IPub k]
    )

-- | @OP_CHECKMULTISIG@ in both modes: the legacy one, whose dummy is empty
-- and signatures ECDSA, and the Schnorr one, whose dummy is a field of
-- bits that names the keys that sign.
multiSnip :: Gen Snippet
multiSnip = do
  n <- frequency [(8, choose (1, 3)), (1, pure 0), (1, elements [16, 20, 21])]
  keys <- vectorOf n genKey
  picks <- vectorOf n (frequency [(2, pure True), (1, pure False)])
  schnorrMode <- elements [False, True]
  ht <- genHashType
  wrongMode <- frequency [(12, pure False), (1, pure True)]
  verify <- frequency [(4, pure False), (1, pure True)]
  let signers = [k | (k, p) <- zip keys picks, p]
      m = length signers
      bits = foldl (.|.) (0 :: Integer) [2 ^ j | (j, p) <- zip [0 :: Int ..] picks, p]
      bitBytes = B.pack [fromInteger ((bits `div` (256 ^ b)) `mod` 256) | b <- [0 .. (n + 7) `div` 8 - 1]]
      mode = if schnorrMode /= wrongMode then Schnorr else Ecdsa
      dummy = if schnorrMode then IData bitBytes else IData B.empty
      op = if verify then [TOp 0xaf, TOp 0x51] else [TOp 0xae]
      sigs = [ISig k ht mode 0 | k <- signers]
  return
    ( Snippet
        ( [TPush (INum (toInteger m))]
            <> map (TPush . IPub) keys
            <> [TPush (INum (toInteger n))]
            <> op
        )
        (dummy : sigs)
    )

-- | @OP_CHECKDATASIG@: a signature of a message by a key.
dataSigSnip :: Gen Snippet
dataSigSnip = do
  KeyRef n c <- genKey
  signer <- frequency [(9, pure n), (1, choose (1, 8))]
  mode <- genMode
  m <- edgeLength >>= bytesOf
  m' <- frequency [(9, pure m), (1, bytesOf 3)]
  verify <- frequency [(3, pure False), (1, pure True)]
  let op = if verify then [TOp 0xbb, TOp 0x51] else [TOp 0xba]
  return (Snippet (TPush (IPub (KeyRef n c)) : op) [IDataSig signer mode m, IData m'])

hashSnip :: Gen Snippet
hashSnip = do
  (op, f) <-
    elements
      [ (0xa8, sha256Bytes),
        (0xa9, hash160),
        (0xaa, \b -> runPutS (serialize (doubleSHA256 b))),
        (0xa6, BA.convert . hashWith RIPEMD160),
        (0xa7, BA.convert . hashWith SHA1)
      ]
  pre <- frequency [(6, edgeLength), (1, elements [9999, 10000])] >>= bytesOf
  right <- frequency [(9, pure True), (1, pure False)]
  let d = f pre
      d' = if right then d else B.map (xor 1) d
  return (Snippet [TOp op, TPush (IData d'), TOp 0x87] [IData pre])

cltvSnip :: Gen Snippet
cltvSnip = do
  operand <-
    frequency
      [ (5, ILockTime <$> elements [-1, 0, 1]),
        (2, IHeight <$> elements [-1, 0, 1]),
        (1, ITime <$> elements [-1, 0, 1]),
        (2, INum <$> edgeNumber),
        (1, INonMinimal <$> choose (1, 100))
      ]
  return (Snippet [TPush operand, TOp 0xb1, TOp 0x75, TOp 0x51] [])

csvSnip :: Gen Snippet
csvSnip = do
  operand <-
    frequency
      [ (5, ISequence <$> elements [-1, 0, 1]),
        (2, INum <$> edgeNumber),
        (1, INum <$> elements [2 ^ (31 :: Int), 2 ^ (31 :: Int) + 5, 2 ^ (22 :: Int) + 1, -1])
      ]
  return (Snippet [TPush operand, TOp 0xb2, TOp 0x75, TOp 0x51] [])

-- | A number of any size up to the limit of 10,000 bytes of an item, most
-- of them small or near the sizes of the old limits.
genBig :: Gen Integer
genBig =
  frequency
    [ (5, choose (-16, 16)),
      (4, edgeNumber),
      (2, (\b s -> s * 2 ^ (8 * b :: Int)) <$> elements [8, 9, 16, 32, 255, 256] <*> elements [1, -1]),
      (1, (\b d -> 2 ^ (8 * b - 1 :: Int) + d) <$> elements [9999, 10000, 10001] <*> elements [-1, 0])
    ]

genNum :: Gen (Integer, Item)
genNum = do
  n <- genBig
  enc <- frequency [(12, pure INum), (1, pure INonMinimal)]
  return (n, enc n)

-- | Arithmetic on numbers of any size: division and remainder truncate
-- toward zero, as in C.
arithSnip :: Gen Snippet
arithSnip = do
  (a, ia) <- genNum
  (b, ib) <- genNum
  (c, ic) <- genNum
  kind <- choose (0 :: Int, 2)
  wrong <- frequency [(9, pure 0), (1, pure 1)]
  case kind of
    0 -> do
      (op, f) <-
        elements
          [ (0x8b, (+ 1)),
            (0x8c, subtract 1),
            (0x8f, negate),
            (0x90, abs),
            (0x91, \x -> if x == 0 then 1 else 0),
            (0x92, \x -> if x == 0 then 0 else 1)
          ]
      return (Snippet [TOp op, TPush (INum (f a + wrong)), TOp 0x9c] [ia])
    1 -> do
      (op, f) <-
        elements
          [ (0x93, (+)),
            (0x94, (-)),
            (0x95, (*)),
            (0x96, \x y -> if y == 0 then 0 else x `quot` y),
            (0x97, \x y -> if y == 0 then 0 else x `rem` y),
            (0x9a, \x y -> bool (x /= 0 && y /= 0)),
            (0x9b, \x y -> bool (x /= 0 || y /= 0)),
            (0x9c, \x y -> bool (x == y)),
            (0x9e, \x y -> bool (x /= y)),
            (0x9f, \x y -> bool (x < y)),
            (0xa0, \x y -> bool (x > y)),
            (0xa1, \x y -> bool (x <= y)),
            (0xa2, \x y -> bool (x >= y)),
            (0xa3, min),
            (0xa4, max)
          ]
      return (Snippet [TOp op, TPush (INum (f a b + wrong)), TOp 0x9c] [ia, ib])
    _ -> return (Snippet [TOp 0xa5, TPush (INum (bool (a >= b && a < c) + wrong)), TOp 0x9c] [ia, ib, ic])
  where
    bool x = if x then 1 else 0

-- | The opcodes of bytes, with their results where they are simple to
-- know, and otherwise only run (their failures are what is compared).
bytesSnip :: Gen Snippet
bytesSnip = do
  x <- frequency [(6, edgeLength), (1, elements [5000, 9999, 10000])] >>= bytesOf
  y <- frequency [(6, edgeLength), (1, elements [5000, 10000])] >>= bytesOf
  n <-
    frequency
      [ (4, choose (0, toInteger (B.length x))),
        (2, elements [-1, toInteger (B.length x) + 1, 0, 2 ^ (31 :: Int)]),
        (1, genBig)
      ]
  frequency
    [ (3, pure (Snippet [TOp 0x7e, TPush (IData (x <> y)), TOp 0x87] [IData x, IData y])),
      ( 3,
        pure
          ( let k = fromInteger (max 0 (min (toInteger (B.length x)) n))
             in Snippet
                  [ TOp 0x7f,
                    TPush (IData (B.drop k x)),
                    TOp 0x88,
                    TPush (IData (B.take k x)),
                    TOp 0x87
                  ]
                  [IData x, INum n]
          )
      ),
      (2, pure (Snippet [TOp 0xbc, TPush (IData (B.reverse x)), TOp 0x87] [IData x])),
      (2, pure (Snippet [TOp 0x80, TOp 0x82, TPush (INum n), TOp 0x9c] [IData (B.take 8 x), INum n])),
      (2, pure (Snippet [TOp 0x81, TOp 0x75, TOp 0x51] [IData x])),
      ( 2,
        ( \op ->
            Snippet
              [TOp op, TOp 0x75, TOp 0x51]
              [ IData x,
                IData (if B.length y == B.length x then y else B.take (B.length x) (y <> x))
              ]
        )
          <$> elements [0x84, 0x85, 0x86]
      ),
      (1, (\op -> Snippet [TOp op, TOp 0x75, TOp 0x51] [IData x, IData y]) <$> elements [0x84, 0x85, 0x86]),
      (2, (\op -> Snippet [TOp op, TOp 0x75, TOp 0x51] [IData x, INum n]) <$> elements [0x8d, 0x8e, 0x98, 0x99]),
      (1, (\op -> Snippet [TOp op, TOp 0x75, TOp 0x51] [INum n, INum (n `mod` 70)]) <$> elements [0x8d, 0x8e]),
      (1, pure (Snippet [TOp 0x83, TOp 0x75, TOp 0x51] [IData x]))
    ]

-- | The opcodes that read the transaction, with indices in and out of
-- range.
introSnip :: Gen Snippet
introSnip = do
  idx <- frequency [(5, choose (0, 2)), (2, elements [-1, 3, 5, 30, 2 ^ (31 :: Int), 2 ^ (63 :: Int)])]
  idxItem <- frequency [(9, pure (INum idx)), (1, pure (INonMinimal idx))]
  unary <- elements [0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3]
  nullary <- elements [0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5]
  frequency
    [ (4, pure (Snippet [TOp unary, TOp 0x75, TOp 0x51] [idxItem])),
      (3, pure (Snippet [TOp nullary, TOp 0x75, TOp 0x51] [])),
      (2, pure (Snippet [TPush idxItem, TOp unary, TPush idxItem, TOp unary, TOp 0x87] [])),
      (2, pure (Snippet [TOp 0xc0, TOp 0xc7, TOp 0xc1, TOp 0xaa, TOp 0x75, TOp 0x75, TOp 0x51] [])),
      (1, pure (Snippet [TOp 0xc3, TPush (INum idx), TOp 0x9c] []))
    ]

-- | A loop of May 2026: a count down to zero, with a body that may hash
-- or check signatures, near the budget of the input.
loopSnip :: Gen Snippet
loopSnip = do
  n <- frequency [(4, choose (0, 20)), (3, elements [40, 60, 80, 100, 150, 200, 400]), (1, elements [1000, 100000])]
  k <- choose (1, 8)
  mode <- genMode
  let m = B.pack [1, 2, 3]
      -- a signature check of a message in each round: signature checks
      -- against their density limit of relay and the limit of 3,000
      check = [TPush (IDataSig k mode m), TPush (IData m), TPush (IPub (KeyRef k True)), TOp 0xbb]
  body <-
    frequency
      [ (4, pure []),
        (2, pure [TOp 0x76, TOp 0xa8, TOp 0x75]),
        (1, pure [TOp 0x61, TOp 0x61]),
        (1, pure [TOp 0x76, TOp 0x7e, TOp 0x75]),
        (2, pure check)
      ]
  form <- frequency [(12, pure (0 :: Int)), (1, pure 1), (1, pure 2), (1, pure 3)]
  let counted = [TPush (INum n), TOp 0x65] <> body <> [TOp 0x8c, TOp 0x76, TOp 0x91, TOp 0x66, TOp 0x75, TOp 0x51]
  return $ case form of
    -- no OP_UNTIL
    1 -> Snippet [TPush (INum n), TOp 0x65, TOp 0x8c, TOp 0x75, TOp 0x51] []
    -- no OP_BEGIN
    2 -> Snippet [TOp 0x51, TOp 0x66, TOp 0x51] []
    -- a loop in a loop
    3 ->
      Snippet
        ( [TPush (INum (min n 20)), TOp 0x65]
            <> counted
            <> [ TOp 0x75,
                 TOp 0x8c,
                 TOp 0x76,
                 TOp 0x91,
                 TOp 0x66,
                 TOp 0x75,
                 TOp 0x51
               ]
        )
        []
    _ -> Snippet counted []

-- | A function of May 2026: defined, then invoked, with identifiers at
-- their edges, called before it is defined, defined twice, or calling
-- itself.
funcSnip :: Gen Snippet
funcSnip = do
  fid <-
    frequency
      [ (5, choose (0, 5)),
        (2, elements [-1, 16, 127, 128, 2 ^ (31 :: Int), 2 ^ (56 :: Int), 2 ^ (64 :: Int)])
      ]
  fidItem <- frequency [(8, pure (INum fid)), (1, pure (INonMinimal fid)), (1, IData <$> bytesOf 8)]
  arg <- choose (-5, 5)
  form <- frequency [(10, pure (0 :: Int)), (1, pure 1), (1, pure 2), (1, pure 3), (1, pure 4)]
  let body = B.pack [0x76, 0x93]
      define b = [TPush (IData b), TPush fidItem, TOp 0x89]
      invoke = [TPush fidItem, TOp 0x8a]
  return $ case form of
    -- invoked before it is defined
    1 -> Snippet (invoke <> [TOp 0x75, TOp 0x51]) [INum arg]
    -- defined twice
    2 -> Snippet (define body <> define body <> [TOp 0x51]) []
    -- calls itself
    3 -> Snippet (define (pushMinimal (scriptNum fid) <> B.singleton 0x8a) <> invoke <> [TOp 0x51]) []
    -- a body that leaves a branch open
    4 -> Snippet (define (B.pack [0x63, 0x51]) <> invoke <> [TOp 0x51]) [INum 1]
    _ -> Snippet (define body <> invoke <> [TPush (INum (2 * arg)), TOp 0x9c]) [INum arg]

ifSnip :: Int -> Gen Snippet
ifSnip depth = do
  sel <-
    frequency
      [ (4, pure (B.singleton 1)),
        (3, pure B.empty),
        (1, elements [B.singleton 2, B.pack [1, 0], B.singleton 0x80, B.pack [0, 0], B.singleton 0])
      ]
  a <- genSnippet (depth - 1)
  b <- genSnippet (depth - 1)
  notif <- frequency [(4, pure False), (1, pure True)]
  form <- frequency [(12, pure (0 :: Int)), (1, pure 1), (1, pure 2)]
  let truthy = B.any (/= 0) sel && not (B.last sel == 0x80 && B.all (== 0) (B.init sel))
      taken = truthy /= notif
      bItems = shiftSigs (sigOpCount a.sToks) b.sItems
      opIf = TOp (if notif then 0x64 else 0x63)
      toks = case form of
        1 -> [opIf] <> a.sToks <> [TOp 0x68, TOp 0x51]
        2 -> [opIf] <> a.sToks <> [TOp 0x67] <> b.sToks
        _ -> [opIf] <> a.sToks <> [TOp 0x67] <> b.sToks <> [TOp 0x68]
      items = (if taken then a.sItems else bItems) <> [IData sel]
  return (Snippet toks items)

stackSnip :: Gen Snippet
stackSnip = do
  x <- edgeLength >>= bytesOf
  y <- choose (0, 8) >>= bytesOf
  idx <- frequency [(4, choose (0, 1)), (1, elements [-1, 2, 3, 1000, 2 ^ (31 :: Int)])]
  frequency
    [ (2, pure (Snippet [TOp 0x82, TPush (INum (toInteger (B.length x))), TOp 0x88, TOp 0x75, TOp 0x51] [IData x])),
      (2, pure (Snippet [TOp 0x76, TOp 0x6b, TOp 0x6c, TOp 0x87] [IData x])),
      (2, (\op -> pickRoll op [IData x, IData y, INum idx]) <$> elements [0x79, 0x7a]),
      (2, shuffleSnip)
    ]

shuffleSnip :: Gen Snippet
shuffleSnip = do
  n <- choose (1, 5)
  items <- vectorOf n (IData <$> (choose (0, 4) >>= bytesOf))
  k <- choose (1, 6)
  ops <- vectorOf k (elements stackOps)
  let depth = foldl (\d (_, takes, gives) -> d - takes + gives) n ops
      drops = replicate (max 0 depth) (TOp 0x75)
  return (Snippet ([TOp o | (o, _, _) <- ops] <> drops <> [TOp 0x51]) items)
  where
    stackOps :: [(Word8, Int, Int)]
    stackOps =
      [ (0x76, 1, 2),
        (0x75, 1, 0),
        (0x7c, 2, 2),
        (0x7b, 3, 3),
        (0x78, 2, 3),
        (0x77, 2, 1),
        (0x7d, 2, 3),
        (0x6e, 2, 4),
        (0x6f, 3, 6),
        (0x70, 4, 6),
        (0x71, 6, 6),
        (0x72, 4, 4),
        (0x6d, 2, 0),
        (0x74, 0, 1),
        (0x82, 1, 2)
      ]

noiseSnip :: Gen Snippet
noiseSnip = do
  n <- choose (1, 3)
  ops <- vectorOf n (frequency noise)
  hidden <- frequency [(3, pure False), (1, pure True)]
  return $
    if hidden
      then Snippet ([TOp 0x00, TOp 0x63] <> map TOp ops <> [TOp 0x68, TOp 0x51]) []
      else Snippet (map TOp ops <> [TOp 0x51]) []
  where
    noise =
      [ (6, pure 0x61),
        (3, pure 0xab),
        (3, elements [0xb0, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9]),
        (1, elements [0x62, 0x50, 0xd4, 0xd5, 0x6a]),
        (1, elements [0xd6, 0xe0, 0xfe, 0xff, 0xbd, 0xbf])
      ]

bigSnip :: Gen Snippet
bigSnip = do
  n <- elements [520, 521, 9999, 10000, 10001]
  inScript <- elements [True, False]
  let d = B.replicate n 0x5a
  return $
    if inScript
      then Snippet [TPush (IData d), TOp 0x75, TOp 0x51] []
      else Snippet [TOp 0x82, TPush (INum (toInteger n)), TOp 0x88, TOp 0x75, TOp 0x51] [IData d]

-- | The limits of a script: the depth of the stacks and of the control
-- stack, the budget of operations and of hashing.
limitSnip :: Gen Snippet
limitSnip =
  frequency
    [ (2, deepStack <$> elements [997, 998, 999, 1000]),
      ( 2,
        ( \k ->
            Snippet
              ( replicate k (TOp 0x51)
                  <> replicate k (TOp 0x63)
                  <> [TOp 0x51]
                  <> replicate k (TOp 0x68)
              )
              []
        )
          <$> elements [99, 100, 101, 200]
      ),
      ( 2,
        ( \k ->
            Snippet
              ( [TOp 0x00]
                  <> replicate k (TOp 0xa8)
                  <> [TOp 0x75, TOp 0x51]
              )
              []
        )
          <$> elements [10, 20, 30, 50, 66, 67, 100]
      ),
      (1, (\k -> Snippet (replicate k (TOp 0x61) <> [TOp 0x51]) []) <$> elements [200, 201, 400, 1000])
    ]

genProgMut :: Prog -> Gen Prog
genProgMut p = do
  i <- choose (0, max 0 (length p.toks))
  op <-
    frequency
      [ (5, elements commonOps),
        (1, choose (0, 255))
      ]
  item <- frequency [(3, IData <$> (edgeLength >>= bytesOf)), (1, INum <$> genBig)]
  frequency
    [ (3, pure (withToks p (insertAt i (TOp op) p.toks))),
      (2, pure (withToks p (dropAt i p.toks))),
      (2, pure (withToks p (atIndex i (const (TOp op)) p.toks))),
      (2, pure (withStack p (insertAt i item p.stack))),
      (2, pure (withStack p (dropAt i p.stack))),
      (1, pure (withStack p (swapAt i p.stack))),
      (1, pure (withToks p (map nonMin p.toks))),
      ( 1,
        (\b -> withToks p (p.toks <> [TBytes b]))
          <$> elements
            [ B.singleton 0x4c,
              B.pack [0x05, 1, 2],
              B.pack [0x4d, 0xff]
            ]
      ),
      (1, pure (withToks p ([TOp 0xab] <> p.toks)))
    ]
  where
    nonMin = \case
      TPush (INum n) | n > 16 || n < -1 -> TPush (INonMinimal n)
      t -> t

-- | The opcodes a change of the grammar adds most: those of control and
-- of the stack, loops and functions.
commonOps :: [Word8]
commonOps = [0x61, 0x75, 0x76, 0x69, 0x87, 0xab, 0x00, 0x51, 0x63, 0x67, 0x68, 0xac, 0xae, 0x65, 0x66, 0x89, 0x8a]

withToks :: Prog -> [Tok] -> Prog
withToks p t = Prog t p.stack

withStack :: Prog -> [Item] -> Prog
withStack p s = Prog p.toks s

-- | An output of data, of one push of this many bytes.
nullData :: Int -> ByteString
nullData n = B.singleton 0x6a <> pushWith PushShortest (B.replicate n 0x5a)

-- | @OP_PICK@ or @OP_ROLL@ of the index on top of two items, then drops.
pickRoll :: Word8 -> [Item] -> Snippet
pickRoll op = Snippet [TOp op, TOp 0x75, TOp 0x6d, TOp 0x51]

-- | So many items that the stack reaches its limit, then a count of them.
deepStack :: Int -> Snippet
deepStack k = Snippet (replicate k (TOp 0x51) <> [TOp 0x74, TPush (INum (toInteger k)), TOp 0x9c]) []

{- Blocks -}

genBlock :: Gen BlockSpec
genBlock = do
  n <- frequency [(3, pure 1), (4, choose (2, 4)), (1, choose (5, 8)), (1, pure 0)]
  txs0 <- vectorOf n (genTx WholeBlock)
  txs <- mapM chain (zip [0 ..] txs0)
  cb <- genCb
  muts <- frequency [(6, pure []), (2, (: []) <$> genBlkMut), (1, vectorOf 2 genBlkMut)]
  return BlockSpec {txs, coinbase = cb, muts}
  where
    payBack tx = specOutputs (OutSpec VShare anyoneScript Nothing Nothing : tx.outputs) tx
    chain (k, tx)
      | k == (0 :: Int) = return (payBack tx)
      | otherwise = do
          spend <- frequency [(2, pure False), (1, pure True)]
          if spend
            then do
              t <- choose (0, k - 1)
              return (payBack (specInputs (InSpec (SPrev t 0) (SeqAbs 0xffffffff) [] : tx.inputs) tx))
            else return (payBack tx)

genCb :: Gen CbSpec
genCb = do
  heightForm <- frequency [(12, pure 0), (1, elements [1, 2, 3])]
  claimDelta <- frequency [(10, pure 0), (1, elements [1, -1, 100000])]
  padding <- frequency [(10, pure 2), (1, elements [0, 1, 96, 97, 98, 99, 100])]
  extra <- frequency [(10, pure []), (1, (: []) <$> genOutput)]
  return CbSpec {heightForm, claimDelta, padding, extra}

genBlkMut :: Gen BlkMut
genBlkMut =
  frequency
    [ (2, pure BBadRoot),
      (2, pure BDupLast),
      (2, BDupTx <$> choose (0, 5)),
      (2, pure BUnsorted),
      (2, BSwap <$> choose (0, 5) <*> choose (0, 5)),
      (1, pure BNoCoinbase),
      (1, pure BSecondCoinbase)
    ]

{- Shrinking -}

shrinkCaseOf :: Case -> [Case]
shrinkCaseOf = \case
  CTx t -> map CTx (shrinkTx t)
  CBlock b -> map CBlock (shrinkBlock b)

shrinkBlock :: BlockSpec -> [BlockSpec]
shrinkBlock b =
  [BlockSpec b.txs b.coinbase m | m <- dropOne b.muts]
    <> [BlockSpec t b.coinbase b.muts | t <- dropOne b.txs]
    <> [BlockSpec b.txs defaultCb b.muts | b.coinbase /= defaultCb]
    <> [BlockSpec t b.coinbase b.muts | t <- shrinkEach shrinkTx b.txs]

shrinkTx :: TxSpec -> [TxSpec]
shrinkTx t =
  [TxSpec t.version t.funds t.inputs t.outputs t.locktime t.fee p | p <- dropOne t.post]
    <> [specInputs i t | i <- dropOne t.inputs, not (null i)]
    <> [specOutputs o t | o <- dropOne t.outputs]
    <> [specInputs i t | i <- shrinkEach shrinkInput t.inputs]
    <> [TxSpec t.version f t.inputs t.outputs t.locktime t.fee t.post | f <- shrinkEach shrinkFund t.funds]
    <> [TxSpec 2 t.funds t.inputs t.outputs t.locktime t.fee t.post | t.version /= 2]
    <> [TxSpec t.version t.funds t.inputs t.outputs (LtAbs 0) t.fee t.post | t.locktime /= LtAbs 0]
    <> [TxSpec t.version t.funds t.inputs t.outputs t.locktime (FeeAbs 1000) t.post | t.fee /= FeeAbs 1000]

specInputs :: [InSpec] -> TxSpec -> TxSpec
specInputs i t = TxSpec t.version t.funds i t.outputs t.locktime t.fee t.post

specOutputs :: [OutSpec] -> TxSpec -> TxSpec
specOutputs o t = TxSpec t.version t.funds t.inputs o t.locktime t.fee t.post

shrinkInput :: InSpec -> [InSpec]
shrinkInput i =
  [InSpec i.source i.sequence m | m <- dropOne i.muts]
    <> [InSpec i.source (SeqAbs 0xffffffff) i.muts | i.sequence /= SeqAbs 0xffffffff]

shrinkFund :: Fund -> [Fund]
shrinkFund f = case f.lock of
  LScript w p ->
    [Fund f.value (LScript w p') f.token | p' <- shrinkProg p]
      <> [Fund f.value f.lock Nothing | isJust f.token]
  _ -> [Fund f.value f.lock Nothing | isJust f.token]

shrinkProg :: Prog -> [Prog]
shrinkProg p = [withToks p t | t <- dropOne p.toks] <> [withStack p s | s <- dropOne p.stack]

dropOne :: [a] -> [[a]]
dropOne xs = [take k xs <> drop (k + 1) xs | k <- [0 .. length xs - 1]]

shrinkEach :: (a -> [a]) -> [a] -> [[a]]
shrinkEach f xs = [take k xs <> [y] <> drop (k + 1) xs | (k, x) <- zip [0 ..] xs, y <- f x]
