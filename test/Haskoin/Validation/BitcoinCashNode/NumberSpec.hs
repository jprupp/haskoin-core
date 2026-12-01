{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE MultiWayIf #-}
{-# LANGUAGE PatternSynonyms #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The numbers of scripts against the vectors of @bigint_tests.cpp@ of
-- Bitcoin Cash Node 29.2.0, and their edges.
--
-- The node tests its class @BigInt@, a wrapper of GMP, with vectors of
-- OpenSSL (@bigint_*_tests.json@) and its own (@bigint_test_vectors.json@).
-- Here 'Integer' plays that part, so what is tested is what this library
-- adds: the encoding of a number on the stack, its range, and the opcodes
-- that compute with it. Each vector runs the opcode of its operation on the
-- interpreter. The operations that no opcode has are skipped by name below:
-- modular arithmetic, powers and square roots (@ModMul@, @ModExp@,
-- @ModSqrt@, @Exp@, which is why @bigint_mod_tests.json@ and
-- @bigint_exp_tests.json@ are not shipped), and the bitwise operations on
-- numbers and the increments of the C++ class (@&@, @|@, @^@, @&&@, @||@,
-- @<<@, @>>@, @++@, @--@ of @bigint_test_vectors.json@, whose
-- semantics are those of the class, not of an opcode).
module Haskoin.Validation.BitcoinCashNode.NumberSpec (spec) where

import Control.Monad (forM_, when)
import Data.Aeson qualified as A
import Data.Aeson.KeyMap qualified as KM
import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Int (Int64)
import Data.Maybe (fromMaybe)
import Data.Text qualified as T
import Data.Vector qualified as V
import Data.Word (Word8)
import Haskoin.Transaction.Common
import Haskoin.Util.Helpers (readTestFile)
import Haskoin.Validation.BitcoinCashNode.Interpreter
import Haskoin.Validation.BitcoinCashNode.Interpreter.Flags
import Haskoin.Validation.BitcoinCashNode.Interpreter.Metrics (emptyMetrics)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Number
import Haskoin.Validation.BitcoinCashNode.Interpreter.Opcode
import Haskoin.Validation.BitcoinCashNode.InterpreterSpec (creditingTx, spendingTx)
import Numeric (readHex)
import System.Environment (lookupEnv)
import System.FilePath ((</>))
import Test.Hspec

spec :: Spec
spec = do
  encodingSpec
  openSslSpec
  nodeVectorsSpec

-- | A context for opcodes that do not look at the transaction.
dummyContext :: TxContext
dummyContext =
  fromMaybe (error "context") (txContext (spendingTx B.empty (creditingTx B.empty 0)) [TxOut 0 B.empty])

-- | Run one opcode on a stack given top first, with upgrade 12 and no
-- limit of cost, and give the stack after it.
runOp :: Word8 -> [ByteString] -> Either ScriptError [ByteString]
runOp op stack =
  fst <$> evalScript flags dummyContext 0 metrics stack (B.singleton op)
  where
    flags = enableMay2025 .|. enableMay2026
    metrics = emptyMetrics {limits = Just (ScriptLimits maxBound maxBound)}

-- | The result of a binary opcode on two numbers, as the vectors expect
-- it: the result, or the error of the node.
binary :: Word8 -> Integer -> Integer -> Either ScriptError Integer
binary op a b = do
  out <- runOp op [encodeNumber b, encodeNumber a]
  case out of
    [x] -> decodeNumber False NumberSizeBigInt x
    _ -> Left ErrUnknown

-- | What the node computes, with its range.
expected :: Either ScriptError Integer -> Either ScriptError Integer
expected r = case r of
  Right n | not (inNumberRange True n) -> Left ErrInvalidNumberRangeBigInt
  other -> other

maxBig :: Integer
maxBig = 1 `shiftL` 79999 - 1

encodingSpec :: Spec
encodingSpec = describe "encoding" $ do
  it "encodes and decodes the boundaries of each range" $ do
    let cases =
          [ (0, ""),
            (1, "\x01"),
            (-1, "\x81"),
            (127, "\x7f"),
            (128, "\x80\x00"),
            (-128, "\x80\x80"),
            (255, "\xff\x00"),
            (-255, "\xff\x80"),
            (256, "\x00\x01"),
            (2 ^ (31 :: Int) - 1, "\xff\xff\xff\x7f"),
            (2 ^ (63 :: Int) - 1, "\xff\xff\xff\xff\xff\xff\xff\x7f"),
            (-(2 ^ (63 :: Int) - 1), "\xff\xff\xff\xff\xff\xff\xff\xff")
          ]
    forM_ cases $ \(n, bytes) -> do
      encodeNumber n `shouldBe` bytes
      decodeNumber True NumberSizeLegacy bytes `shouldBe` Right n
  it "takes 10,000 bytes at most, and 2^79999 - 1 at most" $ do
    B.length (encodeNumber maxBig) `shouldBe` 10000
    B.length (encodeNumber (maxBig + 1)) `shouldBe` 10001
    decodeNumber True NumberSizeBigInt (encodeNumber maxBig) `shouldBe` Right maxBig
    decodeNumber True NumberSizeBigInt (encodeNumber (negate maxBig)) `shouldBe` Right (negate maxBig)
    decodeNumber True NumberSizeBigInt (encodeNumber (maxBig + 1)) `shouldBe` Left ErrInvalidNumberRangeBigInt
    inNumberRange True maxBig `shouldBe` True
    inNumberRange True (maxBig + 1) `shouldBe` False
    inNumberRange False (2 ^ (63 :: Int) - 1) `shouldBe` True
    inNumberRange False (-(2 ^ (63 :: Int))) `shouldBe` False
  it "names the range of the size that was asked for" $ do
    decodeNumber True NumberSize5 "\x00\x00\x00\x00\x00\x01" `shouldBe` Left ErrInvalidNumberRange32Bit
    decodeNumber True NumberSizeLegacy (B.replicate 9 1) `shouldBe` Left ErrInvalidNumberRange64Bit
    decodeNumber True NumberSizeBigInt (B.replicate 10001 1) `shouldBe` Left ErrInvalidNumberRangeBigInt
  it "refuses a number that is not minimal, only when asked" $ do
    forM_ ["\x00", "\x80", "\x01\x00", "\x7f\x80", "\x00\x00\x80"] $ \bytes -> do
      decodeNumber True NumberSizeLegacy bytes `shouldBe` Left ErrMinimalNum
      isMinimallyEncoded NumberSizeLegacy bytes `shouldBe` False
    decodeNumber False NumberSizeLegacy "\x80" `shouldBe` Right 0
    decodeNumber False NumberSizeLegacy "\x01\x80" `shouldBe` Right (-1)
    forM_ ["\xff\x00", "\xff\x80", "\x80\x00"] $ \bytes ->
      isMinimallyEncoded NumberSizeLegacy bytes `shouldBe` True
  it "makes any string minimal as OP_BIN2NUM does" $ do
    minimallyEncode "" `shouldBe` ""
    minimallyEncode "\x00\x00\x00" `shouldBe` ""
    minimallyEncode "\x00\x00\x80" `shouldBe` ""
    minimallyEncode "\x01\x00\x00" `shouldBe` "\x01"
    minimallyEncode "\x01\x00\x80" `shouldBe` "\x81"
    minimallyEncode "\xff\x00\x00" `shouldBe` "\xff\x00"
    minimallyEncode "\xff\x00\x80" `shouldBe` "\xff\x80"
    minimallyEncode "\x05" `shouldBe` "\x05"
  it "computes with the range of the node at its edges" $ do
    binary OP_ADD maxBig 0 `shouldBe` Right maxBig
    binary OP_ADD maxBig 1 `shouldBe` Left ErrInvalidNumberRangeBigInt
    binary OP_SUB (negate maxBig) 1 `shouldBe` Left ErrInvalidNumberRangeBigInt
    binary OP_MUL maxBig (-1) `shouldBe` Right (negate maxBig)
    binary OP_DIV (-7) 2 `shouldBe` Right (-3)
    binary OP_MOD (-7) 2 `shouldBe` Right (-1)
    binary OP_MOD 7 (-2) `shouldBe` Right 1
    binary OP_DIV 1 0 `shouldBe` Left ErrDivByZero
    binary OP_MOD 1 0 `shouldBe` Left ErrModByZero
    binary OP_RSHIFTNUM (-1) 1 `shouldBe` Right (-1)
    binary OP_RSHIFTNUM (-3) 1 `shouldBe` Right (-2)
    binary OP_RSHIFTNUM 3 100000 `shouldBe` Right 0
    binary OP_RSHIFTNUM (-3) 2147483647 `shouldBe` Right (-1)
    binary OP_LSHIFTNUM 1 79998 `shouldBe` Right (1 `shiftL` 79998)
    binary OP_LSHIFTNUM 1 79999 `shouldBe` Left ErrInvalidNumberRangeBigInt
    binary OP_LSHIFTNUM 0 2147483647 `shouldBe` Right 0
    binary OP_LSHIFTNUM 1 (-1) `shouldBe` Left ErrInvalidBitShift

-- | A number of OpenSSL: hexadecimal, maybe with a minus sign.
hexNumber :: T.Text -> Integer
hexNumber t = case T.uncons t of
  Just ('-', rest) -> negate (hexNumber rest)
  _ -> case readHex (T.unpack t) of
    [(n, "")] -> n
    _ -> error ("bad hex " <> T.unpack t)

openSslSpec :: Spec
openSslSpec = describe "the vectors of OpenSSL in bigint_*_tests.json" $ do
  it "adds and subtracts as bigint_sum_tests.json says" $ do
    objs <- objects "bchn_bigint_sum_tests.json"
    length objs `shouldBe` 654
    forM_ objs $ \o -> do
      let (a, b, s) = (field o "A", field o "B", field o "Sum")
      binary OP_ADD a b `shouldBe` expected (Right s)
      binary OP_SUB s b `shouldBe` expected (Right a)
  it "multiplies and divides as bigint_mul_tests.json says" $ do
    objs <- objects "bchn_bigint_mul_tests.json"
    length objs `shouldBe` 603
    forM_ objs $ \o ->
      if
        | has o "Product" -> do
            binary OP_MUL (field o "A") (field o "B") `shouldBe` expected (Right (field o "Product"))
        | has o "Square" -> do
            binary OP_MUL (field o "A") (field o "A") `shouldBe` expected (Right (field o "Square"))
        | otherwise -> do
            let (a, b) = (field o "A", field o "B")
            binary OP_DIV a b `shouldBe` expected (Right (field o "Quotient"))
            binary OP_MOD a b `shouldBe` expected (Right (field o "Remainder"))
  it "shifts as bigint_shift_tests.json says" $ do
    objs <- objects "bchn_bigint_shift_tests.json"
    length objs `shouldBe` 702
    -- The one vector named "Rshift" is not read by the node either: it
    -- looks for "RShift".
    let ran = filter (not . flip has "Rshift") objs
    length ran `shouldBe` 701
    forM_ ran $ \o ->
      if
        | has o "LShift1" ->
            binary OP_LSHIFTNUM (field o "A") 1 `shouldBe` expected (Right (field o "LShift1"))
        | has o "LShift" ->
            binary OP_LSHIFTNUM (field o "A") (field o "N") `shouldBe` expected (Right (field o "LShift"))
        | otherwise ->
            binary OP_RSHIFTNUM (field o "A") (field o "N") `shouldBe` expected (Right (field o "RShift"))
  where
    objects f = do
      xs <- readTestFile f :: IO [A.Value]
      return [o | A.Object o <- xs]
    has o k = KM.member k o
    field o k = case KM.lookup k o of
      Just (A.String t) -> hexNumber t
      _ -> error ("no field " <> show k)

-- | @bigint_test_vectors.json@, 4.7 MB, from a checkout of the node.
nodeVectorsSpec :: Spec
nodeVectorsSpec = describe "bigint_test_vectors.json (HASKOIN_BCHN_SOURCE)" $ do
  it "computes as the vectors say, for every operation that has an opcode" $
    withVectors $ \o numbers -> do
      let ops =
            [ ("+", OP_ADD),
              ("-", OP_SUB),
              ("*", OP_MUL),
              ("/", OP_DIV),
              ("%", OP_MOD)
            ]
      forM_ ops $ \(name, op) -> do
        let tuples = triples o name
        length tuples `shouldBe` 1000
        forM_ tuples $ \(i, j, r) -> do
          let a = numbers V.! i
              b = numbers V.! j
              want
                | not (inNumberRange True a && inNumberRange True b) = Left ErrInvalidNumberRangeBigInt
                | r == A.String "exception" = Left (if op == OP_DIV then ErrDivByZero else ErrModByZero)
                | A.String t <- r = expected (Right (read (T.unpack t)))
                | otherwise = error "bad result"
          binary op a b `shouldBe` want
      let comparisons = triples o "<=>"
      length comparisons `shouldBe` 1000
      forM_ comparisons $ \(i, j, r) -> do
        let a = numbers V.! i
            b = numbers V.! j
            cmp = case r of
              A.Number c -> round c :: Int64
              _ -> error "bad comparison"
        when (inNumberRange True a && inNumberRange True b) $ do
          binary OP_LESSTHAN a b `shouldBe` Right (if cmp < 0 then 1 else 0)
          binary OP_NUMEQUAL a b `shouldBe` Right (if cmp == 0 then 1 else 0)
          binary OP_GREATERTHAN a b `shouldBe` Right (if cmp > 0 then 1 else 0)
  it "encodes every number of the vectors as the node does (scriptnum_checks)" $
    withVectors $ \_ numbers -> do
      length numbers `shouldBe` 2016
      forM_ numbers $ \n -> do
        let bytes = encodeNumber n
        if inNumberRange True n
          then do
            (B.length bytes <= 10000) `shouldBe` True
            decodeNumber True NumberSizeBigInt bytes `shouldBe` Right n
            let in64 = abs n <= 2 ^ (63 :: Int) - 1
            decodeNumber True NumberSizeLegacy bytes
              `shouldBe` (if in64 then Right n else Left ErrInvalidNumberRange64Bit)
          else do
            (B.length bytes > 10000) `shouldBe` True
            decodeNumber True NumberSizeBigInt bytes `shouldBe` Left ErrInvalidNumberRangeBigInt
  where
    withVectors act = do
      root <- lookupEnv "HASKOIN_BCHN_SOURCE"
      case root of
        Nothing -> pendingWith "set HASKOIN_BCHN_SOURCE to a checkout of Bitcoin Cash Node 29.2.0"
        Just dir -> do
          let path = dir </> "src" </> "test" </> "data" </> "bigint_test_vectors.json"
          o <- either error id <$> A.eitherDecodeFileStrict' path
          let numbers = case KM.lookup "numbers" o of
                Just (A.Array xs) -> V.fromList [read (T.unpack t) | A.String t <- V.toList xs]
                _ -> error "no numbers"
          act o (numbers :: V.Vector Integer)
    triples :: A.Object -> A.Key -> [(Int, Int, A.Value)]
    triples o k = case KM.lookup k o of
      Just (A.Array xs) ->
        [ (round i, round j, r)
        | A.Array t <- V.toList xs,
          [A.Number i, A.Number j, r] <- [V.toList t]
        ]
      _ -> error "no tuples"
