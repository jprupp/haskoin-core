{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE ImportQualifiedPost #-}

-- | The invariants of the validation code that no type carries, as
-- QuickCheck properties of the public functions: the opcode readers of
-- both interpreters take at least one byte and never more than is left,
-- and every loop over a script ends; the stacks of Bitcoin Cash keep their
-- depth equal to their length; the clamps of script numbers stay in their
-- range over the whole 'Integer' domain; a number is read only from bytes
-- within its size; 'toMoney' gives back its argument, in the money range;
-- each level of a merkle tree is half the one below it, rounded up.
--
-- @doc/validation/README.md@, section \"Invariants\", lists each with what
-- enforces it, type or property. The generators lean on the edges: push
-- opcodes with their lengths cut short, positions around the ends of a
-- script, and integers at each bound and one off it.
module Haskoin.Validation.InvariantSpec (spec) where

import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Int (Int32, Int64)
import Data.List.NonEmpty (NonEmpty (..))
import Data.List.NonEmpty qualified as NonEmpty
import Data.Word (Word8)
import Haskoin.Crypto.Hash (sha256)
import Haskoin.Validation.Amount (maxMoney, moneyRange, toMoney)
import Haskoin.Validation.BitcoinCashNode.Interpreter.Number qualified as Bchn
import Haskoin.Validation.BitcoinCashNode.Interpreter.Script qualified as BchnScript
import Haskoin.Validation.BitcoinCashNode.Interpreter.Stack qualified as Stack
import Haskoin.Validation.BitcoinCore.Interpreter.Number qualified as Core
import Haskoin.Validation.BitcoinCore.Interpreter.Script
  ( OpResult (..),
    findAndDelete,
    isPushOnly,
    readOp,
    walkOps,
  )
import Haskoin.Validation.Merkle (computeMerkleRoot, merkleLevelUp)
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck

spec :: Spec
spec = do
  describe "the reader of Bitcoin Core" coreReaderSpec
  describe "the reader of Bitcoin Cash" bchnReaderSpec
  describe "the stack of Bitcoin Cash" stackSpec
  describe "the numbers of scripts" numberSpec
  describe "amounts" amountSpec
  describe "the merkle tree" merkleSpec

-- | Bytes of a script, with push opcodes and their lengths, short or not,
-- more often than at random.
scriptBytes :: Gen ByteString
scriptBytes = B.pack . concat <$> listOf piece
  where
    piece =
      frequency
        [ (4, (: []) <$> arbitrary),
          (2, (\n -> [n]) <$> choose (1, 8)),
          (1, (\n -> [0x4c, n]) <$> choose (0, 6)),
          (1, (\n -> [0x4d, n, 0]) <$> choose (0, 6)),
          (1, (\n -> [0x4e, n, 0, 0, 0]) <$> choose (0, 6)),
          (1, (\o -> [o]) <$> elements [0x4c, 0x4d, 0x4e])
        ]

-- | A script, and a string of it to take out: a piece of the script, so
-- that it is often found.
scriptAndNeedle :: Gen (ByteString, ByteString)
scriptAndNeedle = do
  script <- scriptBytes
  start <- choose (0, B.length script)
  len <- choose (0, 4)
  needle <- oneof [pure (B.take len (B.drop start script)), B.pack <$> listOf (arbitrary :: Gen Word8)]
  pure (script, needle)

coreReaderSpec :: Spec
coreReaderSpec = do
  prop "readOp takes at least one byte and at most what is left, the data last" $
    forAll scriptBytes $ \bytes -> case readOp bytes of
      OpEnd -> property (B.null bytes)
      OpBad used -> counterexample (show used) (used >= 1 && used <= B.length bytes)
      OpNext _ pushed used ->
        counterexample (show (used, pushed)) $
          used >= 1
            && used <= B.length bytes
            && B.length pushed < used
            && pushed == B.drop (used - B.length pushed) (B.take used bytes)
  prop "walkOps ends in at most one step a byte, each step forward and inside" $
    forAll scriptBytes $ \bytes ->
      let step _ _ pc _ seen = Right (pc : seen)
          check end seen =
            let positions = reverse seen
             in counterexample (show positions) $
                  length positions <= B.length bytes
                    && and (zipWith (<) (0 : positions) positions)
                    && all (<= B.length bytes) (end : positions)
       in within 1000000 $ case walkOps (\s -> Right (B.length bytes, s)) (\p -> Right (p, [])) step bytes [] of
            Right (end, seen) -> check end seen
            Left () -> property False
  prop "isPushOnly ends" $
    forAll scriptBytes $ \bytes -> within 1000000 (isPushOnly bytes `seq` True)
  prop "findAndDelete ends, and takes out only whole copies" $
    forAll scriptAndNeedle $ \(script, needle) -> within 1000000 $
      let (n, left) = findAndDelete script needle
       in n >= 0
            && B.length left + n * B.length needle == B.length script
            && (n > 0 || left == script)

bchnReaderSpec :: Spec
bchnReaderSpec = do
  prop "getScriptOp moves forward and stays inside, the data before the next" $
    forAll scriptBytes $ \bytes -> forAll (choose (-2, B.length bytes + 2)) $ \pc ->
      let len = B.length bytes
       in counterexample (show (BchnScript.getScriptOp bytes pc)) $
            case BchnScript.getScriptOp bytes pc of
              BchnScript.ScriptEnd -> pc < 0 || pc >= len
              BchnScript.ScriptBad next -> pc >= 0 && pc < next && next <= len
              BchnScript.ScriptOp _ pushed next ->
                pc >= 0
                  && pc < next
                  && next <= len
                  && pc + B.length pushed < next
                  && pushed == B.drop (next - B.length pushed) (B.take next bytes)
  prop "scriptOps ends in at most one step a byte, the last not an opcode" $
    forAll scriptBytes $ \bytes -> within 1000000 $
      let steps = BchnScript.scriptOps bytes
          nexts = [next | BchnScript.ScriptOp _ _ next <- steps]
       in length steps <= B.length bytes + 1
            && and (zipWith (<) (0 : nexts) nexts)
            && case reverse steps of
              BchnScript.ScriptOp {} : _ -> False
              _ -> True
  prop "findAndDelete ends, and takes out only whole copies" $
    forAll scriptAndNeedle $ \(script, needle) -> within 1000000 $
      let (n, left) = BchnScript.findAndDelete script needle
       in n >= 0
            && B.length left + n * B.length needle == B.length script
            && (n > 0 || left == script)

-- | An operation on a stack, with how many items it needs.
data StackOp
  = Push ByteString
  | Pop
  | DropN Int
  | RemoveAt Int
  deriving (Show)

instance Arbitrary StackOp where
  arbitrary =
    frequency
      [ (4, Push . B.pack <$> listOf arbitrary),
        (2, pure Pop),
        (1, DropN <$> choose (-2, 6)),
        (1, RemoveAt <$> choose (-2, 6))
      ]

stackSpec :: Spec
stackSpec = do
  prop "the depth is the number of items after any sequence of operations" $
    \(start :: [[Word8]]) (ops :: [StackOp]) ->
      let go s [] = depthIsLength s
          go s (o : rest) = case apply s o of
            Left failed -> counterexample (show o) failed
            Right s' -> depthIsLength s .&&. go s' rest
       in go (Stack.fromList (map B.pack start)) ops
  prop "the readers answer Nothing exactly when the stack is too shallow" $
    \(items :: [[Word8]]) (i :: Int) ->
      let s = Stack.fromList (map B.pack items)
          d = Stack.depth s
       in conjoin
            [ (Stack.top s == Nothing) === (d < 1),
              (Stack.itemAt i s == Nothing) === (i < 1 || i > d),
              (Stack.peekN i s == Nothing) === (d < i),
              (fmap length (Stack.peekN i s)) === (if d < i then Nothing else Just (max 0 i))
            ]
  where
    depthIsLength s = Stack.depth s === length (Stack.toList s)
    -- Each operation, and how it must change the depth
    apply s o = case o of
      Push x -> exact (Stack.depth s + 1) (Stack.push x s)
      Pop -> case Stack.pop s of
        Nothing -> if Stack.depth s < 1 then Right s else Left (property False)
        Just (_, s') -> exact (Stack.depth s - 1) s'
      DropN n -> exact (if n <= 0 then Stack.depth s else max 0 (Stack.depth s - n)) (Stack.dropN n s)
      RemoveAt i -> case Stack.removeAt i s of
        Nothing -> if i < 0 || i >= Stack.depth s then Right s else Left (property False)
        Just (_, s') -> exact (Stack.depth s - 1) s'
    exact want s'
      | Stack.depth s' == want = Right s'
      | otherwise = Left (counterexample (show (want, Stack.depth s')) False)

-- | Integers at each bound of the fixed-width types and one off it, around
-- zero, and anywhere, also far outside any 64-bit range.
boundaryInteger :: Gen Integer
boundaryInteger =
  oneof
    [ arbitrary,
      (+) <$> elements bounds <*> choose (-2, 2),
      (\e s -> s * 2 ^ (e :: Int)) <$> choose (0, 200) <*> elements [-1, 1]
    ]
  where
    bounds =
      [ 0,
        toInteger (minBound :: Int32),
        toInteger (maxBound :: Int32),
        toInteger (minBound :: Int64),
        toInteger (maxBound :: Int64),
        maxMoney,
        2 ^ (64 :: Int)
      ]

clampTo :: Integer -> Integer -> Integer -> Integer
clampTo lo hi n = max lo (min hi n)

numberSpec :: Spec
numberSpec = do
  prop "numToInt of Bitcoin Core clamps to int32_t, exactly" $
    forAll (fromInteger . clampTo i64Min i64Max <$> boundaryInteger) $ \n ->
      toInteger (Core.numToInt n) === clampTo i32Min i32Max (toInteger n)
  prop "clampInt32 of Bitcoin Cash clamps to int32_t, exactly" $
    forAll boundaryInteger $ \n -> toInteger (Bchn.clampInt32 n) === clampTo i32Min i32Max n
  prop "toInt64Clamped of Bitcoin Cash clamps to int64_t, exactly" $
    forAll boundaryInteger $ \n -> toInteger (Bchn.toInt64Clamped n) === clampTo i64Min i64Max n
  prop "decodeNum reads only bytes within its size" $
    forAll ((,,) <$> arbitrary <*> arbitraryBoundedEnum <*> numberBytes) $ \(minimal, size, bytes) ->
      case Core.decodeNum minimal size bytes of
        Right _ -> property (B.length bytes <= Core.numSizeBytes size)
        Left _ -> property True
  prop "decodeNumber and checkNumberEncoding read only bytes within their size" $
    forAll ((,,) <$> arbitrary <*> arbitraryBoundedEnum <*> numberBytes) $ \(minimal, size, bytes) ->
      let fits = B.length bytes <= Bchn.numberSizeBytes size
       in conjoin
            [ either (const True) (const fits) (Bchn.decodeNumber minimal size bytes),
              either (const True) (const fits) (Bchn.checkNumberEncoding minimal size bytes)
            ]
  where
    i32Min = toInteger (minBound :: Int32)
    i32Max = toInteger (maxBound :: Int32)
    i64Min = toInteger (minBound :: Int64)
    i64Max = toInteger (maxBound :: Int64)
    -- Around each size of the nodes, and once over the largest
    numberBytes = do
      len <- frequency [(6, choose (0, 10)), (1, choose (9995, 10005))]
      B.pack <$> vectorOf len arbitrary

amountSpec :: Spec
amountSpec =
  prop "toMoney gives back its argument, exactly when it is in the money range" $
    forAll boundaryInteger $ \n -> case toMoney n of
      Just w -> property (toInteger w == n && n >= 0 && n <= maxMoney)
      Nothing -> property (not (moneyRange n))

merkleSpec :: Spec
merkleSpec = do
  prop "a level up is half the level, rounded up" $
    forAll (choose (1, 300)) $ \n ->
      let level = NonEmpty.fromList [sha256 (B.singleton (fromIntegral i)) | i <- [1 .. n :: Int]]
       in NonEmpty.length (fst (merkleLevelUp level)) === (n + 1) `div` 2
  prop "the root of a single leaf is the leaf, and any list has a root" $
    forAll (choose (0, 300)) $ \n ->
      let leaves = [sha256 (B.singleton (fromIntegral i)) | i <- [1 .. n :: Int]]
       in within 1000000 $ case leaves of
            [leaf] -> computeMerkleRoot leaves === (leaf, False)
            _ -> property (fst (computeMerkleRoot leaves) `seq` True)
  it "levels are never empty" $
    fst (merkleLevelUp (sha256 B.empty :| [])) `shouldSatisfy` (not . null)
