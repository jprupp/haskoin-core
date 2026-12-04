{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Network.Bloom
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The Bloom filters of BIP 37, as a data structure. A client of Haskoin
-- Store sends one to choose the transactions that its stream of events
-- tells it of, as a light client once sent one to a node: it builds the
-- filter with 'bloomCreate' and 'bloomInsert', and the server tests each
-- transaction with 'bloomRelevantUpdate'. The filter, its serialization and
-- its limits are those of BIP 37 and of the reference nodes, so that a
-- filter made for a node works here too.
--
-- The match takes the t'Network', because Bitcoin Cash Node does not match
-- as Bitcoin Core does:
--
-- * An output of Bitcoin Cash may carry tokens in front of its locking
--   script. The node matches the locking script only.
-- * The bare multisig that 'BloomUpdateP2PubKeyOnly' follows has at most 16
--   keys on Bitcoin Cash, each a direct push. On Bitcoin it has at most 20,
--   pushed in any way.
--
-- A network is one of Bitcoin Cash when its 'chain' is 'BitcoinCash'.
--
-- The messages that carry a filter between peers (@filterload@,
-- @filteradd@, @filterclear@) and the match of a whole block for a
-- @merkleblock@ are not here: the library does not speak to peers.
module Haskoin.Network.Bloom
  ( -- * Bloom Filters
    BloomFlags (..),
    BloomFilter (..),
    maxBloomSize,
    maxHashFuncs,
    maxFilterAddSize,
    bloomCreate,
    bloomInsert,
    bloomContains,
    isBloomValid,
    isBloomEmpty,
    isBloomFull,
    bloomRelevantUpdate,
    scriptPushData,
  )
where

import Control.Applicative ((<|>))
import Control.DeepSeq
import Control.Monad (guard, when)
import Data.Binary (Binary (..))
import Data.Bits
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Bytes.Get
import Data.Bytes.Put
import Data.Bytes.Serial
import Data.Foldable qualified as F
import Data.Hash.Murmur (murmur3)
import Data.Maybe (fromMaybe)
import Data.Sequence qualified as S
import Data.Serialize (Serialize (..))
import Data.Serialize qualified as Ser
import Data.Word
import GHC.Generics (Generic)
import Haskoin.Network.Common
import Haskoin.Network.Data (ChainFamily (..), Network (..))
import Haskoin.Script.CashToken (splitTokenData)
import Haskoin.Script.Common
import Haskoin.Transaction.Common
import Haskoin.Util.Marshal (encodeSerial)

-- | Largest filter that a node takes, in bytes. 20,000 items with fp rate
-- < 0.1% or 10,000 items and <0.0001%.
maxBloomSize :: Int
maxBloomSize = 36000

-- | Largest number of hash functions a filter may use.
maxHashFuncs :: Word32
maxHashFuncs = 50

-- | Largest data element that may be added to a loaded filter, in bytes, as
-- a node takes it in a @filteradd@ message. It is the largest element a
-- script can push (@MAX_SCRIPT_ELEMENT_SIZE@).
maxFilterAddSize :: Int
maxFilterAddSize = 520

ln2Squared :: Double
ln2Squared = 0.4804530139182014246671025263266649717305529515945455

ln2 :: Double
ln2 = 0.6931471805599453094172321214581765680755001343602552

-- | The bloom flags tell the one who tests transactions against a filter
-- how to update it with the outpoints of the transactions that match.
data BloomFlags
  = -- | never update
    BloomUpdateNone
  | -- | auto-update on all outputs
    BloomUpdateAll
  | -- | auto-update on pay-to-pubkey or pay-to-multisig (default)
    BloomUpdateP2PubKeyOnly
  deriving (Eq, Show, Read, Generic, NFData)

-- | Only the two low bits of the flags byte count, as with the
-- @BLOOM_UPDATE_MASK@ of Bitcoin Core. The value 3 means no update.
instance Serial BloomFlags where
  deserialize = go . (.&. 3) =<< getWord8
    where
      go 1 = return BloomUpdateAll
      go 2 = return BloomUpdateP2PubKeyOnly
      go _ = return BloomUpdateNone

  serialize f = putWord8 $ case f of
    BloomUpdateNone -> 0
    BloomUpdateAll -> 1
    BloomUpdateP2PubKeyOnly -> 2

instance Binary BloomFlags where
  get = deserialize
  put = serialize

instance Serialize BloomFlags where
  get = deserialize
  put = serialize

-- | A bloom filter is a probabilistic data structure that a client sends to
-- a server to filter the set of transactions that it hears of. Bloom
-- filters can have false positives but not false negatives. Some
-- transactions that pass the filter may not be relevant to the client. By
-- controlling the false positive rate, a client trades bandwidth for
-- privacy.
data BloomFilter = BloomFilter
  { -- | bloom filter data
    array :: !(S.Seq Word8),
    -- | number of hash functions for this filter
    functions :: !Word32,
    -- | hash function random nonce
    tweak :: !Word32,
    -- | bloom filter auto-update flags
    flags :: !BloomFlags
  }
  deriving (Eq, Show, Read, Generic, NFData)

-- | A filter with more than 'maxBloomSize' bytes or more than 'maxHashFuncs'
-- hash functions fails the parse, as Bitcoin Core refuses such a
-- @filterload@ message.
instance Serial BloomFilter where
  deserialize = do
    VarInt len <- deserialize
    when (len > fromIntegral maxBloomSize) $
      fail ("Bloom filter of " ++ show len ++ " bytes is too large")
    bytes <- getByteString (fromIntegral len)
    functions <- getWord32le
    when (functions > maxHashFuncs) $
      fail ("Bloom filter with " ++ show functions ++ " hash functions has too many")
    tweak <- getWord32le
    flags <- deserialize
    return BloomFilter {array = S.fromList (BS.unpack bytes), ..}

  serialize BloomFilter {..} = do
    putVarInt $ S.length array
    mapM_ putWord8 (F.toList array)
    putWord32le functions
    putWord32le tweak
    serialize flags

instance Binary BloomFilter where
  put = serialize
  get = deserialize

instance Serialize BloomFilter where
  put = serialize
  get = deserialize

-- | Build a bloom filter that will provide the given false positive rate when
-- the given number of elements have been inserted. The size is capped at
-- 'maxBloomSize' and the number of hash functions at 'maxHashFuncs'. A filter
-- built for many more elements than fit in 'maxBloomSize' gets zero hash
-- functions and then matches everything, as in Bitcoin Core.
--
-- The function is total. The rate is a probability between 0 and 1, and the
-- reference nodes give no value outside of that (the conversion they make is
-- undefined in C++), so the arguments are read by what they ask for:
--
-- * No element, or a count below 0, or a rate of 1 or more: nothing has to
--   be told apart, so the result is the filter of no bytes, which matches
--   everything. A caller with a wrong argument then hears of every
--   transaction and misses none.
-- * A rate of 0 or less, or one that is not a number: the largest filter,
--   which is the nearest a filter comes to no false positive.
bloomCreate ::
  -- | number of elements
  Int ->
  -- | false positive rate
  Double ->
  -- | random nonce (tweak) for the hash function
  Word32 ->
  -- | bloom filter flags
  BloomFlags ->
  -- | bloom filter
  BloomFilter
bloomCreate numElem fpRate =
  BloomFilter (S.replicate bloomSize 0) numHashF
  where
    -- Bloom filter size in bytes. The guards come before any conversion of
    -- a number that is negative, infinite or not a number.
    bloomSize
      | numElem <= 0 || fpRate >= 1 = 0
      | fpRate > 0 = truncate $ min a b / 8
      | otherwise = maxBloomSize
    -- Suggested size in bits
    a = -1 / ln2Squared * fromIntegral numElem * log fpRate
    -- Maximum size in bits
    b = fromIntegral $ maxBloomSize * 8
    numHashF
      | numElem <= 0 = 0
      | otherwise = truncate $ min c (fromIntegral maxHashFuncs)
    -- Suggested number of hash functions. The bits per element are divided
    -- as integers first, as in the constructor of CBloomFilter in Bitcoin
    -- Core, so that both pick the same number.
    c = fromIntegral ((bloomSize * 8) `div` numElem) * ln2

bloomHash :: BloomFilter -> Word32 -> ByteString -> Word32
bloomHash b hashNum bs =
  murmur3 seed bs `mod` (fromIntegral (S.length (b.array)) * 8)
  where
    seed = hashNum * 0xfba4c795 + b.tweak

-- | Bit positions that the hash functions of a filter map some data to. There
-- are as many as the filter has hash functions. The filter must have bytes.
bloomBits :: BloomFilter -> ByteString -> [Word32]
bloomBits b bs =
  map (\i -> bloomHash b i bs) (take (fromIntegral b.functions) [0 ..])

-- | Insert arbitrary data into a bloom filter. Returns the new bloom filter
-- containing the new data. A filter of no bytes stays as it is, and so does
-- a filter with no hash functions.
bloomInsert ::
  -- | Original bloom filter
  BloomFilter ->
  -- | New data to insert
  ByteString ->
  -- | Bloom filter containing the new data
  BloomFilter
bloomInsert b bs
  | S.null b.array = b
  | otherwise = b {array = foldl' setBit' b.array (bloomBits b bs)}
  where
    setBit' s i =
      S.adjust
        (.|. bit (fromIntegral (7 .&. i)))
        (fromIntegral $ i `shiftR` 3)
        s

-- | Tests if some arbitrary data matches the filter. This can be either because
-- the data was inserted into the filter or because it is a false positive. A
-- filter of no bytes, and a filter with no hash functions, match everything.
-- A filter that has bytes and hash functions and no bit set matches nothing:
-- that is the filter for which 'isBloomEmpty' is the right question.
bloomContains ::
  -- | Bloom filter
  BloomFilter ->
  -- | Data that will be checked against the given bloom filter
  ByteString ->
  -- | Returns True if the data matches the filter
  Bool
bloomContains b bs
  | S.null b.array = True
  | otherwise = all isSet (bloomBits b bs)
  where
    -- 'bloomBits' gives bits below the size of the filter, so each byte is
    -- there: a bit past the filter is a broken invariant, not a bit unset
    isSet i = case S.lookup (fromIntegral $ i `shiftR` 3) b.array of
      Just byte -> byte .&. bit (fromIntegral (7 .&. i)) /= 0
      Nothing -> error ("bloomContains: bloomBits gave the bit " <> show i <> ", past the filter")

-- | Data elements pushed by a script, in order, without the empty ones. The
-- scan stops at the first byte sequence that is not a valid operation, as
-- @GetOp@ does in Bitcoin Core, and keeps the elements found before it.
scriptPushData :: ByteString -> [ByteString]
scriptPushData = either (const []) id . runGetS pushes
  where
    pushes :: Ser.Get [ByteString]
    pushes = do
      done <- isEmpty
      if done
        then return []
        else do
          op <- (Just <$> deserialize) <|> return Nothing
          case op of
            Nothing -> return []
            Just (OP_PUSHDATA d _)
              | not (BS.null d) -> (d :) <$> pushes
            Just _ -> pushes

-- | Tells whether a transaction is relevant to a filter, and updates the
-- filter, as @CBloomFilter::IsRelevantAndUpdate@ does in the node of the
-- network (Bitcoin Core, or Bitcoin Cash Node on a network with a fork id)
-- and as BIP 37 specifies. A transaction is relevant when the filter
-- contains:
--
-- 1. its hash, or
-- 2. a data element pushed by one of its output scripts, or
-- 3. an outpoint that one of its inputs spends, or
-- 4. a data element pushed by one of its input scripts.
--
-- The result is 'Nothing' for a transaction that is not relevant, and
-- otherwise the filter. For each output that matches, its outpoint is
-- inserted according to the flags: always with 'BloomUpdateAll', only for
-- pay-to-pubkey and bare multisig outputs with 'BloomUpdateP2PubKeyOnly', and
-- never with 'BloomUpdateNone'. This lets a later transaction that spends the
-- output match through rule 3. As in the nodes, the inputs are looked at
-- only when neither the hash nor an output matched.
--
-- Pay-to-pubkey and multisig are told by the shape of the script, as
-- @Solver@ does in the node: a key is any push of 33 bytes that starts
-- with 02 or 03, or of 65 bytes that starts with 04, 06 or 07. It does not
-- have to be a point of the curve. A multisig has from 1 to 20 keys on
-- Bitcoin, pushed in any way. On Bitcoin Cash it has from 1 to 16 keys, and
-- each is a direct push. Non-standard scripts are scanned like any other. A
-- filter of no bytes matches every transaction and gets no outpoints.
--
-- On Bitcoin Cash the output script is the locking script alone: the tokens
-- that an output may carry in front of it are not matched. A field that
-- starts with the token prefix byte and has no well-formed prefix is a
-- locking script as a whole, as the node reads it.
--
-- This is the test for one transaction. On Bitcoin Cash a fold of it over
-- the transactions of a block does not give the answer of the node, which
-- reads the outputs of the whole block before the inputs, since a
-- transaction may stand before the one it spends there.
bloomRelevantUpdate ::
  -- | the network, which selects the rules of its reference node
  Network ->
  -- | Bloom filter
  BloomFilter ->
  -- | transaction to test
  Tx ->
  -- | the filter, updated, when the transaction is relevant
  Maybe BloomFilter
bloomRelevantUpdate net b tx
  | found = Just updated
  | matchInputs b tx = Just b
  | otherwise = Nothing
  where
    (found, updated) = matchOutputs net b tx

-- | Does the network follow the rules of Bitcoin Cash Node? It does when its
-- 'chain' is 'BitcoinCash'.
cashRules :: Network -> Bool
cashRules net = net.chain == BitcoinCash

-- | The first half of the match, @MatchAndInsertOutputs@ in Bitcoin Cash
-- Node: does the filter contain the hash of the transaction, or a data
-- element of one of its output scripts? The filter comes back with the
-- outpoints that the flags ask for.
matchOutputs :: Network -> BloomFilter -> Tx -> (Bool, BloomFilter)
matchOutputs net b tx
  -- a shortcut: a filter of no bytes contains every hash and takes no insert
  | S.null b.array = (True, b)
  | otherwise = (hashFound || outputFound, updated)
  where
    hash = txHash tx
    hashFound = bloomContains b (encodeSerial hash)
    (outputFound, updated) = foldl' step (False, b) (zip [0 ..] tx.outputs)
    step :: (Bool, BloomFilter) -> (Word32, TxOut) -> (Bool, BloomFilter)
    step (f, cur) (i, out)
      | any (bloomContains cur) (scriptPushData script) =
          (True, addOutpoint cur i script)
      | otherwise = (f, cur)
      where
        script = lockingScript net out
    addOutpoint :: BloomFilter -> Word32 -> ByteString -> BloomFilter
    addOutpoint cur i script =
      case b.flags of
        BloomUpdateAll -> bloomInsert cur (outpoint i)
        BloomUpdateP2PubKeyOnly
          | paysToKeys net script -> bloomInsert cur (outpoint i)
        _ -> cur
    outpoint i = encodeSerial OutPoint {hash = hash, index = i}

-- | The second half of the match, @MatchInputs@ in Bitcoin Cash Node: does
-- the filter contain an outpoint that the transaction spends, or a data
-- element of one of its input scripts? The filter does not change.
matchInputs :: BloomFilter -> Tx -> Bool
matchInputs b tx = any inputMatches tx.inputs
  where
    inputMatches :: TxIn -> Bool
    inputMatches input =
      bloomContains b (encodeSerial input.outpoint)
        || any (bloomContains b) (scriptPushData input.script)

-- | The locking script of an output, which is what the filter is tested
-- against. On Bitcoin it is the script field. On Bitcoin Cash the token
-- prefix is taken off, and a field whose prefix is not well formed is all
-- locking script, as @UnwrapScriptPubKey@ leaves it in Bitcoin Cash Node.
lockingScript :: Network -> TxOut -> ByteString
lockingScript net out
  | cashRules net = either (const out.script) snd (splitTokenData out.script)
  | otherwise = out.script

-- | Is the script pay-to-pubkey or bare multisig, as @Solver@ classifies them
-- in the node of the network (@MatchPayToPubkey@ and @MatchMultisig@)? Keys
-- are tested by size and first byte only.
--
-- The two nodes have the same pay-to-pubkey and not the same multisig.
-- Bitcoin Core takes up to 20 keys (@MAX_PUBKEYS_PER_MULTISIG@), with a
-- number above 16 written as a push of one byte, and a key pushed in any
-- way. Bitcoin Cash Node takes the numbers 'OP_1' to 'OP_16' only, and a key
-- as a direct push only.
paysToKeys :: Network -> ByteString -> Bool
paysToKeys net script = payToPubkey || multisig
  where
    opCheckSig = 0xac
    payToPubkey =
      or
        [ BS.length script == size + 2
            && BS.take 1 script == BS.singleton (fromIntegral size)
            && BS.takeEnd 1 script == BS.singleton opCheckSig
            && validKeySize (BS.take size (BS.drop 1 script))
        | size <- [65, 33]
        ]
    multisig =
      case runGetS deserialize script :: Either String Script of
        Right (Script (m : rest)) ->
          case span isKey rest of
            (keys, [n, OP_CHECKMULTISIG]) -> fromMaybe False $ do
              required <- keyCount m
              total <- keyCount n
              return (required <= total && total == length keys)
            _ -> False
        _ -> False
    cash = cashRules net
    maxKeys = if cash then 16 else 20
    -- 'scriptNumber' gives no number below 1
    keyCount op = do
      count <- scriptNumber op
      guard (count <= maxKeys)
      return count
    isKey (OP_PUSHDATA bs kind) = validKeySize bs && (not cash || kind == OPCODE)
    isKey _ = False

-- | @CPubKey::ValidSize@ of Bitcoin Core: 33 bytes after 02 or 03, 65 bytes
-- after 04, 06 or 07.
validKeySize :: ByteString -> Bool
validKeySize key =
  case BS.uncons key of
    Just (prefix, _)
      | prefix == 2 || prefix == 3 -> BS.length key == 33
      | prefix == 4 || prefix == 6 || prefix == 7 -> BS.length key == 65
    _ -> False

-- | The number that a script operation stands for in a multisig template,
-- as @GetScriptNumber@ reads it in Bitcoin Core: 'OP_1' to 'OP_16', or a
-- minimal push of one byte for 17 and above. It is never below 1.
scriptNumber :: ScriptOp -> Maybe Int
scriptNumber op =
  case op of
    OP_PUSHDATA bs OPCODE
      | [b] <- BS.unpack bs, b > 16 && b < 0x80 -> Just (fromIntegral b)
    OP_PUSHDATA {} -> Nothing
    OP_0 -> Nothing
    OP_1NEGATE -> Nothing
    _ -> do
      bs <- pushOpData op
      case BS.unpack bs of
        [b] -> return (fromIntegral b)
        _ -> Nothing

-- | Returns True if no bit of the filter is set (all bytes are 0x00). Such a
-- filter matches nothing, with two exceptions that match everything: a
-- filter of no bytes, for which this is True too, and a filter with no hash
-- functions. Ask 'bloomContains' what a filter matches.
isBloomEmpty :: BloomFilter -> Bool
isBloomEmpty b = all (== 0x00) $ F.toList b.array

-- | Returns True if every bit of the filter is set (all bytes are 0xff).
-- Such a filter matches everything. It is True for a filter of no bytes
-- too, which also matches everything. A filter with no hash functions
-- matches everything whatever its bits are, so it may not be full.
isBloomFull :: BloomFilter -> Bool
isBloomFull b = all (== 0xff) $ F.toList b.array

-- | Tests if a given bloom filter is valid.
isBloomValid ::
  -- | Bloom filter to test
  BloomFilter ->
  -- | True if the given filter is valid
  Bool
isBloomValid BloomFilter {..} =
  S.length array <= maxBloomSize && functions <= maxHashFuncs
