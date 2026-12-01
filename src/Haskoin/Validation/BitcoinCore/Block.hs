{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCore.Block
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The rules of a Bitcoin block, as Bitcoin Core 32.1 has them, the scripts
-- of its inputs included, and the bookkeeping of the coins that a block
-- spends and makes.
--
-- = Four passes, as in the node
--
-- * 'checkBlock' (@CheckBlock@): what a block must be on its own: its
--   Merkle root, its size, one coinbase and first, each transaction
--   ('checkTransaction'), the legacy signature operations.
-- * 'contextualCheckBlock' (@ContextualCheckBlock@): what it must be at its
--   place in the chain: final transactions, the height in the coinbase
--   (BIP 34), the witness commitment (BIP 141), the weight.
-- * 'connectBlock' (the parts of @Chainstate::ConnectBlock@ that run no
--   script): BIP 30, the inputs ('checkTxInputs'), the relative lock times,
--   the signature operation cost, and what the coinbase may claim.
-- * The script of every input, with 'consensusFlags' ('blockScriptChecks',
--   'runScriptChecks').
--
-- 'validateBlock' runs the four in the order of the node
-- (@TestBlockValidity@), so that the first refusal is the one that the node
-- gives. Its result holds what the caller needs next: the coins spent and
-- made, to update its set of coins and to undo the block, and the fees.
--
-- = The order of a script failure
--
-- A node with more than one core (the default, @-par=0@) hands the script
-- checks to a queue of threads as its loop over the transactions goes, and
-- asks for their verdict only after the loop and the check of the coinbase
-- value: any other refusal of the block, in any of its transactions, comes
-- first, and a script failure is reported last. This module follows that
-- order. Among several failing scripts, the threads of the node report
-- whichever fails first in time; this module reports the first in the order
-- of the block. A node run with one thread (@-par=1@) checks the scripts of
-- each transaction inline instead, so that a script failure comes before
-- the refusals of later transactions and of the coinbase value: the
-- verdict, valid or not, is the same, and only the reason given for a block
-- that breaks two rules can differ.
--
-- = Scripts in parallel, and scripts already checked
--
-- 'validateBlock' runs the scripts one after the other. A caller that wants
-- them on several cores calls 'validateBlockWithoutScripts', takes the
-- checks with 'blockScriptChecks', evaluates them in parallel as
-- t'ScriptCheck' explains, and hands them to 'runScriptChecks'. A caller
-- with a mempool, which verified the scripts of its transactions when it
-- took them (with 'consensusFlags', as
-- 'Haskoin.Validation.BitcoinCore.Policy.acceptTransaction' does), passes
-- their witness ids to 'validateBlockSkipping', which skips them as the
-- script cache of the node does.
--
-- = Headers
--
-- The rules of the header (proof of work, difficulty, time, version) are
-- those of "Haskoin.Block.Headers", which a caller applies to the header
-- first. Nothing here checks them again.
--
-- = Below the anchor
--
-- A block below the anchor of the network (see @doc\/validation\/README.md@)
-- is not validated: 'applyBlock' checks its Merkle root, so that its
-- transactions are those its header commits to, and does the bookkeeping
-- of its coins.
module Haskoin.Validation.BitcoinCore.Block
  ( -- * Errors
    BlockError (..),
    BlockValidationResult (..),
    blockResult,

    -- * The Merkle trees
    computeMerkleRoot,
    blockMerkleRoot,
    blockWitnessMerkleRoot,
    checkMerkleRoot,
    witnessCommitmentIndex,
    checkWitnessMalleation,
    isBlockMutated,

    -- * Sizes
    blockStrippedSize,
    blockTotalSize,
    blockWeight,

    -- * The passes of the node
    checkBlock,
    contextualCheckBlock,
    coinbaseHeightPrefix,
    connectBlock,
    blockSubsidy,
    bip30Enforced,
    isBip30Repeat,
    bip34ImpliesBip30Limit,

    -- * Results
    BlockCoins (..),
    BlockResult (..),

    -- * The whole block
    validateBlock,
    validateBlockSkipping,
    validateBlockWithoutScripts,

    -- * Scripts
    blockScriptChecks,
    runScriptChecks,

    -- * Below the anchor
    applyBlock,
  )
where

import Control.Monad (foldM, unless, when)
import Data.Bits (shiftR, (.&.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.HashMap.Strict qualified as HashMap
import Data.HashSet (HashSet)
import Data.HashSet qualified as HashSet
import Data.Maybe (isJust, isNothing)
import Data.Word (Word32, Word64, Word8)
import Haskoin.Block.Common (Block (..), BlockHash, BlockHeader (..), BlockHeight, headerHash)
import Haskoin.Block.Headers (computeSubsidy)
import Haskoin.Block.Merkle (hash2)
import Haskoin.Crypto.Hash (Hash256, doubleSHA256)
import Haskoin.Network.Data (Network (..))
import Haskoin.Transaction.Common
  ( OutPoint (..),
    Tx (..),
    TxIn (..),
    TxOut (..),
    TxHash (..),
    hasWitness,
    nullOutPoint,
    txHash,
    txWitnessHash,
  )
import Haskoin.Validation.BitcoinCore.Interpreter (consensusFlags)
import Haskoin.Validation.BitcoinCore.Transaction
import Haskoin.Validation.Amount (toMoney)
import Haskoin.Validation.Common (ChainContext (..), Utxo (..), UtxoView)

-- | Why the node refuses a block. Each constructor is one reject string of
-- Bitcoin Core 32.1 ('rejectReason'). A script that fails is
-- 'BlockTx' with 'BlockScriptVerifyFlagFailed', whose string is
-- @block-script-verify-flag-failed (...)@, as in the node.
data BlockError
  = -- | @bad-txnmrklroot@: the Merkle root of the transactions is not that of
    -- the header
    BadTxnMrklRoot
  | -- | @bad-txns-duplicate@: the Merkle tree pairs two equal hashes, so that
    -- another list of transactions has the same root (CVE-2012-2459)
    BadTxnsDuplicate
  | -- | @bad-blk-length@: no transaction, or too many, or too large without
    -- witness
    BadBlkLength
  | -- | @bad-cb-missing@: the first transaction is not a coinbase
    BadCbMissing
  | -- | @bad-cb-multiple@: a transaction after the first is a coinbase
    BadCbMultiple
  | -- | a transaction of the block breaks a rule of transactions; the
    -- reject string is that of the transaction, as in the node. With the id
    -- of the transaction.
    BlockTx !TxHash !TxError
  | -- | @bad-blk-sigops@: too many signature operations: the legacy ones of
    -- @CheckBlock@, or the whole cost of @ConnectBlock@
    BadBlkSigOps
  | -- | @bad-txns-nonfinal@: a transaction whose lock time
    -- (@ContextualCheckBlock@) or relative lock time (@ConnectBlock@) has
    -- not passed, with its id
    BadTxnsNonFinal !TxHash
  | -- | @bad-cb-height@: the input script of the coinbase does not start
    -- with the height of the block (BIP 34)
    BadCbHeight
  | -- | @bad-witness-nonce-size@: the witness of the coinbase is not one
    -- item of 32 bytes, with a witness commitment
    BadWitnessNonceSize
  | -- | @bad-witness-merkle-match@: the witness commitment is not that of
    -- the witnesses of the block
    BadWitnessMerkleMatch
  | -- | @unexpected-witness@: a witness in a block with no witness
    -- commitment
    UnexpectedWitness
  | -- | @bad-blk-weight@: the block weighs more than 'maxBlockWeight'
    BadBlkWeight
  | -- | @bad-txns-BIP30@: a transaction makes an output that is already
    -- unspent in the chain (BIP 30)
    BadTxnsBip30
  | -- | @bad-txns-accumulated-fee-outofrange@: the fees together out of
    -- 'moneyRange'
    BadTxnsAccumulatedFeeOutOfRange
  | -- | @bad-cb-amount@: the coinbase claims more than the subsidy and the
    -- fees, with what it claims and the limit
    BadCbAmount !Integer !Integer
  deriving (Eq, Show)

-- | The class of a failure (@BlockValidationResult@ of
-- @consensus\/validation.h@): whether the block breaks the rules, or its
-- content does not match what the header commits to, which may be the
-- fault of whoever sent it and not of the block.
data BlockValidationResult
  = -- | invalid by the rules of the chain
    BlockConsensus
  | -- | known to be invalid, reason not kept
    BlockCachedInvalid
  | -- | invalid proof of work or time
    BlockInvalidHeader
  | -- | the content does not match what the proof of work commits to
    BlockMutated
  | -- | the parent is not known
    BlockMissingPrev
  | -- | the parent is invalid
    BlockInvalidPrev
  | -- | the time is too far in the future
    BlockTimeFuture
  | -- | the header may be on a chain of too little work
    BlockHeaderLowWork
  deriving (Eq, Show, Enum, Bounded)

instance RejectReason BlockError where
  rejectReason e = case e of
    BadTxnMrklRoot -> "bad-txnmrklroot"
    BadTxnsDuplicate -> "bad-txns-duplicate"
    BadBlkLength -> "bad-blk-length"
    BadCbMissing -> "bad-cb-missing"
    BadCbMultiple -> "bad-cb-multiple"
    BlockTx _ t -> rejectReason t
    BadBlkSigOps -> "bad-blk-sigops"
    BadTxnsNonFinal _ -> "bad-txns-nonfinal"
    BadCbHeight -> "bad-cb-height"
    BadWitnessNonceSize -> "bad-witness-nonce-size"
    BadWitnessMerkleMatch -> "bad-witness-merkle-match"
    UnexpectedWitness -> "unexpected-witness"
    BadBlkWeight -> "bad-blk-weight"
    BadTxnsBip30 -> "bad-txns-BIP30"
    BadTxnsAccumulatedFeeOutOfRange -> "bad-txns-accumulated-fee-outofrange"
    BadCbAmount _ _ -> "bad-cb-amount"

-- | The class of a refusal, as the node gives it.
blockResult :: BlockError -> BlockValidationResult
blockResult e = case e of
  BadTxnMrklRoot -> BlockMutated
  BadTxnsDuplicate -> BlockMutated
  BadWitnessNonceSize -> BlockMutated
  BadWitnessMerkleMatch -> BlockMutated
  UnexpectedWitness -> BlockMutated
  _ -> BlockConsensus

-- | @ComputeMerkleRoot@ of @consensus\/merkle.cpp@: the root of a Merkle
-- tree, and whether some level pairs two equal hashes (which is how a
-- list with a repeated tail can have the root of a shorter one,
-- CVE-2012-2459). The last hash of a level of odd length is paired with
-- itself, and that pair does not count. The root of no leaf is zero.
--
-- The library has 'Haskoin.Block.Merkle.buildMerkleRoot', which refuses a
-- mutated tree without its root; the node tells a root that does not match
-- from a mutated tree, with two reject strings, so both are needed here.
computeMerkleRoot :: [Hash256] -> (Hash256, Bool)
computeMerkleRoot [] = (zeroHash, False)
computeMerkleRoot leaves = go leaves False
  where
    go [root] mutated = (root, mutated)
    go level mutated = go (pairUp level) (mutated || equalPair level)
    -- each step halves a level of two or more, so the recursion ends
    pairUp (a : b : rest) = hash2 a b : pairUp rest
    pairUp [a] = [hash2 a a]
    pairUp [] = []
    equalPair (a : b : rest) = a == b || equalPair rest
    equalPair _ = False

-- | The hash of 32 zero bytes.
zeroHash :: Hash256
zeroHash = nullOutPoint.hash.get

-- | @BlockMerkleRoot@ of @consensus\/merkle.cpp@, over the ids of the
-- transactions.
blockMerkleRoot :: Block -> (Hash256, Bool)
blockMerkleRoot block = computeMerkleRoot (map (\t -> (txHash t).get) block.txs)

-- | @BlockWitnessMerkleRoot@ of @consensus\/merkle.cpp@, over the witness
-- ids of the transactions, with zero for the coinbase.
blockWitnessMerkleRoot :: Block -> Hash256
blockWitnessMerkleRoot block = case block.txs of
  [] -> fst (computeMerkleRoot [zeroHash])
  (_ : rest) -> fst (computeMerkleRoot (zeroHash : map (\t -> (txWitnessHash t).get) rest))

-- | @CheckMerkleRoot@ of @validation.cpp@: the root of the transactions is
-- that of the header, then the tree is not mutated.
checkMerkleRoot :: Block -> Either BlockError ()
checkMerkleRoot block = do
  let (root, mutated) = blockMerkleRoot block
  unless (root == block.header.merkle) $ Left BadTxnMrklRoot
  when mutated $ Left BadTxnsDuplicate

-- | @GetWitnessCommitmentIndex@ of @consensus\/validation.h@: the last output
-- of the coinbase whose script is at least 38 bytes and starts with
-- @OP_RETURN@, a push of 36 bytes and @aa21a9ed@.
witnessCommitmentIndex :: Block -> Maybe Int
witnessCommitmentIndex block = case block.txs of
  [] -> Nothing
  (coinbase : _) ->
    foldl (\found (i, o) -> if commitment o.script then Just i else found) Nothing (zip [0 ..] coinbase.outputs)
  where
    commitment s = B.length s >= 38 && B.take 6 s == B.pack [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]

-- | @CheckWitnessMalleation@ of @validation.cpp@: with a witness commitment
-- expected and present, the coinbase witness is one item of 32 bytes, and
-- the commitment is the double SHA-256 of the witness root and that item.
-- Otherwise no transaction may have a witness.
--
-- The commitment is expected wherever SegWit is active, which is every
-- block that the library validates in full: 'contextualCheckBlock' passes
-- 'True'. 'isBlockMutated' takes the flag from its caller, as in the node.
checkWitnessMalleation :: Bool -> Block -> Either BlockError ()
checkWitnessMalleation expect block
  | expect, Just pos <- witnessCommitmentIndex block, (coinbase : _) <- block.txs =
      case take 1 (inputWitnesses coinbase) of
        [[reserved]] | B.length reserved == 32 -> do
          let committed = doubleSHA256 (runPutS (serialize (blockWitnessMerkleRoot block)) <> reserved)
              script = case drop pos coinbase.outputs of
                (o : _) -> o.script
                [] -> B.empty
          unless (B.take 32 (B.drop 6 script) == runPutS (serialize committed)) $
            Left BadWitnessMerkleMatch
        _ -> Left BadWitnessNonceSize
  | any hasWitness block.txs = Left UnexpectedWitness
  | otherwise = Right ()

-- | @IsBlockMutated@ of @validation.cpp@: whether the content of a block may
-- not be what its header commits to, so that the block should not be held
-- against its header. The node asks this of a block that a peer sends,
-- before it validates it. A block with no coinbase first counts as mutated
-- when a transaction is 64 bytes without witness, which could pass for an
-- inner node of the Merkle tree; the node neglects that case for a block
-- with a coinbase first, as it needs a coinbase of 64 bytes and much work.
-- This is not a rule of the chain: a transaction of 64 bytes is valid in a
-- block, and only the relay rules refuse it.
isBlockMutated :: Bool -> Block -> Bool
isBlockMutated checkWitnessRoot block
  | either (const True) (const False) (checkMerkleRoot block) = True
  | not (firstIsCoinbase block) = any ((== 64) . txStrippedSize) block.txs
  | otherwise = either (const True) (const False) (checkWitnessMalleation checkWitnessRoot block)

firstIsCoinbase :: Block -> Bool
firstIsCoinbase block = case block.txs of
  (t : _) -> isCoinBase t
  [] -> False

-- | The size of the count of transactions in a serialized block.
compactSize :: Int -> Int
compactSize n
  | n < 253 = 1
  | n <= 0xffff = 3
  | n <= 0xffffffff = 5
  | otherwise = 9

-- | The size of a block without witness (@TX_NO_WITNESS@).
blockStrippedSize :: Block -> Int
blockStrippedSize block = 80 + compactSize (length block.txs) + sum (map txStrippedSize block.txs)

-- | The size of a block with witness.
blockTotalSize :: Block -> Int
blockTotalSize block = 80 + compactSize (length block.txs) + sum (map txTotalSize block.txs)

-- | @GetBlockWeight@ of @consensus\/validation.h@: three times the size
-- without witness, plus the size with it.
blockWeight :: Block -> Int
blockWeight block = 3 * blockStrippedSize block + blockTotalSize block

-- | @CheckBlock@ of @validation.cpp@, but the header: the Merkle root and
-- its mutation, the sizes, the coinbase, each transaction, the legacy
-- signature operations, in the order of the node. The proof of work, which
-- the node checks first, is a rule of "Haskoin.Block.Headers". No check
-- here looks at a witness, which the Merkle root does not cover.
checkBlock :: Block -> Either BlockError ()
checkBlock block = do
  checkMerkleRoot block
  let count = length block.txs
  when (count == 0 || count * witnessScaleFactor > maxBlockWeight) $ Left BadBlkLength
  when (blockStrippedSize block * witnessScaleFactor > maxBlockWeight) $ Left BadBlkLength
  unless (firstIsCoinbase block) $ Left BadCbMissing
  when (any isCoinBase (drop 1 block.txs)) $ Left BadCbMultiple
  mapM_ (\t -> either (Left . BlockTx (txHash t)) Right (checkTransaction t)) block.txs
  when (sum (map legacySigOpCount block.txs) * witnessScaleFactor > maxBlockSigOpsCost) $
    Left BadBlkSigOps

-- | The script that the input script of a coinbase must start with at a
-- height (BIP 34): @CScript() << nHeight@, which is @OP_1@ to @OP_16@ for
-- those heights, and otherwise a push of the height as a script number.
coinbaseHeightPrefix :: BlockHeight -> ByteString
coinbaseHeightPrefix height
  | height == 0 = B.singleton 0x00
  | height <= 16 = B.singleton (0x50 + fromIntegral height)
  | otherwise = B.cons (fromIntegral (B.length number)) number
  where
    number = scriptNumber (toInteger height)
    scriptNumber :: Integer -> ByteString
    scriptNumber n =
      let bytes = littleEndian n
       in case B.unsnoc bytes of
            Just (_, top) | top .&. 0x80 /= 0 -> B.snoc bytes 0x00
            _ -> bytes
    littleEndian :: Integer -> ByteString
    littleEndian n = B.unfoldr (\m -> if m == 0 then Nothing else Just (byte m, m `shiftR` 8)) n
    byte :: Integer -> Word8
    byte m = fromInteger (m .&. 0xff)

-- | @ContextualCheckBlock@ of @validation.cpp@, for a block at the height
-- of the context: every transaction final against the median time past of
-- the parent (BIP 113), the height at the start of the coinbase (BIP 34),
-- the witness commitment ('checkWitnessMalleation'), then the weight. All
-- of these rules are active today; the node switches them on by height.
--
-- The block must have passed 'checkBlock', which makes its first
-- transaction a coinbase with an input.
contextualCheckBlock :: ChainContext -> Block -> Either BlockError ()
contextualCheckBlock ctx block = do
  let cutoff = fromIntegral ctx.medianTimePast
  mapM_
    (\t -> unless (isFinalTx ctx.height cutoff t) $ Left (BadTxnsNonFinal (txHash t)))
    block.txs
  let expect = coinbaseHeightPrefix ctx.height
      scriptSig = case block.txs of
        (coinbase : _) -> case coinbase.inputs of
          (i : _) -> i.script
          [] -> B.empty
        [] -> B.empty
  unless (expect `B.isPrefixOf` scriptSig) $ Left BadCbHeight
  checkWitnessMalleation True block
  when (blockWeight block > maxBlockWeight) $ Left BadBlkWeight

-- | @GetBlockSubsidy@ of @validation.cpp@: the new coins that a block may
-- claim, halved every 'halvingInterval' blocks. This is the library's
-- 'computeSubsidy', which follows the node.
blockSubsidy :: Network -> BlockHeight -> Word64
blockSubsidy = computeSubsidy

-- | @BIP34_IMPLIES_BIP30_LIMIT@: from this height on, the node checks BIP 30
-- again on every network, since a coinbase from before BIP 34 can claim
-- this height.
bip34ImpliesBip30Limit :: BlockHeight
bip34ImpliesBip30Limit = 1983702

-- | @IsBIP30Repeat@ of @validation.cpp@: the two blocks of the main chain
-- whose coinbases repeat earlier ones, 91842 and 91880.
isBip30Repeat :: BlockHeight -> BlockHash -> Bool
isBip30Repeat height hash =
  (height == 91842 && hash == "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec")
    || (height == 91880 && hash == "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721")

-- | Whether @ConnectBlock@ checks BIP 30 for a block of this height and
-- hash. The node skips the check where BIP 34 makes it needless: on a chain
-- that holds the block of 'bip34Hash' at 'bip34Height', below
-- 'bip34ImpliesBip30Limit'. So on the main network and testnet3 it is not
-- checked today, and will be from height 1,983,702; on networks that pin
-- no BIP 34 block (testnet4, regtest) it is checked at every height.
--
-- The node looks for the pinned block on the chain of the block; this
-- function takes it to be there above 'bip34Height' whenever the network
-- pins one, since "Haskoin.Block.Headers" refuses a chain without it.
bip30Enforced :: Network -> BlockHeight -> BlockHash -> Bool
bip30Enforced net height hash =
  (not (isBip30Repeat height hash) && (height <= net.bip34Height || isNothing net.bip34Hash))
    || height >= bip34ImpliesBip30Limit

-- | The coins that a block changes in the set of unspent outputs, each in
-- the order of the block.
data BlockCoins = BlockCoins
  { -- | the coins of earlier blocks that the block spends: remove them to
    -- connect the block, put them back to undo it. A coin that the block
    -- makes and spends itself is in neither list.
    spent :: ![(OutPoint, Utxo)],
    -- | the coins that the block makes and leaves unspent: add them to
    -- connect the block, remove them to undo it. An output that can never
    -- be spent ('isUnspendable') is no coin, as in the node.
    created :: ![(OutPoint, Utxo)]
  }
  deriving (Eq, Show)

-- | What a block that passes 'validateBlock' gives the caller.
data BlockResult = BlockResult
  { coins :: !BlockCoins,
    -- | the fees of its transactions
    fees :: !Word64,
    -- | its signature operation cost
    sigOpCost :: !Int,
    -- | each transaction but the coinbase with the outputs it spends, in
    -- the order of the block: what its scripts need. 'validateBlock' has
    -- run them; 'validateBlockWithoutScripts' has not ('blockScriptChecks').
    scripts :: ![PendingScripts]
  }
  deriving (Eq, Show)

-- | The coins as a block goes: those it made and left so far, those of
-- earlier blocks that it spent, and the outpoints that it spent.
data Ledger = Ledger
  { made :: !(HashMap.HashMap OutPoint Utxo),
    gone :: !(HashSet.HashSet OutPoint),
    taken :: ![(OutPoint, Utxo)]
  }

emptyLedger :: Ledger
emptyLedger = Ledger HashMap.empty HashSet.empty []

-- | The view of the coins with what the block did so far: a coin it made
-- first, then nothing for a coin it spent, then the view of the caller.
ledgerView :: UtxoView -> Ledger -> UtxoView
ledgerView view ledger op = case HashMap.lookup op ledger.made of
  Just coin -> Just coin
  Nothing
    | HashSet.member op ledger.gone -> Nothing
    | otherwise -> view op

-- | @UpdateCoins@ of @validation.cpp@: spend the inputs of a transaction
-- (none for a coinbase), given their coins, then add its outputs. An
-- output that already exists is replaced, as @AddCoins@ lets a coinbase
-- replace one in the node.
updateCoins :: BlockHeight -> Tx -> [Utxo] -> Ledger -> Ledger
updateCoins height tx spentCoins ledger0 = foldl add spent (zip [0 ..] tx.outputs)
  where
    txid = txHash tx
    coinbase = isCoinBase tx
    spent
      | coinbase = ledger0
      | otherwise = foldl spend ledger0 (zip tx.inputs spentCoins)
    spend :: Ledger -> (TxIn, Utxo) -> Ledger
    spend ledger (input, coin)
      | HashMap.member input.outpoint ledger.made =
          ledger {made = HashMap.delete input.outpoint ledger.made, gone = HashSet.insert input.outpoint ledger.gone}
      | otherwise =
          ledger {gone = HashSet.insert input.outpoint ledger.gone, taken = (input.outpoint, coin) : ledger.taken}
    add :: Ledger -> (Word32, TxOut) -> Ledger
    add ledger (i, o)
      | isUnspendable o.script = ledger
      | otherwise =
          let op = OutPoint txid i
           in ledger {made = HashMap.insert op (Utxo o height coinbase) ledger.made}

-- | The coins of a ledger at the end of a block, in the order of the
-- block.
ledgerCoins :: Block -> Ledger -> BlockCoins
ledgerCoins block ledger =
  BlockCoins
    { spent = reverse ledger.taken,
      created =
        [ (op, coin)
        | t <- block.txs,
          let txid = txHash t,
          i <- [0 .. fromIntegral (length t.outputs) - 1],
          let op = OutPoint txid i,
          Just coin <- [HashMap.lookup op ledger.made]
        ]
    }

-- | The state of the loop of 'connectBlock'.
data Connect = Connect
  { ledger :: !Ledger,
    -- | in 'moneyRange', which 'toMoney' checks as it makes it
    fees :: !Word64,
    sigOps :: !Int,
    pending :: ![PendingScripts]
  }

-- | The parts of @Chainstate::ConnectBlock@ of @validation.cpp@ that run no
-- script, for a block at the height of the context, given the coins of
-- earlier blocks that it spends:
--
-- 1. BIP 30, where 'bip30Enforced': no output of the block is already
--    unspent. For this the view is asked about every output that the block
--    makes, and must answer 'Nothing' for those that are not unspent;
-- 2. for each transaction in order, but the coinbase: 'checkTxInputs'
--    against the coins as the transactions before it left them, the sum of
--    the fees in range, its relative lock times ('sequenceLocks');
-- 3. for each, the signature operation cost of the block so far within
--    'maxBlockSigOpsCost';
-- 4. the coinbase claims at most the subsidy and the fees.
--
-- The scripts are not run: the node runs them between 3 and the update
-- of the coins, and they are in the result. The genesis block is not
-- connected, as in the node: its coinbase cannot be spent.
--
-- The block must have passed 'checkBlock'.
connectBlock :: Network -> ChainContext -> UtxoView -> Block -> Either BlockError BlockResult
connectBlock net ctx view block
  | headerHash block.header == headerHash net.genesisHeader =
      Right (BlockResult (BlockCoins [] []) 0 0 [])
  | otherwise = do
      when (bip30Enforced net ctx.height (headerHash block.header)) $
        when (any isJust [view (OutPoint (txHash t) i) | t <- block.txs, i <- outputIndices t]) $
          Left BadTxnsBip30
      end <- foldM step (Connect emptyLedger 0 0 []) block.txs
      let claimed = case block.txs of
            (coinbase : _) -> sum (map (toInteger . (.value)) coinbase.outputs)
            [] -> 0
          limit = toInteger end.fees + toInteger (blockSubsidy net ctx.height)
      when (claimed > limit) $ Left (BadCbAmount claimed limit)
      return
        BlockResult
          { coins = ledgerCoins block end.ledger,
            fees = end.fees,
            sigOpCost = end.sigOps,
            scripts = reverse end.pending
          }
  where
    outputIndices :: Tx -> [Word32]
    outputIndices t = [0 .. fromIntegral (length t.outputs) - 1]
    step :: Connect -> Tx -> Either BlockError Connect
    step st t
      | isCoinBase t = do
          sigOps <- countSigOps st t []
          return st {sigOps, ledger = updateCoins ctx.height t [] st.ledger}
      | otherwise = do
          let txid = txHash t
          checked <- either (Left . BlockTx txid) Right (checkTxInputs (ledgerView view st.ledger) ctx.height t)
          fees <-
            maybe (Left BadTxnsAccumulatedFeeOutOfRange) Right $
              toMoney (toInteger st.fees + toInteger checked.fee)
          unless (sequenceLocks ctx t (map (.height) checked.coins)) $ Left (BadTxnsNonFinal txid)
          let spent = map (.output) checked.coins
          sigOps <- countSigOps st t spent
          return
            Connect
              { ledger = updateCoins ctx.height t checked.coins st.ledger,
                fees,
                sigOps,
                pending = PendingScripts {tx = t, spent} : st.pending
              }
    countSigOps :: Connect -> Tx -> [TxOut] -> Either BlockError Int
    countSigOps st t spent = do
      let total = st.sigOps + transactionSigOpCost t spent
      when (total > maxBlockSigOpsCost) $ Left BadBlkSigOps
      return total

-- | Validate a block at or above the anchor, as the node does for a block
-- that extends its best chain (@TestBlockValidity@ but the header):
-- 'checkBlock', 'contextualCheckBlock', 'connectBlock', then the script of
-- every input with 'consensusFlags'. 'Right' means the block is valid.
--
-- The header must have been validated by "Haskoin.Block.Headers", the
-- context describes the block (its height, and the median time past of its
-- parent), and the view answers for the coins of earlier blocks that it
-- spends, and for the outputs it makes (BIP 30, see 'connectBlock').
--
-- The genesis block passes with no coins, as the node never connects it.
-- The scripts run one after the other: see the header of this module for
-- the order of a failure, and for a caller that wants them in parallel.
validateBlock :: Network -> ChainContext -> UtxoView -> Block -> Either BlockError BlockResult
validateBlock = validateBlockSkipping HashSet.empty

-- | 'validateBlock' for a caller that has verified the scripts of some of
-- the transactions already, with 'consensusFlags': the scripts of the
-- transactions of these witness ids are not run again. This is what the
-- script cache of the node does for the transactions of its mempool,
-- whose scripts @ConsensusScriptChecks@ ran with the flags of the next
-- block (a cache entry is the witness id and the flags).
--
-- Only witness ids whose scripts passed with 'consensusFlags' belong in the
-- set. A transaction whose scripts passed with the flags of relay
-- ('Haskoin.Validation.BitcoinCore.Interpreter.standardFlags') passes with
-- 'consensusFlags' as well, since the flags of a block are a part of them.
validateBlockSkipping ::
  -- | witness ids of transactions whose scripts are known to pass
  HashSet TxHash ->
  Network ->
  ChainContext ->
  UtxoView ->
  Block ->
  Either BlockError BlockResult
validateBlockSkipping skip net ctx view block = do
  result <- validateBlockWithoutScripts net ctx view block
  runScriptChecks (blockScriptChecks skip result)
  return result

-- | The first three passes of 'validateBlock', which run no script:
-- 'checkBlock', 'contextualCheckBlock' and 'connectBlock'. The block is
-- valid when, besides, every check of 'blockScriptChecks' passes. This is
-- for a caller that runs the script checks itself, for instance in
-- parallel.
validateBlockWithoutScripts :: Network -> ChainContext -> UtxoView -> Block -> Either BlockError BlockResult
validateBlockWithoutScripts net ctx view block = do
  checkBlock block
  unless (headerHash block.header == headerHash net.genesisHeader) $ contextualCheckBlock ctx block
  connectBlock net ctx view block

-- | The checks of the scripts of a block that passed
-- 'validateBlockWithoutScripts', with 'consensusFlags' (the flags of
-- @GetBlockScriptFlags@ for every block above the anchor): one for each
-- input of each transaction but the coinbase, in the order of the block,
-- leaving out the transactions whose witness ids are in the set. Nothing
-- is computed until a check's result is read, so the list can be
-- evaluated in parallel, as t'ScriptCheck' explains.
blockScriptChecks :: HashSet TxHash -> BlockResult -> [ScriptCheck]
blockScriptChecks skip result =
  concat
    [ scriptChecks consensusFlags p.tx p.spent
    | p <- result.scripts,
      HashSet.null skip || not (HashSet.member (txWitnessHash p.tx) skip)
    ]

-- | The verdict of a list of script checks of a block: the first that fails,
-- in the order of the list, as @block-script-verify-flag-failed (...)@
-- ('BlockTx' with 'BlockScriptVerifyFlagFailed'), as @ConnectBlock@
-- reports the failure of its queue of checks.
runScriptChecks :: [ScriptCheck] -> Either BlockError ()
runScriptChecks = mapM_ one
  where
    one :: ScriptCheck -> Either BlockError ()
    one c = either (Left . BlockTx c.txid . BlockScriptVerifyFlagFailed c.input) Right c.result

-- | Apply a block below the anchor to the coins, given the coins of
-- earlier blocks that it spends and its height: no rule is checked but its
-- Merkle root ('checkMerkleRoot'), and every input must spend a coin that
-- exists, in the view or made earlier in the block
-- (@bad-txns-inputs-missingorspent@).
--
-- The two coinbases of the main chain that repeat earlier ones (blocks
-- 91842 and 91880 repeat those of 91812 and 91722, BIP 30) need no special
-- case: an output that is made again replaces the coin of the same
-- outpoint, as @AddCoins@ does in the node. @created@ holds the new coin,
-- and the old one is not in @spent@, so a caller that writes @created@
-- over its set of coins and removes it to undo the block ends where the
-- node ends: the earlier coin is lost for good, which is why those two
-- coinbases can never be spent (@IsBIP30Unspendable@). Nothing is asked of
-- the view about the outputs that the block makes.
applyBlock :: UtxoView -> BlockHeight -> Block -> Either BlockError BlockCoins
applyBlock view height block = do
  checkMerkleRoot block
  ledgerCoins block <$> foldM step emptyLedger block.txs
  where
    step :: Ledger -> Tx -> Either BlockError Ledger
    step ledger t
      | isCoinBase t = Right (updateCoins height t [] ledger)
      | otherwise =
          case mapM (\i -> ledgerView view ledger i.outpoint) t.inputs of
            Nothing -> Left (BlockTx (txHash t) InputsMissingOrSpent)
            Just found -> Right (updateCoins height t found ledger)
