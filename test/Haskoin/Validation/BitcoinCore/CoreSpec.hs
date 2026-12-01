{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE NamedFieldPuns #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The rules without scripts, against a regtest node of Bitcoin Core 32.1:
-- transactions and blocks built here, some good and some that break one
-- rule, and the verdict of the library compared with that of the node
-- (@testmempoolaccept@, and @getblocktemplate@ in proposal mode, which runs
-- every rule of a block but the proof of work).
--
-- Every coin here is locked by P2SH to the redeem script @OP_TRUE@, which
-- a push of @OP_TRUE@ spends. The scripts are not what decides any case:
-- the cases that scripts decide are in
-- "Haskoin.Validation.BitcoinCore.CoreScriptSpec", which uses the helpers
-- of this module.
module Haskoin.Validation.BitcoinCore.CoreSpec
  ( spec,

    -- * Helpers of the tests against the node
    Chain (..),
    mine,
    mineMore,
    readChain,
    anyoneScript,
    anyoneSig,
    subsidy,
    viewFor,
    nextBlock,
    coinbaseOut,
    nodeTx,
    libraryTx,
    nodeBlock,
    libraryBlock,
    onTip,
    rooted,
    coinbaseFor,
  )
where

import BitcoinCore
import Control.Lens ((^?))
import Data.Aeson (Value (..), object, (.=))
import Data.Aeson.Lens (key, values, _Integer, _Number, _String)
import Data.ByteString (ByteString)
import Data.ByteString qualified as B
import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Data.Map.Strict qualified as Map
import Control.Monad (forM_)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Haskoin.Block.Headers (validVersion)
import Numeric (showHex)
import Haskoin.Block.Common
import Haskoin.Crypto (addressHash)
import Haskoin.Network.Constants (btcRegTest)
import Haskoin.Transaction.Common
import Haskoin.Util (decodeHex, encodeHex)
import Haskoin.Validation.BitcoinCore.Block
import Haskoin.Validation.BitcoinCore.Policy
import Haskoin.Validation.BitcoinCore.Transaction
import Haskoin.Validation.Common
import Test.Hspec

-- | What the tests need of the chain of the node.
data Chain = Chain
  { node :: !Node,
    -- | height of the best block
    tip :: !Word32,
    tipHash :: !BlockHash,
    tipTime :: !Word32,
    -- | the coinbase of each height
    coinbases :: !(Map.Map Word32 TxHash),
    -- | the median time past of each height
    mtps :: !(Map.Map Word32 Word32)
  }

-- | P2SH of @OP_TRUE@.
anyoneScript :: ByteString
anyoneScript = B.concat [B.pack [0xa9, 0x14], runPutS (serialize (addressHash (B.singleton 0x51))), B.singleton 0x87]

-- | The input script that spends it.
anyoneSig :: ByteString
anyoneSig = B.pack [0x01, 0x51]

subsidy :: Word64
subsidy = 5000000000

-- | Mine blocks whose coinbases pay 'anyoneScript': 110 on a new node.
mine :: Node -> IO Chain
mine node = mineMore node 110

-- | Mine this many blocks more whose coinbases pay 'anyoneScript', with
-- what the mempool holds, and read the chain.
mineMore :: Node -> Int -> IO Chain
mineMore node count = do
  info <- rpc node "getdescriptorinfo" [String ("raw(" <> encodeHex anyoneScript <> ")")]
  descriptor <- textAt "descriptor" info
  _ <- rpc node "generatetodescriptor" [Number (fromIntegral count), String descriptor]
  readChain node

-- | What the tests need of the chain of the node, as it stands.
readChain :: Node -> IO Chain
readChain node = do
  count <- rpc node "getblockcount" []
  height <- maybe (fail "no block count") (return . fromInteger) (count ^? _Integer)
  blocks <- mapM (block node) [0 .. height]
  let (tipHash, tipTime, _, _) = last blocks
  return
    Chain
      { node,
        tip = fromIntegral height,
        tipHash,
        tipTime,
        coinbases = Map.fromList [(h, c) | (h, (_, _, _, c)) <- zip [0 ..] blocks],
        mtps = Map.fromList [(h, m) | (h, (_, _, m, _)) <- zip [0 ..] blocks]
      }
  where
    block n h = do
      hash <- rpc n "getblockhash" [Number (fromIntegral (h :: Int))]
      b <- rpc n "getblock" [hash]
      let text k = maybe (fail ("no " <> show k)) return (b ^? key k . _String)
          int k = maybe (fail ("no " <> show k)) (return . fromInteger) (b ^? key k . _Integer)
      hashText <- text "hash"
      time <- int "time"
      mtp <- int "mediantime"
      cb <- maybe (fail "no coinbase") return (b ^? key "tx" . values . _String)
      hash' <- maybe (fail "bad hash") return (hexToBlockHash hashText)
      txid <- maybe (fail "bad txid") return (hexToTxHash cb)
      return (hash', time, mtp, txid)

-- | The coin of an outpoint, as the node has it in its set of coins.
coinOf :: Chain -> OutPoint -> IO (Maybe Utxo)
coinOf chain o = do
  r <- rpc chain.node "gettxout" [String (txHashToHex o.hash), Number (fromIntegral o.index), Bool False]
  case r of
    Null -> return Nothing
    _ -> do
      let value = maybe 0 (\v -> round (v * 100000000)) (r ^? key "value" . _Number)
          confirmations = maybe 0 fromInteger (r ^? key "confirmations" . _Integer)
          coinbase = r ^? key "coinbase" == Just (Bool True)
      script <- maybe (fail "no script") return (r ^? key "scriptPubKey" . key "hex" . _String)
      let output = TxOut value (either (const B.empty) id (hexBytes script))
      return (Just (Utxo output (chain.tip - confirmations + 1) coinbase))
  where
    hexBytes t = maybe (Left ()) Right (decodeHexText t)

decodeHexText :: Text -> Maybe ByteString
decodeHexText = decodeHex

-- | The coins of the outpoints that a transaction or block spends, read
-- from the node first, as a caller of the library would.
viewFor :: Chain -> [OutPoint] -> IO UtxoView
viewFor chain ops = do
  found <- mapM (\o -> fmap ((,) o) <$> coinOf chain o) ops
  let m = Map.fromList [x | Just x <- found]
  return (`Map.lookup` m)

-- | Where the chain stands for the next block.
nextBlock :: Chain -> ChainContext
nextBlock chain =
  ChainContext
    { height = chain.tip + 1,
      medianTimePast = Map.findWithDefault 0 chain.tip chain.mtps,
      medianTimeAt = (`Map.lookup` chain.mtps)
    }

-- | The coinbase output of a height.
coinbaseOut :: Chain -> Word32 -> OutPoint
coinbaseOut chain h = OutPoint (Map.findWithDefault (TxHash (nullOutPoint.hash).get) h chain.coinbases) 0

-- | A transaction that spends outpoints with 'anyoneSig'.
spending :: [OutPoint] -> [TxOut] -> Tx
spending ops outs = Tx 2 [TxIn o anyoneSig sequenceFinal | o <- ops] outs [] 0

-- | The verdict of the node on a transaction: 'Nothing' if it takes it.
nodeTx :: Chain -> Tx -> IO (Maybe Text)
nodeTx chain tx = do
  r <- rpc chain.node "testmempoolaccept" [Array (pure (String (encodeHex (runPutS (serialize tx)))))]
  let first = r ^? values
  case first of
    Just o | o ^? key "allowed" == Just (Bool True) -> return Nothing
    Just o -> return (o ^? key "reject-reason" . _String)
    Nothing -> fail "no answer"

-- | The verdict of the library, as the node writes it over RPC, where the
-- RPC writes @missing-inputs@ for a missing input.
libraryTx :: Chain -> Tx -> IO (Maybe Text)
libraryTx chain tx = do
  view <- viewFor chain [i.outpoint | i <- tx.inputs]
  return $ case acceptTransaction defaultPolicy (nextBlock chain) view tx of
    Right _ -> Nothing
    Left InputsMissingOrSpent -> Just "missing-inputs"
    Left e -> Just (rejectReason e)

-- | The verdict of the node on a block: 'Nothing' if it takes it.
nodeBlock :: Chain -> Block -> IO (Maybe Text)
nodeBlock chain block = do
  let proposal = object ["mode" .= String "proposal", "data" .= String (encodeHex (runPutS (serialize block)))]
  r <- rpc chain.node "getblocktemplate" [proposal]
  return $ case r of
    Null -> Nothing
    String t -> Just t
    _ -> Just "unexpected answer"

libraryBlock :: Chain -> Block -> IO (Maybe Text)
libraryBlock chain block = do
  view <- viewFor chain [i.outpoint | t <- block.txs, i <- t.inputs]
  return $ either (Just . rejectReason) (const Nothing) (validateBlock btcRegTest (nextBlock chain) view block)

-- | A block on the tip of the node, with these transactions and the Merkle
-- root of them.
onTip :: Chain -> [Tx] -> Block
onTip chain txs = rooted (Block header txs)
  where
    header = BlockHeader 0x20000000 chain.tipHash (nullOutPoint.hash).get (chain.tipTime + 1) 0x207fffff 0

rooted :: Block -> Block
rooted (Block h txs) = Block h {merkle = fst (blockMerkleRoot (Block h txs))} txs

coinbaseFor :: Chain -> Word64 -> Tx
coinbaseFor chain claim =
  Tx
    2
    [TxIn nullOutPoint (coinbaseHeightPrefix (chain.tip + 1) <> B.pack [0, 0]) sequenceFinal]
    [TxOut claim anyoneScript]
    []
    0

spec :: Spec
spec = describe "Bitcoin Core rules without scripts, against Bitcoin Core" $
  aroundNode mine $ do
    -- each case names what the node answers, and the library must answer
    -- the same
    let same expected nodeF libF build = \chain -> do
          let x = build chain
          n <- nodeF chain x
          l <- libF chain x
          (n, l) `shouldBe` (expected, expected)
        sameTx name expected build = it name (same expected nodeTx libraryTx build)
        sameBlock name expected build = it name (same expected nodeBlock libraryBlock build)
        good chain = spending [coinbaseOut chain 1] [TxOut (subsidy - 1000) anyoneScript]
    describe "transactions" $ do
      sameTx "a good transaction" Nothing good
      sameTx "version 4" (Just "version") (\c -> setVersion 4 (good c))
      sameTx "a missing input" (Just "missing-inputs") $ \_ ->
        spending [OutPoint (TxHash (nullOutPoint.hash).get) 7] [TxOut 1000 anyoneScript]
      sameTx "an immature coinbase" (Just "bad-txns-premature-spend-of-coinbase") $ \c ->
        spending [coinbaseOut c 60] [TxOut (subsidy - 1000) anyoneScript]
      sameTx "more out than in" (Just "bad-txns-in-belowout") $ \c ->
        spending [coinbaseOut c 1] [TxOut (subsidy + 1) anyoneScript]
      sameTx "two dust outputs" (Just "dust") $ \c ->
        spending [coinbaseOut c 1] [TxOut (subsidy - 2000) anyoneScript, TxOut 1 anyoneScript, TxOut 1 anyoneScript]
      sameTx "one dust output with a fee" (Just "dust") $ \c ->
        spending [coinbaseOut c 1] [TxOut (subsidy - 2000) anyoneScript, TxOut 1 anyoneScript]
      sameTx "an output of no standard form" (Just "scriptpubkey") $ \c ->
        spending [coinbaseOut c 1] [TxOut (subsidy - 1000) (B.singleton 0x51)]
      sameTx "under 65 bytes" (Just "tx-size-small") (\c -> spending [coinbaseOut c 1] [TxOut 0 (B.pack [0x6a, 0x00])])
      sameTx "a lock time of the next block" (Just "non-final") $ \c ->
        let Tx v _ o w _ = good c in Tx v [TxIn (coinbaseOut c 1) anyoneSig 0] o w (c.tip + 1)
      sameTx "a lock time of the tip" Nothing $ \c ->
        let Tx v _ o w _ = good c in Tx v [TxIn (coinbaseOut c 1) anyoneSig 0] o w c.tip
      sameTx "a relative lock not passed" (Just "non-BIP68-final") $ \c ->
        let Tx v _ o w l = good c in Tx v [TxIn (coinbaseOut c 1) anyoneSig 111] o w l
      sameTx "a relative lock just passed" Nothing $ \c ->
        let Tx v _ o w l = good c in Tx v [TxIn (coinbaseOut c 1) anyoneSig 110] o w l
      sameTx "no fee" (Just "min relay fee not met") (\c -> spending [coinbaseOut c 1] [TxOut subsidy anyoneScript])
      sameTx "an input script that does more than push" (Just "scriptsig-not-pushonly") $ \c ->
        let Tx v _ o w l = good c
         in Tx v [TxIn (coinbaseOut c 1) (B.pack [0x51, 0x75, 0x01, 0x51]) sequenceFinal] o w l
    describe "blocks" $ do
      let txs c = [coinbaseFor c (subsidy + 1000), good c]
      sameBlock "a good block" Nothing (\c -> onTip c (txs c))
      sameBlock "a coinbase that claims one satoshi more" (Just "bad-cb-amount") $ \c ->
        onTip c [coinbaseFor c (subsidy + 1001), good c]
      sameBlock "a wrong Merkle root" (Just "bad-txnmrklroot") $ \c ->
        let Block h t = onTip c (txs c) in Block h (take 1 t)
      -- the third and the fourth pair up in the Merkle tree
      sameBlock "a repeated transaction" (Just "bad-txns-duplicate") $ \c ->
        let other = spending [coinbaseOut c 2] [TxOut (subsidy - 1000) anyoneScript]
         in onTip c (txs c <> [other, other])
      sameBlock "a repeated transaction that pairs with another" (Just "bad-txns-inputs-missingorspent") $ \c ->
        onTip c (txs c <> [good c])
      sameBlock "no coinbase" (Just "bad-cb-missing") (\c -> onTip c [good c])
      sameBlock "two coinbases" (Just "bad-cb-multiple") (\c -> onTip c (txs c <> [coinbaseFor c 0]))
      sameBlock "a coinbase without the height" (Just "bad-cb-height") $ \c ->
        onTip c [Tx 2 [TxIn nullOutPoint (B.pack [0x51, 0]) sequenceFinal] [TxOut subsidy anyoneScript] [] 0]
      sameBlock "a missing input" (Just "bad-txns-inputs-missingorspent") $ \c ->
        onTip c [coinbaseFor c subsidy, spending [OutPoint (TxHash (nullOutPoint.hash).get) 7] [TxOut 1 anyoneScript]]
      sameBlock "an immature coinbase" (Just "bad-txns-premature-spend-of-coinbase") $ \c ->
        onTip c [coinbaseFor c subsidy, spending [coinbaseOut c 20] [TxOut 1 anyoneScript]]
      sameBlock "a lock time not passed" (Just "bad-txns-nonfinal") $ \c ->
        let Tx v _ o w _ = good c
         in onTip c [coinbaseFor c subsidy, Tx v [TxIn (coinbaseOut c 1) anyoneSig 0] o w (c.tip + 1)]
      sameBlock "a relative lock not passed" (Just "bad-txns-nonfinal") $ \c ->
        let Tx v _ o w l = good c in onTip c [coinbaseFor c subsidy, Tx v [TxIn (coinbaseOut c 1) anyoneSig 111] o w l]
      sameBlock "a witness without a commitment" (Just "unexpected-witness") $ \c ->
        let Tx v i o _ l = good c in onTip c [coinbaseFor c (subsidy + 1000), Tx v i o [[B.singleton 1]] l]
      sameBlock "a coin spent twice in the block" (Just "bad-txns-inputs-missingorspent") $ \c ->
        onTip
          c
          [ coinbaseFor c subsidy,
            spending [coinbaseOut c 1] [TxOut 1 anyoneScript],
            spending [coinbaseOut c 1] [TxOut 2 anyoneScript]
          ]
    -- Bitcoin Core 32.1 starts every rule at height 0 or 1 on regtest
    -- (CRegTestParams): a block at 111 is held to all of them, as on the
    -- main network, where the regtest of Bitcoin Cash Node is not
    describe "regtest from block 1" $ do
      sameBlock "a lock time after the median time past, before the time of the block" (Just "bad-txns-nonfinal") $
        \c ->
          let Tx v _ o w _ = good c
           in onTip c [coinbaseFor c (subsidy + 1000), Tx v [TxIn (coinbaseOut c 1) anyoneSig 0] o w c.tipTime]
      let versioned v c =
            let Block (BlockHeader _ p m tm b n) t = onTip c [coinbaseFor c subsidy]
             in Block (BlockHeader v p m tm b n) t
          libraryVersioned c block
            | validVersion btcRegTest (c.tip + 1) block.header.version = libraryBlock c block
            | otherwise = return (Just (badVersion block.header.version))
      forM_ [1, 2, 3] $ \v ->
        it ("refuses a header of version " <> show v) $
          same (Just (badVersion v)) nodeBlock libraryVersioned (versioned v)
      it "takes a header of version 4" $ same Nothing nodeBlock libraryVersioned (versioned 4)
  where
    setVersion v (Tx _ i o w l) = Tx v i o w l
    badVersion v = "bad-version(0x" <> T.pack (replicate (8 - length (showHex v "")) '0' <> showHex v "") <> ")"

