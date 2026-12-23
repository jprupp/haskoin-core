{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE ImportQualifiedPost #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}

-- | Transactions that spend coins holding CashTokens, signed by the library
-- and sent to Bitcoin Cash Node on regtest, where CashTokens are active
-- from the first block (@upgrade9Height@ is 0 in @CRegTestParams@ of its
-- @src/chainparams.cpp@). Each one must pass @testmempoolaccept@ with the
-- relay rules of the main network, and then be mined; the node must read
-- the tokens of each output as the library wrote them (@gettxout@); and a
-- transaction signed without the tokens of its coin must be refused with
-- the script error of a failed signature.
--
-- The examples run in any order on one node: each spends a coinbase of its
-- own, of the blocks that the setup mines to the first key. A second node,
-- with CashTokens activated later, holds a coin whose token prefix cannot
-- be read, whose spend the node refuses as 'judgeInputs' does.
module Haskoin.Transaction.BchnTokensSpec (spec) where

import BitcoinCashNode (Node, aroundNode, aroundNodeWith, at, rpc, textAt)
import Control.Monad (forM, forM_, unless, void)
import Data.Bytewise.Json (FromJSON (..), Value (..), parseEither, parseMaybe, withObject, (.:))
import Data.Foldable (toList)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word64)
import Haskoin.Bitcoind.Rpc.Answers (readSatoshis)
import Haskoin.Address
import Haskoin.Crypto
import Haskoin.Network.Data (Net (..))
import Haskoin.Script
import Haskoin.Transaction
import Haskoin.Util (encodeHex, encodeSerial)
import Test.Hspec

-- | What the examples share: the node, and the coinbases that they may
-- spend, one each, with their values
data Env = Env Node [(OutPoint, Word64)]

spec :: Spec
spec = do
  signingSpec
  unparseableSpec

signingSpec :: Spec
signingSpec = describe "Coins with tokens signed by the library, on Bitcoin Cash Node" $ aroundNode setup $ do
  it "takes a genesis of fungible tokens and of a minting NFT, then a move of the fungible tokens with a plain coin" $
    \(Env node coinbases) -> do
      let (coinbase, value) = coinbases !! 0
          category = coinbase.hash
          fungible = TokenData category (TokenAmount 1000) Nothing
          minting = TokenData category (TokenAmount 50) (Just (NFToken MintingCapability ""))
      -- The genesis: its input spends output 0 of the coinbase, whose id
      -- becomes the category
      genesis <-
        sendSigned node [plainCoin one coinbase (Satoshi value) sigHashAll] $
          buildTokenTx @'BchRegTest
            [coinbase]
            [ (payTo one, Satoshi 100000, Just fungible),
              (payTo one, Satoshi 100000, Just minting),
              (payTo one, Satoshi (value - 210000), Nothing)
            ]
      mine node
      tokensAt node (OutPoint (txHash genesis) 0) `shouldReturn` Just fungible
      tokensAt node (OutPoint (txHash genesis) 1) `shouldReturn` Just minting
      -- The fungible tokens to two outputs, with the plain change of the
      -- genesis to pay the fee; the coin with tokens signs SIGHASH_SINGLE
      let given = TokenData category (TokenAmount 600) Nothing
          kept = TokenData category (TokenAmount 400) Nothing
          moveInputs =
            [ tokenCoin one (OutPoint (txHash genesis) 0) (Satoshi 100000) fungible sigHashSingle,
              plainCoin one (OutPoint (txHash genesis) 2) (Satoshi (value - 210000)) (setAnyoneCanPay sigHashAll)
            ]
      move <-
        sendSigned node moveInputs $
          buildTokenTx @'BchRegTest
            [OutPoint (txHash genesis) 0, OutPoint (txHash genesis) 2]
            [ (payTo two, Satoshi 20000, Just given),
              (payTo one, Satoshi 20000, Just kept),
              (payTo one, Satoshi (value - 210000 + 100000 - 50000), Nothing)
            ]
      mine node
      tokensAt node (OutPoint (txHash move) 0) `shouldReturn` Just given
      tokensAt node (OutPoint (txHash move) 1) `shouldReturn` Just kept

  it "takes a mint of an immutable and a mutable NFT by the minting NFT, then a move of both NFTs" $
    \(Env node coinbases) -> do
      let (coinbase, value) = coinbases !! 1
          category = coinbase.hash
          minting = TokenData category (TokenAmount 50) (Just (NFToken MintingCapability ""))
          immutable = TokenData category (TokenAmount 0) (Just (NFToken NoCapability "\x01\x02"))
          mutable = TokenData category (TokenAmount 0) (Just (NFToken MutableCapability "\x0a"))
          changed = TokenData category (TokenAmount 0) (Just (NFToken MutableCapability "\x03"))
      genesis <-
        sendSigned node [plainCoin one coinbase (Satoshi value) sigHashAll] $
          buildTokenTx @'BchRegTest
            [coinbase]
            [(payTo one, Satoshi 100000, Just minting), (payTo one, Satoshi (value - 110000), Nothing)]
      mine node
      -- The minting NFT keeps its capability and the fungible tokens, and
      -- makes two NFTs: an immutable one for the second key
      mint <-
        sendSigned node [tokenCoin one (OutPoint (txHash genesis) 0) (Satoshi 100000) minting sigHashAll] $
          buildTokenTx @'BchRegTest
            [OutPoint (txHash genesis) 0]
            [ (payTo one, Satoshi 20000, Just minting),
              (payTo two, Satoshi 20000, Just immutable),
              (payTo one, Satoshi 20000, Just mutable)
            ]
      mine node
      forM_ (zip [0 ..] [minting, immutable, mutable]) $ \(i, t) ->
        tokensAt node (OutPoint (txHash mint) i) `shouldReturn` Just t
      -- The mutable NFT gets another commitment, and the immutable NFT goes
      -- from the second key to the first: two keys, two hash types
      let moveInputs =
            [ tokenCoin one (OutPoint (txHash mint) 2) (Satoshi 20000) mutable (setAnyoneCanPay sigHashAll),
              tokenCoin two (OutPoint (txHash mint) 1) (Satoshi 20000) immutable sigHashNone
            ]
      move <-
        sendSigned node moveInputs $
          buildTokenTx @'BchRegTest
            [OutPoint (txHash mint) 2, OutPoint (txHash mint) 1]
            [(payTo one, Satoshi 15000, Just changed), (payTo one, Satoshi 15000, Just immutable)]
      mine node
      tokensAt node (OutPoint (txHash move) 0) `shouldReturn` Just changed
      tokensAt node (OutPoint (txHash move) 1) `shouldReturn` Just immutable

  it "takes a spend of a P2SH multisig 2 of 3 that holds tokens, signed by two cosigners and merged" $
    \(Env node coinbases) -> do
      let (coinbase, value) = coinbases !! 2
          category = coinbase.hash
          both = TokenData category (TokenAmount 500) (Just (NFToken NoCapability "\xff"))
          multisig = PayMulSig [snd one, snd two, snd three] 2
          p2sh = fromMaybe (error "no P2SH") (either (const Nothing) addressHash160 (payToScriptAddress multisig))
          coin = PayScriptHash p2sh
      genesis <-
        sendSigned node [plainCoin one coinbase (Satoshi value) sigHashAll] $
          buildTokenTx @'BchRegTest
            [coinbase]
            [ (coin, Satoshi 100000, Just both),
              ( payTo one,
                Satoshi
                  ( value
                      - 110000
                  ),
                Nothing
              )
            ]
      mine node
      tokensAt node (OutPoint (txHash genesis) 0) `shouldReturn` Just both
      let outpoint = OutPoint (txHash genesis) 0
          sigInput = SigInput coin (Satoshi 100000) (Just both) outpoint sigHashAll (Just multisig)
          unsigned = either error id (buildTokenTx @'BchRegTest [outpoint] [(payTo two, Satoshi 90000, Just both)])
          signedBy :: (PrivateKey, PublicKey) -> Tx 'BchRegTest
          signedBy (k, _) = either error id (signTx unsigned [sigInput] [k.key])
          coins = [(coin, Satoshi 100000, Just both, outpoint)]
      merged <- either fail return (mergeTxs @'BchRegTest [signedBy one, signedBy three] coins)
      verifyStdTx @'BchRegTest merged coins `shouldBe` True
      accepted node merged `shouldReturn` Right ()
      send node merged
      mine node
      tokensAt node (OutPoint (txHash merged) 0) `shouldReturn` Just both

  it "refuses a spend of a coin with tokens signed without them, and takes the same spend signed with them" $
    \(Env node coinbases) -> do
      let (coinbase, value) = coinbases !! 3
          fungible = TokenData coinbase.hash (TokenAmount 777) Nothing
      genesis <-
        sendSigned node [plainCoin one coinbase (Satoshi value) sigHashAll] $
          buildTokenTx @'BchRegTest
            [coinbase]
            [(payTo one, Satoshi 100000, Just fungible), (payTo one, Satoshi (value - 110000), Nothing)]
      mine node
      let outpoint = OutPoint (txHash genesis) 0
          unsigned =
            either error id $
              buildTokenTx @'BchRegTest [outpoint] [(payTo two, Satoshi 90000, Just fungible)]
          (withTokens, _) = tokenCoin one outpoint (Satoshi 100000) fungible sigHashAll
          without = withTokens {tokens = Nothing}
          signedWith s = either error id (signTx unsigned [s] [secretOne])
      -- The digest of the node commits to the tokens of the coin, so the
      -- signature fails, and a failed signature that is not empty fails
      -- the script (SCRIPT_VERIFY_NULLFAIL, ScriptErrorString); 16 is
      -- REJECT_INVALID
      accepted node (signedWith without)
        `shouldReturn` Left
          "16: mandatory-script-verify-flag-failed \
          \(Signature must be zero for failed CHECK(MULTI)SIG operation)"
      accepted node (signedWith withTokens) `shouldReturn` Right ()
      send node (signedWith withTokens)
      mine node
      tokensAt node (OutPoint (txHash (signedWith withTokens)) 0) `shouldReturn` Just fungible

-- | The node mines 110 blocks to the first key: the coinbases of the first
-- ten are mature for a transaction of the next block
setup :: Node -> IO Env
setup node = do
  void (rpc node "generatetoaddress" [Number 110, String (addressOf (snd one))])
  coinbases <- forM [1 .. 10 :: Int] $ \height -> do
    hash <- rpc node "getblockhash" [Number (fromIntegral height)]
    block <- rpc node "getblock" [hash, Number 1]
    txid <- at "tx" block >>= firstText
    let outpoint = OutPoint (fromMaybe (error "a txid that is not hex") (hexToTxHash txid)) 0
    out <- rpc node "gettxout" [String txid, Number 0]
    value <- at "value" out >>= satoshis
    return (outpoint, value)
  return (Env node coinbases)
  where
    firstText (Array items) | (String t : _) <- toList items = return t
    firstText other = fail ("no transaction in the block: " <> show other)
    satoshis v = either (fail . T.unpack) return (readSatoshis v)

-- | A coin whose script field starts with the token prefix byte and holds
-- no valid prefix. No such output can be made once CashTokens are active
-- (@bad-txns-vout-tokenprefix@), so this node activates them, and the
-- upgrades after them, after block 200 (@-upgrade9activationheight@), and
-- takes transactions that are not standard: the coin is made before, and
-- its spend is tried after.
unparseableSpec :: Spec
unparseableSpec =
  describe "A coin whose tokens are not written as tokens are, on Bitcoin Cash Node" $
    aroundNodeWith options setup $
      it "is refused as bad-txns-vin-tokenprefix by the node, and by judgeInputs" $
        \(Env node coinbases) -> do
          let (coinbase, value) = coinbases !! 0
              unparseable = "\xef\x01" <> encodeSerial (payTo one)
              unsigned =
                Tx
                  2
                  [TxIn coinbase "" finalSequence]
                  [TxOut (Satoshi (value - 10000)) unparseable]
                  []
                  noLockTime
          maker <-
            either fail return (signTx unsigned [fst (plainCoin one coinbase (Satoshi value) sigHashAll)] [secretOne])
          accepted node maker `shouldReturn` Right ()
          send node maker
          -- past block 200, CashTokens are active for the next block
          void (rpc node "generatetoaddress" [Number 100, String (addressOf (snd one))])
          let outpoint = OutPoint (txHash maker) 0
              coin = TxOut (Satoshi (value - 10000)) unparseable
              spend =
                either
                  error
                  id
                  ( buildTokenTx @'BchRegTest
                      [outpoint]
                      [ ( payTo two,
                          Satoshi (value - 20000),
                          Nothing
                        )
                      ]
                  )
          judgeInputs @'BchRegTest spend [Just coin] `shouldBe` [InputBadTokenPrefix]
          -- refused before any script runs: no signature is needed
          accepted node spend `shouldReturn` Left "16: bad-txns-vin-tokenprefix"
  where
    options =
      [ "-upgrade9activationheight=200",
        "-upgrade10activationheight=200",
        "-upgrade11activationheight=200",
        "-upgrade12activationheight=200",
        "-acceptnonstdtxn=1"
      ]

-- | The secret of the first key
secretOne :: SecKey
secretOne = (fst one).key

-- | The three keys of the examples, with their public keys
one, two, three :: (PrivateKey, PublicKey)
one = keyOf "0000000000000000000000000000000000000000000000000000000000000001"
two = keyOf "0000000000000000000000000000000000000000000000000000000000000002"
three = keyOf "0000000000000000000000000000000000000000000000000000000000000003"

keyOf :: SecKey -> (PrivateKey, PublicKey)
keyOf s = (k, derivePublicKey k)
  where
    k = PrivateKey s True

-- | The P2PKH output of a key
payTo :: (PrivateKey, PublicKey) -> ScriptOutput
payTo (_, p) = PayPKHash (addressHash (encodeSerial p))

-- | The regtest address of a key
addressOf :: PublicKey -> Text
addressOf p = addrToText (pubKeyAddr p :: Address 'BchRegTest)

-- | A P2PKH coin of a key without tokens, and one with tokens
plainCoin :: (PrivateKey, PublicKey) -> OutPoint -> Satoshi -> SigHash -> (SigInput, PrivateKey)
plainCoin k outpoint value sh = (SigInput (payTo k) value Nothing outpoint sh Nothing, fst k)

tokenCoin :: (PrivateKey, PublicKey) -> OutPoint -> Satoshi -> TokenData -> SigHash -> (SigInput, PrivateKey)
tokenCoin k outpoint value t sh = (SigInput (payTo k) value (Just t) outpoint sh Nothing, fst k)

-- | Sign the transaction with the keys of its coins, check that the
-- library verifies it, and that the node takes it, and send it
sendSigned :: Node -> [(SigInput, PrivateKey)] -> Either String (Tx 'BchRegTest) -> IO (Tx 'BchRegTest)
sendSigned node coins built = do
  unsigned <- either fail return built
  tx <- either fail return (signTx unsigned (map fst coins) (map ((.key) . snd) coins))
  verifyStdTx @'BchRegTest tx [(s.script, s.value, s.tokens, s.outpoint) | (s, _) <- coins] `shouldBe` True
  accepted node tx `shouldReturn` Right ()
  send node tx
  return tx

-- | What @testmempoolaccept@ says of the transaction: taken, or the reason
-- that the node gives to refuse it
accepted :: Node -> Tx 'BchRegTest -> IO (Either Text ())
accepted node tx = do
  answer <- rpc node "testmempoolaccept" [Array (pure (String (hexOf tx)))]
  result <- case answer of
    Array items | [r] <- toList items -> return r
    other -> fail ("testmempoolaccept gave " <> show other)
  allowed <- at "allowed" result
  if allowed == Bool True then return (Right ()) else Left <$> textAt "reject-reason" result

send :: Node -> Tx 'BchRegTest -> IO ()
send node tx = void (rpc node "sendrawtransaction" [String (hexOf tx)])

-- | Mine one block to the first key, with the transactions of the mempool
mine :: Node -> IO ()
mine node = void (rpc node "generatetoaddress" [Number 1, String (addressOf (snd one))])

-- | The tokens of a mined output of the coin set, as the node reads them
tokensAt :: Node -> OutPoint -> IO (Maybe TokenData)
tokensAt node outpoint = do
  out <- rpc node "gettxout" [String (txHashToHex outpoint.hash), Number (fromIntegral outpoint.index)]
  case out of
    Object _ -> do
      let field :: (FromJSON a) => Text -> Maybe a
          field k = parseMaybe (withObject "an output" (.: k)) out
      unless (field "confirmations" > Just (0 :: Int)) $ fail ("not mined: " <> show outpoint)
      mapM parsed (field "tokenData")
    _ -> fail ("no output " <> show outpoint <> " in the coin set")

parsed :: (FromJSON a) => Value -> IO a
parsed v = case parseEither parseJSON v of
  Right a -> return a
  Left e -> fail ("the node wrote tokens the library does not read: " <> e <> ": " <> show v)

hexOf :: Tx n -> Text
hexOf = encodeHex . encodeTx
