{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The examples of the parameters of the store's reference, which a reader
-- of its page sends when trying an operation: each is valid on every
-- network, or absent.
--
-- warpy shows an example only if the parameter's codec writes it and reads
-- it back, and drops it otherwise without a word; so these specs hold that
-- none is dropped on any network: each example reads back with its codec on
-- every network, the operations that the page cannot send without the
-- reader's typing are exactly those listed, on every network, and the
-- parameters that have an example are the same on every network. Whether a
-- store answers each trial with success is the test of haskoin-store, which
-- runs a store.
module Haskoin.Store.Api.ExamplesSpec (spec) where

import Chains
import Data.List (sort)
import Data.Text (Text)
import Data.Text.Encoding qualified as TE
import Haskoin
import Haskoin.Store.Api
import Haskoin.Store.Api.Binfo.Params
  ( binfoAddrsCodec,
    binfoDateCodec,
    binfoDayWithExample,
    binfoTxIdCodec,
    pubKeyCodec,
  )
import Haskoin.Store.Api.Params
import Haskoin.Store.Data (BinfoAddr (..), BinfoTxId (..))
import Test.Hspec
import Warpy.Codec (Codec (..))
import Warpy.OpenApi (Described (..), Operation (..), Trial (..), trialRequests)
import Warpy.Request (ParamDoc (..))

-- | Whether a codec writes a value and reads it back.
readsBack :: (Eq a) => Codec a -> a -> Bool
readsBack c x = c.refuse x == Nothing && c.parse (c.render x) == Right x

-- | The operations whose trial on the page has blank parts, with them, by
-- method and path.
blanks :: (KnownNetwork n) => Network n -> Bool -> [((Text, Text), [Text])]
blanks net binfo =
  sort
    [ ((TE.decodeLatin1 t.method, t.template), names)
    | t <- trialRequests (storeApi net unknownLimits binfo),
      Left names <- [t.request]
    ]

-- | The parameters of the reference that have an example, by method, path
-- and name, and whether each is required.
exampled :: (KnownNetwork n) => Network n -> [((Text, Text), Text, Bool)]
exampled net =
  sort
    [ ((TE.decodeLatin1 o.method, o.template), p.name, p.isRequired)
    | DescribedHttp o <- storeApi net unknownLimits True,
      (_, p) <- o.params,
      not (null p.exampleTexts)
    ]

-- | The operations that the page cannot send until the reader types a
-- value: a category of tokens, the id of a double-spend proof and an
-- address whose public key a store knows are on no network for sure, and a
-- publication has no example.
blankOnEveryNetwork :: Bool -> [((Text, Text), [Text])]
blankOnEveryNetwork binfo =
  sort $
    [ (("GET", "/dsproof/{id}"), ["id"]),
      (("GET", "/token/{category}/holders"), ["category"]),
      (("GET", "/token/{category}/transactions"), ["category"]),
      (("GET", "/token/{category}/unspent"), ["category"]),
      (("POST", "/transactions"), ["body"])
    ]
      <> [(("GET", "/blockchain/q/pubkeyaddr/{address}"), ["address"]) | binfo]

spec :: Spec
spec = describe "The examples of the reference" $ do
  it "read back with their codecs on each chain" $
    sequence_ $
      chains $ \(net :: Network n) -> do
        (net.name, readsBack blockHashCodec (exampleBlockHash net)) `shouldBe` (net.name, True)
        (net.name, readsBack txHashCodec (exampleTxHash net)) `shouldBe` (net.name, True)
        (net.name, readsBack (addressCodec @n) exampleAddress) `shouldBe` (net.name, True)
        (net.name, readsBack (addressesCodec @n) [exampleAddress]) `shouldBe` (net.name, True)
        (net.name, readsBack (xPubCodec net) exampleXPub) `shouldBe` (net.name, True)
        (net.name, readsBack (binfoAddrsCodec @n) [BinfoAddr exampleAddress]) `shouldBe` (net.name, True)
        (net.name, readsBack binfoTxIdCodec (BinfoTxIdHash (exampleTxHash net))) `shouldBe` (net.name, True)
  it "are made of the constants of the network" $ do
    blockHashToHex (exampleBlockHash btc)
      `shouldBe` "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    txHashToHex (exampleTxHash btc) `shouldBe` "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
    exampleTime btc `shouldBe` 1231006505
    addrToText (exampleAddress :: Address 'Btc) `shouldBe` "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
    addrToText (exampleAddress :: Address 'Bch) `shouldBe` "bitcoincash:qp3wjpa3tjlj042z2wv7hahsldgwhwy0rq9sywjpyy"
    xPubExport btc exampleXPub
      `shouldBe` "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29\
                 \ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
    pubKeyCodec.render examplePublicKey
      `shouldBe` "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61de\
                 \b649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"
    map binfoDateCodec.render (binfoDayWithExample btc).examples `shouldBe` ["03-01-2009"]
  it "leave blank on each chain only the parts that no value serves everywhere" $
    sequence_ $
      concat $
        chains $ \net ->
          [ (net.name, binfo, blanks net binfo) `shouldBe` (net.name, binfo, blankOnEveryNetwork binfo)
          | binfo <- [False, True]
          ]
  it "are given to the same parameters on each chain" $
    sequence_ $
      chains $
        \net -> (net.name, exampled net) `shouldBe` (net.name, exampled btc)
  it "are given to no optional parameter but the wallet of Blockchain.info and the protection of a publication" $
    [(op, name) | (op, name, False) <- exampled btc]
      `shouldBe` sort
        [ (("GET", "/blockchain/balance"), "active"),
          (("GET", "/blockchain/export-history"), "active"),
          (("GET", "/blockchain/multiaddr"), "active"),
          (("GET", "/blockchain/unspent"), "active"),
          (("POST", "/transactions"), "exempt"),
          (("POST", "/transactions"), "protect")
        ]
