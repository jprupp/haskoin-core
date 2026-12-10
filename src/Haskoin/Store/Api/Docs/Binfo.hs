{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Store.Api.Docs.Binfo
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The words of the documentation of the API of the store that answers like Blockchain.info, as the store's
-- @swagger.yaml@ had them: for each operation, its summary, description,
-- tags, name, the meaning of its 200 and of its 404, its other errors with
-- an example of each, and examples of its answers (the type t'OpDoc'); for each parameter, what it is for and examples
-- (the type t'ParamText'). The endpoint values put them on themselves with
-- 'Haskoin.Store.Api.Docs.documented' and
-- 'Haskoin.Store.Api.Docs.explained'.
--
-- A module of data, long for that reason: the prose is kept whole and in
-- the order of the file it came from, so that it reads as documentation.
--
-- A text is written as the lines of its source, wrapped under 120 columns,
-- with 'Haskoin.Store.Api.Docs.prose', which makes of them the text that the
-- reference shows: no line break inside a paragraph, since the viewer wraps.
module Haskoin.Store.Api.Docs.Binfo
  ( -- * Operations
    operations,
    getBinfoBalanceDoc,
    postBinfoBalanceDoc,
    getBinfoRawAddrDoc,
    getBinfoMempoolDoc,
    getBinfoMultiAddrDoc,
    postBinfoMultiAddrDoc,
    getBinfoBlockDoc,
    getBinfoLatestDoc,
    getBinfoBlocksDayDoc,
    getBinfoBlockHeightDoc,
    getBinfoRawTxDoc,
    getBinfoUnspentDoc,
    postBinfoUnspentDoc,
    getBinfoHistoryDoc,
    postBinfoHistoryDoc,
    getAddressHashDoc,
    getHashAddressDoc,
    getPubKeyAddressDoc,
    getAddressPubKeyDoc,
    getPubKeyHashDoc,
    getBlockCountDoc,
    getLatestHashDoc,
    getBlockSubsidyDoc,
    getTotalOutputDoc,
    getTotalInputDoc,
    getTxFeeDoc,
    getTxResultDoc,
    getReceivedByAddressDoc,
    getSentByAddressDoc,
    getAddressBalanceDoc,
    getAddressFirstSeenDoc,

    -- * Parameters
    binfoActiveDoc,
    binfoActiveP2SHDoc,
    binfoActiveBech32Doc,
    binfoCashAddrDoc,
    binfoJsonFormatDoc,
    binfoAddrDoc,
    binfoLimitDoc,
    binfoOffsetDoc,
    xpubDeriveDoc,
    binfoTxIdIndexDoc,
    binfoOnlyShowDoc,
    binfoCountDoc,
    binfoNoCompactDoc,
    binfoCurrencyDoc,
    binfoFilterDoc,
    binfoBlockIdDoc,
    binfoFormatDoc,
    getBinfoBlocksDayMillisecondsDoc,
    getBinfoBlockHeightHeightDoc,
    binfoTxIdDoc,
    binfoConfirmationsDoc,
    binfoStartDoc,
    binfoEndDoc,
    addressParamDoc,
    hashParamDoc,
    pubKeyParamDoc,
  )
where

import Haskoin.Store.Api.Docs
  ( OpDoc (..),
    ParamText (..),
    deriveRefused,
    indexConflict,
    prose,
    walletFailed,
    walletNotReady,
  )

-- | Every operation of this part of the API, in the order of the
-- documentation.
operations :: [OpDoc]
operations =
  [ getBinfoBalanceDoc,
    postBinfoBalanceDoc,
    getBinfoRawAddrDoc,
    getBinfoMempoolDoc,
    getBinfoMultiAddrDoc,
    postBinfoMultiAddrDoc,
    getBinfoBlockDoc,
    getBinfoLatestDoc,
    getBinfoBlocksDayDoc,
    getBinfoBlockHeightDoc,
    getBinfoRawTxDoc,
    getBinfoUnspentDoc,
    postBinfoUnspentDoc,
    getBinfoHistoryDoc,
    postBinfoHistoryDoc,
    getAddressHashDoc,
    getHashAddressDoc,
    getPubKeyAddressDoc,
    getAddressPubKeyDoc,
    getPubKeyHashDoc,
    getBlockCountDoc,
    getLatestHashDoc,
    getBlockSubsidyDoc,
    getTotalOutputDoc,
    getTotalInputDoc,
    getTxFeeDoc,
    getTxResultDoc,
    getReceivedByAddressDoc,
    getSentByAddressDoc,
    getAddressBalanceDoc,
    getAddressFirstSeenDoc
  ]

-- | @GET \/blockchain\/balance@: Address or XPub Balances
getBinfoBalanceDoc :: OpDoc
getBinfoBalanceDoc =
  OpDoc
    { summary = "Address or XPub Balances",
      description =
        Just . prose $
          [ "Short balances of addresses and wallets, keyed by the address or xpub as it",
            "was given, as Blockchain.info answers."
          ],
      tags = ["Blockchain"],
      operationId = "getBinfoBalance",
      success = Just "Balance object map.",
      notFound = Just "Invalid argument.",
      errors =
        [ walletNotReady,
          walletFailed
        ],
      answers =
        [ ( 200,
            Right
              "{\"xpub6By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4Kwu1gzXHD5xBx\
              \j5HrLposEYL6PwZzpAMZ\":{\"final_balance\":84994,\"n_tx\":123,\"total_received\":137003577}}"
          )
        ]
    }

-- | @POST \/blockchain\/balance@: Address or XPub Balances
postBinfoBalanceDoc :: OpDoc
postBinfoBalanceDoc =
  OpDoc
    { summary = "Address or XPub Balances",
      description =
        Just . prose $
          [ "Like the `GET`, with the parameters in a form in the body, for requests with",
            "too many addresses to fit in a URL."
          ],
      tags = ["Blockchain"],
      operationId = "postBinfoBalance",
      success = Nothing,
      notFound = Just "Invalid argument.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"xpub6By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4Kwu1gzXHD5xBx\
              \j5HrLposEYL6PwZzpAMZ\":{\"final_balance\":84994,\"n_tx\":123,\"total_received\":137003577}}"
          )
        ]
    }

-- | @GET \/blockchain\/rawaddr\/{address}@: Address Balance & Transactions
getBinfoRawAddrDoc :: OpDoc
getBinfoRawAddrDoc =
  OpDoc
    { summary = "Address Balance & Transactions",
      description =
        Just . prose $
          [ "The balance and transactions of an address or an xpub, as Blockchain.info",
            "answers. Also served at `/blockchain/address/{address}` and",
            "`/blockchain/xpub/{address}`, for clients that use those paths."
          ],
      tags = ["Blockchain"],
      operationId = "getBinfoRawAddr",
      success = Just "Address balance & transactions.",
      notFound = Just "Invalid argument.",
      errors =
        [ deriveRefused,
          walletNotReady,
          walletFailed
        ],
      answers =
        [ ( 200,
            Right
              "{\"hash160\":\"37d070b3c6716a6174080722579fbdddad39bfb3\",\"address\":\"bitcoincash:qqmaqu9nce\
              \ck5ct5pqrjy4ulhhw66wdlkv2s7f2l9u\",\"n_tx\":2,\"n_unredeemed\":0,\"total_received\":2275183814\
              \,\"total_sent\":2275183814,\"final_balance\":0,\"txs\":[{\"hash\":\"00f304a6089a708168cd10d5ad\
              \8abd2977c36791156a55b040117cb5a3db7fad\",\"ver\":2,\"vin_sz\":1,\"vout_sz\":2,\"size\":225,\"w\
              \eight\":900,\"fee\":4500,\"relayed_by\":\"0.0.0.0\",\"lock_time\":688792,\"tx_index\":61044690\
              \36511106,\"double_spend\":false,\"time\":1621583361,\"block_index\":688793,\"block_height\":68\
              \8793,\"inputs\":[{\"sequence\":4294967294,\"witness\":\"\",\"script\":\"47304402206a11f253c803\
              \5be2d9f5958a9ca838b3fd5a1a120441885e10e6cad0fef3911f02202056263939a88fe06e7fc94368ff44c46f71e7\
              \daa603936d755b35b8b2a21c154121027eb504988cbc043dd4c9fac51685d68718a24d7f9f1d4c07b9f8c3d0432779\
              \4c\",\"index\":0,\"prev_out\":{\"spent\":true,\"script\":\"76a91437d070b3c6716a6174080722579fb\
              \dddad39bfb388ac\",\"spending_outpoints\":[{\"tx_index\":6104469036511106,\"n\":0}],\"tx_index\
              \\":5028695321485056,\"value\":2275183814,\"addr\":\"bitcoincash:qqmaqu9nceck5ct5pqrjy4ulhhw66w\
              \dlkv2s7f2l9u\",\"n\":1,\"type\":0}}],\"out\":[{\"type\":0,\"spent\":false,\"value\":15197686,\
              \\"spending_outpoints\":[],\"n\":0,\"tx_index\":6104469036511106,\"script\":\"76a9143fd3cf57704\
              \a93e9782a97a4fb5a3bf7fb1a604788ac\",\"addr\":\"bitcoincash:qqla8n6hwp9f86tc92t6f76680mlkxnqgu5\
              \flcqwfe\"},{\"type\":0,\"spent\":true,\"value\":2259981628,\"spending_outpoints\":[{\"tx_index\
              \\":8410203892883835,\"n\":0}],\"n\":1,\"tx_index\":6104469036511106,\"script\":\"76a9143ea7079\
              \54f63a225fe4630701df0924c9e835a3488ac\",\"addr\":\"bitcoincash:qql2wpu4fa36yf07gcc8q80sjfxfaq6\
              \6xssezyukg2\"}],\"result\":-2275183814,\"balance\":0},{\"hash\":\"b810589c80335083ed715c03abf6\
              \2f23968846d2f54343bac305f890f292ec8e\",\"ver\":2,\"vin_sz\":1,\"vout_sz\":2,\"size\":225,\"wei\
              \ght\":900,\"fee\":4500,\"relayed_by\":\"0.0.0.0\",\"lock_time\":688706,\"tx_index\":5028695321\
              \485056,\"double_spend\":false,\"time\":1621533785,\"block_index\":688707,\"block_height\":6887\
              \07,\"inputs\":[{\"sequence\":4294967294,\"witness\":\"\",\"script\":\"4730440220298e397d155bcd\
              \0c3371a17f11d6dc06392c72c6d4646ac27fad72e86e7f18f50220471c7338a0f4573955e52a95c4c2717f5ae5d369\
              \ad153ae62749d0dcd9250482412103c60a0fd16eaf3c72dee4bf12a566ee3a6ae181a29b66a1f2407442f7a6d39ad2\
              \\",\"index\":0,\"prev_out\":{\"spent\":true,\"script\":\"76a9145124c4e68eed7ffc6110c2326d7d373\
              \9f55a09eb88ac\",\"spending_outpoints\":[{\"tx_index\":5028695321485056,\"n\":0}],\"tx_index\":\
              \8915933840879415,\"value\":2775188314,\"addr\":\"bitcoincash:qpgjf38x3mkhllrpzrprymtaxuul2ksfa\
              \vle5hmhl4\",\"n\":0,\"type\":0}}],\"out\":[{\"type\":0,\"spent\":false,\"value\":500000000,\"s\
              \pending_outpoints\":[],\"n\":0,\"tx_index\":5028695321485056,\"script\":\"76a9140cfccdb98e0de7\
              \8db0deffae8681c60b306e70a088ac\",\"addr\":\"bitcoincash:qqx0ende3cx70rdsmml6ap5pcc9nqmns5qlc8y\
              \vhga\"},{\"type\":0,\"spent\":true,\"value\":2275183814,\"spending_outpoints\":[{\"tx_index\":\
              \6104469036511106,\"n\":0}],\"n\":1,\"tx_index\":5028695321485056,\"script\":\"76a91437d070b3c6\
              \716a6174080722579fbdddad39bfb388ac\",\"addr\":\"bitcoincash:qqmaqu9nceck5ct5pqrjy4ulhhw66wdlkv\
              \2s7f2l9u\"}],\"result\":2275183814,\"balance\":2275183814}]}"
          )
        ]
    }

-- | @GET \/blockchain\/unconfirmed-transactions@: Mempool Transactions
getBinfoMempoolDoc :: OpDoc
getBinfoMempoolDoc =
  OpDoc
    { summary = "Mempool Transactions",
      description = Just "Unconfirmed transactions, newest first, as Blockchain.info answers.",
      tags = ["Blockchain"],
      operationId = "getBinfoMempool",
      success = Just "Mempool transactions array.",
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"txs\":[{\"hash\":\"2e77a3d4991383bd9b5fa0e286ba00e5abcf86414edb87581a559957dc674bfa\",\"ver\
              \\":2,\"vin_sz\":1,\"vout_sz\":2,\"size\":225,\"weight\":900,\"fee\":10000,\"relayed_by\":\"0.0\
              \.0.0\",\"lock_time\":0,\"tx_index\":8806456703513386,\"double_spend\":false,\"time\":162161308\
              \0,\"block_index\":null,\"block_height\":null,\"inputs\":[{\"sequence\":4294967295,\"witness\":\
              \\"\",\"script\":\"473044022027aaf94096c0b4c3e0a8405078db67f3c8680b0e1def70c5dac307cd0f4f6c4b02\
              \2079ce8b9dbf26f9114a9a16575b478214294274d4158672ffaa758c8904aff91b4121031b3c18ce8efcf9a1ce214c\
              \b5c62489e842663b47908b43f3af789d840af71efb\",\"index\":0,\"prev_out\":{\"spent\":true,\"script\
              \\":\"76a914842b152a0bbd4647afaeceec8a6afaa90668e7c788ac\",\"spending_outpoints\":[{\"tx_index\
              \\":8806456703513386,\"n\":0}],\"tx_index\":4182415564665005,\"value\":267599400,\"addr\":\"bit\
              \coincash:qzzzk9f2pw75v3a04m8wezn2l25sv688cua892qu7q\",\"n\":0,\"type\":0}}],\"out\":[{\"type\"\
              \:0,\"spent\":false,\"value\":1002000,\"spending_outpoints\":[],\"n\":0,\"tx_index\":8806456703\
              \513386,\"script\":\"76a914e2102caa6155620b64f363295adc9c21074a26bb88ac\",\"addr\":\"bitcoincas\
              \h:qr3pqt92v92kyzmy7d3jjkkunssswj3xhv4zmfpu9p\"},{\"type\":0,\"spent\":false,\"value\":26658740\
              \0,\"spending_outpoints\":[],\"n\":1,\"tx_index\":8806456703513386,\"script\":\"76a914842b152a0\
              \bbd4647afaeceec8a6afaa90668e7c788ac\",\"addr\":\"bitcoincash:qzzzk9f2pw75v3a04m8wezn2l25sv688c\
              \ua892qu7q\"}]},{\"hash\":\"12a015002de59ce4f6d3510df37e56ebde864138acdd35051618603173ca6ee5\",\
              \\"ver\":2,\"vin_sz\":1,\"vout_sz\":2,\"size\":219,\"weight\":876,\"fee\":220,\"relayed_by\":\"\
              \0.0.0.0\",\"lock_time\":0,\"tx_index\":8072448182725635,\"double_spend\":false,\"time\":162161\
              \3078,\"block_index\":null,\"block_height\":null,\"inputs\":[{\"sequence\":0,\"witness\":\"\",\
              \\"script\":\"41c49770d0b68eb9d4552a45d3ce23ab7dc84ecded730f76903b9a4ff948ace292ba282b63ea1fa3a\
              \4203f79edffc8d00b7ef68be4a42bc530be9e9c9a6a0d2cd4412102ed4717b0f0ae1fd42423d8fa2c9ae36783bc53f\
              \7acd8839f68dc5ad58a9cf8b2\",\"index\":0,\"prev_out\":{\"spent\":true,\"script\":\"76a9145638dd\
              \a8466c4a9c7fc8557d504272b7403f4dc288ac\",\"spending_outpoints\":[{\"tx_index\":807244818272563\
              \5,\"n\":0}],\"tx_index\":1836562911653034,\"value\":7514960,\"addr\":\"bitcoincash:qptr3hdggek\
              \y48rlep2h65zzw2m5q06dcgnpyymlh5\",\"n\":1,\"type\":0}}],\"out\":[{\"type\":0,\"spent\":false,\
              \\"value\":733,\"spending_outpoints\":[],\"n\":0,\"tx_index\":8072448182725635,\"script\":\"76a\
              \9145d0bafa91a9d13e1958a8c2c57de70047abd5f6688ac\",\"addr\":\"bitcoincash:qpwshtafr2w38cv432xzc\
              \477wqz8402lvczv7zvppp\"},{\"type\":0,\"spent\":false,\"value\":7514007,\"spending_outpoints\":\
              \[],\"n\":1,\"tx_index\":8072448182725635,\"script\":\"76a9145638dda8466c4a9c7fc8557d504272b740\
              \3f4dc288ac\",\"addr\":\"bitcoincash:qptr3hdggeky48rlep2h65zzw2m5q06dcgnpyymlh5\"}]}]}"
          )
        ]
    }

-- | @GET \/blockchain\/multiaddr@: Wallet Data
getBinfoMultiAddrDoc :: OpDoc
getBinfoMultiAddrDoc =
  OpDoc
    { summary = "Wallet Data",
      description =
        Just . prose $
          [ "The balances and transactions of a wallet made of addresses and xpubs, as",
            "Blockchain.info answers, with the current price of the coin in a currency",
            "of your choice.",
            "",
            "Transactions show the change to the balance of the wallet as a whole, and,",
            "by default, incoming transactions leave out outputs to other addresses",
            "(`noCompact` keeps them): a payment from an exchange can have hundreds of",
            "outputs to other people, which the wallet has no use for."
          ],
      tags = ["Blockchain"],
      operationId = "getBinfoMultiAddr",
      success = Just "Wallet information object.",
      notFound = Just "Invalid argument.",
      errors =
        [ walletNotReady,
          walletFailed
        ],
      answers =
        [ ( 200,
            Right
              "{\"addresses\":[{\"address\":\"xpub6By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6x\
              \LMUqxKK3wNpsgP4Kwu1gzXHD5xBxj5HrLposEYL6PwZzpAMZ\",\"change_index\":28,\"account_index\":74,\"\
              \final_balance\":84994,\"n_tx\":123,\"total_received\":137003577,\"total_sent\":136918583}],\"w\
              \allet\":{\"final_balance\":84994,\"n_tx\":2,\"n_tx_filtered\":2,\"total_received\":137003577,\
              \\"total_sent\":136918583},\"txs\":[{\"hash\":\"2c7316f0b66bf4c5a2078cdaacd679d96c2249a32736ea7\
              \d3ce36af8b6a215c0\",\"ver\":1,\"vin_sz\":2,\"vout_sz\":3,\"size\":406,\"weight\":1624,\"fee\":\
              \675,\"relayed_by\":\"0.0.0.0\",\"lock_time\":0,\"tx_index\":\"2c7316f0b66bf4c5a2078cdaacd679d9\
              \6c2249a32736ea7d3ce36af8b6a215c0\",\"double_spend\":false,\"time\":1613556477,\"block_index\":\
              \675214,\"block_height\":675214,\"inputs\":[{\"sequence\":4294967295,\"witness\":\"\",\"script\
              \\":\"47304402200e85d6f05cf9675f60382fda3e245695e12bb478128c701447e8b85d0321921d02200a862465200\
              \9ce2413718d748194ab020aef2945721c9a29e859de034a00291841210266490eabd32e0a0eb4de6089590e6dbf5bd\
              \8b5411a3ec4b78cf40091e7200c23\",\"index\":0,\"prev_out\":{\"spent\":true,\"script\":\"76a91437\
              \be7ac52f6f08899051efe89f228c14a171bb2588ac\",\"xpub\":{\"path\":\"M/0/66\",\"m\":\"xpub6By8JDa\
              \Pr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4Kwu1gzXHD5xBxj5HrLposEYL6Pw\
              \ZzpAMZ\"},\"spending_outpoints\":[{\"tx_index\":\"2c7316f0b66bf4c5a2078cdaacd679d96c2249a32736\
              \ea7d3ce36af8b6a215c0\",\"n\":0}],\"tx_index\":\"671ba5996381a919c7b88415513ca1db54528e3741282a\
              \44228f7eea4d23ffad\",\"value\":21000,\"addr\":\"bitcoincash:qqmmu7k99ahs3zvs28h738ez3s22zudmy5\
              \squrulad\",\"n\":1,\"type\":0}},{\"sequence\":4294967295,\"witness\":\"\",\"script\":\"4730440\
              \22030ade2f8405e47001dfe816fb2047cb4f6beff185c942e325d7b3070dca66622022001c0bb027e88d3ea2fce18c\
              \47553461dd063a0a26aa0f69252dcce8e26fe8cbc41210269115d4edff9823c494195a0e3a9497d868c61c43c76c37\
              \f851e28655d4fad60\",\"index\":1,\"prev_out\":{\"spent\":true,\"script\":\"76a914f1d4f42b339a3b\
              \c881085e4babfb0db98db8887888ac\",\"spending_outpoints\":[{\"tx_index\":\"2c7316f0b66bf4c5a2078\
              \cdaacd679d96c2249a32736ea7d3ce36af8b6a215c0\",\"n\":1}],\"tx_index\":\"ac99b50918e84857b84a13b\
              \27a0635a9f0474d6e20ddae0b5d05f3b8503d3e5c\",\"value\":546,\"addr\":\"bitcoincash:qrcafaptxwdrh\
              \jyppp0yh2lmpkucmwyg0qf590pgku\",\"n\":1,\"type\":0}}],\"out\":[{\"type\":0,\"spent\":true,\"va\
              \lue\":4485,\"spending_outpoints\":[{\"tx_index\":\"26ce9896f0f64349670735bdc30fb42adadac61348e\
              \403e78c5f92c3fb697355\",\"n\":2}],\"n\":0,\"tx_index\":\"2c7316f0b66bf4c5a2078cdaacd679d96c224\
              \9a32736ea7d3ce36af8b6a215c0\",\"script\":\"76a9147cf27910c2aa3e86e9d69f5bb8dc0f677a0e83fb88ac\
              \\",\"addr\":\"bitcoincash:qp70y7gsc24raphf6604hwxupanh5r5rlvh3jvjjan\",\"xpub\":{\"path\":\"M/\
              \0/68\",\"m\":\"xpub6By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4K\
              \wu1gzXHD5xBxj5HrLposEYL6PwZzpAMZ\"}},{\"type\":0,\"spent\":true,\"value\":15840,\"spending_out\
              \points\":[{\"tx_index\":\"26ce9896f0f64349670735bdc30fb42adadac61348e403e78c5f92c3fb697355\",\
              \\"n\":3}],\"n\":1,\"tx_index\":\"2c7316f0b66bf4c5a2078cdaacd679d96c2249a32736ea7d3ce36af8b6a21\
              \5c0\",\"script\":\"76a91457743547f518ef1ebf928e0065036230f246680288ac\",\"addr\":\"bitcoincash\
              \:qpthgd2875vw784lj28qqegrvgc0y3ngqga8fpcy8k\",\"xpub\":{\"path\":\"M/1/22\",\"m\":\"xpub6By8JD\
              \aPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4Kwu1gzXHD5xBxj5HrLposEYL6P\
              \wZzpAMZ\"}},{\"type\":0,\"spent\":false,\"value\":546,\"spending_outpoints\":[],\"n\":2,\"tx_i\
              \ndex\":\"2c7316f0b66bf4c5a2078cdaacd679d96c2249a32736ea7d3ce36af8b6a215c0\",\"script\":\"76a91\
              \40c511401eb2e64aee8f1fc3dc49869b32819845f88ac\",\"addr\":\"bitcoincash:qqx9z9qpavhxfthg787rm3y\
              \cdxejsxvytu8zyrvhsf\"}],\"result\":-675,\"balance\":91015},{\"hash\":\"0e81fa97ae5106f6e967de9\
              \12908ee261473575e890e815fa78084f9d1b68382\",\"ver\":1,\"vin_sz\":4,\"vout_sz\":3,\"size\":703,\
              \\"weight\":2812,\"fee\":1557,\"relayed_by\":\"0.0.0.0\",\"lock_time\":0,\"tx_index\":\"0e81fa9\
              \7ae5106f6e967de912908ee261473575e890e815fa78084f9d1b68382\",\"double_spend\":false,\"time\":16\
              \13556294,\"block_index\":675214,\"block_height\":675214,\"inputs\":[{\"sequence\":4294967295,\
              \\"witness\":\"\",\"script\":\"483045022100a3d05e493ed722b9c9519ea77d2d3c139d70bb117497d8e517fb\
              \8b5b196ceeaf0220608a93847c452c461ad841eabccc75e065c310e8ae93ad6e60953e6c089a297c412103b4c6da64\
              \74554411af1f6ed8deeeafab9848bc6bfc6cb716f135e7dd674f7a26\",\"index\":0,\"prev_out\":{\"spent\"\
              \:true,\"script\":\"76a9141369d9bd3ea79896797c4143c97e9748cc06262d88ac\",\"xpub\":{\"path\":\"M\
              \/0/65\",\"m\":\"xpub6By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4\
              \Kwu1gzXHD5xBxj5HrLposEYL6PwZzpAMZ\"},\"spending_outpoints\":[{\"tx_index\":\"0e81fa97ae5106f6e\
              \967de912908ee261473575e890e815fa78084f9d1b68382\",\"n\":0}],\"tx_index\":\"4890ab0fed725daa088\
              \79afcea302a4c7925c094c98676cab3edcaa186adbc41\",\"value\":7000,\"addr\":\"bitcoincash:qqfknkda\
              \86ne39ne03q58jt7jayvcp3x95u9mrv7ra\",\"n\":0,\"type\":0}},{\"sequence\":4294967295,\"witness\"\
              \:\"\",\"script\":\"483045022100b2e36d340c3ba421f762ce1e4adde0a8c7cf550aa30022a4add6ac1003ea1a7\
              \d02200cd9d8ccba03a33eccd6f4108189962067597d25d969b9f3ab019212a0bb6824412102e14eaaa6cec9deefe59\
              \83dec61bbb2c9fc82dbbc124d395d97d26494864f30ec\",\"index\":1,\"prev_out\":{\"spent\":true,\"scr\
              \ipt\":\"76a9148ecd9c021c8650db874940103f1f77e6da14d88e88ac\",\"xpub\":{\"path\":\"M/1/19\",\"m\
              \\":\"xpub6By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4Kwu1gzXHD5x\
              \Bxj5HrLposEYL6PwZzpAMZ\"},\"spending_outpoints\":[{\"tx_index\":\"0e81fa97ae5106f6e967de912908\
              \ee261473575e890e815fa78084f9d1b68382\",\"n\":1}],\"tx_index\":\"4890ab0fed725daa08879afcea302a\
              \4c7925c094c98676cab3edcaa186adbc41\",\"value\":45732,\"addr\":\"bitcoincash:qz8vm8qzrjr9pku8f9\
              \qpq0clwlnd59xc3cvrfxdpkr\",\"n\":1,\"type\":0}},{\"sequence\":4294967295,\"witness\":\"\",\"sc\
              \ript\":\"483045022100ff406af352e0680f20c3efcf8a7915ee8c2f1322073fce5736cdc7d264576ad00220637ce\
              \c6bd985f68395bc5a29e7c15fd8a5b74dafd169c2aed86e453c91eb196a4121025b8a5938fad2f4e6cc7d7a32dd2b6\
              \a206a0082e2c6ecdd5ab5a15e855e1a2ff3\",\"index\":2,\"prev_out\":{\"spent\":true,\"script\":\"76\
              \a914bcd2b9001eea656e1a69f280cdc8dd86dbc8bf9288ac\",\"xpub\":{\"path\":\"M/1/20\",\"m\":\"xpub6\
              \By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4Kwu1gzXHD5xBxj5HrLpos\
              \EYL6PwZzpAMZ\"},\"spending_outpoints\":[{\"tx_index\":\"0e81fa97ae5106f6e967de912908ee26147357\
              \5e890e815fa78084f9d1b68382\",\"n\":2}],\"tx_index\":\"671ba5996381a919c7b88415513ca1db54528e37\
              \41282a44228f7eea4d23ffad\",\"value\":19515,\"addr\":\"bitcoincash:qz7d9wgqrm4x2ms6d8egpnwgmkrd\
              \hj9ljg80neqzgv\",\"n\":0,\"type\":0}},{\"sequence\":4294967295,\"witness\":\"\",\"script\":\"4\
              \730440220445da9cea01832fbb4882b8aeb12189a91f32c9e0eec42c2b8ab0f5af40c38de02202378f8f3e774c3515\
              \e7082460c34faf5631dbadc0fff0720849aabcc70b41dc44121028c8ec4b2d812141f34ecc23ed6b533ee1c36e1654\
              \61905dae99595072529957e\",\"index\":3,\"prev_out\":{\"spent\":true,\"script\":\"76a91401b513b7\
              \affb4ff8ca96d1e25a78431687d7709e88ac\",\"spending_outpoints\":[{\"tx_index\":\"0e81fa97ae5106f\
              \6e967de912908ee261473575e890e815fa78084f9d1b68382\",\"n\":3}],\"tx_index\":\"adbaa9b985968e423\
              \69f5dc96890480c84ee68537fb0c200a2a09dc3bdd6c2d3\",\"value\":546,\"addr\":\"bitcoincash:qqqm2ya\
              \h4la5l7x2jmg7ykncgvtg04msncm9ta8v9e\",\"n\":0,\"type\":0}}],\"out\":[{\"type\":0,\"spent\":tru\
              \e,\"value\":690,\"spending_outpoints\":[{\"tx_index\":\"26ce9896f0f64349670735bdc30fb42adadac6\
              \1348e403e78c5f92c3fb697355\",\"n\":0}],\"n\":0,\"tx_index\":\"0e81fa97ae5106f6e967de912908ee26\
              \1473575e890e815fa78084f9d1b68382\",\"script\":\"76a914be0322af705fa04d0550606dee421dbfc28d7d99\
              \88ac\",\"addr\":\"bitcoincash:qzlqxg40wp06qng92psxmmjzrklu9rtanyazwxtjqa\",\"xpub\":{\"path\":\
              \\"M/1/21\",\"m\":\"xpub6By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNps\
              \gP4Kwu1gzXHD5xBxj5HrLposEYL6PwZzpAMZ\"}},{\"type\":0,\"spent\":true,\"value\":70000,\"spending\
              \_outpoints\":[{\"tx_index\":\"26ce9896f0f64349670735bdc30fb42adadac61348e403e78c5f92c3fb697355\
              \\",\"n\":1}],\"n\":1,\"tx_index\":\"0e81fa97ae5106f6e967de912908ee261473575e890e815fa78084f9d1\
              \b68382\",\"script\":\"76a914e53b8bc9d022aecb0cdd2f3eb874b6d563e73d8f88ac\",\"addr\":\"bitcoinc\
              \ash:qrjnhz7f6q32ajcvm5hnawr5km2k8eea3u5mcg7n9s\",\"xpub\":{\"path\":\"M/0/67\",\"m\":\"xpub6By\
              \8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4Kwu1gzXHD5xBxj5HrLposEY\
              \L6PwZzpAMZ\"}},{\"type\":0,\"spent\":false,\"value\":546,\"spending_outpoints\":[],\"n\":2,\"t\
              \x_index\":\"0e81fa97ae5106f6e967de912908ee261473575e890e815fa78084f9d1b68382\",\"script\":\"76\
              \a914c45f36d8156fa82e2f380452b0c42abd0a7aeedc88ac\",\"addr\":\"bitcoincash:qrz97dkcz4h6st308qz9\
              \9vxy927s57hwmszhkl5hdv\"}],\"result\":-1557,\"balance\":91690}],\"info\":{\"nconnected\":0,\"c\
              \onversion\":1.0e8,\"symbol_local\":{\"code\":\"EUR\",\"symbol\":\"€\",\"name\":\"Euro\",\"\
              \conversion\":170436.14609786443,\"symbolAppearsAfter\":false,\"local\":true},\"symbol_btc\":{\
              \\"code\":\"BCH\",\"symbol\":\"BCH\",\"name\":\"Bitcoin Cash\",\"conversion\":1.0e8,\"symbo\
              \lAppearsAfter\":true,\"local\":false},\"latest_block\":{\"hash\":\"0000000000000000005d55b8ab4\
              \de4c864b815edf9fb52278d69a614c3c7c72a\",\"height\":688824,\"time\":1621613356,\"block_index\":\
              \688824}},\"recommend_include_fee\":true,\"cash_addr\":true}"
          )
        ]
    }

-- | @POST \/blockchain\/multiaddr@: Wallet Data
postBinfoMultiAddrDoc :: OpDoc
postBinfoMultiAddrDoc =
  OpDoc
    { summary = "Wallet Data",
      description =
        Just . prose $
          [ "Like the `GET`, with the parameters in a form in the body, for wallets with",
            "too many addresses to fit in a URL."
          ],
      tags = ["Blockchain"],
      operationId = "postBinfoMultiAddr",
      success = Nothing,
      notFound = Just "Invalid argument.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"addresses\":[{\"address\":\"xpub6By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6x\
              \LMUqxKK3wNpsgP4Kwu1gzXHD5xBxj5HrLposEYL6PwZzpAMZ\",\"change_index\":28,\"account_index\":74,\"\
              \final_balance\":84994,\"n_tx\":123,\"total_received\":137003577,\"total_sent\":136918583}],\"w\
              \allet\":{\"final_balance\":84994,\"n_tx\":2,\"n_tx_filtered\":2,\"total_received\":137003577,\
              \\"total_sent\":136918583},\"txs\":[{\"hash\":\"2c7316f0b66bf4c5a2078cdaacd679d96c2249a32736ea7\
              \d3ce36af8b6a215c0\",\"ver\":1,\"vin_sz\":2,\"vout_sz\":3,\"size\":406,\"weight\":1624,\"fee\":\
              \675,\"relayed_by\":\"0.0.0.0\",\"lock_time\":0,\"tx_index\":\"2c7316f0b66bf4c5a2078cdaacd679d9\
              \6c2249a32736ea7d3ce36af8b6a215c0\",\"double_spend\":false,\"time\":1613556477,\"block_index\":\
              \675214,\"block_height\":675214,\"inputs\":[{\"sequence\":4294967295,\"witness\":\"\",\"script\
              \\":\"47304402200e85d6f05cf9675f60382fda3e245695e12bb478128c701447e8b85d0321921d02200a862465200\
              \9ce2413718d748194ab020aef2945721c9a29e859de034a00291841210266490eabd32e0a0eb4de6089590e6dbf5bd\
              \8b5411a3ec4b78cf40091e7200c23\",\"index\":0,\"prev_out\":{\"spent\":true,\"script\":\"76a91437\
              \be7ac52f6f08899051efe89f228c14a171bb2588ac\",\"xpub\":{\"path\":\"M/0/66\",\"m\":\"xpub6By8JDa\
              \Pr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4Kwu1gzXHD5xBxj5HrLposEYL6Pw\
              \ZzpAMZ\"},\"spending_outpoints\":[{\"tx_index\":\"2c7316f0b66bf4c5a2078cdaacd679d96c2249a32736\
              \ea7d3ce36af8b6a215c0\",\"n\":0}],\"tx_index\":\"671ba5996381a919c7b88415513ca1db54528e3741282a\
              \44228f7eea4d23ffad\",\"value\":21000,\"addr\":\"bitcoincash:qqmmu7k99ahs3zvs28h738ez3s22zudmy5\
              \squrulad\",\"n\":1,\"type\":0}},{\"sequence\":4294967295,\"witness\":\"\",\"script\":\"4730440\
              \22030ade2f8405e47001dfe816fb2047cb4f6beff185c942e325d7b3070dca66622022001c0bb027e88d3ea2fce18c\
              \47553461dd063a0a26aa0f69252dcce8e26fe8cbc41210269115d4edff9823c494195a0e3a9497d868c61c43c76c37\
              \f851e28655d4fad60\",\"index\":1,\"prev_out\":{\"spent\":true,\"script\":\"76a914f1d4f42b339a3b\
              \c881085e4babfb0db98db8887888ac\",\"spending_outpoints\":[{\"tx_index\":\"2c7316f0b66bf4c5a2078\
              \cdaacd679d96c2249a32736ea7d3ce36af8b6a215c0\",\"n\":1}],\"tx_index\":\"ac99b50918e84857b84a13b\
              \27a0635a9f0474d6e20ddae0b5d05f3b8503d3e5c\",\"value\":546,\"addr\":\"bitcoincash:qrcafaptxwdrh\
              \jyppp0yh2lmpkucmwyg0qf590pgku\",\"n\":1,\"type\":0}}],\"out\":[{\"type\":0,\"spent\":true,\"va\
              \lue\":4485,\"spending_outpoints\":[{\"tx_index\":\"26ce9896f0f64349670735bdc30fb42adadac61348e\
              \403e78c5f92c3fb697355\",\"n\":2}],\"n\":0,\"tx_index\":\"2c7316f0b66bf4c5a2078cdaacd679d96c224\
              \9a32736ea7d3ce36af8b6a215c0\",\"script\":\"76a9147cf27910c2aa3e86e9d69f5bb8dc0f677a0e83fb88ac\
              \\",\"addr\":\"bitcoincash:qp70y7gsc24raphf6604hwxupanh5r5rlvh3jvjjan\",\"xpub\":{\"path\":\"M/\
              \0/68\",\"m\":\"xpub6By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4K\
              \wu1gzXHD5xBxj5HrLposEYL6PwZzpAMZ\"}},{\"type\":0,\"spent\":true,\"value\":15840,\"spending_out\
              \points\":[{\"tx_index\":\"26ce9896f0f64349670735bdc30fb42adadac61348e403e78c5f92c3fb697355\",\
              \\"n\":3}],\"n\":1,\"tx_index\":\"2c7316f0b66bf4c5a2078cdaacd679d96c2249a32736ea7d3ce36af8b6a21\
              \5c0\",\"script\":\"76a91457743547f518ef1ebf928e0065036230f246680288ac\",\"addr\":\"bitcoincash\
              \:qpthgd2875vw784lj28qqegrvgc0y3ngqga8fpcy8k\",\"xpub\":{\"path\":\"M/1/22\",\"m\":\"xpub6By8JD\
              \aPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4Kwu1gzXHD5xBxj5HrLposEYL6P\
              \wZzpAMZ\"}},{\"type\":0,\"spent\":false,\"value\":546,\"spending_outpoints\":[],\"n\":2,\"tx_i\
              \ndex\":\"2c7316f0b66bf4c5a2078cdaacd679d96c2249a32736ea7d3ce36af8b6a215c0\",\"script\":\"76a91\
              \40c511401eb2e64aee8f1fc3dc49869b32819845f88ac\",\"addr\":\"bitcoincash:qqx9z9qpavhxfthg787rm3y\
              \cdxejsxvytu8zyrvhsf\"}],\"result\":-675,\"balance\":91015},{\"hash\":\"0e81fa97ae5106f6e967de9\
              \12908ee261473575e890e815fa78084f9d1b68382\",\"ver\":1,\"vin_sz\":4,\"vout_sz\":3,\"size\":703,\
              \\"weight\":2812,\"fee\":1557,\"relayed_by\":\"0.0.0.0\",\"lock_time\":0,\"tx_index\":\"0e81fa9\
              \7ae5106f6e967de912908ee261473575e890e815fa78084f9d1b68382\",\"double_spend\":false,\"time\":16\
              \13556294,\"block_index\":675214,\"block_height\":675214,\"inputs\":[{\"sequence\":4294967295,\
              \\"witness\":\"\",\"script\":\"483045022100a3d05e493ed722b9c9519ea77d2d3c139d70bb117497d8e517fb\
              \8b5b196ceeaf0220608a93847c452c461ad841eabccc75e065c310e8ae93ad6e60953e6c089a297c412103b4c6da64\
              \74554411af1f6ed8deeeafab9848bc6bfc6cb716f135e7dd674f7a26\",\"index\":0,\"prev_out\":{\"spent\"\
              \:true,\"script\":\"76a9141369d9bd3ea79896797c4143c97e9748cc06262d88ac\",\"xpub\":{\"path\":\"M\
              \/0/65\",\"m\":\"xpub6By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4\
              \Kwu1gzXHD5xBxj5HrLposEYL6PwZzpAMZ\"},\"spending_outpoints\":[{\"tx_index\":\"0e81fa97ae5106f6e\
              \967de912908ee261473575e890e815fa78084f9d1b68382\",\"n\":0}],\"tx_index\":\"4890ab0fed725daa088\
              \79afcea302a4c7925c094c98676cab3edcaa186adbc41\",\"value\":7000,\"addr\":\"bitcoincash:qqfknkda\
              \86ne39ne03q58jt7jayvcp3x95u9mrv7ra\",\"n\":0,\"type\":0}},{\"sequence\":4294967295,\"witness\"\
              \:\"\",\"script\":\"483045022100b2e36d340c3ba421f762ce1e4adde0a8c7cf550aa30022a4add6ac1003ea1a7\
              \d02200cd9d8ccba03a33eccd6f4108189962067597d25d969b9f3ab019212a0bb6824412102e14eaaa6cec9deefe59\
              \83dec61bbb2c9fc82dbbc124d395d97d26494864f30ec\",\"index\":1,\"prev_out\":{\"spent\":true,\"scr\
              \ipt\":\"76a9148ecd9c021c8650db874940103f1f77e6da14d88e88ac\",\"xpub\":{\"path\":\"M/1/19\",\"m\
              \\":\"xpub6By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4Kwu1gzXHD5x\
              \Bxj5HrLposEYL6PwZzpAMZ\"},\"spending_outpoints\":[{\"tx_index\":\"0e81fa97ae5106f6e967de912908\
              \ee261473575e890e815fa78084f9d1b68382\",\"n\":1}],\"tx_index\":\"4890ab0fed725daa08879afcea302a\
              \4c7925c094c98676cab3edcaa186adbc41\",\"value\":45732,\"addr\":\"bitcoincash:qz8vm8qzrjr9pku8f9\
              \qpq0clwlnd59xc3cvrfxdpkr\",\"n\":1,\"type\":0}},{\"sequence\":4294967295,\"witness\":\"\",\"sc\
              \ript\":\"483045022100ff406af352e0680f20c3efcf8a7915ee8c2f1322073fce5736cdc7d264576ad00220637ce\
              \c6bd985f68395bc5a29e7c15fd8a5b74dafd169c2aed86e453c91eb196a4121025b8a5938fad2f4e6cc7d7a32dd2b6\
              \a206a0082e2c6ecdd5ab5a15e855e1a2ff3\",\"index\":2,\"prev_out\":{\"spent\":true,\"script\":\"76\
              \a914bcd2b9001eea656e1a69f280cdc8dd86dbc8bf9288ac\",\"xpub\":{\"path\":\"M/1/20\",\"m\":\"xpub6\
              \By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4Kwu1gzXHD5xBxj5HrLpos\
              \EYL6PwZzpAMZ\"},\"spending_outpoints\":[{\"tx_index\":\"0e81fa97ae5106f6e967de912908ee26147357\
              \5e890e815fa78084f9d1b68382\",\"n\":2}],\"tx_index\":\"671ba5996381a919c7b88415513ca1db54528e37\
              \41282a44228f7eea4d23ffad\",\"value\":19515,\"addr\":\"bitcoincash:qz7d9wgqrm4x2ms6d8egpnwgmkrd\
              \hj9ljg80neqzgv\",\"n\":0,\"type\":0}},{\"sequence\":4294967295,\"witness\":\"\",\"script\":\"4\
              \730440220445da9cea01832fbb4882b8aeb12189a91f32c9e0eec42c2b8ab0f5af40c38de02202378f8f3e774c3515\
              \e7082460c34faf5631dbadc0fff0720849aabcc70b41dc44121028c8ec4b2d812141f34ecc23ed6b533ee1c36e1654\
              \61905dae99595072529957e\",\"index\":3,\"prev_out\":{\"spent\":true,\"script\":\"76a91401b513b7\
              \affb4ff8ca96d1e25a78431687d7709e88ac\",\"spending_outpoints\":[{\"tx_index\":\"0e81fa97ae5106f\
              \6e967de912908ee261473575e890e815fa78084f9d1b68382\",\"n\":3}],\"tx_index\":\"adbaa9b985968e423\
              \69f5dc96890480c84ee68537fb0c200a2a09dc3bdd6c2d3\",\"value\":546,\"addr\":\"bitcoincash:qqqm2ya\
              \h4la5l7x2jmg7ykncgvtg04msncm9ta8v9e\",\"n\":0,\"type\":0}}],\"out\":[{\"type\":0,\"spent\":tru\
              \e,\"value\":690,\"spending_outpoints\":[{\"tx_index\":\"26ce9896f0f64349670735bdc30fb42adadac6\
              \1348e403e78c5f92c3fb697355\",\"n\":0}],\"n\":0,\"tx_index\":\"0e81fa97ae5106f6e967de912908ee26\
              \1473575e890e815fa78084f9d1b68382\",\"script\":\"76a914be0322af705fa04d0550606dee421dbfc28d7d99\
              \88ac\",\"addr\":\"bitcoincash:qzlqxg40wp06qng92psxmmjzrklu9rtanyazwxtjqa\",\"xpub\":{\"path\":\
              \\"M/1/21\",\"m\":\"xpub6By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNps\
              \gP4Kwu1gzXHD5xBxj5HrLposEYL6PwZzpAMZ\"}},{\"type\":0,\"spent\":true,\"value\":70000,\"spending\
              \_outpoints\":[{\"tx_index\":\"26ce9896f0f64349670735bdc30fb42adadac61348e403e78c5f92c3fb697355\
              \\",\"n\":1}],\"n\":1,\"tx_index\":\"0e81fa97ae5106f6e967de912908ee261473575e890e815fa78084f9d1\
              \b68382\",\"script\":\"76a914e53b8bc9d022aecb0cdd2f3eb874b6d563e73d8f88ac\",\"addr\":\"bitcoinc\
              \ash:qrjnhz7f6q32ajcvm5hnawr5km2k8eea3u5mcg7n9s\",\"xpub\":{\"path\":\"M/0/67\",\"m\":\"xpub6By\
              \8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4Kwu1gzXHD5xBxj5HrLposEY\
              \L6PwZzpAMZ\"}},{\"type\":0,\"spent\":false,\"value\":546,\"spending_outpoints\":[],\"n\":2,\"t\
              \x_index\":\"0e81fa97ae5106f6e967de912908ee261473575e890e815fa78084f9d1b68382\",\"script\":\"76\
              \a914c45f36d8156fa82e2f380452b0c42abd0a7aeedc88ac\",\"addr\":\"bitcoincash:qrz97dkcz4h6st308qz9\
              \9vxy927s57hwmszhkl5hdv\"}],\"result\":-1557,\"balance\":91690}],\"info\":{\"nconnected\":0,\"c\
              \onversion\":1.0e8,\"symbol_local\":{\"code\":\"EUR\",\"symbol\":\"€\",\"name\":\"Euro\",\"\
              \conversion\":170436.14609786443,\"symbolAppearsAfter\":false,\"local\":true},\"symbol_btc\":{\
              \\"code\":\"BCH\",\"symbol\":\"BCH\",\"name\":\"Bitcoin Cash\",\"conversion\":1.0e8,\"symbo\
              \lAppearsAfter\":true,\"local\":false},\"latest_block\":{\"hash\":\"0000000000000000005d55b8ab4\
              \de4c864b815edf9fb52278d69a614c3c7c72a\",\"height\":688824,\"time\":1621613356,\"block_index\":\
              \688824}},\"recommend_include_fee\":true,\"cash_addr\":true}"
          )
        ]
    }

-- | @GET \/blockchain\/rawblock\/{block}@: Raw Block
getBinfoBlockDoc :: OpDoc
getBinfoBlockDoc =
  OpDoc
    { summary = "Raw Block",
      description =
        Just . prose $
          [ "A block with its transactions, by hash or height, as Blockchain.info answers.",
            "With `format=hex`, the block serialized as in the peer-to-peer protocol."
          ],
      tags = ["Blockchain"],
      operationId = "getBinfoBlock",
      success = Just "Raw block with transaction data.",
      notFound = Just "Block not found.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"hash\":\"000000001aeae195809d120b5d66a39c83eb48792e068f8ea1fea19d84a4278a\",\"ver\":1,\"pre\
              \v_block\":\"000000000845517b31c6820d83f25cff46429bf136a7515fe504116427e60f8e\",\"mrkl_root\":\
              \\"27f1d66f8a1ee5280f4e92508dcb647e954d53004905d08a75574daee4988360\",\"time\":1270916538,\"bit\
              \s\":472518933,\"next_block\":[\"000000001c920d495e1eeef2452b6d1c6c229a919b28196c103ecffebabee1\
              \41\"],\"fee\":0,\"nonce\":58489010,\"n_tx\":1,\"size\":216,\"block_index\":50000,\"main_chain\
              \\":true,\"height\":50000,\"weight\":0,\"tx\":[{\"hash\":\"27f1d66f8a1ee5280f4e92508dcb647e954d\
              \53004905d08a75574daee4988360\",\"ver\":1,\"vin_sz\":1,\"vout_sz\":1,\"size\":135,\"weight\":54\
              \0,\"fee\":0,\"relayed_by\":\"0.0.0.0\",\"lock_time\":0,\"tx_index\":3395786307389866,\"double_\
              \spend\":false,\"time\":1270916538,\"block_index\":50000,\"block_height\":50000,\"inputs\":[{\"\
              \sequence\":4294967295,\"witness\":\"\",\"script\":\"0415112a1c02c100\",\"index\":0,\"prev_out\
              \\":\
              \{\"type\":0,\"spent\":true,\"value\":0,\"spending_outpoints\":[{\"tx_index\":339\
              \5786307389866,\"n\":0}],\"n\":4294967295,\"tx_index\":0,\"script\":\"\"}\
              \}],\"out\":[{\"type\":0,\"spent\":true,\"value\":5000000000,\"spending_outpoints\":[{\"\
              \tx_index\":2434377525635237,\"n\":24}],\"n\":0,\"tx_index\":3395786307389866,\"script\":\"4104\
              \a9d6840fdd1497b3067b8066db783acf90bf42071a38fe2cf6d2d8a04835d0b5c45716d8d6012ab5d56c7824c39718\
              \f7bc7486d389cd0047f53785f9a63c0c9dac\",\"addr\":\"bitcoincash:qr52xkse9lqlpmfuzlx2lshmx4qnchlj\
              \ns9fmxxydw\"}]}]}"
          ),
          ( 200,
            Left
              "010000008e0fe627641104e55f51a736f19b4246ff5cf2830d82c6317b51450800000000608398e4ae4d57758ad00549\
              \00534d957e64cb8d50924e0f28e51e8a6fd6f127baa5c04b15112a1cb2787c0301010000000100000000000000000000\
              \00000000000000000000000000000000000000000000ffffffff080415112a1c02c100ffffffff0100f2052a01000000\
              \434104a9d6840fdd1497b3067b8066db783acf90bf42071a38fe2cf6d2d8a04835d0b5c45716d8d6012ab5d56c7824c3\
              \9718f7bc7486d389cd0047f53785f9a63c0c9dac00000000"
          )
        ]
    }

-- | @GET \/blockchain\/latestblock@: Latest Block
getBinfoLatestDoc :: OpDoc
getBinfoLatestDoc =
  OpDoc
    { summary = "Latest Block",
      description =
        Just . prose $
          [ "The newest block, as Blockchain.info answers, with the ids of its",
            "transactions."
          ],
      tags = ["Blockchain"],
      operationId = "getBinfoLatest",
      success = Just "Latest block and list of transactions.",
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"height\":688824,\"hash\":\"0000000000000000005d55b8ab4de4c864b815edf9fb52278d69a614c3c7c72a\
              \\",\"time\":1621613356,\"block_index\":1621613356,\"txIndexes\":[\"4c38eb2b05ee5ed21d4f04aca26\
              \4b6b5c2ecdebc463979880f34ff11d61b9df7\",\"01823b17775de166d63f1a04cfb6dcdb758a864037808d8855db\
              \20e186db8a25\",\"0448ff64f09a9b2942098edb92bf9ceb75277a21e4f3df5e33867b293aad7ec3\",\"069023d5\
              \6d47fa2c6f0f435b50fd160f7d2696ad73008753e344264750f48414\",\"07145f7740f1204908194f9fec585b233\
              \d7b2b6dd260e43e4879f2affea02851\",\"07ff00c1b6b058ee5823005fe05209f54ee71ed2059528a378aaa0bda9\
              \b8c2d6\",\"08756d7b411d0ac4993f890fd216501944b1b4bc61df69ddaa9f721a4c75ec2a\",\"0983b46978824f\
              \eafcc7c67b5b0df164c81d8a71d9c02e0dd9b470d5f66c1a58\",\"0a23d6bf0a8f7298bd422576d51eaab3e6a51e6\
              \b176424bfc61df48063b87a6c\",\"0c08237a85fd2583958bfef936ef4c43784d0f13c57753e12492d304b7cf6155\
              \\",\"0c090bd29a8b29f9f0ac36ad88c9ff0b5087f08ac51342de8a44f36bcfe20911\",\"0cb873849e4f72fdab5c\
              \91b37bc3937c2c1b495349fa5424f57d4c9c72f62ead\",\"0e5b552bffa5e732307f2c33ffbbc5ac8f523bfa991fd\
              \5a2711c8a5e698fe626\",\"0f75524e1f8e0018275fb70a7463b0ac92f712485348bd0f0229baaf7149c039\",\"1\
              \713d89ecaa24b8a82fee48740c032969a1be453608c760a36e9ac0c2925c568\",\"1ab310ab552ce3a8103a565b9b\
              \63988898da47c0371d25cd51ad718c07173a9e\",\"1c2ed964c3c5f825dfe67e3b1bd432cbfff712c69c94c9972cc\
              \790cd6d9690cf\",\"1ffedd33d7df4777c4f623669b678a3a0ddda9649539d098522caa51ef4f8a61\",\"2216e24\
              \9cbf1eedc8fc525c74a64db4336da381cca724161bafbbef2cf713510\",\"22a9d5a370cf548c2e5155109eca8e29\
              \c0cd88f5b16e2db8c2e63fa0a71c48d2\",\"23e4aa5d99ee70c33dedd634435d208182f8b50f64a301766ba88c414\
              \3619cb1\",\"26ad4b3701e7d23ef4cee7408a21393afe28ad03e4524788cc1fc18949a2a29a\",\"270b9cc678b56\
              \a04aba36be6254acdc21ab11c9e3eb1ab6539595dcc35180742\",\"29e14b7b36226f089b84778508434cbee387ac\
              \643a286a38f314d46649cabd2d\",\"2b977eadd3052f2640ebfa33b2e602bea12af04bb30d7912634066159bafd73\
              \8\",\"2d283d80d8244bf4e21e2bf958b35d9946a7dacc6032b8ca75955ce649889619\",\"33feebf0f5712ddaba4\
              \75f4cf56cc10c33c1e8b6630885c1d16f0903b5f28f49\",\"3b4749b05d4489fe3509a0eaeaa3bf84ebd18d9e899a\
              \4c0f93cec4906f0b4c72\",\"3c445791dc93009e9e82a2cc7e1f063d2aaaba3541c79a5278e24b05d092f373\",\"\
              \3e3e7b8c6a8ed50b44358d3501b4172cce9f7e6be2c3fa682cef69bc1b77ebbc\",\"420d4e957e75a248a003349c6\
              \f36780bd7bac479af31e26d52bfc1580f1e05f4\",\"43c659f05fe4bac95041ee8ad9cb487fb5c178f260ad111f79\
              \555c6208d465d6\",\"448b6610021f4f74a7376da139167a85fc8fd34a9aa0c845841439a574676df0\",\"44e231\
              \44d415417fae2d03f071621f7f87ffa4847a131b28e220238a82858384\",\"45a34bf311e2544428a35924701a216\
              \306da67a1fd921a95520c130e164ceb40\",\"45f96d25c71bac0f5026428b4a114ea4821e6923e7223fc9730e9cba\
              \cc52a476\",\"47c83dde8a4ce80efcd63981f27fd90780f8f51694f7a83de66f15be201deaf0\",\"47f43223ebde\
              \d3e0397d143692ad93197d0c36fd2033cb6c21619cac26372783\",\"4b86e1d7d66159eb795f059996ce2d25ae9b7\
              \adf1c4a08b7b77e3fd29d683588\",\"4c237092cc3a1f6c3a6077aa929a53fa71879d607030db66158b899f6b6913\
              \29\",\"4c6370f1d46aea314c51d7221f436cc3d897d78c7de9b6413b17c7fa0d2d77e5\",\"4c6fd1d42c445bd51c\
              \135ee3cecfb541d2467d40b2678663d56a39c20c12ced1\",\"4cd70717f5dd726b19527837c58b1df094b83eda05c\
              \001c21a6fa9b9b8a6b9c3\",\"4d5fd51538bfa055ed138ad83437ec1744186d71dcb10f2b668bc9ea3f889bde\",\
              \\"4e84251545b58a7d76b6ec21973b99b317edcf6afc071bea7854a3c5b5a8d524\",\"54dc82365400c51292ebe2a\
              \2351a172615527164c024b327688c435bf34a88d8\",\"57e1c65a83b47dfdecadbecab3da05c65d0134ef997e88f5\
              \b9a478307be21cec\",\"590d9ff2561efdfb2330ae736ca44486da720ef0d7f63168c9b5691dec93ab03\",\"5b0c\
              \c365c8fa1256464f5bcb92ba937f778b489eab9b5903aa59ce35fb8d7ac6\",\"5b565353fb2109962fdb7e550c7e3\
              \735890cedd45efd338d829a08bcff222224\",\"5c46cc7305f0ca412bacf44c3f7c727aa55db0daeeb011b7d10426\
              \60563081df\",\"60d2778361afe1230a0f8eafc2396d5cee8975fc13a8119e6205a61022ec9fd9\",\"61b28c70c1\
              \6c2e0dca2f8176bdb2eee168596bdb5c1101827f36c2a78e5963dd\",\"63001aadaafa6f6c375368c653fbf38075f\
              \181f19d28e196879115b378fa4e0d\",\"6787eb3bc645d7e1526ccb32efbf1e19c759c66559a8da2bbbb4b43ed4f2\
              \f101\",\"687f32bd1f01e84bea246c9dbac219bf2904863d882d653bba1c13c1d4549e0a\",\"6928119044c4718d\
              \2a146ee77a63d76d0f53d20a8c6d8166bb14c455e6db194d\",\"6a8afc569208b5aadfe917eeb00cb63742b85f2bf\
              \b620e35480aa179c7bcc91a\",\"6b19caf7d11225dc62bceba5835c5a9f676d5626138cfef7c717729758fd8120\"\
              \,\"6b73c2a0a8da9dd434eea8363a784fc4d3199266dc79598a15482519e15cd957\",\"6c7fb02034c7768a0fd377\
              \823b90a03003be26973fc33e32cfe31709003dd0d8\",\"73e99e7fd98eca88447bdc23f1f622c71eee973c24e1680\
              \4431ca9540bdb3eba\",\"75be45e58da8e1945d691dd0d6e37dd09e71bfa79aa3216bdb5d908523f68a0d\",\"762\
              \eac92e4e6fe747c97c5894b2367a529e25774874afa0d00ba75c86a99a778\",\"76e89ea97e8a465e1dd28f38620e\
              \755dface6b58fdc7466a8fefca0b172d14ae\",\"785063b0221fddd9541395e636a440ecd03d20762371dedc73243\
              \c1ca835acad\",\"789a6c7f59a852ab02974d7d3588e1d1f63850f320edd6d68cc8a20343b20353\",\"791aaba58\
              \6b112c7c40d503ec00d0cd092cfa11f460c2c7d03fb2b92f9d839ce\",\"7b1a96d3dc25129876584fca0b354820e2\
              \315fc327c156e0074c824d1985ccbc\",\"7b275d4724d3d79037e27a8ec2e6b9c25be2cc5d475f50f8e10f91c74b5\
              \836b5\",\"7c234031e50aa853509fbe8eab5380bef517340064c9ddf7bd7529bda93265be\",\"7cbee59f16df830\
              \c37ec51bc3f364731e17e71df95f743879aabfe3a5f10b401\",\"7d79a6db1788061453f846d0a0f95dd0f6d76b22\
              \3dd6f8eec0ad7154cbc6ff26\",\"819e4070d42221831dc899b3ce1b8afadce75e2c29a7254a3704476729471a10\
              \\",\"8621220b62b96f4fd16601b958536cb0574c9da0af8a9c0e0bfb88688ee82cb8\",\"873c4755e36fabed41e9\
              \d340073536c6e328c243685b74f2dc6348f66d865458\",\"94d9389300590814bf05309a141338ab0c096c16f469b\
              \3c64e8fd5e292fc35c3\",\"98cafc73d825f0625e57f6a13513abead77f98d837f1a9ca41cf846f0a746d73\",\"9\
              \8ff1ea70619428f049acbfa914fc672b6fafabf754f3d8dc6368a2d5e7f169c\",\"9cc4658b94a2c294f599fc5b62\
              \1e0a718ef4237075bd31ee354e786c577fc9dc\",\"a258b428c7ff1d3fe238262b9c5c041cba8b90615a31df2073c\
              \6bf7730b50558\",\"ab50430d07205a389be9d7b48a5f1a8876fb362db7b1255e1c24543f8d07b57b\",\"ab7ed19\
              \e04e02b02652bad917fe47b08ec9ea5136ab83aee9d735e58aafa95cb\",\"ace73995984c36e16ef4eeb01cb0e92d\
              \361845f3d96bfa37d89404b8d56f4458\",\"ae2ff184a71aa3ac315d8df3b7575b221a96a65d5b7e821e28bc51d2b\
              \79a7728\",\"aff7771f7d855f3fdb82eed34d6bc2425726ae31050d19d84670b5f1a0cdb581\",\"b1afdb5db3855\
              \c10a3ab88bbcdc30a43abdc1b3358c3a3219c5dc23b29a164ac\",\"b994ba455aa12155589aea3dd37dc1e7de4a40\
              \75db90af3b39607d72727894b0\",\"b9aa95a14fe6da28fd0f5b25b1ffb3837aa0645b868e120b5d81f08376d2946\
              \e\",\"ba916c099c4595fa0e5629228e6339e7a9a516657ec0178af8cec7401ab99571\",\"bbf377dc25d8178cca3\
              \7defea3fbbc1219c55c4988502eae61924f4e8c7b15c4\",\"bc0da2b7f532c318a0c5f087c65de8e175f112181782\
              \61b48e4b5a34237e307c\",\"be80998651ed346b57dde55b62daabf3f2b7ab1fa23949d74206eebf9e0dddbe\",\"\
              \beb4dd6722a980a68215f44824d71c68e85d476916f191e2b9b64aba70df5011\",\"bff3d9c73b79f2df57907f958\
              \5962be5005de77a38dcafb4ed45b2d767bd5f9c\",\"c16c7991aa4843435234ea2d430a2c8cffa89f9df7d6da573c\
              \766f90f1b02fb2\",\"c1e102bf7cc4fad1d653cf8bf2f6dfdb56cc15c90eba48826f499748ffbb453b\",\"c467c9\
              \e1597fec2186261553669f3a030bc1fde0d71a51a7138a62007dd45d26\",\"ca007fa6a1dd1cc19cabdfefed71186\
              \8a903f945a44c23a736f8508fc595e779\",\"ccab8fbc8cf6e22fc18142ce528aa4f9d513699e1c9d5acbd085c6c2\
              \500ff621\",\"cd959b2aba269c1132b7250edc34a9ef85fe13bf6c78285c3511b97b8b7350f9\",\"cdff2a8b1ca9\
              \12c733e45ab44a2b3f97962076e4a60996b6525f4a4fd3d701ec\",\"d0d28136d03f5bac5fa4cc9479a3ad7ad76ff\
              \c3e731abe061149be8e19d3a1f3\",\"d649b5579ffe5ad98ff93f0715a91ccf1ebf60a564cefc01baba969eb6fc02\
              \4a\",\"d67df8392a5822c420ee057ac19c6b123fb514853e43d40173f84c9853f54835\",\"d8bab30bd3cefdbb2c\
              \cbbe94efd22387584373256e26fd914fc3a4e7fdb06aab\",\"d951327e966ae8bede3ec5a0dceef158479c40dcb58\
              \05fe291e7a9149e84c418\",\"da74f9ec7c74131689bca50d48a8b3eabd6676668d828b74782d2f5e386d10e4\",\
              \\"db0666026842647e0de6cf67fa873eab94b541995daaec66af0169aa65186dbb\",\"dc5a07a8f0e3ee69a21c4da\
              \7f7ca3220154930c9d45c497ec738fdee2e9e79f0\",\"de629914e7be3f2f40ad87f70f6aeaca08e45f8c8031c2e5\
              \87e48457ff05b33e\",\"def688cb3656706f4bbc98f0b23ef28c45de111e4171f5ccea872f15bfdb3606\",\"e170\
              \6c7cedf8dc991e52dffcd7d13f968471cce2e448532dfc4b42176111862f\",\"e3e332c6817077f6cb79253bb5ce2\
              \a680f097f7d85fc2d544738d6bf7ffc0c77\",\"e42d25d5fd76c7ee79794c2f3601b5616c518f54ce89f6c016fa10\
              \a6b41af055\",\"e54814a2125e258680824bcca3968eb7b9004bba955db3921326112050aeb366\",\"e55057e4e5\
              \2a0ec20f4e00462f2974ac46ace4b31ba7b8764a4f8f371787f72f\",\"e5c9ed1d58b2a682219960ee90fd6625190\
              \23913e741ea7caa5fdd6700890cd2\",\"e938943a6e66089f6200ffa6c211ec219beaaee383c3ac73c9cc15ccc9b6\
              \7a6e\",\"e9af46657882c81d9280515f3db830628af7acb54d4598832f12081b9a2aab4b\",\"ebcb08f6a064672e\
              \e79d97949ee4ad783490cac01dba3188c02b457603882cd0\",\"ec0e5b73cf988356cf3d7140177c456811949cc61\
              \0690537c484f37bfc586fe1\",\"ed4d51bd70497507a836f76d111b09ef659a912b7f2c34c4a85c83718603cdad\"\
              \,\"f2a745c03817fb06f8c734eb84a535476a01ee3fca7a6eb4b58af06919a194c9\",\"f36881938c4081d5c3c07e\
              \a7c472436010a9bc50a272e5f98f2ba0c5be4541eb\",\"f5dd09f486fd31bb4ca2455b1ded267daf5b6b4afe77496\
              \e2f832537aae25ea2\",\"f5f93376df7b16aa5724b0999b7e512f1daf65671c952d544dce66d832ac7ffe\",\"f9b\
              \f3c16de953a3e4992c278706fd7ff7776da6b6c6aa14dfe8db4461cd04243\",\"fc9b718701edecf2c4031c7043a5\
              \10c2cb9233138e2061caa8b18327f7d1a2b4\",\"fca2aa70b428bed7ed7d463c880491e720b6a46ad649601ed9a25\
              \048ab72dac3\",\"fef4d9bff10845b426cdb246c5450207a947cea02b014ec8523da5d8ed987a58\"]}"
          )
        ]
    }

-- | @GET \/blockchain\/blocks\/{milliseconds}@: Blocks for a Day
getBinfoBlocksDayDoc :: OpDoc
getBinfoBlocksDayDoc =
  OpDoc
    { summary = "Blocks for a Day",
      description =
        Just . prose $
          [ "The blocks of the 24 hours before a time, newest first, as Blockchain.info",
            "answers. The time is in **milliseconds**, as Blockchain.info takes it."
          ],
      tags = ["Blockchain"],
      operationId = "getBinfoBlocksDay",
      success = Just "List of blocks for a 24 hour period ending at given timestamp.",
      notFound = Just "A time that is not decimal digits within 64 bits.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"hash\":\"000000000000475e465114fac64a267ef55a79f0431af774f0ec90d42ea1f2d6\",\"height\":121\
              \126,\"time\":1304207878,\"block_index\":121126},{\"hash\":\"00000000000037351a4fa2e4cc97852cb4\
              \a498419844d79fb29e119c6d4cb32e\",\"height\":121125,\"time\":1304207785,\"block_index\":121125}\
              \,{\"hash\":\"0000000000006429474c3f6635636d3824f68841935debde15a763bce02a7c18\",\"height\":121\
              \124,\"time\":1304207337,\"block_index\":121124},{\"hash\":\"000000000000223b64b7083652f2c3c79b\
              \0e5f175bd885697377a39e79502297\",\"height\":121123,\"time\":1304206894,\"block_index\":121123}\
              \,{\"hash\":\"0000000000009487db37d79be368408e08196c327e124a033ae164db10753dc9\",\"height\":121\
              \122,\"time\":1304206476,\"block_index\":121122},{\"hash\":\"0000000000004d8ce1babf4fdbf153f813\
              \ec4776ea53f7e36cd4897886349f0d\",\"height\":121121,\"time\":1304206238,\"block_index\":121121}\
              \,{\"hash\":\"000000000000538fd5bb2e5e98ca0019eb5d121fb429021cefbac1413fe56ccd\",\"height\":121\
              \120,\"time\":1304205547,\"block_index\":121120},{\"hash\":\"00000000000049fdef5f0074a089e9f82b\
              \ed072d5e6d975fc411cb1ba6d64c00\",\"height\":121119,\"time\":1304205476,\"block_index\":121119}\
              \,{\"hash\":\"000000000000555ba01c35729fd735cc063ef7900db77cddca3656db755be830\",\"height\":121\
              \118,\"time\":1304205252,\"block_index\":121118},{\"hash\":\"0000000000008264df3eee52f65383383e\
              \4d852d2636718632f8b3b9a1cefe42\",\"height\":121117,\"time\":1304205083,\"block_index\":121117}\
              \,{\"hash\":\"0000000000001f04dc63a2c8965e8ed033aa4f51a3d57905814f883a6f2e5590\",\"height\":121\
              \116,\"time\":1304204752,\"block_index\":121116},{\"hash\":\"00000000000007cdee3c6a4aa379d4e846\
              \4692882572a4f9e71f5e2401752284\",\"height\":121115,\"time\":1304203893,\"block_index\":121115}\
              \,{\"hash\":\"000000000000560f1d2a1da96a60bc7f57a35d31686fadf2ded8a71347f049db\",\"height\":121\
              \114,\"time\":1304203470,\"block_index\":121114},{\"hash\":\"00000000000080e7dbe1831f5ad5190ff8\
              \0da15196829bec92ece2c7b577f36b\",\"height\":121113,\"time\":1304202421,\"block_index\":121113}\
              \,{\"hash\":\"0000000000000cd3ff350131f2879af7917390825cd027150d05beb8147582c3\",\"height\":121\
              \112,\"time\":1304202114,\"block_index\":121112},{\"hash\":\"000000000000220aec71a1052b33d11444\
              \db6f88e3a6e6313159c4609d0b92ca\",\"height\":121111,\"time\":1304200737,\"block_index\":121111}\
              \,{\"hash\":\"0000000000008c32948edaeec42a90afd6cebb14d4e773e1b1ec5b4102d8bc52\",\"height\":121\
              \110,\"time\":1304200549,\"block_index\":121110},{\"hash\":\"000000000000876ce07b94635e3a8959ae\
              \23bda70a0ae1965998f4830ab2095d\",\"height\":121109,\"time\":1304200510,\"block_index\":121109}\
              \,{\"hash\":\"0000000000008ce13ce258833d3551bf5031f08ee9fae3d1ffaad4e9967cad90\",\"height\":121\
              \108,\"time\":1304200222,\"block_index\":121108},{\"hash\":\"00000000000067ac45b2c3e1e5bdf1bfd0\
              \4442adf0931943f9be47ba81c42b17\",\"height\":121107,\"time\":1304200205,\"block_index\":121107}\
              \,{\"hash\":\"0000000000002384a7723c2e09e9b20a3ca23773d1539d64494ea06a1637272b\",\"height\":121\
              \106,\"time\":1304199799,\"block_index\":121106},{\"hash\":\"0000000000003da280d8a0a9689a96812b\
              \0ab29ac807eb814809e4ee78fd7576\",\"height\":121105,\"time\":1304199563,\"block_index\":121105}\
              \,{\"hash\":\"0000000000005f22c5b947dd24621e55a24fb52cfe445c50836bbc8017ce4ef4\",\"height\":121\
              \104,\"time\":1304199026,\"block_index\":121104},{\"hash\":\"00000000000073011e748bfd2d6307285c\
              \be28568a613ac9f8115e8fb1f1bd11\",\"height\":121103,\"time\":1304198789,\"block_index\":121103}\
              \,{\"hash\":\"00000000000038e334a9c559b7f49cd76fb8f2d99537be7fc8d1cf69ed01bfdb\",\"height\":121\
              \102,\"time\":1304198658,\"block_index\":121102},{\"hash\":\"00000000000095015156b62244ae673fa5\
              \93f901c61904ab112928bac95525bb\",\"height\":121101,\"time\":1304198316,\"block_index\":121101}\
              \,{\"hash\":\"000000000000177ef47ee4d1b9ccbe1f18e5b58ad0c4c067c889a149486dd327\",\"height\":121\
              \100,\"time\":1304198133,\"block_index\":121100},{\"hash\":\"0000000000006f134512ebd1d7f8049ec2\
              \922045219227883bef6875ca7dad07\",\"height\":121099,\"time\":1304197977,\"block_index\":121099}\
              \,{\"hash\":\"00000000000079458e8d4b02e9592e68990807028b57a6e604504820a4c956cd\",\"height\":121\
              \098,\"time\":1304197956,\"block_index\":121098},{\"hash\":\"000000000000941e8f34fae1ae47cee6f0\
              \232aac4bed2651f42ceb9c274940b8\",\"height\":121097,\"time\":1304196739,\"block_index\":121097}\
              \,{\"hash\":\"000000000000013f70963dae6aabc2567494e4df00b77b21de27f9f7d51cda37\",\"height\":121\
              \096,\"time\":1304196601,\"block_index\":121096},{\"hash\":\"0000000000005678a39dbea710b9afc0d2\
              \70d9a26cc9be9291bdc07957e53c8f\",\"height\":121095,\"time\":1304196158,\"block_index\":121095}\
              \,{\"hash\":\"00000000000015b35809c71bf09ee6fa1273d9aa7912c7f73fcfdec983ac8616\",\"height\":121\
              \094,\"time\":1304196111,\"block_index\":121094},{\"hash\":\"0000000000006dba6d8651749fe59df7f7\
              \84ba02a3af389e0d8de87556a7f2d9\",\"height\":121093,\"time\":1304194495,\"block_index\":121093}\
              \,{\"hash\":\"0000000000000c347a3da7bfee84419ee0442483ad6bc398d447197381e1b435\",\"height\":121\
              \092,\"time\":1304194427,\"block_index\":121092},{\"hash\":\"0000000000001f50198f4121b99f8cf411\
              \a3677357e1963c96f37454aa4b91ff\",\"height\":121091,\"time\":1304194291,\"block_index\":121091}\
              \,{\"hash\":\"0000000000003e5942271bbecdf8f2ea806b10f174fdcf4216c80cc96853ceae\",\"height\":121\
              \090,\"time\":1304193527,\"block_index\":121090},{\"hash\":\"000000000000983fa6142a7729efefa0cb\
              \792af99aa2c8fab9896a1556ba512b\",\"height\":121089,\"time\":1304192511,\"block_index\":121089}\
              \,{\"hash\":\"00000000000077f33539182dab2d04bebdc6c1d74ccc7f9f7d4329575967a833\",\"height\":121\
              \088,\"time\":1304192188,\"block_index\":121088},{\"hash\":\"0000000000003db3d299a94b459863fdf9\
              \eb18f671f3d8bb16d94bea54ddd575\",\"height\":121087,\"time\":1304190190,\"block_index\":121087}\
              \,{\"hash\":\"000000000000369f02d4c94f18ae5681b4286b7170a9193c85b5647ebc544c63\",\"height\":121\
              \086,\"time\":1304190025,\"block_index\":121086},{\"hash\":\"000000000000931f5591dddf392068a34e\
              \e7332943a04ad5925414e038882a33\",\"height\":121085,\"time\":1304189376,\"block_index\":121085}\
              \,{\"hash\":\"0000000000007d65cd99d0711480f26aba3ba5c02a4a40360eb0d4c09ef8b1ab\",\"height\":121\
              \084,\"time\":1304188567,\"block_index\":121084},{\"hash\":\"0000000000006fefa18e7c8941b3829c17\
              \579757bcd5f5165af0fdaeaca29ae2\",\"height\":121083,\"time\":1304188375,\"block_index\":121083}\
              \,{\"hash\":\"00000000000043cec6cd5155c65ce226db650faf2c54878db4702505cbdbbd4e\",\"height\":121\
              \082,\"time\":1304187578,\"block_index\":121082},{\"hash\":\"00000000000060316bb5b36d752d49890c\
              \cbb73a184f7cbc060680b6933584ef\",\"height\":121081,\"time\":1304187368,\"block_index\":121081}\
              \,{\"hash\":\"00000000000068f040c2cde5c82894727b33610de4c05ea1b1233d2aa2fca6bd\",\"height\":121\
              \080,\"time\":1304187123,\"block_index\":121080},{\"hash\":\"00000000000028c05d4651de60cd3b44b5\
              \be2b1816243d8d965528a81ae7875a\",\"height\":121079,\"time\":1304187008,\"block_index\":121079}\
              \,{\"hash\":\"000000000000472bd5cf01798c1dbd0e6d25dab52f8d696753580008db80e893\",\"height\":121\
              \078,\"time\":1304186628,\"block_index\":121078},{\"hash\":\"000000000000372744c19efaf112182bbe\
              \d961a0fee0d89a6f04b4984e4f4584\",\"height\":121077,\"time\":1304186553,\"block_index\":121077}\
              \,{\"hash\":\"0000000000003d4b7b5da478538beb0060ca553c54b35c8946f9a5ccb24512e0\",\"height\":121\
              \076,\"time\":1304185981,\"block_index\":121076},{\"hash\":\"000000000000033dcfc64fde1d82e1d8bc\
              \5c58e27a8f8d13c0bf4cba5d9d2adf\",\"height\":121075,\"time\":1304185447,\"block_index\":121075}\
              \,{\"hash\":\"000000000000247a36e8f3abf31335721f15c2444f627e0a248671b9c907f7e5\",\"height\":121\
              \074,\"time\":1304183466,\"block_index\":121074},{\"hash\":\"00000000000072cb4cdd156e0eb5136f8c\
              \6c6b575f785c22949608236508f7ca\",\"height\":121073,\"time\":1304182511,\"block_index\":121073}\
              \,{\"hash\":\"000000000000444ae09cec4ce9f07fe7b32cef925ec85b0891352a8ce4b1451b\",\"height\":121\
              \072,\"time\":1304182067,\"block_index\":121072},{\"hash\":\"0000000000001c6430c1997d19f4feaacf\
              \39dae96097255faf9fd20281cfa69a\",\"height\":121071,\"time\":1304180846,\"block_index\":121071}\
              \,{\"hash\":\"0000000000001fc948f18a1a71312ad0cf8dd9163e4b5b4fab8c440915af16f7\",\"height\":121\
              \070,\"time\":1304180836,\"block_index\":121070},{\"hash\":\"0000000000000adbec0c504df39383277c\
              \fcde45965a598381226c9d69ac49d4\",\"height\":121069,\"time\":1304179491,\"block_index\":121069}\
              \,{\"hash\":\"000000000000418f02482273ac6a32d16edec9b32ab0ba4df6cedace84296896\",\"height\":121\
              \068,\"time\":1304179436,\"block_index\":121068},{\"hash\":\"0000000000000d80f675420be668f669c8\
              \fe2fb47dd37973bc03acfdb65f85b8\",\"height\":121067,\"time\":1304179294,\"block_index\":121067}\
              \,{\"hash\":\"00000000000040b5f954e6fafcee88e83bfc518652e38c4ddf0093fefbff180a\",\"height\":121\
              \066,\"time\":1304178353,\"block_index\":121066},{\"hash\":\"0000000000003fda5b8545f616c8669068\
              \ec0d55df9a2ab7c3eef56f1d27c7b2\",\"height\":121065,\"time\":1304178052,\"block_index\":121065}\
              \,{\"hash\":\"0000000000009366035bfaac09768eda7c6c00f30dc43a82f242b03cded2af61\",\"height\":121\
              \064,\"time\":1304177919,\"block_index\":121064},{\"hash\":\"0000000000009149970f8b22ebc89bc39f\
              \94ecf62fb2d103895b140cd1e6929c\",\"height\":121063,\"time\":1304176797,\"block_index\":121063}\
              \,{\"hash\":\"0000000000002fd2fcb88fb3161f8b1dc957edec768a92197a2682ef1e411111\",\"height\":121\
              \062,\"time\":1304176684,\"block_index\":121062},{\"hash\":\"000000000000423ab1d771c156011400c2\
              \6796aeaa4a696e50883110d106e189\",\"height\":121061,\"time\":1304176496,\"block_index\":121061}\
              \,{\"hash\":\"00000000000051f16c0a2856278559367d52f78e2edbe4e1209665899f504cb4\",\"height\":121\
              \060,\"time\":1304176203,\"block_index\":121060},{\"hash\":\"00000000000031a668ff1516b776019217\
              \5e11493a783cfc1fedced3fdf1ec68\",\"height\":121059,\"time\":1304175932,\"block_index\":121059}\
              \,{\"hash\":\"00000000000024d6fbd7eb65351e6ed7891ff1adbcaab04ab806a623b375d702\",\"height\":121\
              \058,\"time\":1304175282,\"block_index\":121058},{\"hash\":\"0000000000008e60cef7434121c415367e\
              \71d331f66a7391c95d21eafed494f7\",\"height\":121057,\"time\":1304175040,\"block_index\":121057}\
              \,{\"hash\":\"0000000000008e6ff594414d2ca8c59f7165664c97f46380e7fc7549f93850cb\",\"height\":121\
              \056,\"time\":1304174913,\"block_index\":121056},{\"hash\":\"0000000000008290778cf07c8352a10566\
              \7c87209e0acd330efb871ef75add7d\",\"height\":121055,\"time\":1304174863,\"block_index\":121055}\
              \,{\"hash\":\"000000000000443b9bf8b6471bf1ffd7d6cac5925bf6c4225eecd0ae9e7291e6\",\"height\":121\
              \054,\"time\":1304173391,\"block_index\":121054},{\"hash\":\"0000000000003795781dafa7d1634569ee\
              \4f553da536b34f5dbe24f381f3e0a4\",\"height\":121053,\"time\":1304173084,\"block_index\":121053}\
              \,{\"hash\":\"0000000000001e35337c744b329dd4149732a5e72600ad8d3b16e541da0bbfeb\",\"height\":121\
              \052,\"time\":1304172896,\"block_index\":121052},{\"hash\":\"000000000000563c5e4e43915fdf15e5d6\
              \4edff4f376d6293b1cd72078d563b7\",\"height\":121051,\"time\":1304172724,\"block_index\":121051}\
              \,{\"hash\":\"0000000000007bbb29af8f47ac5f262af8b5eee80e33fbf450525e2bfcfa36b7\",\"height\":121\
              \050,\"time\":1304172668,\"block_index\":121050},{\"hash\":\"00000000000096640555f4cab1cfafc51c\
              \d71637fde69145d06eca19524eaeda\",\"height\":121049,\"time\":1304172150,\"block_index\":121049}\
              \,{\"hash\":\"000000000000200bae132975386a7dda629616a7a0e64ee9d140510dae7d8e7b\",\"height\":121\
              \048,\"time\":1304171784,\"block_index\":121048},{\"hash\":\"00000000000012b170573c74b308a605ec\
              \cb4bc7ab7bcb0b3ba83534ba9133a3\",\"height\":121047,\"time\":1304171467,\"block_index\":121047}\
              \,{\"hash\":\"000000000000597cbe5b6e79c61486d44370f163da0d9fb6752ddf4d59f7d5b9\",\"height\":121\
              \046,\"time\":1304170765,\"block_index\":121046},{\"hash\":\"0000000000001071171398c29d9ef827e1\
              \bf53378cea6a963c9b3f129febbf1b\",\"height\":121045,\"time\":1304170541,\"block_index\":121045}\
              \,{\"hash\":\"0000000000003f8500cd6c42ecff802315281fd87f80af54c5ec2b063d771fb2\",\"height\":121\
              \044,\"time\":1304170240,\"block_index\":121044},{\"hash\":\"0000000000008900678ecf84aaca49f127\
              \4ea64bfacbe0b1edd08f6a8f0bfc39\",\"height\":121043,\"time\":1304170185,\"block_index\":121043}\
              \,{\"hash\":\"0000000000005640d1cecde32f56f82200507aa2ccf1ed044a3d849a0fa26a6e\",\"height\":121\
              \042,\"time\":1304169993,\"block_index\":121042},{\"hash\":\"0000000000003784a99e57cb832ea4ff50\
              \c0c2ccb6e69a22fbfc6a752f2d6170\",\"height\":121041,\"time\":1304169545,\"block_index\":121041}\
              \,{\"hash\":\"00000000000072353d12f50a216d98d8b6080ad09210e32cef475f018d8f7648\",\"height\":121\
              \040,\"time\":1304168718,\"block_index\":121040},{\"hash\":\"0000000000006b7e67295ede5da1a11852\
              \68367b092ac569cb74a32be6f75b59\",\"height\":121039,\"time\":1304167964,\"block_index\":121039}\
              \,{\"hash\":\"00000000000050f019b53f0d9378879f30fe38cb73d614fcb600809ca447236f\",\"height\":121\
              \038,\"time\":1304167287,\"block_index\":121038},{\"hash\":\"000000000000056017a46b9eb7543a9f99\
              \651cf93e764d52aadf2dfad7071d05\",\"height\":121037,\"time\":1304167052,\"block_index\":121037}\
              \,{\"hash\":\"00000000000043e5c795a4d21051d4281e303526bcc552302441be294b0da0a8\",\"height\":121\
              \036,\"time\":1304166837,\"block_index\":121036},{\"hash\":\"0000000000005c89ac2411fe50f9b0ccaa\
              \c59ea566561a02e4ae0dc4289244cb\",\"height\":121035,\"time\":1304166380,\"block_index\":121035}\
              \,{\"hash\":\"0000000000008ba010cc430bece41b71417b7ed4102dcb4b5b3ba759231e909e\",\"height\":121\
              \034,\"time\":1304166346,\"block_index\":121034},{\"hash\":\"0000000000005a6e318a7cd5fda64ffa3c\
              \21688afdb92b2ba75208ac283222f1\",\"height\":121033,\"time\":1304165870,\"block_index\":121033}\
              \,{\"hash\":\"00000000000054a4313bcabfc559bdeddfa072b47858d35c18f3f128b9a8f827\",\"height\":121\
              \032,\"time\":1304165849,\"block_index\":121032},{\"hash\":\"0000000000001a2585f316f81b20623e69\
              \3845515f216f3ecb787583f4b79874\",\"height\":121031,\"time\":1304165435,\"block_index\":121031}\
              \,{\"hash\":\"0000000000002df0d65141941ff46360950bd6d59e840e7543d7b1a02a587cdf\",\"height\":121\
              \030,\"time\":1304163816,\"block_index\":121030},{\"hash\":\"00000000000021116f3a21c0ffa0d44173\
              \274b53bddce4e3e3619d18a7e65036\",\"height\":121029,\"time\":1304163476,\"block_index\":121029}\
              \,{\"hash\":\"00000000000072a74cc890fd65a1f1fc870e53ffa3bad2e2ed366316ae46533d\",\"height\":121\
              \028,\"time\":1304163417,\"block_index\":121028},{\"hash\":\"000000000000555d687591c8ee63ab8483\
              \166688e529eee9e09f1ccada907ede\",\"height\":121027,\"time\":1304161895,\"block_index\":121027}\
              \,{\"hash\":\"000000000000148b26490d48f10bea50ee749ee78d06cb8a4bd7a664e4e5556d\",\"height\":121\
              \026,\"time\":1304161868,\"block_index\":121026},{\"hash\":\"0000000000006b01c6bcc0c42fb60dd8ff\
              \b3abc3c43c77acddf51968439b96d9\",\"height\":121025,\"time\":1304161256,\"block_index\":121025}\
              \,{\"hash\":\"00000000000098d028553328669d0d32593c084d28dd2a000d90e486d32f6f91\",\"height\":121\
              \024,\"time\":1304160847,\"block_index\":121024},{\"hash\":\"0000000000004eae95bb184dacd3fe1e27\
              \2e4eeb8e2c6dfeee3314bd88901470\",\"height\":121023,\"time\":1304160368,\"block_index\":121023}\
              \,{\"hash\":\"00000000000033b9d36ac45cba7fd17ce0a641c88175a4e3b2c9f0a8cac22f58\",\"height\":121\
              \022,\"time\":1304160199,\"block_index\":121022},{\"hash\":\"0000000000008fbfc9fec3ea613bae5911\
              \8c86eddd3e0df1ef645058c3998c3b\",\"height\":121021,\"time\":1304159323,\"block_index\":121021}\
              \,{\"hash\":\"0000000000000a93ce027acf500aa294e2c6ff58e74499bde8070e848135adf4\",\"height\":121\
              \020,\"time\":1304158552,\"block_index\":121020},{\"hash\":\"00000000000069cbf9663a3f1dd07f52ea\
              \bc55c9432310ca9ef4490bd57243a0\",\"height\":121019,\"time\":1304157443,\"block_index\":121019}\
              \,{\"hash\":\"0000000000004441bb7e8d53adbf047a281a06dbde22a79b05b0e7a2bddc9f9d\",\"height\":121\
              \018,\"time\":1304157425,\"block_index\":121018},{\"hash\":\"0000000000003549dbf901d348ed95e2e9\
              \20e7311c304b109f8e6791ea6c4853\",\"height\":121017,\"time\":1304157199,\"block_index\":121017}\
              \,{\"hash\":\"00000000000088aafd531b7c10e0d3cd2e5f9fad0870786eaed442194b9b12e3\",\"height\":121\
              \016,\"time\":1304156123,\"block_index\":121016},{\"hash\":\"0000000000008ebdfb11ffc304957ffd46\
              \bd34fe8f958fa3bc485992a24478c3\",\"height\":121015,\"time\":1304155401,\"block_index\":121015}\
              \,{\"hash\":\"00000000000043c8d4081d8259ab0d45b696f2b920ede34aa41e359aded77662\",\"height\":121\
              \014,\"time\":1304155199,\"block_index\":121014},{\"hash\":\"0000000000002ae7ed932ab9bab081de9d\
              \7aa7d5834e24a33707ade32cab328a\",\"height\":121013,\"time\":1304154121,\"block_index\":121013}\
              \,{\"hash\":\"00000000000065342830dd781b0228588bce6783e14153b759c1f07044fdf90b\",\"height\":121\
              \012,\"time\":1304153720,\"block_index\":121012},{\"hash\":\"00000000000025adfa13b670aa30dcbfbd\
              \188807dcb586e92d671ea14561d333\",\"height\":121011,\"time\":1304153294,\"block_index\":121011}\
              \,{\"hash\":\"00000000000069e01c12dace34a54f202593dea75c729297e512084e87d3b4c1\",\"height\":121\
              \010,\"time\":1304152433,\"block_index\":121010},{\"hash\":\"00000000000088b7820a82e16e46533399\
              \bad43f33c1bff76e3ab31fdf9babe7\",\"height\":121009,\"time\":1304152394,\"block_index\":121009}\
              \,{\"hash\":\"000000000000495dfd2d08a2985b53f18cb4f0cf35500a4f5b1433ca0c8924c1\",\"height\":121\
              \008,\"time\":1304151121,\"block_index\":121008},{\"hash\":\"0000000000003c08e84cb8e3b12abee5b7\
              \0bc48d16841b4ecaa1e2fc94a7fcf6\",\"height\":121007,\"time\":1304150249,\"block_index\":121007}\
              \,{\"hash\":\"000000000000904daae12718c3166c646e564cf27878992b5de64ddac87d5273\",\"height\":121\
              \006,\"time\":1304149962,\"block_index\":121006},{\"hash\":\"00000000000055880368265ceddf3d540a\
              \f70c46c20de79b4f23f7300a1f8341\",\"height\":121005,\"time\":1304149231,\"block_index\":121005}\
              \,{\"hash\":\"0000000000004d471350cdbe5f5aba72d6441364ffdfa2a9553ec86ea4caec64\",\"height\":121\
              \004,\"time\":1304149175,\"block_index\":121004},{\"hash\":\"000000000000685609514052e0715eba6a\
              \1e7c0deaf59a24315c259e9fbc1732\",\"height\":121003,\"time\":1304147388,\"block_index\":121003}\
              \,{\"hash\":\"0000000000008379f91db9289063f330e39a6b480723b86abe0bcbd2f0d46628\",\"height\":121\
              \002,\"time\":1304146407,\"block_index\":121002},{\"hash\":\"00000000000087390012d022582eeb5abe\
              \18f817b11dd9a89be678c0ea293dde\",\"height\":121001,\"time\":1304146354,\"block_index\":121001}\
              \,{\"hash\":\"0000000000008addb06debe0ba6b11e220b14b2b531750fda710b62bb1d3d706\",\"height\":121\
              \000,\"time\":1304146291,\"block_index\":121000},{\"hash\":\"00000000000075216989a1ad8b35d434f9\
              \aa4fa3bb5b998da8f422ee53923d9b\",\"height\":120999,\"time\":1304146163,\"block_index\":120999}\
              \,{\"hash\":\"00000000000091a7063abd88ad281dc11f88fbc7e3766a831ddaee151470ec57\",\"height\":120\
              \998,\"time\":1304146157,\"block_index\":120998},{\"hash\":\"0000000000003160d4319a2d75851bb2c7\
              \adf63b68313bc63753d86cb5138a40\",\"height\":120997,\"time\":1304146052,\"block_index\":120997}\
              \,{\"hash\":\"00000000000006d844c0d73ab70de03066f4d3c6143246dc15ea1484dc9cfc81\",\"height\":120\
              \996,\"time\":1304145624,\"block_index\":120996},{\"hash\":\"000000000000127eaca1e5dca20b151356\
              \197fffc51e19c7735427f986568a81\",\"height\":120995,\"time\":1304145067,\"block_index\":120995}\
              \,{\"hash\":\"0000000000001bb36473406f41a0018376d1e3686c956fd0bb72013007edba39\",\"height\":120\
              \994,\"time\":1304144388,\"block_index\":120994},{\"hash\":\"0000000000004b741ac6b5514fd4e19c8e\
              \d1ff3b78bb80bc0a6eed7ed61e6822\",\"height\":120993,\"time\":1304143780,\"block_index\":120993}\
              \,{\"hash\":\"000000000000941e65511aa5408d5db8a0140a686bd01e64bbdd34d5c7831246\",\"height\":120\
              \992,\"time\":1304143492,\"block_index\":120992},{\"hash\":\"00000000000091fc5ae72d2c5a3c32f9e3\
              \1206fd0bc9f6d3c80a9fb614dcff1e\",\"height\":120991,\"time\":1304143441,\"block_index\":120991}\
              \,{\"hash\":\"0000000000002f283c01d88eed0b948fab4f885ef39c66b109d5a17fc549e42f\",\"height\":120\
              \990,\"time\":1304143399,\"block_index\":120990},{\"hash\":\"0000000000002812eecd335460ff3c2171\
              \d11df51989d247460e6e11ab8bef6e\",\"height\":120989,\"time\":1304143270,\"block_index\":120989}\
              \,{\"hash\":\"0000000000005aef4b7065038db827431088b52216f1a5249692e7046223a071\",\"height\":120\
              \988,\"time\":1304143015,\"block_index\":120988},{\"hash\":\"00000000000062033f6c4ed1e44e1538a6\
              \c543c8937c030bccdb4d368eb62ceb\",\"height\":120987,\"time\":1304142945,\"block_index\":120987}\
              \,{\"hash\":\"00000000000062c28dfa926828d6b7b43bac3366a153542bd9e7f156d882b34c\",\"height\":120\
              \986,\"time\":1304142356,\"block_index\":120986},{\"hash\":\"00000000000027987257100dd3c6337e3d\
              \41391f4736a9bdd1721a2108111e87\",\"height\":120985,\"time\":1304142114,\"block_index\":120985}\
              \,{\"hash\":\"00000000000000bb19cf058b82c71b021f0de98ac1ae36315396b0e65805e9bb\",\"height\":120\
              \984,\"time\":1304141057,\"block_index\":120984},{\"hash\":\"0000000000004334e532084c786d0e15fb\
              \cd10ed096784319cf8944d973fb97d\",\"height\":120983,\"time\":1304140925,\"block_index\":120983}\
              \,{\"hash\":\"000000000000448253842df0ae6bedb71af40ff5dbf4f8f9443471361fc3b6f6\",\"height\":120\
              \982,\"time\":1304140819,\"block_index\":120982},{\"hash\":\"0000000000008ba2594881b59f927b618d\
              \7539b44c6315dabe9173d237f2079c\",\"height\":120981,\"time\":1304140628,\"block_index\":120981}\
              \,{\"hash\":\"00000000000079f504aca0b771e37eb71d2ea263acf38c7bab77f8ad58e7c104\",\"height\":120\
              \980,\"time\":1304139778,\"block_index\":120980},{\"hash\":\"0000000000002b5cecc48211794512bffe\
              \632337a10bb8dbf5cb5a82f386aa9f\",\"height\":120979,\"time\":1304139554,\"block_index\":120979}\
              \,{\"hash\":\"0000000000003648d4aff647ea4e4b61bb6ee8c055a0be09c5d10252d7aa2532\",\"height\":120\
              \978,\"time\":1304139523,\"block_index\":120978},{\"hash\":\"000000000000609d4147b41cead0f8a7d9\
              \66b6e721e0585c6257ebe6caddf45e\",\"height\":120977,\"time\":1304139435,\"block_index\":120977}\
              \,{\"hash\":\"0000000000003a8c92682547fbf0acab4cc2223192d77f6df8e437858b49b86b\",\"height\":120\
              \976,\"time\":1304139383,\"block_index\":120976},{\"hash\":\"0000000000001dcc62bca24efa6271c4c9\
              \ffc5e60067a3c2ad64e352fd13f2d3\",\"height\":120975,\"time\":1304139145,\"block_index\":120975}\
              \,{\"hash\":\"00000000000026bc82ee2da9b2a7a240aae8a9112bc81a78895f1d138d9a1db5\",\"height\":120\
              \974,\"time\":1304138241,\"block_index\":120974},{\"hash\":\"0000000000000e011816b36f39b1e0b846\
              \82e84720e79ad58643e741b295b060\",\"height\":120973,\"time\":1304137450,\"block_index\":120973}\
              \,{\"hash\":\"00000000000086bdcbbb0c4a66b999fdff516717d22ccfda08ea1592561ef37f\",\"height\":120\
              \972,\"time\":1304136499,\"block_index\":120972},{\"hash\":\"0000000000000edd47e67c32af711f0e14\
              \ab50d6a83854df2792152dace03a26\",\"height\":120971,\"time\":1304136159,\"block_index\":120971}\
              \,{\"hash\":\"00000000000017a29a60c514c4cadd52dd95ae171a324f9805fa5491d27c1611\",\"height\":120\
              \970,\"time\":1304136043,\"block_index\":120970},{\"hash\":\"00000000000006d46cba774fa65a024869\
              \74b85442dab196b55c550fd6896726\",\"height\":120969,\"time\":1304135319,\"block_index\":120969}\
              \,{\"hash\":\"000000000000922d45711f822fc486373d5754d7033730393e93755f8e7af95a\",\"height\":120\
              \968,\"time\":1304135196,\"block_index\":120968},{\"hash\":\"0000000000005bcc470f7d6fc5d4cb4352\
              \6e16811413a7a6dd1ec06a6f7e9ed2\",\"height\":120967,\"time\":1304134362,\"block_index\":120967}\
              \,{\"hash\":\"0000000000007251370503ea542f688e576d3d48a6355e14ab71a0f4d132b9c6\",\"height\":120\
              \966,\"time\":1304133971,\"block_index\":120966},{\"hash\":\"000000000000135da63a64e0f50210b870\
              \1ed4bbb2fc0fee1bb51abe65ea3448\",\"height\":120965,\"time\":1304133543,\"block_index\":120965}\
              \,{\"hash\":\"0000000000004cbe5edd3762ca610edba5332926e1c9496e4726452943797a8b\",\"height\":120\
              \964,\"time\":1304132764,\"block_index\":120964},{\"hash\":\"0000000000002dc81281b024cfd4097e38\
              \6e0ae7b0797b0c13ec5a3d4328f9e5\",\"height\":120963,\"time\":1304132750,\"block_index\":120963}\
              \,{\"hash\":\"00000000000036e40cb69cdb0e44695d06e06fac00953b73ef4f99b777b2b1ba\",\"height\":120\
              \962,\"time\":1304132626,\"block_index\":120962},{\"hash\":\"00000000000039ade9fc6ac0c4d198fe7b\
              \a1079a1d5ff65fd92adea7b4c12383\",\"height\":120961,\"time\":1304132499,\"block_index\":120961}\
              \,{\"hash\":\"0000000000002c920cf7e4406b969ae9c807b5c4f271f490ca3de1b0770836fc\",\"height\":120\
              \960,\"time\":1304131980,\"block_index\":120960},{\"hash\":\"000000000000a384acb522e4e5935ad2bc\
              \31366ecf1f16f1f11023e967ef033d\",\"height\":120959,\"time\":1304131540,\"block_index\":120959}\
              \,{\"hash\":\"00000000000018af296a8d96a27105b528e8ab8905e01f2d7c8d4d12f0b09a7f\",\"height\":120\
              \958,\"time\":1304131535,\"block_index\":120958},{\"hash\":\"000000000000832d2dfa3edf46fc7eadb2\
              \477946dd73b0cfd54f6a93a3fa75e9\",\"height\":120957,\"time\":1304129824,\"block_index\":120957}\
              \,{\"hash\":\"00000000000031ca732091ab864e0ca3d01c382d3270aaffb96c755d14be4a15\",\"height\":120\
              \956,\"time\":1304129464,\"block_index\":120956},{\"hash\":\"00000000000096954f1ea00788a00fd126\
              \3b9699f9baa3b6ffaf5a44b9e6e892\",\"height\":120955,\"time\":1304128815,\"block_index\":120955}\
              \,{\"hash\":\"00000000000066f10dd6f10f890f511eb86f61f15dbdb2945a6ab3b7b894f811\",\"height\":120\
              \954,\"time\":1304128647,\"block_index\":120954},{\"hash\":\"0000000000001e163570aa00712337aecc\
              \d4e4cc6d721d46412bdbab40d4f2f5\",\"height\":120953,\"time\":1304128013,\"block_index\":120953}\
              \,{\"hash\":\"0000000000000e0365819cafabe8dee9c85959f911546382503ce3e108fbe9f3\",\"height\":120\
              \952,\"time\":1304127626,\"block_index\":120952},{\"hash\":\"00000000000095c349dd239d1b2129d57c\
              \3323affd8f0604fd5945b6bb94974c\",\"height\":120951,\"time\":1304126785,\"block_index\":120951}\
              \,{\"hash\":\"00000000000067e5370cbdc09ed3b6d07656f697e0551b11fb983b2cb7878121\",\"height\":120\
              \950,\"time\":1304126698,\"block_index\":120950},{\"hash\":\"00000000000046bc557910c589a83e6117\
              \763ee3aae6a1a83df646e72d37235b\",\"height\":120949,\"time\":1304125871,\"block_index\":120949}\
              \,{\"hash\":\"0000000000000fa04c2783eaefd10bcde5917ef54dd6ca628886711c4b0aa805\",\"height\":120\
              \948,\"time\":1304125780,\"block_index\":120948},{\"hash\":\"000000000000b50ad67288000882c78a19\
              \c6d237520c6975e7b048d331d678b3\",\"height\":120947,\"time\":1304125012,\"block_index\":120947}\
              \,{\"hash\":\"0000000000007425ae5ed2957026812f654b9a431cdac9b349b812b964ff6f1a\",\"height\":120\
              \946,\"time\":1304124382,\"block_index\":120946},{\"hash\":\"000000000000a2c8f100a28745fe76f8a1\
              \e70f753d3301c5dbb50becef0884e2\",\"height\":120945,\"time\":1304124257,\"block_index\":120945}\
              \,{\"hash\":\"000000000000ad8259a2a50e456c5af3cab76906e338a062a245d934585b548b\",\"height\":120\
              \944,\"time\":1304124200,\"block_index\":120944},{\"hash\":\"0000000000000ba80470c0420793db59ac\
              \e3d4428c71e84b3ad9d351c5c0dc3a\",\"height\":120943,\"time\":1304123958,\"block_index\":120943}\
              \,{\"hash\":\"00000000000038128f013486d0654d304c6c1934e613336f38879e0fe42dea94\",\"height\":120\
              \942,\"time\":1304123312,\"block_index\":120942},{\"hash\":\"000000000000676c8fda22d1fa9d4e8936\
              \1045dbdd5a136a5ff79577e4f1d350\",\"height\":120941,\"time\":1304123030,\"block_index\":120941}\
              \,{\"hash\":\"0000000000001734d7eda67ca7c38acef939e68433fbe04d7c1d1b98c3090752\",\"height\":120\
              \940,\"time\":1304122790,\"block_index\":120940},{\"hash\":\"000000000000922ffbbb889287edc43e0e\
              \7dade424c88c2f0623165a793af23f\",\"height\":120939,\"time\":1304122769,\"block_index\":120939}\
              \,{\"hash\":\"000000000000476e861117a3a9c2fd4de1765ad93e120325749c15b9ecef4ced\",\"height\":120\
              \938,\"time\":1304122310,\"block_index\":120938}]"
          )
        ]
    }

-- | @GET \/blockchain\/block-height\/{height}@: Blocks at Height
getBinfoBlockHeightDoc :: OpDoc
getBinfoBlockHeightDoc =
  OpDoc
    { summary = "Blocks at Height",
      description = Just "The blocks at a height, with their transactions, as Blockchain.info answers.",
      tags = ["Blockchain"],
      operationId = "getBinfoBlockHeight",
      success = Just "List of blocks with transaction data.",
      notFound = Just "A height that is not decimal digits within 32 bits.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"blocks\":[{\"hash\":\"000000007bc154e0fa7ea32218a72fe2c1bb9f86cf8c9ebf9a715ed27fdb229a\",\"\
              \ver\":1,\"prev_block\":\"00000000cd9b12643e6854cb25939b39cd7a1ad0af31a9bd8b2efe67854b1995\",\"\
              \mrkl_root\":\"2d05f0c9c3e1c226e63b5fac240137687544cf631cd616fd34fd188fc9020866\",\"time\":1231\
              \660825,\"bits\":486604799,\"next_block\":[\"00000000b69bd8e4dc60580117617a466d5c76ada85fb7b87e\
              \9baea01f9d9984\"],\"fee\":0,\"nonce\":1573057331,\"n_tx\":1,\"size\":215,\"block_index\":100,\
              \\"main_chain\":true,\"height\":100,\"weight\":0,\"tx\":[{\"hash\":\"2d05f0c9c3e1c226e63b5fac24\
              \0137687544cf631cd616fd34fd188fc9020866\",\"ver\":1,\"vin_sz\":1,\"vout_sz\":1,\"size\":134,\"w\
              \eight\":536,\"fee\":0,\"relayed_by\":\"0.0.0.0\",\"lock_time\":0,\"tx_index\":3589906961130271\
              \,\"double_spend\":false,\"time\":1231660825,\"block_index\":100,\"block_height\":100,\"inputs\
              \\":[{\"sequence\":4294967295,\"witness\":\"\",\"script\":\"04ffff001d014d\",\"index\":0,\"prev\
              \_out\":\
              \{\"type\":0,\"spent\":true,\"value\":0,\"spending_outpoints\":[{\"tx_index\":358\
              \9906961130271,\"n\":0}],\"n\":4294967295,\"tx_index\":0,\"script\":\"\"}\
              \}],\"out\":[{\"type\":0,\"spent\":false,\"value\":5000000000,\"spending_outpoints\"\
              \:[],\"n\":0,\"tx_index\":3589906961130271,\"script\":\"4104e70a02f5af48a1989bf630d92523c9d14c4\
              \5c75f7d1b998e962bff6ff9995fc5bdb44f1793b37495d80324acba7c8f537caaf8432b8d47987313060cc82d8a93a\
              \c\",\"addr\":\"bitcoincash:qqt6g6wul02yakpt05amm0hey67lhh7wagrrqxcmys\"}]}]}]}"
          )
        ]
    }

-- | @GET \/blockchain\/rawtx\/{txid}@: Transaction Data
getBinfoRawTxDoc :: OpDoc
getBinfoRawTxDoc =
  OpDoc
    { summary = "Transaction Data",
      description =
        Just . prose $
          [ "A transaction by id or by short number, as Blockchain.info answers. With",
            "`format=hex`, the transaction serialized as in the peer-to-peer protocol.",
            "",
            "A short number that matches several transactions gives 409 with their ids."
          ],
      tags = ["Blockchain"],
      operationId = "getBinfoRawTx",
      success = Just "Transaction data.",
      notFound = Just "Transaction not found.",
      errors = [indexConflict],
      answers =
        [ ( 200,
            Right
              "{\"hash\":\"2d05f0c9c3e1c226e63b5fac240137687544cf631cd616fd34fd188fc9020866\",\"ver\":1,\"vin\
              \_sz\":1,\"vout_sz\":1,\"size\":134,\"weight\":536,\"fee\":0,\"relayed_by\":\"0.0.0.0\",\"lock_\
              \time\":0,\"tx_index\":3589906961130271,\"double_spend\":false,\"time\":1231660825,\"block_inde\
              \x\":100,\"block_height\":100,\"inputs\":[{\"sequence\":4294967295,\"witness\":\"\",\"script\":\
              \\"04ffff001d014d\",\"index\":0,\"prev_out\":\
              \{\"type\":0,\"spent\":true,\"value\":0,\"spending_outpoints\":[{\"tx_index\":358\
              \9906961130271,\"n\":0}],\"n\":4294967295,\"tx_index\":0,\"script\":\"\"}\
              \}],\"out\":[{\"type\":0,\"spent\":false,\"valu\
              \e\":5000000000,\"spending_outpoints\":[],\"n\":0,\"tx_index\":3589906961130271,\"script\":\"41\
              \04e70a02f5af48a1989bf630d92523c9d14c45c75f7d1b998e962bff6ff9995fc5bdb44f1793b37495d80324acba7c\
              \8f537caaf8432b8d47987313060cc82d8a93ac\",\"addr\":\"bitcoincash:qqt6g6wul02yakpt05amm0hey67lhh\
              \7wagrrqxcmys\"}]}"
          ),
          ( 200,
            Left
              "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d01\
              \4dffffffff0100f2052a01000000434104e70a02f5af48a1989bf630d92523c9d14c45c75f7d1b998e962bff6ff9995f\
              \c5bdb44f1793b37495d80324acba7c8f537caaf8432b8d47987313060cc82d8a93ac00000000"
          )
        ]
    }

-- | @GET \/blockchain\/unspent@: Unspent Outputs
getBinfoUnspentDoc :: OpDoc
getBinfoUnspentDoc =
  OpDoc
    { summary = "Unspent Outputs",
      description =
        Just . prose $
          [ "The unspent outputs of addresses and xpubs, newest first, as Blockchain.info",
            "answers. At most 1,000 per call, 250 by default."
          ],
      tags = ["Blockchain"],
      operationId = "getBinfoUnspent",
      success = Just "Unspent outputs.",
      notFound = Just "Invalid argument.",
      errors =
        [ walletNotReady,
          walletFailed
        ],
      answers =
        [ ( 200,
            Right
              "{\"notice\":\"\",\"unspent_outputs\":[{\"tx_hash_big_endian\":\"f2ffa044fa3851c88e739ef76f13b9\
              \60a828b5c1c7a71005a9315969c4924103\",\"tx_hash\":\"034192c4695931a90510a7c7c1b528a860b9136ff79\
              \e738ec85138fa44a0fff2\",\"tx_output_n\":0,\"script\":\"76a914a367b88dd29119c89cc23130b7ca101e3\
              \f0c30df88ac\",\"value\":30000,\"value_hex\":\"7530\",\"confirmations\":8557,\"tx_index\":11456\
              \5443300134,\"xpub\":{\"m\":\"xpub6By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLM\
              \UqxKK3wNpsgP4Kwu1gzXHD5xBxj5HrLposEYL6PwZzpAMZ\",\"path\":\"M/0/73\"}},{\"tx_hash_big_endian\"\
              \:\"f2ffa044fa3851c88e739ef76f13b960a828b5c1c7a71005a9315969c4924103\",\"tx_hash\":\"034192c469\
              \5931a90510a7c7c1b528a860b9136ff79e738ec85138fa44a0fff2\",\"tx_output_n\":1,\"script\":\"76a914\
              \52c5ed64626f1dd39f2d8983a0d94b436524cf8188ac\",\"value\":39325,\"value_hex\":\"00999d\",\"conf\
              \irmations\":8557,\"tx_index\":114565443300134,\"xpub\":{\"m\":\"xpub6By8JDaPr5L6oHfgQDc47quD69\
              \qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4Kwu1gzXHD5xBxj5HrLposEYL6PwZzpAMZ\",\"path\":\
              \\"M/1/27\"}},{\"tx_hash_big_endian\":\"ae3fc465a80264f45fa6f865ede43017d9826560299b6fb344d5cde\
              \84416b931\",\"tx_hash\":\"31b91644e8cdd544b36f9b29606582d91730e4ed65f8a65ff46402a865c43fae\",\
              \\"tx_output_n\":0,\"script\":\"76a9145151d153e1e83ee8fd95799c21fbe245c2dedb9588ac\",\"value\":\
              \15669,\"value_hex\":\"3d35\",\"confirmations\":9853,\"tx_index\":1749472394418618,\"xpub\":{\"\
              \m\":\"xpub6By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4Kwu1gzXHD5\
              \xBxj5HrLposEYL6PwZzpAMZ\",\"path\":\"M/1/26\"}}]}"
          )
        ]
    }

-- | @POST \/blockchain\/unspent@: Unspent Outputs
postBinfoUnspentDoc :: OpDoc
postBinfoUnspentDoc =
  OpDoc
    { summary = "Unspent Outputs",
      description = Just "Like the `GET`, with the parameters in a form in the body.",
      tags = ["Blockchain"],
      operationId = "postBinfoUnspent",
      success = Nothing,
      notFound = Just "Invalid argument.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"notice\":\"\",\"unspent_outputs\":[{\"tx_hash_big_endian\":\"f2ffa044fa3851c88e739ef76f13b9\
              \60a828b5c1c7a71005a9315969c4924103\",\"tx_hash\":\"034192c4695931a90510a7c7c1b528a860b9136ff79\
              \e738ec85138fa44a0fff2\",\"tx_output_n\":0,\"script\":\"76a914a367b88dd29119c89cc23130b7ca101e3\
              \f0c30df88ac\",\"value\":30000,\"value_hex\":\"7530\",\"confirmations\":8557,\"tx_index\":11456\
              \5443300134,\"xpub\":{\"m\":\"xpub6By8JDaPr5L6oHfgQDc47quD69qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLM\
              \UqxKK3wNpsgP4Kwu1gzXHD5xBxj5HrLposEYL6PwZzpAMZ\",\"path\":\"M/0/73\"}},{\"tx_hash_big_endian\"\
              \:\"f2ffa044fa3851c88e739ef76f13b960a828b5c1c7a71005a9315969c4924103\",\"tx_hash\":\"034192c469\
              \5931a90510a7c7c1b528a860b9136ff79e738ec85138fa44a0fff2\",\"tx_output_n\":1,\"script\":\"76a914\
              \52c5ed64626f1dd39f2d8983a0d94b436524cf8188ac\",\"value\":39325,\"value_hex\":\"00999d\",\"conf\
              \irmations\":8557,\"tx_index\":114565443300134,\"xpub\":{\"m\":\"xpub6By8JDaPr5L6oHfgQDc47quD69\
              \qH1hTwnFYbuia8paiYxSE9u84KZfYqn6xLMUqxKK3wNpsgP4Kwu1gzXHD5xBxj5HrLposEYL6PwZzpAMZ\",\"path\":\
              \\"M/1/27\"}}]}"
          )
        ]
    }

-- | @GET \/blockchain\/export-history@: Transaction History
getBinfoHistoryDoc :: OpDoc
getBinfoHistoryDoc =
  OpDoc
    { summary = "Transaction History",
      description =
        Just . prose $
          [ "The history of a wallet between two dates, one entry per transaction, with",
            "its value in a currency at the time and now, for accounting.",
            "",
            "Prices come from the price service that the operator configured",
            "(Blockchain.info by default). If it cannot be reached, the prices are zero",
            "and the rest of the history is still there."
          ],
      tags = ["Blockchain"],
      operationId = "getBinfoHistory",
      success = Just "Transaction history with price.",
      notFound = Just "Invalid argument.",
      errors =
        [ walletNotReady,
          walletFailed
        ],
      answers =
        [ ( 200,
            Right
              "[{\"tx\":\"f2ffa044fa3851c88e739ef76f13b960a828b5c1c7a71005a9315969c4924103\",\"amount\":-6.75\
              \e-06,\"time\":\"10:57:46 GMT +00:00\",\"exchange_rate_then\":404.5806367,\"date\":\"2021-03-25\
              \\",\"value_now\":-0.00386586,\"type\":\"sent\",\"value_then\":-0.002730919297725,\"fee\":6.75e\
              \-06},{\"tx\":\"ae3fc465a80264f45fa6f865ede43017d9826560299b6fb344d5cde84416b931\",\"amount\":-\
              \1.998e-05,\"time\":\"11:27:24 GMT +00:00\",\"exchange_rate_then\":440.3835254,\"date\":\"2021-\
              \03-16\",\"value_now\":-0.0114429456,\"type\":\"sent\",\"value_then\":-0.008798862837492,\"fee\
              \\":1.998e-05}]"
          )
        ]
    }

-- | @POST \/blockchain\/export-history@: Transaction History
postBinfoHistoryDoc :: OpDoc
postBinfoHistoryDoc =
  OpDoc
    { summary = "Transaction History",
      description = Just "Like the `GET`, with the parameters in a form in the body.",
      tags = ["Blockchain"],
      operationId = "postBinfoHistory",
      success = Nothing,
      notFound = Just "Invalid argument.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"tx\":\"f2ffa044fa3851c88e739ef76f13b960a828b5c1c7a71005a9315969c4924103\",\"amount\":-6.75\
              \e-06,\"time\":\"10:57:46 GMT +00:00\",\"exchange_rate_then\":404.5806367,\"date\":\"2021-03-25\
              \\",\"value_now\":-0.00386586,\"type\":\"sent\",\"value_then\":-0.002730919297725,\"fee\":6.75e\
              \-06},{\"tx\":\"ae3fc465a80264f45fa6f865ede43017d9826560299b6fb344d5cde84416b931\",\"amount\":-\
              \1.998e-05,\"time\":\"11:27:24 GMT +00:00\",\"exchange_rate_then\":440.3835254,\"date\":\"2021-\
              \03-16\",\"value_now\":-0.0114429456,\"type\":\"sent\",\"value_then\":-0.008798862837492,\"fee\
              \\":1.998e-05}]"
          )
        ]
    }

-- | @GET \/blockchain\/q\/addresstohash\/{address}@: Address Hash
getAddressHashDoc :: OpDoc
getAddressHashDoc =
  OpDoc
    { summary = "Address Hash",
      description =
        Just . prose $
          [ "The hash160 of an address, in hexadecimal, as plain text.",
            "",
            "The `/blockchain/q/` endpoints answer in plain text rather than JSON, as",
            "those of Blockchain.info do, so that a shell script can use the answer as it",
            "is."
          ],
      tags = ["Blockchain"],
      operationId = "getAddressHash",
      success = Just "Address hash.",
      notFound = Just "Invalid address.",
      errors = [],
      answers =
        [ ( 200,
            Left
              "37d070b3c6716a6174080722579fbdddad39bfb3"
          )
        ]
    }

-- | @GET \/blockchain\/q\/hashtoaddress\/{hash}@: Hash Address
getHashAddressDoc :: OpDoc
getHashAddressDoc =
  OpDoc
    { summary = "Hash Address",
      description = Just "The pay-to-public-key-hash address of a hash160, as plain text.",
      tags = ["Blockchain"],
      operationId = "getHashAddress",
      success = Just "Hash address.",
      notFound = Just "Invalid hash.",
      errors = [],
      answers =
        [ ( 200,
            Left
              "qqmaqu9nceck5ct5pqrjy4ulhhw66wdlkv2s7f2l9u"
          )
        ]
    }

-- | @GET \/blockchain\/q\/addrpubkey\/{pubkey}@: Public Key Address
getPubKeyAddressDoc :: OpDoc
getPubKeyAddressDoc =
  OpDoc
    { summary = "Public Key Address",
      description = Just "The pay-to-public-key-hash address of a public key, as plain text.",
      tags = ["Blockchain"],
      operationId = "getPubKeyAddress",
      success = Just "Public key address.",
      notFound = Just "Invalid public key.",
      errors = [],
      answers =
        [ ( 200,
            Left
              "bitcoincash:qqmaqu9nceck5ct5pqrjy4ulhhw66wdlkv2s7f2l9u"
          )
        ]
    }

-- | @GET \/blockchain\/q\/pubkeyaddr\/{address}@: Address Public Key
getAddressPubKeyDoc :: OpDoc
getAddressPubKeyDoc =
  OpDoc
    { summary = "Address Public Key",
      description =
        Just . prose $
          [ "The public key of an address, in hexadecimal, as plain text.",
            "",
            "An address is a hash of its public key, so the key can only be found once the",
            "address has spent something: the server looks for an input that spends from",
            "the address among its recent transactions, and reads the key from it. An",
            "address that has never spent gives 404."
          ],
      tags = ["Blockchain"],
      operationId = "getAddressPubKey",
      success = Just "Address public key.",
      notFound = Just "Invalid address.",
      errors = [],
      answers =
        [ ( 200,
            Left
              "027eb504988cbc043dd4c9fac51685d68718a24d7f9f1d4c07b9f8c3d04327794c"
          )
        ]
    }

-- | @GET \/blockchain\/q\/hashpubkey\/{pubkey}@: Public Key Hash
getPubKeyHashDoc :: OpDoc
getPubKeyHashDoc =
  OpDoc
    { summary = "Public Key Hash",
      description = Just "The hash160 of a public key, in hexadecimal, as plain text.",
      tags = ["Blockchain"],
      operationId = "getPubKeyHash",
      success = Just "Public key hash.",
      notFound = Just "Invalid public key.",
      errors = [],
      answers =
        [ ( 200,
            Left
              "37d070b3c6716a6174080722579fbdddad39bfb3"
          )
        ]
    }

-- | @GET \/blockchain\/q\/getblockcount@: Block Count
getBlockCountDoc :: OpDoc
getBlockCountDoc =
  OpDoc
    { summary = "Block Count",
      description =
        Just . prose $
          [ "The height of the newest block header, as plain text. Headers arrive before",
            "blocks, so it can be ahead of `/block/best`."
          ],
      tags = ["Blockchain"],
      operationId = "getBlockCount",
      success = Just "Height of block chain.",
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Left
              "688824"
          )
        ]
    }

-- | @GET \/blockchain\/q\/latesthash@: Latest Block Hash
getLatestHashDoc :: OpDoc
getLatestHashDoc =
  OpDoc
    { summary = "Latest Block Hash",
      description = Just "The hash of the newest block header, as plain text.",
      tags = ["Blockchain"],
      operationId = "getLatestHash",
      success = Just "Latest block hash.",
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Left
              "0000000000000000005d55b8ab4de4c864b815edf9fb52278d69a614c3c7c72a"
          )
        ]
    }

-- | @GET \/blockchain\/q\/bcperblock@: Block Subsidy
getBlockSubsidyDoc :: OpDoc
getBlockSubsidyDoc =
  OpDoc
    { summary = "Block Subsidy",
      description =
        Just . prose $
          [ "The subsidy of the next block, in satoshis, as plain text: the new coins its",
            "miner will create, which halve every 210,000 blocks of ten minutes. On Bitcoin",
            "Cash, from May 2027, a block of one minute creates a tenth of that, and the",
            "halvings fall at the same times."
          ],
      tags = ["Blockchain"],
      operationId = "getBlockSubsidy",
      success = Just "Block subsidy for next block.",
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Left
              "6.25"
          )
        ]
    }

-- | @GET \/blockchain\/q\/txtotalbtcoutput\/{txid}@: Total Output
getTotalOutputDoc :: OpDoc
getTotalOutputDoc =
  OpDoc
    { summary = "Total Output",
      description = Just "The total value of the outputs of a transaction, in satoshis, as plain text.",
      tags = ["Blockchain"],
      operationId = "getTotalOutput",
      success = Just "Total amount in transaction outputs.",
      notFound = Just "Invalid transaction.",
      errors = [indexConflict],
      answers =
        [ ( 200,
            Left
              "99400"
          )
        ]
    }

-- | @GET \/blockchain\/q\/txtotalbtcinput\/{txid}@: Total Spent
getTotalInputDoc :: OpDoc
getTotalInputDoc =
  OpDoc
    { summary = "Total Spent",
      description =
        Just . prose $
          [ "The total value of the outputs that a transaction spends, in satoshis, as",
            "plain text."
          ],
      tags = ["Blockchain"],
      operationId = "getTotalInput",
      success = Just "Total amount spent by transaction.",
      notFound = Just "Invalid transaction.",
      errors = [indexConflict],
      answers =
        [ ( 200,
            Left
              "99973"
          )
        ]
    }

-- | @GET \/blockchain\/q\/txfee\/{txid}@: Transaction Fee
getTxFeeDoc :: OpDoc
getTxFeeDoc =
  OpDoc
    { summary = "Transaction Fee",
      description =
        Just . prose $
          [ "The fee of a transaction, in satoshis, as plain text: what it spends minus",
            "what it pays out."
          ],
      tags = ["Blockchain"],
      operationId = "getTxFee",
      success = Just "Fees paid by transaction.",
      notFound = Just "Invalid transaction.",
      errors = [indexConflict],
      answers =
        [ ( 200,
            Left
              "573"
          )
        ]
    }

-- | @GET \/blockchain\/q\/txresult\/{txid}\/{address}@: Transaction Address Amount
getTxResultDoc :: OpDoc
getTxResultDoc =
  OpDoc
    { summary = "Transaction Address Amount",
      description =
        Just . prose $
          [ "How much a transaction changes the balance of an address, in satoshis, as",
            "plain text: what it pays to the address minus what it spends from it."
          ],
      tags = ["Blockchain"],
      operationId = "getTxResult",
      success = Just "Value of transaction affecting address balance.",
      notFound = Just "Invalid transaction or address.",
      errors = [indexConflict],
      answers =
        [ ( 200,
            Left
              "0"
          )
        ]
    }

-- | @GET \/blockchain\/q\/getreceivedbyaddress\/{address}@: Total Received by Address
getReceivedByAddressDoc :: OpDoc
getReceivedByAddressDoc =
  OpDoc
    { summary = "Total Received by Address",
      description = Just "The total ever received by an address, in satoshis, as plain text.",
      tags = ["Blockchain"],
      operationId = "getReceivedByAddress",
      success = Just "Value of total received by address",
      notFound = Just "Invalid address.",
      errors = [],
      answers =
        [ ( 200,
            Left
              "2275183814"
          )
        ]
    }

-- | @GET \/blockchain\/q\/getsentbyaddress\/{address}@: Total Sent by Address
getSentByAddressDoc :: OpDoc
getSentByAddressDoc =
  OpDoc
    { summary = "Total Sent by Address",
      description = Just "The total ever sent from an address, in satoshis, as plain text.",
      tags = ["Blockchain"],
      operationId = "getSentByAddress",
      success = Just "Value of total sent by address",
      notFound = Just "Invalid address.",
      errors = [],
      answers =
        [ ( 200,
            Left
              "2275183814"
          )
        ]
    }

-- | @GET \/blockchain\/q\/addressbalance\/{address}@: Balance for Address
getAddressBalanceDoc :: OpDoc
getAddressBalanceDoc =
  OpDoc
    { summary = "Balance for Address",
      description =
        Just . prose $
          [ "The balance of an address, confirmed and unconfirmed, in satoshis, as plain",
            "text."
          ],
      tags = ["Blockchain"],
      operationId = "getAddressBalance",
      success = Just "Total unspent balance for address.",
      notFound = Just "Invalid address.",
      errors = [],
      answers =
        [ ( 200,
            Left
              "0"
          )
        ]
    }

-- | @GET \/blockchain\/q\/addressfirstseen\/{address}@: Address First Seen
getAddressFirstSeenDoc :: OpDoc
getAddressFirstSeenDoc =
  OpDoc
    { summary = "Address First Seen",
      description =
        Just . prose $
          [ "The time of the first block with a transaction of an address, as a Unix",
            "timestamp in plain text, or `0` if it has none."
          ],
      tags = ["Blockchain"],
      operationId = "getAddressFirstSeen",
      success = Just "Time when address was first seen.",
      notFound = Just "Invalid address.",
      errors = [],
      answers =
        [ ( 200,
            Left
              "1621533785"
          )
        ]
    }

-- | The parameter @active@ (query).
binfoActiveDoc :: ParamText
binfoActiveDoc =
  ParamText
    { about =
        prose
          [ "Addresses and extended public keys of the wallet, separated by `|` or `,`.",
            "Extended public keys here derive legacy (P2PKH) addresses."
          ]
    }

-- | The parameter @activeP2SH@ (query).
binfoActiveP2SHDoc :: ParamText
binfoActiveP2SHDoc =
  ParamText
    { about =
        prose
          [ "Extended public keys that derive SegWit addresses nested in",
            "pay-to-script-hash (P2SH-P2WPKH), separated by `|` or `,`. On a",
            "network without SegWit, such as BCH, the same as `active`."
          ]
    }

-- | The parameter @activeBech32@ (query).
binfoActiveBech32Doc :: ParamText
binfoActiveBech32Doc =
  ParamText
    { about =
        prose
          [ "Extended public keys that derive native SegWit (P2WPKH) addresses, separated",
            "by `|` or `,`. On a network without SegWit, such as BCH, the same as",
            "`active`."
          ]
    }

-- | The parameter @cashaddr@ (query).
binfoCashAddrDoc :: ParamText
binfoCashAddrDoc =
  ParamText
    { about =
        prose
          [ "Write Bitcoin Cash addresses in CashAddr format. They are in the legacy",
            "format by default, as Blockchain.info writes them, so that software written",
            "for it reads them: on every network of Bitcoin Cash, with the legacy prefixes",
            "of the network, regtest and the test networks as mainnet."
          ]
    }

-- | The parameter @format@ (query).
binfoJsonFormatDoc :: ParamText
binfoJsonFormatDoc =
  ParamText
    { about =
        prose
          [ "Only `json` is accepted. Software written for Blockchain.info often sends",
            "`format=json`, so it is accepted; any other value is refused rather than",
            "answered in JSON anyway."
          ]
    }

-- | The parameter @address@ (path).
binfoAddrDoc :: ParamText
binfoAddrDoc =
  ParamText
    { about = "An address or an extended public key."
    }

-- | The parameter @limit@ (query).
binfoLimitDoc :: ParamText
binfoLimitDoc =
  ParamText
    { about =
        prose
          [ "How many items to return at most. The default and maximum are those of the",
            "server."
          ]
    }

-- | The parameter @offset@ (query).
binfoOffsetDoc :: ParamText
binfoOffsetDoc =
  ParamText
    { about =
        prose
          [ "How many items to skip at the start. Above the server's maximum, the request",
            "fails with 400."
          ]
    }

-- | The parameter @derive@ (query).
xpubDeriveDoc :: ParamText
xpubDeriveDoc =
  ParamText
    { about =
        prose
          [ "The kind of address the wallet derives from the key:",
            "",
            "- `legacy`: pay-to-public-key-hash (P2PKH), addresses starting with `1`",
            "  on BTC; the default, and the only kind on networks without SegWit, such as",
            "  BCH. `normal`, its name up to version 1.8, is still accepted, so old",
            "  URLs keep working;",
            "- `compat`: SegWit nested in pay-to-script-hash (P2SH-P2WPKH), addresses",
            "  starting with `3`, as BIP 49 wallets use;",
            "- `segwit`: native SegWit (P2WPKH), addresses starting with `bc1q`, as BIP",
            "  84 wallets use;",
            "- `taproot`: Taproot (P2TR) of a single key, addresses starting with `bc1p`,",
            "  as BIP 86 wallets use: the key of each address, tweaked with no script",
            "  tree, as Bitcoin Core's descriptor `tr(KEY)` gives it.",
            "",
            "An xpub does not record which kind its wallet uses, and each kind gives",
            "different addresses from the same key. When the wallet has no",
            "transactions with this kind but has some with another, the request",
            "fails with 400 and a message that names the right kind, rather than",
            "answering with an empty wallet.",
            "",
            "On a network without SegWit, such as BCH, the parameter is taken and",
            "ignored: `compat`, `segwit` and `taproot` give the legacy addresses, the",
            "same answer as `legacy` or no parameter, from the same entry of the cache.",
            "Up to version 3.0.0 the `/xpub` endpoints refused them there, and the",
            "events and the Blockchain.info endpoints derived SegWit addresses that",
            "the network does not have."
          ]
    }

-- | The parameter @txidindex@ (query).
binfoTxIdIndexDoc :: ParamText
binfoTxIdIndexDoc =
  ParamText
    { about =
        prose
          [ "Identify transactions by their id (`true`) rather than by a short number",
            "(the default).",
            "",
            "Blockchain.info identifies transactions by a number, and software written",
            "for it expects one. The server derives it from the transaction id: the first",
            "64 bits, shifted right by 11, so that it fits in the 53 bits that numbers in",
            "JavaScript hold exactly. Two transactions can share a number, rarely; the",
            "ids never collide, so use them when you can."
          ]
    }

-- | The parameter @onlyShow@ (query).
binfoOnlyShowDoc :: ParamText
binfoOnlyShowDoc =
  ParamText
    { about =
        prose
          [ "The addresses and extended public keys, among the active ones, whose",
            "balances to list and from whose point of view to compute the result of each",
            "transaction, separated by `|` or `,`. All the active ones if left out."
          ]
    }

-- | The parameter @n@ (query).
binfoCountDoc :: ParamText
binfoCountDoc =
  ParamText
    { about =
        prose
          [ "How many transactions to return at most. The default and maximum are those",
            "of the server for full transactions."
          ]
    }

-- | The parameter @noCompact@ (query).
binfoNoCompactDoc :: ParamText
binfoNoCompactDoc =
  ParamText
    { about =
        prose
          [ "Keep the outputs of incoming transactions that pay to other addresses. They",
            "are left out by default, as they belong to other people and can be many.",
            "`no_compact` is accepted as another name for it; `noCompact` wins if both",
            "are given."
          ]
    }

-- | The parameter @currency@ (query).
binfoCurrencyDoc :: ParamText
binfoCurrencyDoc =
  ParamText
    { about =
        prose
          [ "The currency for the `info` section, such as `USD`, `EUR` or `GBP`, in any",
            "case. `USD` by default. A currency that the price service does not list",
            "is refused. Until the server has prices, which it does not if the price",
            "service cannot be reached, every currency is accepted with a price of",
            "zero."
          ]
    }

-- | The parameter @filter@ (query).
binfoFilterDoc :: ParamText
binfoFilterDoc =
  ParamText
    { about =
        prose
          [ "Which transactions to list (`0` or `6` for all of them):",
            "",
            "- `1`: those that send coins out of the wallet;",
            "- `2`: those that bring coins into the wallet;",
            "- `3`: those that move coins within the wallet, changing its balance by",
            "  the fee only;",
            "- `5`: confirmed ones;",
            "- `7`: unconfirmed ones."
          ]
    }

-- | The parameter @block@ (path).
binfoBlockIdDoc :: ParamText
binfoBlockIdDoc =
  ParamText
    { about = "A block hash in hexadecimal, or a block height."
    }

-- | The parameter @format@ (query).
binfoFormatDoc :: ParamText
binfoFormatDoc =
  ParamText
    { about =
        prose
          [ "`json`, the default, or `hex` for the data serialized as in the peer-to-peer",
            "protocol."
          ]
    }

-- | The parameter @milliseconds@ (path).
getBinfoBlocksDayMillisecondsDoc :: ParamText
getBinfoBlocksDayMillisecondsDoc =
  ParamText
    { about =
        prose
          [ "Decimal digits only, at most 18446744073709551615 (64 bits). A sign, any",
            "other character or a larger number is not found (404). A time after the",
            "last that a block header can hold is taken as that last one."
          ]
    }

-- | The parameter @height@ (path).
getBinfoBlockHeightHeightDoc :: ParamText
getBinfoBlockHeightHeightDoc =
  ParamText
    { about =
        prose
          [ "Decimal digits only, at most 4294967295 (32 bits). A sign, any other",
            "character or a larger number is not found (404)."
          ]
    }

-- | The parameter @txid@ (path).
binfoTxIdDoc :: ParamText
binfoTxIdDoc =
  ParamText
    { about =
        prose
          [ "A transaction id in hexadecimal, or the short number of a transaction (see",
            "`txidindex`)."
          ]
    }

-- | The parameter @confirmations@ (query).
binfoConfirmationsDoc :: ParamText
binfoConfirmationsDoc =
  ParamText
    { about =
        prose
          [ "Only return outputs with at least this many confirmations. `0`, the default,",
            "includes unconfirmed ones."
          ]
    }

-- | The parameter @start@ (query).
binfoStartDoc :: ParamText
binfoStartDoc =
  ParamText
    { about = "The first day of the history, as `dd-mm-yyyy` or `dd/mm/yyyy`."
    }

-- | The parameter @end@ (query).
binfoEndDoc :: ParamText
binfoEndDoc =
  ParamText
    { about = "The last day of the history, included, as `dd-mm-yyyy` or `dd/mm/yyyy`."
    }

-- | The parameter @address@ (path).
addressParamDoc :: ParamText
addressParamDoc =
  ParamText
    { about =
        prose
          [ "An address of the network of the server. An address that does not parse,",
            "or is of another network, gives 404."
          ]
    }

-- | The parameter @hash@ (path).
hashParamDoc :: ParamText
hashParamDoc =
  ParamText
    { about =
        prose
          [ "A hash160 in hexadecimal: exactly 20 bytes. Another length is not found",
            "(404), as hexadecimal that does not parse."
          ]
    }

-- | The parameter @pubkey@ (path).
pubKeyParamDoc :: ParamText
pubKeyParamDoc =
  ParamText
    { about = "A public key in hexadecimal, compressed or not."
    }
