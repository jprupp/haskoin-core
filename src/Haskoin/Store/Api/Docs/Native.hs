{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- |
-- Module      : Haskoin.Store.Api.Docs.Native
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The words of the documentation of the native API of the store: for each
-- operation, its summary, description, tags, name, the meaning of its 200
-- and of its 404, its other errors with an example of each, and examples of
-- its answers (the type t'OpDoc'); for each parameter, what it is for (the
-- type t'ParamText'). The endpoint values put them on themselves with
-- 'Haskoin.Store.Api.Docs.documented' and
-- 'Haskoin.Store.Api.Docs.explained'.
--
-- A module of data, long for that reason: the prose is kept whole and in
-- the order of the reference, so that it reads as documentation.
--
-- A text is written as the lines of its source, wrapped under 120 columns,
-- with 'Haskoin.Store.Api.Docs.prose', which makes of them the text that the
-- reference shows: no line break inside a paragraph, since the viewer wraps.
module Haskoin.Store.Api.Docs.Native
  ( -- * Operations
    operations,
    healthCheckDoc,
    getAddressTxsDoc,
    getAddressTxsFullDoc,
    getMultipleAddressTxsDoc,
    getMultipleAddressTxsFullDoc,
    getBalanceDoc,
    getMultipleAddressBalancesDoc,
    getAddressUnspentDoc,
    getMultipleAddressUnspentDoc,
    getBlockHeadDoc,
    getRawBlockHeadDoc,
    getLatestBlocksDoc,
    getBlockDoc,
    getRawBlockDoc,
    getBlocksDoc,
    getBlocksAtHeightDoc,
    getRawBlocksAtHeightDoc,
    getBlockAtTimeDoc,
    getRawBlockAtTimeDoc,
    getBlockMTPDoc,
    getRawBlockMTPDoc,
    getBlocksAtHeightsDoc,
    getTransactionDoc,
    getRawTransactionDoc,
    cbAfterHeightDoc,
    getTransactionsDoc,
    postTransactionDoc,
    getBlockTransactionsDoc,
    getRawBlockTransactionsDoc,
    getRawTransactionsDoc,
    getMempoolDoc,
    getDoubleSpendProofsDoc,
    getDoubleSpendProofDoc,
    getEventStreamDoc,
    getAddressTokensDoc,
    getTokenHoldersDoc,
    getTokenUnspentDoc,
    getTokenTransactionsDoc,
    getXPubSummaryDoc,
    getXPubTransactionsFullDoc,
    getXPubTransactionsDoc,
    getXPubBalancesDoc,
    getXPubUnspentDoc,
    getDbStatsDoc,

    -- * Parameters
    addressParamDoc,
    heightParamDoc,
    offsetParamDoc,
    limitParamDoc,
    addressesParamDoc,
    notxParamDoc,
    protectParamDoc,
    exemptParamDoc,
    blockParamDoc,
    blocksParamDoc,
    blockHeightParamDoc,
    timeParamDoc,
    blockHeightsParamDoc,
    txidParamDoc,
    txidsParamDoc,
    getDoubleSpendProofIdDoc,
    getEventStreamAfterDoc,
    getEventStreamQuietDoc,
    getEventStreamAddressesDoc,
    getEventStreamXpubDoc,
    getEventStreamDeriveDoc,
    getEventStreamFilterDoc,
    getEventStreamFunctionsDoc,
    getEventStreamTweakDoc,
    getEventStreamFlagsDoc,
    categoryParamDoc,
    xpubParamDoc,
    xpubDeriveDoc,
  )
where

import Data.Text qualified as T
import Haskoin.Store.Api.Docs (OpDoc (..), ParamText (..), deriveRefused, prose)

-- | Every operation of this part of the API, in the order of the
-- documentation.
operations :: [OpDoc]
operations =
  [ healthCheckDoc,
    getAddressTxsDoc,
    getAddressTxsFullDoc,
    getMultipleAddressTxsDoc,
    getMultipleAddressTxsFullDoc,
    getBalanceDoc,
    getMultipleAddressBalancesDoc,
    getAddressUnspentDoc,
    getMultipleAddressUnspentDoc,
    getBlockHeadDoc,
    getRawBlockHeadDoc,
    getLatestBlocksDoc,
    getBlockDoc,
    getRawBlockDoc,
    getBlocksDoc,
    getBlocksAtHeightDoc,
    getRawBlocksAtHeightDoc,
    getBlockAtTimeDoc,
    getRawBlockAtTimeDoc,
    getBlockMTPDoc,
    getRawBlockMTPDoc,
    getBlocksAtHeightsDoc,
    getTransactionDoc,
    getRawTransactionDoc,
    cbAfterHeightDoc,
    getTransactionsDoc,
    postTransactionDoc,
    getBlockTransactionsDoc,
    getRawBlockTransactionsDoc,
    getRawTransactionsDoc,
    getMempoolDoc,
    getDoubleSpendProofsDoc,
    getDoubleSpendProofDoc,
    getEventStreamDoc,
    getAddressTokensDoc,
    getTokenHoldersDoc,
    getTokenUnspentDoc,
    getTokenTransactionsDoc,
    getXPubSummaryDoc,
    getXPubTransactionsFullDoc,
    getXPubTransactionsDoc,
    getXPubBalancesDoc,
    getXPubUnspentDoc,
    getDbStatsDoc
  ]

-- | @GET \/health@: Health Check
healthCheckDoc :: OpDoc
healthCheckDoc =
  OpDoc
    { summary = "Health Check",
      description =
        Just . prose $
          [ "Whether this server is ready to answer, for load balancers and monitoring.",
            "",
            "The status is **200** when the server is healthy and **503** when it is",
            "not, with the same body either way, `Retry-After: 5` on a 503, and",
            "`Cache-Control: no-store` on both. The body has exactly four fields:",
            "`ok`, true when every check is ok; `degraded`, true when the server is ok",
            "and at least one check is degraded; `text`, a sentence or two for people:",
            "the state, then what fails first, or else what is degraded; and",
            "`checks`, a list of checks.",
            "",
            "Each check has exactly `type`, `ok`, `degraded`, `text` and `data`.",
            "Three states: passing (`ok` true, `degraded` false), degraded (`ok`",
            "true, `degraded` true: the server works and someone should look; the",
            "health does not fail) and failing (`ok` false). `data` is an object",
            "whose fields depend on the `type`:",
            "",
            "| type | fails when | degraded when |",
            "|---|---|---|",
            "| `service` | never: `version`, `net`, `time` (ISO 8601) | never |",
            "| `node` | `rpc`, `zmq`, `synced` or `following` is false (`stop` says why) | never |",
            "| `blocks` | `lag` is `null` or above `max-lag`, or `age` above `max-age` (-1: no limit) | never |",
            "| `database` | `writes` is `stopped` or `null` | `writes` is `delayed`, or `background-errors` |",
            "| `mempool` | never | `age` above `max-age`, or `pending` above `max-pending` |",
            "| `fleet` | `conflict` or `behind` is true; `rebuilding` and `keeper` are facts | never |",
            "| `prices` | never | the last request of `ticker` or `history` failed |",
            "| `preparation` | always: the server is not ready yet, and says its `phase` | never |",
            "",
            "`max-age` of `blocks` is -1 when there is no age limit, as on a regtest",
            "chain, where blocks come only when asked for: a client that compares",
            "`age <= max-age` must read -1 as no limit.",
            "",
            "**The rules for clients.** Ignore a check of a `type` that you do not",
            "know, and a field of `data` that you do not know: a later version adds",
            "them, and may drop checks. `ok`, `degraded` and `text` are all that a",
            "monitor needs; the words of the texts change between versions, and",
            "every fact that they say is in `data`.",
            "",
            "A reorganisation of the chain is not a failure: the server holds",
            "requests back, deletes its mempool, reorganises and answers again, and",
            "says so in `reorganising` of `node`. Nor is a rebuild of the shared",
            "mempool of a fleet, after a reorganisation or a change of its keeper:",
            "every server of the fleet holds requests back until it is done, and",
            "says so in `rebuilding` of `fleet`.",
            "",
            "The answer is worked out when the request comes, from what the server",
            "keeps: it asks neither its node nor Redis, and the request asks the",
            "server to look at its node again, without waiting for the look. So a",
            "node that stops answering is seen by the next request or the one after."
          ],
      tags = ["Network"],
      operationId = "healthCheck",
      success = Nothing,
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"ok\":true,\"degraded\":false,\"text\":\"Healthy. It has every block of its node up to \
              \height 688,794.\",\"checks\":[{\"type\":\"service\",\"ok\":true,\"degraded\":false,\"text\":\"Haskoin\
              \ Store 3.0.0 on bch, at 2021-06-14T10:21:43Z.\",\"data\":{\"version\":\"3.0.0\",\"net\":\"bch\",\"tim\
              \e\":\"2021-06-14T10:21:43Z\"}},{\"type\":\"node\",\"ok\":true,\"degraded\":false,\"text\":\"The store\
              \ follows its node: the node answers its RPC, its ZeroMQ messages arrive, and it is out of its initial\
              \ block download.\",\"data\":{\"rpc\":true,\"zmq\":true,\"synced\":true,\"following\":true,\"stop\":nu\
              \ll,\"reorganising\":false}},{\"type\":\"blocks\",\"ok\":true,\"degraded\":false,\"text\":\"The databa\
              \se has every block up to the best header, at height 688,794. The best header is 54 minutes old, withi\
              \n the 2 hours allowed.\",\"data\":{\"headers\":688794,\"blocks\":688794,\"lag\":0,\"max-lag\":2,\"age\
              \\":3279,\"max-age\":7200}},{\"type\":\"database\",\"ok\":true,\"degraded\":false,\"text\":\"RocksDB w\
              \rites at full speed. Its files hold 412.0 GB, 405.3 GB of them live data. 1 compaction running.\",\"d\
              \ata\":{\"writes\":\"flowing\",\"pending-compaction-bytes\":0,\"delayed-write-rate\":0,\"running-compa\
              \ctions\":1,\"running-flushes\":0,\"immutable-memtables\":0,\"size-bytes\":412000000000,\"live-data-by\
              \tes\":405300000000,\"background-errors\":0}},{\"type\":\"mempool\",\"ok\":true,\"degraded\":false,\"t\
              \ext\":\"The shared mempool holds what the node's holds.\",\"data\":{\"synced\":true,\"primed\":true,\
              \\"restoring\":false,\"dirty\":false,\"known\":0,\
              \\"held\":0,\"pending\":0,\"max-pending\":100,\"age\":0,\"max-age\":300}},\
              \{\"type\":\"fleet\",\"ok\":true,\"degraded\":false,\"text\":\"The store is the keeper of its fleet: i\
              \t writes the shared mempool and moves the fleet tip.\",\"data\":{\"rebuilding\":false,\"keeper\":true\
              \,\"conflict\":false,\"behind\":false}},{\"type\":\"prices\",\"ok\":true,\"degraded\":false,\"text\":\
              \\"The ticker of prices answered its last request, 42 seconds ago. The history of prices has not been \
              \asked since the store started.\",\"data\":{\"ticker\":{\"asked\":true,\"success-age\":42,\"up\":true}\
              \,\"history\":{\"asked\":false}}}]}"
          ),
          ( 503,
            Right
              "{\"ok\":false,\"degraded\":false,\"text\":\"Not healthy (failing: node, blocks; degraded: prices). \
              \The node does not an\
              \swer its RPC: the store can read nothing more from it until it does. The node runs apart from the st\
              \ore.\",\"checks\":[{\"type\":\"service\",\"ok\":true,\"degraded\":false,\"text\":\"Haskoin Store 3.0\
              \.0 on bch, at 2021-06-14T10:21:43Z.\",\"data\":{\"version\":\"3.0.0\",\"net\":\"bch\",\"time\":\"202\
              \1-06-14T10:21:43Z\"}},{\"type\":\"node\",\"ok\":false,\"degraded\":false,\"text\":\"The node does no\
              \t answer its RPC: the store can read nothing more from it until it does. The node runs apart from th\
              \e store.\",\"data\":{\"rpc\":false,\"zmq\":true,\"synced\":true,\"following\":true,\"stop\":null,\"r\
              \eorganising\":false}},{\"type\":\"blocks\",\"ok\":false,\"degraded\":false,\"text\
              \\":\"The database is 4 blocks behind the best header, at height 688,798, more than the 2 allowed: th\
              \e store is syncing, or cannot import blocks fast enough. The best header is 54 minutes old, within t\
              \he 2 hours allowed.\",\"data\":{\"headers\":688798,\"blocks\":688794,\"lag\":4,\"max-lag\":2,\"age\"\
              \:3279,\"max-age\":7200}},{\"type\":\"database\",\"ok\":true,\"degraded\":false,\"text\":\"RocksDB wr\
              \ites at full speed. Its files hold 412.0 GB, 405.3 GB of them live data. 1 compaction running.\",\"d\
              \ata\":{\"writes\":\"flowing\",\"pending-compaction-bytes\":0,\"delayed-write-rate\":0,\"running-comp\
              \actions\":1,\"running-flushes\":0,\"immutable-memtables\":0,\"size-bytes\":412000000000,\"live-data-\
              \bytes\":405300000000,\"background-errors\":0}},{\"type\":\"mempool\",\"ok\":true,\"degraded\":false,\
              \\"text\":\"The shared mempool holds what the node's holds.\",\"data\":{\"synced\":true,\"primed\":tr\
              \ue,\"restoring\":false,\"dirty\":false,\"known\":0,\
              \\"held\":0,\"pending\":0,\"max-pending\":100,\"age\":0,\"max-age\":30\
              \0}},{\"type\":\"fleet\",\"ok\":true,\"degraded\":false,\"text\":\"The store is not the keeper of its\
              \ fleet.\",\"data\":{\"rebuilding\":false,\"keeper\":false,\"conflict\":false,\"behind\":false}},{\"t\
              \ype\":\"prices\",\"ok\":true,\"degraded\":true,\"text\":\"The prices are stale or missing: the price\
              \ service failed its last request. The ticker of prices failed its last request; it last answered 10 \
              \minutes ago. The history of prices has not been asked since the store started.\",\"data\":{\"ticker\
              \\":{\"asked\":true,\"success-age\":600,\"up\":false},\"history\":{\"asked\":false}}}]}"
          )
        ]
    }

-- | @GET \/address\/{address}\/transactions@: Transactions for Address
getAddressTxsDoc :: OpDoc
getAddressTxsDoc =
  OpDoc
    { summary = "Transactions for Address",
      description =
        Just . prose $
          [ "The transactions that pay to or spend from an address, newest first, as",
            "transaction ids with their place in the chain.",
            "",
            "This is the light way to follow an address: fetch the transactions you do not",
            "have yet with `/transactions`. Use `/transactions/full` to get them in one",
            "call when you need them all. See *Paging* at the top for `limit`, `offset`",
            "and `height`.",
            "",
            "An address with no transactions gives an empty list. An address that does",
            "not parse for this network gives 404."
          ],
      tags = ["Address"],
      operationId = "getAddressTxs",
      success = Just "Transaction list starting with most recent.",
      notFound = Just "Invalid address.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"txid\":\"00f304a6089a708168cd10d5ad8abd2977c36791156a55b040117cb5a3db7fad\",\"block\":{\"h\
              \eight\":688793,\"position\":3}},{\"txid\":\"b810589c80335083ed715c03abf62f23968846d2f54343bac3\
              \05f890f292ec8e\",\"block\":{\"height\":688707,\"position\":786}}]"
          )
        ]
    }

-- | @GET \/address\/{address}\/transactions\/full@: Detailed Address Transactions
getAddressTxsFullDoc :: OpDoc
getAddressTxsFullDoc =
  OpDoc
    { summary = "Detailed Address Transactions",
      description =
        Just . prose $
          [ "Like `/address/{address}/transactions`, with the full transactions instead",
            "of their ids.",
            "",
            "Full transactions are much larger, so the most that one call returns is",
            "lower: 5,000.",
            "",
            "It is sent while it is read (see \"Answers in pieces\" above)."
          ],
      tags = ["Address"],
      operationId = "getAddressTxsFull",
      success = Just "Detailed transactions starting with most recent.",
      notFound = Just "Invalid address.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"txid\":\"00f304a6089a708168cd10d5ad8abd2977c36791156a55b040117cb5a3db7fad\",\"size\":225,\
              \\"version\":2,\"locktime\":688792,\"fee\":4500,\"inputs\":[{\"coinbase\":false,\"txid\":\"b810\
              \589c80335083ed715c03abf62f23968846d2f54343bac305f890f292ec8e\",\"output\":1,\"sigscript\":\"47\
              \304402206a11f253c8035be2d9f5958a9ca838b3fd5a1a120441885e10e6cad0fef3911f02202056263939a88fe06e\
              \7fc94368ff44c46f71e7daa603936d755b35b8b2a21c154121027eb504988cbc043dd4c9fac51685d68718a24d7f9f\
              \1d4c07b9f8c3d04327794c\",\"sequence\":4294967294,\"pkscript\":\"76a91437d070b3c6716a6174080722\
              \579fbdddad39bfb388ac\",\"value\":2275183814,\"address\":\"bitcoincash:qqmaqu9nceck5ct5pqrjy4ul\
              \hhw66wdlkv2s7f2l9u\",\"witness\":[]}],\"outputs\":[{\"address\":\"bitcoincash:qqla8n6hwp9f86tc\
              \92t6f76680mlkxnqgu5flcqwfe\",\"pkscript\":\"76a9143fd3cf57704a93e9782a97a4fb5a3bf7fb1a604788ac\
              \\",\"value\":15197686,\"spent\":false,\"spender\":null},{\"address\":\"bitcoincash:qql2wpu4fa3\
              \6yf07gcc8q80sjfxfaq66xssezyukg2\",\"pkscript\":\"76a9143ea707954f63a225fe4630701df0924c9e835a3\
              \488ac\",\"value\":2259981628,\"spent\":true,\"spender\":{\"txid\":\"9e5fd342efb429df773d8208e3\
              \fde7af9b7440869e5963d761da0b317c4908ef\",\"input\":0}}],\"block\":{\"height\":688793,\"positio\
              \n\":3},\"deleted\":false,\"time\":1621583361,\"rbf\":false,\"weight\":900},{\"txid\":\"b810589\
              \c80335083ed715c03abf62f23968846d2f54343bac305f890f292ec8e\",\"size\":225,\"version\":2,\"lockt\
              \ime\":688706,\"fee\":4500,\"inputs\":[{\"coinbase\":false,\"txid\":\"741f605735c995ab6d79814da\
              \49002f7b4eea973656e70410cbf7969ebf467fd\",\"output\":0,\"sigscript\":\"4730440220298e397d155bc\
              \d0c3371a17f11d6dc06392c72c6d4646ac27fad72e86e7f18f50220471c7338a0f4573955e52a95c4c2717f5ae5d36\
              \9ad153ae62749d0dcd9250482412103c60a0fd16eaf3c72dee4bf12a566ee3a6ae181a29b66a1f2407442f7a6d39ad\
              \2\",\"sequence\":4294967294,\"pkscript\":\"76a9145124c4e68eed7ffc6110c2326d7d3739f55a09eb88ac\
              \\",\"value\":2775188314,\"address\":\"bitcoincash:qpgjf38x3mkhllrpzrprymtaxuul2ksfavle5hmhl4\"\
              \,\"witness\":[]}],\"outputs\":[{\"address\":\"bitcoincash:qqx0ende3cx70rdsmml6ap5pcc9nqmns5qlc\
              \8yvhga\",\"pkscript\":\"76a9140cfccdb98e0de78db0deffae8681c60b306e70a088ac\",\"value\":5000000\
              \00,\"spent\":false,\"spender\":null},{\"address\":\"bitcoincash:qqmaqu9nceck5ct5pqrjy4ulhhw66w\
              \dlkv2s7f2l9u\",\"pkscript\":\"76a91437d070b3c6716a6174080722579fbdddad39bfb388ac\",\"value\":2\
              \275183814,\"spent\":true,\"spender\":{\"txid\":\"00f304a6089a708168cd10d5ad8abd2977c36791156a5\
              \5b040117cb5a3db7fad\",\"input\":0}}],\"block\":{\"height\":688707,\"position\":786},\"deleted\
              \\":false,\"time\":1621533785,\"rbf\":false,\"weight\":900}]"
          )
        ]
    }

-- | @GET \/address\/transactions@: Multiple Address Transactions
getMultipleAddressTxsDoc :: OpDoc
getMultipleAddressTxsDoc =
  OpDoc
    { summary = "Multiple Address Transactions",
      description =
        Just . prose $
          [ "The transactions of several addresses, merged into one list, newest first.",
            "A transaction that touches several of the addresses appears once.",
            "",
            "This is how to follow a wallet that is a list of addresses rather than an",
            "xpub: one call, and one consistent page, instead of one call per address."
          ],
      tags = ["Address"],
      operationId = "getMultipleAddressTxs",
      success = Just "List of transactions starting with most recent.",
      notFound = Just "Invalid address.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"txid\":\"9e5fd342efb429df773d8208e3fde7af9b7440869e5963d761da0b317c4908ef\",\"block\":{\"h\
              \eight\":688793,\"position\":458}},{\"txid\":\"00f304a6089a708168cd10d5ad8abd2977c36791156a55b0\
              \40117cb5a3db7fad\",\"block\":{\"height\":688793,\"position\":3}},{\"txid\":\"00f304a6089a70816\
              \8cd10d5ad8abd2977c36791156a55b040117cb5a3db7fad\",\"block\":{\"height\":688793,\"position\":3}\
              \},{\"txid\":\"b810589c80335083ed715c03abf62f23968846d2f54343bac305f890f292ec8e\",\"block\":{\"\
              \height\":688707,\"position\":786}}]"
          )
        ]
    }

-- | @GET \/address\/transactions\/full@: Multiple Address Detailed Transactions
getMultipleAddressTxsFullDoc :: OpDoc
getMultipleAddressTxsFullDoc =
  OpDoc
    { summary = "Multiple Address Detailed Transactions",
      description =
        Just . prose $
          [ "Like `/address/transactions`, with the full transactions instead of their",
            "ids, and the lower maximum of full transactions."
          ],
      tags = ["Address"],
      operationId = "getMultipleAddressTxsFull",
      success = Just "Detailed transactions starting with most recent.",
      notFound = Just "Invalid address.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"txid\":\"9e5fd342efb429df773d8208e3fde7af9b7440869e5963d761da0b317c4908ef\",\"size\":225,\
              \\"version\":2,\"locktime\":688792,\"fee\":4500,\"inputs\":[{\"coinbase\":false,\"txid\":\"00f3\
              \04a6089a708168cd10d5ad8abd2977c36791156a55b040117cb5a3db7fad\",\"output\":1,\"sigscript\":\"47\
              \30440220362587be41ff4ca25ef097b6c4229b031c26420f53143560fc8bf24f65418dac022034b0c97cef1ff51460\
              \346daca727f926ee675e1acaf63cb092a8a39cb3b5d8f94121029832be5ec435a55cd8c09474348cf7ffdcf266ae4f\
              \c88f390bde21d9a9c60d09\",\"sequence\":4294967294,\"pkscript\":\"76a9143ea707954f63a225fe463070\
              \1df0924c9e835a3488ac\",\"value\":2259981628,\"address\":\"bitcoincash:qql2wpu4fa36yf07gcc8q80s\
              \jfxfaq66xssezyukg2\",\"witness\":[]}],\"outputs\":[{\"address\":\"bitcoincash:qpfscnfvsaydyru7\
              \wajy42lqumvpf7drzgc7wz87sj\",\"pkscript\":\"76a914530c4d2c8748d20f9e77644aabe0e6d814f9a31288ac\
              \\",\"value\":1400000000,\"spent\":false,\"spender\":null},{\"address\":\"bitcoincash:qrw8u9tct\
              \jl4ndggrl6l9ssam4qdse3agynldjdn48\",\"pkscript\":\"76a914dc7e15785cbf59b5081ff5f2c21ddd40d8663\
              \d4188ac\",\"value\":859977128,\"spent\":true,\"spender\":{\"txid\":\"03b59d0fe4bb260587656f57a\
              \2f42a34e97f6502ffb7ee93b8e58f6f8933c99a\",\"input\":0}}],\"block\":{\"height\":688793,\"positi\
              \on\":458},\"deleted\":false,\"time\":1621583381,\"rbf\":false,\"weight\":900},{\"txid\":\"00f3\
              \04a6089a708168cd10d5ad8abd2977c36791156a55b040117cb5a3db7fad\",\"size\":225,\"version\":2,\"lo\
              \cktime\":688792,\"fee\":4500,\"inputs\":[{\"coinbase\":false,\"txid\":\"b810589c80335083ed715c\
              \03abf62f23968846d2f54343bac305f890f292ec8e\",\"output\":1,\"sigscript\":\"47304402206a11f253c8\
              \035be2d9f5958a9ca838b3fd5a1a120441885e10e6cad0fef3911f02202056263939a88fe06e7fc94368ff44c46f71\
              \e7daa603936d755b35b8b2a21c154121027eb504988cbc043dd4c9fac51685d68718a24d7f9f1d4c07b9f8c3d04327\
              \794c\",\"sequence\":4294967294,\"pkscript\":\"76a91437d070b3c6716a6174080722579fbdddad39bfb388\
              \ac\",\"value\":2275183814,\"address\":\"bitcoincash:qqmaqu9nceck5ct5pqrjy4ulhhw66wdlkv2s7f2l9u\
              \\",\"witness\":[]}],\"outputs\":[{\"address\":\"bitcoincash:qqla8n6hwp9f86tc92t6f76680mlkxnqgu\
              \5flcqwfe\",\"pkscript\":\"76a9143fd3cf57704a93e9782a97a4fb5a3bf7fb1a604788ac\",\"value\":15197\
              \686,\"spent\":false,\"spender\":null},{\"address\":\"bitcoincash:qql2wpu4fa36yf07gcc8q80sjfxfa\
              \q66xssezyukg2\",\"pkscript\":\"76a9143ea707954f63a225fe4630701df0924c9e835a3488ac\",\"value\":\
              \2259981628,\"spent\":true,\"spender\":{\"txid\":\"9e5fd342efb429df773d8208e3fde7af9b7440869e59\
              \63d761da0b317c4908ef\",\"input\":0}}],\"block\":{\"height\":688793,\"position\":3},\"deleted\"\
              \:false,\"time\":1621583361,\"rbf\":false,\"weight\":900},{\"txid\":\"00f304a6089a708168cd10d5a\
              \d8abd2977c36791156a55b040117cb5a3db7fad\",\"size\":225,\"version\":2,\"locktime\":688792,\"fee\
              \\":4500,\"inputs\":[{\"coinbase\":false,\"txid\":\"b810589c80335083ed715c03abf62f23968846d2f54\
              \343bac305f890f292ec8e\",\"output\":1,\"sigscript\":\"47304402206a11f253c8035be2d9f5958a9ca838b\
              \3fd5a1a120441885e10e6cad0fef3911f02202056263939a88fe06e7fc94368ff44c46f71e7daa603936d755b35b8b\
              \2a21c154121027eb504988cbc043dd4c9fac51685d68718a24d7f9f1d4c07b9f8c3d04327794c\",\"sequence\":4\
              \294967294,\"pkscript\":\"76a91437d070b3c6716a6174080722579fbdddad39bfb388ac\",\"value\":227518\
              \3814,\"address\":\"bitcoincash:qqmaqu9nceck5ct5pqrjy4ulhhw66wdlkv2s7f2l9u\",\"witness\":[]}],\
              \\"outputs\":[{\"address\":\"bitcoincash:qqla8n6hwp9f86tc92t6f76680mlkxnqgu5flcqwfe\",\"pkscrip\
              \t\":\"76a9143fd3cf57704a93e9782a97a4fb5a3bf7fb1a604788ac\",\"value\":15197686,\"spent\":false,\
              \\"spender\":null},{\"address\":\"bitcoincash:qql2wpu4fa36yf07gcc8q80sjfxfaq66xssezyukg2\",\"pk\
              \script\":\"76a9143ea707954f63a225fe4630701df0924c9e835a3488ac\",\"value\":2259981628,\"spent\"\
              \:true,\"spender\":{\"txid\":\"9e5fd342efb429df773d8208e3fde7af9b7440869e5963d761da0b317c4908ef\
              \\",\"input\":0}}],\"block\":{\"height\":688793,\"position\":3},\"deleted\":false,\"time\":1621\
              \583361,\"rbf\":false,\"weight\":900},{\"txid\":\"b810589c80335083ed715c03abf62f23968846d2f5434\
              \3bac305f890f292ec8e\",\"size\":225,\"version\":2,\"locktime\":688706,\"fee\":4500,\"inputs\":[\
              \{\"coinbase\":false,\"txid\":\"741f605735c995ab6d79814da49002f7b4eea973656e70410cbf7969ebf467f\
              \d\",\"output\":0,\"sigscript\":\"4730440220298e397d155bcd0c3371a17f11d6dc06392c72c6d4646ac27fa\
              \d72e86e7f18f50220471c7338a0f4573955e52a95c4c2717f5ae5d369ad153ae62749d0dcd9250482412103c60a0fd\
              \16eaf3c72dee4bf12a566ee3a6ae181a29b66a1f2407442f7a6d39ad2\",\"sequence\":4294967294,\"pkscript\
              \\":\"76a9145124c4e68eed7ffc6110c2326d7d3739f55a09eb88ac\",\"value\":2775188314,\"address\":\"b\
              \itcoincash:qpgjf38x3mkhllrpzrprymtaxuul2ksfavle5hmhl4\",\"witness\":[]}],\"outputs\":[{\"addre\
              \ss\":\"bitcoincash:qqx0ende3cx70rdsmml6ap5pcc9nqmns5qlc8yvhga\",\"pkscript\":\"76a9140cfccdb98\
              \e0de78db0deffae8681c60b306e70a088ac\",\"value\":500000000,\"spent\":false,\"spender\":null},{\
              \\"address\":\"bitcoincash:qqmaqu9nceck5ct5pqrjy4ulhhw66wdlkv2s7f2l9u\",\"pkscript\":\"76a91437\
              \d070b3c6716a6174080722579fbdddad39bfb388ac\",\"value\":2275183814,\"spent\":true,\"spender\":{\
              \\"txid\":\"00f304a6089a708168cd10d5ad8abd2977c36791156a55b040117cb5a3db7fad\",\"input\":0}}],\
              \\"block\":{\"height\":688707,\"position\":786},\"deleted\":false,\"time\":1621533785,\"rbf\":f\
              \alse,\"weight\":900}]"
          )
        ]
    }

-- | @GET \/address\/{address}\/balance@: Address Balance
getBalanceDoc :: OpDoc
getBalanceDoc =
  OpDoc
    { summary = "Address Balance",
      description =
        Just . prose $
          [ "The balance of an address: confirmed and unconfirmed amounts, the number of",
            "unspent outputs and of transactions, and the total ever received.",
            "",
            "An address that has never been used has a balance of zero rather than giving",
            "404: every valid address exists, it just has not received anything yet."
          ],
      tags = ["Address"],
      operationId = "getBalance",
      success = Just "Address balance and other stats.",
      notFound = Just "Invalid address.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"address\":\"bitcoincash:qqmaqu9nceck5ct5pqrjy4ulhhw66wdlkv2s7f2l9u\",\"confirmed\":0,\"unco\
              \nfirmed\":0,\"utxo\":0,\"txs\":2,\"received\":2275183814}"
          )
        ]
    }

-- | @GET \/address\/balances@: Multiple Address Balances
getMultipleAddressBalancesDoc :: OpDoc
getMultipleAddressBalancesDoc =
  OpDoc
    { summary = "Multiple Address Balances",
      description =
        Just . prose $
          [ "The balances of several addresses, in one call. Every address in the request",
            "has a balance in the response, unused ones with zeros."
          ],
      tags = ["Address"],
      operationId = "getMultipleAddressBalances",
      success = Just "Address balances and other stats.",
      notFound = Just "Invalid Address.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"address\":\"bitcoincash:qqmaqu9nceck5ct5pqrjy4ulhhw66wdlkv2s7f2l9u\",\"confirmed\":0,\"unc\
              \onfirmed\":0,\"utxo\":0,\"txs\":2,\"received\":2275183814},{\"address\":\"bitcoincash:qql2wpu4\
              \fa36yf07gcc8q80sjfxfaq66xssezyukg2\",\"confirmed\":0,\"unconfirmed\":0,\"utxo\":0,\"txs\":2,\"\
              \received\":2259981628}]"
          )
        ]
    }

-- | @GET \/address\/{address}\/unspent@: Address Unspent Outputs
getAddressUnspentDoc :: OpDoc
getAddressUnspentDoc =
  OpDoc
    { summary = "Address Unspent Outputs",
      description =
        Just . prose $
          [ "The outputs paid to an address that are not spent yet, newest first: the",
            "coins a wallet can spend.",
            "",
            "Outputs spent by an unconfirmed transaction are left out, because spending",
            "them again would conflict with it. Unconfirmed outputs are included, with",
            "`\"block\": {\"mempool\": …}`; whether to spend them is the wallet's choice."
          ],
      tags = ["Address"],
      operationId = "getAddressUnspent",
      success = Just "List of unspent outputs starting with most recent.",
      notFound = Just "Invalid address.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"address\":\"bitcoincash:qqla8n6hwp9f86tc92t6f76680mlkxnqgu5flcqwfe\",\"block\":{\"height\"\
              \:688793,\"position\":3},\"txid\":\"00f304a6089a708168cd10d5ad8abd2977c36791156a55b040117cb5a3d\
              \b7fad\",\"index\":0,\"pkscript\":\"76a9143fd3cf57704a93e9782a97a4fb5a3bf7fb1a604788ac\",\"valu\
              \e\":15197686},{\"address\":\"bitcoincash:qqla8n6hwp9f86tc92t6f76680mlkxnqgu5flcqwfe\",\"block\
              \\":{\"height\":688664,\"position\":51},\"txid\":\"1c9337a7bad182b5cf303b6c3ad7aeac8cbc162dee11\
              \ace30671d12d83f80501\",\"index\":1,\"pkscript\":\"76a9143fd3cf57704a93e9782a97a4fb5a3bf7fb1a60\
              \4788ac\",\"value\":28288039},{\"address\":\"bitcoincash:qqla8n6hwp9f86tc92t6f76680mlkxnqgu5flc\
              \qwfe\",\"block\":{\"height\":688601,\"position\":3820},\"txid\":\"c41e77bb8ab9f78a0ca26c43ba8a\
              \9e687510ccc303a9637e86bfb8affcd1dcf6\",\"index\":0,\"pkscript\":\"76a9143fd3cf57704a93e9782a97\
              \a4fb5a3bf7fb1a604788ac\",\"value\":42056933},{\"address\":\"bitcoincash:qqla8n6hwp9f86tc92t6f7\
              \6680mlkxnqgu5flcqwfe\",\"block\":{\"height\":686234,\"position\":3648},\"txid\":\"d4cad6861428\
              \215ed6f86406eb445305b107ab041f02e7ef5879381e9cc11ec0\",\"index\":0,\"pkscript\":\"76a9143fd3cf\
              \57704a93e9782a97a4fb5a3bf7fb1a604788ac\",\"value\":24597765}]"
          )
        ]
    }

-- | @GET \/address\/unspent@: Multiple Address Unspent Outputs
getMultipleAddressUnspentDoc :: OpDoc
getMultipleAddressUnspentDoc =
  OpDoc
    { summary = "Multiple Address Unspent Outputs",
      description =
        Just . prose $
          [ "The unspent outputs of several addresses, merged into one list, newest",
            "first."
          ],
      tags = ["Address"],
      operationId = "getMultipleAddressUnspent",
      success = Just "List of unspent outputs starting with most recent.",
      notFound = Just "Invalid address.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"address\":\"bitcoincash:qqla8n6hwp9f86tc92t6f76680mlkxnqgu5flcqwfe\",\"block\":{\"height\"\
              \:688793,\"position\":3},\"txid\":\"00f304a6089a708168cd10d5ad8abd2977c36791156a55b040117cb5a3d\
              \b7fad\",\"index\":0,\"pkscript\":\"76a9143fd3cf57704a93e9782a97a4fb5a3bf7fb1a604788ac\",\"valu\
              \e\":15197686},{\"address\":\"bitcoincash:qqla8n6hwp9f86tc92t6f76680mlkxnqgu5flcqwfe\",\"block\
              \\":{\"height\":688664,\"position\":51},\"txid\":\"1c9337a7bad182b5cf303b6c3ad7aeac8cbc162dee11\
              \ace30671d12d83f80501\",\"index\":1,\"pkscript\":\"76a9143fd3cf57704a93e9782a97a4fb5a3bf7fb1a60\
              \4788ac\",\"value\":28288039},{\"address\":\"bitcoincash:qqla8n6hwp9f86tc92t6f76680mlkxnqgu5flc\
              \qwfe\",\"block\":{\"height\":688601,\"position\":3820},\"txid\":\"c41e77bb8ab9f78a0ca26c43ba8a\
              \9e687510ccc303a9637e86bfb8affcd1dcf6\",\"index\":0,\"pkscript\":\"76a9143fd3cf57704a93e9782a97\
              \a4fb5a3bf7fb1a604788ac\",\"value\":42056933},{\"address\":\"bitcoincash:qqla8n6hwp9f86tc92t6f7\
              \6680mlkxnqgu5flcqwfe\",\"block\":{\"height\":686234,\"position\":3648},\"txid\":\"d4cad6861428\
              \215ed6f86406eb445305b107ab041f02e7ef5879381e9cc11ec0\",\"index\":0,\"pkscript\":\"76a9143fd3cf\
              \57704a93e9782a97a4fb5a3bf7fb1a604788ac\",\"value\":24597765},{\"address\":\"bitcoincash:qp5p2r\
              \hvl6dtl0jkvrzf2w7u3fxpylu3ks7wh3vtlp\",\"block\":{\"height\":685236,\"position\":15161},\"txid\
              \\":\"f80be09fecde882e3b59e39f05f93b51ed92dfe099ee24384b6f30d1d324a995\",\"index\":0,\"pkscript\
              \\":\"76a91468150eecfe9abfbe5660c4953bdc8a4c127f91b488ac\",\"value\":52128096}]"
          )
        ]
    }

-- | @GET \/block\/best@: Block Chain Head
getBlockHeadDoc :: OpDoc
getBlockHeadDoc =
  OpDoc
    { summary = "Block Chain Head",
      description =
        Just . prose $
          [ "The newest block of the chain with the most work that this server has",
            "imported.",
            "",
            "It can be a block or two behind the network while the server imports a new",
            "one; `/health` says how far behind it is."
          ],
      tags = ["Block"],
      operationId = "getBlockHead",
      success = Just "Best block data.",
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"hash\":\"000000000000000001b64b6325acf226dd0b9c012c1d126917bf444f35408961\",\"height\":6887\
              \97,\"mainchain\":true,\"previous\":\"0000000000000000005ed0fb2297eee123e8970060ed52ce021ce415b\
              \3d21e0b\",\"time\":1621589645,\"version\":805298176,\"bits\":402828819,\"nonce\":1843321275,\"\
              \size\":14345,\"tx\":[\"a12f364c11eeb9f5b48295ed52de6d62246d14db884fde68510489ef8afe36dd\",\"04\
              \26d4a7d9635f805d657823395ba7f88c28391015c8ff7166f136d4cb1e7003\",\"078169b239fb052fd11947ca2e0\
              \6d72bcaf2dcd8e2ca2de3641a99972da555aa\",\"09e1a01f75cc41d3a6ddd33cfc6c7c43cff546b6017c42098dc4\
              \2c0380894d31\",\"1706b23e11d5e65a6b5a7e5b2883be7601037865c46db872b56cce959f25584b\",\"2638456e\
              \1b6874b978dbfa545b56e698344d5d776c7fcf9fd283f6ba7eeb0f2d\",\"2d11fe4dc71ffb9b3245927fb8a3821a4\
              \40d555a2a7cdcba1b561be7d4d5851a\",\"2f4458e9b637b3be97db4c896ef6e396d4a4502e4c00493b8b12e4e672\
              \ff991d\",\"30adc4c7e8fc46b2756d7edd4c3ca13ba08d24ba1cff99e4cb59864b442d1b56\",\"30ffe61ae7d106\
              \b00a8a3a8b5195ddd5291deb0120fdc620fa42689b481923fa\",\"3166134ffddf6fe6cb816aceb59894274ffeea3\
              \20406876d8e77b1afa4c98056\",\"3ba5dbc9ab73ef827898c624c7137f41f960efd6e06fb149f67a899731db831d\
              \\",\"3f7a69e8104aa103e0988a0201ac2d40347ed84ab4c3ed239ddbe079d269dae8\",\"3fb631d18bd4b86aa2d5\
              \156f01a69a89a958b9999cbad2abafe55b65d917c812\",\"4cadeaaf483ea263b8a5a26cfcf227795ec0e468400d1\
              \6067163b0a20d4b0834\",\"51ebe726bdb690d70ad331e4fb08dddcdd7eaa1a45d8fcc0ac8cee56f54f0d72\",\"6\
              \13229215ee961c1ec452685d2031f435ca65e1d96744615e590b87ebeb2828a\",\"6243831873230e731091c49d86\
              \d65de17cd5a9218d71a1e83213908d532c0014\",\"6ce70f7d51b0bb80c3ca6c84bb1131807c3316c760e080fdbd2\
              \96cc4f319d097\",\"734fc62db583495c14b14ffccc12f89b2cea3e8d179e07c78ad6cd5746b018b7\",\"777981b\
              \9cf7e9222d33129e511c4c247883052622f44e2c61b0393018ba111af\",\"7985ef5d0ab5e7ff7791dd3d82db1673\
              \f66f1b9c0d95d27628025253497ca22e\",\"7c071a25ffa5e6333e65dcc86460c25a5ef41d7502603beabdc0541ae\
              \f18d782\",\"7d237bf9a123281edebebd7029d77b4c7726df54f330ae1228359897b976ef11\",\"884f75299f7dc\
              \57cb9844f88b0752b8522c128a0d4915084a0a844cec538a38f\",\"9cb79e1b11c6bdea8ccab3f61411679bd5b19c\
              \17651fb71e0d9dbef04fa27d09\",\"b7596e008884c68a0322c56ccd94c429613e6be8c958e5c0c93ced6915d32c8\
              \6\",\"be9e621846769a6a92c68882e0b5eb6352a3be3469e4d9beb3926b64039e1037\",\"c186585d8e4cae9f04a\
              \6c2cb463c79f5f78331434c5bed3c5616672a06919b91\",\"c6fc1a6d92877b9878ab08169c22ce39028c3e368d53\
              \544811f74f42cdc9e138\",\"c8421314ebfe5a312066c2e0feb00eacf49fd28ca174c89461eabdbea5a7fdd5\",\"\
              \d43a179f02356f62b8d42736c4d70da7584f3c1bbc29d8b2fbe147b9f89ebc04\",\"d6312a20c5df4368e97543855\
              \6aac9db816d261d03c57c3b831f13fa40d1a303\",\"d7dc9b223ea0c2e21877611afe65df412164d5a08d2446763d\
              \da5bca72719c31\",\"df562b911ee84726e9be7c2496aa60466f34a6d748c47f368a05cbd29f45aaca\",\"e3b023\
              \c0cf9554dfb2ece828dfd94cce4438bfd28c57dfc62af843f9c09cbb4c\",\"e9ef985c16a176c1ea3890edcf8fab1\
              \87703356008016b3aa252844100dafa51\",\"ed306dfe986b37aa64006e7deeb5c2342b563b4ca130de53b1e6cb6c\
              \8c57758a\",\"edf9f11512782dab3e6e4efc47f0491f30ffb87d005f78dd623bae027fb92579\",\"f36b81e3aa33\
              \40d03a50f7cf71a4c4cda91cf972198a508ecb32c9c41feb7773\",\"ff85614565dcc8710dc4f6a96b64ea593e30e\
              \0b437980d3702e4adf99aab3f87\"],\"merkle\":\"f379f45cb00f781a94e5ea4be0c194c4d9715c374d02ec1494\
              \800869bfd542b8\",\"subsidy\":625000000,\"fees\":87081,\"outputs\":115319020328,\"work\":440514\
              \608165117083892886234}"
          )
        ]
    }

-- | @GET \/block\/best\/raw@: Raw Block Chain Head
getRawBlockHeadDoc :: OpDoc
getRawBlockHeadDoc =
  OpDoc
    { summary = "Raw Block Chain Head",
      description =
        Just . prose $
          [ "The newest block, in Bitcoin's wire format, with all its",
            "transactions."
          ],
      tags = ["Block"],
      operationId = "getRawBlockHead",
      success = Just "Bitcoin protocol block. Hex string when using JSON.",
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"result\":\"010000006f187fddd5e28aa1b4065daa5d9eae0c487094fb20cf97ca02b81c84000000005b7b25b517\
              \97f83192f9fd2c3871bfb27570a7d6b56d3a50760613d1a2fc1aeeab346849ffff001d36d95071010100000001000000\
              \0000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0120ffffffff0100f2\
              \052a0100000043410408ab2f56361f83064e4ce51acc291fb57c2cbcdb1d6562f6278c43a1406b548fd6cefc11bcc29e\
              \b620d5861cb9ed69dc39f2422f54b06a8af4f78c8276cfdc6bac00000000\"}"
          )
        ]
    }

-- | @GET \/block\/latest@: Most Recent Blocks
getLatestBlocksDoc :: OpDoc
getLatestBlocksDoc =
  OpDoc
    { summary = "Most Recent Blocks",
      description =
        Just . prose $
          [ "The newest block and the ones before it, up to 100 blocks, newest first. For",
            "explorers that show recent blocks; use `notx=true` when you do not need the",
            "transaction ids, as blocks can have thousands of them."
          ],
      tags = ["Block"],
      operationId = "getLatestBlocks",
      success = Just "List of most recent blocks.",
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"hash\":\"000000000000000001b64b6325acf226dd0b9c012c1d126917bf444f35408961\",\"height\":688\
              \797,\"mainchain\":true,\"previous\":\"0000000000000000005ed0fb2297eee123e8970060ed52ce021ce415\
              \b3d21e0b\",\"time\":1621589645,\"version\":805298176,\"bits\":402828819,\"nonce\":1843321275,\
              \\"size\":14345,\"tx\":[\"a12f364c11eeb9f5b48295ed52de6d62246d14db884fde68510489ef8afe36dd\"],\
              \\"merkle\":\"f379f45cb00f781a94e5ea4be0c194c4d9715c374d02ec1494800869bfd542b8\",\"subsidy\":62\
              \5000000,\"fees\":87081,\"outputs\":115319020328,\"work\":440514608165117083892886234},{\"hash\
              \\":\"0000000000000000005ed0fb2297eee123e8970060ed52ce021ce415b3d21e0b\",\"height\":688796,\"ma\
              \inchain\":true,\"previous\":\"000000000000000000f3e8c40d8fcb08fe68309d05c654d4a9626e71771c87bc\
              \\",\"time\":1621589661,\"version\":536870912,\"bits\":402828953,\"nonce\":4121941127,\"size\":\
              \466349,\"tx\":[\"1be65880d02647bc4b8b5525b6dd33848ac4f36cc2c682a35676d0c5e10858c2\"],\"merkle\
              \\":\"a42b2321e225dd3812f1f1e502ea320eff30d9061f4089613250d5e6d9f3f1ca\",\"subsidy\":625000000,\
              \\"fees\":2623401,\"outputs\":5682996095523,\"work\":440512846073222977677902178},{\"hash\":\"0\
              \00000000000000000f3e8c40d8fcb08fe68309d05c654d4a9626e71771c87bc\",\"height\":688795,\"mainchai\
              \n\":true,\"previous\":\"000000000000000000e2bd91f8f073c8a755335a1e16bd99d21d9a52497f80ca\",\"t\
              \ime\":1621589252,\"version\":541065216,\"bits\":402826569,\"nonce\":4143833738,\"size\":378964\
              \2,\"tx\":[\"09aecab0edb71bbd37d2482948ddc6bc3475b6723ed485620ef926571ab6af04\"],\"merkle\":\"d\
              \f42f51b831eda9ddcf84de248fa7fed56cec66a9f15545c9a0802f5e2ab1dd4\",\"subsidy\":625000000,\"fees\
              \\":9075725,\"outputs\":58906363954005,\"work\":440511085324684718115244800}]"
          )
        ]
    }

-- | @GET \/block\/{block}@: Block Information
getBlockDoc :: OpDoc
getBlockDoc =
  OpDoc
    { summary = "Block Information",
      description =
        Just . prose $
          [ "A block by its hash, with the ids of its transactions.",
            "",
            "Blocks that are no longer in the main chain after a reorganisation keep",
            "answering, with `\"mainchain\": false`, so a link to a block never breaks."
          ],
      tags = ["Block"],
      operationId = "getBlock",
      success = Just "Block data.",
      notFound = Just "Block not found.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"hash\":\"000000000003ba27aa200b1cecaad478d2b00432346c3f1f3986da1afd33e506\",\"height\":1000\
              \00,\"mainchain\":true,\"previous\":\"000000000002d01c1fccc21636b607dfd930d31d01c3a62104612a171\
              \9011250\",\"time\":1293623863,\"version\":1,\"bits\":453281356,\"nonce\":274148111,\"size\":95\
              \7,\"tx\":[\"8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87\",\"fff2525b89314\
              \02dd09222c50775608f75787bd2b87e56995a7bdd30f79702c4\",\"6359f0868171b1d194cbee1af2f16ea598ae8f\
              \ad666d9b012c8ed2b79a236ec4\",\"e9a66845e05d5abc0ad04ec80f774a7e585c6e8db975962d069a522137b80c1\
              \d\"],\"merkle\":\"f3e94742aca4b5ef85488dc37c06c3282295ffec960994b2c0d5ac2a25a95766\",\"subsidy\
              \\":5000000000,\"fees\":0,\"outputs\":5301000000,\"work\":451709610344319134}"
          )
        ]
    }

-- | @GET \/block\/{block}\/raw@: Raw Block
getRawBlockDoc :: OpDoc
getRawBlockDoc =
  OpDoc
    { summary = "Raw Block",
      description =
        Just . prose $
          [ "A block by its hash, in Bitcoin's wire format, with all",
            "its transactions."
          ],
      tags = ["Block"],
      operationId = "getRawBlock",
      success = Just "Bitcoin protocol block. Hex string when using JSON.",
      notFound = Just "Block not found.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"result\":\"0100000050120119172a610421a6c3011dd330d9df07b63616c2cc1f1cd00200000000006657a9252a\
              \acd5c0b2940996ecff952228c3067cc38d4885efb5a4ac4247e9f337221b4d4c86041b0f2b5710040100000001000000\
              \0000000000000000000000000000000000000000000000000000000000ffffffff08044c86041b020602ffffffff0100\
              \f2052a010000004341041b0e8c2567c12536aa13357b79a073dc4444acb83c4ec7a0e2f99dd7457516c5817242da7969\
              \24ca4e99947d087fedf9ce467cb9f7c6287078f801df276fdf84ac000000000100000001032e38e9c0a84c6046d687d1\
              \0556dcacc41d275ec55fc00779ac88fdf357a187000000008c493046022100c352d3dd993a981beba4a63ad15c209275\
              \ca9470abfcd57da93b58e4eb5dce82022100840792bc1f456062819f15d33ee7055cf7b5ee1af1ebcc6028d9cdb1c3af\
              \7748014104f46db5e9d61a9dc27b8d64ad23e7383a4e6ca164593c2527c038c0857eb67ee8e825dca65046b82c933158\
              \6c82e0fd1f633f25f87c161bc6f8a630121df2b3d3ffffffff0200e32321000000001976a914c398efa9c392ba6013c5\
              \e04ee729755ef7f58b3288ac000fe208010000001976a914948c765a6914d43f2a7ac177da2c2f6b52de3d7c88ac0000\
              \00000100000001c33ebff2a709f13d9f9a7569ab16a32786af7d7e2de09265e41c61d078294ecf010000008a47304402\
              \20032d30df5ee6f57fa46cddb5eb8d0d9fe8de6b342d27942ae90a3231e0ba333e02203deee8060fdc70230a7f5b4ad7\
              \d7bc3e628cbe219a886b84269eaeb81e26b4fe014104ae31c31bf91278d99b8377a35bbce5b27d9fff15456839e91945\
              \3fc7b3f721f0ba403ff96c9deeb680e5fd341c0fc3a7b90da4631ee39560639db462e9cb850fffffffff0240420f0000\
              \0000001976a914b0dcbf97eabf4404e31d952477ce822dadbe7e1088acc060d211000000001976a9146b1281eec25ab4\
              \e1e0793ff4e08ab1abb3409cd988ac0000000001000000010b6072b386d4a773235237f64c1126ac3b240c84b917a390\
              \9ba1c43ded5f51f4000000008c493046022100bb1ad26df930a51cce110cf44f7a48c3c561fd977500b1ae5d6b6fd13d\
              \0b3f4a022100c5b42951acedff14abba2736fd574bdb465f3e6f8da12e2c5303954aca7f78f3014104a7135bfe824c97\
              \ecc01ec7d7e336185c81e2aa2c41ab175407c09484ce9694b44953fcb751206564a9c24dd094d42fdbfdd5aad3e063ce\
              \6af4cfaaea4ea14fbbffffffff0140420f00000000001976a91439aa3d569e06a1d7926dc4be1193c99bf2eb9ee088ac\
              \00000000\"}"
          )
        ]
    }

-- | @GET \/blocks@: Information for Multiple Blocks
getBlocksDoc :: OpDoc
getBlocksDoc =
  OpDoc
    { summary = "Information for Multiple Blocks",
      description =
        Just . prose $
          [ "Several blocks by hash, in one call. Hashes that are not known are left out",
            "of the response rather than failing the whole request, and repeated hashes",
            "are answered once."
          ],
      tags = ["Block"],
      operationId = "getBlocks",
      success = Just "List of block data objects.",
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"hash\":\"000000000845517b31c6820d83f25cff46429bf136a7515fe504116427e60f8e\",\"height\":499\
              \99,\"mainchain\":true,\"previous\":\"000000001a793b5b7732ee306b1e4196132e0193fac6457801f1e16e6\
              \ec89e6a\",\"time\":1270916354,\"version\":1,\"bits\":472518933,\"nonce\":64497466,\"size\":216\
              \,\"tx\":[\"2c95132eb2fd2e7d2f5bd282595d3d47950836031727850579dca836254b1bd4\"],\"merkle\":\"2c\
              \95132eb2fd2e7d2f5bd282595d3d47950836031727850579dca836254b1bd4\",\"subsidy\":5000000000,\"fees\
              \\":0,\"outputs\":0,\"work\":363097871874800},{\"hash\":\"000000001aeae195809d120b5d66a39c83eb4\
              \8792e068f8ea1fea19d84a4278a\",\"height\":50000,\"mainchain\":true,\"previous\":\"0000000008455\
              \17b31c6820d83f25cff46429bf136a7515fe504116427e60f8e\",\"time\":1270916538,\"version\":1,\"bits\
              \\":472518933,\"nonce\":58489010,\"size\":216,\"tx\":[\"27f1d66f8a1ee5280f4e92508dcb647e954d530\
              \04905d08a75574daee4988360\"],\"merkle\":\"27f1d66f8a1ee5280f4e92508dcb647e954d53004905d08a7557\
              \4daee4988360\",\"subsidy\":5000000000,\"fees\":0,\"outputs\":0,\"work\":363124009197915}]"
          )
        ]
    }

-- | @GET \/block\/height\/{height}@: Blocks at Height
getBlocksAtHeightDoc :: OpDoc
getBlocksAtHeightDoc =
  OpDoc
    { summary = "Blocks at Height",
      description =
        Just . prose $
          [ "The blocks at a height. It is a list because the server keeps the blocks of",
            "chains that were abandoned in a reorganisation; the one in the main chain",
            "has `\"mainchain\": true`."
          ],
      tags = ["Block"],
      operationId = "getBlocksAtHeight",
      success = Just "Block data objects including orphans.",
      notFound = Just "Block not found.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"hash\":\"000000008f1a7008320c16b8402b7f11e82951f44ca2663caf6860ab2eeef320\",\"height\":200\
              \,\"mainchain\":true,\"previous\":\"00000000b7691ccc084542565697eca256e56bb7f67e560b48789db27f0\
              \468eb\",\"time\":1231753120,\"version\":1,\"bits\":486604799,\"nonce\":1832536838,\"size\":215\
              \,\"tx\":[\"2b1f06c2401d3b49a33c3f5ad5864c0bc70044c4068f9174546f3cfc1887d5ba\"],\"merkle\":\"2b\
              \1f06c2401d3b49a33c3f5ad5864c0bc70044c4068f9174546f3cfc1887d5ba\",\"subsidy\":5000000000,\"fees\
              \\":0,\"outputs\":0,\"work\":863301599433}]"
          )
        ]
    }

-- | @GET \/block\/height\/{height}\/raw@: Raw Blocks at Height
getRawBlocksAtHeightDoc :: OpDoc
getRawBlocksAtHeightDoc =
  OpDoc
    { summary = "Raw Blocks at Height",
      description = Just "The blocks at a height, in Bitcoin's wire format.",
      tags = ["Block"],
      operationId = "getRawBlocksAtHeight",
      success = Just "Bitcoin protocol blocks. Hex strings when using JSON.",
      notFound = Just "Block not found.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[\"01000000eb68047fb29d78480b567ef6b76be556a2ec975656424508cc1c69b700000000bad58718fc3c6f5474918\
              \f06c44400c70b4c86d55a3f3ca3493b1d40c2061f2ba00f6b49ffff001d064b3a6d01010000000100000000000000000\
              \00000000000000000000000000000000000000000000000ffffffff0704ffff001d0138ffffffff0100f2052a0100000\
              \04341045e071dedd1ed03721c6e9bba28fc276795421a378637fb41090192bb9f208630dcbac5862a3baeb9df3ca6e4e\
              \256b7fd2404824c20198ca1b004ee2197866433ac00000000\"]"
          )
        ]
    }

-- | @GET \/block\/time\/{time}@: Block Mined at Time
getBlockAtTimeDoc :: OpDoc
getBlockAtTimeDoc =
  OpDoc
    { summary = "Block Mined at Time",
      description =
        Just . prose $
          [ "The last block of the main chain whose timestamp is at or before a time:",
            "the block that was the newest at that moment, as far as the timestamps of",
            "blocks tell.",
            "",
            "Timestamps of blocks are set by miners and are only roughly right; they can",
            "even go backwards from one block to the next. For a time that only goes",
            "forward, use `/block/mtp/{time}`."
          ],
      tags = ["Block"],
      operationId = "getBlockAtTime",
      success = Just "Last block mined at or before specified time.",
      notFound = Just "Block not found.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"hash\":\"000000008f1a7008320c16b8402b7f11e82951f44ca2663caf6860ab2eeef320\",\"height\":200,\
              \\"mainchain\":true,\"previous\":\"00000000b7691ccc084542565697eca256e56bb7f67e560b48789db27f04\
              \68eb\",\"time\":1231753120,\"version\":1,\"bits\":486604799,\"nonce\":1832536838,\"size\":215,\
              \\"tx\":[\"2b1f06c2401d3b49a33c3f5ad5864c0bc70044c4068f9174546f3cfc1887d5ba\"],\"merkle\":\"2b1\
              \f06c2401d3b49a33c3f5ad5864c0bc70044c4068f9174546f3cfc1887d5ba\",\"subsidy\":5000000000,\"fees\
              \\":0,\"outputs\":0,\"work\":863301599433}"
          )
        ]
    }

-- | @GET \/block\/time\/{time}\/raw@: Raw Block Mined at Time
getRawBlockAtTimeDoc :: OpDoc
getRawBlockAtTimeDoc =
  OpDoc
    { summary = "Raw Block Mined at Time",
      description = Just "Like `/block/time/{time}`, in Bitcoin's wire format.",
      tags = ["Block"],
      operationId = "getRawBlockAtTime",
      success = Just "Bitcoin protocol block mined at or before specified time. Hex string when using JSON.",
      notFound = Just "Block not found.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"result\":\"0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a\
              \7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c010100000001000000\
              \0000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d010445546865205469\
              \6d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261\
              \696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105c\
              \d6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac\
              \00000000\"}"
          )
        ]
    }

-- | @GET \/block\/mtp\/{time}@: Block at Median Time Past
getBlockMTPDoc :: OpDoc
getBlockMTPDoc =
  OpDoc
    { summary = "Block at Median Time Past",
      description =
        Just . prose $
          [ "The first block of the main chain whose median time past is at or after a",
            "time.",
            "",
            "The median time past of a block is the median of the timestamps of the 11",
            "blocks up to it. Unlike the timestamps themselves, it never goes backwards,",
            "and it is the time that the consensus rules use for time locks, so it is the",
            "right one to answer \"from which block on is this lock time reached\"."
          ],
      tags = ["Block"],
      operationId = "getBlockMTP",
      success = Just "Block at Median Time Past",
      notFound = Just "Block not found.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"hash\":\"000000007986095d6dce2f41fd76e8008e828282400e46d3b49f39d19e2b7a78\",\"height\":206,\
              \\"mainchain\":true,\"previous\":\"00000000d7e3261b16abe2fc1811150812ee0d6f6fc3727cadd8821df2d9\
              \6c45\",\"time\":1231757577,\"version\":1,\"bits\":486604799,\"nonce\":125825145,\"size\":215,\
              \\"tx\":[\"32cbb7e4d08f02fdd78368a7a03ff54c13191d1023aa1e3f157027241d9840ae\"],\"merkle\":\"32c\
              \bb7e4d08f02fdd78368a7a03ff54c13191d1023aa1e3f157027241d9840ae\",\"subsidy\":5000000000,\"fees\
              \\":0,\"outputs\":0,\"work\":889071796431}"
          )
        ]
    }

-- | @GET \/block\/mtp\/{time}\/raw@: Raw Block at Median Time Past
getRawBlockMTPDoc :: OpDoc
getRawBlockMTPDoc =
  OpDoc
    { summary = "Raw Block at Median Time Past",
      description = Just "Like `/block/mtp/{time}`, in Bitcoin's wire format.",
      tags = ["Block"],
      operationId = "getRawBlockMTP",
      success =
        Just . T.unwords $
          [ "Bitcoin protocol block mined after specified median time past. Hex string when using",
            "JSON."
          ],
      notFound = Just "Block not found.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"result\":\"01000000456cd9f21d82d8ad7c72c36f6f0dee1208151118fce2ab161b26e3d700000000ae40981d24\
              \2770153f1eaa23101d19134cf53fa0a76883d7fd028fd0e4b7cb3209216b49ffff001d79f07f07010100000001000000\
              \0000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d010effffffff0100f2\
              \052a01000000434104bc184a82d824a8ff59576e8b6843767407e4f35edb5ad725460764a30ddf91479fd0eb1b0c2b43\
              \71a06b3fdae3453262fcf3358afafe3dbebccf2fdefcd0853cac00000000\"}"
          )
        ]
    }

-- | @GET \/block\/heights@: Blocks at Multiple Heights
getBlocksAtHeightsDoc :: OpDoc
getBlocksAtHeightsDoc =
  OpDoc
    { summary = "Blocks at Multiple Heights",
      description = Just "The blocks at several heights, in one call, all of them for each height.",
      tags = ["Block"],
      operationId = "getBlocksAtHeights",
      success = Just "List of block data objects at specified heights.",
      notFound = Just "Block not found.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"hash\":\"000000007bc154e0fa7ea32218a72fe2c1bb9f86cf8c9ebf9a715ed27fdb229a\",\"height\":100\
              \,\"mainchain\":true,\"previous\":\"00000000cd9b12643e6854cb25939b39cd7a1ad0af31a9bd8b2efe67854\
              \b1995\",\"time\":1231660825,\"version\":1,\"bits\":486604799,\"nonce\":1573057331,\"size\":215\
              \,\"tx\":[\"2d05f0c9c3e1c226e63b5fac240137687544cf631cd616fd34fd188fc9020866\"],\"merkle\":\"2d\
              \05f0c9c3e1c226e63b5fac240137687544cf631cd616fd34fd188fc9020866\",\"subsidy\":5000000000,\"fees\
              \\":0,\"outputs\":0,\"work\":433798316133},{\"hash\":\"000000008f1a7008320c16b8402b7f11e82951f4\
              \4ca2663caf6860ab2eeef320\",\"height\":200,\"mainchain\":true,\"previous\":\"00000000b7691ccc08\
              \4542565697eca256e56bb7f67e560b48789db27f0468eb\",\"time\":1231753120,\"version\":1,\"bits\":48\
              \6604799,\"nonce\":1832536838,\"size\":215,\"tx\":[\"2b1f06c2401d3b49a33c3f5ad5864c0bc70044c406\
              \8f9174546f3cfc1887d5ba\"],\"merkle\":\"2b1f06c2401d3b49a33c3f5ad5864c0bc70044c4068f9174546f3cf\
              \c1887d5ba\",\"subsidy\":5000000000,\"fees\":0,\"outputs\":0,\"work\":863301599433},{\"hash\":\
              \\"0000000062b69e4a2c3312a5782d7798b0711e9ebac065cd5d19f946439f8609\",\"height\":300,\"mainchai\
              \n\":true,\"previous\":\"00000000b9b003c04b2fe21b4f7a2fa809eb643852573c3a1748653e2019f01c\",\"t\
              \ime\":1231832435,\"version\":1,\"bits\":486604799,\"nonce\":951842076,\"size\":215,\"tx\":[\"b\
              \c15f9dcbe637c187bb94247057b14637316613630126fc396c22e08b89006ea\"],\"merkle\":\"bc15f9dcbe637c\
              \187bb94247057b14637316613630126fc396c22e08b89006ea\",\"subsidy\":5000000000,\"fees\":0,\"outpu\
              \ts\":0,\"work\":1292804882733}]"
          )
        ]
    }

-- | @GET \/transaction\/{txid}@: Detailed Transaction
getTransactionDoc :: OpDoc
getTransactionDoc =
  OpDoc
    { summary = "Detailed Transaction",
      description =
        Just . prose $
          [ "A transaction, with what this server knows about it beyond its raw form:",
            "where it is in the chain, the fee, the address and amount of every output it",
            "spends, and which transaction spends each of its outputs.",
            "",
            "Unconfirmed transactions are here too. A transaction that was removed from",
            "the mempool, or whose block was abandoned, is not found."
          ],
      tags = ["Transaction"],
      operationId = "getTransaction",
      success = Just "Detailed transaction object.",
      notFound = Just "Transaction not found.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"txid\":\"03c16602a41ae7cbc2a25b0d2801fdc3295e2e8ebfb26774030b2f7d538f5568\",\"size\":219,\"\
              \version\":2,\"locktime\":0,\"fee\":220,\"inputs\":[{\"coinbase\":false,\"txid\":\"02ea64dfff60\
              \b1f215282bbb4b2d729fecc50d81d2d0ef09a60d550a5a69418f\",\"output\":1,\"sigscript\":\"41e3dc2001\
              \cffff05e62751c071ac05dee8511b9af626fe5b07bf271ce48df66cf4013d4b4b280bb74eac6206d772aa24f1e766b\
              \c813dc68a461736392ce97f8a04121028d75bdff57fcecff68f2927092b15074a4524a8d8182b6de761f6af3b8c6ba\
              \8f\",\"sequence\":0,\"pkscript\":\"76a914dd1eee80cebba451dc26f6423881b8836fe86a8388ac\",\"valu\
              \e\":8985694,\"address\":\"bitcoincash:qrw3am5qe6a6g5wuymmyywyphzpkl6r2svhy9jy2kz\",\"witness\"\
              \:[]}],\"outputs\":[{\"address\":\"bitcoincash:qrnltz5afhaxlh6grupll8nfdswpatwnvcsyucwcle\",\"p\
              \kscript\":\"76a914e7f58a9d4dfa6fdf481f03ff9e696c1c1eadd36688ac\",\"value\":1230,\"spent\":fals\
              \e,\"spender\":null},{\"address\":\"bitcoincash:qrw3am5qe6a6g5wuymmyywyphzpkl6r2svhy9jy2kz\",\"\
              \pkscript\":\"76a914dd1eee80cebba451dc26f6423881b8836fe86a8388ac\",\"value\":8984244,\"spent\":\
              \true,\"spender\":{\"txid\":\"4670c8b46211c06aa1a1c42e8c7e090e971c2549d30aac65cdb12876782c2248\
              \\",\"input\":0}}],\"block\":{\"height\":688804,\"position\":13},\"deleted\":false,\"time\":162\
              \1593351,\"rbf\":false,\"weight\":876}"
          )
        ]
    }

-- | @GET \/transaction\/{txid}\/raw@: Raw Transaction
getRawTransactionDoc :: OpDoc
getRawTransactionDoc =
  OpDoc
    { summary = "Raw Transaction",
      description =
        Just . prose $
          [ "A transaction in Bitcoin's wire format, as a node would",
            "send it."
          ],
      tags = ["Transaction"],
      operationId = "getRawTransaction",
      success = Just "Bitcoin protocol transaction. Hex string if using JSON.",
      notFound = Just "Transaction not found.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"result\":\"02000000018f41695a0a550da609efd0d2810dc5ec9f722d4bbb2b2815f2b160ffdf64ea0201000000\
              \6441e3dc2001cffff05e62751c071ac05dee8511b9af626fe5b07bf271ce48df66cf4013d4b4b280bb74eac6206d772a\
              \a24f1e766bc813dc68a461736392ce97f8a04121028d75bdff57fcecff68f2927092b15074a4524a8d8182b6de761f6a\
              \f3b8c6ba8f0000000002ce040000000000001976a914e7f58a9d4dfa6fdf481f03ff9e696c1c1eadd36688acb4168900\
              \000000001976a914dd1eee80cebba451dc26f6423881b8836fe86a8388ac00000000\"}"
          )
        ]
    }

-- | @GET \/transaction\/{txid}\/after\/{height}@: Hard Fork Safety Check
cbAfterHeightDoc :: OpDoc
cbAfterHeightDoc =
  OpDoc
    { summary = "Hard Fork Safety Check",
      description =
        Just . prose $
          [ "Whether any ancestor of a transaction is a coinbase mined after a height.",
            "",
            "This answers a question that matters after a chain split, such as the one",
            "between BTC and BCH: coins created by miners after the split exist on one",
            "chain only, so a transaction that descends from them cannot be replayed on",
            "the other chain. The server follows the inputs of the transaction back",
            "through its ancestors, and answers `true` as soon as it finds such a",
            "coinbase, `false` when every path ends in older blocks, and `null` when it",
            "gives up after looking at 10,000 transactions, so that one request cannot",
            "keep the server busy for long."
          ],
      tags = ["Transaction"],
      operationId = "cbAfterHeight",
      success =
        Just . T.unwords $
          [ "Specify height of last common block to find out if this transaction is invalid on",
            "alternate chain."
          ],
      notFound = Just "Invalid argument.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"result\":true}"
          )
        ]
    }

-- | @GET \/transactions@: Multiple Detailed Transactions
getTransactionsDoc :: OpDoc
getTransactionsDoc =
  OpDoc
    { summary = "Multiple Detailed Transactions",
      description =
        Just . prose $
          [ "Several transactions by id, in one call. Ids that are not known are left out",
            "of the response rather than failing the whole request, and repeated ids are",
            "answered once."
          ],
      tags = ["Transaction"],
      operationId = "getTransactions",
      success = Just "List of detailed transaction objects.",
      notFound = Just "Invalid argument.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"txid\":\"02ea64dfff60b1f215282bbb4b2d729fecc50d81d2d0ef09a60d550a5a69418f\",\"size\":217,\
              \\"version\":2,\"locktime\":0,\"fee\":218,\"inputs\":[{\"coinbase\":false,\"txid\":\"a7319f9118\
              \f2dc743a17476e668b83f61e9ee5252cb0417baf0bea41ddd95ba6\",\"output\":1,\"sigscript\":\"41f1489e\
              \83baad016eb63e3ebfe6bda264652fa188877e2efed9261566265cb31cff5091878f6a965b7184d538d8fe285b1ba4\
              \e3f18f53f44a30de3a36635750c34121028d75bdff57fcecff68f2927092b15074a4524a8d8182b6de761f6af3b8c6\
              \ba8f\",\"sequence\":0,\"pkscript\":\"76a914dd1eee80cebba451dc26f6423881b8836fe86a8388ac\",\"va\
              \lue\":8987143,\"address\":\"bitcoincash:qrw3am5qe6a6g5wuymmyywyphzpkl6r2svhy9jy2kz\",\"witness\
              \\":[]}],\"outputs\":[{\"address\":\"bitcoincash:prgmpvfetym4fm724dddyrgnm5a7stjmlcp8v7z3tn\",\
              \\"pkscript\":\"a914d1b0b139593754efcaab5ad20d13dd3be82e5bfe87\",\"value\":1231,\"spent\":false\
              \,\"spender\":null},{\"address\":\"bitcoincash:qrw3am5qe6a6g5wuymmyywyphzpkl6r2svhy9jy2kz\",\"p\
              \kscript\":\"76a914dd1eee80cebba451dc26f6423881b8836fe86a8388ac\",\"value\":8985694,\"spent\":t\
              \rue,\"spender\":{\"txid\":\"03c16602a41ae7cbc2a25b0d2801fdc3295e2e8ebfb26774030b2f7d538f5568\"\
              \,\"input\":0}}],\"block\":{\"height\":688803,\"position\":17},\"deleted\":false,\"time\":16215\
              \93002,\"rbf\":false,\"weight\":868},{\"txid\":\"03c16602a41ae7cbc2a25b0d2801fdc3295e2e8ebfb267\
              \74030b2f7d538f5568\",\"size\":219,\"version\":2,\"locktime\":0,\"fee\":220,\"inputs\":[{\"coin\
              \base\":false,\"txid\":\"02ea64dfff60b1f215282bbb4b2d729fecc50d81d2d0ef09a60d550a5a69418f\",\"o\
              \utput\":1,\"sigscript\":\"41e3dc2001cffff05e62751c071ac05dee8511b9af626fe5b07bf271ce48df66cf40\
              \13d4b4b280bb74eac6206d772aa24f1e766bc813dc68a461736392ce97f8a04121028d75bdff57fcecff68f2927092\
              \b15074a4524a8d8182b6de761f6af3b8c6ba8f\",\"sequence\":0,\"pkscript\":\"76a914dd1eee80cebba451d\
              \c26f6423881b8836fe86a8388ac\",\"value\":8985694,\"address\":\"bitcoincash:qrw3am5qe6a6g5wuymmy\
              \ywyphzpkl6r2svhy9jy2kz\",\"witness\":[]}],\"outputs\":[{\"address\":\"bitcoincash:qrnltz5afhax\
              \lh6grupll8nfdswpatwnvcsyucwcle\",\"pkscript\":\"76a914e7f58a9d4dfa6fdf481f03ff9e696c1c1eadd366\
              \88ac\",\"value\":1230,\"spent\":false,\"spender\":null},{\"address\":\"bitcoincash:qrw3am5qe6a\
              \6g5wuymmyywyphzpkl6r2svhy9jy2kz\",\"pkscript\":\"76a914dd1eee80cebba451dc26f6423881b8836fe86a8\
              \388ac\",\"value\":8984244,\"spent\":true,\"spender\":{\"txid\":\"4670c8b46211c06aa1a1c42e8c7e0\
              \90e971c2549d30aac65cdb12876782c2248\",\"input\":0}}],\"block\":{\"height\":688804,\"position\"\
              \:13},\"deleted\":false,\"time\":1621593351,\"rbf\":false,\"weight\":876}]"
          )
        ]
    }

-- | @POST \/transactions@: Broadcast Transaction
postTransactionDoc :: OpDoc
postTransactionDoc =
  OpDoc
    { summary = "Broadcast Transaction",
      description =
        Just . prose $
          [ "Send a signed transaction to the network, through the node that this",
            "server follows, and get its id back.",
            "",
            "The body is the transaction in hexadecimal (white space is ignored). It",
            "must be in the format that nodes of the network read: on BCH,",
            "which has no SegWit, the format without witness data. The body holds one",
            "transaction and nothing else.",
            "",
            "**Every transaction goes to the node** (`sendrawtransaction` over its",
            "RPC), and the node judges it: it runs every script, holds the",
            "transaction to its relay rules, its replacement rules and the limits",
            "of its mempool, and relays what it takes to its peers. Unless the",
            "request asks for protection (below), this server checks nothing of the",
            "transaction itself, so a refusal is the node's, in the node's words.",
            "",
            "**A 202 means that the node took the transaction** into its mempool, or",
            "had it already. It does not say that the network took it: the node",
            "announces it to its peers. This server has it from then on, as every",
            "transaction of the node's mempool, usually within a second, once the",
            "node announces it over ZeroMQ. The request does not wait for that.",
            "",
            "A transaction that this server has in a block is answered 200 and not",
            "sent. One that it has unconfirmed is given to the node again, as the",
            "node may have forgotten it: after a reorganisation, or when the node",
            "lost its mempool. Posting the same transaction again is always safe.",
            "",
            "**Protection against key exposure, when asked.** The longer a public key",
            "is shown, the more likely someone else has its private key. With",
            "`protect=true` this server refuses, before the node sees it, a",
            "transaction that would make or leave a coin on an address whose key is",
            "already shown, or that the transaction itself shows. List in `exempt`",
            "the addresses that are not the wallet's own, its payees: no rule looks",
            "at them. Every other address that the transaction spends from or pays",
            "is held to these rules:",
            "",
            "1. An address that the transaction spends from holds nothing after it:",
            "   the transaction pays nothing to it and spends all its coins.",
            "2. An address that the transaction pays has never spent, in a block or",
            "   in the mempool.",
            "3. The transaction pays an address at most once.",
            "4. The transaction has no output that shows its key at once: no",
            "   pay-to-public-key output and no Taproot output.",
            "5. Every input spends an output that this server has: it cannot place",
            "   one that it does not have. This rule is checked first, then 1 to 4.",
            "",
            "A pay-to-public-key output or coin counts under the P2PKH address of its",
            "key. A transaction that this server has in a block or in its mempool is",
            "not checked. **The answer has `\"checked\": true` when the rules ran**,",
            "and no such field otherwise: a server that does not know `protect`",
            "may ignore it, and an answer without the field was not checked. The",
            "check comes after signing: a refused transaction is still valid, and",
            "this server has it. A request with `protect=true` counts as a long",
            "request (429 when the server is busy)."
          ],
      tags = ["Transaction"],
      operationId = "postTransaction",
      success = Nothing,
      notFound = Nothing,
      errors =
        [ ( 400,
            prose
              [ "The transaction was refused, and `message` says why:",
                "",
                "* The body is not one transaction in hexadecimal: `Failed to parse",
                "  request body`.",
                "* The node refused it: `A node refused the transaction: ` and the",
                "  reason that the node gave, such as `insufficient fee, rejecting",
                "  replacement ...` or `txn-mempool-conflict (code 18)`.",
                "* `exempt` without `protect=true`: `exempt needs protect=true`.",
                "* Too many to look up under `protect=true`: `exempt exceeded: 501 > 500`,",
                "  or the inputs or addresses past the server's limit of full items,",
                "  such as `inputs exceeded: 5001 > 5000`.",
                "* With `protect=true`, a rule refused it: the error is `key-exposure`",
                "  rather than `user-error`, and `message` starts `Not sent: ` and names",
                "  the address to exempt, if the wallet means it."
              ],
            "{\"error\":\"user-error\",\"message\":\"Failed to parse request body\"}"
          ),
          ( 413,
            prose
              [ "`request-too-large`: the body is longer than a transaction of the",
                "network can be in hexadecimal: 8,000,000 characters on networks with SegWit and",
                "2,000,000 on Bitcoin Cash, and some white space."
              ],
            "{\"error\":\"request-too-large\",\"message\":\"Request body too large\"}"
          ),
          ( 500,
            prose
              [ "`server-error`: the node did not answer, or answered what the",
                "server cannot read. Nothing is known of the transaction; the",
                "server has no other place to send it. Ask again when `/health`",
                "says that the node answers."
              ],
            "{\"error\":\"server-error\",\"message\":\"Server error\"}"
          )
        ],
      answers =
        [ ( 200,
            Right
              "{\"txid\":\"0b7cb07d848959fbd02ad6e2ed21fac888b8e8011c6b8c5362d05c703066ae67\"}"
          ),
          ( 202,
            Right
              "{\"txid\":\"0b7cb07d848959fbd02ad6e2ed21fac888b8e8011c6b8c5362d05c703066ae67\",\"message\":\"A\
              \ full node took the transaction.\"}"
          )
        ]
    }

-- | @GET \/transactions\/block\/{block}@: Transactions for Block
getBlockTransactionsDoc :: OpDoc
getBlockTransactionsDoc =
  OpDoc
    { summary = "Transactions for Block",
      description = Just "The full transactions of a block, in the order of the block.",
      tags = ["Transaction", "Block"],
      operationId = "getBlockTransactions",
      success = Just "Detailed transactions from specified Block.",
      notFound = Just "Block not found.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"txid\":\"8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87\",\"size\":135,\
              \\"version\":1,\"locktime\":0,\"fee\":0,\"inputs\":[{\"coinbase\":true,\"txid\":\"0000000000000\
              \000000000000000000000000000000000000000000000000000\",\"output\":4294967295,\"sigscript\":\"04\
              \4c86041b020602\",\"sequence\":4294967295,\"pkscript\":null,\"value\":null,\"address\":null,\"w\
              \itness\":[]}],\"outputs\":[{\"address\":null,\"pkscript\":\"41041b0e8c2567c12536aa13357b79a073\
              \dc4444acb83c4ec7a0e2f99dd7457516c5817242da796924ca4e99947d087fedf9ce467cb9f7c6287078f801df276f\
              \df84ac\",\"value\":5000000000,\"spent\":true,\"spender\":{\"txid\":\"f3e6066078e815bb24db0dfbf\
              \f814f738943bddaaa76f8beba360cfe2882480a\",\"input\":12}}],\"block\":{\"height\":100000,\"posit\
              \ion\":0},\"deleted\":false,\"time\":1293623863,\"rbf\":false,\"weight\":540},{\"txid\":\"fff25\
              \25b8931402dd09222c50775608f75787bd2b87e56995a7bdd30f79702c4\",\"size\":259,\"version\":1,\"loc\
              \ktime\":0,\"fee\":0,\"inputs\":[{\"coinbase\":false,\"txid\":\"87a157f3fd88ac7907c05fc55e271dc\
              \4acdc5605d187d646604ca8c0e9382e03\",\"output\":0,\"sigscript\":\"493046022100c352d3dd993a981be\
              \ba4a63ad15c209275ca9470abfcd57da93b58e4eb5dce82022100840792bc1f456062819f15d33ee7055cf7b5ee1af\
              \1ebcc6028d9cdb1c3af7748014104f46db5e9d61a9dc27b8d64ad23e7383a4e6ca164593c2527c038c0857eb67ee8e\
              \825dca65046b82c9331586c82e0fd1f633f25f87c161bc6f8a630121df2b3d3\",\"sequence\":4294967295,\"pk\
              \script\":\"76a91471d7dd96d9edda09180fe9d57a477b5acc9cad1188ac\",\"value\":5000000000,\"address\
              \\":\"bitcoincash:qpca0hvkm8ka5zgcpl5a27j80ddve89dzy4ya2rc9q\",\"witness\":[]}],\"outputs\":[{\
              \\"address\":\"bitcoincash:qrpe3mafcwft5cqnchsyaeefw4000avtxgzc3zhzg2\",\"pkscript\":\"76a914c3\
              \98efa9c392ba6013c5e04ee729755ef7f58b3288ac\",\"value\":556000000,\"spent\":true,\"spender\":{\
              \\"txid\":\"5aa8e36f9423ee5fcf17c1d0d45d6988b8a5773eae8ad25d945bf34352040009\",\"input\":6}},{\
              \\"address\":\"bitcoincash:qz2gcaj6dy2dg0e20tqh0k3v9a449h3a0smpvqhnkh\",\"pkscript\":\"76a91494\
              \8c765a6914d43f2a7ac177da2c2f6b52de3d7c88ac\",\"value\":4444000000,\"spent\":true,\"spender\":{\
              \\"txid\":\"220ebc64e21abece964927322cba69180ed853bb187fbc6923bac7d010b9d87a\",\"input\":0}}],\
              \\"block\":{\"height\":100000,\"position\":1},\"deleted\":false,\"time\":1293623863,\"rbf\":fal\
              \se,\"weight\":1036},{\"txid\":\"6359f0868171b1d194cbee1af2f16ea598ae8fad666d9b012c8ed2b79a236e\
              \c4\",\"size\":257,\"version\":1,\"locktime\":0,\"fee\":0,\"inputs\":[{\"coinbase\":false,\"txi\
              \d\":\"cf4e2978d0611ce46592e02d7e7daf8627a316ab69759a9f3df109a7f2bf3ec3\",\"output\":1,\"sigscr\
              \ipt\":\"4730440220032d30df5ee6f57fa46cddb5eb8d0d9fe8de6b342d27942ae90a3231e0ba333e02203deee806\
              \0fdc70230a7f5b4ad7d7bc3e628cbe219a886b84269eaeb81e26b4fe014104ae31c31bf91278d99b8377a35bbce5b2\
              \7d9fff15456839e919453fc7b3f721f0ba403ff96c9deeb680e5fd341c0fc3a7b90da4631ee39560639db462e9cb85\
              \0f\",\"sequence\":4294967295,\"pkscript\":\"76a91435fbee6a3bf8d99f17724ec54787567393a8a6b188ac\
              \\",\"value\":300000000,\"address\":\"bitcoincash:qq6lhmn280udn8chwf8v23u82eee829xkyfzh8lz80\",\
              \\"witness\":[]}],\"outputs\":[{\"address\":\"bitcoincash:qzcde0uha2l5gp8rrk2jga7wsgk6m0n7zq6q4\
              \n0ad0\",\"pkscript\":\"76a914b0dcbf97eabf4404e31d952477ce822dadbe7e1088ac\",\"value\":1000000,\
              \\"spent\":true,\"spender\":{\"txid\":\"ae1933ba2b7dc9702c96b99fb00f1df1392d9dea998a24b88d61974\
              \e8da8d2ab\",\"input\":0}},{\"address\":\"bitcoincash:qp439q0wcfdtfc0q0yllfcy2kx4mxsyumyaya6lvu\
              \r\",\"pkscript\":\"76a9146b1281eec25ab4e1e0793ff4e08ab1abb3409cd988ac\",\"value\":299000000,\"\
              \spent\":true,\"spender\":{\"txid\":\"20ed3fc9688a13fceeae5fdd606266c351b1f15b90404d9df387644e4\
              \c3d5b90\",\"input\":3}}],\"block\":{\"height\":100000,\"position\":2},\"deleted\":false,\"time\
              \\":1293623863,\"rbf\":false,\"weight\":1028},{\"txid\":\"e9a66845e05d5abc0ad04ec80f774a7e585c6\
              \e8db975962d069a522137b80c1d\",\"size\":225,\"version\":1,\"locktime\":0,\"fee\":0,\"inputs\":[\
              \{\"coinbase\":false,\"txid\":\"f4515fed3dc4a19b90a317b9840c243bac26114cf637522373a7d486b372600\
              \b\",\"output\":0,\"sigscript\":\"493046022100bb1ad26df930a51cce110cf44f7a48c3c561fd977500b1ae5\
              \d6b6fd13d0b3f4a022100c5b42951acedff14abba2736fd574bdb465f3e6f8da12e2c5303954aca7f78f3014104a71\
              \35bfe824c97ecc01ec7d7e336185c81e2aa2c41ab175407c09484ce9694b44953fcb751206564a9c24dd094d42fdbf\
              \dd5aad3e063ce6af4cfaaea4ea14fbb\",\"sequence\":4294967295,\"pkscript\":\"76a914c4eb47ecfdcf609\
              \a1848ee79acc2fa49d3caad7088ac\",\"value\":1000000,\"address\":\"bitcoincash:qrzwk3lvlh8kpxscfr\
              \h8ntxzlfya8j4dwqtfzxkdk7\",\"witness\":[]}],\"outputs\":[{\"address\":\"bitcoincash:qqu6502knc\
              \r2r4ujdhztuyvnexdl96u7uqczwuuqu6\",\"pkscript\":\"76a91439aa3d569e06a1d7926dc4be1193c99bf2eb9e\
              \e088ac\",\"value\":1000000,\"spent\":true,\"spender\":{\"txid\":\"1ebf2dd645b815a59e35485dd4ce\
              \ebc0587a1b7588b810e42085b479ce507bfa\",\"input\":1}}],\"block\":{\"height\":100000,\"position\
              \\":3},\"deleted\":false,\"time\":1293623863,\"rbf\":false,\"weight\":900}]"
          )
        ]
    }

-- | @GET \/transactions\/block\/{block}\/raw@: Raw Block Transactions
getRawBlockTransactionsDoc :: OpDoc
getRawBlockTransactionsDoc =
  OpDoc
    { summary = "Raw Block Transactions",
      description =
        Just . prose $
          [ "The transactions of a block, in Bitcoin's wire format, in",
            "the order of the block."
          ],
      tags = ["Transaction", "Block"],
      operationId = "getRawBlockTransactions",
      success = Just "Bitcoin protocol transactions. Hex strings if using JSON.",
      notFound = Just "Block not found.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[\"01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff08044c860\
              \41b020602ffffffff0100f2052a010000004341041b0e8c2567c12536aa13357b79a073dc4444acb83c4ec7a0e2f99\
              \dd7457516c5817242da796924ca4e99947d087fedf9ce467cb9f7c6287078f801df276fdf84ac00000000\",\"0100\
              \000001032e38e9c0a84c6046d687d10556dcacc41d275ec55fc00779ac88fdf357a187000000008c493046022100c3\
              \52d3dd993a981beba4a63ad15c209275ca9470abfcd57da93b58e4eb5dce82022100840792bc1f456062819f15d33e\
              \e7055cf7b5ee1af1ebcc6028d9cdb1c3af7748014104f46db5e9d61a9dc27b8d64ad23e7383a4e6ca164593c2527c0\
              \38c0857eb67ee8e825dca65046b82c9331586c82e0fd1f633f25f87c161bc6f8a630121df2b3d3ffffffff0200e323\
              \21000000001976a914c398efa9c392ba6013c5e04ee729755ef7f58b3288ac000fe208010000001976a914948c765a\
              \6914d43f2a7ac177da2c2f6b52de3d7c88ac00000000\",\"0100000001c33ebff2a709f13d9f9a7569ab16a32786a\
              \f7d7e2de09265e41c61d078294ecf010000008a4730440220032d30df5ee6f57fa46cddb5eb8d0d9fe8de6b342d279\
              \42ae90a3231e0ba333e02203deee8060fdc70230a7f5b4ad7d7bc3e628cbe219a886b84269eaeb81e26b4fe014104a\
              \e31c31bf91278d99b8377a35bbce5b27d9fff15456839e919453fc7b3f721f0ba403ff96c9deeb680e5fd341c0fc3a\
              \7b90da4631ee39560639db462e9cb850fffffffff0240420f00000000001976a914b0dcbf97eabf4404e31d952477c\
              \e822dadbe7e1088acc060d211000000001976a9146b1281eec25ab4e1e0793ff4e08ab1abb3409cd988ac00000000\
              \\",\"01000000010b6072b386d4a773235237f64c1126ac3b240c84b917a3909ba1c43ded5f51f4000000008c49304\
              \6022100bb1ad26df930a51cce110cf44f7a48c3c561fd977500b1ae5d6b6fd13d0b3f4a022100c5b42951acedff14a\
              \bba2736fd574bdb465f3e6f8da12e2c5303954aca7f78f3014104a7135bfe824c97ecc01ec7d7e336185c81e2aa2c4\
              \1ab175407c09484ce9694b44953fcb751206564a9c24dd094d42fdbfdd5aad3e063ce6af4cfaaea4ea14fbbfffffff\
              \f0140420f00000000001976a91439aa3d569e06a1d7926dc4be1193c99bf2eb9ee088ac00000000\"]"
          )
        ]
    }

-- | @GET \/transactions\/raw@: Raw Transactions
getRawTransactionsDoc :: OpDoc
getRawTransactionsDoc =
  OpDoc
    { summary = "Raw Transactions",
      description =
        Just . prose $
          [ "Several transactions by id, in Bitcoin's wire format. Ids",
            "that are not known are left out."
          ],
      tags = ["Transaction"],
      operationId = "getRawTransactions",
      success = Just "Bitcoin protocol transactions. Hex strings if using JSON.",
      notFound = Just "Invalid argument.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[\"02000000018f41695a0a550da609efd0d2810dc5ec9f722d4bbb2b2815f2b160ffdf64ea02010000006441e3dc2\
              \001cffff05e62751c071ac05dee8511b9af626fe5b07bf271ce48df66cf4013d4b4b280bb74eac6206d772aa24f1e7\
              \66bc813dc68a461736392ce97f8a04121028d75bdff57fcecff68f2927092b15074a4524a8d8182b6de761f6af3b8c\
              \6ba8f0000000002ce040000000000001976a914e7f58a9d4dfa6fdf481f03ff9e696c1c1eadd36688acb4168900000\
              \000001976a914dd1eee80cebba451dc26f6423881b8836fe86a8388ac00000000\",\"0200000001a65bd9dd41ea0b\
              \af7b41b02c25e59e1ef6838b666e47173a74dcf218919f31a7010000006441f1489e83baad016eb63e3ebfe6bda264\
              \652fa188877e2efed9261566265cb31cff5091878f6a965b7184d538d8fe285b1ba4e3f18f53f44a30de3a36635750\
              \c34121028d75bdff57fcecff68f2927092b15074a4524a8d8182b6de761f6af3b8c6ba8f0000000002cf0400000000\
              \000017a914d1b0b139593754efcaab5ad20d13dd3be82e5bfe875e1c8900000000001976a914dd1eee80cebba451dc\
              \26f6423881b8836fe86a8388ac00000000\"]"
          )
        ]
    }

-- | @GET \/mempool@: Mempool Transaction Hashes
getMempoolDoc :: OpDoc
getMempoolDoc =
  OpDoc
    { summary = "Mempool Transaction Hashes",
      description =
        Just . prose $
          [ "The ids of the unconfirmed transactions, newest first, by the time the",
            "node took them into its mempool.",
            "",
            "Paged like every list of ids: `limit` and `offset` have the usual maximums,",
            "200,000 and 50,000, so paging reaches the first 250,000 transactions."
          ],
      tags = ["Transaction"],
      operationId = "getMempool",
      success = Just "List of transaction hashes from mempool.",
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Right
              "[\"a60e3b0775e08877d0a8edac874090034f2fa55a15fb339b98b18abb5c8cbdf3\",\"c9c50b1f75b4a69319c51f\
              \fae3a47df7de99b02089e696b711244fd4591eb51e\",\"11acbc09285f99d2cc11b707b61952258d554dcffe9a91a\
              \b0f6a22d1b06ac618\"]"
          )
        ]
    }

-- | @GET \/dsproof@: Double-Spend Proof Ids
getDoubleSpendProofsDoc :: OpDoc
getDoubleSpendProofsDoc =
  OpDoc
    { summary = "Double-Spend Proof Ids",
      description =
        Just . prose $
          [ "Bitcoin Cash: the ids of the double-spend proofs of the mempool, as",
            "`getdsprooflist` of Bitcoin Cash Node answers with its default",
            "verbosity. The node makes a proof when it hears of a second spend of a",
            "coin of a transaction of its mempool; the store that keeps the mempool",
            "reads the node's proofs and writes them to Redis for every store of the",
            "fleet. Empty on Bitcoin, which has no proofs."
          ],
      tags = ["Transaction"],
      operationId = "getDoubleSpendProofs",
      success = Nothing,
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Right
              "[\"6c5ae5e9a9b2ac4f0b0e3d7e1b56c2d5d6b50e5db2c3b1b7b0f2c7a0d4e1f3a9\"]"
          )
        ]
    }

-- | @GET \/dsproof\/{id}@: Double-Spend Proof
getDoubleSpendProofDoc :: OpDoc
getDoubleSpendProofDoc =
  OpDoc
    { summary = "Double-Spend Proof",
      description =
        Just . prose $
          [ "Bitcoin Cash: a double-spend proof of the mempool, by its id or by the",
            "id of the transaction of the mempool that it is attached to. The answer",
            "is the object that Bitcoin Cash Node shows for the proof in",
            "`getdsprooflist` with verbosity 3, as it is: its id (`dspid`), the",
            "transaction (`txid`), the coin spent twice (`outpoint`) and the two",
            "`spenders`. It has no `hex`, the proof as the network sends it, and no",
            "`descendants`, the transactions of the mempool that spend the one of the",
            "proof: they change with every transaction that enters or leaves the",
            "mempool, and the proofs are read again only when a new one comes or a",
            "block does. Find the descendants from the transaction (`/transaction/{txid}`",
            "and its outputs)."
          ],
      tags = ["Transaction"],
      operationId = "getDoubleSpendProof",
      success = Nothing,
      notFound = Just "No proof of that id, and none attached to a transaction of that id.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"dspid\":\"6c5ae5e9a9b2ac4f0b0e3d7e1b56c2d5d6b50e5db2c3b1b7b0f2c7a0d4e1f3a9\",\"txid\":\"03c16\
              \602a41ae7cbc2a25b0d2801fdc3295e2e8ebfb26774030b2f7d538f5568\",\"outpoint\":{\"txid\":\"02ea64dff\
              \f60b1f215282bbb4b2d729fecc50d81d2d0ef09a60d550a5a69418f\",\"vout\":1},\"spenders\":[{\"txversion\
              \\":2,\"sequence\":0,\"locktime\":0,\"hashprevouts\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
              \aaaaaaaaaaaaaaaaaaaaaa\",\"hashsequence\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\
              \bbbbbbbbbbbb\",\"hashoutputs\":\"ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\
              \c\",\"pushdata\":[\"30440220011111111111111111111111111111111111111111111111111111111141\"]},{\"\
              \txversion\":2,\"sequence\":0,\"locktime\":0,\"hashprevouts\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
              \aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"hashsequence\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\
              \bbbbbbbbbbbbbbbbbbbbb\",\"hashoutputs\":\"dddddddddddddddddddddddddddddddddddddddddddddddddddddd\
              \dddddddddd\",\"pushdata\":[\"3044022002222222222222222222222222222222222222222222222222222222224\
              \1\"]}]}"
          )
        ]
    }

-- | @GET \/events@: Stream Blocks and Transactions
getEventStreamDoc :: OpDoc
getEventStreamDoc =
  OpDoc
    { summary = "Stream Blocks and Transactions",
      description =
        Just . prose $
          [ "A stream of what happens on the network: one event per new block and per",
            "transaction that enters or leaves the mempool, as one line of JSON each.",
            "",
            "```",
            "{\"type\":\"tx\",\"id\":\"9a5c…\"}",
            "{\"type\":\"block\",\"id\":\"0000000000000000000a1b…\"}",
            "```",
            "",
            "An event names what changed and nothing else, which keeps the stream",
            "small; fetch the block or transaction if you need it. A transaction",
            "that a block confirms has no event of its own: the block is the event.",
            "",
            "## Taking up where you left",
            "",
            "The server keeps its last 10,000 events, fewer when their transactions",
            "are very large. With `after` the stream starts after the event with",
            "that hash, so a client that reconnects misses nothing. If the server",
            "does not have that event the answer is 404: read again what you",
            "follow, and connect without `after`. A client that falls further",
            "behind than the server keeps is disconnected.",
            "",
            "A transaction that entered the mempool and left it unconfirmed has two",
            "events with the same hash. The stream starts after the first of them,",
            "so an event may come twice, and none is left out.",
            "",
            "In a fleet every server keeps the same events, also from before it",
            "started: come back to any of them.",
            "",
            "## WebSocket",
            "",
            "The same events are sent over a **WebSocket** at the same path, one",
            "message each, and `after` works the same. The server pings every 30",
            "seconds and drops clients that do not answer within 60.",
            "",
            "Messages are JSON in text frames. A binary frame from the client is a",
            "message that the server cannot read, and closes the connection.",
            "",
            "## Choosing transactions",
            "",
            "Over the WebSocket a client can say which transactions it wants to",
            "hear about, with these messages. Blocks are always sent. A client that",
            "sends none of them hears of every transaction.",
            "",
            "| Message | Does |",
            "| --- | --- |",
            "| `{\"type\":\"watch\",\"addresses\":[\"…\"]}` | Watch these addresses too. |",
            "| `{\"type\":\"unwatch\",\"addresses\":[\"…\"]}` | Stop watching them. |",
            "| `{\"type\":\"watch\",\"xpub\":\"…\",\"derive\":\"segwit\"}` | Watch a key too. |",
            "| `{\"type\":\"unwatch\",\"xpub\":\"…\",\"derive\":\"segwit\"}` | Stop watching it. |",
            "| `{\"type\":\"filterload\",\"filter\":\"hex\",\"functions\":11,\"tweak\":0,\"flags\":0}` | S\
            \et the Bloom filter. |",
            "| `{\"type\":\"filteradd\",\"data\":\"hex\"}` | Add an element to the filter. |",
            "| `{\"type\":\"filterclear\"}` | Remove the filter. |",
            "| `{\"type\":\"all\"}` | Forget all of it: every transaction again. |",
            "| `{\"type\":\"none\"}` | Forget all of it: blocks alone. |",
            "",
            "A transaction is sent when it pays to or spends from a watched address",
            "or an address of a watched key, or when it matches the filter.",
            "",
            "## Choosing from the start",
            "",
            "A client that connects and then sends its messages is sent every",
            "transaction until the first of them is read. To avoid that, say in the",
            "URL what to start with, on the WebSocket or on the HTTP stream:",
            "",
            "```",
            "/events?quiet=true",
            "/events?addresses=bc1q…,1A1z…",
            "/events?xpub=xpub6C…&derive=legacy,segwit",
            "/events?filter=b50f8a…&functions=11",
            "```",
            "",
            "`quiet=true` starts with blocks alone; send messages afterwards to",
            "watch more. The others watch what they name, and can be combined. A",
            "list of addresses too long for a URL goes in messages after",
            "`quiet=true`, or, for the HTTP stream, in the form of a `POST`.",
            "",
            "- **Keys.** `derive` is `legacy`, `compat`, `segwit` or `taproot`, as on the",
            "  `/xpub` endpoints, and `legacy` when left out; ignored on a network",
            "  without SegWit, where every type is `legacy`. To watch one key under",
            "  several types of address, send a message for each. The server",
            "  watches the addresses in use and the gap of unused ones after them,",
            "  and moves the gap on as payments come. At most 100 keys.",
            "- **Addresses.** At most 100,000.",
            "- **Bloom filter.** The filter of BIP 37, matched as a node matches it",
            "  for an SPV client: against the hash of the transaction, the data in",
            "  its output scripts, the outputs it spends and the data in its input",
            "  scripts. One filter to a connection. The server never changes it:",
            "  `flags` is accepted, but the outputs of matching transactions are",
            "  not added, so add what you want to follow with `filteradd`. An empty",
            "  filter matches everything.",
            "- **No answers.** As between a node and an SPV client, nothing is sent",
            "  back. A message that the server cannot read or will not do closes",
            "  the connection with code 1008 and the reason.",
            "- When the server does not know the transaction of an event, which",
            "  happens when one leaves the mempool long after it entered, the event",
            "  goes to every client."
          ],
      tags = ["Block", "Transaction"],
      operationId = "getEventStream",
      success = Nothing,
      notFound = Just "The server has no event with the hash given in `after`.",
      errors =
        [ ( 400,
            prose
              [ "A parameter could not be read, or names too much to watch, or an",
                "xpub too deep to derive addresses, at depth 254 or 255."
              ],
            "{\"error\":\"user-error\",\"message\":\"Could not read parameter quiet\"}"
          )
        ],
      answers =
        [ ( 200,
            Right
              "{\"type\":\"tx\",\"id\":\"3e225aa5d41b0f7560ee641f86b00728adc626102b348f9d319e0fdfd848a0db\"}"
          )
        ]
    }

-- | @GET \/address\/{address}\/tokens@: Address Tokens
getAddressTokensDoc :: OpDoc
getAddressTokensDoc =
  OpDoc
    { summary = "Address Tokens",
      description =
        Just . prose $
          [ "The tokens that an address holds, one balance per category. An address that",
            "never held tokens has none: the list is empty.",
            "",
            "The balances count the mempool, as the balance of an address does.",
            "",
            "Token amounts are strings, since a category can have up to 2^63 - 1 tokens,",
            "more than a JSON number holds exactly in many languages. The coins of the",
            "same outputs are in the address's balance, as those of any output."
          ],
      tags = ["Tokens"],
      operationId = "getAddressTokens",
      success = Just "Token balances of the address.",
      notFound = Just "Invalid address.",
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"address\":\"bchreg:qzpdpp48htve8dsl5w2009xts33gvz44ts853ucllm\",\"category\":\"084c120da82\
              \f5235b0f9b5ba5851e62d0dcad3febaf0620fdae8bd3aeeb893ae\",\"confirmed\":\"1000\",\"unconfirmed\"\
              \:\"0\",\"nfts\":0,\"utxo\":1,\"txs\":2,\"received\":\"2000\"}]"
          )
        ]
    }

-- | @GET \/token\/{category}\/holders@: Token Holders
getTokenHoldersDoc :: OpDoc
getTokenHoldersDoc =
  OpDoc
    { summary = "Token Holders",
      description =
        Just . prose $
          [ "The addresses that hold tokens of a category now (fungible tokens or a",
            "non-fungible token, confirmed or unconfirmed), one balance each, in the order",
            "of their bytes, a page at a time. The limit and the offset count holders. An",
            "address that gave away or burned all its tokens is not listed:",
            "/address/{address}/tokens still gives its balance. A page reads a bounded",
            "number of balances, those of past holders included, and a request that needs",
            "more is refused with a 400. Tokens in outputs without an address are in no",
            "one's balance."
          ],
      tags = ["Tokens"],
      operationId = "getTokenHolders",
      success = Just "Token balances of the holders.",
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"address\":\"bchreg:qzpdpp48htve8dsl5w2009xts33gvz44ts853ucllm\",\"category\":\"084c120da82\
              \f5235b0f9b5ba5851e62d0dcad3febaf0620fdae8bd3aeeb893ae\",\"confirmed\":\"1000\",\"unconfirmed\"\
              \:\"0\",\"nfts\":0,\"utxo\":1,\"txs\":2,\"received\":\"2000\"}]"
          )
        ]
    }

-- | @GET \/token\/{category}\/unspent@: Token Unspent Outputs
getTokenUnspentDoc :: OpDoc
getTokenUnspentDoc =
  OpDoc
    { summary = "Token Unspent Outputs",
      description =
        Just . prose $
          [ "The unspent outputs that hold tokens of a category, newest first: those of the",
            "mempool first, then those of blocks that the mempool does not spend. Each has",
            "its tokens in its `token` field."
          ],
      tags = ["Tokens"],
      operationId = "getTokenUnspent",
      success = Just "Unspent outputs, newest first.",
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"address\":\"bchreg:qzpdpp48htve8dsl5w2009xts33gvz44ts853ucllm\",\"block\":{\"height\":151,\
              \\"position\":2},\"txid\":\"d74025d2a71dd0de1e721bf3323d2d5b86aae867713c18cb0971fce46e2f6b7f\",\
              \\"index\":0,\"pkscript\":\"efae93b8ee3abde8da0f62f0bafed3ca0d2de65158bab5f9b035522fa80d124c081\
              \0fde80376a91482d086a7bad993b61fa394f794cb8462860ab55c88ac\",\"value\":4999800000,\"token\":{\"\
              \category\":\"084c120da82f5235b0f9b5ba5851e62d0dcad3febaf0620fdae8bd3aeeb893ae\",\"amount\":\"1\
              \000\"}}]"
          )
        ]
    }

-- | @GET \/token\/{category}\/transactions@: Token Transactions
getTokenTransactionsDoc :: OpDoc
getTokenTransactionsDoc =
  OpDoc
    { summary = "Token Transactions",
      description =
        Just . prose $
          [ "The transactions that created, moved or burned tokens of a category, newest",
            "first, those of the mempool first, as the transactions of an address."
          ],
      tags = ["Tokens"],
      operationId = "getTokenTransactions",
      success = Just "Transactions, newest first.",
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Right
              "[{\"txid\":\"d74025d2a71dd0de1e721bf3323d2d5b86aae867713c18cb0971fce46e2f6b7f\",\"block\":{\"h\
              \eight\":151,\"position\":2}},{\"txid\":\"178e6d219b4d96166fdf243ad74341b89da84eaa5f970a4eeea98\
              \60aea3c37ff\",\"block\":{\"height\":151,\"position\":1}}]"
          )
        ]
    }

-- | @GET \/xpub\/{xpub}@: Extended Public Key Summary
getXPubSummaryDoc :: OpDoc
getXPubSummaryDoc =
  OpDoc
    { summary = "Extended Public Key Summary",
      description =
        Just . prose $
          [ "The summary of a wallet: its balance, and the index of the last used address",
            "of the receiving and of the change chain, so the wallet knows where to derive",
            "its next address.",
            "",
            "It is the cheapest way to check a wallet: it does not list transactions or",
            "outputs. See *Extended public keys* at the top for how the addresses are",
            "found."
          ],
      tags = ["Address"],
      operationId = "getXPubSummary",
      success = Just "Information about extended public key.",
      notFound = Just "Invalid extended public key.",
      errors =
        [deriveRefused],
      answers =
        [ ( 200,
            Right
              "{\"balance\":{\"confirmed\":84994,\"unconfirmed\":0,\"received\":137003577,\"utxo\":3},\"indic\
              \es\":{\"change\":27,\"external\":73}}"
          )
        ]
    }

-- | @GET \/xpub\/{xpub}\/transactions\/full@: Detailed Extended Public Key Transactions
getXPubTransactionsFullDoc :: OpDoc
getXPubTransactionsFullDoc =
  OpDoc
    { summary = "Detailed Extended Public Key Transactions",
      description =
        Just . prose $
          [ "Like `/xpub/{xpub}/transactions`, with the full transactions instead of",
            "their ids, and the lower maximum of full transactions."
          ],
      tags = ["Address"],
      operationId = "getXPubTransactionsFull",
      success = Just "List of transaction objects.",
      notFound = Just "Invalid extended public key.",
      errors =
        [deriveRefused],
      answers =
        [ ( 200,
            Right
              "[{\"txid\":\"f2ffa044fa3851c88e739ef76f13b960a828b5c1c7a71005a9315969c4924103\",\"size\":406,\
              \\"version\":1,\"locktime\":0,\"fee\":675,\"inputs\":[{\"coinbase\":false,\"txid\":\"ae3fc465a8\
              \0264f45fa6f865ede43017d9826560299b6fb344d5cde84416b931\",\"output\":1,\"sigscript\":\"47304402\
              \2073b48b298df7ffb4ed5bb54ae939968e82fa966bc92d61728c8f7e6e6d914e1b022042164959fdbbd3cda2cdaf54\
              \1a2143be79f4be85144bfef7906223c8a8cb2b2a4121029c71d9b4b94e8aa48072d1affba3432560d3e79648491d4b\
              \6351d3ddff51aa8f\",\"sequence\":4294967295,\"pkscript\":\"76a91474e607acf5ecdef5f9746ffa280744\
              \413a595cdb88ac\",\"value\":70000,\"address\":\"bitcoincash:qp6wvpav7hkdaa0ew3hl52q8g3qn5k2umvm\
              \h76m9eh\",\"witness\":[]},{\"coinbase\":false,\"txid\":\"6fc0394cea4f5f82fe8f332118a9079469336\
              \be53bc73975e9d58a99fbbc7ca2\",\"output\":1,\"sigscript\":\"47304402204dc38ccbb6b3f6dcf496b7405\
              \bfc3f1942c3834197a32af9e07e6a1f2d916c9502203a9f536951cb672b76111ec58cca35971c06af2bfaa481bd1ae\
              \e67a03428e78341210250dce9058b388bbc4014d3600770b9bb59b7636a2eef591797d9572014065c94\",\"sequen\
              \ce\":4294967295,\"pkscript\":\"76a91473cdab4b3e2486f7cbe618845f106109e5920aa588ac\",\"value\":\
              \546,\"address\":\"bitcoincash:qpeum26t8cjgda7tucvgghcsvyy7tys255ej7ux8wg\",\"witness\":[]}],\"\
              \outputs\":[{\"address\":\"bitcoincash:qz3k0wyd62g3njyucgcnpd72zq0r7rpsmumj82gvl4\",\"pkscript\
              \\":\"76a914a367b88dd29119c89cc23130b7ca101e3f0c30df88ac\",\"value\":30000,\"spent\":false,\"sp\
              \ender\":null},{\"address\":\"bitcoincash:qpfvtmtyvfh3m5ul9kyc8gxefdpk2fx0syxxf7f6py\",\"pkscri\
              \pt\":\"76a91452c5ed64626f1dd39f2d8983a0d94b436524cf8188ac\",\"value\":39325,\"spent\":false,\"\
              \spender\":null},{\"address\":\"bitcoincash:qrdf6e456fx6cmp6nwn9vhp4t6es7cuv9cfhvgdg5m\",\"pksc\
              \ript\":\"76a914da9d66b4d24dac6c3a9ba6565c355eb30f638c2e88ac\",\"value\":546,\"spent\":true,\"s\
              \pender\":{\"txid\":\"8c9f0ab27f96baca66d7a2eee5db8acd6b0b5fc725afbc3c2ea69c3d5b04aa7d\",\"inpu\
              \t\":1}}],\"block\":{\"height\":680268,\"position\":6664},\"deleted\":false,\"time\":1616669866\
              \,\"rbf\":false,\"weight\":1624},{\"txid\":\"ae3fc465a80264f45fa6f865ede43017d9826560299b6fb344\
              \d5cde84416b931\",\"size\":851,\"version\":1,\"locktime\":0,\"fee\":1998,\"inputs\":[{\"coinbas\
              \e\":false,\"txid\":\"26ce9896f0f64349670735bdc30fb42adadac61348e403e78c5f92c3fb697355\",\"outp\
              \ut\":0,\"sigscript\":\"483045022100b8feba7bfc7a0809c616694237bd5e82f6f3a5fafbe0bad0366879732fa\
              \829bc02203dce83fe508b86a1449c404756c274e11ea47decc4f8802cfd2ab7e92ed7b51b41210388e0b3a8e3aa504\
              \14ac8c03ae02ac1c9931d901ad7b6c1b7b83d50554fb592d8\",\"sequence\":4294967295,\"pkscript\":\"76a\
              \914c58a0c635b60d94498c416d32d4a2c15b36f8a2388ac\",\"value\":40537,\"address\":\"bitcoincash:qr\
              \zc5rrrtdsdj3yccstdxt229s2mxmu2yvj7ppp3cl\",\"witness\":[]},{\"coinbase\":false,\"txid\":\"41a4\
              \22e6c003596954f07eb5021d9a2d6951da297dd519a5de3885772ac60e7c\",\"output\":1,\"sigscript\":\"48\
              \3045022100ad61cb3b0f08af0ada0ebb5be16213377fa193c9da16e4dca58a9350724106330220089ac5eea5193f09\
              \26a483668eef219c7add5fa7d2be99a63e41da985fc104a241210223dc345218b6feb1815f0f103bc30a8508e3e248\
              \c4f9b4bfdfed1d4498f879b4\",\"sequence\":4294967295,\"pkscript\":\"76a9145590a6b61c7d22a199692c\
              \e9c55cef294acebbeb88ac\",\"value\":40000,\"address\":\"bitcoincash:qp2epf4kr37j9gvedykwn32uau5\
              \54n4mavzhpyg2ua\",\"witness\":[]},{\"coinbase\":false,\"txid\":\"de01f52644b2610d491d28ce47438\
              \2c57655f102974526a3fba6b5a48f8ea812\",\"output\":0,\"sigscript\":\"483045022100d29b0dd38462a33\
              \eac65eb8df53ba2b2905bac923057f5b37e2094f1a6072355022017480d0f2eedaa5f3ff2ca620a7b5b9301292524d\
              \fcaaa9c97859ee074f92b6e412102db25e4df201e02e95f167f63e06c55febe81fd07133fb09f65b07a356aa645ec\
              \\",\"sequence\":4294967295,\"pkscript\":\"76a91457725700f16eda53d75608972ff322dd05642a8f88ac\"\
              \,\"value\":3000,\"address\":\"bitcoincash:qpthy4cq79hd557h2cyfwtlnytws2ep23u6k07qh8v\",\"witne\
              \ss\":[]},{\"coinbase\":false,\"txid\":\"de01f52644b2610d491d28ce474382c57655f102974526a3fba6b5\
              \a48f8ea812\",\"output\":1,\"sigscript\":\"4830450221008ee0107bfc71e063ff8d5ab98f83bb63f17bda38\
              \7d049b2c9e7ff885941a3859022015baabbc9280c70a19a6047f1028f261f5686b8342273316b4e2d703ab72d62641\
              \21027b884db5a796d7f96412a2efbf5961ef824323c8b064e375c3e0dd512c6a010a\",\"sequence\":4294967295\
              \,\"pkscript\":\"76a9145f8e761ff252d3349c32e6bc12a5e11ba20aa3f188ac\",\"value\":4130,\"address\
              \\":\"bitcoincash:qp0cuasl7ffdxdyuxtntcy49uyd6yz4r7y8u0ss3yd\",\"witness\":[]},{\"coinbase\":fa\
              \lse,\"txid\":\"b0fddc9d29b86c695af3dd66b1834256c362698532585a597de9c800f04fde06\",\"output\":4\
              \01,\"sigscript\":\"473044022034251190cae8ba9197f81756778d5fbf071e63bb7460386fbb36cd74d47560a90\
              \22050a1cfec6076b8e7f23cd6e843b64cb2582476fd4b44fadb387803ed9ad4f1e54121037779735684011f6256319\
              \7944da9f9e074b17813c0c62e79aeac7d875f9b8bf2\",\"sequence\":4294967295,\"pkscript\":\"76a91475d\
              \cf340cbb686b30bdaf6a2c8f8c68dadf93a5a88ac\",\"value\":546,\"address\":\"bitcoincash:qp6aeu6qew\
              \mgdvctmtm29j8cc6x6m7f6tgc6ey2mqu\",\"witness\":[]}],\"outputs\":[{\"address\":\"bitcoincash:qp\
              \g4r52nu85ra68aj4uecg0mufzu9hkmj5pxlaxfp2\",\"pkscript\":\"76a9145151d153e1e83ee8fd95799c21fbe2\
              \45c2dedb9588ac\",\"value\":15669,\"spent\":false,\"spender\":null},{\"address\":\"bitcoincash:\
              \qp6wvpav7hkdaa0ew3hl52q8g3qn5k2umvmh76m9eh\",\"pkscript\":\"76a91474e607acf5ecdef5f9746ffa2807\
              \44413a595cdb88ac\",\"value\":70000,\"spent\":true,\"spender\":{\"txid\":\"f2ffa044fa3851c88e73\
              \9ef76f13b960a828b5c1c7a71005a9315969c4924103\",\"input\":0}},{\"address\":\"bitcoincash:qq0kuf\
              \slm9n5v0t5m5vy9gtnuupvpep0wv57sfl7gj\",\"pkscript\":\"76a9141f6e261fd967463d74dd1842a173e702c0\
              \e42f7388ac\",\"value\":546,\"spent\":true,\"spender\":{\"txid\":\"d84d05a569d944a92bcb9aa63049\
              \b9279369cd44e41ef365da13312ce680530f\",\"input\":1}}],\"block\":{\"height\":678972,\"position\
              \\":832},\"deleted\":false,\"time\":1615894044,\"rbf\":false,\"weight\":3404},{\"txid\":\"de01f\
              \52644b2610d491d28ce474382c57655f102974526a3fba6b5a48f8ea812\",\"size\":406,\"version\":1,\"loc\
              \ktime\":0,\"fee\":675,\"inputs\":[{\"coinbase\":false,\"txid\":\"41a422e6c003596954f07eb5021d9\
              \a2d6951da297dd519a5de3885772ac60e7c\",\"output\":0,\"sigscript\":\"473044022029a10619e7e98a3e7\
              \cb17821ab0725ef25b700a9b943965c8762ee3b4e19546202200be34da0f640cd3209e5f11a3b1824409df92cae6a0\
              \efd8449d8e22faaae7865412103b3a86c342fd06c33e94dcbe2565fc3d9d6c4c081caa0f1ec42bb45bbbbaf2e43\",\
              \\"sequence\":4294967295,\"pkscript\":\"76a9144abb2deefe6ca46c695132adafd70f72d50cab2688ac\",\"\
              \value\":7805,\"address\":\"bitcoincash:qp9tkt0wlek2gmrf2ye2mt7hpaed2r9tycna42c5ax\",\"witness\
              \\":[]},{\"coinbase\":false,\"txid\":\"9a396103f3656b4e119f166610d7e41e24c01a5c45200a8fcb58d3b7\
              \9fb0dcaf\",\"output\":315,\"sigscript\":\"4730440220271872d09da2cc13b764b5bf13cc373da53d89421e\
              \0d31ac33a73420c5e6a03902206e01bf837db72fa4340428e3d061685cc49ec156a65e4b48babcfd5d6c89018f4121\
              \033da5e50b4615d790b9b755cf5db213b0d08d489587d8946a7dfd1b8dc76a1829\",\"sequence\":4294967295,\
              \\"pkscript\":\"76a914485103c1b046fe0f3ca0ed9ced338b53437c0c8288ac\",\"value\":546,\"address\":\
              \\"bitcoincash:qpy9zq7pkpr0ureu5rkeemfn3df5xlqvsgf66pqne5\",\"witness\":[]}],\"outputs\":[{\"ad\
              \dress\":\"bitcoincash:qpthy4cq79hd557h2cyfwtlnytws2ep23u6k07qh8v\",\"pkscript\":\"76a914577257\
              \00f16eda53d75608972ff322dd05642a8f88ac\",\"value\":3000,\"spent\":true,\"spender\":{\"txid\":\
              \\"ae3fc465a80264f45fa6f865ede43017d9826560299b6fb344d5cde84416b931\",\"input\":2}},{\"address\
              \\":\"bitcoincash:qp0cuasl7ffdxdyuxtntcy49uyd6yz4r7y8u0ss3yd\",\"pkscript\":\"76a9145f8e761ff25\
              \2d3349c32e6bc12a5e11ba20aa3f188ac\",\"value\":4130,\"spent\":true,\"spender\":{\"txid\":\"ae3f\
              \c465a80264f45fa6f865ede43017d9826560299b6fb344d5cde84416b931\",\"input\":3}},{\"address\":\"bi\
              \tcoincash:qrcdtjvwn9v2r94y6flka67tvqt99a9cjq3fk9k8ws\",\"pkscript\":\"76a914f0d5c98e9958a196a4\
              \d27f6eebcb601652f4b89088ac\",\"value\":546,\"spent\":true,\"spender\":{\"txid\":\"a93609dbae71\
              \8b5f6c9ab69cf3f8d979636f09a411f057db8fa65b17556de601\",\"input\":1}}],\"block\":{\"height\":67\
              \8151,\"position\":657},\"deleted\":false,\"time\":1615384806,\"rbf\":false,\"weight\":1624}]"
          )
        ]
    }

-- | @GET \/xpub\/{xpub}\/transactions@: Extended Public Key Transaction List
getXPubTransactionsDoc :: OpDoc
getXPubTransactionsDoc =
  OpDoc
    { summary = "Extended Public Key Transaction List",
      description =
        Just . prose $
          [ "The transactions of every address of a wallet, merged into one list, newest",
            "first, as transaction ids with their place in the chain. A transaction",
            "between two addresses of the wallet appears once."
          ],
      tags = ["Address"],
      operationId = "getXPubTransactions",
      success = Just "List of transactions.",
      notFound = Just "Invalid extended public key.",
      errors =
        [deriveRefused],
      answers =
        [ ( 200,
            Right
              "[{\"txid\":\"f2ffa044fa3851c88e739ef76f13b960a828b5c1c7a71005a9315969c4924103\",\"block\":{\"h\
              \eight\":680268,\"position\":6664}},{\"txid\":\"ae3fc465a80264f45fa6f865ede43017d9826560299b6fb\
              \344d5cde84416b931\",\"block\":{\"height\":678972,\"position\":832}},{\"txid\":\"de01f52644b261\
              \0d491d28ce474382c57655f102974526a3fba6b5a48f8ea812\",\"block\":{\"height\":678151,\"position\"\
              \:657}}]"
          )
        ]
    }

-- | @GET \/xpub\/{xpub}\/balances@: Extended Public Key Balances
getXPubBalancesDoc :: OpDoc
getXPubBalancesDoc =
  OpDoc
    { summary = "Extended Public Key Balances",
      description =
        Just . prose $
          [ "The balance of every address of a wallet that the server looked at, with its",
            "derivation path: each used address, and the unused ones of the gap, with",
            "zeros, so a wallet can see which addresses it may still hand out. For the",
            "total, use `/xpub/{xpub}`."
          ],
      tags = ["Address"],
      operationId = "getXPubBalances",
      success = Just "Balances only for used addresses.",
      notFound = Just "Invalid extended public key.",
      errors =
        [deriveRefused],
      answers =
        [ ( 200,
            Right
              "[{\"path\":[0,0],\"balance\":{\"address\":\"bitcoincash:qpyq63tvlk0pca8mah6a8c0zxrvq8qvjzymrrn\
              \wprn\",\"confirmed\":0,\"unconfirmed\":0,\"utxo\":0,\"txs\":8,\"received\":4530000}},{\"path\"\
              \:[0,1],\"balance\":{\"address\":\"bitcoincash:qqjfkpxln3ya6dq7l27ffdxcmq2h9hlfjvr70vk9l7\",\"c\
              \onfirmed\":0,\"unconfirmed\":0,\"utxo\":0,\"txs\":2,\"received\":10000}},{\"path\":[0,2],\"bal\
              \ance\":{\"address\":\"bitcoincash:qzxfymuk5t4veu0kxf7t0cmkn76t69skuggxaq2q8d\",\"confirmed\":0\
              \,\"unconfirmed\":0,\"utxo\":0,\"txs\":2,\"received\":23000}}]"
          )
        ]
    }

-- | @GET \/xpub\/{xpub}\/unspent@: Extended Public Key Unspent Outputs
getXPubUnspentDoc :: OpDoc
getXPubUnspentDoc =
  OpDoc
    { summary = "Extended Public Key Unspent Outputs",
      description =
        Just . prose $
          [ "The unspent outputs of a wallet, newest first, each with the derivation path",
            "of its address, so the wallet knows which key signs for it."
          ],
      tags = ["Address"],
      operationId = "getXPubUnspent",
      success = Just "List of unspent output objects.",
      notFound = Just "Invalid extended public key.",
      errors =
        [deriveRefused],
      answers =
        [ ( 200,
            Right
              "[{\"unspent\":{\"address\":\"bitcoincash:qz3k0wyd62g3njyucgcnpd72zq0r7rpsmumj82gvl4\",\"block\
              \\":{\"height\":680268,\"position\":6664},\"txid\":\"f2ffa044fa3851c88e739ef76f13b960a828b5c1c7\
              \a71005a9315969c4924103\",\"index\":0,\"pkscript\":\"76a914a367b88dd29119c89cc23130b7ca101e3f0c\
              \30df88ac\",\"value\":30000},\"path\":[0,73]},{\"unspent\":{\"address\":\"bitcoincash:qpfvtmtyv\
              \fh3m5ul9kyc8gxefdpk2fx0syxxf7f6py\",\"block\":{\"height\":680268,\"position\":6664},\"txid\":\
              \\"f2ffa044fa3851c88e739ef76f13b960a828b5c1c7a71005a9315969c4924103\",\"index\":1,\"pkscript\":\
              \\"76a91452c5ed64626f1dd39f2d8983a0d94b436524cf8188ac\",\"value\":39325},\"path\":[1,27]},{\"un\
              \spent\":{\"address\":\"bitcoincash:qpg4r52nu85ra68aj4uecg0mufzu9hkmj5pxlaxfp2\",\"block\":{\"h\
              \eight\":678972,\"position\":832},\"txid\":\"ae3fc465a80264f45fa6f865ede43017d9826560299b6fb344\
              \d5cde84416b931\",\"index\":0,\"pkscript\":\"76a9145151d153e1e83ee8fd95799c21fbe245c2dedb9588ac\
              \\",\"value\":15669},\"path\":[1,26]}]"
          )
        ]
    }

-- | @GET \/dbstats@: Database Statistics
getDbStatsDoc :: OpDoc
getDbStatsDoc =
  OpDoc
    { summary = "Database Statistics",
      description =
        Just . prose $
          [ "The state of the RocksDB database of this server, for its operator and",
            "for monitoring: where its memory goes, how big it is on disk, whether",
            "it keeps up with the writes, and the limit of open files it runs",
            "under. Each number is an integer, in bytes or a count, with its unit",
            "in its name; a number that RocksDB does not give is `null`, never 0.",
            "Each part has a `text` that says what its numbers mean, for people;",
            "programs should read the numbers, as the wording may change.",
            "",
            "The call is cheap enough to poll: it reads counters that RocksDB keeps",
            "up to date, and walks the list of the table files in memory for two",
            "of them."
          ],
      tags = ["Network"],
      operationId = "getDbStats",
      success = Just "The state of the database.",
      notFound = Nothing,
      errors = [],
      answers =
        [ ( 200,
            Right
              "{\"families\":[{\"name\":\"default\",\"memtable-bytes\":4194304,\"table-reader-bytes\":1048576,\
              \\"immutable-memtables\":0,\"pending-compaction-bytes\":0,\"live-data-bytes\":52428800,\"sst-file\
              \-bytes\":54525952,\"files-per-level\":[1,3,8],\"estimated-keys\":410000,\"text\":\"Column family\
              \ default: its files hold 0.1 GB, 0.1 GB of them live data.\"},{\"name\":\"tx\",\"memtable-bytes\
              \\":67108864,\"table-reader-bytes\":9437184,\"immutable-memtables\":0,\"pending-compaction-bytes\
              \\":0,\"live-data-bytes\":120000000000,\"sst-file-bytes\":124000000000,\"files-per-level\":[2,4,1\
              \2,40,310],\"estimated-keys\":1500000000,\"text\":\"Column family tx: its files hold 124.0 GB, 12\
              \0.0 GB of them live data.\"}],\"total\":{\"memtable-bytes\":71303168,\"table-reader-bytes\":1048\
              \5760,\"immutable-memtables\":0,\"pending-compaction-bytes\":0,\"live-data-bytes\":120052428800,\
              \\"sst-file-bytes\":124054525952,\"table-files\":380,\"estimated-keys\":1500410000,\"memory-bytes\
              \\":8081788928,\"text\":\"Every column family together: 380 table files holding 124.1 GB, 120.1 GB \
              \of them live data; memtables, table readers and the block cache use 8.1 GB.\"},\"block-cache\":{\"capac\
              \ity-bytes\":8589934592,\"usage-bytes\":8000000000,\"pinned-bytes\":10485760,\"text\":\"The block cache ho\
              \lds 8.0 GB of its 8.6 GB.\"},\"running-compactions\":1,\"running-flushes\":0,\"write-stopped\":f\
              \alse,\"delayed-write-rate-bytes-per-second\":0,\"background-errors\":0,\"open-files-limit\":\"un\
              \limited\",\"text\":\"RocksDB writes at full speed. 1 compaction running.\"}"
          )
        ]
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

-- | The parameter @height@ (query).
heightParamDoc :: ParamText
heightParamDoc =
  ParamText
    { about =
        prose
          [ "Where the page starts: a transaction id (included), a block hash, a block",
            "height (transactions confirmed at or below it), or a Unix time (the last",
            "block at or before it). Numbers up to 1,230,768,000 are heights, larger ones",
            "times. Unconfirmed transactions come first in every list, and a page that",
            "starts at a height, a block or a time has none of them, even when the height",
            "is above the best block.",
            "",
            "To get the next page, pass the id of the last transaction you received here,",
            "with `offset=1`. See *Paging* at the top for why this is better than a large",
            "offset."
          ]
    }

-- | The parameter @offset@ (query).
offsetParamDoc :: ParamText
offsetParamDoc =
  ParamText
    { about =
        prose
          [ "How many items to skip after the start. Above the server's maximum,",
            "50,000, the request fails with 400; use `height` to go further back."
          ]
    }

-- | The parameter @limit@ (query).
limitParamDoc :: ParamText
limitParamDoc =
  ParamText
    { about =
        prose
          [ "How many items to return at most. Without it, the server's default,",
            "100. `0` asks for the server's maximum. A",
            "larger number is lowered to the maximum rather than refused. See *Paging* at",
            "the top."
          ]
    }

-- | The parameter @addresses@ (query).
addressesParamDoc :: ParamText
addressesParamDoc =
  ParamText
    { about =
        prose
          [ "Addresses, separated by commas. Every address must be valid: one that is not",
            "fails the whole request with 400, rather than giving an answer that silently",
            "leaves it out."
          ]
    }

-- | The parameter @protect@ (query) of @POST \/transactions@.
protectParamDoc :: ParamText
protectParamDoc =
  ParamText
    { about =
        prose
          [ "`true` to refuse a transaction that would make or leave a coin on an address",
            "whose key is shown; exactly `true` or `false`. Without it, the transaction",
            "is sent as it is."
          ]
    }

-- | The parameter @exempt@ (query) of @POST \/transactions@.
exemptParamDoc :: ParamText
exemptParamDoc =
  ParamText
    { about =
        prose
          [ "Addresses, separated by commas, that no rule of `protect=true` looks at:",
            "those that are not the wallet's own, such as its payees. At most 500, and",
            "only with `protect=true`. Listing one's own address turns its protection off."
          ]
    }

-- | The parameter @notx@ (query).
notxParamDoc :: ParamText
notxParamDoc =
  ParamText
    { about =
        prose
          [ "Leave out the transaction ids, except the first (the coinbase). A block can",
            "have thousands of transactions, and pages that list blocks rarely need them."
          ]
    }

-- | The parameter @block@ (path).
blockParamDoc :: ParamText
blockParamDoc =
  ParamText
    { about = "A block hash in hexadecimal."
    }

-- | The parameter @blocks@ (query).
blocksParamDoc :: ParamText
blocksParamDoc =
  ParamText
    { about = "Block hashes in hexadecimal, separated by commas."
    }

-- | The parameter @height@ (path).
blockHeightParamDoc :: ParamText
blockHeightParamDoc =
  ParamText
    { about = "A block height. The first block is at height 0."
    }

-- | The parameter @time@ (path).
timeParamDoc :: ParamText
timeParamDoc =
  ParamText
    { about = "A Unix timestamp, in seconds."
    }

-- | The parameter @heights@ (query).
blockHeightsParamDoc :: ParamText
blockHeightsParamDoc =
  ParamText
    { about = "Block heights, separated by commas."
    }

-- | The parameter @txid@ (path).
txidParamDoc :: ParamText
txidParamDoc =
  ParamText
    { about = "A transaction id in hexadecimal."
    }

-- | The parameter @txids@ (query).
txidsParamDoc :: ParamText
txidsParamDoc =
  ParamText
    { about = "Transaction ids in hexadecimal, separated by commas."
    }

-- | The parameter @id@ (path).
getDoubleSpendProofIdDoc :: ParamText
getDoubleSpendProofIdDoc =
  ParamText
    { about = "The id of the proof, or of the transaction it is attached to."
    }

-- | The parameter @after@ (query).
getEventStreamAfterDoc :: ParamText
getEventStreamAfterDoc =
  ParamText
    { about =
        prose
          [ "Hash of the last event heard, a block or a transaction: the stream",
            "starts with what came after it."
          ]
    }

-- | The parameter @quiet@ (query).
getEventStreamQuietDoc :: ParamText
getEventStreamQuietDoc =
  ParamText
    { about = "`true` to hear of blocks alone, until something is watched."
    }

-- | The parameter @addresses@ (query).
getEventStreamAddressesDoc :: ParamText
getEventStreamAddressesDoc =
  ParamText
    { about = "Addresses to watch from the start, separated by commas."
    }

-- | The parameter @xpub@ (query).
getEventStreamXpubDoc :: ParamText
getEventStreamXpubDoc =
  ParamText
    { about = "Extended public key to watch from the start."
    }

-- | The parameter @derive@ (query).
getEventStreamDeriveDoc :: ParamText
getEventStreamDeriveDoc =
  ParamText
    { about =
        prose
          [ "Types of the addresses of `xpub`: `legacy`, `compat`, `segwit` or",
            "`taproot`, one or several separated by commas. `legacy` when left out. On a",
            "network without SegWit, such as Bitcoin Cash, every type is the",
            "legacy one, and the key is watched once."
          ]
    }

-- | The parameter @filter@ (query).
getEventStreamFilterDoc :: ParamText
getEventStreamFilterDoc =
  ParamText
    { about =
        prose
          [ "Bloom filter to start with, in hex. `functions`, `tweak` and",
            "`flags` are all required with it: a filter lacking one is refused."
          ]
    }

-- | The parameter @functions@ (query).
getEventStreamFunctionsDoc :: ParamText
getEventStreamFunctionsDoc =
  ParamText
    { about = "Number of hash functions of `filter`."
    }

-- | The parameter @tweak@ (query).
getEventStreamTweakDoc :: ParamText
getEventStreamTweakDoc =
  ParamText
    { about = "Tweak of `filter`."
    }

-- | The parameter @flags@ (query).
getEventStreamFlagsDoc :: ParamText
getEventStreamFlagsDoc =
  ParamText
    { about = "Flags of `filter`."
    }

-- | The parameter @category@ (path).
categoryParamDoc :: ParamText
categoryParamDoc =
  ParamText
    { about =
        prose
          [ "A category of tokens of Bitcoin Cash: the id of the transaction whose output",
            "0 created it, in hexadecimal."
          ]
    }

-- | The parameter @xpub@ (path).
xpubParamDoc :: ParamText
xpubParamDoc =
  ParamText
    { about =
        prose
          [ "An extended public key of the network of the server: `xpub` on BTC and BCH,",
            "`tpub` on test networks. Keys that wallets export as `ypub` or `zpub` are",
            "not accepted; export them as `xpub` and say the kind of address with",
            "`derive`."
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
            "  BCH. `normal` is accepted as another name for it;",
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
            "same answer as `legacy` or no parameter, from the same entry of the cache."
          ]
    }
