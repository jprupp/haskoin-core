{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Store.Api.Docs
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The words of the documentation of the API of Haskoin Store, moved out of
-- its hand-written @swagger.yaml@ into values: what the file says of the
-- API as a whole ('storeInfo'), of each operation (the type t'OpDoc', in
-- "Haskoin.Store.Api.Docs.Native" and "Haskoin.Store.Api.Docs.Binfo") and
-- of each parameter (the type t'ParamText'), and the functions that put them on the
-- endpoint values ('documented', 'explained').
--
-- = Why the words are apart from the endpoints
--
-- An endpoint value says what goes on the wire; its words are long prose,
-- some forty lines for an endpoint. Kept in the modules of the endpoints
-- they would hide them; kept here, in the order and layout of the file they
-- came from, they are read as the documentation they are, and an endpoint
-- names its words in one line.
--
-- = Examples are values
--
-- The examples of answers of @swagger.yaml@ are JSON, written for one
-- network or another (CashAddr on Bitcoin Cash, Bech32 on Bitcoin). An
-- endpoint takes them as values of its output ('Warpy.Endpoint.exampleAnswers'),
-- read with its own response, so that the documentation shows each as the
-- server would write it. An example that the endpoint of a network cannot
-- read, such as an address of the other chain, is left out of the
-- documentation of that network; 'answerProblems' says which, and the
-- specs hold that each example is read on one network at least. The
-- examples of parameters are read with their codecs in the same way.
module Haskoin.Store.Api.Docs
  ( -- * The words of an operation
    OpDoc (..),
    documented,
    postedAs,
    answerProblems,

    -- * The words of a parameter
    ParamText (..),
    explained,

    -- * The API as a whole
    storeInfo,
  )
where

import Data.ByteString.Lazy qualified as L
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Haskoin.Store.Api.Errors (ApiError (..), storeErrors)
import Haskoin.Store.Data (Except (..))
import Network.HTTP.Types (mkStatus)
import Warpy.Codec (Codec (..), withCodecExamples)
import Warpy.Endpoint (Endpoint (..), documentError, exampleAnswers)
import Warpy.Endpoint qualified as E
import Warpy.OpenApi (Contact (..), Info (..), License (..))
import Warpy.Request (Request, doc)
import Warpy.Response (Response (..))

-- | What the documentation says of an operation: its summary, description
-- and tags, the name of the operation, what a 404 means for it, and
-- examples of its answers.
data OpDoc = OpDoc
  { summary :: !Text,
    -- | in CommonMark
    description :: !(Maybe Text),
    tags :: ![Text],
    operationId :: !Text,
    -- | what a 404 means here, if the operation answers one
    notFound :: !(Maybe Text),
    -- | examples of answers: the status, and the body, as text for a
    -- response of text ('Left') or as JSON ('Right')
    answers :: ![(Int, Either Text Text)]
  }

-- | What the documentation says of a parameter: what it is for, and
-- examples of its text.
data ParamText = ParamText
  { -- | in CommonMark
    about :: !Text,
    exampleTexts :: ![Text]
  }

-- | Put the words of an operation on its endpoint: the summary,
-- description, tags and name of the operation, the meaning of its 404, and
-- the examples of its answers that it reads.
documented :: OpDoc -> Endpoint i o -> Endpoint i o
documented d e =
  missing . exampleAnswers [x | Right x <- map (answerOf e) d.answers] $
    e {E.summary = d.summary, E.description = d.description, E.tags = d.tags, E.operationId = Just d.operationId}
  where
    missing = maybe id (\m -> documentError storeErrors m (ApiExcept ThingNotFound)) d.notFound

-- | An endpoint also answered under @POST@, with its parameters in a form,
-- whose operation under @POST@ the documentation names and describes as an
-- operation of its own, as the store's @swagger.yaml@ did
-- ('Warpy.Endpoint.alsoPostAs').
postedAs :: OpDoc -> Endpoint i o -> Endpoint i o
postedAs d = E.alsoPostAs d.operationId d.summary d.description

-- | The examples of an operation that its endpoint does not read, with
-- why: none, for the endpoint of the network that they were written for.
answerProblems :: OpDoc -> Endpoint i o -> [Text]
answerProblems d e = [why | Left why <- map (answerOf e) d.answers]

-- | An example of an answer, read with the response of the endpoint.
answerOf :: Endpoint i o -> (Int, Either Text Text) -> Either Text o
answerOf e (st, body) =
  case e.response.receive (mkStatus st "") (Just contentType) (L.fromStrict (TE.encodeUtf8 text)) of
    Nothing -> Left (T.pack (show st) <> ": not an answer of the endpoint")
    Just (Left why) -> Left (T.pack (show st) <> ": " <> why)
    Just (Right x) -> Right x
  where
    (contentType, text) = either ("text/plain; charset=utf-8",) ("application/json",) body

-- | A parameter with its words: what it is for, and the examples of its
-- text that its codec reads, in place of the codec's own if there are any.
explained :: ParamText -> (Codec a -> Request i b) -> Codec a -> Request i b
explained p piece c = doc (T.strip p.about) (piece examples)
  where
    examples = case [x | Right x <- map c.parse p.exampleTexts] of
      [] -> c
      xs -> withCodecExamples xs c

-- | What the documentation of the API says of it as a whole, from the
-- top of the store's @swagger.yaml@: its title, version, description,
-- contact, licence, the server relative to the file, and its tags with
-- what each means, in the order the page shows them.
storeInfo :: Info
storeInfo =
  Info
    { title = "Haskoin",
      version = "2.0.0",
      description =
        Just $
          T.unlines
            [ "Haskoin Store indexes the Bitcoin (BTC) and Bitcoin Cash (BCH) block chains",
              "and answers the questions that a node cannot answer on its own: what is the",
              "balance of this address, which transactions belong to this wallet, which",
              "outputs can it spend. It follows a Bitcoin Core or Bitcoin Cash Node that",
              "the operator runs, keeps its indices up to date with every block and every",
              "unconfirmed transaction of that node, and serves them here. It takes no part",
              "in the peer-to-peer network: the node does that.",
              "",
              "Every Haskoin Store serves this reference about itself, at its root, and",
              "the requests it describes go to the server that served it: the reference",
              "always matches the version of the server in front of you.",
              "",
              "## The basics",
              "",
              "- **Amounts** of coins are whole numbers of satoshis (1 coin is 100,000,000",
              "  satoshis), never decimal numbers of coins: floating-point numbers cannot",
              "  hold every satoshi amount exactly, and a balance that is off by one",
              "  satoshi is a bug that is hard to find. Only prices in other currencies,",
              "  in the Blockchain.info endpoints, are decimal.",
              "- **Hashes** of blocks and transactions are hexadecimal, in the byte order",
              "  that nodes and block explorers display, so they can be copied between them",
              "  and this API.",
              "- **Scripts and serialized data** are hexadecimal.",
              "- **Times** are Unix timestamps, in seconds.",
              "- **Addresses** are written as the network writes them: Base58 or Bech32 on",
              "  BTC, CashAddr on BCH.",
              "",
              "## Lists are newest first",
              "",
              "Every list of transactions or unspent outputs starts with the newest:",
              "unconfirmed transactions first, by the time their node took them into its",
              "mempool, then confirmed ones, from the highest block down, and within a block from the last",
              "transaction to the first.",
              "",
              "This is the order in which wallets and explorers show activity, and the",
              "database is laid out in that order, so the first page of any list is a single",
              "lookup however long the history is.",
              "",
              "## Paging",
              "",
              "Lists take three parameters:",
              "",
              "- `limit`: how many items to return. Without it the server returns its",
              "  default number (100, unless the operator changed it). There is a maximum,",
              "  lower for lists of full transactions, which are much larger; `limit=0`",
              "  asks for that maximum.",
              "- `height`: where the page starts. It can be:",
              "  - a **transaction id**: the page starts at that transaction, which is",
              "    included;",
              "  - a **block hash**: the page starts at that block;",
              "  - a **block height**: the page starts at transactions confirmed at or below",
              "    that height;",
              "  - a **Unix time**: the page starts at the last block mined at or before",
              "    that time.",
              "",
              "  Numbers up to 1,230,768,000 are heights and larger ones are times. That",
              "  number is midnight on 1 January 2009, before the first block, so no time",
              "  of a block is mistaken for a height, and no chain will reach that height.",
              "- `offset`: how many items to skip after the start. The server has a",
              "  maximum (50,000, unless the operator changed it).",
              "",
              "**To get the next page, pass the id of the last transaction you received as",
              "`height`, and `offset=1` to skip it.** An offset counts from the newest item,",
              "so every new transaction shifts every page by one, and a deep offset makes the",
              "server step over all the items before it. A transaction id is a fixed point:",
              "pages do not shift, and the server finds the start with one lookup however",
              "far back it is. The maximum offset is there because deep offsets are slow.",
              "",
              "## Formats",
              "",
              "- **JSON**, without spaces, to keep responses small. Pipe it through a",
              "  tool such as `jq` to read it indented.",
              "",
              "Endpoints that end in `/raw` return data serialized as in the Bitcoin",
              "protocol, in hexadecimal inside JSON (`{\"result\": \"0100…\"}`).",
              "",
              "## Parameters are checked",
              "",
              "Every endpoint lists the parameters it accepts, and refuses a request with",
              "any other, with 400 and a message that names it:",
              "",
              "```json",
              "{\"error\": \"user-error\", \"message\": \"Unknown parameter: limt\"}",
              "```",
              "",
              "A value that the endpoint cannot read is refused the same way, such as",
              "`limit=ten`, `notx=yes` or `derive=Legacy`. Without this, a misspelt",
              "parameter or a value the server does not understand would be ignored, and",
              "the client would get an answer to a question it did not ask, with nothing",
              "to tell it so. Requests are checked before anything is done, so a refused",
              "request has no effect.",
              "",
              "One thing is not refused, because it is not a mistake: a `limit` above the",
              "server's maximum is lowered to it, as a client cannot know the maximum of",
              "every server. Names of parameters are case-sensitive.",
              "",
              "## Errors",
              "",
              "An error is a JSON object with a stable `error` code, for programs, and a",
              "`message`, for people:",
              "",
              "```json",
              "{\"error\": \"user-error\", \"message\": \"Invalid value for parameter limit: ten\"}",
              "```",
              "",
              "| Status | `error` | When |",
              "| --- | --- | --- |",
              "| 400 | `user-error`, `bad-request` | A parameter or the body is wrong; the message says wh\
               \ich. |",
              "| 404 | `not-found-or-invalid-arg` | The thing does not exist, or a value in the path is no\
               \t valid. |",
              "| 409 | `multiple-tx-index` | A short transaction number matches several transactions. |",
              "| 410 | `replaced` | A transaction asked for by its id was replaced by one that a block con\
               \firmed; `replaced-by` and `height` say which and where. |",
              "| 413 | `request-too-large` | The body of `POST /transactions` is longer than a transaction\
               \ can be. |",
              "| 429 | `server-busy` | A wallet asked for is not in the cache yet, and the server cannot h\
               \ave it there soon. Try again after the seconds of its `Retry-After` header. Any endpoint of\
               \ wallets may answer it; `/events` only for an `xpub` to watch. |",
              "| 429 | `server-busy` | The server has more long requests (lists, whole blocks, wallets) th\
               \an it can answer now. Try again after a second, or ask another server. |",
              "| 500 | `server-error` | Something went wrong on the server; it is logged there. |",
              "| 503 | `server-error` | Reading a wallet into the cache failed; ask again after a second. |",
              "| 503 | | From `/health`: the server is not ready. |",
              "| 503 | `behind-fleet` | The server is not synchronized with its fleet: it does not have th\
               \e block to answer from yet, or cannot reach its Redis. Another server of the fleet may have\
               \ it. |",
              "",
              "A value in the path that does not parse, such as a misspelt address, gives",
              "404 rather than 400. Paths are matched by the shape of what is in them, and",
              "a segment that does not parse may belong to another endpoint (`/block/best`",
              "and `/block/{block}` share a prefix), so the server tries the others, and",
              "when none matches it answers that there is nothing there. Query parameters",
              "are not ambiguous, so a bad one gives 400, with its name in the message.",
              "",
              "A 409 comes only from the Blockchain.info endpoints, which can name a",
              "transaction by a short number; the error lists the matching ids in `txids`.",
              "",
              "The code `server-timeout` is part of the format, for clients that decode",
              "it, but this version of the server does not send it.",
              "",
              "## Unconfirmed transactions",
              "",
              "The mempool is indexed like the chain. A payment shows up in balances and",
              "histories as soon as the node that this server follows has it in its",
              "mempool, with `\"block\": {\"mempool\": <time>}` instead of a block height: the",
              "time at which the node took it into its mempool, by the node's clock, the",
              "same on every server that follows that node. The mempool of the server",
              "mirrors the node's: the node judges every transaction, and the server holds",
              "what the node holds, a moment later.",
              "",
              "A transaction can leave the mempool without being confirmed: when a block",
              "confirms another transaction that spends the same coins, when a",
              "replacement that pays a higher fee arrives (replace-by-fee), or when the",
              "node lets it go for its own reasons, such as a full mempool or a transaction",
              "that has waited too long. It is then removed from every balance and history,",
              "together with any transaction that spends its outputs. It is no longer in",
              "any answer that lists transactions.",
              "",
              "Fetched by its id, a transaction that a block replaced gives 410, Gone,",
              "for 2016 blocks, with the transaction of the block that replaced it, or",
              "that replaced the unconfirmed transaction whose outputs it spent:",
              "",
              "```json",
              "{\"error\": \"replaced\", \"message\": \"Transaction … was replaced by … in the block at he\
               \ight 977130\",",
              " \"replaced-by\": \"<txid>\", \"height\": 977130}",
              "```",
              "",
              "One that the node let go of because another transaction spent the same",
              "outputs (replaced in the mempool by a higher fee, or a double spend) is",
              "404 while the transaction that replaced it is unconfirmed, as in the",
              "releases before, and 410 as above once a block confirms it, for 2016",
              "blocks after it left the mempool. After those 2016 blocks the answer is",
              "404, as for a transaction the server never saw. If the block is",
              "undone by a reorganisation, so is the 410. The servers of a fleet",
              "answer alike, from what the fleet keeps. Earlier versions answered with",
              "the transaction and `\"deleted\": true`, which clients that did not look at",
              "that field took for a pending payment.",
              "",
              "## Reorganisations",
              "",
              "When the node switches to a chain with more work, the server undoes the",
              "blocks that are no longer in it and applies the new blocks; the",
              "transactions of the undone blocks come back to the mempool if the node",
              "takes them back into its own. Every answer reflects the chain of the node",
              "at the time of the request. Blocks of an abandoned chain keep",
              "answering by hash, with `\"mainchain\": false`.",
              "",
              "## What the server trusts",
              "",
              "The server trusts its node. It does no validation of its own: it takes the",
              "blocks of the best chain of the node, and the transactions of the node's",
              "mempool, as the node gives them, and indexes them. The node, Bitcoin Core on",
              "Bitcoin and Bitcoin Cash Node on Bitcoin Cash, checks the proof of work, the",
              "scripts and every other rule of its chain, and decides what its mempool",
              "holds. The server is as right as the node it follows, and no more: a node",
              "that is wrong, or is on a chain that you do not want, makes the server so.",
              "`node` of `/health` says whether the node answers, whether it has the chain",
              "of the network, and whether the server follows it. For payments where a",
              "mistake would be costly, wait for confirmations, as with any wallet.",
              "",
              "## Extended public keys",
              "",
              "Most wallets are an extended public key (xpub) from which they derive their",
              "addresses. The `/xpub` endpoints answer for all of them at once: the server",
              "derives the receiving chain (`0`) and the change chain (`1`), and looks at",
              "every address up to the last used one of each chain and then a gap of unused",
              "addresses after it (32, unless the operator changed it), and always at least",
              "the first 20 addresses. A payment to an address further away is not seen,",
              "as a wallet that follows BIP 44 with the same gap would not see it either.",
              "",
              "The `derive` parameter says which kind of address the wallet derives. An",
              "xpub does not say it, and the same key gives different addresses for each",
              "kind, so asking for the wrong kind would find nothing, and a wallet would",
              "show its user a zero balance. Instead, when a wallet has no transactions",
              "with the kind asked for but has some with another kind, the server answers",
              "400 with a message that names the right one. A wallet with no transactions",
              "of any kind is new, and gets an empty answer. The check only runs for",
              "wallets that look empty, so it costs nothing for wallets in use.",
              "",
              "On a network without SegWit, such as Bitcoin Cash, there is one kind of",
              "address, and `derive` is taken and ignored: `legacy`, `compat` and",
              "`segwit` all give the legacy addresses of the key, the same answer as",
              "without the parameter. No SegWit address, nested or native, is derived",
              "there. A value that is no kind of address is refused on every network.",
              "",
              "Servers keep wallets ready in a cache, in the Redis that the servers of",
              "a fleet share. A wallet that is not in the cache is read",
              "into it first, once, by one server: the queries that come meanwhile, to",
              "this server or to another that shares the Redis, wait for that one",
              "reading, ten seconds at most by default, and are then answered with it.",
              "When the wallet is not expected to be ready within that time, because",
              "many wallets are waiting or this one is large, or when the wait runs out,",
              "the server answers 429 with `Retry-After`: the seconds after which the",
              "server that reads it expects to have it. Every server that shares the",
              "Redis gives the same number, from that one estimate. The reading goes on",
              "meanwhile, so ask again then. A cached answer is always the same as the",
              "database's at some moment, never parts of two. The caches keep the wallets used most recent\
               \ly and those that take",
              "longest to read. The servers of a fleet share one cache in Redis, and each",
              "answers from it what it would answer from its database at the block that",
              "the fleet answers from.",
              "",
              "## Live updates",
              "",
              "Instead of polling, keep `/events` open: it sends a line for every new block",
              "and every change to the mempool, as a stream of JSON lines or over a",
              "WebSocket. Events carry only the hash; fetch what you need from it.",
              "",
              "The server keeps its last 10,000 events. A client that lost its connection",
              "comes back with `?after=` and the hash of the last event it heard, and gets",
              "what came after it. A client that falls further behind than that is",
              "disconnected, so that a slow client costs the server nothing.",
              "",
              "Over the WebSocket a client can choose the transactions it hears about: by",
              "address, by extended public key, or with a Bloom filter. See `/events`.",
              "",
              "The servers of a fleet all send the same events in the same order: those of",
              "the block and the mempool that the fleet shares, not what each server's own",
              "node saw. A transaction is told when it enters the shared mempool and when",
              "it leaves it unconfirmed, and a block when the fleet has moved to it, which",
              "is when every server can answer about it. A client can therefore reconnect",
              "to another server and ask it about what the first one told.",
              "",
              "## Blockchain.info compatibility",
              "",
              "The endpoints under `/blockchain/` answer like those of Blockchain.info, with",
              "the same parameters, field names and conventions, so that software written",
              "for it can switch by changing its base URL. They are documented here where",
              "they differ or where the original is unclear. An operator may turn them off.",
              "",
              "## Browsers",
              "",
              "Every response has the header `Access-Control-Allow-Origin: *`, so web",
              "applications can call the API directly from a browser. The API needs no",
              "credentials and keeps no sessions, so there is nothing for another site to",
              "abuse. A browser that first asks what it may send, with `OPTIONS`, is told:",
              "`GET`, `HEAD`, `POST` and `DELETE`, with the headers `Accept` and",
              "`Content-Type`.",
              "",
              "## HTTP",
              "",
              "- **`HEAD`** works wherever `GET` does, and answers with the headers alone.",
              "- **Compression.** A request with `Accept-Encoding: gzip` gets its answer",
              "  compressed, in either format. The events are not compressed: they have",
              "  to leave as they happen.",
              "- **Long lists.** The endpoints that take a list of addresses, blocks,",
              "  heights or transactions in a parameter take it under `POST` too, with",
              "  the same parameters in a body of type",
              "  `application/x-www-form-urlencoded`. A URL has room for some hundred",
              "  addresses; a body has no such limit. `/transactions` is the exception:",
              "  `POST` there publishes a transaction.",
              "- **Answers in pieces.** The endpoints that answer with all the",
              "  transactions that the database lists somewhere send them while they",
              "  read them, a hundred at a time, without a `Content-Length`: the first",
              "  arrive while the server reads the last, and the server never holds the",
              "  whole answer. They are the full transactions of addresses and of an",
              "  xpub (`/address/{address}/transactions/full`,",
              "  `/address/transactions/full`, `/xpub/{xpub}/transactions/full`), those",
              "  of a block (`/transactions/block/{block}` and its `/raw`), the raw",
              "  blocks (`/block/.../raw`), and the blocks of the Blockchain.info API",
              "  (`/blockchain/rawblock/{block}`, `/blockchain/block-height/{height}`).",
              "  What can refuse the request is checked before the first byte, so an",
              "  error still comes with its status. Should the server fail after that,",
              "  the response ends before it is complete: treat a response that does",
              "  not end, or JSON that does not parse, as a failure and ask again.",
              "  Lists that the client names itself, such as `/transactions?txids=`,",
              "  are read whole first: what is asked for may not be there.",
              "- **`Vary: Accept-Encoding`** is on every answer, so that a cache keeps",
              "  compressed and plain answers apart.",
              "- **`Retry-After`** is on a 503: one second from a server that is behind",
              "  its fleet or failed to read a wallet into its cache, and five from a",
              "  health check that fails. It is on a 429 too: one second from a server",
              "  that is too busy; for a wallet that is not in the cache yet, it is when",
              "  the server expects to have it there, from the wallets ahead of it and",
              "  how long a wallet takes to read; from a server that another one is",
              "  reading it for, when that one expects to be done.",
              "- **A busy server makes long requests wait** for a moment, and refuses",
              "  with 429 those that it cannot start soon. A request that it started",
              "  is answered in full.",
              "- **The reference itself** is at the root of every server: `/` is this",
              "  page, for the version that the server runs, and `/swagger.yaml` the file",
              "  behind it."
            ],
      contact = Just (Contact (Just "JP Rupp") (Just "https://github.com/jprupp") (Just "jprupp@protonmail.ch")),
      license = Just (License "MIT" (Just "https://github.com/jprupp/haskoin-store/blob/master/LICENSE")),
      servers = ["./"],
      tags =
        [ ("Address",
            T.unlines
              [ "Balances, transactions and unspent outputs of addresses, one at a time or",
                "many at once, and of extended public keys (xpubs), which stand for every",
                "address of a wallet."
              ]),
          ("Transaction",
            T.unlines
              [ "Transactions by id, the transactions of a block, the mempool, and",
                "broadcasting new transactions to the network."
              ]),
          ("Block",
            T.unlines
              [ "Blocks by hash, height or time, the newest blocks, and their serialized",
                "form."
              ]),
          ("Network",
            T.unlines
              [ "The state of the server and of the node it follows: health, and a live",
                "stream of new blocks and transactions."
              ]),
          ("Tokens",
            T.unlines
              [ "The tokens of Bitcoin Cash (CashTokens): what an address holds, and the",
                "holders, transactions and unspent outputs of a category. On Bitcoin there",
                "are no tokens, and these answer with nothing."
              ]),
          ("Blockchain",
            T.unlines
              [ "Endpoints that answer like those of Blockchain.info, for software written",
                "for it. An operator may turn them off, in which case they answer 404."
              ])
        ]
    }
