{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Store.Api.Json.Binfo
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The JSON of the API of Haskoin Store that is compatible with
-- Blockchain.info, as codecs of warpy: the types of "Haskoin.Store.Data"
-- whose names start with @Binfo@, each with its existing encoder and parser
-- and a schema written beside them.
--
-- It is a module of its own, apart from "Haskoin.Store.Api.Json", because
-- it is a second API with its own conventions (snake-case fields, numbers
-- for short transaction ids, amounts in hexadecimal) that a reader looks
-- up apart, and because the two together would make one module of a
-- thousand lines. The rules of that module hold here: the bytes are those
-- of the old encoders, and each schema is as tight as is true of what they
-- write, held to them by a property in the specs.
--
-- The types of Blockchain.info that are only read from requests
-- (@BinfoBlockId@, @BinfoFilter@, @BinfoDate@ and @BinfoAddr@) have no
-- JSON and no codec here.
module Haskoin.Store.Api.Json.Binfo
  ( binfoTxIdJson,
    binfoMultiAddrJson,
    binfoRawAddrJson,
    binfoShortBalJson,
    binfoBalanceJson,
    binfoBalancesJson,
    binfoWalletJson,
    binfoUnspentJson,
    binfoUnspentsJson,
    binfoBlockJson,
    binfoBlocksJson,
    binfoTxJson,
    binfoTxsJson,
    binfoTxInputJson,
    binfoTxOutputJson,
    binfoSpenderJson,
    binfoXPubPathJson,
    binfoInfoJson,
    binfoBlockInfoJson,
    binfoRateJson,
    binfoHistoryJson,
    binfoTickerJson,
    binfoSymbolJson,
    binfoHeaderJson,
    binfoMempoolJson,
    binfoBlockInfosJson,
  )
where

import Data.Aeson (Value (..))
import Data.Text (Text)
import Haskoin.Network.Data (Network)
import Haskoin.Store.Api.Json
  ( addressPattern,
    addressSchema,
    blockHashSchema,
    derivationPathPattern,
    hashSchema,
    hexSchema,
    int32Schema,
    int64Schema,
    txHashSchema,
    word32Schema,
    word64Schema,
    xPubSchema,
  )
import Haskoin.Store.Data
  ( BinfoBalance,
    BinfoBlock,
    BinfoBlockInfo,
    BinfoBlockInfos,
    BinfoHeader,
    BinfoHistory,
    BinfoInfo,
    BinfoMempool,
    BinfoMultiAddr,
    BinfoRate,
    BinfoRawAddr,
    BinfoShortBal,
    BinfoSpender,
    BinfoSymbol,
    BinfoTicker,
    BinfoTx,
    BinfoTxId,
    BinfoTxInput,
    BinfoTxOutput,
    BinfoUnspent,
    BinfoUnspents,
    BinfoWallet,
    BinfoXPubPath,
  )
import Haskoin.Util (MarshalJSON (..))
import Warpy.Json (Json (..), aeson, jsonOf)
import Warpy.Schema
  ( Field,
    Schema,
    anyOf,
    array,
    boolean,
    constant,
    described,
    matching,
    field,
    hexString,
    integerBetween,
    lengthBetween,
    nullable,
    number,
    object,
    optionalField,
    string,
  )

-- | A codec of the 'MarshalJSON' functions of a type, for a network.
marshalled :: (MarshalJSON Network a) => Text -> Schema -> Network -> Json a
marshalled n s net = jsonOf n s (marshalEncoding net) (unmarshalValue net)

-- | A transaction as Blockchain.info names it: by its hash, or by a short
-- number made of the first bits of the hash.
binfoTxIdJson :: Json BinfoTxId
binfoTxIdJson =
  aeson "BinfoTxId" $
    described "A transaction id, or its short number" (anyOf [txHashSchema, word64Schema])

-- | The answer of @\/blockchain\/multiaddr@. @cash_addr@ is written, and
-- true, only when the addresses are in CashAddr; without it, on every
-- network of Bitcoin Cash, they are in the legacy form of Base58. Both are
-- strings to the schema.
binfoMultiAddrJson :: Network -> Json BinfoMultiAddr
binfoMultiAddrJson net =
  marshalled "BinfoMultiAddr" schema net
  where
    schema =
      object
        [ field "addresses" (array (binfoBalanceJson net).schema),
          field "wallet" binfoWalletJson.schema,
          field "txs" (array (binfoTxJson net).schema),
          field "info" binfoInfoJson.schema,
          field "recommend_include_fee" boolean,
          optionalField "cash_addr" (constant (Bool True))
        ]

-- | The answer of @\/blockchain\/rawaddr\/:addr@: @hash160@ is @null@ for
-- an extended public key, and for an address that pays to no hash of 160
-- bits.
binfoRawAddrJson :: Network -> Json BinfoRawAddr
binfoRawAddrJson net =
  marshalled "BinfoRawAddr" schema net
  where
    schema =
      object
        [ field "hash160" (nullable (hexString (Just 40))),
          field "address" (described "An address, or an extended public key" (matching addressPattern string)),
          field "n_tx" word64Schema,
          field "n_unredeemed" word64Schema,
          field "total_received" word64Schema,
          field "total_sent" int64Schema,
          field "final_balance" word64Schema,
          field "txs" (array (binfoTxJson net).schema)
        ]

-- | A balance of @\/blockchain\/balance@.
binfoShortBalJson :: Json BinfoShortBal
binfoShortBalJson =
  aeson "BinfoShortBal" $
    object
      [ field "final_balance" word64Schema,
        field "n_tx" word64Schema,
        field "total_received" word64Schema
      ]

-- | The balance of an address, or of an extended public key with its last
-- indices, in @\/blockchain\/multiaddr@.
binfoBalanceJson :: Network -> Json BinfoBalance
binfoBalanceJson =
  marshalled "BinfoBalance" $
    anyOf
      [ described "An address" (object (field "address" addressSchema : amounts)),
        described "An extended public key" . object $
          [ field "address" xPubSchema,
            field "change_index" word32Schema,
            field "account_index" word32Schema
          ]
            <> amounts
      ]
  where
    amounts =
      [ field "final_balance" word64Schema,
        field "n_tx" word64Schema,
        field "total_received" word64Schema,
        field "total_sent" word64Schema
      ]

-- | A list of balances, a JSON array.
binfoBalancesJson :: Network -> Json [BinfoBalance]
binfoBalancesJson net = marshalled "BinfoBalances" (array (binfoBalanceJson net).schema) net

-- | The totals of every address and key of @\/blockchain\/multiaddr@.
binfoWalletJson :: Json BinfoWallet
binfoWalletJson =
  aeson "BinfoWallet" $
    object
      [ field "final_balance" word64Schema,
        field "n_tx" word64Schema,
        field "n_tx_filtered" word64Schema,
        field "total_received" word64Schema,
        field "total_sent" word64Schema
      ]

-- | An unspent output of @\/blockchain\/unspent@; @value_hex@ is the amount
-- in big-endian hexadecimal without leading zeros, as Blockchain.info writes
-- it, and @tx_hash@ the transaction id in its byte order.
binfoUnspentJson :: Network -> Json BinfoUnspent
binfoUnspentJson net =
  marshalled "BinfoUnspent" schema net
  where
    schema =
      object
        [ field "tx_hash_big_endian" txHashSchema,
          field "tx_hash" (described "The transaction id, its bytes in their order" hashSchema),
          field "tx_output_n" word32Schema,
          field "script" hexSchema,
          field "value" word64Schema,
          field "value_hex" (lengthBetween (Just 2) (Just 18) hexSchema),
          field "confirmations" int32Schema,
          field "tx_index" binfoTxIdJson.schema,
          optionalField "xpub" (binfoXPubPathJson net).schema
        ]

-- | The answer of @\/blockchain\/unspent@; @notice@ is always empty.
binfoUnspentsJson :: Network -> Json BinfoUnspents
binfoUnspentsJson net =
  marshalled
    "BinfoUnspents"
    (object [field "notice" (constant (String "")), field "unspent_outputs" (array (binfoUnspentJson net).schema)])
    net

-- | A block in the format of Blockchain.info.
binfoBlockJson :: Network -> Json BinfoBlock
binfoBlockJson net =
  marshalled "BinfoBlock" schema net
  where
    schema =
      object
        [ field "hash" blockHashSchema,
          field "ver" word32Schema,
          field "prev_block" blockHashSchema,
          field "mrkl_root" (described "The Merkle root of the transactions" hashSchema),
          field "time" word32Schema,
          field "bits" word32Schema,
          field "next_block" (array blockHashSchema),
          field "fee" word64Schema,
          field "nonce" word32Schema,
          field "n_tx" word32Schema,
          field "size" word32Schema,
          field "block_index" word32Schema,
          field "main_chain" boolean,
          field "height" word32Schema,
          field "weight" word32Schema,
          field "tx" (array (binfoTxJson net).schema)
        ]

-- | Blocks under @blocks@, as a list of blocks is written.
binfoBlocksJson :: Network -> Json [BinfoBlock]
binfoBlocksJson net = marshalled "BinfoBlocks" (object [field "blocks" (array (binfoBlockJson net).schema)]) net

-- | A transaction in the format of Blockchain.info. @result@ and
-- @balance@, the change of the balance of the addresses asked about and the
-- balance after it, are written together or not at all; @rbf@ is written,
-- and true, only for a transaction that can be replaced.
binfoTxJson :: Network -> Json BinfoTx
binfoTxJson net =
  marshalled "BinfoTx" schema net
  where
    schema =
      anyOf
        [ described "A transaction" (object (base <> rbf)),
          described "A transaction, with how it changed the balance asked about" $
            object (base <> [field "result" int64Schema, field "balance" int64Schema] <> rbf)
        ]
    rbf = [optionalField "rbf" (constant (Bool True))]
    base :: [Field]
    base =
      [ field "hash" txHashSchema,
        field "ver" word32Schema,
        field "vin_sz" word32Schema,
        field "vout_sz" word32Schema,
        field "size" word32Schema,
        field "weight" word32Schema,
        field "fee" word64Schema,
        field "relayed_by" string,
        field "lock_time" word32Schema,
        field "tx_index" binfoTxIdJson.schema,
        field "double_spend" boolean,
        field "time" word64Schema,
        field "block_index" (nullable word32Schema),
        field "block_height" (nullable word32Schema),
        field "inputs" (array (binfoTxInputJson net).schema),
        field "out" (array (binfoTxOutputJson net).schema)
      ]

-- | A list of transactions, a JSON array.
binfoTxsJson :: Network -> Json [BinfoTx]
binfoTxsJson net = marshalled "BinfoTxs" (array (binfoTxJson net).schema) net

-- | An input, with the output that it spends; @witness@ is the serialized
-- witness stack.
binfoTxInputJson :: Network -> Json BinfoTxInput
binfoTxInputJson net =
  marshalled "BinfoTxInput" schema net
  where
    schema =
      object
        [ field "sequence" word32Schema,
          field "witness" hexSchema,
          field "script" hexSchema,
          field "index" word32Schema,
          field "prev_out" (binfoTxOutputJson net).schema
        ]

-- | An output; @addr@ is left out for an output without an address, and
-- @xpub@ for one whose address belongs to no key asked about.
binfoTxOutputJson :: Network -> Json BinfoTxOutput
binfoTxOutputJson net =
  marshalled "BinfoTxOutput" schema net
  where
    schema =
      object
        [ field "type" (integerBetween (Just (toInteger (minBound :: Int))) (Just (toInteger (maxBound :: Int)))),
          field "spent" boolean,
          field "value" word64Schema,
          field "spending_outpoints" (array binfoSpenderJson.schema),
          field "n" word32Schema,
          field "tx_index" binfoTxIdJson.schema,
          field "script" hexSchema,
          optionalField "addr" addressSchema,
          optionalField "xpub" (binfoXPubPathJson net).schema
        ]

-- | An input that spends an output.
binfoSpenderJson :: Json BinfoSpender
binfoSpenderJson =
  aeson "BinfoSpender" (object [field "tx_index" binfoTxIdJson.schema, field "n" word32Schema])

-- | The extended public key that an address belongs to, and its path, such
-- as @M\/0\/3@.
binfoXPubPathJson :: Network -> Json BinfoXPubPath
binfoXPubPathJson =
  marshalled "BinfoXPubPath" $
    object
      [ field "m" xPubSchema,
        field "path" (described "The path below the key: M/0/3" (matching derivationPathPattern string))
      ]

-- | The chain and the prices in @\/blockchain\/multiaddr@.
binfoInfoJson :: Json BinfoInfo
binfoInfoJson =
  aeson "BinfoInfo" $
    object
      [ field "nconnected" word32Schema,
        field "conversion" number,
        field "symbol_local" binfoSymbolJson.schema,
        field "symbol_btc" binfoSymbolJson.schema,
        field "latest_block" binfoBlockInfoJson.schema
      ]

-- | A block, in short.
binfoBlockInfoJson :: Json BinfoBlockInfo
binfoBlockInfoJson =
  aeson "BinfoBlockInfo" $
    object
      [ field "hash" blockHashSchema,
        field "height" word32Schema,
        field "time" word32Schema,
        field "block_index" word32Schema
      ]

-- | A price of the coin at a time, from the price service.
binfoRateJson :: Json BinfoRate
binfoRateJson =
  aeson "BinfoRate" $
    object [field "timestamp" word64Schema, field "price" number, field "volume24h" number]

-- | An entry of @\/blockchain\/export-history@. The store writes @sent@ or
-- @received@ in @type@; the type of the field allows any text, and so does
-- the schema.
binfoHistoryJson :: Json BinfoHistory
binfoHistoryJson =
  aeson "BinfoHistory" $
    object
      [ field "date" (described "The date, as YYYY-MM-DD" string),
        field "time" (described "The time of day" string),
        field "type" (described "sent or received" string),
        field "amount" number,
        field "value_then" number,
        field "value_now" number,
        field "exchange_rate_then" number,
        field "tx" txHashSchema,
        field "fee" number
      ]

-- | The price of the coin in a currency, from the ticker service.
binfoTickerJson :: Json BinfoTicker
binfoTickerJson =
  aeson "BinfoTicker" $
    object
      [ field "symbol" string,
        field "sell" number,
        field "buy" number,
        field "last" number,
        field "15m" number
      ]

-- | A currency.
binfoSymbolJson :: Json BinfoSymbol
binfoSymbolJson =
  aeson "BinfoSymbol" $
    object
      [ field "code" string,
        field "symbol" string,
        field "name" string,
        field "conversion" number,
        field "symbolAppearsAfter" boolean,
        field "local" boolean
      ]

-- | A block header, with the ids of its transactions.
binfoHeaderJson :: Json BinfoHeader
binfoHeaderJson =
  aeson "BinfoHeader" $
    object
      [ field "hash" blockHashSchema,
        field "time" word32Schema,
        field "block_index" word32Schema,
        field "height" word32Schema,
        field "txIndexes" (array binfoTxIdJson.schema)
      ]

-- | The answer of @\/blockchain\/unconfirmed-transactions@.
binfoMempoolJson :: Network -> Json BinfoMempool
binfoMempoolJson net = marshalled "BinfoMempool" (object [field "txs" (array (binfoTxJson net).schema)]) net

-- | Blocks in short, under @blocks@.
binfoBlockInfosJson :: Json BinfoBlockInfos
binfoBlockInfosJson = aeson "BinfoBlockInfos" (object [field "blocks" (array binfoBlockInfoJson.schema)])
