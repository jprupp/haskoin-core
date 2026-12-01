{-# OPTIONS_GHC -Wall -Wcompat -Wincomplete-uni-patterns -Wincomplete-record-updates -Wredundant-constraints #-}
{-# LANGUAGE PatternSynonyms #-}

-- |
-- Module      : Haskoin.Validation.BitcoinCashNode.Interpreter.Opcode
-- Copyright   : No rights reserved
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The opcodes of Bitcoin Cash Node 29.2.0 as bytes (@opcodetype@ of
-- @script.h@), with the names that the node gives them.
--
-- The interpreter works on bytes, not on t'Haskoin.Script.Common.ScriptOp':
-- the node compares opcodes as numbers (@opcode > OP_16@, @OP_IF <= opcode
-- && opcode <= OP_ENDIF@), and an opcode that is read but not executed
-- must cost nothing more than a byte. Each opcode is a pattern synonym of
-- type 'Word8' that matches and builds that byte. The names are those of
-- the node, and clash with the constructors of
-- "Haskoin.Script.Common": import this module qualified, or apart.
module Haskoin.Validation.BitcoinCashNode.Interpreter.Opcode
  ( -- * Opcodes
    pattern OP_0,
    pattern OP_PUSHDATA1,
    pattern OP_PUSHDATA2,
    pattern OP_PUSHDATA4,
    pattern OP_1NEGATE,
    pattern OP_RESERVED,
    pattern OP_1,
    pattern OP_2,
    pattern OP_3,
    pattern OP_4,
    pattern OP_5,
    pattern OP_6,
    pattern OP_7,
    pattern OP_8,
    pattern OP_9,
    pattern OP_10,
    pattern OP_11,
    pattern OP_12,
    pattern OP_13,
    pattern OP_14,
    pattern OP_15,
    pattern OP_16,
    pattern OP_NOP,
    pattern OP_VER,
    pattern OP_IF,
    pattern OP_NOTIF,
    pattern OP_BEGIN,
    pattern OP_UNTIL,
    pattern OP_ELSE,
    pattern OP_ENDIF,
    pattern OP_VERIFY,
    pattern OP_RETURN,
    pattern OP_TOALTSTACK,
    pattern OP_FROMALTSTACK,
    pattern OP_2DROP,
    pattern OP_2DUP,
    pattern OP_3DUP,
    pattern OP_2OVER,
    pattern OP_2ROT,
    pattern OP_2SWAP,
    pattern OP_IFDUP,
    pattern OP_DEPTH,
    pattern OP_DROP,
    pattern OP_DUP,
    pattern OP_NIP,
    pattern OP_OVER,
    pattern OP_PICK,
    pattern OP_ROLL,
    pattern OP_ROT,
    pattern OP_SWAP,
    pattern OP_TUCK,
    pattern OP_CAT,
    pattern OP_SPLIT,
    pattern OP_NUM2BIN,
    pattern OP_BIN2NUM,
    pattern OP_SIZE,
    pattern OP_INVERT,
    pattern OP_AND,
    pattern OP_OR,
    pattern OP_XOR,
    pattern OP_EQUAL,
    pattern OP_EQUALVERIFY,
    pattern OP_DEFINE,
    pattern OP_INVOKE,
    pattern OP_1ADD,
    pattern OP_1SUB,
    pattern OP_LSHIFTNUM,
    pattern OP_RSHIFTNUM,
    pattern OP_NEGATE,
    pattern OP_ABS,
    pattern OP_NOT,
    pattern OP_0NOTEQUAL,
    pattern OP_ADD,
    pattern OP_SUB,
    pattern OP_MUL,
    pattern OP_DIV,
    pattern OP_MOD,
    pattern OP_LSHIFTBIN,
    pattern OP_RSHIFTBIN,
    pattern OP_BOOLAND,
    pattern OP_BOOLOR,
    pattern OP_NUMEQUAL,
    pattern OP_NUMEQUALVERIFY,
    pattern OP_NUMNOTEQUAL,
    pattern OP_LESSTHAN,
    pattern OP_GREATERTHAN,
    pattern OP_LESSTHANOREQUAL,
    pattern OP_GREATERTHANOREQUAL,
    pattern OP_MIN,
    pattern OP_MAX,
    pattern OP_WITHIN,
    pattern OP_RIPEMD160,
    pattern OP_SHA1,
    pattern OP_SHA256,
    pattern OP_HASH160,
    pattern OP_HASH256,
    pattern OP_CODESEPARATOR,
    pattern OP_CHECKSIG,
    pattern OP_CHECKSIGVERIFY,
    pattern OP_CHECKMULTISIG,
    pattern OP_CHECKMULTISIGVERIFY,
    pattern OP_NOP1,
    pattern OP_CHECKLOCKTIMEVERIFY,
    pattern OP_CHECKSEQUENCEVERIFY,
    pattern OP_NOP4,
    pattern OP_NOP5,
    pattern OP_NOP6,
    pattern OP_NOP7,
    pattern OP_NOP8,
    pattern OP_NOP9,
    pattern OP_NOP10,
    pattern OP_CHECKDATASIG,
    pattern OP_CHECKDATASIGVERIFY,
    pattern OP_REVERSEBYTES,
    pattern OP_INPUTINDEX,
    pattern OP_ACTIVEBYTECODE,
    pattern OP_TXVERSION,
    pattern OP_TXINPUTCOUNT,
    pattern OP_TXOUTPUTCOUNT,
    pattern OP_TXLOCKTIME,
    pattern OP_UTXOVALUE,
    pattern OP_UTXOBYTECODE,
    pattern OP_OUTPOINTTXHASH,
    pattern OP_OUTPOINTINDEX,
    pattern OP_INPUTBYTECODE,
    pattern OP_INPUTSEQUENCENUMBER,
    pattern OP_OUTPUTVALUE,
    pattern OP_OUTPUTBYTECODE,
    pattern OP_UTXOTOKENCATEGORY,
    pattern OP_UTXOTOKENCOMMITMENT,
    pattern OP_UTXOTOKENAMOUNT,
    pattern OP_OUTPUTTOKENCATEGORY,
    pattern OP_OUTPUTTOKENCOMMITMENT,
    pattern OP_OUTPUTTOKENAMOUNT,
    pattern OP_RESERVED3,
    pattern OP_RESERVED4,
    -- * Names
    opcodeName,
  )
where

import Data.Word (Word8)

pattern OP_0 :: Word8
pattern OP_0 = 0x00

pattern OP_PUSHDATA1 :: Word8
pattern OP_PUSHDATA1 = 0x4c

pattern OP_PUSHDATA2 :: Word8
pattern OP_PUSHDATA2 = 0x4d

pattern OP_PUSHDATA4 :: Word8
pattern OP_PUSHDATA4 = 0x4e

pattern OP_1NEGATE :: Word8
pattern OP_1NEGATE = 0x4f

pattern OP_RESERVED :: Word8
pattern OP_RESERVED = 0x50

pattern OP_1 :: Word8
pattern OP_1 = 0x51

pattern OP_2 :: Word8
pattern OP_2 = 0x52

pattern OP_3 :: Word8
pattern OP_3 = 0x53

pattern OP_4 :: Word8
pattern OP_4 = 0x54

pattern OP_5 :: Word8
pattern OP_5 = 0x55

pattern OP_6 :: Word8
pattern OP_6 = 0x56

pattern OP_7 :: Word8
pattern OP_7 = 0x57

pattern OP_8 :: Word8
pattern OP_8 = 0x58

pattern OP_9 :: Word8
pattern OP_9 = 0x59

pattern OP_10 :: Word8
pattern OP_10 = 0x5a

pattern OP_11 :: Word8
pattern OP_11 = 0x5b

pattern OP_12 :: Word8
pattern OP_12 = 0x5c

pattern OP_13 :: Word8
pattern OP_13 = 0x5d

pattern OP_14 :: Word8
pattern OP_14 = 0x5e

pattern OP_15 :: Word8
pattern OP_15 = 0x5f

pattern OP_16 :: Word8
pattern OP_16 = 0x60

pattern OP_NOP :: Word8
pattern OP_NOP = 0x61

pattern OP_VER :: Word8
pattern OP_VER = 0x62

pattern OP_IF :: Word8
pattern OP_IF = 0x63

pattern OP_NOTIF :: Word8
pattern OP_NOTIF = 0x64

pattern OP_BEGIN :: Word8
pattern OP_BEGIN = 0x65

pattern OP_UNTIL :: Word8
pattern OP_UNTIL = 0x66

pattern OP_ELSE :: Word8
pattern OP_ELSE = 0x67

pattern OP_ENDIF :: Word8
pattern OP_ENDIF = 0x68

pattern OP_VERIFY :: Word8
pattern OP_VERIFY = 0x69

pattern OP_RETURN :: Word8
pattern OP_RETURN = 0x6a

pattern OP_TOALTSTACK :: Word8
pattern OP_TOALTSTACK = 0x6b

pattern OP_FROMALTSTACK :: Word8
pattern OP_FROMALTSTACK = 0x6c

pattern OP_2DROP :: Word8
pattern OP_2DROP = 0x6d

pattern OP_2DUP :: Word8
pattern OP_2DUP = 0x6e

pattern OP_3DUP :: Word8
pattern OP_3DUP = 0x6f

pattern OP_2OVER :: Word8
pattern OP_2OVER = 0x70

pattern OP_2ROT :: Word8
pattern OP_2ROT = 0x71

pattern OP_2SWAP :: Word8
pattern OP_2SWAP = 0x72

pattern OP_IFDUP :: Word8
pattern OP_IFDUP = 0x73

pattern OP_DEPTH :: Word8
pattern OP_DEPTH = 0x74

pattern OP_DROP :: Word8
pattern OP_DROP = 0x75

pattern OP_DUP :: Word8
pattern OP_DUP = 0x76

pattern OP_NIP :: Word8
pattern OP_NIP = 0x77

pattern OP_OVER :: Word8
pattern OP_OVER = 0x78

pattern OP_PICK :: Word8
pattern OP_PICK = 0x79

pattern OP_ROLL :: Word8
pattern OP_ROLL = 0x7a

pattern OP_ROT :: Word8
pattern OP_ROT = 0x7b

pattern OP_SWAP :: Word8
pattern OP_SWAP = 0x7c

pattern OP_TUCK :: Word8
pattern OP_TUCK = 0x7d

pattern OP_CAT :: Word8
pattern OP_CAT = 0x7e

pattern OP_SPLIT :: Word8
pattern OP_SPLIT = 0x7f

pattern OP_NUM2BIN :: Word8
pattern OP_NUM2BIN = 0x80

pattern OP_BIN2NUM :: Word8
pattern OP_BIN2NUM = 0x81

pattern OP_SIZE :: Word8
pattern OP_SIZE = 0x82

pattern OP_INVERT :: Word8
pattern OP_INVERT = 0x83

pattern OP_AND :: Word8
pattern OP_AND = 0x84

pattern OP_OR :: Word8
pattern OP_OR = 0x85

pattern OP_XOR :: Word8
pattern OP_XOR = 0x86

pattern OP_EQUAL :: Word8
pattern OP_EQUAL = 0x87

pattern OP_EQUALVERIFY :: Word8
pattern OP_EQUALVERIFY = 0x88

pattern OP_DEFINE :: Word8
pattern OP_DEFINE = 0x89

pattern OP_INVOKE :: Word8
pattern OP_INVOKE = 0x8a

pattern OP_1ADD :: Word8
pattern OP_1ADD = 0x8b

pattern OP_1SUB :: Word8
pattern OP_1SUB = 0x8c

pattern OP_LSHIFTNUM :: Word8
pattern OP_LSHIFTNUM = 0x8d

pattern OP_RSHIFTNUM :: Word8
pattern OP_RSHIFTNUM = 0x8e

pattern OP_NEGATE :: Word8
pattern OP_NEGATE = 0x8f

pattern OP_ABS :: Word8
pattern OP_ABS = 0x90

pattern OP_NOT :: Word8
pattern OP_NOT = 0x91

pattern OP_0NOTEQUAL :: Word8
pattern OP_0NOTEQUAL = 0x92

pattern OP_ADD :: Word8
pattern OP_ADD = 0x93

pattern OP_SUB :: Word8
pattern OP_SUB = 0x94

pattern OP_MUL :: Word8
pattern OP_MUL = 0x95

pattern OP_DIV :: Word8
pattern OP_DIV = 0x96

pattern OP_MOD :: Word8
pattern OP_MOD = 0x97

pattern OP_LSHIFTBIN :: Word8
pattern OP_LSHIFTBIN = 0x98

pattern OP_RSHIFTBIN :: Word8
pattern OP_RSHIFTBIN = 0x99

pattern OP_BOOLAND :: Word8
pattern OP_BOOLAND = 0x9a

pattern OP_BOOLOR :: Word8
pattern OP_BOOLOR = 0x9b

pattern OP_NUMEQUAL :: Word8
pattern OP_NUMEQUAL = 0x9c

pattern OP_NUMEQUALVERIFY :: Word8
pattern OP_NUMEQUALVERIFY = 0x9d

pattern OP_NUMNOTEQUAL :: Word8
pattern OP_NUMNOTEQUAL = 0x9e

pattern OP_LESSTHAN :: Word8
pattern OP_LESSTHAN = 0x9f

pattern OP_GREATERTHAN :: Word8
pattern OP_GREATERTHAN = 0xa0

pattern OP_LESSTHANOREQUAL :: Word8
pattern OP_LESSTHANOREQUAL = 0xa1

pattern OP_GREATERTHANOREQUAL :: Word8
pattern OP_GREATERTHANOREQUAL = 0xa2

pattern OP_MIN :: Word8
pattern OP_MIN = 0xa3

pattern OP_MAX :: Word8
pattern OP_MAX = 0xa4

pattern OP_WITHIN :: Word8
pattern OP_WITHIN = 0xa5

pattern OP_RIPEMD160 :: Word8
pattern OP_RIPEMD160 = 0xa6

pattern OP_SHA1 :: Word8
pattern OP_SHA1 = 0xa7

pattern OP_SHA256 :: Word8
pattern OP_SHA256 = 0xa8

pattern OP_HASH160 :: Word8
pattern OP_HASH160 = 0xa9

pattern OP_HASH256 :: Word8
pattern OP_HASH256 = 0xaa

pattern OP_CODESEPARATOR :: Word8
pattern OP_CODESEPARATOR = 0xab

pattern OP_CHECKSIG :: Word8
pattern OP_CHECKSIG = 0xac

pattern OP_CHECKSIGVERIFY :: Word8
pattern OP_CHECKSIGVERIFY = 0xad

pattern OP_CHECKMULTISIG :: Word8
pattern OP_CHECKMULTISIG = 0xae

pattern OP_CHECKMULTISIGVERIFY :: Word8
pattern OP_CHECKMULTISIGVERIFY = 0xaf

pattern OP_NOP1 :: Word8
pattern OP_NOP1 = 0xb0

pattern OP_CHECKLOCKTIMEVERIFY :: Word8
pattern OP_CHECKLOCKTIMEVERIFY = 0xb1

pattern OP_CHECKSEQUENCEVERIFY :: Word8
pattern OP_CHECKSEQUENCEVERIFY = 0xb2

pattern OP_NOP4 :: Word8
pattern OP_NOP4 = 0xb3

pattern OP_NOP5 :: Word8
pattern OP_NOP5 = 0xb4

pattern OP_NOP6 :: Word8
pattern OP_NOP6 = 0xb5

pattern OP_NOP7 :: Word8
pattern OP_NOP7 = 0xb6

pattern OP_NOP8 :: Word8
pattern OP_NOP8 = 0xb7

pattern OP_NOP9 :: Word8
pattern OP_NOP9 = 0xb8

pattern OP_NOP10 :: Word8
pattern OP_NOP10 = 0xb9

pattern OP_CHECKDATASIG :: Word8
pattern OP_CHECKDATASIG = 0xba

pattern OP_CHECKDATASIGVERIFY :: Word8
pattern OP_CHECKDATASIGVERIFY = 0xbb

pattern OP_REVERSEBYTES :: Word8
pattern OP_REVERSEBYTES = 0xbc

pattern OP_INPUTINDEX :: Word8
pattern OP_INPUTINDEX = 0xc0

pattern OP_ACTIVEBYTECODE :: Word8
pattern OP_ACTIVEBYTECODE = 0xc1

pattern OP_TXVERSION :: Word8
pattern OP_TXVERSION = 0xc2

pattern OP_TXINPUTCOUNT :: Word8
pattern OP_TXINPUTCOUNT = 0xc3

pattern OP_TXOUTPUTCOUNT :: Word8
pattern OP_TXOUTPUTCOUNT = 0xc4

pattern OP_TXLOCKTIME :: Word8
pattern OP_TXLOCKTIME = 0xc5

pattern OP_UTXOVALUE :: Word8
pattern OP_UTXOVALUE = 0xc6

pattern OP_UTXOBYTECODE :: Word8
pattern OP_UTXOBYTECODE = 0xc7

pattern OP_OUTPOINTTXHASH :: Word8
pattern OP_OUTPOINTTXHASH = 0xc8

pattern OP_OUTPOINTINDEX :: Word8
pattern OP_OUTPOINTINDEX = 0xc9

pattern OP_INPUTBYTECODE :: Word8
pattern OP_INPUTBYTECODE = 0xca

pattern OP_INPUTSEQUENCENUMBER :: Word8
pattern OP_INPUTSEQUENCENUMBER = 0xcb

pattern OP_OUTPUTVALUE :: Word8
pattern OP_OUTPUTVALUE = 0xcc

pattern OP_OUTPUTBYTECODE :: Word8
pattern OP_OUTPUTBYTECODE = 0xcd

pattern OP_UTXOTOKENCATEGORY :: Word8
pattern OP_UTXOTOKENCATEGORY = 0xce

pattern OP_UTXOTOKENCOMMITMENT :: Word8
pattern OP_UTXOTOKENCOMMITMENT = 0xcf

pattern OP_UTXOTOKENAMOUNT :: Word8
pattern OP_UTXOTOKENAMOUNT = 0xd0

pattern OP_OUTPUTTOKENCATEGORY :: Word8
pattern OP_OUTPUTTOKENCATEGORY = 0xd1

pattern OP_OUTPUTTOKENCOMMITMENT :: Word8
pattern OP_OUTPUTTOKENCOMMITMENT = 0xd2

pattern OP_OUTPUTTOKENAMOUNT :: Word8
pattern OP_OUTPUTTOKENAMOUNT = 0xd3

pattern OP_RESERVED3 :: Word8
pattern OP_RESERVED3 = 0xd4

pattern OP_RESERVED4 :: Word8
pattern OP_RESERVED4 = 0xd5

-- | The name of an opcode as @GetOpName@ of the node prints it: the
-- number for @OP_0@, @OP_1NEGATE@ and @OP_1@ to @OP_16@, and @OP_UNKNOWN@
-- for a byte that is no opcode.
opcodeName :: Word8 -> String
opcodeName op = case op of
  OP_0 -> "0"
  OP_PUSHDATA1 -> "OP_PUSHDATA1"
  OP_PUSHDATA2 -> "OP_PUSHDATA2"
  OP_PUSHDATA4 -> "OP_PUSHDATA4"
  OP_1NEGATE -> "-1"
  OP_RESERVED -> "OP_RESERVED"
  OP_1 -> "1"
  OP_2 -> "2"
  OP_3 -> "3"
  OP_4 -> "4"
  OP_5 -> "5"
  OP_6 -> "6"
  OP_7 -> "7"
  OP_8 -> "8"
  OP_9 -> "9"
  OP_10 -> "10"
  OP_11 -> "11"
  OP_12 -> "12"
  OP_13 -> "13"
  OP_14 -> "14"
  OP_15 -> "15"
  OP_16 -> "16"
  OP_NOP -> "OP_NOP"
  OP_VER -> "OP_VER"
  OP_IF -> "OP_IF"
  OP_NOTIF -> "OP_NOTIF"
  OP_BEGIN -> "OP_BEGIN"
  OP_UNTIL -> "OP_UNTIL"
  OP_ELSE -> "OP_ELSE"
  OP_ENDIF -> "OP_ENDIF"
  OP_VERIFY -> "OP_VERIFY"
  OP_RETURN -> "OP_RETURN"
  OP_TOALTSTACK -> "OP_TOALTSTACK"
  OP_FROMALTSTACK -> "OP_FROMALTSTACK"
  OP_2DROP -> "OP_2DROP"
  OP_2DUP -> "OP_2DUP"
  OP_3DUP -> "OP_3DUP"
  OP_2OVER -> "OP_2OVER"
  OP_2ROT -> "OP_2ROT"
  OP_2SWAP -> "OP_2SWAP"
  OP_IFDUP -> "OP_IFDUP"
  OP_DEPTH -> "OP_DEPTH"
  OP_DROP -> "OP_DROP"
  OP_DUP -> "OP_DUP"
  OP_NIP -> "OP_NIP"
  OP_OVER -> "OP_OVER"
  OP_PICK -> "OP_PICK"
  OP_ROLL -> "OP_ROLL"
  OP_ROT -> "OP_ROT"
  OP_SWAP -> "OP_SWAP"
  OP_TUCK -> "OP_TUCK"
  OP_CAT -> "OP_CAT"
  OP_SPLIT -> "OP_SPLIT"
  OP_NUM2BIN -> "OP_NUM2BIN"
  OP_BIN2NUM -> "OP_BIN2NUM"
  OP_SIZE -> "OP_SIZE"
  OP_INVERT -> "OP_INVERT"
  OP_AND -> "OP_AND"
  OP_OR -> "OP_OR"
  OP_XOR -> "OP_XOR"
  OP_EQUAL -> "OP_EQUAL"
  OP_EQUALVERIFY -> "OP_EQUALVERIFY"
  OP_DEFINE -> "OP_DEFINE"
  OP_INVOKE -> "OP_INVOKE"
  OP_1ADD -> "OP_1ADD"
  OP_1SUB -> "OP_1SUB"
  OP_LSHIFTNUM -> "OP_LSHIFTNUM"
  OP_RSHIFTNUM -> "OP_RSHIFTNUM"
  OP_NEGATE -> "OP_NEGATE"
  OP_ABS -> "OP_ABS"
  OP_NOT -> "OP_NOT"
  OP_0NOTEQUAL -> "OP_0NOTEQUAL"
  OP_ADD -> "OP_ADD"
  OP_SUB -> "OP_SUB"
  OP_MUL -> "OP_MUL"
  OP_DIV -> "OP_DIV"
  OP_MOD -> "OP_MOD"
  OP_LSHIFTBIN -> "OP_LSHIFTBIN"
  OP_RSHIFTBIN -> "OP_RSHIFTBIN"
  OP_BOOLAND -> "OP_BOOLAND"
  OP_BOOLOR -> "OP_BOOLOR"
  OP_NUMEQUAL -> "OP_NUMEQUAL"
  OP_NUMEQUALVERIFY -> "OP_NUMEQUALVERIFY"
  OP_NUMNOTEQUAL -> "OP_NUMNOTEQUAL"
  OP_LESSTHAN -> "OP_LESSTHAN"
  OP_GREATERTHAN -> "OP_GREATERTHAN"
  OP_LESSTHANOREQUAL -> "OP_LESSTHANOREQUAL"
  OP_GREATERTHANOREQUAL -> "OP_GREATERTHANOREQUAL"
  OP_MIN -> "OP_MIN"
  OP_MAX -> "OP_MAX"
  OP_WITHIN -> "OP_WITHIN"
  OP_RIPEMD160 -> "OP_RIPEMD160"
  OP_SHA1 -> "OP_SHA1"
  OP_SHA256 -> "OP_SHA256"
  OP_HASH160 -> "OP_HASH160"
  OP_HASH256 -> "OP_HASH256"
  OP_CODESEPARATOR -> "OP_CODESEPARATOR"
  OP_CHECKSIG -> "OP_CHECKSIG"
  OP_CHECKSIGVERIFY -> "OP_CHECKSIGVERIFY"
  OP_CHECKMULTISIG -> "OP_CHECKMULTISIG"
  OP_CHECKMULTISIGVERIFY -> "OP_CHECKMULTISIGVERIFY"
  OP_NOP1 -> "OP_NOP1"
  OP_CHECKLOCKTIMEVERIFY -> "OP_CHECKLOCKTIMEVERIFY"
  OP_CHECKSEQUENCEVERIFY -> "OP_CHECKSEQUENCEVERIFY"
  OP_NOP4 -> "OP_NOP4"
  OP_NOP5 -> "OP_NOP5"
  OP_NOP6 -> "OP_NOP6"
  OP_NOP7 -> "OP_NOP7"
  OP_NOP8 -> "OP_NOP8"
  OP_NOP9 -> "OP_NOP9"
  OP_NOP10 -> "OP_NOP10"
  OP_CHECKDATASIG -> "OP_CHECKDATASIG"
  OP_CHECKDATASIGVERIFY -> "OP_CHECKDATASIGVERIFY"
  OP_REVERSEBYTES -> "OP_REVERSEBYTES"
  OP_INPUTINDEX -> "OP_INPUTINDEX"
  OP_ACTIVEBYTECODE -> "OP_ACTIVEBYTECODE"
  OP_TXVERSION -> "OP_TXVERSION"
  OP_TXINPUTCOUNT -> "OP_TXINPUTCOUNT"
  OP_TXOUTPUTCOUNT -> "OP_TXOUTPUTCOUNT"
  OP_TXLOCKTIME -> "OP_TXLOCKTIME"
  OP_UTXOVALUE -> "OP_UTXOVALUE"
  OP_UTXOBYTECODE -> "OP_UTXOBYTECODE"
  OP_OUTPOINTTXHASH -> "OP_OUTPOINTTXHASH"
  OP_OUTPOINTINDEX -> "OP_OUTPOINTINDEX"
  OP_INPUTBYTECODE -> "OP_INPUTBYTECODE"
  OP_INPUTSEQUENCENUMBER -> "OP_INPUTSEQUENCENUMBER"
  OP_OUTPUTVALUE -> "OP_OUTPUTVALUE"
  OP_OUTPUTBYTECODE -> "OP_OUTPUTBYTECODE"
  OP_UTXOTOKENCATEGORY -> "OP_UTXOTOKENCATEGORY"
  OP_UTXOTOKENCOMMITMENT -> "OP_UTXOTOKENCOMMITMENT"
  OP_UTXOTOKENAMOUNT -> "OP_UTXOTOKENAMOUNT"
  OP_OUTPUTTOKENCATEGORY -> "OP_OUTPUTTOKENCATEGORY"
  OP_OUTPUTTOKENCOMMITMENT -> "OP_OUTPUTTOKENCOMMITMENT"
  OP_OUTPUTTOKENAMOUNT -> "OP_OUTPUTTOKENAMOUNT"
  OP_RESERVED3 -> "OP_RESERVED3"
  OP_RESERVED4 -> "OP_RESERVED4"
  0xef -> "SPECIAL_TOKEN_PREFIX"
  _ -> "OP_UNKNOWN"
