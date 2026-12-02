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

    -- ** Pushes of data and of small numbers (0x00 to 0x60)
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

    -- ** Flow control (0x61 to 0x6a)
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

    -- ** Stack (0x6b to 0x7d)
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

    -- ** Byte strings (0x7e to 0x82)
    pattern OP_CAT,
    pattern OP_SPLIT,
    pattern OP_NUM2BIN,
    pattern OP_BIN2NUM,
    pattern OP_SIZE,

    -- ** Bitwise logic (0x83 to 0x88)
    pattern OP_INVERT,
    pattern OP_AND,
    pattern OP_OR,
    pattern OP_XOR,
    pattern OP_EQUAL,
    pattern OP_EQUALVERIFY,

    -- ** Functions (0x89 and 0x8a)
    pattern OP_DEFINE,
    pattern OP_INVOKE,

    -- ** Arithmetic (0x8b to 0xa5)

    -- | The numbers are 4 bytes at most on Bitcoin. On Bitcoin Cash they are 8 bytes at most since May 2022, and of
    -- arbitrary precision, within the size of an element, since May 2025.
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

    -- ** Hashes and signatures (0xa6 to 0xaf)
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

    -- ** Expansion (0xb0 to 0xb9)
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

    -- ** Signatures of data and byte order (0xba to 0xbc)
    pattern OP_CHECKDATASIG,
    pattern OP_CHECKDATASIGVERIFY,
    pattern OP_REVERSEBYTES,

    -- ** Introspection of the transaction (0xc0 to 0xcd)

    -- | Bitcoin Cash only, since May 2022: they read the transaction being checked and the coins it spends, and fail
    -- with @CONTEXT_NOT_PRESENT@ when the script runs without one. On Bitcoin these bytes are @OP_SUCCESS@ in
    -- tapscript (BIP 342).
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

    -- ** Introspection of CashTokens (0xce to 0xd3)

    -- | Bitcoin Cash only, since May 2023 (CashTokens). Each pushes the number 0, the empty string, when there is no
    -- token.
    pattern OP_UTXOTOKENCATEGORY,
    pattern OP_UTXOTOKENCOMMITMENT,
    pattern OP_UTXOTOKENAMOUNT,
    pattern OP_OUTPUTTOKENCATEGORY,
    pattern OP_OUTPUTTOKENCOMMITMENT,
    pattern OP_OUTPUTTOKENAMOUNT,

    -- ** Reserved (0xd4 and 0xd5)
    pattern OP_RESERVED3,
    pattern OP_RESERVED4,

    -- * Names
    opcodeName,
  )
where

import Data.Word (Word8)

-- | Pushes the empty byte string, which is false and the number zero. The node also calls it @OP_FALSE@.
pattern OP_0 :: Word8
pattern OP_0 = 0x00

-- | Pushes the bytes whose length is in the next byte. Under @SCRIPT_VERIFY_MINIMALDATA@ it must be the
-- shortest push for that data.
pattern OP_PUSHDATA1 :: Word8
pattern OP_PUSHDATA1 = 0x4c

-- | Pushes the bytes whose length is in the next two bytes, little-endian. Minimal pushes as for
-- 'OP_PUSHDATA1'.
pattern OP_PUSHDATA2 :: Word8
pattern OP_PUSHDATA2 = 0x4d

-- | Pushes the bytes whose length is in the next four bytes, little-endian. Minimal pushes as for
-- 'OP_PUSHDATA1'.
pattern OP_PUSHDATA4 :: Word8
pattern OP_PUSHDATA4 = 0x4e

-- | Pushes the number -1.
pattern OP_1NEGATE :: Word8
pattern OP_1NEGATE = 0x4f

-- | Reserved: fails the script with @BAD_OPCODE@ when executed, and costs nothing in a branch that is not
-- executed.
pattern OP_RESERVED :: Word8
pattern OP_RESERVED = 0x50

-- | Pushes the number 1. The node also calls it @OP_TRUE@.
pattern OP_1 :: Word8
pattern OP_1 = 0x51

-- | Pushes the number 2.
pattern OP_2 :: Word8
pattern OP_2 = 0x52

-- | Pushes the number 3.
pattern OP_3 :: Word8
pattern OP_3 = 0x53

-- | Pushes the number 4.
pattern OP_4 :: Word8
pattern OP_4 = 0x54

-- | Pushes the number 5.
pattern OP_5 :: Word8
pattern OP_5 = 0x55

-- | Pushes the number 6.
pattern OP_6 :: Word8
pattern OP_6 = 0x56

-- | Pushes the number 7.
pattern OP_7 :: Word8
pattern OP_7 = 0x57

-- | Pushes the number 8.
pattern OP_8 :: Word8
pattern OP_8 = 0x58

-- | Pushes the number 9.
pattern OP_9 :: Word8
pattern OP_9 = 0x59

-- | Pushes the number 10.
pattern OP_10 :: Word8
pattern OP_10 = 0x5a

-- | Pushes the number 11.
pattern OP_11 :: Word8
pattern OP_11 = 0x5b

-- | Pushes the number 12.
pattern OP_12 :: Word8
pattern OP_12 = 0x5c

-- | Pushes the number 13.
pattern OP_13 :: Word8
pattern OP_13 = 0x5d

-- | Pushes the number 14.
pattern OP_14 :: Word8
pattern OP_14 = 0x5e

-- | Pushes the number 15.
pattern OP_15 :: Word8
pattern OP_15 = 0x5f

-- | Pushes the number 16.
pattern OP_16 :: Word8
pattern OP_16 = 0x60

-- | Does nothing.
pattern OP_NOP :: Word8
pattern OP_NOP = 0x61

-- | Historical: fails the script with @BAD_OPCODE@ when executed, as on Bitcoin.
pattern OP_VER :: Word8
pattern OP_VER = 0x62

-- | Pops the top item and runs the next branch if it is true. Under @SCRIPT_VERIFY_MINIMALIF@ the item must
-- be empty or the single byte 1.
pattern OP_IF :: Word8
pattern OP_IF = 0x63

-- | As 'OP_IF', but runs the next branch if the item is false.
pattern OP_NOTIF :: Word8
pattern OP_NOTIF = 0x64

-- | Opens a loop that 'OP_UNTIL' closes. New in the May 2026 upgrade (byte 0x65, @OP_VERIF@ on Bitcoin);
-- before it, @BAD_OPCODE@ when executed.
pattern OP_BEGIN :: Word8
pattern OP_BEGIN = 0x65

-- | Pops the top item and jumps back after the matching 'OP_BEGIN' if it is false. New in the May 2026
-- upgrade (byte 0x66, @OP_VERNOTIF@ on Bitcoin).
pattern OP_UNTIL :: Word8
pattern OP_UNTIL = 0x66

-- | Switches between the branches of the innermost 'OP_IF' or 'OP_NOTIF'.
pattern OP_ELSE :: Word8
pattern OP_ELSE = 0x67

-- | Closes the innermost 'OP_IF' or 'OP_NOTIF'.
pattern OP_ENDIF :: Word8
pattern OP_ENDIF = 0x68

-- | Pops the top item and fails the script unless it is true.
pattern OP_VERIFY :: Word8
pattern OP_VERIFY = 0x69

-- | Fails the script when executed. An output whose script starts with it is unspendable, and carries data.
pattern OP_RETURN :: Word8
pattern OP_RETURN = 0x6a

-- | Moves the top item to the alternate stack.
pattern OP_TOALTSTACK :: Word8
pattern OP_TOALTSTACK = 0x6b

-- | Moves the top item of the alternate stack back to the main stack.
pattern OP_FROMALTSTACK :: Word8
pattern OP_FROMALTSTACK = 0x6c

-- | Removes the two top items.
pattern OP_2DROP :: Word8
pattern OP_2DROP = 0x6d

-- | Copies the two top items.
pattern OP_2DUP :: Word8
pattern OP_2DUP = 0x6e

-- | Copies the three top items.
pattern OP_3DUP :: Word8
pattern OP_3DUP = 0x6f

-- | Copies the third and fourth items to the top.
pattern OP_2OVER :: Word8
pattern OP_2OVER = 0x70

-- | Moves the fifth and sixth items to the top.
pattern OP_2ROT :: Word8
pattern OP_2ROT = 0x71

-- | Swaps the two top pairs of items.
pattern OP_2SWAP :: Word8
pattern OP_2SWAP = 0x72

-- | Copies the top item if it is true.
pattern OP_IFDUP :: Word8
pattern OP_IFDUP = 0x73

-- | Pushes the number of items on the stack.
pattern OP_DEPTH :: Word8
pattern OP_DEPTH = 0x74

-- | Removes the top item.
pattern OP_DROP :: Word8
pattern OP_DROP = 0x75

-- | Copies the top item.
pattern OP_DUP :: Word8
pattern OP_DUP = 0x76

-- | Removes the second item.
pattern OP_NIP :: Word8
pattern OP_NIP = 0x77

-- | Copies the second item to the top.
pattern OP_OVER :: Word8
pattern OP_OVER = 0x78

-- | Pops @n@ and copies the item @n@ deep to the top.
pattern OP_PICK :: Word8
pattern OP_PICK = 0x79

-- | Pops @n@ and moves the item @n@ deep to the top.
pattern OP_ROLL :: Word8
pattern OP_ROLL = 0x7a

-- | Moves the third item to the top.
pattern OP_ROT :: Word8
pattern OP_ROT = 0x7b

-- | Swaps the two top items.
pattern OP_SWAP :: Word8
pattern OP_SWAP = 0x7c

-- | Copies the top item below the second.
pattern OP_TUCK :: Word8
pattern OP_TUCK = 0x7d

-- | Joins the two top items. Disabled on Bitcoin; enabled on Bitcoin Cash since May 2018, within the size of
-- an element.
pattern OP_CAT :: Word8
pattern OP_CAT = 0x7e

-- | Pops a position and splits the item under it in two there. Bitcoin Cash since May 2018, in place of
-- @OP_SUBSTR@ of Bitcoin, which is disabled.
pattern OP_SPLIT :: Word8
pattern OP_SPLIT = 0x7f

-- | Pops a size and writes the number under it as a byte string of that size. Bitcoin Cash since May 2018, in
-- place of @OP_LEFT@.
pattern OP_NUM2BIN :: Word8
pattern OP_NUM2BIN = 0x80

-- | Turns a byte string into the shortest encoding of the same number. Bitcoin Cash since May 2018, in place
-- of @OP_RIGHT@.
pattern OP_BIN2NUM :: Word8
pattern OP_BIN2NUM = 0x81

-- | Pushes the length of the top item, which it keeps.
pattern OP_SIZE :: Word8
pattern OP_SIZE = 0x82

-- | Flips every bit of the top item. Disabled on Bitcoin; @DISABLED_OPCODE@ on Bitcoin Cash before the May
-- 2026 upgrade, which enables it.
pattern OP_INVERT :: Word8
pattern OP_INVERT = 0x83

-- | The bitwise and of the two top items, which must have the same length. Disabled on Bitcoin; Bitcoin Cash
-- since May 2018.
pattern OP_AND :: Word8
pattern OP_AND = 0x84

-- | The bitwise or of the two top items, which must have the same length. Disabled on Bitcoin; Bitcoin Cash
-- since May 2018.
pattern OP_OR :: Word8
pattern OP_OR = 0x85

-- | The bitwise exclusive or of the two top items, which must have the same length. Disabled on Bitcoin;
-- Bitcoin Cash since May 2018.
pattern OP_XOR :: Word8
pattern OP_XOR = 0x86

-- | Pushes true if the two top items are the same bytes, and false otherwise.
pattern OP_EQUAL :: Word8
pattern OP_EQUAL = 0x87

-- | 'OP_EQUAL' then 'OP_VERIFY'.
pattern OP_EQUALVERIFY :: Word8
pattern OP_EQUALVERIFY = 0x88

-- | Pops an identifier of 7 bytes at most and the code under it, and stores the code as a function; a
-- function cannot be defined twice. New in the May 2026 upgrade (@OP_RESERVED1@ before it).
pattern OP_DEFINE :: Word8
pattern OP_DEFINE = 0x89

-- | Pops an identifier and runs the function that 'OP_DEFINE' stored under it, on the same stacks. New in the
-- May 2026 upgrade (@OP_RESERVED2@ before it).
pattern OP_INVOKE :: Word8
pattern OP_INVOKE = 0x8a

-- | Adds 1 to the top number.
pattern OP_1ADD :: Word8
pattern OP_1ADD = 0x8b

-- | Subtracts 1 from the top number.
pattern OP_1SUB :: Word8
pattern OP_1SUB = 0x8c

-- | Pops a count of bits and multiplies the number under it by 2 to that power. New in the May 2026 upgrade
-- (byte 0x8d, the disabled @OP_2MUL@ of Bitcoin).
pattern OP_LSHIFTNUM :: Word8
pattern OP_LSHIFTNUM = 0x8d

-- | Pops a count of bits and divides the number under it by 2 to that power, rounding down. New in the May
-- 2026 upgrade (byte 0x8e, the disabled @OP_2DIV@ of Bitcoin).
pattern OP_RSHIFTNUM :: Word8
pattern OP_RSHIFTNUM = 0x8e

-- | Negates the top number.
pattern OP_NEGATE :: Word8
pattern OP_NEGATE = 0x8f

-- | The absolute value of the top number.
pattern OP_ABS :: Word8
pattern OP_ABS = 0x90

-- | Pushes 1 if the top number is 0, and 0 otherwise.
pattern OP_NOT :: Word8
pattern OP_NOT = 0x91

-- | Pushes 0 if the top number is 0, and 1 otherwise.
pattern OP_0NOTEQUAL :: Word8
pattern OP_0NOTEQUAL = 0x92

-- | Adds the two top numbers.
pattern OP_ADD :: Word8
pattern OP_ADD = 0x93

-- | Subtracts the top number from the second.
pattern OP_SUB :: Word8
pattern OP_SUB = 0x94

-- | Multiplies the two top numbers. Disabled on Bitcoin; Bitcoin Cash since May 2022.
pattern OP_MUL :: Word8
pattern OP_MUL = 0x95

-- | Divides the second number by the top one, rounding toward zero; fails on a division by zero. Disabled on
-- Bitcoin; Bitcoin Cash since May 2018.
pattern OP_DIV :: Word8
pattern OP_DIV = 0x96

-- | The remainder of the second number divided by the top one, with the sign of the second; fails on zero.
-- Disabled on Bitcoin; Bitcoin Cash since May 2018.
pattern OP_MOD :: Word8
pattern OP_MOD = 0x97

-- | Pops a count of bits and shifts the bits of the byte string under it left, keeping its length and filling
-- with zeros. New in the May 2026 upgrade (byte 0x98, the disabled @OP_LSHIFT@ of Bitcoin).
pattern OP_LSHIFTBIN :: Word8
pattern OP_LSHIFTBIN = 0x98

-- | As 'OP_LSHIFTBIN', shifting right. New in the May 2026 upgrade (byte 0x99, the disabled @OP_RSHIFT@ of
-- Bitcoin).
pattern OP_RSHIFTBIN :: Word8
pattern OP_RSHIFTBIN = 0x99

-- | Pushes 1 if both top numbers are not 0, and 0 otherwise.
pattern OP_BOOLAND :: Word8
pattern OP_BOOLAND = 0x9a

-- | Pushes 1 if either top number is not 0, and 0 otherwise.
pattern OP_BOOLOR :: Word8
pattern OP_BOOLOR = 0x9b

-- | Pushes 1 if the two top numbers are equal, and 0 otherwise.
pattern OP_NUMEQUAL :: Word8
pattern OP_NUMEQUAL = 0x9c

-- | 'OP_NUMEQUAL' then 'OP_VERIFY'.
pattern OP_NUMEQUALVERIFY :: Word8
pattern OP_NUMEQUALVERIFY = 0x9d

-- | Pushes 1 if the two top numbers differ, and 0 otherwise.
pattern OP_NUMNOTEQUAL :: Word8
pattern OP_NUMNOTEQUAL = 0x9e

-- | Pushes 1 if the second number is less than the top one.
pattern OP_LESSTHAN :: Word8
pattern OP_LESSTHAN = 0x9f

-- | Pushes 1 if the second number is greater than the top one.
pattern OP_GREATERTHAN :: Word8
pattern OP_GREATERTHAN = 0xa0

-- | Pushes 1 if the second number is less than or equal to the top one.
pattern OP_LESSTHANOREQUAL :: Word8
pattern OP_LESSTHANOREQUAL = 0xa1

-- | Pushes 1 if the second number is greater than or equal to the top one.
pattern OP_GREATERTHANOREQUAL :: Word8
pattern OP_GREATERTHANOREQUAL = 0xa2

-- | The smaller of the two top numbers.
pattern OP_MIN :: Word8
pattern OP_MIN = 0xa3

-- | The larger of the two top numbers.
pattern OP_MAX :: Word8
pattern OP_MAX = 0xa4

-- | Pushes 1 if the third number is at least the second and less than the top one.
pattern OP_WITHIN :: Word8
pattern OP_WITHIN = 0xa5

-- | Replaces the top item by its RIPEMD-160 hash.
pattern OP_RIPEMD160 :: Word8
pattern OP_RIPEMD160 = 0xa6

-- | Replaces the top item by its SHA-1 hash.
pattern OP_SHA1 :: Word8
pattern OP_SHA1 = 0xa7

-- | Replaces the top item by its SHA-256 hash.
pattern OP_SHA256 :: Word8
pattern OP_SHA256 = 0xa8

-- | Replaces the top item by RIPEMD-160 of its SHA-256.
pattern OP_HASH160 :: Word8
pattern OP_HASH160 = 0xa9

-- | Replaces the top item by SHA-256 of its SHA-256.
pattern OP_HASH256 :: Word8
pattern OP_HASH256 = 0xaa

-- | Makes the signatures that follow cover only the script after it.
pattern OP_CODESEPARATOR :: Word8
pattern OP_CODESEPARATOR = 0xab

-- | Pops a public key and a signature, and pushes whether the signature signs the transaction. On Bitcoin
-- Cash the signature is ECDSA or, since May 2019, Schnorr of 64 bytes, with the digest of @SIGHASH_FORKID@
-- since August 2017.
pattern OP_CHECKSIG :: Word8
pattern OP_CHECKSIG = 0xac

-- | 'OP_CHECKSIG' then 'OP_VERIFY'.
pattern OP_CHECKSIGVERIFY :: Word8
pattern OP_CHECKSIGVERIFY = 0xad

-- | Checks @m@ signatures against @n@ public keys. On Bitcoin Cash since November 2019, a non-empty dummy
-- item is a bit field that names the keys, and the signatures are then Schnorr.
pattern OP_CHECKMULTISIG :: Word8
pattern OP_CHECKMULTISIG = 0xae

-- | 'OP_CHECKMULTISIG' then 'OP_VERIFY'.
pattern OP_CHECKMULTISIGVERIFY :: Word8
pattern OP_CHECKMULTISIGVERIFY = 0xaf

-- | Does nothing; fails under @SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS@, a relay rule.
pattern OP_NOP1 :: Word8
pattern OP_NOP1 = 0xb0

-- | Fails unless the lock time of the transaction has reached the top number (BIP 65). The node also calls it
-- @OP_NOP2@.
pattern OP_CHECKLOCKTIMEVERIFY :: Word8
pattern OP_CHECKLOCKTIMEVERIFY = 0xb1

-- | Fails unless the sequence of the input has reached the relative lock time of the top number (BIP 112).
-- The node also calls it @OP_NOP3@.
pattern OP_CHECKSEQUENCEVERIFY :: Word8
pattern OP_CHECKSEQUENCEVERIFY = 0xb2

-- | Does nothing; fails under @SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS@, as 'OP_NOP1'.
pattern OP_NOP4 :: Word8
pattern OP_NOP4 = 0xb3

-- | Does nothing; fails under @SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS@, as 'OP_NOP1'.
pattern OP_NOP5 :: Word8
pattern OP_NOP5 = 0xb4

-- | Does nothing; fails under @SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS@, as 'OP_NOP1'.
pattern OP_NOP6 :: Word8
pattern OP_NOP6 = 0xb5

-- | Does nothing; fails under @SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS@, as 'OP_NOP1'.
pattern OP_NOP7 :: Word8
pattern OP_NOP7 = 0xb6

-- | Does nothing; fails under @SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS@, as 'OP_NOP1'.
pattern OP_NOP8 :: Word8
pattern OP_NOP8 = 0xb7

-- | Does nothing; fails under @SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS@, as 'OP_NOP1'.
pattern OP_NOP9 :: Word8
pattern OP_NOP9 = 0xb8

-- | Does nothing; fails under @SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS@, as 'OP_NOP1'.
pattern OP_NOP10 :: Word8
pattern OP_NOP10 = 0xb9

-- | Pops a public key, a message and a signature, and pushes whether the signature signs the SHA-256 of the
-- message. Bitcoin Cash only, since November 2018; on Bitcoin, byte 0xba is @OP_CHECKSIGADD@ of tapscript
-- (BIP 342).
pattern OP_CHECKDATASIG :: Word8
pattern OP_CHECKDATASIG = 0xba

-- | 'OP_CHECKDATASIG' then 'OP_VERIFY'. Bitcoin Cash only, since November 2018.
pattern OP_CHECKDATASIGVERIFY :: Word8
pattern OP_CHECKDATASIGVERIFY = 0xbb

-- | Reverses the bytes of the top item. Bitcoin Cash only, since May 2020.
pattern OP_REVERSEBYTES :: Word8
pattern OP_REVERSEBYTES = 0xbc

-- | Pushes the index of the input being checked.
pattern OP_INPUTINDEX :: Word8
pattern OP_INPUTINDEX = 0xc0

-- | Pushes the script being run, from the last 'OP_CODESEPARATOR' on.
pattern OP_ACTIVEBYTECODE :: Word8
pattern OP_ACTIVEBYTECODE = 0xc1

-- | Pushes the version of the transaction.
pattern OP_TXVERSION :: Word8
pattern OP_TXVERSION = 0xc2

-- | Pushes the number of inputs.
pattern OP_TXINPUTCOUNT :: Word8
pattern OP_TXINPUTCOUNT = 0xc3

-- | Pushes the number of outputs.
pattern OP_TXOUTPUTCOUNT :: Word8
pattern OP_TXOUTPUTCOUNT = 0xc4

-- | Pushes the lock time of the transaction.
pattern OP_TXLOCKTIME :: Word8
pattern OP_TXLOCKTIME = 0xc5

-- | Pops an input index and pushes the value in satoshis of the coin it spends.
pattern OP_UTXOVALUE :: Word8
pattern OP_UTXOVALUE = 0xc6

-- | Pops an input index and pushes the locking script of the coin it spends.
pattern OP_UTXOBYTECODE :: Word8
pattern OP_UTXOBYTECODE = 0xc7

-- | Pops an input index and pushes the hash of the transaction of its outpoint.
pattern OP_OUTPOINTTXHASH :: Word8
pattern OP_OUTPOINTTXHASH = 0xc8

-- | Pops an input index and pushes the output index of its outpoint.
pattern OP_OUTPOINTINDEX :: Word8
pattern OP_OUTPOINTINDEX = 0xc9

-- | Pops an input index and pushes its unlocking script.
pattern OP_INPUTBYTECODE :: Word8
pattern OP_INPUTBYTECODE = 0xca

-- | Pops an input index and pushes its sequence number.
pattern OP_INPUTSEQUENCENUMBER :: Word8
pattern OP_INPUTSEQUENCENUMBER = 0xcb

-- | Pops an output index and pushes its value in satoshis.
pattern OP_OUTPUTVALUE :: Word8
pattern OP_OUTPUTVALUE = 0xcc

-- | Pops an output index and pushes its locking script.
pattern OP_OUTPUTBYTECODE :: Word8
pattern OP_OUTPUTBYTECODE = 0xcd

-- | Pops an input index and pushes the token category of the coin it spends, followed by the capability byte
-- for a mutable or minting NFT.
pattern OP_UTXOTOKENCATEGORY :: Word8
pattern OP_UTXOTOKENCATEGORY = 0xce

-- | Pops an input index and pushes the NFT commitment of the coin it spends.
pattern OP_UTXOTOKENCOMMITMENT :: Word8
pattern OP_UTXOTOKENCOMMITMENT = 0xcf

-- | Pops an input index and pushes the fungible token amount of the coin it spends.
pattern OP_UTXOTOKENAMOUNT :: Word8
pattern OP_UTXOTOKENAMOUNT = 0xd0

-- | Pops an output index and pushes its token category, followed by the capability byte for a mutable or
-- minting NFT.
pattern OP_OUTPUTTOKENCATEGORY :: Word8
pattern OP_OUTPUTTOKENCATEGORY = 0xd1

-- | Pops an output index and pushes its NFT commitment.
pattern OP_OUTPUTTOKENCOMMITMENT :: Word8
pattern OP_OUTPUTTOKENCOMMITMENT = 0xd2

-- | Pops an output index and pushes its fungible token amount.
pattern OP_OUTPUTTOKENAMOUNT :: Word8
pattern OP_OUTPUTTOKENAMOUNT = 0xd3

-- | Reserved: named by the node, but fails with @BAD_OPCODE@ when executed, like any byte that is no opcode.
pattern OP_RESERVED3 :: Word8
pattern OP_RESERVED3 = 0xd4

-- | Reserved, as 'OP_RESERVED3'.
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
