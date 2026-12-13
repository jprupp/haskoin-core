# Haskoin Core

[![CI](https://github.com/jprupp/haskoin-core/actions/workflows/ci.yml/badge.svg)](https://github.com/jprupp/haskoin-core/actions/workflows/ci.yml)
[![Hackage](https://img.shields.io/hackage/v/haskoin-core.svg)](https://hackage.haskell.org/package/haskoin-core)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/jprupp/haskoin-core/blob/master/LICENSE)

Haskoin Core is a Bitcoin and Bitcoin Cash library for Haskell. It covers keys,
addresses, scripts, transactions, signing, PSBTs and blocks as data, the
data formats and the client of [Haskoin Store](https://github.com/jprupp/haskoin-store),
and the JSON-RPC and ZeroMQ clients of a full node.

Apart from its clients, of the store and of the node, it does no I/O of its
own: it never opens a socket or writes a file. You can use it in a wallet or
a block explorer, and bring your own storage. It does not speak to peers,
keep a chain or validate blocks: a node (bitcoind) does that, and a program
asks it, with the clients here or others.

- [API documentation](https://hackage.haskell.org/package/haskoin-core)
- [Changelog](https://github.com/jprupp/haskoin-core/blob/master/CHANGELOG.md)
- [Report a bug](https://github.com/jprupp/haskoin-core/issues)

## Contents

- [Features](#features)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Concepts](#concepts)
- [Usage guide](#usage-guide)
- [Module overview](#module-overview)
- [Security notes](#security-notes)
- [Development](#development)
- [Related projects](#related-projects)
- [License](#license)

## Features

- **Networks.** Bitcoin and Bitcoin Cash: mainnet, testnet3, testnet4 and
  regtest, and the chipnet of Bitcoin Cash; Bitcoin testnet3 is deprecated.
- **Keys.** secp256k1 keys, WIF, BIP-32 extended keys and paths, BIP-39
  mnemonics, SLIP-39 Shamir shares.
- **Signatures.** Deterministic ECDSA (RFC 6979) and BIP-340 Schnorr.
- **SHA-256.** A kernel in C that hashes with the SHA instructions of x86-64
  where the processor has them, four to seven times as fast as before, and
  otherwise with plain C, chosen at run time: the ids of transactions and
  blocks, the Merkle root and the signature hashes use it. Its header is
  installed for the C code of other packages. See
  [The SHA-256 kernel](#the-sha-256-kernel).
- **Addresses.** Base58, Bech32, Bech32m and CashAddr, including P2SH32 and the
  token-aware CashAddr types.
- **Scripts.** Script parsing and serialization, standard templates, BIP-67
  sorted multisig, the CashTokens prefix.
- **Transactions.** Building, signing and verifying P2PK, P2PKH, P2SH,
  multisig, P2WPKH, P2WSH, nested SegWit and Taproot key path spends, and
  on Bitcoin Cash the spends of coins that hold CashTokens.
- **Wallet tools.** Coin selection, and weight, size and fee estimates.
- **PSBT.** Versions 0 and 2, with the Taproot fields (BIP-174, BIP-370,
  BIP-371).
- **Taproot.** Script trees, output keys, witnesses, control blocks and
  signature hashes (BIP-341, BIP-342).
- **Blocks.** Blocks and headers as data: serialization, hashes, the compact
  target, the Merkle root, the subsidy, in ticks too for the one-minute
  blocks of Bitcoin Cash.
- **Bloom.** BIP-37 Bloom filters and the match of a transaction against one.
- **Haskoin Store.** The types of its REST API, with their JSON and binary
  forms, its requests, and a client for it.
- **Full node.** A JSON-RPC client and a ZeroMQ subscriber of Bitcoin Core
  and Bitcoin Cash Node: the RPC over TCP, ZeroMQ over TCP or a Unix socket.
- **Testing.** QuickCheck generators for the library's types.

### What is not included

- **Peer connections, chain management, proof of work and the validation
  of blocks and of the scripts of transactions.** A node does that: run
  bitcoind (Bitcoin Core or Bitcoin Cash Node) and ask it, with the clients
  of [Talking to a full node](#talking-to-a-full-node). The code that did
  it here is kept, unreleased, on the branch `validation` of this repository.
- **Address and transaction indexing.** Run
  [haskoin-store](https://github.com/jprupp/haskoin-store), and talk to it
  with the client here.
- **Signet, output descriptors, Miniscript and MuSig2.**
- **Signing with Schnorr signatures and `SIGHASH_UTXOS` on Bitcoin Cash.**
  `judgeInputs` verifies a Schnorr signature, of one key or in a multisig.
  Nothing here signs one, and `verifyStdTx` does not read one. ECDSA signs
  and verifies the spends of coins that hold tokens: see
  [CashTokens](#cashtokens).
- **BIP-39 word lists other than English.**

## Installation

### System library

Haskoin Core needs [libsecp256k1](https://github.com/bitcoin-core/secp256k1)
0.4.0 or later, built with its `ellswift` module (on by default), which the
binding secp256k1-haskell 3.1 links, and `pkg-config` to find it. Ubuntu
24.04 ships 0.2.0, which is too old; Ubuntu 26.04, Fedora, Homebrew and
Nixpkgs ship versions that do.

```sh
# Debian and Ubuntu
sudo apt-get install libsecp256k1-dev pkg-config

# macOS with Homebrew
brew install secp256k1 pkg-config

# Nix
nix-shell -p secp256k1 pkg-config
```

Check what you have with `pkg-config --modversion libsecp256k1`. On a system
with an older version, build the library from source and enable its recovery
module with `./configure --enable-module-recovery`; the `ellswift` module is on
by default.

### Compiler

The library is tested with GHC 9.10 and 9.12. It cannot build below GHC 9.10,
because `idx`, which writes the index of a derivation path step, takes a
required type argument. Your own code needs no language extension to call it.

### With Cabal

Add the packages to your `.cabal` file:

```cabal
build-depends:
    base
  , bytes
  , haskoin-core
  , text
```

You need `bytes` to serialize values with `runPutS` and `serialize`.

Run `cabal update` first. Haskoin Core needs a recent secp256k1-haskell, and a
stale package index makes the build fail with a dependency error.

### With Stack

Haskoin Core is not in Stackage, so add it to `stack.yaml` as an extra
dependency. Use the [latest version from Hackage](https://hackage.haskell.org/package/haskoin-core).

```yaml
resolver: nightly-2026-10-28
extra-deps:
  - haskoin-core-4.0.0
  - secp256k1-haskell-3.1.2
```

## Quick start

This program turns a mnemonic into the first receiving address of a BIP-84
wallet.

```haskell
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Data.Text (Text)
import Haskoin

-- This is the public BIP-39 test mnemonic. Never send coins to it.
mnemonic :: Text
mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

main :: IO ()
main = do
  seed <- either fail pure (mnemonicToSeed "" mnemonic)
  master <- either fail pure (makeXPrvKey seed)
  -- Hardened steps need the private key.
  account <- either fail pure (derivePath ("m/84'/0'/0'" :: HardPath) master)
  let accountPub = deriveXPubKey account
  -- The remaining steps only need the public key.
  receiving <- either fail pure (derivePubPath ("m/0" :: SoftPath) accountPub)
  (address, _publicKey) <- either fail pure (deriveWitnessAddr receiving (idx 0))
  print (addrToText btc address)
  -- => Just "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
```

The address is the one that [BIP-84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki)
publishes for this mnemonic.

## Concepts

A few conventions apply across the whole library. Reading this section first
will save you time.

### No context to pass

Signing, verifying and deriving keys are pure functions that take only their
data. The secp256k1 context that libsecp256k1 needs is created and randomized
once, inside secp256k1-haskell, the first time a function uses it, and is
shared by every thread. Up to version 1.6 most functions took that context as
an argument. From 2.0.0 none does, and there is nothing to create or pass around.

### Networks

A `Network` is a record of the parameters of one chain. Functions that depend on
the chain take one as their first argument.

| Value        | Chain                 | Name for `netByName` |
| ------------ | --------------------- | -------------------- |
| `btc`        | Bitcoin mainnet       | `btc`                |
| `btcTest`    | Bitcoin testnet3      | `btctest`            |
| `btcTest4`   | Bitcoin testnet4      | `btctest4`           |
| `btcRegTest` | Bitcoin regtest       | `btcreg`             |
| `bch`        | Bitcoin Cash mainnet  | `bch`                |
| `bchTest3`   | Bitcoin Cash testnet3 | `bchtest3`           |
| `bchTest4`   | Bitcoin Cash testnet4 | `bchtest4`           |
| `bchChip`    | Bitcoin Cash chipnet  | `bchchip`            |
| `bchRegTest` | Bitcoin Cash regtest  | `bchreg`             |

`btcTest`, Bitcoin testnet3, is deprecated: using it gives a warning when you
compile. Bitcoin Core has deprecated testnet3 in favour of testnet4, whose BIP94
rules stop the storms of minimum-difficulty blocks that made testnet3 hard to
use, and will remove it. Use `btcTest4` instead. `btcTest` is still in `allNets`
and `netByName` still finds it, so that code reading old testnet3 data keeps
working; a later major version will remove it. `bchTest3` is not deprecated:
Bitcoin Cash Node still supports testnet3.

The Bitcoin Cash testnet3 carries its number, `bchTest3` and `bchtest3`, as
testnet4 does, so that neither looks like the default test network of Bitcoin
Cash. Before 3.0.0 it was `bchTest` and `bchtest`. Its CashAddr prefix is still
`bchtest`, which every Bitcoin Cash test network shares.

`bchChip` is the chipnet of Bitcoin Cash Node, where the next upgrade starts six
months before the other networks. It began as a fork of testnet4 and shares its
genesis block and its network magic, so neither tells the two apart: ask a node
which chain it runs. Its port is 48333, and its one-minute blocks start at the
median time past 1794744000 (15 November 2026), not 1810382400.

The constants of each network are those of the reference node: Bitcoin Core
32.1 for Bitcoin and Bitcoin Cash Node 29.2.0 for Bitcoin Cash, which the field
`chain` names. The record holds what the library and the programs built on it
read: the prefixes of addresses and keys, the magic bytes, the genesis block,
SegWit, the fork id and the halving interval. It holds none of the rules of a
chain, such as proof of work or activation heights: those are the node's. One
activation is there all the same, `fasterBlocksTime`, the median time past from
which the blocks of Bitcoin Cash are one minute apart (May 2027), since it
changes the subsidy that a program reading the chain states: see
[Blocks and headers](#blocks-and-headers).

### Record fields

The library is built with `NoFieldSelectors`, so record fields are not functions.
Turn on `OverloadedRecordDot` in your modules and read fields with a dot.

```haskell
print btc.defaultPort
-- => 8333
print (map (.value) btc.genesisTx.outputs)
-- => [5000000000]
```

Many records share field names. `Tx` and `Psbt` both have `inputs`, for example.
To update such a field, import the module qualified and name the field through
it, as the [PSBT example](#psbt) does.

The bytes of a `Hash512`, `Hash256` or `Hash160` are `h.get`, but `get` is not
a field of these types: a record update such as `h {get = bytes}` does not
compile. An update checks nothing, and a hash must keep the length of its type.

### Errors

Functions that can fail return `Maybe` or `Either String`. The examples below
turn those into `IO` failures with `either fail pure`.

Some functions throw an exception out of pure code instead. They are for
values that your program writes itself, and each has another form for input
you do not control:

- Hashes, paths and public keys have `IsString` instances, so you can write
  them as literals. Those instances call `error` on bad input. For input you
  do not control, use `hexToTxHash`, `hexToBlockHash`, `parsePath` and
  `textToAddr`.

The derivation functions of extended keys throw nothing: they return
`Either String`. The index of a path step is a `PathIndex`, which cannot be
out of range, so a constant index is checked by the compiler and an index
read at run time is checked once, by `pathIndex`. See
[Extended keys](#extended-keys).

### Amounts

Amounts are satoshi, as `Word64`.

### Serialization

Most types have `Serial` instances, from the
[bytes](https://hackage.haskell.org/package/bytes) package, and also `Binary` and
`Serialize` instances, and `ToJSON` and `FromJSON` instances for JSON. Public
keys, signatures and output scripts are among them. The encoding of some types
depends on the network, so they have `Marshal` or `MarshalJSON` instances
instead, which take the `Network` as their first argument. `XPrvKey`,
`XPubKey`, `PrivateKey`, `Address`, `TxSignature` and `ScriptInput` are those.

| Task                | Encode                     | Decode                       |
| ------------------- | -------------------------- | ---------------------------- |
| Binary              | `runPutS (serialize x)`    | `runGetS deserialize bytes`  |
| Binary, whole input | `encodeSerial x`           | `decodeSerial bytes`         |
| Binary with network | `marshal net x`            | `unmarshal net bytes`        |
| Hexadecimal         | `encodeHex bytes`          | `decodeHex text`             |
| JSON                | `toJSON x`                 | `parseJSON value`            |
| JSON with network   | `marshalJSON net x`        | `unmarshalJSON net json`     |

`decodeSerial` and `unmarshal` fail when bytes are left over after the value,
and `decodeTx` does the same for a transaction. `runGetS deserialize` reads a
value from the start of the bytes and ignores the rest. `encodeSerial x` gives
the bytes of `runPutS (serialize x)`.

`decodeTx` reads a transaction as Bitcoin Core reads one from a peer: a zero
after the version is the marker of BIP 144, and not an input count. So it does
not read back a transaction with no inputs that has outputs, which a program
may write to hand it to a funder. `decodeLegacyTx` reads the old format only,
and such a transaction with it. On a network without SegWit, `getNetworkTx`
reads a transaction of a peer in the old format, as Bitcoin Cash Node does.

**Which one is fast.** All of these give the same bytes, but not at the same
price. `encodeSerial` and `decodeSerial` are the cheapest: they write into one
buffer of the exact length and read the bytes where they are. `decode` of
cereal reads the same way for transactions, their inputs and outputs,
outpoints, block headers, blocks and addresses, and `encode` writes the same
way for transactions, inputs, headers and blocks. But `encode` first allocates
a buffer of 4 kB whatever the value, which is most of the cost of a value of a
few bytes. `runPutS (serialize x)` and `runGetS deserialize` go through the
builder and the continuations of cereal one field at a time, and are several
times slower on a transaction: keep them for a value that is part of a longer
stream.

The module `Haskoin.Util.Direct` has the functions behind this, for your own
types: give `encodeDirect`, `decodeDirect` or `sizeDirect` a serializer written
for any `MonadPut` or `MonadGet`, or write the `put` and `get` of a cereal
instance with `putDirect` and `getDirect`. They give what cereal gives, errors
included.

```haskell
instance Serialize Record where
  put record = putDirect (serialize record)
  get = getDirect deserialize
```

Mark the `serialize` and `deserialize` of such a type `INLINEABLE`, so that GHC
can compile them for the monads of that module.

**Equal after a write and a read.** A value that is written and read is equal
to itself. A `Tx` holds more than its bytes say, and its `==` and `hash` look
at what is written. It keeps its witness in a list beside its inputs: no list
and a list of empty stacks are the same transaction, and so are a list with
and without the empty stacks of the last inputs, or with stacks beyond the
inputs. `show` and the fields still give what the value was built with, so
compare the values, not their fields.

### Hash byte order

`TxHash` and `BlockHash` show as hexadecimal in reversed byte order. This is the
form that Bitcoin Core and block explorers display, so you can paste those values
straight in. The serialized bytes keep the internal order.

## Usage guide

The examples below are fragments of `main` in this program. Paste one in place of
the comment to run it. If an example starts with `import` lines, add them to the
top of the file. A `-- =>` comment shows what the line above it prints.
`DuplicateRecordFields` lets an example build a record by its fields when
another record with a field of the same name is in scope.

```haskell
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Data.Bytes.Put (runPutS)
import Data.Bytes.Serial (serialize)
import Haskoin

main :: IO ()
main = do
  -- This is the public BIP-39 test mnemonic. Never send coins to it.
  seed <-
    either fail pure $
      mnemonicToSeed "" "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
  master <- either fail pure (makeXPrvKey seed)
  -- Paste an example here.
  pure ()
```

### Mnemonics

Generate entropy with a cryptographic source. This example uses the
[entropy](https://hackage.haskell.org/package/entropy) package.

```haskell
import qualified Data.ByteString as B
import System.Entropy (getEntropy)

-- 16 bytes of entropy give 12 words. 32 bytes give 24 words.
entropy <- getEntropy 16
words12 <- either fail pure (toMnemonic entropy)

-- The passphrase is optional. Use "" for none.
newSeed <- either fail pure (mnemonicToSeed "my passphrase" words12)
print (B.length newSeed)
-- => 64
```

`mnemonicToSeed` checks the words and the checksum. `fromMnemonic` gives the
entropy back.

A passphrase may hold any text, with two limits. It may not have more than 30
combining characters in a row, the limit of the Stream-Safe Text Format of
Unicode, which keeps the work on a passphrase from an untrusted source short.
And it may hold only characters that the Unicode data of the build assigns
(the package `unicode-data`). BIP-39 names no version of Unicode, and a code
point that a later version assigns could change the seed of a passphrase in a
later build of your program. With this limit, the seed that `mnemonicToSeed`
gives for a passphrase stays the same in every later build.

### Keys and signatures

```haskell
-- A secret key is 32 bytes. decodeSecKey refuses zero and values at or above
-- the curve order.
bytes <- maybe (fail "bad hex") pure (decodeHex "0000000000000000000000000000000000000000000000000000000000000001")
secret <- maybe (fail "bad key") pure (decodeSecKey bytes)

-- True asks for the compressed form of the public key.
let private = wrapSecKey True secret
    public = derivePublicKey private

print private
-- => PrivateKey {key = <redacted>, compress = True}
print (toWif btc private)
-- => "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
print (encodeHex (encodeSerial public))
-- => "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
print (addrToText btc (pubKeyAddr public))
-- => Just "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"

-- Sign and verify a hash.
let digest = doubleSHA256 bytes
    signature = signHash secret digest
print (verifyHashSig digest signature public.point)
-- => True
```

`fromWif btc text` reads a WIF key back. It refuses white space around the
key, which Bitcoin Core skips: trim a line of a file or a paste first.
`Haskoin` also re-exports the
[secp256k1-haskell](https://hackage.haskell.org/package/secp256k1-haskell) API,
which has the Schnorr functions such as `signSchnorr` and `verifySchnorr`.

### Extended keys

Paths have three types. A `HardPath` has only hardened steps. A `SoftPath` has
only normal steps, which a public key can derive. A `DerivPath` can mix both.
Hardened steps can be written `'`, `h` or `H`.

```haskell
account <- either fail pure (derivePath ("m/84'/0'/0'" :: HardPath) master)
let accountPub = deriveXPubKey account

print (xPubExport btc accountPub)
-- => "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V"

-- The account's public key derives all its receiving addresses.
receiving <- either fail pure (derivePubPath ("m/0" :: SoftPath) accountPub)
addresses <- either fail pure (map (\(address, _, _) -> address) <$> deriveWitnessAddrs receiving (idx 0))
print (map (addrToText btc) (take 2 addresses))
-- => [Just "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",Just "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"]
```

Pick the address function that matches the wallet standard:

| Standard | Address type        | Path          | One address               | List of addresses          |
| -------- | ------------------- | ------------- | ------------------------- | -------------------------- |
| BIP-44   | P2PKH               | `m/44'/0'/0'` | `deriveAddr`              | `deriveAddrs`              |
| BIP-49   | P2WPKH nested in P2SH | `m/49'/0'/0'` | `deriveCompatWitnessAddr` | `deriveCompatWitnessAddrs` |
| BIP-84   | P2WPKH              | `m/84'/0'/0'` | `deriveWitnessAddr`       | `deriveWitnessAddrs`       |
| BIP-86   | Taproot             | `m/86'/0'/0'` | `deriveTaprootAddr`       | `deriveTaprootAddrs`       |

A list of addresses runs from the index given to the last, 2^31 - 1, and
ends there: take the prefix you need. The hash that the three kinds of
address of a key hold is `xPubKeyHash` (`pubKeyHash` for a `PublicKey`).

The two functions of BIP-49 take the network first, and return `Left` on a
network without SegWit: `deriveCompatWitnessAddr btc account (idx 0)`. A nested
SegWit address is an ordinary P2SH address, so it has a text on Bitcoin Cash
too, and there any miner can take the coins sent to it. See
[Bitcoin Cash](#bitcoin-cash).

The two functions of BIP-86 give the Taproot address of a single key, spent
by its key path: the child key is the internal key, tweaked with no script
tree, as Bitcoin Core's descriptor `tr(KEY)` derives it. They return `Left`
where BIP 341 gives no output key for the tweak, about once in 2^128 keys,
and the list leaves such an index out, as it leaves out an invalid child.
`xPubTaprootAddr` gives the address of one extended key, and `p2trAddr` the
address of an output key that is already tweaked. For a key that commits to
scripts, see [Taproot](#taproot).

`xPrvExport` and `xPubExport` write the standard `xprv` and `xpub` forms.
`xPrvImport` and `xPubImport` read them back, and refuse white space around
the key, as `fromWif` does. The `ypub` and `zpub` prefixes are not supported.

#### Indices and paths in code

The index of a path step is a `PathIndex`: 0 to 2^31 - 1, without the hard
bit, which the step holds apart. `:|` is a hardened step and `:/` a soft one.
Write a constant index with `idx`, which the compiler checks:

```haskell
let account = Deriv :| idx 84 :| idx 0 :| idx 0 :: HardPath
    change = Deriv :/ idx 1 :: SoftPath
print (account ++/ change)
-- => DerivPath "/84'/0'/0'/1"
```

`idx 2147483648` does not compile: GHC says
`Cannot satisfy: 2147483648 <= 2147483647`. That catches the usual mistake
of a hardened index written with its hard bit, such as `0x8000002c` for
`44'`. There is no `Num` instance, so a bare `44` is not an index: a literal
of a type of its own goes through `fromInteger` at run time, where the
compiler cannot check it, and an index out of range would have to throw, or
wrap around and silently name another key.

An index known only at run time goes through `pathIndex`, which returns
`Nothing` for 2^31 or more, and `fromPathIndex` gives the number back:

```haskell
print (pathIndex 7, pathIndex 2147483648)
-- => (Just (idx 7),Nothing)
```

A `KeyIndex` is a whole child number, with the hard bit set for a hardened
child: the field `index` of an extended key, and the numbers of `pathToList`
and `listToPath`. `splitKeyIndex` turns one into the hard bit and a
`PathIndex`.

#### Keys without the child

Not every key has the child you ask for. BIP-32 writes the depth of a key in
one byte, so a key at depth 255 has no children, and a path cannot lead below
that depth. `xPubImport` and `xPrvImport` read a key at depth 255, as Bitcoin
Core does, so such a key can come from another party. The derivation
functions return `Either String` for that case, and for the child key that
BIP-32 calls invalid, which happens less than once in 2^127 derivations:
`prvSubKey`, `pubSubKey` and `hardSubKey` for one step, `derivePath` and
`derivePubPath` for a path, the address functions and the multisig
functions. None of them throws. To meet only the last case, check the key
once, before you derive from it: a key at depth `d` has descendants for
`255 - d` steps.

`parsePath` reads a path at run time. It returns a `ParsedPath`, which
`applyPath` applies to a private or a public key.

### Addresses

```haskell
let text = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"

print (textToAddr btc text)
-- => Just (WitnessPubKeyAddress {hash160 = "c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2"})

-- An address of another network is refused.
print (textToAddr bch text)
-- => Nothing

-- The output script an address pays to.
print (encodeHex <$> (addressToScriptBS =<< textToAddr btc text))
-- => Just "0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2"
```

`textToAddr` and `addrToText` handle every address format of a network.
`textToAddr` refuses white space around the address, as `fromWif` does.
`addrToBase58`, `addrToBech32` and `addrToCash` each write one chosen format.

### Scripts

`ScriptOutput` is a standard output script. Its constructors are `PayPK`,
`PayPKHash`, `PayMulSig`, `PayScriptHash`, `PayWitnessPKHash`,
`PayWitnessScriptHash`, `PayWitness`, `PayScript32Hash` and `DataCarrier`.

```haskell
let keyA = wrapPubKey True "02ff12471208c14bd580709cb2358d98975247d8765f92bc25eab3b2763ed605f8"
    keyB = wrapPubKey True "02fe6f0a5a297eb38c391581c4413e084773ea23954d93f7753db7dc0adc188b2f"
    -- BIP-67 sorts the keys, so that all signers build the same script.
    multisig = sortMulSig (PayMulSig [keyA, keyB] 2)

-- The address can fail, because a P2SH redeem script holds at most 520 bytes.
print (addrToText btc <$> payToScriptAddress multisig)
-- => Right (Just "39bgKC7RFbpoCRbtD5KEdkYKtNyhpsNa3Z")

-- OP_RETURN is 6a, then the push of 5 bytes, then "hello".
print (encodeHex (encodeSerial (DataCarrier ["hello"])))
-- => "6a0568656c6c6f"

-- Read the same bytes back.
script <- maybe (fail "bad hex") pure (decodeHex "6a0568656c6c6f")
print (decodeSerial script :: Either String ScriptOutput)
-- => Right (DataCarrier {pushes = ["hello"]})
```

Decoding a `ScriptOutput` fails for a script that matches no template. A `Script`
holds any script, as a list of `ScriptOp` values, so use that type for the others.
`encodeOutput` and `decodeOutput` convert between `ScriptOutput` and `Script`.

The templates are matched on their exact bytes: every hash and key is a direct
push. A multisig script whose keys are pushed with `OP_PUSHDATA1` is therefore
not a `PayMulSig`, although Bitcoin Core calls it `multisig`. A signature covers
the bytes of the script of its coin, and a `ScriptOutput` does not keep them, so
a `PayMulSig` must stand for one script only. The library does not sign or
verify the spend of such a coin. Nodes of Bitcoin do not relay that spend, and
on Bitcoin Cash no block holds it.

#### Opcodes on the two chains

Bitcoin and Bitcoin Cash split a script into opcodes in the same way, so one
`ScriptOp` type serves both, with one constructor per byte, and a script parses
without a network. The chains name twelve bytes differently. Their constructors
carry the Bitcoin name, but 0xba carries the Bitcoin Cash name
`OP_CHECKDATASIG`, and each has a pattern synonym for the other name:

| Byte       | Bitcoin                            | Bitcoin Cash                           |
| ---------- | ---------------------------------- | -------------------------------------- |
| 0x65, 0x66 | `OP_VERIF`, `OP_VERNOTIF`          | `OP_BEGIN`, `OP_UNTIL`                 |
| 0x7f–0x81  | `OP_SUBSTR`, `OP_LEFT`, `OP_RIGHT` | `OP_SPLIT`, `OP_NUM2BIN`, `OP_BIN2NUM` |
| 0x89, 0x8a | `OP_RESERVED1`, `OP_RESERVED2`     | `OP_DEFINE`, `OP_INVOKE`               |
| 0x8d, 0x8e | `OP_2MUL`, `OP_2DIV`               | `OP_LSHIFTNUM`, `OP_RSHIFTNUM`         |
| 0x98, 0x99 | `OP_LSHIFT`, `OP_RSHIFT`           | `OP_LSHIFTBIN`, `OP_RSHIFTBIN`         |
| 0xba       | `OP_CHECKSIGADD`                   | `OP_CHECKDATASIG`                      |

Both names build and match the same value: `OP_SPLIT == OP_SUBSTR`. The
opcodes that only Bitcoin Cash defines have constructors of their own:
`OP_CHECKDATASIGVERIFY` and `OP_REVERSEBYTES`, the introspection opcodes from
`OP_INPUTINDEX` (0xc0) to `OP_OUTPUTBYTECODE` (0xcd), the token opcodes from
`OP_UTXOTOKENCATEGORY` (0xce) to `OP_OUTPUTTOKENAMOUNT` (0xd3), and the
reserved `OP_RESERVED3` and `OP_RESERVED4`.

`Show` prints the constructor. To show an opcode as a chain names it, use
`opName`, which gives the name that the reference node of the network prints:

```haskell
print (opName btc OP_SUBSTR, opName bch OP_SUBSTR)
-- => ("OP_SUBSTR","OP_SPLIT")
```

Which opcodes a chain enables, and what each does, is a matter for the script
interpreter of that chain, which is the node's.

`payToWitnessScriptAddress` and `payToNestedScriptAddress` give the P2WSH and
P2SH-P2WSH addresses of a script. `payToNestedScriptAddress` takes the network
first, and fails on a network without SegWit.

The three functions return `Either`. A P2SH redeem script holds at most 520
bytes, which is a multisig of 15 compressed keys. On Bitcoin, coins sent to a
longer script could never be spent, so `payToScriptAddress` refuses it. A P2WSH
script holds up to 10,000 bytes, so a multisig of 16 to 20 keys needs P2WSH.
The limit of 520 bytes is the same on Bitcoin Cash, where it is stricter than
the network: see [Bitcoin Cash](#bitcoin-cash).

### Building and signing a transaction

```haskell
-- The key at m/84'/0'/0'/0/0 and its address.
key <- either fail pure (derivePath ("m/84'/0'/0'/0/0" :: DerivPath) master)
let address = xPubWitnessAddr (deriveXPubKey key)

-- The coin to spend, and the transaction that paid it. Both are made up.
-- The coin holds 100,000 satoshi.
coinScript <- maybe (fail "no output script") pure (addressToOutput address)
let amount = 100000
    fundingInput = TxIn (OutPoint "1111111111111111111111111111111111111111111111111111111111111111" 0) "" 0xffffffff
    funding = Tx 2 [fundingInput] [TxOut amount (encodeSerial coinScript)] [] 0
    coin = OutPoint (txHash funding) 0

-- Pay 99,000 satoshi. The 1,000 satoshi left over are the fee.
unsigned <-
  either fail pure $
    buildAddrTx btc [coin] [("bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g", 99000)]

-- SigInput describes the coin: its script, its amount, its tokens (none:
-- tokens exist only on Bitcoin Cash), the outpoint, the hash type, and the
-- redeem script.
signed <-
  either fail pure $
    signTx btc unsigned [SigInput coinScript amount Nothing coin sigHashAll Nothing] [key.key]

print (verifyStdTx btc signed [(coinScript, amount, Nothing, coin)])
-- => True
print (txVirtualSize signed)
-- => 110
print (txHash signed)
-- => "9a079e6b7939909415b7b027a19e093bc539dac5a2ed50df8beb0942ec821848"

-- This hexadecimal form is what you broadcast.
print (encodeHex (runPutS (serialize signed)))
-- => "01000000000101..."
```

`buildAddrTx` adds no change output. Whatever the outputs do not spend goes to the
miners as a fee, so list your change output along with the payments.

Fill in `SigInput` and pick the signing function by the type of the coin:

| Coin             | `script`               | `redeem`                 | Function              |
| ---------------- | ---------------------- | ------------------------ | --------------------- |
| P2PKH            | `PayPKHash`            | `Nothing`                | `signTx`              |
| P2SH multisig    | `PayScriptHash`        | `Just (PayMulSig ks m)`  | `signTx`              |
| P2WPKH           | `PayWitnessPKHash`     | `Nothing`                | `signTx`              |
| P2WSH            | `PayWitnessScriptHash` | `Just script`            | `signTx`              |
| P2SH-P2WPKH      | `PayWitnessPKHash`     | `Nothing`                | `signNestedWitnessTx` |
| P2SH-P2WSH       | `PayWitnessScriptHash` | `Just script`            | `signNestedWitnessTx` |
| Taproot key path | `PayWitness 1 key`     | `Nothing`                | `signTx`              |

The field `tokens` is `Nothing` for every coin of Bitcoin, and for a coin of
Bitcoin Cash without tokens; for a coin of Bitcoin Cash that holds tokens it is
their `TokenData`: see [CashTokens](#cashtokens). It has no default, so that
no caller forgets it.

For multisig, each signer can call `signTx` with their own keys. `mergeTxs`
combines the results for legacy inputs. For SegWit multisig, use a [PSBT](#psbt).

The digest of a SegWit version 0 input, and of every input on Bitcoin Cash, is
the one of BIP 143. It holds three hashes over all the inputs and all the
outputs of the transaction, which are the same for every input. `signTx`,
`mergeTxs`, `verifyStdTx`, `judgeInputs`, `signPsbt` and `finalizePsbt` compute
them once for a transaction. Code that computes the digests itself does the same:
`txSigHashes` takes the transaction once, and `txSigHashForkIdWith` gives the
digest of one input. `txSigHashForkId` computes the three hashes at each call,
so it is the function for one digest.

```haskell
-- The hashes that the digests of the inputs share, computed once.
let hashes = txSigHashes unsigned

print $ do
  -- The script code of a P2WPKH coin is the P2PKH script of its key.
  code <- case coinScript of
    PayWitnessPKHash keyHash -> encodeOutput (PayPKHash keyHash)
    _ -> Left "not a P2WPKH coin"
  mapM (\i -> txSigHashForkIdWith btc hashes code amount i sigHashAll) [0 .. length unsigned.inputs - 1]
-- => Right ["06c4ab89d1c30437a3f32fb31384d908bc9902f09a294dffd54a820942d8152d"]
```

`makeSignatureWith` signs one input from the same hashes. The legacy digest of
Bitcoin shares nothing between the inputs: it hashes a copy of the whole
transaction for each of them, by its design.

### Coin selection and fees

Make your coin type an instance of `Coin`. The library then picks coins and
estimates the fee from the kinds of the inputs and outputs. This example is a
complete program.

```haskell
{-# LANGUAGE OverloadedRecordDot #-}

module Main (main) where

import Data.Word (Word64)
import Haskoin

newtype Utxo = Utxo {amount :: Word64}

instance Coin Utxo where
  coinValue utxo = utxo.amount
  coinInputKind _ = InputWitnessPKHash

main :: IO ()
main = do
  let outputs = [OutputWitnessPKHash, OutputWitnessPKHash]
      coins = [Utxo 50000, Utxo 120000, Utxo 300000]
      target = 150000
      feeRate = 5

  -- The size is in virtual bytes, and the fee rate in satoshi per virtual byte.
  print (guessTxSize [InputWitnessPKHash] outputs)
  -- => 141
  print (guessTxFee feeRate [InputWitnessPKHash] outputs)
  -- => Right 705

  -- The result is the chosen coins and the change to send back to yourself.
  -- True keeps searching the rest of the list for a smaller solution.
  case chooseCoins target feeRate outputs True coins of
    Left err -> putStrLn err
    Right (chosen, change) -> print (map (.amount) chosen, change)
  -- => ([120000,50000],18955)
```

The change here is 170,000 - 150,000 - 1,045, where 1,045 is the fee for two
inputs and two outputs.

`chooseCoins` takes the coins in the order of the list, so sort them the way you
prefer first. The output list must include the change output.

The change can be smaller than the `dustThreshold` of its output kind, down to
one satoshi. Nodes do not relay such an output, so leave that change to the fee.
`chooseCoins` refuses a selection above `maxStandardTxWeight`, which nodes do not
relay either.

The estimates are upper bounds, because they count 72 bytes per signature. The
kinds include `InputPKHash`, `InputWitnessPKHash` and `InputTaproot`. See
`InputKind` and `OutputKind` in `Haskoin.Transaction.Builder` for all of them.

### PSBT

Use a PSBT when several parties or devices sign a transaction. This example
continues the one in [Building and signing](#building-and-signing-a-transaction).

```haskell
-- Continues the example above.
import qualified Haskoin.Transaction.Psbt as Psbt

-- Creator: start from the unsigned transaction.
let created = psbtOf unsigned

-- Updater: attach the transaction that paid each coin. The signer checks the
-- amount of the coin against it.
    updated = created {Psbt.inputs = map (insertNonWitnessUtxo funding) created.inputs}

-- This base64 text is what you pass to the signers.
let shared = encodePsbtBase64 updated

-- Signer: read the text, and sign every input the keys can sign.
received <- either fail pure (decodePsbtBase64 shared)
signedPsbt <- either fail pure (signPsbt btc (keySigner key.key) received)

-- Finalizer and extractor: check the signatures and build the transaction.
finalized <- either fail pure (finalizePsbt btc signedPsbt)
extracted <- either fail pure (psbtTransaction finalized)

-- RFC 6979 signatures are deterministic, so this is the same transaction.
print (extracted == signed)
-- => True
```

Some other useful functions:

- `xPrvSigner` signs from an extended private key, following the derivation
  records of the inputs.
- `combinePsbt` merges the copies that different signers return.
- `signPsbt` and `finalizePsbt` take one input at a time, as BIP 174 and Bitcoin
  Core do. `signPsbt` signs the inputs that the signer holds a key for. It leaves
  as it is an input that it cannot or may not sign, so each party can sign before
  the others have added their coins and scripts. It keeps the signatures that an
  input already has. To see what was signed, compare the inputs before and after.
- `signPsbt` refuses a whole PSBT for a sighash type only: a type that the signer
  does not accept, as BIP 174 asks, or a signature already on an input that is of
  another type than the one the input is signed with, as in Bitcoin Core.
- A Taproot signature commits to the coin of every input, so `signPsbt` leaves
  every Taproot input unsigned until each input has its coin, as Bitcoin Core
  does.
- `finalizePsbt` finalizes the inputs that are ready and leaves the others as
  they are. It builds the one final script that Bitcoin Core would build, and
  verifies the signatures that this script uses.
- `decodePsbt` checks the fields of BIP 174, BIP 370, BIP 371 and BIP 373. It
  keeps the hash preimages and the MuSig2 fields, and nothing here signs with
  them. A PSBT written here and the same PSBT written by Bitcoin Core can differ
  in the order of their keys, which BIP 174 leaves open: each side reads the
  other.
- `decodePsbt` refuses a PSBT of version 2 in which some inputs require a lock
  time as a height and others as a time. No transaction has both, so nobody can
  sign it. Bitcoin Core reads such a PSBT and gives no transaction for it.
- `insertWitnessUtxo` attaches a coin without the transaction that paid it. That
  is enough for a Taproot coin. For a SegWit version 0 coin, the amount is then a
  claim that the signature does not cover for the other inputs, and a signer can
  be led to burn coins as fee (CVE-2020-14199). `keySigner` and `xPrvSigner`
  therefore leave such a coin unsigned. Set `requirePreviousTx = False` on the
  `Signer` to sign it.
- `psbtFee` and `inputCoins` give the fee and the coins as the signer checks
  them. Show those to the user, not amounts read from the fields yourself.
- `psbtFee net psbt` gives a fee only when it is the fee of a transaction that
  can exist, from amounts that nobody can make up. It gives none when an input
  lacks its previous transaction, when two inputs spend the same coin, when the
  coins hold more than the `maxSatoshi` of the network, and when the outputs pay
  more than the coins hold.
- When all the inputs spend Taproot coins, the wallet of Bitcoin Core gives
  every coin as a witness output alone, so `psbtFee` has no fee for such a PSBT. A
  Taproot signature commits to the amount of every coin, unless its sighash type
  has `ANYONECANPAY`. So when your user signs one of those inputs without
  `ANYONECANPAY`, you can add up the amounts of `inputCoins` yourself: a false
  amount then makes the signature invalid. Otherwise attach the previous
  transactions with `insertNonWitnessUtxo` and call `psbtFee` again.
- `psbtTransaction` refuses a PSBT whose inputs are not all final.
  `psbtPartialTransaction` gives the transaction of a PSBT that is still being
  signed.
- `insertInputRedeemScript` and `insertInputWitnessScript` attach the scripts of
  P2SH and P2WSH coins.
- `withVersion Version2` converts a PSBT to version 2. `addInput` and `addOutput`
  then extend it.

### Taproot

```haskell
key <- either fail pure (derivePath ("m/86'/0'/0'/0/0" :: DerivPath) master)
let internalKey = (deriveXPubKey key).key

-- Nothing means that the output has no script tree.
output <- either fail pure (taprootScriptOutput (TaprootOutput internalKey Nothing))

print (addrToText btc =<< outputAddress btc output)
-- => Just "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"

-- Spend a made-up coin of 100,000 satoshi by its key path.
let coin = OutPoint "1111111111111111111111111111111111111111111111111111111111111111" 0
    unsigned = buildTx [coin] [(output, 99000)]

signed <-
  either fail pure $
    signTx btc unsigned [SigInput output 100000 Nothing coin sigHashDefault Nothing] [key.key]

print (verifyStdTx btc signed [(output, 100000, Nothing, coin)])
-- => True
```

The signature commits to every coin the transaction spends. `signTx` therefore
needs a `SigInput` for every input of a Taproot transaction.

To commit to scripts, pass a `MAST` in place of `Nothing`. `signTx` only signs key
path spends. `signPsbt` also signs a script path when the leaf is a single key
check, `<key> OP_CHECKSIG`. For other scripts, build the witness yourself with
`taprootSigHash` and `encodeTaprootWitness`.

`taprootSigHash` hashes every input and every output of the transaction, so it
is the function for one digest. For the digest of each input, or for several
digests of one input, take the hashes that they share once with
`taprootTxHashes`, and each digest with `taprootSigHashWith`:

```haskell
-- The outputs that the inputs spend, one for each input and in their order.
let spent = [TxOut 100000 (encodeSerial output)]

print $ do
  hashes <- taprootTxHashes unsigned spent
  mapM (\i -> taprootSigHashWith hashes i sigHashDefault Nothing Nothing) [0 .. length spent - 1]
-- => Right ["bc2a6f20493e9377e4214f713ff3168c3eec0e8d07c1c18f3d9756df8602ef6c"]
```

`signTx`, `verifyStdTx`, `judgeInputs`, `signPsbt` and `finalizePsbt` do this
themselves: they hash the inputs and the outputs of a transaction once for all
its Taproot inputs.

`checkTapTree` tells whether BIP 341 lets every leaf of a tree be spent. A leaf
can be at most 128 levels deep, and its version must be even and not `0x50`.
`taprootOutputKey` and `taprootScriptOutput` give `Left` for a tree that it
refuses, so that no address is made for a leaf whose spend no node relays.
Bitcoin Core builds no output for a tree deeper than 128 either. A leaf deeper
than 128, or of an odd version, can never be spent. A leaf of version `0x50`
can, in a block: the consensus rules of Bitcoin Core take its spend when the
control block starts with `0x51` or comes before an annex. BIP 341 does not
allow that version, and the library builds no such spend.

### SLIP-39 secret sharing

[SLIP-39](https://github.com/satoshilabs/slips/blob/master/slip-0039.md) splits a
secret into mnemonic shares, and a threshold of shares rebuilds it. It is
available from version 1.6.0. The `Haskoin` module does not re-export it, so
import it yourself.

```haskell
import qualified Haskoin.Crypto.Keys.Slip39 as Slip39

-- One group of 3 members, of which 2 rebuild the secret.
let scheme = Slip39.Scheme 1 [(2, 3)]
    -- A secret has at least 16 bytes, and an even number of them.
    -- Use random bytes in practice.
    secret = "0123456789abcdef"

-- True makes the shares extendable. 1 sets the cost of the encryption.
groups <- either fail pure =<< Slip39.generateMnemonics scheme True 1 "passphrase" secret
let shares = concat groups

print (length shares)
-- => 3
print (Slip39.combineMnemonics "passphrase" (take 2 shares))
-- => Right "0123456789abcdef"
print (Slip39.combineMnemonics "passphrase" (take 1 shares))
-- => Left "Group 0 has 1 share, but its member threshold is 2"
```

A wrong passphrase is not an error. It returns a different secret, as the
specification requires. The passphrase must be printable ASCII, which the
specification requires too. A SLIP-39 share is not a BIP-39 mnemonic, and one
cannot be converted into the other.

`Scheme` can also describe two levels. For example, `Scheme 2 [(1, 1), (2, 3),
(3, 5)]` needs two of the three groups, each with its own member threshold.

### Bitcoin Cash

Pass `bch` wherever the examples above pass `btc`. A few things differ.

```haskell
-- The BIP-44 coin type of Bitcoin Cash is 145.
key <- either fail pure (derivePath ("m/44'/145'/0'/0/0" :: DerivPath) master)
let address = xPubAddr (deriveXPubKey key)

-- addrToText writes CashAddr on Bitcoin Cash.
print (addrToText bch address)
-- => Just "bitcoincash:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6"
print (addrToBase58 bch address)
-- => Just "1mW6fDEMjKrDHvLvoEsaeLxSCzZBf3Bfg"

-- textToAddr reads both forms.
print ((== Just address) (textToAddr bch "1mW6fDEMjKrDHvLvoEsaeLxSCzZBf3Bfg"))
-- => True

-- SegWit addresses do not exist on Bitcoin Cash.
print (addrToText bch (xPubWitnessAddr (deriveXPubKey key)))
-- => Nothing

-- Nor do the nested ones, which the library refuses to make there.
print (xPubCompatWitnessAddr bch (deriveXPubKey key))
-- => Nothing
```

A nested SegWit address (P2SH-P2WPKH or P2SH-P2WSH) is an ordinary P2SH
address, so it has a valid text on Bitcoin Cash, and a payer can send coins to
it. Bitcoin Cash has no witness. A block there may spend such coins with the
witness program alone, without a signature, and nodes do not relay that spend:
any miner can take the coins, and the owner cannot spend them without a miner.
This is why `pubKeyCompatWitnessAddr`, `p2shP2wpkhAddr`,
`payToNestedScriptAddress`, `xPubCompatWitnessAddr`, `deriveCompatWitnessAddr`
and `deriveCompatWitnessAddrs` take the network, and give no address where it
has no SegWit.

`addrToBase58` writes the legacy form of a P2SH32 address too, and `textToAddr`
reads it, as Bitcoin Cash Node does: the version byte of a script address and
the 32 bytes of the hash, 50 or 51 characters. Software that knows only the
legacy addresses of 20 bytes refuses that text. Prefer CashAddr.

A P2SH redeem script holds at most 520 bytes in this library, on every network.
Bitcoin Cash spends a redeem script of up to 9,997 bytes since May 2025, so the
library is stricter than the network there: `payToScriptAddress`, `toP2SH` and
`deriveMSAddr` give no address for a longer script, such as a multisig of 16 to
20 keys, `signTx` and `signPsbt` do not sign its coins, and `verifyStdTx` does
not verify a spend of them. The refusal loses no coins: it is the safe side of
one limit for every chain.

`signTx` sets the fork id flag of the signature hash when the network needs it.
Pass `sigHashAll` as usual.

A [PSBT](#psbt) is the one of BIP 174 on Bitcoin Cash too. `signPsbt` signs it
with the fork id flag, and Bitcoin Cash Node accepts the transaction that
`finalizePsbt` and `psbtTransaction` then give. The PSBT itself does not pass
between the library and that node once it holds a coin. The node names BIP 174
for its PSBT, and writes the coin of an input another way: `walletprocesspsbt`
puts it under the key 0x00 as an output, where BIP 174 has the previous
transaction. `decodePsbt` refuses that PSBT and names the form, and `decodepsbt`
of the node refuses a PSBT whose input has its previous transaction. The library
keeps to BIP 174, and the previous transaction is what makes an amount more than
a claim: see `decodePsbt`. To work with the wallet of the node, take its unsigned
transaction, make the PSBT with `psbtOf` and `insertNonWitnessUtxo`, and send
the node the transaction of `psbtTransaction`.

Bitcoin Cash applies to every block three rules of encoding that Bitcoin
applies only to the transactions it relays: the S of an ECDSA signature is low,
a key is compressed or uncompressed, and an input script pushes each item by
the shortest push that holds it. A node of Bitcoin Cash drops the peer that
sends it a transaction that breaks one. `verifyStdTx` and `judgeInputs` verify
no input that breaks one, on any network. `decodeStrictSig`,
`verifyHashSig` and `importPubKey` follow the consensus of Bitcoin, and take
more than a block of Bitcoin Cash can hold: to verify a signature of Bitcoin
Cash with them, check `isCanonicalHalfOrder` too, and read the key with
`decodePubKey`.

On Bitcoin Cash a signature of 64 bytes before its hash type byte is a Schnorr
signature, also when its bytes are the DER form of an ECDSA signature that
verifies. Such a signature is rare by accident, and a computer makes one on
purpose in a minute. `decodeTxSig` refuses that length on the Bitcoin Cash
networks, so `decodeInput` and `verifyStdTx` do not take it for an ECDSA
signature, and `judgeInputs` reads it as a Schnorr signature. `decodeStrictSig`
reads it: with that function, check `isCashSchnorrLength` too. `signTx` does
not hand out such a signature. When one comes out, which the specification of
Bitcoin Cash gives one chance in 2^49, it fails and says to change the
transaction and sign again.

#### CashTokens

An output of Bitcoin Cash can hold tokens (CHIP-2022-02). They are written at
the front of the script field of the output, before the locking script, as a
token prefix that starts with the byte `0xef`. `splitTokenData` reads the
prefix into a `TokenData`, with the category, the fungible amount and the
non-fungible token, and gives back the locking script after it.
`encodeTokenPrefix` writes the prefix. `scriptToAddressBS` takes the prefix off
by itself on the Bitcoin Cash networks; on Bitcoin `0xef` is no prefix, and
such a script has no address.

```haskell
-- Output 4 of transaction e3abdbdc…f5a809 holds 110,830 tokens on a P2PKH script.
field <-
  maybe (fail "bad hex") pure . decodeHex $
    "ef2c06f3b2565d0818a8e41f58beff5918d5dbdc64b11ee8ad474e499751cde07f10feeeb00100\
    \76a9146e0810ceea13412b73feb41566a3d2d0ce54e10188ac"

-- The address is that of the locking script, in its plain form.
let address = either error id (scriptToAddressBS bch field)
print (addrToText bch address)
-- => Just "bitcoincash:qphqsyxwagf5z2mnl66p2e4r6tgvu48pqyhmvay0uy"

-- The token-aware form of the same address, for a wallet that handles tokens.
print (addrToText bch =<< tokenAwareAddress address)
-- => Just "bitcoincash:zphqsyxwagf5z2mnl66p2e4r6tgvu48pqys3lr2frh"

-- The tokens.
let tokens = either error fst (splitTokenData field)
print (fmap (.amount) tokens)
-- => Just 110830
print (fmap (.category) tokens)
-- => Just "7fe0cd5197494e47ade81eb164dcdbd51859ffbe581fe4a818085d56b2f3062c"
```

Why the plain form: a token-aware CashAddr (type 2 for P2PKH, 3 for P2SH and
P2SH32) locks coins with the same script as the plain one. It only tells a
sender that the receiver will not burn tokens by spending them as plain coins.
A wallet receives coins with and without tokens at the same script, so an index
that used the token-aware form for outputs with tokens would split the history
and the balance of one address in two. Bitcoin Cash Node shows the plain form
too, with the tokens beside it. Use `tokenAwareAddress` to show or hand out the
token-aware form, and `plainAddress` to turn a token-aware address that a user
gives back into the address that `scriptToAddressBS` returns.

The other side of that choice: nothing in the address says that an output
holds tokens. A server that lists the unspent outputs of an address must give
the tokens of each one too, from `splitTokenData`, so that a wallet can leave
them out. A wallet that spends such an output as a plain coin burns its tokens,
or signs without the token prefix and has the transaction refused.

##### Spending coins that hold tokens

The digest that a signature of Bitcoin Cash commits to covers the tokens of
the coin it spends: the token prefix goes after the outpoint and before the
script code (`SignatureHash` of Bitcoin Cash Node). A signature made without
them does not verify, and the node refuses the transaction. So `SigInput` has
the field `tokens`, and the coins of `verifyStdTx` and `mergeTxs` have the
tokens after the amount. `buildTokenTx` builds outputs that hold tokens.

```haskell
-- A coin of 100,000 satoshi that holds 1,000 tokens, on a made-up outpoint.
let key = PrivateKey "0000000000000000000000000000000000000000000000000000000000000001" True
    coinScript = PayPKHash (addressHash (encodeSerial (derivePublicKey key)))
    coin = OutPoint "1111111111111111111111111111111111111111111111111111111111111111" 0
    category = "2222222222222222222222222222222222222222222222222222222222222222"
    tokens = TokenData category 1000 Nothing

-- Send 600 tokens on, keep 400. The outputs hold the satoshi a node asks of
-- an output with tokens; the rest is the fee.
unsigned <-
  either fail pure $
    buildTokenTx
      bch
      [coin]
      [ (coinScript, 20000, Just (TokenData category 600 Nothing)),
        (coinScript, 20000, Just (TokenData category 400 Nothing))
      ]
signed <-
  either fail pure $
    signTx bch unsigned [SigInput coinScript 100000 (Just tokens) coin sigHashAll Nothing] [key.key]

print (verifyStdTx bch signed [(coinScript, 100000, Just tokens, coin)])
-- => True
-- The same signature does not verify for the coin without its tokens.
print (verifyStdTx bch signed [(coinScript, 100000, Nothing, coin)])
-- => False
```

`signTx` signs such a coin in every form that it signs on Bitcoin Cash: P2PK,
P2PKH, a bare multisig and P2SH of those. `judgeInputs` reads the tokens from
the script field of the coin. On Bitcoin the field `tokens` must be `Nothing`:
`signTx`, `mergeTxs` and `buildTokenTx` fail otherwise, and `verifyStdTx` does
not verify such an input. The tests sign such spends, and have Bitcoin Cash
Node take them on regtest.

What is not done: `SIGHASH_UTXOS`, which came with CashTokens and makes a
signature commit to the coins of every input, is refused by the digests (it
needs the coins of all the inputs, which `SigInput` does not have); Schnorr
signatures; and coins of P2SH32. `signPsbt` leaves a coin with tokens alone:
Bitcoin Cash Node has its own form of PSBT, which the library does not read.

Before 3.0.0 these outputs had no address. An index of addresses built with an
older version left them out, and must be rebuilt, or have them added, before it
runs with 3.0.0. Otherwise spending one of them takes from a balance an amount
that was never added to it.

What is not checked: the rules that need the whole transaction, such as the
category being an input of it and the amounts adding up, and the limit on the
length of a commitment, which is a validation rule that has changed between
network upgrades.

### Blocks and headers

```haskell
print (headerHash btc.genesisHeader)
-- => "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"

-- 3.125 BTC since the halving at this height.
print (computeSubsidy btc 840000)
-- => 312500000

-- The Merkle root of the genesis block is its one transaction's id.
print (buildMerkleRoot (map txHash (genesisBlock btc).txs) == Right btc.genesisHeader.merkle)
-- => True
```

Blocks and headers are data here: their types, serialization, JSON and hashes,
the compact form of a target (`decodeCompact`, `encodeCompact`), and the
Merkle root of the transactions of a block (`buildMerkleRoot`), which refuses
a mutated tree, as Bitcoin Core does. The library keeps no chain of headers and
checks no proof of work: a program that needs a chain asks a node for it.

#### One-minute blocks on Bitcoin Cash

Bitcoin Cash makes its blocks one minute apart instead of ten from May 2027
(CHIP-2025-03 "Faster Blocks"). What was counted in blocks is then counted in
*ticks*, seconds of the target time between blocks: a block of ten minutes adds
600 ticks to the chain, a block of one minute 60. The subsidy is a tenth, and
halves at the same ticks as before. `computeSubsidy` counts blocks of ten
minutes: it is right on Bitcoin, and on Bitcoin Cash up to the block that
switched. `Haskoin.Network.Ticks` is right on both:

```haskell
-- On a chain of Bitcoin Cash that switched at block 1,000,000: that block is
-- still one of ten minutes, the next one is of one minute.
print (blockSubsidy bch (Just 1000000) 1000000)
-- => 312500000
print (blockSubsidy bch (Just 1000000) 1000001)
-- => 31250000
print (blockTicks (Just 1000000) 1000001)
-- => 600000060
```

The height at which a chain switched is not known in advance: it is the first
block whose median time past is at or after `fasterBlocksTime` of the network,
and it may differ between two branches until one is buried.
`fasterBlocksHeight net timeAt tip` finds it for the chain that ends at a block,
given how to read the time of the block of that chain at a height: from the
headers in memory, or from a database. It is `Nothing` until the chain has
switched, and on Bitcoin.

### The SHA-256 kernel

Bitcoin hashes nearly everything with SHA-256, most of it twice: the id of
each transaction and block, each node of a Merkle tree, each signature hash.
Most x86-64 processors made since about 2017 (AMD Zen, Intel from Ice Lake)
have instructions that compute SHA-256, and crypton, which the library hashed
with before, does not use them. The library has its own kernel in C
(`cbits/haskoin_sha256.c`), which asks the processor once, at the first
hash, which implementation it can run: the SHA instructions, else plain C.
The same program runs on any processor; on other architectures only the
plain C is compiled. `sha256`, `doubleSHA256`, `doubleSHA256Pair` and the
SHA-256 of `addressHash` use it, and so `txHash`, `headerHash`, `taggedHash`,
`buildMerkleRoot` and the signature hashes, with the same results. A double
SHA-256 of 250 bytes, a transaction of ordinary size, takes 281 ns with the
instructions where it took 1,472 ns (see the CHANGELOG for every size).

`Haskoin.Crypto.Hash.Kernel` gives the kernel as bytes, for a program that
hashes in bulk: a message in pieces without copying them together, and many
messages in one call. Without the SHA instructions, a processor with AVX2
hashes eight messages of a batch at once, about three times as fast as one
after the other; `buildMerkleRoot` hashes each level of its tree that way.

```haskell
import qualified Haskoin.Crypto.Hash.Kernel as Kernel

print (encodeHex (Kernel.doubleSha256Pieces ["ab", "c"]))
-- => "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358"
print Kernel.implementations
-- => [ShaNi,Avx2,Portable] on a processor with both, [Portable] on ARM
```

Nothing makes the library take a slower implementation: a program always
hashes with the fastest code its processor runs. The functions of
`Haskoin.Crypto.Hash.Kernel` that end in `With` take an implementation of
`Kernel.implementations` for their own call only, so that the tests and the
benchmarks check and time each one on the same machine.

A message of 64 KiB or more is hashed with a `safe` foreign call, which lets
the garbage collector run in other threads meanwhile; a shorter one with an
`unsafe` call, which costs much less but holds the collector up for its
length.

The C code of another package can call the kernel directly. haskoin-core
installs the header `haskoin_sha256.h`, which documents each function, and
its library holds the symbols, all named `haskoin_sha256...`. A package that
depends on haskoin-core needs nothing more in its `package.yaml`:

```c
#include "haskoin_sha256.h"

void transaction_id(uint8_t id[HASKOIN_SHA256_SIZE], const uint8_t *tx, size_t size)
{
    haskoin_sha256d(id, tx, size);
}
```

### Bloom filters

A Bloom filter of BIP 37 picks transactions by what they pay to or spend,
without saying exactly what: it answers "maybe" for what was put in it and,
at a rate the maker chooses, for other things too. A client of Haskoin Store
sends one to choose the transactions that its stream of events tells it of,
as a light client once sent one to a node. The filter, its serialization and
its limits are those of the reference nodes, so a filter made for a node
works here too.

```haskell
import Data.Maybe (isJust)

-- A filter for ten items with one false match in a thousand.
let filter0 = bloomCreate 10 0.001 0 BloomUpdateAll
    txid = txHash btc.genesisTx
    filter1 = bloomInsert filter0 (runPutS (serialize txid))
print (bloomContains filter1 (runPutS (serialize txid)))
-- => True
-- The filter holds the id of the genesis transaction, which then matches.
print (isJust (bloomRelevantUpdate btc filter1 btc.genesisTx))
-- => True
```

`bloomRelevantUpdate net filter tx` says whether a transaction matches, and
gives the filter with the outputs that it follows added, as a node does
(`BloomUpdateAll` follows every matching output). It takes the network,
because Bitcoin Cash Node matches the locking script of an output that
carries tokens, and a bare multisig of at most 16 keys.

### Talking to a full node

The full node of each chain, Bitcoin Core for Bitcoin and Bitcoin Cash Node
for Bitcoin Cash, speaks to the network and holds the rules; this library
does neither. A program talks to the node through two clients:
`Haskoin.Bitcoind.Rpc` asks over JSON-RPC, and `Haskoin.Bitcoind.Zmq` hears
over ZeroMQ. The RPC reaches the node on a TCP port; ZeroMQ on a TCP port
or a Unix socket (`Haskoin.Bitcoind.Endpoint`). They are separate imports: `import Haskoin`
does not bring them in.

The two go together by one rule: nothing is read from the RPC on a clock.
The program hears through ZeroMQ that a block or a transaction came, and
reads what it needs over the RPC then. It reads the state of the node whole
only when it may have missed something: at the start, after each new
connection to the publisher (`Subscribed`), and when the counter of a topic
skipped (`Skipped`). A loop that asks the node every few seconds is late by
its period, works the node for nothing, and hides a lost publisher behind
answers that look right.

```haskell
import qualified Data.ByteString as B
import qualified Data.Text.IO as T
import Haskoin.Bitcoind.Endpoint (Endpoint (..))
import Haskoin.Bitcoind.Rpc
import Haskoin.Bitcoind.Zmq

let node = RpcConfig (TcpEndpoint "127.0.0.1" 8332) (CookieFile "/var/lib/bitcoind/.cookie")
    failed = T.putStrLn . describeRpcError
    -- read the state of the node whole: here, only its height
    readAll = call node getBlockchainInfo >>= either failed (print . (.blocks))
    -- connect again or not, on an event of the program: here, never
    stopAfter end = T.putStrLn (describeZmqEnd end) >> pure False
    onEvent event = case event of
      Subscribed -> readAll
      Received m -> case (m.continuity, m.notice) of
        (Skipped _, _) -> readAll
        (_, Right (BlockHashNotice h)) -> call node (getBlockRaw h) >>= either failed (print . B.length)
        _ -> pure ()
      Ended _ -> pure ()
_ <- zmqFollow btc (TcpEndpoint "127.0.0.1" 28332) [HashBlock, HashTx] stopAfter onEvent
```

Each RPC method is a typed value (`getBlockchainInfo`, `getBlockRaw`,
`getRawMempool`, `sendRawTransaction`, `testMempoolAccept`,
`getZmqNotifications` and others), run alone with `call` or with others in
one request with `one` and `runBatch`; any other method is called by its
name with arguments of JSON (`rawMethod`). A call gives its result or an
`RpcError` that keeps apart a node that cannot be reached
(`RpcCannotConnect`: nothing was sent), one that may have run the call
without answering (`RpcNoAnswer`), one that is starting (`RpcWarmingUp`), a
refusal with its status and body (`RpcHttpStatus`, such as the 403 of a
method that `-rpcwhitelist` forbids), an error of the node with its code
(`RpcNodeError`) and an answer that cannot be read. Nothing is retried, and
the password is never shown. The calls go through the JSON-RPC client of
[warpy](https://github.com/jprupp/warpy) (`Warpy.Rpc`): each call is one
request of HTTP/1.1 on a connection of its own, with TCP keepalive, its
answer read by its `Content-Length`, and the cookie file read again for
each request. Read to the end of the connection, as HTTP/1.0 must, a call
took 50 ms on Bitcoin Core, which closes late; a connection kept open would
hold up the stop of Bitcoin Cash Node for 30 s. A call waits as long as the
node takes; `callWithin` and `runBatchWithin` bound it, with the nodes' own
values: `rpcClientTimeout` (900 s, as `bitcoin-cli`) or `rpcServerTimeout`
(30 s, after which the node gives up).

Where the nodes differ, the types say so. `getRawMempoolSequence`, the
mempool with the sequence that places it among the messages of the topic
`sequence`, is Bitcoin Core's; the size of a mempool entry is a virtual size
on Bitcoin Core and a size in bytes on Bitcoin Cash Node (`EntrySize`); the
fee check of `sendRawTransactionWith` and the hashes of `getTxOutSetInfo`
are each one node's. Each difference was seen on both nodes.

The topics are `hashblock`, `hashtx`, `rawblock` and `rawtx` on both nodes,
`sequence` on Bitcoin Core and `hashds` and `rawds` (double spends) on
Bitcoin Cash Node. Neither node serves its RPC on a Unix socket, and the RPC client
refuses an endpoint that is one (`RpcCannotConnect`); both publish ZeroMQ on one, written
`unix:PATH` for Bitcoin Core and `ipc://PATH` for Bitcoin Cash Node
(`nodeZmqOption`). The ZeroMQ client is ZMTP 3.0 written in Haskell, not a
binding of libzmq: it needs no library of the system, and it reports every
end of a connection (`Ended`) where libzmq would connect again unseen. It
has no timer of its own: when to connect again is the caller's choice
(`zmqFollow`), and a dead TCP connection is found by the kernel's keepalive
probes. A node whose Unix socket has its queue of waiting connections full
is waited for, as a blocking socket does, not refused at once (warpy's
`openUnix`; it needs a program linked with `-threaded`). The headers of the
modules say more.

#### Finding the user's own node

A program that runs beside a node of its user need not be told where it is.
`Haskoin.Bitcoind.Local` finds it from its files as the node's own
`bitcoin-cli` would with no arguments: the default data directory
(`~/.bitcoin` on Linux, `~/Library/Application Support/Bitcoin` on macOS),
`bitcoin.conf` read by that node's rules (sections, the options that count
outside `[main]` only in their network's section, `includeconf`, negations,
which of repeated values wins, `datadir`, `blocksdir`, `rpcconnect`,
`rpcport`, `rpccookiefile`, `rpcuser` and `rpcpassword`), and the defaults
of each chain and network. Both nodes use `~/.bitcoin` and the same ports,
so the program says which node and network it wants (`NodeNetwork`), and
the probe tells a node of the other chain by the name in its `subversion`
(`/Satoshi:` or `/Bitcoin Cash Node:`), which a user cannot change, and the
network by its `chain`. `Haskoin.Bitcoind.Zmq.Discover` then asks the node
where it publishes the topics that the program needs, or writes for the user
the lines to add to its `bitcoin.conf`, in that node's syntax:

```haskell
import qualified Data.Map.Strict as Map
import qualified Data.Text.IO as T
import Haskoin.Bitcoind.Local
import Haskoin.Bitcoind.Zmq (Topic (..))
import Haskoin.Bitcoind.Zmq.Discover

main :: IO ()
main = do
  env <- currentEnvironment
  findLocalNode env (NodeNetwork BitcoinCore Main) >>= \case
    Left e -> T.putStrLn (describeConfigError e)
    Right node ->
      probeLocalNode node >>= \case
        Answering facts -> do
          print facts.version
          discoverZmq node.rpc (configPath node.configFile) [HashBlock, HashTx] >>= \case
            Left problem -> T.putStr (describeZmqDiscovery problem)
            Right sockets -> print (Map.toList sockets)
        other -> T.putStrLn (describeProbe other)
```

A program that is told no network at all asks for the node that runs:
`findDefaultNode env kind` is the node that `bitcoin-cli` of that kind
talks to when run with no argument, on the network that `bitcoin.conf`
chooses (`regtest=1`, `chain=testnet4`, `chipnet=1`..., in the default
section or in an included file), main when it chooses none, with that
network's section, port and cookie; two networks chosen at once are
refused, as the nodes refuse them. The kind stays an argument because the
two nodes know different options: `chipnet=1` chooses a network for
Bitcoin Cash Node and nothing for Bitcoin Core, which takes main.
`findDefaultNodes env` reads the files by both nodes' rules; probe each
reading, and the one that answers says which node runs:

```haskell
import Haskoin.Bitcoind.Local

followWhatRuns :: IO (Maybe (LocalNode, NodeFacts))
followWhatRuns = do
  env <- currentEnvironment
  readings <- findDefaultNodes env
  probes <- mapM (\node -> (,) node <$> probeLocalNode node) [n | (_, Right n) <- readings]
  return $ case [(n, f) | (n, Answering f) <- probes] of
    found : _ -> Just found
    [] -> Nothing
```

Nothing is written in the node's data directory, and the password never
appears in an error. The search does not look at the running processes: a
node of the user is one that runs from the data directory in the user's
home, with a cookie the user can read. Windows is not handled.

### Haskoin Store: its data and its client

[Haskoin Store](https://github.com/jprupp/haskoin-store) indexes the chain of
a node and serves it over a REST API. Three modules hold what a program needs
to talk to it, and what the store itself writes and reads. They are separate
imports: `import Haskoin` does not bring them in.

- `Haskoin.Store.Data`: the types that the server answers with (blocks,
  transactions, balances, unspent outputs, extended public keys, health
  checks, the state of its database (`DbStats`, from `/dbstats`), events,
  and the Blockchain.info compatible formats), with their
  JSON. The types that the server keeps in its database also have a binary
  encoding, for the server's own use.
- `Haskoin.Store.WebCommon`: the requests of the API, one type per endpoint,
  with their paths and parameters.
- `Haskoin.Store.WebClient`: `apiCall`, which sends a request and reads the
  answer, and `apiEvents`, which listens to the events of a server. It is
  kept for compatibility, a layer over the client on warpy
  (`Haskoin.Store.Api.Client`, below), with its functions and errors
  unchanged.

The types and the client live with the rest of the library, rather than in a
package of their own (haskoin-store-data, up to 5.0.0), so that a wallet that
reads balances from a store and signs with this library depends on one
package, and the store and its clients cannot use two versions of the types
of the chain.

```haskell
import Haskoin.Store.WebClient

-- the requests go to https://api.haskoin.com/btc/...
let cfg = ApiConfig {net = btc, host = "https://api.haskoin.com/", socket = Nothing}
addr <- maybe (fail "not an address") pure (textToAddr btc "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
balance <- apiCall cfg (GetAddrBalance addr)
print balance
```

The client appends the name of the network to the host, as in the layout of
api.haskoin.com; `def` of `Data.Default` is that host on Bitcoin Cash. The API
speaks JSON, and so does the client. Errors come back as `Left` an `Except`. A
store on the same machine may listen on a Unix socket (`--socket`): give its
path in `socket`, and every request goes to it, whatever host the URL names:

```haskell
let local = ApiConfig {net = btc, host = "http://localhost/", socket = Just "/run/haskoin-store/web.sock"}
```

#### Tokens of Bitcoin Cash in the store

On Bitcoin Cash an output can hold tokens (CashTokens), written at the front
of its script field. `scriptTokens net script` reads them from the script of
a `StoreOutput`, a `StoreInput` or an `Unspent`, which have no field of their
own for them. Their JSON has a `token` field on the Bitcoin Cash networks:
the category, the fungible amount as a string, and the non-fungible token,
or `null`. On Bitcoin the field is not there.

The token requests:

- `GetAddrTokens address` (`/address/:address/tokens`): a `TokenBalance` for
  each category that the address holds or once held;
- `GetTokenHolders category limit offset` (`/token/:category/holders`): a
  `TokenBalance` for each address that holds something of the category now;
- `GetTokenUnspent category limits` (`/token/:category/unspent`): the
  `Unspent` outputs that hold it, newest first;
- `GetTokenTxs category limits` (`/token/:category/transactions`): the
  `TxRef`s that moved it, newest first.

A `TokenBalance` counts the mempool, as a `Balance` does: `confirmedTokens`
is what blocks hold and the mempool does not spend, and `unconfirmedTokens`
what the mempool adds, so their sum is what the address holds now. `nfts`
counts its non-fungible tokens, `tokenUtxo` the unspent outputs that hold
the category, `tokenTxs` the transactions that moved it to or from the
address, and `receivedTokens` every fungible token it ever received. A
category is the `TxHash` of the transaction whose output 0 the first
transaction of the tokens spent. On Bitcoin the server answers these
requests with empty lists.

#### Events

`apiEvents` calls a function with each new block and each transaction that
enters or leaves the mempool, for as long as the function answers `True`.
After a lost connection, `apiEventsAfter` takes up from the last event
heard, so nothing is missed; if the server no longer has that event it
answers `ThingNotFound`, and the client reads what it follows again.

Over the WebSocket at `/events` a client can also choose the transactions
it hears about. `EventCommand` is what it sends: addresses to watch,
extended public keys (one command for each type of address), or a Bloom
filter (see [Bloom filters](#bloom-filters)), each a JSON object sent in a
text frame. The library has no WebSocket client of its own; send the
command with the one you use:

```haskell
import Haskoin.Store.Data (EventCommand (..))

-- a text frame: {"type":"watch","addresses":["bc1q..."]}
let frame = marshalJSON btc (EventWatch [addr])
```

An address that has no text form on the network (a SegWit address on
Bitcoin Cash, say) cannot be written in JSON: the field holds `null`, or is
left out where it is optional. The store never makes such an address, since
it takes them from the scripts of the network. Blocks are always told. A
connection that has sent no command hears of every transaction, unless its
URL says what to watch, or `quiet=true` for blocks alone.

#### Health

`apiCall cfg GetHealth` reads `/health`, a `Health`: `h.ok`, whether the
store is fit to serve; `h.degraded`, whether it is fit and a check is
degraded, so that someone should look; `h.text`, what it found in a
sentence or two for people; and `h.checks`, the checks that it made. Each `Check` has a
`status` (`Passing`, `Degraded` or `Failing`, with `c.ok` and
`c.degraded` as in the JSON), a `text` for people, and a `detail`: one
constructor for each type of check that this version knows, with its
record, and `OtherDetail` for any other, which keeps the type's name and
its raw JSON.

```haskell
import Haskoin.Store.Data (BlocksHealth (..), Check (..), Detail (..), Health (..), NodeHealth (..))

-- what to tell an operator about a store, from its health
report :: Health -> [String]
report h = concatMap one h.checks
  where
    one :: Check -> [String]
    one c = case c.detail of
      NodeDetail n | not n.rpc -> ["its node does not answer"]
      BlocksDetail b -> ["at height " <> show b.blocks]
      _ | not c.ok -> ["failing: " <> show c.text]
      _ -> []
```

The store has no peers and validates nothing: a full node of the chain
does both, and the store follows it. So it is healthy when its `node`
check passes (`rpc`: the node answers its JSON-RPC; `zmq`: the store's
subscription to its ZeroMQ messages is connected; `synced`: the node is
out of its initial block download; `following`: the store still takes its
blocks, and when false, `stop` gives the follower's reason, or `checking`
how far the first check of the store's chain has gone, a step of every
start), when its
`blocks` check passes (the database is at most `max-lag` blocks behind the
node's best header, and that header at most `max-age` seconds old; until
the store has heard its node's best block, `headers` and `lag` are `null`
and the check fails), when its `database` check passes (RocksDB does
not stop its writes, and says whether it does), and, in a fleet, when its
`fleet` check passes (its node is neither on another chain than the block
that the keeper holds next, `conflict`, nor two blocks or more behind it,
`behind`). Nothing else fails it:
delayed writes or errors in the background make the `database` check
degraded; no transaction for a while, or many waiting, make the `mempool`
check degraded; a price service that failed its last request makes the
`prices` check degraded, for a store that serves the endpoints of
Blockchain.info; a fleet whose shared mempool fills again from the
keeper's node, after a change of keeper or a loss of its Redis, makes the
`fleet` check degraded (`rebuilding`), since answers show only part of the
mempool meanwhile. A store that reorganises its chain says so in
`reorganising` of its `node` check, and goes on answering from the fleet
tip: it is healthy all along. A store that is
not ready yet, while it waits for its node or builds its database by the
bootstrap, answers with a `preparation` check that fails.

A client keeps to three rules, which a newer store relies on: it ignores
a check of a type that it does not know, and a field of `data` that it
does not know; it does not need any check to be there, since checks come
and go between versions; and it reads `ok` and the data, never the texts,
whose words change. `Health` keeps to them itself: a check of a type that
this version does not know, or of a known type whose data it cannot read,
becomes an `OtherDetail` with its status and text, so a client of an
older haskoin-core never fails on the `/health` of a newer store.

The JSON of every type, for a client in another language, is in
[`swagger.yaml`](https://github.com/jprupp/haskoin-store/blob/master/swagger.yaml)
in the haskoin-store repository. The tests check every type by law: JSON
round-trips, the fast encoders write the same JSON as `toJSON`, the client
reads what the server writes, the binary encodings of the database
round-trip and agree between `Serial`, cereal and binary, on good bytes and
on bad ones, and the format of the basic types is pinned.

#### The API of the store on warpy

The store's HTTP API is moving onto [warpy](https://github.com/jprupp/warpy),
an HTTP API framework by the same maintainer in which an endpoint is a plain
value, read three ways: the server routes it, the client calls it, and the
OpenAPI file documents it. haskoin-core depends on warpy for that. The move
goes in steps, and nothing of the old API changes on the way; the classes
`Param` and `ApiResource` and the client `apiCall` stay until the new values
replace them.

**The dependency.** warpy is not on Hackage yet: `stack.yaml` takes it from
its git repository by commit, an `extra-deps` entry that the release must
replace by the Hackage version. A program built with Stack that depends on
haskoin-core needs the same entry in its own `stack.yaml` until then. To a
clean build of haskoin-core it adds two packages, warpy and websockets: the
rest of what warpy needs (http-client, http-client-tls, aeson) the library
needed already. Its WebSocket and HTTP dependencies link zlib, which the
`nix:` section of `stack.yaml` lists for `stack --nix`.

**The parameters.** `Haskoin.Store.Api.Params` holds a codec of warpy
(`Codec`) for each type that has a `Param` instance in
`Haskoin.Store.WebCommon`: `blockHashCodec`, `txHashesCodec`,
`addressCodec net`, `deriveCodec net`, `startCodec`, `limitCodec` and the
rest. Each reads exactly the texts that the store reads today and refuses
the others, a comma included where one value is expected; the specs hold
every codec to its `Param` instance on generated values and texts. The
codecs of addresses, extended public keys and derivations are functions of
the network, which decides how they are written. A value that the network
cannot write (a SegWit address on Bitcoin Cash, say), which `encodeParam`
refuses with `Nothing`, the codec refuses too, with the reason (its field
`refuse`), and so does a list that the server requires to have an item when
it is empty: warpy's client fails such a call before it sends anything.

```haskell
import Haskoin (bch)
import Haskoin.Store.Api.Params
import Warpy (Codec (..))

startCodec.parse "1230768001"    -- => Right (StartParamTime {time = 1230768001})
(deriveCodec bch).parse "segwit" -- => Left "the network has no SegWit addresses"
```

**The JSON.** `Haskoin.Store.Api.Json` holds a JSON codec of warpy
(`Json`) for each type of `Haskoin.Store.Data` that travels in JSON, and
`Haskoin.Store.Api.Json.Binfo` one for each type of the Blockchain.info
API. A codec is the store's own encoder and parser, unchanged, so the bytes
are those of the API today, with a schema written by hand beside them, which
the OpenAPI file of the store will show. The schemas are as tight as warpy's
schemas can make them and still true: required and optional fields, `null`
only where the encoder writes it, enumerations of fixed words, the bounds of
each number, hashes as 64 lowercase hexadecimal digits, patterns of the
forms of addresses, extended keys, paths, times and amounts written as
digits (`addressPattern`, `base58Pattern`, ...), and a choice of
shapes where one field decides another (`spent` and `spender` of an
output). The codecs of types whose JSON depends on the network
(`transactionJson net`, `unspentJson net`, ...) are functions of it, and
their schemas are those of that network: `weight` of a block only with
SegWit, `token` of an output only on Bitcoin Cash. The specs hold each codec
to its schema with warpy's `conforms` on generated values: what it writes
validates, decodes back, and is byte for byte what the store's encoder
writes.

```haskell
import Haskoin.Store.Api.Json (transactionJson)
import Warpy (conforms, encodeJson)

-- the same bytes as marshalEncoding btc tx, and no problem with its schema
encodeJson (transactionJson btc) tx
conforms (transactionJson btc) tx -- => []
```

**The endpoints.** `Haskoin.Store.Api` holds every endpoint of the store
as a value of warpy (`Endpoint`), so that a program that calls the store
never compiles haskoin-store: one module for each area (`.Blocks`,
`.Transactions`, `.Addresses` with the tokens, `.XPubs`, `.Mempool`,
`.Health`, `.Events` with its WebSocket, `.Binfo`), and `storeApi`, the
list of them all in the order of the store's documentation, from which
`storeOpenApi` makes the OpenAPI file. The inputs are the request types of
`Haskoin.Store.WebCommon`, and the specs hold each endpoint to the old
client: the same method, path and query for every generated request. The
Blockchain.info endpoints, which the old client never called, take records
of their own (`BinfoMultiAddrRequest` and the like), and read their
parameters exactly as the store does (`Haskoin.Store.Api.Binfo.Params`):
numbers in decimal digits only and within their type, a hash of 160 bits
of exactly twenty bytes. An
endpoint whose codecs depend on the network is a function of it, and one
that gives pages also takes the limits of the server (`ApiLimits`), which
only its documentation states; a client passes `unknownLimits`. The errors
of the API are one type, `ApiError` of `Haskoin.Store.Api.Errors`: an
`Except` of the store, or one of the answers that the store writes by hand
(a wallet not ready, 429 with `Retry-After`; a reading that failed, 503),
with their bytes. The words of the
documentation, moved out of the store's `swagger.yaml`, are in
`Haskoin.Store.Api.Docs`, its examples of answers as values. A text is written
as the lines of its source, wrapped under 120 columns, and made one with
`prose` of that module: it joins the lines of a paragraph, or of an item of a
list, with spaces and keeps the blank lines, the items, the rows of a table
and the fenced code, so that the file has no line break inside a paragraph
and the viewer wraps. The examples
of parameters, which the page of the reference (Swagger UI) sends when a
reader tries an operation without typing, are values of the network that
the endpoints are made for, valid on every network: the genesis block, its
height (0), time and transaction, the address of the key that the genesis
block of Bitcoin pays, written for the network, and the master public key
of the first test vector of BIP 32 (`exampleBlockHash` and the others of
`Haskoin.Store.Api.Params`). A required parameter for which no value is
valid everywhere has none (a category of tokens, the id of a double-spend
proof, `/blockchain/q/pubkeyaddr`, the body of `POST /transactions`), and
an optional one has none, so that a trial is the plain call; the one
exception is `active` of the wallet reads of Blockchain.info, which answer
nothing without it. Two things
change on the wire, both refusals before a request is sent: a list that
the server requires to have an item, when it is empty, and a transaction
with witnesses on a network without SegWit; and a wrong method is answered
405 by the server, which the owner approved. A parameter that does not read
is answered in the store's words, those of the endpoint where the store has
its own (`invalid address` on Blockchain.info, `Could not read parameter
quiet` on `/events`), as `Warpy.Request.refusedWith` gives them.

```haskell
import Haskoin (bch)
import Haskoin.Store.Api.Blocks (getBlock)
import Haskoin.Store.WebCommon (GetBlock (..), NoTx (..))
import Warpy (renderRequest)

-- the request of the old client: GET /block/<hash>?notx=true
renderRequest (getBlock bch).request (GetBlock hash (NoTx True))
```

**The client.** A call is `storeCall`, with an endpoint value and its
input. `Haskoin.Store.Api.Client` adds what is particular to this API: a
`StoreClient`, which holds once what the endpoints take (the network, the
limits of the server) with warpy's client and the store's errors, over
HTTP, HTTPS or a Unix socket; `storeBatch`, which splits a long list of
addresses, transactions or blocks into requests of at most so many items,
as `apiBatch` did, and reads each answer an item at a time; and
`storeEvents` and `storeEventLines`, the events over the WebSocket of
`/events` or as its lines of JSON over HTTP. A failure is warpy's
`Failure ApiError`.

A call sends one request, and gives what came of it. A client may instead
be set to recover (`recovery`, off by default), and then every call of the
module goes through warpy's `callWith`: a store that answers "not now"
(429 or 503 with `Retry-After`) is asked again after the wait it names, a
redirect is followed by warpy's safe rules, and a store not reached is
tried again, within the bounds of a `Recovery` (`defaultRecovery`: ten
requests, five redirects, a minute of waiting). A request that got no
answer is sent again only for `GET` and `DELETE`, never `POST /transactions`.
The client gives the last failure when it gives up, and `onStep` tells each
step, for a log. A call made with warpy's `call` on `store.client` sends one
request whatever the setting.

```haskell
import Haskoin (bch)
import Haskoin.Store.Api.Addresses (getAddrBalance)
import Haskoin.Store.Api.Client
import Haskoin.Store.WebCommon (GetAddrBalance (..))

let url = "https://api.haskoin.com/"
Right store <- newStoreClient (storeConfig bch url) {recovery = Just defaultRecovery}
balance <- storeCall store (getAddrBalance store.network) (GetAddrBalance addr)
```

**Long answers come in parts.** An endpoint that answers a list, or a raw
block, is a `Stream`: the store sends it while it reads it, and the client
reads it a piece at a time, so that a block of hundreds of megabytes costs
the memory of one part. `storeCall` does not compile on such an endpoint.
`storeEach` hands the items to a function as they come, `storeWith` gives an
action that reads the next one, and `storeStrict` reads the whole list,
within the client's bound on an answer:

```haskell
import Haskoin.Store.Api.Blocks (getBlockRaw)
import Haskoin.Store.WebCommon (GetBlockRaw (..))

-- the bytes of a block, a part at a time, written to a file
withFile "block.dat" WriteMode $ \h ->
  storeEach store (getBlockRaw store.network) (GetBlockRaw hash) (\part -> B.hPut h part >> return True)
```

The old client is a layer over it: `apiCall` calls the request's endpoint
(the class `StoreRequest`, whose instances are the request types), and gives
warpy's failures as the errors that it gave before (`toExcept`). Two of
those no longer have a source: `DelCachedXPub` is now sent with `DELETE`,
which the old client refused as an unsupported method, and a `PostTx`
always has its body; and a line of the events longer than 64 kB, which the
old client refused, is read. The library no longer depends on wreq. Unlike
the old client, neither follows a redirect (a `Redirected` failure, given by
`toExcept` as `StringError "HTTP 301: redirected to …"`) or takes a proxy
from `http_proxy` or `https_proxy`: a request goes straight to its host.

## Module overview

`import Haskoin` brings in everything below except the modules marked as
separate. It exports many short names, so you may prefer to import only the
modules you need, or to import it qualified.

| Module                                 | Contents                                                              |
| -------------------------------------- | --------------------------------------------------------------------- |
| `Haskoin.Address`                      | Address types and Base58, Bech32 and CashAddr encoding                |
| `Haskoin.Bitcoind.Endpoint`            | Where a node listens: a TCP port or a Unix socket (ZeroMQ only)        |
| `Haskoin.Bitcoind.Rpc`                 | The JSON-RPC client of Bitcoin Core and Bitcoin Cash Node (separate)  |
| `Haskoin.Bitcoind.Zmq`                 | The ZeroMQ subscriber of the same nodes (separate import)             |
| `Haskoin.Bitcoind.Config`              | `bitcoin.conf` read by the rules of either node (separate import)     |
| `Haskoin.Bitcoind.Local`               | The user's own node, found from its files and probed (separate)       |
| `Haskoin.Bitcoind.Zmq.Discover`        | The ZeroMQ sockets of a node, or the lines to add (separate import)   |
| `Haskoin.Block`                        | Block and header types, hashes, compact targets and the Merkle root   |
| `Haskoin.Crypto`                       | Hashes, keys, signatures and the `Crypto.Secp256k1` API               |
| `Haskoin.Crypto.Hash.Kernel`           | The SHA-256 kernel: bytes, pieces, batches (separate import)          |
| `Haskoin.Crypto.Keys.Slip39`           | SLIP-39 secret sharing (separate import)                              |
| `Haskoin.Network`                      | Network constants, compact sizes, Bloom filters, ticks and subsidy    |
| `Haskoin.Script`                       | Scripts, standard templates, signature hashes and CashTokens          |
| `Haskoin.Store.Api`                    | The endpoints of the store's API as values of warpy (separate import) |
| `Haskoin.Store.Api.Client`             | The client of the store's API over warpy (separate import)            |
| `Haskoin.Store.Api.Errors`             | The one error type of the store's API and its codec (separate)        |
| `Haskoin.Store.Api.Docs`               | The words of the store's documentation, as values (separate)          |
| `Haskoin.Store.Api.Json`               | The JSON of the store's API as warpy codecs, with schemas (separate)  |
| `Haskoin.Store.Api.Json.Binfo`         | The same for its Blockchain.info API (separate import)                |
| `Haskoin.Store.Api.Params`             | The parameters of the store's API as codecs of warpy (separate)       |
| `Haskoin.Store.Data`                   | The types of Haskoin Store and their JSON (separate import)           |
| `Haskoin.Store.WebCommon`              | The requests of the API of Haskoin Store (separate import)            |
| `Haskoin.Store.WebClient`              | The old client of Haskoin Store, over the new one (separate import)   |
| `Haskoin.Transaction`                  | Transaction types, builder, signing, SegWit, Taproot and PSBT         |
| `Haskoin.Transaction.Judge`            | The largest transaction of a network, `maxTxSize` (separate import)   |
| `Haskoin.Util`                         | Hexadecimal helpers, `Marshal` and small utilities                    |
| `Haskoin.Util.Direct`                  | Serializers run straight on a buffer (separate import)                |
| `Haskoin.Util.Arbitrary`               | QuickCheck generators such as `arbitraryTx` (separate import)         |

## Security notes

Bugs in code that handles keys can lose money. Try your program on regtest or a
test network before you use it on mainnet.

- **Randomness.** Create keys and mnemonics with a cryptographic source, such as
  `getEntropy` from the entropy package. Never use `System.Random`.
- **Secrets in logs.** `PrivateKey` and `XPrvKey` show as `<redacted>` and have no
  `Read` instance. `toWif` and `xPrvExport` write a key out on purpose. A bare
  `SecKey`, such as the `key` field of a `PrivateKey`, shows as
  `SecKey <redacted>` too, since secp256k1-haskell 3.0.0. The
  errors of `fromMnemonic` and `mnemonicToSeed` name the position of a bad word,
  never the word.
- **Secrets in memory.** Keys live in the GHC heap. The library cannot wipe them,
  and the garbage collector can copy them.
- **Review before you sign.** `signPsbt` checks that a PSBT is sound, but not that
  it pays who you expect. Show the outputs and `psbtFee` to the user first. By
  default the signer wants the previous transaction of every SegWit version 0
  coin, because an amount in a witness output alone is a claim.
- **Signature hash types.** By default `signPsbt` signs only `SIGHASH_ALL` and
  `SIGHASH_DEFAULT`, because the other types leave part of the transaction
  unsigned. To accept others, set `acceptedSigHashes` on the `Signer`.
- **Verification.** `verifyStdTx` checks the signatures of the standard templates,
  and that outputs do not exceed inputs. It is not a script interpreter and does
  not apply every consensus rule: only a node does. It answers `True` only for inputs in a form
  that Bitcoin Core relays. It answers `False` for a script that it does not
  read, and for an input that a block may hold and that nodes do not relay: a
  signature with a high S, a key in the hybrid form, an input script with a
  push longer than its data needs, a SegWit input signed with an uncompressed
  key and a Taproot input with an annex. `True` is still no promise that nodes
  relay the transaction: the rules on the whole transaction, such as its size,
  its fee and its outputs, are not looked at. `judgeInputs` tells a forged
  input from one that is left to a node.
- **Untrusted text.** The cost of `decodeBase58` and `decodeBase58Check` grows
  with the square of the input length. Limit the length of input you pass to them
  directly. The address and key decoders of the library already do.
  `cash32decode` reads data of any length by design, and holds hundreds of
  bytes for each character: limit its input too.

## Building and testing

Nix is the builder for everyday work, chosen in `haskell-dev.toml`. Stack and Cabal work too, and are tested before a
release.

**With Nix.**

```sh
nix build             # haskoin-core: builds the library and runs its tests
nix flake check       # the same, as the flake's check
nix develop           # a shell: GHC with every dependency, cabal-install, hpack
nix develop -c cabal test      # build and test with Cabal in it, offline
nix develop -c cabal haddock   # the Haddock pages
```

`nix build` builds the library and runs its test suite in Nix's sandbox (nixpkgs' default `doCheck`): a failing test fails the build. To use the package from another flake, add `inputs.haskoin-core.url = "github:jprupp/haskoin-core";` and take `haskoin-core.packages.${system}.default`. `flake.nix` names the project's binary cache, `https://packages.haskoin.com/nix`; Nix uses it only for a user it trusts, or with `--accept-flake-config`. Nix sees only the files that git knows: `git add -N` a new file before a build.

**With Stack.** `stack build` and `stack test`, on the snapshot of `stack.yaml`.

**With Cabal.** `cabal build` and `cabal test`: the `.cabal` file is in the repository (generated from `package.yaml`
by hpack).

**The project's own checks** run on Nix, because `haskell-dev.toml` says `builder = "nix"`: `haskell-dev test` and
`haskell-dev docs` of [haskell-dev](https://github.com/jprupp/tools) build with Cabal in the flake's development shell
(`nix develop`), compiling only what changed, run the tests and check the comments. `--stack` or `--cabal` on the
command line runs them with Stack or Cabal instead.

## Development

```sh
git clone https://github.com/jprupp/haskoin-core.git
cd haskoin-core

stack build                                         # build the library
stack test                                          # run all the tests
stack test --test-arguments='--match "Slip39"'      # run the tests of one module
stack haddock --no-haddock-deps                     # build the API documentation
```

`cabal build` and `cabal test` work too. On NixOS, or with `stack --nix`, the
`nix` section of `stack.yaml` provides libsecp256k1.

These commands build the library as it is released, with optimisation, which
takes minutes. For the time between two commits there is a faster loop:
`haskell-dev`, a script of [jprupp/tools](https://github.com/jprupp/tools).
Clone that repository once and put its folder on your `PATH`, for example in
`~/.bashrc`; a terminal opened before the change needs `source ~/.bashrc`.

```sh
git clone https://github.com/jprupp/tools.git ~/Source/tools
echo 'export PATH="$HOME/Source/tools:$PATH"' >> ~/.bashrc
```

Then run it from the top folder of haskoin-core:

```sh
haskell-dev test                                # build, then run all the tests
haskell-dev test Psbt                           # the specs with Psbt in their module name
haskell-dev test Psbt Block                     # the specs of several modules
haskell-dev test --match "/Haskoin.Block/merkle trees/"  # one path, in one process
haskell-dev test --seed 12345                   # run a failure again
haskell-dev test --jobs 4                       # fewer processes, to save memory
haskell-dev build                               # build without optimisation
haskell-dev docs                                # build the documentation and check its comments
```

`test` builds first, so a separate `build` is not needed. A clean build takes
about 30 seconds, against minutes for `stack test`, and a run of all the
tests under half a minute once the image of the node is built. The tests run in several processes at once, and
`haskell-dev.toml` tells the script which spec modules are slow, so that it
shares them between the processes. When a test fails, the output gives the
seed: run the test again alone with `--seed` and `--match` on its path, which
prints the usual output of hspec.

**Timings under Nix.** After any change,
Nix compiles the whole library again, in a clean folder, where Stack
compiles the modules that changed. On the owner's workstation (11 December 2026),
with the libraries already built: a build of the whole library and the
tests 30 seconds (Stack, from a clean folder: 41; after a change of one
line: 8), the suite 34 seconds with either, `docs` 52 seconds (Stack:
157). The first build with nothing in the Nix store also compiles some
twenty libraries that cache.nixos.org lacks, about six minutes. 

A property of the tests runs 10 random cases, not the 100 of QuickCheck
(`test/SpecHook.hs`), and a behaviour that takes a network runs on one
network of each chain, `btc` and `bch` (`test/Chains.hs`), where the code
branches by chain. The tests state the edges as examples: the boundaries,
each kind of value with code of its own, the vectors of the specifications
and of the reference nodes. The random cases are there to try what nobody
thought of. To search longer, raise the count of a run:
`stack test --test-arguments='--qc-max-success=1000'`.

Do not mix the two kinds of build in one
folder. When no source has changed, Stack does not see that the flags have,
and keeps the objects of the other build: a plain `stack build` right after
`haskell-dev build` gives a library without optimisation. Only what runs from
this folder uses it, such as the tests: a package that depends on haskoin-core
builds its own copy. After the next change to a source, everything compiles
again. Never time the library with `haskell-dev`: see [Benchmarks](#benchmarks).
GHC also applies rewrite rules only with optimisation, so `haskell-dev test`
runs the code that a rule replaces, never the code that it puts in its place.
The rules of `putShortBytes` in `Haskoin.Util.Direct` write every hash of an
optimised build, and `encodeShortDirect` runs their code in either build for
the tests: give a new rule such a function and a test of it.

The SHA-256 kernel in C (`cbits/haskoin_sha256.c`) has a check of its own,
which the Haskell tests cannot make: `cbits/check/run.sh` compiles
`cbits/check/sha256_check.c` with the address and undefined-behaviour
sanitizers of the C compiler and runs it, every length from 0 to 300 bytes
at 16 alignments, each message at the very end of its memory, so that a
read one byte past it stops the check. `SANITIZERS= cbits/check/run.sh`
runs it without them, where their libraries are missing, and
`cbits/check/run.sh bench` prints the rate of each implementation.

`package.yaml` is the source of the package description. Change it rather than
`haskoin-core.cabal`, which [hpack](https://github.com/sol/hpack) generates. Stack
regenerates the file whenever it builds.

The tests are in `test/` and use [hspec](https://hspec.github.io/). The test
vectors from the BIPs, Bitcoin Core and other implementations are in `data/`.

The properties draw their cases from the generators of
`Haskoin.Util.Arbitrary`, and two specs test those tools themselves.
`test/Haskoin/Util/Arbitrary/UtilSpec.hs` checks that `testIdentity` fails
for a type whose written form does not come back as the value.
`test/Haskoin/Util/ArbitrarySpec.hs` checks that each of the main generators
makes every kind of value it should, often enough for a property of 100
cases to meet it: a generator that stops making a kind fails a test there,
where every property would still pass. When you add a kind of value to a
generator, add it to the list of its test in that spec.

Some tests check the library against a real node on regtest, Bitcoin Core
32.1 or Bitcoin Cash Node 29.2.0:

- the library signs the PSBTs that Bitcoin Core makes, for every kind of coin,
  and Bitcoin Core accepts the transactions; twelve wallets sign a PSBT of
  nine coins, and the library must combine, finalize and extract it as
  Bitcoin Core does (`PsbtSpec`);
- Bitcoin Cash Node takes the coins with CashTokens that the library signs,
  and refuses a coin whose tokens are not written as tokens are
  (`BchnTokensSpec`);
- the clients of `Haskoin.Bitcoind.Rpc` and `Haskoin.Bitcoind.Zmq` call
  the node and hear what it publishes (`test/Haskoin/Bitcoind/NodeClients.hs`,
  run by `BitcoinCoreSpec` and `BitcoinCashNodeSpec`);
- `Haskoin.Bitcoind.Local` finds a node from the files of a home, and the
  node, and its own `bitcoin-cli`, read those files as the library does
  (`test/Haskoin/Bitcoind/LocalNodes.hs`, run by `LocalCoreSpec` and
  `LocalBchnSpec`).

A node in a container costs more than any other test, so a check runs on
both nodes only where what it checks differs between them and the library
has code for the difference. What the library does the same way whatever
the node (HTTP over TCP, batches, the cost of a call, `stop`, a node that is
stopped, elsewhere or refuses the credentials, a `datadir`, an unreadable
cookie) runs on Bitcoin Core alone, and the recorded answers of both nodes
in `data/bitcoind/` check it again without a node. Each difference that the
library has code for keeps a test against the node it concerns:

On both nodes, each difference with the example that keeps it:

- the `warnings` of `getblockchaininfo`, a list or a text: "reads the
  chain, with the warnings as its node writes them";
- the hash of the coin set, `muhash` or `ecmh`: "reads the coin set with
  the hashes of its node";
- the size of a transaction, `vsize` or `size`, and the high-fee option,
  `maxfeerate` or `allowhighfees`: "tests, sends and reads back a
  transaction of the mempool";
- transactions with or without SegWit: the same example
  (`getrawtransaction`) and "hears a transaction and a block" (`rawtx`);
- `getrawmempool` with its sequence, which Core alone has: "lists the
  mempool with its sequence on Bitcoin Core only";
- which node answers (`nodeKindOf`), and the `hwm` that Core alone gives
  of its sockets: "reads the node, its calls, its sockets and its uptime";
- the topics of ZeroMQ, `sequence` or `hashds` and `rawds`: "hears a
  transaction and a block" and "finds every topic on TCP";
- the option of a Unix socket of ZeroMQ, `unix:` or `ipc://`
  (`nodeZmqOption`): "hears a transaction and a block" and "finds a topic
  on a Unix socket";
- sections, the default section and the value of `rpcport` (home
  `sections`), a negated option (`negated`), `rpcconnect`, which Core reads
  and Bitcoin Cash Node refuses in its file (`connect`), and the argument of
  the network, `-chain=regtest` or `-regtest` (`default`): "resolves each
  home as the node reads it", and "sees the node refuse its file" for
  `rpcconnect`;
- `includeconf`, which neither `bitcoin-cli` reads, and the options that
  each `bitcoin-cli` takes: "sees the node's own bitcoin-cli succeed
  exactly where the probe finds the node";
- the network chosen when none is given: "finds with no network given
  each node that its file alone started";
- the advice for a missing topic, with the node's name, its option and a
  topic it cannot publish: "finds a topic on a Unix socket, ..., and writes
  the missing ones".

On one node: a node that closes the connection late, "makes 200 calls in
a few seconds" (Bitcoin Core); PSBT, `PsbtSpec` (Bitcoin Core); CashTokens,
`BchnTokensSpec` (Bitcoin Cash Node).

Rules of the files that a test home does not reach (a folder named as a
file, an empty or negated `datadir`, `blocksdir` or `rpccookiefile`, the
forms of `rpcconnect`, the ports of testnet4) are checked without a node,
by `LocalSpec`, against what each node's source does.

Each group of these tests starts nodes of its own, so test processes that
run at once share nothing. The nodes are Bitcoin Core and Bitcoin Cash Node
as this repository's flake builds them (`nix/bitcoind.nix`,
`nix/bitcoin-cash-node.nix`, the flake's packages `bitcoind` and
`bitcoin-cash-node`, which haskoin-store reuses), run by
[podman-test](https://github.com/jprupp/podman-test) one of two ways:

- **As plain processes**, when `HASKOIN_TEST_BITCOIND` and
  `HASKOIN_TEST_BCHN` hold the full paths of the two `bitcoind`: the flake
  sets them in its check (`nix build .#checks.x86_64-linux.default`, every
  node test runs in the build's sandbox) and in its development shell
  (`haskell-dev test --nix`). Set both or neither. The same goes for the
  program that checks the OpenAPI file of the store against the official
  schemas, the flake's package `openapi-validator`: its path is in
  `HASKOIN_TEST_OPENAPI_VALIDATOR`, and in Podman the test fetches it from
  the binary cache of nixpkgs, with its Python.
- **In rootless [Podman](https://podman.io/)**, when neither is set (`stack
  test`): the programs come from the flake, fetched from the binary cache
  of [packages.haskoin.com](https://packages.haskoin.com/nix) into a volume
  of Nix that the containers mount; nothing is built. The first run fetches
  them; after that a node starts in a few seconds.

Each node has a random password of its own, in a file open to the user
alone, never on a command line. Outside the sandbox every port of a node
is one that the system hands out. `test/Nodes.hs` runs the nodes and holds
the RPC client of the tests; `test/BitcoinCore.hs` and
`test/BitcoinCashNode.hs` name them for `PsbtSpec` and `BchnTokensSpec`.

`data/psbt_complex_core32.json` comes from such a node. To make a new one, run
the tests with the path of the file in `HASKOIN_COMPLEX_PSBT`, and format it
with `jq .` as the other files of `data/` are:

```sh
HASKOIN_COMPLEX_PSBT=/tmp/complex.json haskell-dev test --match "sign as the tests run"
```

### Benchmarks

The benchmarks are in `bench/Bench.hs` and use
[tasty-bench](https://hackage.haskell.org/package/tasty-bench). They time the
functions that a server calls for every input and output it shows: hex,
`scriptToAddressBS`, the text of an address, the JSON of a transaction, and
Base58. The group `serial` times the binary encoding of hashes, outpoints,
transactions, headers, blocks and addresses, written and read through cereal,
through `runPutS` and `runGetS`, and through `encodeSerial` and `decodeSerial`,
and the hashing of transactions and headers. The group `merkle` times
`buildMerkleRoot` over 2,000 transaction hashes, and `doubleSHA256Pair`, the hash of one
pair of nodes, next to the same hash written through `runPutS`. The group
`sha256` times `sha256` and `doubleSHA256` of 32, 64, 80 and 250 bytes and
of 1 MB, `doubleSHA256Pair` and `addressHash`, next to the same hashes with
the C code of crypton, which the library used before its own kernel; the
reference is the line `crypton`. The kernel takes the SHA instructions
where the processor has them. Its subgroup `implementations` times each
implementation that the processor runs, by name, so that one machine with
the instructions also shows what a processor without them runs.

A function that fails at once on its input would be timed as fast, and
nothing in the report would tell. So each benchmark of a function that can
fail, such as a decoder or `buildMerkleRoot`, first checks its result on its
input, once and outside of the timing. A wrong result stops the run with the
name of the benchmark.

```sh
stack bench                                                 # at -O1, as the package builds by default
stack bench --ghc-options -O2                               # at -O2
stack bench --benchmark-arguments '-p hexBuilder'           # one group
stack bench --benchmark-arguments '-p /All.serial/'         # the binary encodings
stack bench --benchmark-arguments '-p /All.sha256.implementations/'  # each SHA-256 implementation
stack bench --benchmark-arguments '--csv before.csv'        # keep the timings
stack bench --benchmark-arguments '--baseline before.csv'   # compare with them
```

To build them without running them, or to keep their build apart from that
of `haskell-dev`, give Stack a work folder of their own, which git ignores:

```sh
stack build --bench --no-run-benchmarks --work-dir .stack-work-bench
stack bench --work-dir .stack-work-bench
```

Each line shows the memory allocated next to the time. The time of an encoder
of a few bytes is mostly the time it takes to allocate, and the memory does
not move from one run to the next as the time does, so compare that first.

Run them at both levels. Most users build this package at `-O1`, so a change
that is only faster at `-O2` is not faster for them. Stack does not always
rebuild when only `--ghc-options` changes: add `--force-dirty` if the numbers
of the two levels look the same.

Most functions are timed next to a copy of what haskoin-core 1.6.0 did, kept
in the benchmark as a reference. The reference is the line `as in 1.6.0`, and
the function of the library is the line `now`, which ends with its time as a
multiple of the reference:

```
txHashToHex
  as in 1.6.0:                                             OK
    400  ns ±  28 ns
  now:                                                     OK
    69.1 ns ± 5.2 ns, 0.17x
```

Below `1.00x` the library is faster than the reference. `hexBuilder` and
`hexEncoding` are the same code as their reference, so their lines show how
much the timings move by themselves on your machine: about a tenth either way
on a desktop with other programs open. A line that stays above `1.00x` by
more than that, at either level, is a regression: fix it, or say in the
changelog why it is worth it.

Quote a timing in the changelog or in the documentation only with the level it
was measured at, and only after running it here. The entries of 1.6.3 and
1.6.4 in the changelog quoted timings that did not hold at `-O1`, and one that
did not hold at either level, which is why this suite exists.

The hex encoders and decoders (`encodeHex`, `encodeHexLazy`, `decodeHex`,
`decodeHexLazy`) have no reference since 4.0.0. It was base16, which
haskoin-core 1.6.0 encoded with and 3.0.1 decoded with, and which the package
no longer depends on. The last run against it, twice at each level on one
machine, gave these shares of base16's time (lower is faster):

| Function        | Level | 32 B        | 250 B       | 1 MB        |
| --------------- | ----- | ----------- | ----------- | ----------- |
| `decodeHex`     | `-O1` | 0.16 - 0.18 | 0.14 - 0.16 | 0.14 - 0.15 |
| `decodeHex`     | `-O2` | 0.32 - 0.33 | 0.55 - 0.58 | 0.53 - 0.85 |
| `decodeHexLazy` | `-O1` | 0.42 - 0.43 | 0.47 - 0.52 | 0.55        |
| `decodeHexLazy` | `-O2` | 0.47 - 0.49 | 0.51 - 0.54 | 0.55 - 0.58 |
| `encodeHex`     | `-O1` | 0.54        | 0.46 - 0.54 | 0.31 - 0.34 |
| `encodeHex`     | `-O2` | 0.43 - 0.44 | 0.47 - 0.48 | 0.31 - 0.32 |

The lazy decoder is timed on lazy text in one chunk; in the chunks of a
serialized block or in chunks of 100 bytes it took 0.45 to 0.54 at either
level. base16's decoders are faster at `-O2` than at `-O1` because they are
inlined into the caller. The lines `as in 1.6.0` of `txHashToHex` and
`blockHashToHex` serialize and reverse the hash as 1.6.0 did, with the hex of
`encodeHex` instead of base16's.

A reference is a copy of the old code compiled into the benchmark, not the old
library. To time an old release itself, check out its tag, copy `bench/` and
the `benchmarks` section of `package.yaml` into it, and give
`scriptToAddressBS` and the functions around it the `Ctx` argument that
releases before 2.0.0 take.

### Contributing

Pull requests are welcome.

- Format the code with [Ormolu](https://github.com/tweag/ormolu).
  `haskell-format`, from [jprupp/tools](https://github.com/jprupp/tools),
  does this for every Haskell file in the repository.
- Add tests for the behaviour you change.
- Keep every line shorter than 120 characters, and add nothing to the
  comment check of `haskell-dev docs`. CI checks both, on what a change
  adds: `known-doc-problems.txt` lists the problems of the comments from
  before. When you fix one, take its line out of the file; the check says
  which ones are gone.
- Describe the change under `[Unreleased]` in `CHANGELOG.md`. The file follows
  [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and versions follow
  [Semantic Versioning](https://semver.org/).

## Related projects

- [haskoin-store](https://github.com/jprupp/haskoin-store) indexes the block chain
  and serves it over a REST API.
- [secp256k1-haskell](https://github.com/jprupp/secp256k1-haskell) is the binding
  to libsecp256k1 that this library uses.

## License

Haskoin Core is released under the
[MIT License](https://github.com/jprupp/haskoin-core/blob/master/LICENSE).
