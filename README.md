# Haskoin Core

[![CI](https://github.com/jprupp/haskoin-core/actions/workflows/ci.yml/badge.svg)](https://github.com/jprupp/haskoin-core/actions/workflows/ci.yml)
[![Hackage](https://img.shields.io/hackage/v/haskoin-core.svg)](https://hackage.haskell.org/package/haskoin-core)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/jprupp/haskoin-core/blob/master/LICENSE)

Haskoin Core is a Bitcoin and Bitcoin Cash library for Haskell. It covers keys,
addresses, scripts, transactions, signing, PSBTs and blocks as data, the
data formats and the client of [Haskoin Store](https://github.com/jprupp/haskoin-store)
(a server that indexes the chain of a node and serves it over a REST API, called
"the store" below), and the JSON-RPC and ZeroMQ clients of a full node.

Apart from its two clients, of the store and of the node, it does no I/O of
its own: it never opens a socket or writes a file. You can use it in a wallet or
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
  - [Keys](#keys-and-signatures), [extended keys](#extended-keys) and [addresses](#addresses)
  - [Transactions](#building-and-signing-a-transaction) and [coin selection](#coin-selection-and-fees)
  - [PSBT](#psbt) and [Taproot](#taproot)
  - [Bitcoin Cash](#bitcoin-cash) and [CashTokens](#cashtokens)
  - [A full node](#talking-to-a-full-node) and [Haskoin Store](#haskoin-store)
- [Module overview](#module-overview)
- [Security notes](#security-notes)
- [Development](#development)
- [Related projects](#related-projects)
- [License](#license)

## Features

- **Networks.** Bitcoin and Bitcoin Cash: mainnet, testnet3, testnet4 and
  regtest, and the chipnet of Bitcoin Cash (the test network on which its upgrades start first).
- **Keys.** secp256k1 keys, WIF, BIP-32 extended keys and paths, BIP-39
  mnemonics, SLIP-39 Shamir shares.
- **Signatures.** Deterministic ECDSA (RFC 6979) and BIP-340 Schnorr.
- **SHA-256.** Hashing code in C (the kernel) that uses the SHA instructions of x86-64
  where the processor has them, and plain C otherwise, chosen at run time. Transaction and block ids, the Merkle
  root and the signature hashes use it.
- **Addresses.** Base58, Bech32, Bech32m and CashAddr, including P2SH32 and the
  token-aware CashAddr types.
- **Scripts and transactions.** Script parsing and serialization, standard templates, BIP-67 sorted multisig;
  building, signing and verifying P2PK, P2PKH, P2SH, multisig, P2WPKH, P2WSH, nested SegWit and Taproot key path
  spends, and on Bitcoin Cash the spends of coins that hold CashTokens (tokens carried by an output). Coin selection and
  fee estimates.
- **PSBT.** Versions 0 and 2, with the Taproot fields (BIP-174, BIP-370, BIP-371).
- **Taproot.** Script trees, output keys, witnesses, control blocks and
  signature hashes (BIP-341, BIP-342).
- **Blocks and Bloom filters.** Blocks and headers as data: serialization, hashes, the compact
  target, the Merkle root and the subsidy, in ticks too for the one-minute blocks of Bitcoin Cash. BIP-37 Bloom filters.
- **Haskoin Store.** The types of its REST API, with their JSON and binary
  forms, its requests, and a client for it.
- **Full node.** A JSON-RPC client and a ZeroMQ subscriber of Bitcoin Core
  and Bitcoin Cash Node.
- **Testing.** QuickCheck generators for the library's types.

### What is not included

- **Peer connections, chain management, proof of work and the validation of blocks and of the scripts of
  transactions.** A node does that: run bitcoind (Bitcoin Core or Bitcoin Cash Node) and ask it, with the clients
  of [Talking to a full node](#talking-to-a-full-node).
- **Address and transaction indexing.** Run [haskoin-store](https://github.com/jprupp/haskoin-store), and talk to it
  with the client here.
- **Signet, output descriptors, Miniscript and MuSig2.**
- **Schnorr signing and `SIGHASH_UTXOS` on Bitcoin Cash.** `judgeInputs` verifies a Schnorr signature; nothing here
  signs one, and `verifyStdTx` does not read one. ECDSA signs and verifies the spends of coins that hold tokens.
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

Check what you have with `pkg-config --modversion libsecp256k1`. With an older version, build the library from
source with `./configure --enable-module-recovery`.

### Compiler

The library is built with GHC 9.12. `base >= 4.20` sets the floor at GHC 9.10: it cannot build below,
because `idx`, which writes the index of a derivation path step, takes a
required type argument. Your own code needs no language extension to call it.

### With Cabal or Stack

With Cabal, add `base`, `bytes` (to serialize values with `runPutS` and `serialize`), `haskoin-core` and `text` to
`build-depends`, and run `cabal update` first: Haskoin Core needs a recent secp256k1-haskell, and a stale package
index makes the build fail with a dependency error.

Haskoin Core and [warpy](https://github.com/jprupp/warpy) are not in Stackage, and Haskoin Core needs a newer
secp256k1-haskell than Stackage has, so with Stack add the three to `stack.yaml` as extra dependencies. Use the
[latest version from Hackage](https://hackage.haskell.org/package/haskoin-core).

```yaml
resolver: nightly-2026-10-28
extra-deps:
  - haskoin-core-4.0.0
  - secp256k1-haskell-3.1.2
  - warpy-0.1.0
```

### With Nix

The repository has a flake. To use the package from another flake, add
`inputs.haskoin-core.url = "github:jprupp/haskoin-core";` and take
`haskoin-core.packages.${system}.default`. The flake names the project's binary cache,
`https://packages.haskoin.com/nix`; Nix uses it only for a user it trusts, or with `--accept-flake-config`.

## Quick start

This program turns a mnemonic into the first receiving address of a BIP-84
wallet.

```haskell
{-# LANGUAGE DataKinds #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeApplications #-}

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
  print (addrToText @'Btc address)
  -- => "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
```

`@'Btc` names the network: Bitcoin mainnet (see [Networks](#networks)). The address is the one that
[BIP-84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki) publishes for this mnemonic.

## Concepts

A few conventions apply across the whole library. Reading this section first
will save you time.

### No context to pass

Signing, verifying and deriving keys are pure functions that take only their
data. The secp256k1 context that libsecp256k1 needs is created and randomized
once, inside secp256k1-haskell, the first time a function uses it, and is
shared by every thread. No function takes it as an argument, and there is
nothing to create or pass around.

### Networks

The network is a type. Each chain is a constructor of `Net`, which you write with `DataKinds`, as `'Btc`. A type that
depends on the chain carries it: `Address 'Btc`, `Tx 'Bch`, `Block 'BtcTest4`. An address of Bitcoin Cash does not
fit where one of Bitcoin is expected, and the compiler says so.

| Type          | Chain                 | Name for `netByName` | Record       |
| ------------- | --------------------- | -------------------- | ------------ |
| `'Btc`        | Bitcoin mainnet       | `btc`                | `btc`        |
| `'BtcTest`    | Bitcoin testnet3      | `btctest`            | `btcTest`    |
| `'BtcTest4`   | Bitcoin testnet4      | `btctest4`           | `btcTest4`   |
| `'BtcRegTest` | Bitcoin regtest       | `btcreg`             | `btcRegTest` |
| `'Bch`        | Bitcoin Cash mainnet  | `bch`                | `bch`        |
| `'BchTest3`   | Bitcoin Cash testnet3 | `bchtest3`           | `bchTest3`   |
| `'BchTest4`   | Bitcoin Cash testnet4 | `bchtest4`           | `bchTest4`   |
| `'BchChip`    | Bitcoin Cash chipnet  | `bchchip`            | `bchChip`    |
| `'BchRegTest` | Bitcoin Cash regtest  | `bchreg`             | `bchRegTest` |

A function that needs what the chain decides (the prefixes of addresses, SegWit, the fork id) has the constraint
`KnownNetwork n`. It takes no network argument: you choose `n` with a type application, as in
`textToAddr @'Btc text`, or by the type of a value you pass it, such as a `Tx 'Btc`. `addrToText` therefore always
gives a text. A function that makes a SegWit address, such as `xPubWitnessAddr`, needs a chain with SegWit, and
does not compile for `'Bch`.

A `Network n` is a record of the parameters of one chain. `network @'Btc` gives it, and so does a value such as `btc`.
You can read it and cannot change it (see [Record fields](#record-fields)); the one setting is
`setFasterBlocksTime`, for a test network of Bitcoin Cash. Only a few functions take the record as an argument: those
that read `fasterBlocksTime` (see [Blocks and headers](#blocks-and-headers)), and the ones that encode keys and
signatures (see [Serialization](#serialization)). A function whose type names `n` nowhere else takes a `proxy n`
instead, and then `btc` or `bch` works as the argument.

To choose the network at run time, from a flag or a file, look it up by name and open it once, at the top of the
program. The code inside `withNetwork` works for any network, and has its `KnownNetwork n`:

```haskell
-- The name and the CashAddr prefix of a network read from a string.
some <- maybe (fail "unknown network") pure (netByName "bchtest4")
withNetwork some $ \(net :: Network n) -> do
  print (net.name, net.cashAddrPrefix)
  -- => ("bchtest4",Just "bchtest")
  print (fmap addrToText (textToAddr @n "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"))
  -- => Nothing
```

This example needs `ScopedTypeVariables` and `TypeApplications`, which GHC2021 turns on.

`'BtcTest`, Bitcoin testnet3, is deprecated: the value `btcTest` gives a warning when you compile. Bitcoin Core has
deprecated it in favour of testnet4, and will remove it. Use `'BtcTest4` instead. `'BtcTest` is still in `allNets` and
`netByName` finds it; a later major version will remove it. `'BchTest3` is not deprecated.

The constants of each network are those of the reference node: Bitcoin Core
32.1 for Bitcoin and Bitcoin Cash Node 29.2.0 for Bitcoin Cash, which the field
`chain` names. The record holds what the library and the programs built on it
read: the prefixes of addresses and keys, the magic bytes, the genesis block,
SegWit, the fork id and the halving interval. It holds none of the rules of a
chain, such as proof of work or activation heights: those are the node's. The
exception is `fasterBlocksTime`, the median time past from which the blocks of
Bitcoin Cash are one minute apart (May 2027), since it changes the subsidy that
a program reading the chain states: see [Blocks and headers](#blocks-and-headers).
`'BchChip` shares the genesis block and the magic of `'BchTest4`, so neither tells the two apart:
ask a node which chain it runs.

### Record fields

The library is built with `NoFieldSelectors`, so record fields are not functions.
Turn on `OverloadedRecordDot` in your modules and read fields with a dot.

```haskell
print (btc.name, btc.bip44Coin)
-- => ("btc",0)
print (map (.value) btc.genesisTx.outputs)
-- => [5000000000]

-- The record of a network named by its type.
print ((network :: Network 'Bch).bip44Coin)
-- => 145
```

Many records share field names. `Tx` and `Psbt` both have `inputs`, for example.
To update such a field, import the module qualified and name the field through
it, as the [PSBT example](#psbt) does.

### Errors

Functions that can fail return `Maybe` or `Either String`. The examples below
turn those into `IO` failures with `either fail pure`.

Some functions throw an exception out of pure code instead. They are for
values that your program writes itself, and each has another form for input
you do not control: hashes, paths and public keys have `IsString` instances, so
you can write them as literals, and those instances call `error` on bad input.
For input you do not control, use `hexToTxHash`, `hexToBlockHash`, `parsePath`
and `textToAddr`.

The derivation functions of extended keys throw nothing: they return
`Either String`. The index of a path step is a `PathIndex`, which cannot be
out of range, so a constant index is checked by the compiler and an index
read at run time is checked once, by `pathIndex`. See
[Extended keys](#extended-keys).

### Amounts

Amounts are satoshi, as `Satoshi`, a newtype of `Word64` (`.get` gives the number;
`<>` adds two amounts). An amount of CashTokens is a `TokenAmount`, which cannot be
mixed with satoshi.

### Serialization

Most types have `Serial` instances, from the
[bytes](https://hackage.haskell.org/package/bytes) package, and also `Binary` and
`Serialize` instances, and `ToJSON` and `FromJSON` instances for JSON. Public
keys, signatures and output scripts are among them. A type that carries its
network in its type, such as `Address n`, has those instances for every
`KnownNetwork n`. The encoding of some other types depends on the network but does not carry it in the type, so
they have `Marshal` or `MarshalJSON` instances instead, which take the
`Network n` as their first argument. `XPrvKey`, `XPubKey`, `PrivateKey`,
`TxSignature` and `ScriptInput` are those.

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
value from the start of the bytes and ignores the rest.

`decodeTx` reads a transaction as Bitcoin Core reads one from a peer: a zero after the version is the marker of
BIP-144, and not an input count. `decodeLegacyTx` reads the old format only.

`encodeSerial` and `decodeSerial` are the fastest way to write and read a value: they use one buffer of the exact
length. Keep `runPutS (serialize x)` and `runGetS deserialize` for a value that is part of a longer stream.
`Haskoin.Util.Direct` has the functions behind this, for your own types. A value that is written and read is equal
to itself: the `==` of a `Tx` looks at what is written, so a transaction with no witness list and one with a list of
empty stacks are the same.

### Hash byte order

`TxHash` and `BlockHash` show as hexadecimal in reversed byte order. This is the
form that Bitcoin Core and block explorers display, so you can paste those values
straight in. The serialized bytes keep the internal order.

## Usage guide

The examples below are fragments of `main` in the [Quick start](#quick-start) program, after the line that makes
`master`. Paste one in place of the end of `main` to run it. If an example starts with `import` lines, add them to the
top of the file. A `-- =>` comment shows what the line above it prints. The Quick start turns on `DataKinds` and
`TypeApplications`, which the examples use for the network. Some examples need
`{-# LANGUAGE DuplicateRecordFields #-}`, which lets them build a record by its fields when another record with a
field of the same name is in scope, and `import Data.Bytes.Put (runPutS)` with `import Data.Bytes.Serial (serialize)`.

### Keys and signatures

Generate entropy with a cryptographic source, such as `getEntropy` of the
[entropy](https://hackage.haskell.org/package/entropy) package. `toMnemonic` turns 16 bytes of it into 12 words and
32 bytes into 24; `mnemonicToSeed passphrase words` checks the words and the checksum and gives the 64-byte seed
(use "" for no passphrase), and `fromMnemonic` gives the entropy back.

```haskell
-- decodeSecKey refuses zero and values at or above the curve order.
bytes <- maybe (fail "bad hex") pure (decodeHex "0000000000000000000000000000000000000000000000000000000000000001")
secret <- maybe (fail "bad key") pure (decodeSecKey bytes)

-- True asks for the compressed form of the public key.
let private = wrapSecKey True secret
    public = derivePublicKey private

print private
-- => PrivateKey {key = <redacted>, compress = True}
print (toWif btc private)
-- => "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
print (addrToText @'Btc (pubKeyAddr public))
-- => "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"

-- A SegWit address takes a CompressedKey: toCompressed refuses an uncompressed key.
print (addrToText @'Btc . pubKeyWitnessAddr <$> toCompressed public)
-- => Just "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"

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
SLIP-39 secret sharing is in `Haskoin.Crypto.Keys.Slip39`, which `Haskoin` does not re-export.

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
print (map (addrToText @'Btc) (take 2 addresses))
-- => ["bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu","bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"]
```

Pick the address function that matches the wallet standard:

| Standard | Address type          | Path          | One address               | List of addresses          |
| -------- | --------------------- | ------------- | ------------------------- | -------------------------- |
| BIP-44   | P2PKH                 | `m/44'/0'/0'` | `deriveAddr`              | `deriveAddrs`              |
| BIP-49   | P2WPKH nested in P2SH | `m/49'/0'/0'` | `deriveCompatWitnessAddr` | `deriveCompatWitnessAddrs` |
| BIP-84   | P2WPKH                | `m/84'/0'/0'` | `deriveWitnessAddr`       | `deriveWitnessAddrs`       |
| BIP-86   | Taproot               | `m/86'/0'/0'` | `deriveTaprootAddr`       | `deriveTaprootAddrs`       |

A list of addresses runs from the index given to the last, 2^31 - 1, and
ends there: take the prefix you need. The two functions of BIP-49 take
the network from the type (`deriveCompatWitnessAddr @'Bch` gives `Left`, as that chain has no SegWit). The functions of
BIP-84 and BIP-86 do not compile for `'Bch`. The two functions of BIP-86 give the
Taproot address of a single key, spent by its key path (see [Taproot](#taproot)).

`xPrvExport` and `xPubExport` write the standard `xprv` and `xpub` forms.
`xPrvImport` and `xPubImport` read them back, and refuse white space around
the key, as `fromWif` does. The `ypub` and `zpub` prefixes are not supported.

The index of a path step is a `PathIndex`: 0 to 2^31 - 1, without the hard bit. Write a constant index with `idx`,
which the compiler checks (`idx 2147483648` does not compile), and a path in code as
`Deriv :| idx 84 :| idx 0 :/ idx 1 :: DerivPath`, where `:|` is a hardened step and `:/` a soft one.
There is no `Num` instance, so a bare `44` is not an index. An index known only at run time goes through `pathIndex`,
which returns `Nothing` for 2^31 or more, and `parsePath` reads a path at run time.

Not every key has the child you ask for. BIP-32 writes the depth of a key in
one byte, so a key at depth 255 has no children, and a path cannot lead below
that depth. The derivation functions return `Either String` for that case, and
for the child key that BIP-32 calls invalid, which happens less than once in
2^127 derivations. None of them throws.

### Addresses

```haskell
let text = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"

print (textToAddr @'Btc text)
-- => Just (WitnessPubKeyAddress {hash160 = "c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2"})

-- An address of another network is refused.
print (textToAddr @'Bch text)
-- => Nothing

-- The output script an address pays to.
print (encodeHex <$> (addressToScriptBS =<< textToAddr @'Btc text))
-- => Just "0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2"
```

`textToAddr` and `addrToText` handle every address format of a network. `textToAddr` gives an `Address n` of the
network you ask for, and `Nothing` for the text of another one.
`textToAddr` refuses white space around the address, as `fromWif` does.
`addrToBase58`, `addrToBech32` and `addrToCash` each write one chosen format.

### Scripts

`ScriptOutput` is a standard output script, with one constructor for each template (`PayPKHash`,
`PayMulSig`, `PayWitnessPKHash`, `DataCarrier` and the rest). A `Script` holds any script, as a
list of `ScriptOp` values; `encodeOutput` and `decodeOutput` convert between the two.
The templates are matched on their exact bytes, and a script that matches none does not decode
as a `ScriptOutput`.

```haskell
-- BIP-67 sorts the keys, so that all signers build the same script.
let multisig = sortMulSig (PayMulSig [keyA, keyB] 2)

-- The address can fail, because a P2SH redeem script holds at most 520 bytes.
print (addrToText @'Btc <$> payToScriptAddress multisig)
```

`payToWitnessScriptAddress` and `payToNestedScriptAddress` give the P2WSH and
P2SH-P2WSH addresses of a script. A P2SH redeem script holds at most 520 bytes, which is
a multisig of 15 compressed keys; a P2WSH script holds up to 10,000 bytes, so a multisig of 16 to 20 keys
needs P2WSH. The two chains name some opcodes differently, and `opName` gives the name that the
reference node of a network prints: see `Haskoin.Script`.

### Building and signing a transaction

```haskell
-- The key at m/84'/0'/0'/0/0 and its address.
key <- either fail pure (derivePath ("m/84'/0'/0'/0/0" :: DerivPath) master)
let address = xPubWitnessAddr @'Btc (deriveXPubKey key)

-- The coin to spend, and the transaction that paid it. Both are made up.
-- The coin holds 100,000 satoshi.
coinScript <- maybe (fail "no output script") pure (addressToOutput address)
let amount = Satoshi 100000
    fundingInput =
      TxIn (OutPoint "1111111111111111111111111111111111111111111111111111111111111111" 0) "" finalSequence
    funding = Tx 2 [fundingInput] [TxOut amount (encodeSerial coinScript)] [] noLockTime
    coin = OutPoint (txHash funding) 0

-- Pay 99,000 satoshi. The 1,000 satoshi left over are the fee.
unsigned <-
  either fail pure $
    buildAddrTx @'Btc [coin] [("bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g", Satoshi 99000)]

-- SigInput describes the coin: its script, its amount, its tokens (none:
-- tokens exist only on Bitcoin Cash), the outpoint, the hash type, and the
-- redeem script.
signed <-
  either fail pure $
    signTx unsigned [SigInput coinScript amount Nothing coin sigHashAll Nothing] [key.key]

print (verifyStdTx signed [(coinScript, amount, Nothing, coin)])
-- => True
print (txVirtualSize signed)
-- => 110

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

### Coin selection and fees

Make your coin type an instance of `Coin` (`coinValue` and `coinInputKind`). The library then picks coins and
estimates the fee from the kinds of the inputs and outputs: `chooseCoins target feeRate outputs True coins` gives
the chosen coins and the change to send back to yourself, `guessTxSize` and `guessTxFee` the size in virtual bytes
and the fee in satoshi for a feeRate in satoshi per virtual byte. `chooseCoins` takes the coins in the order of the
list, so sort them the way you prefer first, and the output list must include the change output. A change below the
`dustThreshold` of its output kind is not relayed by nodes: leave it to the fee. The estimates are upper bounds, since
they count 72 bytes per signature. See `InputKind` and `OutputKind` in `Haskoin.Transaction.Builder`.

### PSBT

Use a PSBT (a partially signed transaction, BIP-174) when several parties or devices sign a transaction.
This example continues the one in [Building and signing](#building-and-signing-a-transaction).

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
signedPsbt <- either fail pure (signPsbt (keySigner key.key) received)

-- Finalizer and extractor: check the signatures and build the transaction.
finalized <- either fail pure (finalizePsbt signedPsbt)
extracted <- either fail pure (psbtTransaction finalized)

-- RFC 6979 signatures are deterministic, so this is the same transaction.
print (extracted == signed)
-- => True
```

Some other useful functions:

- `xPrvSigner` signs from an extended private key, and `combinePsbt` merges the copies that different signers return.
- `signPsbt` leaves as it is an input that it cannot or may not sign, so each party can sign before the others have
  added their coins and scripts. A Taproot signature commits to the coin of every input, so `signPsbt` leaves every
  Taproot input unsigned until each input has its coin.
- `insertWitnessUtxo` attaches a coin without the transaction that paid it. For a SegWit version 0 coin, the amount
  is then a claim that the signature does not cover for the other inputs, and a signer can be led to burn coins as
  fee (CVE-2020-14199). `keySigner` and `xPrvSigner` therefore leave such a coin unsigned; set
  `requirePreviousTx = False` on the `Signer` to sign it.
- `psbtFee` and `inputCoins` give the fee and the coins as the signer checks them.
  Show those to the user, not amounts read from the fields yourself. `psbtFee` gives a fee only
  when it is the fee of a transaction that can exist.
- `psbtTransaction` refuses a PSBT whose inputs are not all final.
  `psbtPartialTransaction` gives the transaction of a PSBT that is still being signed.
- `insertInputRedeemScript` and `insertInputWitnessScript` attach the scripts of
  P2SH and P2WSH coins. `withVersion Version2` converts a PSBT to version 2, which `addInput`
  and `addOutput` then extend.

The header of `Haskoin.Transaction.Psbt` has the rest: which fields `decodePsbt` checks, and the
differences between this library, Bitcoin Core and Bitcoin Cash Node.

### Taproot

```haskell
key <- either fail pure (derivePath ("m/86'/0'/0'/0/0" :: DerivPath) master)
let internalKey = (deriveXPubKey key).key

-- Nothing means that the output has no script tree.
output <- either fail pure (taprootScriptOutput (TaprootOutput internalKey Nothing))

print (addrToText @'Btc <$> outputAddress output)
-- => Just "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"

-- Spend a made-up coin of 100,000 satoshi by its key path.
let coin = OutPoint "1111111111111111111111111111111111111111111111111111111111111111" 0
    unsigned = buildTx @'Btc [coin] [(output, Satoshi 99000)]

signed <-
  either fail pure $
    signTx unsigned [SigInput output (Satoshi 100000) Nothing coin sigHashDefault Nothing] [key.key]

print (verifyStdTx signed [(output, Satoshi 100000, Nothing, coin)])
-- => True
```

The signature commits to every coin the transaction spends. `signTx` therefore
needs a `SigInput` for every input of a Taproot transaction.

To commit to scripts, pass a `MAST` in place of `Nothing`. `signTx` only signs key
path spends. `signPsbt` also signs a script path when the leaf is a single key
check, `<key> OP_CHECKSIG`. For other scripts, build the witness yourself with
`taprootSigHash` and `encodeTaprootWitness`. To compute the digest of each input,
take the hashes that the inputs share once with `taprootTxHashes`, and each digest with
`taprootSigHashWith`. `checkTapTree` tells whether BIP-341 lets every leaf of a tree be
spent; `taprootOutputKey` and `taprootScriptOutput` give `Left` for a tree that it refuses.

### Bitcoin Cash

Use `'Bch` wherever the examples above use `'Btc`. A few things differ.

```haskell
-- The BIP-44 coin type of Bitcoin Cash is 145.
key <- either fail pure (derivePath ("m/44'/145'/0'/0/0" :: DerivPath) master)
let address = xPubAddr @'Bch (deriveXPubKey key)

-- addrToText writes CashAddr on Bitcoin Cash, and textToAddr reads both forms.
print (addrToText address)
-- => "bitcoincash:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6"
print (addrToBase58 address)
-- => Just "1mW6fDEMjKrDHvLvoEsaeLxSCzZBf3Bfg"
```

SegWit addresses do not exist on Bitcoin Cash, so the functions that make one, such as `xPubWitnessAddr`, do not
compile for `'Bch`.

- **Nested SegWit.** A nested SegWit address is an ordinary P2SH address, so it has a valid text on Bitcoin
  Cash, but any miner can take the coins sent to it. The functions that make one take the network from
  the type and give no address where it has no SegWit.
- **Redeem scripts.** A P2SH redeem script holds at most 520 bytes in this library, on every network, although
  Bitcoin Cash allows more since May 2025. A longer script, such as a multisig of 16 to 20 keys, gets no address
  and its coins are not signed or verified here.
- **Signing.** `signTx` sets the fork id flag of the signature hash when the network needs it. Pass
  `sigHashAll` as usual. `signPsbt` does the same, but the PSBT that Bitcoin Cash Node itself writes
  holds its coins in another form than BIP-174, and `decodePsbt` refuses it: see `Haskoin.Transaction.Psbt`.
- **Encoding rules.** Bitcoin Cash applies to every block three rules that Bitcoin applies only to the
  transactions it relays: a low S in an ECDSA signature, a compressed or uncompressed key, and the shortest
  push for each item of an input script. `verifyStdTx` and `judgeInputs` verify no input that breaks one, on
  any network. `decodeStrictSig`, `verifyHashSig` and `importPubKey` follow the consensus of Bitcoin: to
  verify a signature of Bitcoin Cash with them, check `isCanonicalHalfOrder` too, and read the key with
  `decodePubKey`.
- **Schnorr.** On Bitcoin Cash a signature of 64 bytes before its hash type byte is a Schnorr signature,
  also when its bytes are a valid DER ECDSA signature. `decodeTxSig` refuses that length on these networks;
  with `decodeStrictSig`, check `isCashSchnorrLength`.

### CashTokens

An output of Bitcoin Cash can hold tokens (CHIP-2022-02). They are written at
the front of the script field of the output, before the locking script, as a
token prefix that starts with the byte `0xef`. `splitTokenData` reads the
prefix into a `TokenData`, with the category, the fungible amount and the
non-fungible token, and gives back the locking script after it.
`encodeTokenPrefix` writes the prefix.

```haskell
-- Output 4 of transaction e3abdbdc…f5a809 holds 110,830 tokens on a P2PKH script.
field <-
  maybe (fail "bad hex") pure . decodeHex $
    "ef2c06f3b2565d0818a8e41f58beff5918d5dbdc64b11ee8ad474e499751cde07f10feeeb00100\
    \76a9146e0810ceea13412b73feb41566a3d2d0ce54e10188ac"

-- The address is that of the locking script, in its plain form.
let address = either error id (scriptToAddressBS @'Bch field)
print (addrToText address)
-- => "bitcoincash:qphqsyxwagf5z2mnl66p2e4r6tgvu48pqyhmvay0uy"

-- The tokens.
let tokens = either error fst (splitTokenData field)
print (fmap (.amount) tokens)
-- => Just 110830
```

`tokenAwareAddress` gives the token-aware CashAddr of an address. It locks coins with the same script as the plain
one; it only tells a sender that the receiver will not burn tokens. Nothing in an address says that an output holds
tokens, so a server that lists the unspent outputs of an address must give the tokens of each one too,
from `splitTokenData`.

The digest that a signature of Bitcoin Cash commits to covers the tokens of the coin it spends. So `SigInput`
has the field `tokens`, and the coins of `verifyStdTx` and `mergeTxs` have the tokens after the amount.
`buildTokenTx` builds outputs that hold tokens. `signTx` signs such a coin in every form that it signs on
Bitcoin Cash: P2PK, P2PKH, a bare multisig and P2SH of those. On Bitcoin the field `tokens` must be `Nothing`.
Not done: `SIGHASH_UTXOS`, Schnorr signatures, coins of P2SH32, and the rules that need the whole transaction,
such as the amounts adding up. `signPsbt` leaves a coin with tokens alone.

### Blocks and headers

```haskell
print (headerHash btc.genesisHeader)
-- => "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"

-- 3.125 BTC since the halving at this height.
print (blockSubsidy btc Nothing 840000)
-- => 312500000

-- The Merkle root of the genesis block is its one transaction's id.
print (buildMerkleRoot (map txHash (genesisBlock @'Btc).txs) == Right btc.genesisHeader.merkle)
-- => True
```

Blocks and headers are data here: their types, serialization, JSON and hashes,
the compact form of a target (`decodeCompact`), and the
Merkle root of the transactions of a block (`buildMerkleRoot`), which refuses
a mutated tree, as Bitcoin Core does. The library keeps no chain of headers and
checks no proof of work: a program that needs a chain asks a node for it.

From May 2027 the blocks of Bitcoin Cash are one minute apart instead of ten (CHIP-2025-03 "Faster Blocks").
What was counted in blocks is then counted in *ticks*, seconds of the target time between blocks, so that the
subsidy halves at the same ticks as before. `blockSubsidy`, `blockTicks` and `blockInterval` of
`Haskoin.Network.Ticks` take the `Network n` record, since they read `fasterBlocksTime`, and the height at which a
chain switched, which `fasterBlocksHeight` finds; the module header explains how.

### Talking to a full node

The full node of each chain, Bitcoin Core for Bitcoin and Bitcoin Cash Node
for Bitcoin Cash, speaks to the network and holds the rules; this library
does neither. A program talks to the node through two clients, which are separate imports (`import Haskoin`
does not bring them in): `Haskoin.Bitcoind.Rpc` asks over JSON-RPC, and `Haskoin.Bitcoind.Zmq` hears
over ZeroMQ that a block or a transaction came. The two go together by one rule: nothing is read from the RPC on a
clock. The program reads the state of the node whole only when it may have missed something: at the start, after each
new connection to the publisher (`Subscribed`), and when the counter of a topic skipped (`Skipped`).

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
_ <- zmqFollow @'Btc (TcpEndpoint "127.0.0.1" 28332) [HashBlock, HashTx] stopAfter onEvent
```

Each RPC method is a typed value, run alone with `call` or with others in one request with `runBatch`; any other
method is called by its name with arguments of JSON (`rawMethod`). The module headers of `Haskoin.Bitcoind.Rpc` and
`Haskoin.Bitcoind.Zmq` say how a call fails, where the two nodes differ, and which topics they publish.
`Haskoin.Bitcoind.Local` finds the node of the user from its files, as the node's own `bitcoin-cli` would, and
`Haskoin.Bitcoind.Zmq.Discover` asks that node where it publishes its topics.

### Haskoin Store

[Haskoin Store](https://github.com/jprupp/haskoin-store) indexes the chain of
a node and serves it over a REST API. These modules hold what a program needs to talk to it. They are
separate imports: `import Haskoin` does not bring them in.

- `Haskoin.Store.Data`: the types that the server answers with (blocks, transactions, balances, unspent
  outputs, extended public keys, health checks, events and the Blockchain.info compatible formats), with their
  JSON. The types that the server keeps in its database also have a binary encoding, for the server's own use.
- `Haskoin.Store.WebCommon`: the requests of the API, one type per endpoint, with their parameters.
- `Haskoin.Store.Api` and its submodules: the endpoints of the API as values of
  [warpy](https://github.com/jprupp/warpy), an HTTP API framework by the same maintainer in which an endpoint is
  a plain value that the server routes, the client calls and the OpenAPI file documents.
- `Haskoin.Store.Api.Client`: the client.

```haskell
import Haskoin.Store.Api.Addresses (getAddrBalance)
import Haskoin.Store.Api.Client
import Haskoin.Store.WebCommon (GetAddrBalance (..))

-- the requests go to https://api.haskoin.com/btc/...
Right store <- newStoreClient (storeConfig @'Btc "https://api.haskoin.com/")
addr <- maybe (fail "not an address") pure (textToAddr @'Btc "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
balance <- storeCall store getAddrBalance (GetAddrBalance addr)
```

The client appends the name of the network to the host, as in the layout of api.haskoin.com. `storeBatch` splits a
long list of addresses or transactions into several requests, `storeEach` and `storeStrict` read an answer that
comes in parts, and `storeEvents` calls a function with each new block and each transaction that enters or
leaves the mempool. A client may be set to recover from a busy store (`recovery`). The module header of
`Haskoin.Store.Api.Client` has the details, including a store on a Unix socket.

`GetHealth` reads `/health`, a `Health`: `h.ok`, whether the store is fit to serve, `h.degraded`, whether it is
fit but a check is degraded, `h.text` for people, and `h.checks`. The header of `Haskoin.Store.Data` has the
rules for clients. The JSON of every type, for a client in another language, is in
[`swagger.yaml`](https://github.com/jprupp/haskoin-store/blob/master/swagger.yaml) in the haskoin-store repository.

On Bitcoin Cash an output can hold tokens: `scriptTokens btc script` reads them from the script of a
`StoreOutput`, a `StoreInput` or an `Unspent`, and the token requests are `GetAddrTokens`, `GetTokenHolders`,
`GetTokenUnspent` and `GetTokenTxs`.

## Module overview

`import Haskoin` brings in everything below except the modules marked as
separate. It exports many short names, so you may prefer to import only the
modules you need, or to import it qualified.

| Module                          | Contents                                                              |
| ------------------------------- | --------------------------------------------------------------------- |
| `Haskoin.Address`               | Address types and Base58, Bech32 and CashAddr encoding                |
| `Haskoin.Block`                 | Block and header types, hashes, compact targets and the Merkle root   |
| `Haskoin.Crypto`                | Hashes, keys, signatures and the `Crypto.Secp256k1` API               |
| `Haskoin.Crypto.Hash.Kernel`    | The SHA-256 kernel: bytes, pieces, batches, and a C header (separate) |
| `Haskoin.Crypto.Keys.Slip39`    | SLIP-39 secret sharing (separate)                                     |
| `Haskoin.Network`               | Network constants, compact sizes, Bloom filters, ticks and subsidy    |
| `Haskoin.Script`                | Scripts, standard templates, signature hashes and CashTokens          |
| `Haskoin.Transaction`           | Transaction types, builder, signing, SegWit, Taproot and PSBT         |
| `Haskoin.Util`                  | Hexadecimal helpers, `Marshal` and small utilities                    |
| `Haskoin.Util.Direct`           | Serializers run straight on a buffer (separate)                       |
| `Haskoin.Util.Arbitrary`        | QuickCheck generators such as `arbitraryTx` (separate)                |
| `Haskoin.Bitcoind.Rpc`          | The JSON-RPC client of Bitcoin Core and Bitcoin Cash Node (separate)  |
| `Haskoin.Bitcoind.Zmq`          | The ZeroMQ subscriber of the same nodes (separate)                    |
| `Haskoin.Bitcoind.Endpoint`     | A node's TCP port, or Unix socket for ZeroMQ (separate)               |
| `Haskoin.Bitcoind.Config`       | `bitcoin.conf` read by the rules of either node (separate)            |
| `Haskoin.Bitcoind.Local`        | The user's own node, found from its files and probed (separate)       |
| `Haskoin.Bitcoind.Zmq.Discover` | The ZeroMQ sockets of a node, or the lines to add (separate)          |
| `Haskoin.Store.Data`            | The types of Haskoin Store and their JSON (separate)                  |
| `Haskoin.Store.WebCommon`       | The requests of the API of Haskoin Store (separate)                   |
| `Haskoin.Store.Api`             | The endpoints of the store's API as values of warpy (separate)        |
| `Haskoin.Store.Api.Client`      | The client of the store's API over warpy (separate)                   |
| `Haskoin.Store.Api.Errors`      | The one error type of the store's API (separate)                      |
| `Haskoin.Store.Api.Params`      | The parameters of the API as codecs (separate)                        |
| `Haskoin.Store.Api.Json`        | The JSON of the API as codecs with their schemas (separate)           |
| `Haskoin.Store.Api.Json.Binfo`  | The same for the Blockchain.info API (separate)                       |
| `Haskoin.Store.Api.Docs`        | The words of the API's documentation, as values (separate)            |

The endpoints themselves are in `Haskoin.Store.Api.Addresses`, `.Blocks`, `.Transactions`, `.XPubs`, `.Mempool`,
`.Health` and `.Events`, one group each, and in `Haskoin.Store.Api.Binfo` for the Blockchain.info form. The header of
`Haskoin.Store.Api` lists them.

## Security notes

Bugs in code that handles keys can lose money. Try your program on regtest or a
test network before you use it on mainnet.

- **Randomness.** Create keys and mnemonics with a cryptographic source, such as
  `getEntropy` from the entropy package. Never use `System.Random`.
- **Secrets in logs.** `PrivateKey` and `XPrvKey` show as `<redacted>` and have no
  `Read` instance. `toWif` and `xPrvExport` write a key out on purpose. A bare
  `SecKey`, such as the `key` field of a `PrivateKey`, shows as `SecKey <redacted>` too. The
  errors of `fromMnemonic` and `mnemonicToSeed` name the position of a bad word,
  never the word.
- **Secrets in memory.** Keys live in the GHC heap. The library cannot wipe them,
  and the garbage collector can copy them.
- **Review before you sign.** `signPsbt` checks that a PSBT is sound, but not that
  it pays who you expect. Show the outputs and `psbtFee` to the user first. By
  default the signer wants the previous transaction of every SegWit version 0
  coin, because an amount in a witness output alone is a claim.
- **Signature hash types.** By default `signPsbt` signs only `SIGHASH_ALL` and `SIGHASH_DEFAULT`; to accept others,
  set `acceptedSigHashes` on the `Signer`.
- **Verification.** `verifyStdTx` checks the signatures of the standard templates,
  and that outputs do not exceed inputs. It is not a script interpreter and does
  not apply every consensus rule: only a node does. It answers `True` only for inputs in a form
  that Bitcoin Core relays, and `False` for a script that it does not read. `True` is still no promise that
  nodes relay the transaction: the rules on the whole transaction, such as its size, its fee and its outputs,
  are not looked at. `judgeInputs` tells a forged input from one that is left to a node.
- **Untrusted text.** The cost of `decodeBase58` and `decodeBase58Check` grows
  with the square of the input length. Limit the length of input you pass to them
  directly. The address and key decoders of the library already do.
  `cash32decode` reads data of any length by design, and holds hundreds of
  bytes for each character: limit its input too.

## Development

Clone the repository, and `haskell-dev` from [jprupp/tools](https://github.com/jprupp/tools). `haskell-dev` is
a script that builds, tests and checks the documentation in the Nix development shell of the flake
(`nix develop`: GHC with every dependency, cabal-install and hpack). Put its folder on your `PATH`, for example in
`~/.bashrc`:

```sh
git clone https://github.com/jprupp/haskoin-core.git
git clone https://github.com/jprupp/tools.git ~/Source/tools
echo 'export PATH="$HOME/Source/tools:$PATH"' >> ~/.bashrc
```

Then run it from the top folder of haskoin-core:

```sh
haskell-dev test                                # build, then run all the tests
haskell-dev test Psbt                           # the specs with Psbt in their module name
haskell-dev test --match "/Haskoin.Block/merkle trees/"  # one path, in one process
haskell-dev test --seed 12345                   # run a failure again
haskell-dev test --jobs 4                       # fewer processes, to save memory
haskell-dev build                               # build without optimisation
haskell-dev docs                                # build the documentation and check its comments
```

`test` builds first, and runs the tests in several processes at once. When a test fails, the output gives the seed:
run the test again alone with `--seed` and `--match` on its path.

A property of the tests runs 10 random cases, not the 100 of QuickCheck (`test/SpecHook.hs`), and a behaviour
that depends on the network runs on one network of each chain, `'Btc` and `'Bch` (`test/Chains.hs`). The tests state
the edges as examples: the boundaries, each kind of value with code of its own, the vectors of the specifications and
of the reference nodes, which are in `data/`. The tests use [hspec](https://hspec.github.io/). When you add a
kind of value to a generator of `Haskoin.Util.Arbitrary`, add it to the list in
`test/Haskoin/Util/ArbitrarySpec.hs`.

Some tests check the library against a real node on regtest, Bitcoin Core 32.1 and Bitcoin Cash Node 29.2.0,
started by [testbed](https://github.com/jprupp/testbed) as plain processes or in rootless
[Podman](https://podman.io/); the header of `test/Nodes.hs` says which. The SHA-256 kernel in C has a check of its
own, `cbits/check/run.sh`, which runs it under the sanitizers of the C compiler.

`package.yaml` is the source of the package description. Change it rather than
`haskoin-core.cabal`, which [hpack](https://github.com/sol/hpack) generates.

### Before a release

`nix build` and `nix flake check` run the whole test suite, and so does Stack; they are for the
code freeze before a release, with `haskell-dev` kept for the daily loop. Nix sees only the files that git
knows: `git add -N` a new file before a build.

```sh
stack build                                         # build the library as released, with optimisation
stack test                                          # run all the tests
stack test --test-arguments='--match "Slip39"'      # run the tests of one module
stack haddock --no-haddock-deps                     # build the API documentation
```

On NixOS, or with `stack --nix`, the `nix` section of `stack.yaml` provides libsecp256k1. Do not mix the two kinds of
build in one folder: when no source has changed, Stack keeps the objects of the other build, and a plain
`stack build` right after `haskell-dev build` gives a library without optimisation.

### Benchmarks

The benchmarks are in `bench/Bench.hs` and use [tasty-bench](https://hackage.haskell.org/package/tasty-bench).
They time the functions that a server calls for every input and output it shows. Never time the library
with `haskell-dev`, which builds without optimisation.

```sh
stack bench                                                 # at -O1, as the package builds by default
stack bench --ghc-options -O2                               # at -O2
stack bench --benchmark-arguments '-p /All.serial/'         # one group
stack bench --benchmark-arguments '--csv before.csv'        # keep the timings
stack bench --benchmark-arguments '--baseline before.csv'   # compare with them
```

Each line shows the memory allocated next to the time. The time of an encoder of a few bytes is mostly the time it
takes to allocate, and the memory does not move from one run to the next as the time does, so compare that first.
Run them at both levels, since most users build this package at `-O1`; add `--force-dirty` if the numbers of the two
levels look the same.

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
- Describe the change under the next version in `CHANGELOG.md`. The file follows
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
