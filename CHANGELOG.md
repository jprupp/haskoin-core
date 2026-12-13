# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](http://semver.org/spec/v2.0.0.html).

## [4.0.0] - Unreleased (haskoin-lite)

This release makes the library smaller. Haskoin Core is now the shared
library of a wallet, a block explorer and haskoin-store: keys, addresses,
scripts, transactions as data, signing and its checks, PSBT, Taproot, and
blocks as data. **What a node does is left to a node (bitcoind):** the
library no longer speaks to peers, keeps a chain of headers, checks proof
of work or validates blocks. **The validation of transactions and blocks
that this version was to add is not released**, nor are the mempools, the
address manager and the BIP 324 transport made with it: **they stay,
unreleased, on the branch `validation` of this repository**, with what
3.0.1 had of peers and chains (see "Removed"). **The readers of the block
and undo files of a node go to haskoin-store**, which reads bitcoind's
files.

The comparison below is with 3.0.1, the last release on Hackage. This
entry also covers the changes made after 3.0.0 that 3.0.1 did not carry.

**What you lose.** **The peer-to-peer messages** (`Haskoin.Network.Message`,
the message types of `Haskoin.Network.Common`, `Haskoin.Util.Arbitrary.Message`),
**compact blocks and compact filters** (`Haskoin.Network.CompactBlock`,
`Haskoin.Network.BlockFilter`), **the protocol machines of the reference
nodes** (`Haskoin.Network.Protocol*`), **the header chain, proof of work,
the difficulty rules of both chains and the checkpoints**
(`Haskoin.Block.Headers`), **merkle blocks and partial Merkle trees**, and
**the fields of `Network` that only they read**. Ask a node instead: its
RPC (`getblockheader`, `getblockchaininfo`, `gettxoutproof`,
`testmempoolaccept`) answers what these did. Code that used them stays on
3.0.1.

**What you keep, and gain.** **The data formats and the client of Haskoin
Store, which were the package haskoin-store-data, are now in this one**
(see "Added"). Everything a wallet needs is here, signing
and its checks included (`signTx`, `verifyStdTx`, `judgeInputs`), with the
changes of "Breaking changes" and
"Changed": most functions that raised an error out of pure code say so in
their type, a derivation path cannot hold an index out of range, a
transaction is equal to itself however its witness list is written, and
the decoders, the Merkle root and the big-number helpers are faster.

**What you must change.** See "Breaking changes": the derivation paths,
the functions that now give `Maybe` or `Either`, the new fields `chain` and
`fasterBlocksTime` of `Network` and the fields it lost,
`bloomRelevantUpdate`, which takes the network, and the checks of
`Haskoin.Transaction.Judge`, which are gone but for `maxTxSize`.

**Bitcoin Cash's one-minute blocks.** From May 2027 the blocks of Bitcoin
Cash are one minute apart, and each is worth a tenth of the subsidy that
`computeSubsidy` gives by its height. `Haskoin.Network.Ticks` gives the
right subsidy on both chains, before and after (see "Added").

### Breaking changes

Every public signature that changed or went away, by area, and what to write
instead. The sections "Changed" and "Removed" give the reasons.

**Compiler and libraries.** GHC 9.10 or later (`base >= 4.20`), since `idx`
takes a required type argument. secp256k1-haskell 3.1.2 or later (from
Hackage), and libsecp256k1 0.4.0 or later with its `ellswift` module, which
that binding links: Ubuntu 24.04 ships libsecp256k1 0.2.0, which is too old;
Ubuntu 26.04, Fedora, Homebrew and Nixpkgs ship versions with the module.
The client of Haskoin Store (below) brings the dependencies `wreq`, `lens`,
`http-client`, `http-types` and `network`.

**No monad transformer.** The library no longer depends on `mtl` or
`transformers`, and no function takes or gives a transformer (conduits
stay). `Haskoin.Util.Helpers` no longer exports `liftMaybe` and
`liftEither`: write `either throwError return (maybeToEither e x)` in your
own monad, or keep `Either`.

**Gone with the node's work.** The modules `Haskoin.Block.Headers`,
`Haskoin.Network.Message`, `Haskoin.Network.CompactBlock`,
`Haskoin.Network.BlockFilter`, `Haskoin.Network.Protocol` and its
submodules, and `Haskoin.Util.Arbitrary.Message`; the message types of
`Haskoin.Network.Common` (`Version`, `Addr`, `AddrV2`, `Inv`, `GetData`,
`Ping`, `Reject`, `MessageCommand` and the others, with `NetworkAddress`,
`HostAddress`, the service bits `node*` and the message limits `max*Size`);
the block messages of `Haskoin.Block.Common` (`BlockLocator`, `GetBlocks`,
`GetHeaders`, `Headers`, `BlockHeaderCount`); `FilterLoad` and `FilterAdd`
of `Haskoin.Network.Bloom`; and of `Haskoin.Block.Merkle`, `MerkleBlock`,
`FlagBits`, `PartialMerkleTree`, `merkleBlockTxs`, `merkleBlockIndexedTxs`,
`testMerkleRoot`, `buildPartialMerkle`, `extractMatches`,
`extractIndexedMatches`, `maxMerkleFlagBits`, `decodeMerkleFlags`,
`encodeMerkleFlags`, `calcTreeHeight`, `calcTreeWidth`, `calcHash`,
`splitIn` and `boolsToWord8`. What
stays of `Haskoin.Network.Common` is the compact size (`VarInt`,
`VarString` and the list readers), and of `Haskoin.Block.Merkle` the root
(`buildMerkleRoot`, `computeMerkleRoot`). `computeSubsidy` and
`genesisBlock` keep their names and types, now in `Haskoin.Network.Data`.

**Networks.** `Network` has a new field, `chain`, of type `ChainFamily`
(`Bitcoin` or `BitcoinCash`), and has lost the fields that only the removed
code read: `maxBlockSize`, `maxMessageSize`, `maxProtocolMessageSize`,
`maxCompactBlockIndex`, `userAgent`, `minDiffBlocks`, `powNoRetarget`,
`bip94`, `powLimit`, `bip34Height`, `bip34Hash`, `bip65Height`,
`bip66Height`, `targetTimespan`, `targetSpacing`, `checkpoints`,
`minimumChainWork`, `seeds`, `edaHeight`, `daaHeight`,
`asertActivationTime`, `asertHalfLife`, `asertAnchorBlock` and
`replaceByFee`. It has another new field, `fasterBlocksTime` (see
"Added"): `Just 1810382400` on the networks of Bitcoin Cash, `Nothing` on
those of Bitcoin. Code that builds a `Network` field by field sets `chain`
and drops those; code that updates a copy of a network of the library
compiles if it sets none of them. A program that defines a `Chain` of its
own imports `Haskoin` without `hiding (Chain)`.

**Bloom filters.** `bloomRelevantUpdate` takes the network first.

**Derivation paths.** The index of a step is a `PathIndex`, 0 to 2^31 - 1,
without the hard bit:

- `Deriv :| 44 :| 0 :/ 1`, with indices of type `KeyIndex`: write
  `Deriv :| idx 44 :| idx 0 :/ idx 1`. An index known only at run time goes
  through `pathIndex :: Word32 -> Maybe PathIndex`.
- The constructors `HardStep` and `SoftStep` are gone: `(:|)` and `(:/)` are
  the constructors now, where they were pattern synonyms.
- `Bip32HardIndex` and `Bip32SoftIndex` hold a `PathIndex`.
- `xPrvChild` and `xPubChild` return a `PathIndex`; `splitKeyIndex` splits
  the field `index` of a key into its hard bit and a `PathIndex`.

**Extended keys.** Every derivation returns `Either String`, and takes a
`PathIndex` where it took a `KeyIndex`. Handle the `Left` where you caught
`DerivationException`:

- `makeXPrvKey :: ByteString -> Either String XPrvKey`.
- `prvSubKey`, `hardSubKey :: XPrvKey -> PathIndex -> Either String XPrvKey`,
  and `pubSubKey :: XPubKey -> PathIndex -> Either String XPubKey`.
- `prvSubKeys`, `hardSubKeys` and `pubSubKeys` give `Either String` of
  their list.
- `derivePath :: DerivPathI t -> XPrvKey -> Either String XPrvKey` and
  `derivePubPath :: SoftPath -> XPubKey -> Either String XPubKey`. Write them
  in place of `tryDerivePath` and `tryDerivePubPath`, which are gone.
- `deriveAddr`, `deriveWitnessAddr` and `derivePathAddr` give `Either String`
  of their pair, and `deriveAddrs`, `deriveWitnessAddrs` and
  `derivePathAddrs` `Either String` of their list.
- `deriveMSAddr`, `deriveMSAddrs`, `derivePathMSAddr` and `derivePathMSAddrs`
  take a `PathIndex`.

**Nested SegWit addresses.** They take the network first, and give no
address where it has no SegWit:

- `p2shP2wpkhAddr :: Network -> Hash160 -> Maybe Address`.
- `pubKeyCompatWitnessAddr :: Network -> PublicKey -> Maybe Address`.
- `payToNestedScriptAddress :: Network -> ScriptOutput -> Either String Address`.
- `xPubCompatWitnessAddr :: Network -> XPubKey -> Maybe Address`.
- `deriveCompatWitnessAddr ::
  Network -> XPubKey -> PathIndex -> Either String (Address, PubKey)`, and
  `deriveCompatWitnessAddrs` likewise with a list.

**Other addresses.** `Address` has no `MarshalJSON Network` instance: write
`addrToJSON net` and `addrToEncoding net`, which give `Maybe`, and
`addrFromJSON net`. `Word5` no longer exports its constructor and has no
`Ix` instance.

**Lists of children and addresses end at the last index.** `prvSubKeys`,
`pubSubKeys`, `hardSubKeys`, `deriveAddrs`, `deriveWitnessAddrs`,
`deriveCompatWitnessAddrs`, `deriveMSAddrs`, `derivePathAddrs` and
`derivePathMSAddrs` list the indices from the one given to 2^31 - 1, and
end there: they went on from index 0, giving again the keys of the first
indices. A caller that took a prefix of the list (`take`) sees no change.

**Lists of children skip an invalid child.** In those lists, a child that
BIP 32 calls invalid (the tweak is not below the order of the curve, or
gives the point at infinity, with a chance below 2^-127) is left out, and
the list goes on with the next index, as the text of BIP 32 says: "one
should proceed with the next value for i". Version 3.0.1 raised
`DerivationException` when such an element was used, as Bitcoin Core's
descriptor wallet stops at that index. `deriveMSAddrs` skipped already.

**Scripts and transactions.** `SigHashFlag` has no `Enum` instance: write
`sigHashFlagValue`, `sigHashFlagOfValue` and `sigHashFlags`. `psbtFee` takes
the network first. `==`, `compare` and `hash` of a `Tx` no longer see how its
witness list is written, so the hash of a transaction is another number.

**The tokens of a coin, in signing and verifying.** `SigInput` has a new
strict field `tokens :: Maybe TokenData`, after `value`: write
`SigInput script value Nothing outpoint sighash redeem` for a coin without
tokens (every coin of Bitcoin), and `Just tokens` for a coin of Bitcoin Cash
that holds them. Its JSON must have the key `tokens` (`null` for none); a
JSON without it is refused. The coins of `verifyStdTx`, `verifyStdInput`
and `mergeTxs` are `(ScriptOutput, Word64, Maybe TokenData, OutPoint)`:
add `Nothing` after the amount. `makeSigHash`, `makeSigHashWith`,
`buildInput`, `countMulSig` and `mergeTxInput` take the tokens after the
value. `SpentCoins.coins` holds them too.

**A coin whose tokens cannot be read.** `InputVerdict` has a new
constructor, `InputBadTokenPrefix` (see "Fixed"): a `case` over it needs a
branch for it.

**The checks of a transaction without a node.** `Haskoin.Transaction.Judge`
keeps `maxTxSize` alone. `judge`, `judgeRelayed`, `Rules`, `rulesAt`,
`Coin`, `Refusal`, `maxStandardSize`, `isDust` and `tokenRules` are gone
(see "Removed"). Ask the node: `testmempoolaccept` answers what `judge`
did, scripts included. `judgeInputs` of `Haskoin.Transaction` still says
of each input whether its signature verifies.

**Utilities and test helpers.** `integerToBS` takes a `Natural`. `getBits`
returns `Maybe ByteString`. `SerialBox` asks for `Serialize` and `Binary`
instances besides `Serial`.

**Tagged hashes.** `initTaggedHash`, which gave a `Context SHA256` of
crypton with the tag hashed in, is gone: write `taggedHash tag message`,
which gives the `Hash256` of BIP 340 from the whole message, hashed with
the kernel. Where you fed the context several parts, join them first.

### Added

- **The network `bchChip`, the chipnet of Bitcoin Cash Node** (name
  `bchchip`, in `allNets` and found by `netByName`). Chipnet is the test
  network where the next upgrade starts six months early. It shares the
  genesis block, the network magic and the CashAddr prefix of `bchTest4`, and
  has its own peer port, 48333. Its `fasterBlocksTime` is `Just 1794744000`
  (15 November 2026 at 12:00 UTC), the activation time of Bitcoin Cash Node
  29.2.0 for chipnet. `nodeNetworkOf` maps it to the node's `Chipnet`. As the
  magic is no longer unique to a network, nothing may tell networks apart by
  it.

- **A flake, for the tests and the documentation with Nix.** `flake.nix`
  builds the library, and gives the development shell in which `haskell-dev
  --nix` (jprupp/tools) runs Cabal without Hackage, at the pins of
  `stack.yaml` and on the nixpkgs of haskoin-store's flake (README,
  "Development"). It is for development: the library is still released to
  Hackage and built by users with Cabal or Stack.

- **Taproot addresses of extended public keys, as BIP 86 derives them, and
  the kind `taproot` of the store's parameter `derive`.** A wallet of BIP 86
  pays to the Taproot address of each child key: the key is the internal
  key, tweaked with the tagged hash `TapTweak` of its x-only form and no
  script tree (BIP 341), and the address is the witness version 1 program of
  the x-only output key, in Bech32m (BIP 350). `xPubTaprootAddr`,
  `deriveTaprootAddr` and `deriveTaprootAddrs` of
  `Haskoin.Crypto.Keys.Extended` give it beside the legacy and SegWit
  functions, with the internal key; `Haskoin.Address.p2trAddr` gives the
  address of an output key that is already tweaked, and cannot fail. Where
  BIP 341 gives no output key, about once in 2^128 keys, the first two give
  `Left` and the list leaves the index out, as it leaves out an invalid
  child: never an address of another kind. The tests hold them to the
  vectors of BIP 86, and to the addresses that Bitcoin Core's descriptors
  `tr(KEY/0/*)` and `tr(KEY/1/*)` derive (`PsbtSpec`). `DeriveType` has a
  fourth constructor, `DeriveP2TR`, named `taproot`, of tag 3 in binary,
  after the tags 0 to 2 of the other kinds, which keep theirs; and it
  derives `Enum` and `Bounded`, so that a program can list every kind with
  `[minBound .. maxBound]`. The codec of `derive` (`deriveCodec`), the
  routes of extended keys (`xPubDeriveCodec`), the events and their
  commands, and the API reference of the store take it: on a network
  without SegWit, such as Bitcoin Cash, `deriveCodec` refuses it as it
  refuses `compat` and `segwit`, and the routes of keys read it as legacy,
  as they read those. A program that matches on `DeriveType` has one case
  more to handle.
- **The subsidy of Bitcoin Cash after its blocks become one minute apart.**
  Bitcoin Cash moves from ten-minute to one-minute blocks in May 2027
  (CHIP-2025-03 "Faster Blocks", version 1.3.1), and counts in ticks,
  seconds of the target time between blocks, what it counted in blocks: a
  block of one minute is worth a tenth of the subsidy, which halves at the
  same ticks as before. `computeSubsidy` counts by height, and would say ten
  times the subsidy of each block after the switch. The new module
  `Haskoin.Network.Ticks`, exported by `Haskoin.Network` and `Haskoin`,
  gives `blockSubsidy` and `tickSubsidy`, the tick of a block
  (`blockTicks`) and its target time (`blockInterval`), and
  `fasterBlocksHeight`, the height at which a chain switched: the first
  block whose median time past (`medianTimePast`) is at or after the time
  of the network, found from the times of the blocks, so that a reader of
  the node's files needs nothing but the headers. `Network` has a new
  field, `fasterBlocksTime`, that time: `Just 1810382400` (15 May 2027 at
  noon UTC) on the networks of Bitcoin Cash, as Bitcoin Cash Node 29.2.0
  has it (`upgrade2027ActivationTime`), and `Nothing` on Bitcoin. Nothing
  changes on Bitcoin, nor on Bitcoin Cash before the switch:
  `computeSubsidy` is unchanged, and right for every block up to it. The
  tests hold the functions to the vectors of the specification
  (`data/faster_blocks_ticks.json`, `data/faster_blocks_subsidy.json`). The
  library has no chipnet, whose switch was in November 2026.
- **Signing and verifying the spends of coins of Bitcoin Cash that hold
  CashTokens.** The digest that a signature of Bitcoin Cash commits to
  covers the token prefix of the coin it spends, after the outpoint and
  before the script code (`SignatureHash` of Bitcoin Cash Node,
  `src/script/interpreter.cpp`), and the signer had no place for it: it
  could not spend such a coin, and `verifyStdTx` did not verify one.
  `SigInput` now carries the tokens of its coin (see "Breaking changes"),
  with no default, so that a caller cannot forget them and sign a digest
  the node refuses. `signTx`, `signInput` and `mergeTxs` sign such a coin
  in every form that they sign on Bitcoin Cash (P2PK, P2PKH, bare multisig
  and P2SH of those) with ECDSA; `verifyStdTx` and `judgeInputs` verify
  those signatures and refuse one made without the tokens or for other
  ones. `buildTokenTx` builds a transaction whose outputs hold tokens.
  Tokens on a network without a fork id are refused. `txSigHashCashToken`
  now refuses, as the node does, a hash type without `SIGHASH_FORKID` on a
  network with a fork id. Not done: `SIGHASH_UTXOS`, which it refuses too
  (it needs the coins of every input), Schnorr signatures and P2SH32. The
  PSBT signer and finalizer leave a coin with tokens alone. Tested with the
  vectors of
  Bitcoin Cash Node for the signing serialization of a coin with tokens
  (`data/bchn_token_sighash.json`), with properties, and against the node
  on regtest, which takes a genesis, moves of fungible tokens, a mint and
  moves of NFTs and a spend of a P2SH multisig with tokens, all signed by
  the library, and refuses the same spend signed without the tokens.
- **`arbitraryTokenSigInput`**, a generator of a signed coin of Bitcoin
  Cash that holds tokens.
- **A SHA-256 kernel in C, with the SHA instructions of x86-64**
  (`cbits/haskoin_sha256.c`, `Haskoin.Crypto.Hash.Kernel`), moved here from
  haskoin-store so that everything that hashes with SHA-256 has it. It has
  three implementations, chosen once at run time by asking the processor:
  the SHA instructions (most x86-64 processors since about 2017), plain C
  everywhere else, and AVX2, which hashes eight messages of a batch at once
  on a processor without the SHA instructions. The instructions are reached
  through a function attribute, not a compiler flag, so the same build runs
  on any processor; other architectures compile only the plain C. Nothing
  makes it take a slower implementation: no setting, no variable of the
  environment.
  `Haskoin.Crypto.Hash.Kernel` gives it over bytes: `sha256`,
  `doubleSha256`, a message in pieces (`sha256Pieces`,
  `doubleSha256Pieces`), many messages in one call (`doubleSha256Many`,
  `doubleSha256Pairs`), the same in memory (`sha256Into`,
  `doubleSha256Into`, `doubleSha256PairsInto`), and the `With` forms that
  take an `Implementation` from `implementations`, for the tests of each.
  A message, a piece or a batch of 64 KiB or more (`largeMessage`) is
  hashed with a `safe` foreign call, so that the garbage collector is not
  held up for its length. **The header `haskoin_sha256.h` is installed**
  (`install-includes`) and the library holds its symbols, all named
  `haskoin_sha256...`, so that the C code of a package that depends on this
  one includes the header and calls the kernel directly. The kernel is
  tested against FIPS 180-4, `sha256sum` and crypton, with every
  implementation this processor runs, and `cbits/check/run.sh` checks it
  under the sanitizers of the C compiler. Its plain C now writes Ch and Maj
  with fewer operations and renames the words of the state instead of
  moving them, which makes it as fast as crypton's on long messages (2.91
  ms for 1 MB, against 2.86 ms for crypton in the same run; it took 3.14
  ms in haskoin-store).
- **`doubleSHA256Pairs`** of `Haskoin.Crypto.Hash`: `doubleSHA256Pair` of
  each pair of a list in one call of the kernel, the parents of one level
  of a Merkle tree.

- **A dependency on warpy** (<https://github.com/jprupp/warpy>), the HTTP
  API framework that the API of Haskoin Store moves onto: endpoints as
  values, with codecs of parameters and of JSON, schemas and an OpenAPI
  generator. warpy is not on Hackage yet, so `stack.yaml` takes it by
  git commit; the release must replace that entry by the Hackage version.
  It adds two packages to a clean build, warpy and websockets, and zlib to
  the `nix:` packages of `stack.yaml`.
- **Lists and raw blocks are streams**, sent and read a piece at a time, so
  that a long list or a block of hundreds of megabytes costs a client and
  the store the memory of one item, not of the answer. Every endpoint that
  answers a list is an `Endpoint i (Stream a)` (warpy's `Stream`), as are
  the raw blocks (`Stream ByteString`, parts of the bytes of the block, from
  `"result"` in hexadecimal: `rawAnswer`), the raw lists of blocks and
  transactions (`Stream Block`, `Stream Tx`, with `serialHexJson`), the
  events over HTTP and the lists of the Blockchain.info API, its blocks of a
  height among them (inside `"blocks"`). `storeCall` does not compile on
  them: read them with `storeEach` (an item at a time) or `storeWith` (an
  action that gives the next item), or whole with `storeStrict`, which the
  client's `maxAnswer` bounds. The bytes on the wire do not change, nor
  does the old client: `apiCall` still gives a `SerialList`, a `RawResult`
  or a `RawResultList`, read whole. `getTxRaw` stays whole: a transaction
  is small. The answers of an address or an xpub that hold a list inside an
  object (`multiaddr`, `rawaddr`) are read whole.
- **A block of Blockchain.info is a stream too.** `getBinfoBlock` answers
  `Either (Stream (Part BinfoBlock BinfoTx)) (Stream ByteString)`: in JSON,
  the block without its transactions (an `Opens`), then each transaction
  (an `Inside`), written as one object (`binfoBlockForm`); with
  `format=hex`, the bytes of the block in parts. `getBinfoBlockHeight`
  streams the parts of every block at the height. Read them whole with
  `storeStrictChoice` and `binfoBlocksOfParts`, or join the parts of one
  block with `binfoBlockWithTxs`. `binfoBlockHead` gives the fields of a
  block before `"tx"`. The bytes on the wire do not change.
- **`Haskoin.Store.Api.Params`: the parameters of the API of Haskoin Store
  as codecs of warpy**, one for each `Param` instance of
  `Haskoin.Store.WebCommon` (16), reading and writing exactly what the
  instances do, refusals included. Those of addresses, extended public
  keys and derivations take the network. A value that `encodeParam`
  refuses, and an empty list that the server would refuse, the codec
  refuses with the reason, and warpy's client sends nothing for it. The
  `Param` class stays until the endpoints move onto warpy.
- **The client of the store recovers, if asked** (`recovery` of
  `StoreConfig`, `Nothing` by default, when every call still sends one
  request): `storeCall`, new, and `storeBatch`, `storeEvents` and
  `storeEventLines` then go through warpy's `callWith`, `callEachWith` and
  `connectWith`, which wait the `Retry-After` of a 429 or a 503 and ask
  again, follow a redirect by warpy's rules, and try again a store not
  reached, within the bounds of the `Recovery`. A request that got no
  answer is sent again only for `GET` and `DELETE`: the client turns
  `repeatable` off, so `POST /transactions` is never sent twice.
  `Recovery`, `Step` and `defaultRecovery` are exported from
  `Haskoin.Store.Api.Client`, and `StoreClient` has the field
  `recovering`. A `StoreConfig` written field by field needs
  `recovery = Nothing`. The old layer, `Haskoin.Store.WebClient`, keeps
  one request a call: its `ApiConfig` is unchanged.
- warpy moves to b59bb82 (warpy-server, for the tests, to c79e48c). Its
  client sends one request and follows no redirect, where http-client
  followed up to ten, sending the request and its credential again: a
  redirect is the new failure `Redirected`, which the old client's
  `toExcept` gives as `StringError "HTTP 301: redirected to …"`. Its
  transports take no proxy from `http_proxy` or `https_proxy`. The ZeroMQ
  subscriber connects to a Unix socket with warpy's `openUnix`
  (`connectEndpoint`): a node whose listener has its queue full is waited
  for, as a blocking socket does, where the non-blocking `connect` failed at
  once with EAGAIN and ended the subscriber's session. It needs the
  threaded runtime; without it, a busy listener still fails the connection.
- warpy moves to b73f6a2 (warpy-server, for the tests, to dc64790). Its `Unknown` refusal now carries the parameters
  of the route beside those refused; `storeErrors` still names only those
  refused (`Unknown parameter: limt`), as the store always has.
- warpy moves to 050b8bf: its client reads answers of up to 64 GiB by
  default (`defaultMaxAnswer`, 512 MiB before), at least twice the most
  detailed answer about the largest block that Bitcoin Cash can ever have
  (2,000 MB). The RPC client and both store clients take it. A node's
  `getblock` in hexadecimal is twice its block, and its `getrawmempool`
  grows with its blocks: at 512 MiB, both failed for blocks of a few
  hundred megabytes. Whole answers are still held in memory: a client
  that reads whole blocks reads them an item at a time
  (`Haskoin.Store.Api.Client`), not with the old `listed` of
  `Haskoin.Store.WebClient`.
- `Haskoin.Bitcoind.Rpc` keeps one warpy transport for each node, made at
  its first call, in place of one for each call. Each transport held an
  http-client manager whose reaper thread sleeps five seconds before it
  sees that the manager is gone: about 1.4 kB a call held for five
  seconds, a heap that grew with the rate of calls (1,000 quick calls held
  1.37 MB). Now 10,000 calls hold what the first did, about 70 kB.
- The endpoints of the double-spend proofs answer as
  `application/json; charset=utf-8`, as the store always wrote them: the
  store chose the content type by the helper that wrote an answer
  (`streamEncoding`), which they shared with Blockchain.info, and not by the
  API. `utf8JsonAnswer` and `utf8ListAnswer` of `Haskoin.Store.Api.Common`
  say so, and `binfoAnswer` is the first of them.
- **`Haskoin.Bitcoind.Rpc` calls the node through warpy's JSON-RPC client**
  (`Warpy.Rpc`), with the same API, errors and behaviour: a connection for
  each call, read by its length, the cookie file read at each request,
  nothing sent twice, and `RpcCannotConnect` only where nothing was sent.
  An answer in chunks, which neither node sends, is read where it was
  refused.
  `callWithin` and `runBatchWithin` bound a call, with the nodes' own values
  `rpcClientTimeout` (900 s) and `rpcServerTimeout` (30 s); `call` and
  `runBatch` still wait as long as the node takes. `Haskoin.Bitcoind.Rpc.Http`
  leaves the library (the helpers of the Podman specs keep it as
  `test/RpcHttp.hs`), and `Haskoin.Bitcoind.Rpc.Protocol` no longer exports
  `encodeBatch`, `decodeBatch`, `decodeSingle` and `singleBody`; it exports
  `readResult`, `finishBatch` and `nodeError`.
- warpy moves to c69f21c (warpy-server, for the tests, to 5b471bc). The
  old client gives a call that was sent and got no answer (`Unanswered`: a
  timeout, a dropped connection) as it gave a server never reached, and
  `storeEvents` listens over `wss://` to a store at `https://`.
- The codecs of the store's own readers are as exact as the store now is:
  counts, offsets and confirmations of Blockchain.info (`natCodec`), its
  block height and time in a path, and the Bloom filter numbers of
  `/events` (`boundedCodec`, in place of `readNumCodec`) read decimal digits
  and nothing else, within their type, so `-1`, `+1`, `0x1`, `(1)` and a
  number past the type are refused; `hash160Codec` reads exactly twenty
  bytes. Their schemas are strings of decimal digits.
- warpy moves to 24e30b4 (warpy-server, for the tests, to 7c8dfed). `/events`
  answers lines of JSON (`jsonLines`, still as `application/json`), which
  `callEach` reads: `storeEventLines` of the new client, and `apiEvents`
  over it, so the old client no longer has a stream of its own and the
  library no longer depends on wreq. The parameters of `/events` and of
  the wallets of Blockchain.info are refused in the store's words
  (`refusedWith`), and in the order in which the store reads them. The
  operations under `POST` of Blockchain.info have the names and words of
  the store's file (`postBinfoBalance` and the like, `postedAs`).
- **`Haskoin.Store.Api.Client`: the client of the store's API over warpy**:
  a `StoreClient` that holds the network and limits that the endpoints take,
  over HTTP, HTTPS or a Unix socket; `storeBatch`, the batches of `apiBatch`
  read an item at a time; and `storeEvents`, the events over the WebSocket of
  `/events`.
- **`Haskoin.Store.WebClient` is a layer over the new client**, its
  functions and its errors unchanged: `apiCall` calls each request's
  endpoint (the new class `StoreRequest`, which `apiCall` and `Batchable`
  now take in place of `ApiResource`; every request type has an instance),
  and `toExcept` gives warpy's failures as the errors of the old client.
  `DelCachedXPub` is now sent with `DELETE`, where the old client answered
  `StringError "Unsupported HTTP method"`. `apiEvents` keeps its own stream
  over HTTP.
- The test suite runs warpy-server (by commit, a test dependency only) to
  serve every endpoint to both clients, and is built with `-threaded`, which
  Warp needs.
- **`Haskoin.Store.Api`: every endpoint of the API of Haskoin Store as a
  value of warpy**, by area (`Blocks`, `Transactions`, `Addresses`,
  `XPubs`, `Mempool`, `Health`, `Events`, `Binfo`), with `storeApi`, the list
  of them all, and `storeOpenApi`, the OpenAPI file made from it. A program
  that calls the store no longer needs haskoin-store. The inputs are the
  request types of `Haskoin.Store.WebCommon`, which now derive `Eq` and
  `Show`; the endpoints of Blockchain.info take records of their own
  (`Haskoin.Store.Api.Binfo`, with `.Query` for the answers in plain text
  and `.Params` for their parameters); the specs hold each endpoint to the
  request of the old client,
  the file to the official schemas of OpenAPI 3.1, and its paths and
  parameters to the store's `swagger.yaml`, a copy of which is in
  `test/data`. `Haskoin.Store.Api.Errors` holds the one error type of the
  API, and `Haskoin.Store.Api.Docs` the words of the documentation, moved
  out of `swagger.yaml`. Before a request is sent, an empty list that the
  server requires to have an item is refused, and so is a transaction with
  witnesses on a network without SegWit; the old client sent both, and the
  server answered an error.
- **The generated OpenAPI file says all that the hand-written one did.** Each
  answer 200 has the words of the old file (`success` of `OpDoc`); the 400, 413 and 500 of
  `POST /transactions`, the 400 of the xpub reads and of `rawaddr`, the 404 of
  `/blockchain/blocks/{milliseconds}` and `/blockchain/block-height/{height}`
  and the 409 of the `/q/` reads of a transaction are documented with an
  example of each body (`errors` of `OpDoc`), and the 429 and 503 of every
  endpoint of wallets have their own words and examples (`walletNotReady`,
  `walletFailed`). The examples written for Bitcoin Cash are shown on every
  network with their addresses written as that network writes them, so that
  Bitcoin has them too; the answers that had none (raw blocks and
  transactions, `/dbstats`, the `/q/` reads, the 503 of `/health`) have one,
  and the examples that the codecs no longer read are corrected: the `/q/`
  values of a transaction are satoshis, and `conversion` of `multiaddr` is a
  number. A spec fails when an operation has no summary, a parameter no
  description, or an answer 2xx no example. Nothing changes on the wire.
- **The examples of parameters of the generated OpenAPI file are valid on
  the network served, or absent**, so that a reader of the page of the
  reference can try every operation without typing. They were texts written
  once for every network: transactions of Bitcoin Cash on Bitcoin, blocks of
  mainnet on the test networks, a list written as a Python list, and
  examples on optional parameters that the page sent (`limit=0`, the most
  items the server gives; `notx=true`, `nocache=true`, `height=800000`).
  Now each is a value of the network, given to its codec, which warpy writes
  only if the codec reads it back: the genesis block's hash, height 0 and
  time, the genesis block's transaction, the address of the key that the
  genesis block of Bitcoin pays, the master public key of BIP 32's first
  test vector, and that key and its hash for the conversions of `/q/`
  (`exampleBlockHash`, `exampleTxHash`, `exampleTime`, `examplePublicKey`,
  `exampleAddress`, `exampleXPub` of `Haskoin.Store.Api.Params`, and the
  codecs `...WithExample` of `Haskoin.Store.Api.Common` and
  `Haskoin.Store.Api.Binfo.Params`). A required parameter that no value
  serves everywhere has no example, nor does an optional one, but `active`
  of `multiaddr`, `balance`, `unspent` and `export-history`. The built-in
  examples of the codecs are gone, and so is `exampleTexts` of `ParamText`.
  `ExamplesSpec` holds that every example reads back on each chain and
  that the operations left blank are those listed. **Breaking:** the
  endpoints whose examples are of a network now take it: `getBlockRaw`,
  `getBlockTimeRaw`, `getBlockMTPRaw`, `getTxRaw`, `getTxsRaw`,
  `getTxsBlockRaw`, `getTxAfter`, `getBinfoBlocksDay` and, of
  `Haskoin.Store.Api.Binfo.Query`, `getTotalOutput`, `getTotalInput` and
  `getTxFee`.
- **`Haskoin.Store.Api.Json` and `Haskoin.Store.Api.Json.Binfo`: the JSON
  of the API of Haskoin Store as codecs of warpy, with schemas.** One codec
  for each type of `Haskoin.Store.Data` that travels in JSON, those of the
  Blockchain.info API included, made of the existing encoder and parser,
  unchanged, so the bytes do not change, and a schema written by hand,
  as tight as is true of what the encoder writes, with patterns for the
  forms of addresses, extended keys, paths, times and token amounts. Codecs of types whose
  JSON depends on the network are functions of it. The specs check every
  generated value against its schema with warpy's `conforms`, its round
  trip, and its bytes against the store's encoder.
- **The data formats and the client of Haskoin Store,
  `Haskoin.Store.Data`, `Haskoin.Store.WebCommon` and
  `Haskoin.Store.WebClient`, from the package haskoin-store-data, whose
  last version, 5.0.0, they are, under the same names.** The types that
  the server answers with and keeps in its database, with their JSON and
  binary forms, the requests of its REST API, and `apiCall` and
  `apiEvents`. haskoin-store-data was released from the haskoin-store
  repository up to 1.8.1, then on its own, with the version of
  haskoin-core it needed: 5.0.0 was for haskoin-core 4.0.0, and its last
  changes were the typed `consensus` of the health check, the booleans
  `synced`, `sourced` and `primed` of the health of the mempool, and
  `null` in the JSON for an address with no text on its network. A program
  that used both packages drops haskoin-store-data and keeps its imports.
  The client does I/O, as do the clients of a full node below, and nothing
  else in this library. Its specs run in this suite.

  Against haskoin-store-data 5.0.0, the health check is new, and
  describes a store that follows a full node and has no peers of its own:
  - **Removed:** `HealthCheck`, the class `Healthy` with `isOK`, the
    types `BlockHealth`, `TimeHealth`, `MaxHealth`, `CountHealth`,
    `ConsensusHealth` and `RefusalHealth`, and every function of their
    texts (`healthText` of a `HealthCheck`, `blocksText`, `peersText`,
    `redisText`...); `PeerInfo` and the request `GetPeers` (`/peers`); and
    the 503 with `Haskoin-Degraded: redis` of `/health`: Redis is a hard
    dependency of the store, which stops without it. The old JSON of
    `/health`, with one field for each check, is not read: no store that
    writes it follows a node.
  - **Added:** `Health`, the answer of `/health`, which a newer store can
    add checks to without breaking an older client. At the root, exactly
    `ok` (`h.ok`, true when every check is ok), `degraded` (`h.degraded`,
    true when the store is ok and at least one check is degraded), `text`
    (the state, then the first check that fails or else that is degraded,
    by `healthText`) and `checks`, a list of `Check`. A check has exactly `type`, `ok`,
    `degraded`, `text` and `data` in the JSON; in Haskell a `CheckStatus` of
    three constructors (`Passing`, `Degraded`, `Failing`, so `ok` false
    with `degraded` true cannot be built, and is read as failing), a text,
    and a `Detail`: one constructor for each known type with its record,
    and `OtherDetail` for a type that this version does not know, or a
    known type whose data it cannot read, kept and written back as read.
    The rules for clients are in the Haddock of `Health` and in the OpenAPI
    file: ignore unknown types and fields, need no check, read `ok`,
    `degraded` and the data rather than the texts. `healthOf` makes the
    answer from its checks, and each known type has a function that judges
    it from its record, so that a check cannot say one thing and hold
    another: `serviceCheck` (`ServiceHealth`: `version`, `net`, `time` in
    ISO 8601; passes), `nodeCheck` (`NodeHealth`: the booleans `rpc`,
    `zmq`, `synced` and `following`, with the follower's reason in `stop`
    and, while the store makes the first check of its chain at a start, how
    far it has gone in `checking` (`{"done": N, "total": M}`, else `null`;
    `following` is true exactly when both are `null`), each failing when
    false, and the fact `reorganising`; the check of the chain is said as the
    normal step of a start that it is (`checkingText`), and not as the alarm
    of a stop),
    `blocksCheck` (`BlocksHealth`: `headers`, `null` until the store has
    heard its node's best block, `blocks`, `lag` and `max-lag`, `age` and
    `max-age` of the best header; fails when the lag is unknown or too
    large, or the header too old; `blocksLag`), `databaseCheck`
    (`DatabaseHealth`, each number a `Maybe`, `null` for one that RocksDB
    does not give; fails when `writes` is `stopped` or not known, degraded
    when it is `delayed` or there were errors in the background),
    `mempoolCheck` (`MempoolHealth`: `synced`, `primed`, `restoring`,
    `dirty`, `known`,
    `held`, `pending` and `max-pending`, `age` and `max-age` of the newest
    transaction or block; never fails, degraded when no transaction came
    for too long or too many wait; `restoring`, required in the JSON, is
    true from a reorganisation that took transactions out of the shared
    mempool until the store has taken in the first whole reading of its
    node's mempool made after it, which brings back what the node kept: a
    client that must not miss a transaction refuses the store meanwhile,
    which `synced` cannot tell it, since one transaction that the pool
    refused keeps that false until the next block), `fleetCheck` (`FleetHealth`: the fact
    `keeper`; fails when
    the store's node is on another chain than the keeper's next block with
    at least as much work, `conflict`, or two blocks or more behind it,
    `behind`; degraded while the shared mempool fills again from the
    keeper's node, `rebuilding`, when answers show only part of the
    mempool), `pricesCheck` (`PriceHealth`, for
    the ticker and the history a `PriceService`: not asked, up with the
    seconds since its success, or down with the seconds since the last
    success or never; degraded when a last request failed, never failing)
    and `preparationCheck` (`PreparationHealth`, a store that is not ready:
    its `PreparePhase`, whether it runs its node, the node's answers and
    heights, the step of the bootstrap, and why the database is built
    again; always fails).
    `getHealth` answers 200 or 503 by `ok`, with `Retry-After: 5` on a 503
    and `Cache-Control: no-store` on both. `healthJson`, `checkJson` and a
    codec for each record give the schemas, the data as open objects.
  - **Added:** `DbStats`, the state of the store's RocksDB database that
    `/dbstats` now answers in JSON instead of text, and the request
    `GetDbStats`: per column family (`DbFamilyStats`) the bytes of its
    memtables and table readers, its full memtables, the bytes that
    compaction has to rewrite, its live data and table files, its files per
    level and its estimated keys; the block cache (`DbBlockCache`: capacity,
    usage, pinned); the compactions and flushes running, whether writes are
    stopped or slowed, the background errors, and the limit of open files
    (`OpenFilesLimit`). Each number is an integer with its unit in its
    name, and `null` (a `Maybe`) when RocksDB does not give it, never 0.
    `dbTotals` adds the column families up (`DbTotals`, the `total` of
    the JSON, with the memory of RocksDB); the parser refuses a `total`
    that is not their sum, a missing key and a column family named twice.
    As in the health check, each part of the JSON has a `text` for an
    operator, which the parser ignores: `dbStatsText` (whether the database
    keeps up, or what needs attention), `familyText`, `blockCacheText` and
    `totalsText`, with memory in GiB and MiB and a value not given said to
    be not known.

- **Clients of the full node, `Haskoin.Bitcoind.Rpc` and `Haskoin.Bitcoind.Zmq`.**
  The library leaves the network and the rules to a node, and these are how
  a program talks to it: a JSON-RPC client and a ZeroMQ subscriber of
  Bitcoin Core 32.1 and Bitcoin Cash Node 29.2.0, the RPC over TCP, ZeroMQ over TCP or a
  Unix socket (`Haskoin.Bitcoind.Endpoint`), separate imports. The RPC client has one
  typed value for each method that a program which follows a node needs
  (chain, mempool, node, `stop`), runs them alone or in batches,
  authenticates by cookie file or by user and password, and gives every
  failure as an `RpcError` that keeps apart a node that cannot be reached,
  one that may have run the call, one that warms up and an error of the
  node. The ZeroMQ client speaks ZMTP 3.0 itself, with no system library,
  and gives typed events: the subscription made, each message with the
  continuity of its topic's counter, and each end of a connection. Neither
  has a timer; a dead TCP connection is found by the kernel's keepalive
  probes. The differences between the two nodes are in the types, each seen
  on both nodes in the specs, which run offline on recorded answers and
  against both nodes in Podman. No new dependency.

- **The user's own node, found from its files: `Haskoin.Bitcoind.Config`,
  `Haskoin.Bitcoind.Local` and `Haskoin.Bitcoind.Zmq.Discover`,** separate
  imports. `findLocalNode` resolves, from the default data directory and
  `bitcoin.conf` read by the rules of Bitcoin Core 32.1 or of Bitcoin Cash
  Node 29.2.0 (sections, network-only options, `includeconf`, negations,
  `datadir`, `blocksdir`, `rpcconnect`, `rpcport`, `rpccookiefile`,
  `rpcuser`, `rpcpassword`), the `RpcConfig` that the node's `bitcoin-cli`
  would use, the data and blocks directories and where each value came
  from, or a typed error with its file and line. `probeLocalNode` says,
  typed, whether the node wanted answers, nothing runs, the credentials are
  refused, the cookie cannot be read, or a node of the other chain or
  network answers. `discoverZmq` asks `getzmqnotifications` for the sockets
  of the topics a caller needs, or writes the lines to add, in that node's
  syntax. Checked offline and against both nodes in Podman, with the
  node's own `bitcoin-cli`. Two new dependencies, `directory` and
  `filepath`, both shipped with GHC.
- **`findDefaultNode`, the user's node with no network given,** in
  `Haskoin.Bitcoind.Local`: the node that `bitcoin-cli` of a kind run
  with no argument talks to, on the network that `bitcoin.conf` and its
  included files choose by that node's rules (main when they choose none;
  two networks refused, as by the node), with the data directory, section,
  port and credentials of that network. It equals `findLocalNode` of that
  network, whose search it shares. `findDefaultNodes` gives the reading of
  each kind, Bitcoin Core first, since one file can choose a network for one
  node and main for the other (`chipnet=1`); `chainOfName` in
  `Haskoin.Bitcoind.Config` turns the `chain` of a probe back into a
  `Chain`.
- **`xPubKeyHash` and `pubKeyHash` are exported,** the hash that the
  addresses of an extended key and of a public key hold, and
  **`indicesFrom`**, the indices of the lists of children.
- **The chain of a network is a field.** `Network` has a field `chain`, of
  the new type `ChainFamily` (`Bitcoin` or `BitcoinCash`), which says which
  node the network follows. The code that guessed it from `sigHashForkId`
  (the Bloom filters, `opName`) asks it. The type is
  not called `Chain`, which haskoin-store gives to its chain of
  headers: a module that imports `Haskoin` needs no `hiding`.
- **`decodeLegacyTx` reads a transaction in the old format, from bytes that
  hold it and nothing else.** It is in `Haskoin.Transaction.Common`, beside
  `decodeTx`. It reads a transaction with no inputs, which `decodeTx` does
  not: `decodeTx` follows the reader that Bitcoin Core has for a
  transaction, and takes a zero after the version for the marker
  of BIP 144. The library writes such a transaction
  (`buildAddrTx net [] outputs`), and a program may hand one to a funder, as
  with `fundrawtransaction` of Bitcoin Core. `decodeLegacyTx` does not read
  a transaction with a witness. The PSBT decoder had the same reader by
  hand for its unsigned transaction, and now calls this function.
  `decodeTx` does not try both formats, as the decoding tools of Bitcoin
  Core do: some bytes are a whole transaction in both.
- **`arbitraryNoInputTx` makes a transaction with no inputs,** in
  `Haskoin.Util.Arbitrary.Transaction`. No other generator makes one, since
  `deserialize` does not read it back.
- **`arbitraryWitnessSpelling` writes the witness list of a transaction
  another way.** It is in `Haskoin.Util.Arbitrary.Transaction`: stacks
  beyond the inputs, the empty stacks at the end left out, or a list of
  empty stacks for a transaction without witness. The result is equal to
  the transaction given. See "Fixed" below.

- **Tests of each refusal of `applyPath`, and of a path with no start
  letter.** The test of the refusals only asked for an error, and each of
  its three paths had a hardened step. So `applyPath` could derive a public
  key for a path that starts with `m`, which asks for a private key, with
  every test passing. Each path now has the reason that `applyPath` gives,
  and the list has a private path without a hardened step. No test ran a
  path without `m` or `M`, which takes the kind of the key it is given: six
  cases now do, on the keys of BIP 32 test vectors 1 and 2 and from a key
  below the master key, whose text holds its depth. No code changed.
- **Tests at the bounds of the helpers of `Haskoin.Util`.** Three bounds
  could move with every test passing. `getMaybe` could read any tag byte but
  0x00 as `Just`: the one test of a wrong tag had no byte after it, so the
  reader failed for want of input. `putInteger` could write -2^31 in the wide
  form, which `getInteger` refuses. `convertBits` had no test on either side
  of its limit of 64 bits for the two widths together, and `getBits` none
  that asks for every bit of its input. Each has a test now, and a property
  holds `putInteger` to the bytes that the `Integer` instance of cereal
  writes. `putInteger`, `putMaybe` and `getMaybe` had no documentation and
  have it.

- **Tests of the sighash type that `finalizePsbt` asks of every partial
  signature.** The finalizer leaves an input as it is when one of its
  partial signatures is not of the type the input names, or of
  `SIGHASH_ALL` when it names none, as BIP 174 and Bitcoin Core have it.
  That check could be taken out for partial signatures with every test
  passing: where a test had a partial signature of a wrong type, the
  signature did not verify either, or the input asked for the type 0,
  which has a rule of its own. The check alone stops two cases, and each has a
  test now. A signature of another type under a key that the coin does not
  name, which the finalizer never verifies. And the signature of the coin
  with its last byte changed: the finalizer verifies a signature against
  the digest of the type of the input, so that one still verifies, and a
  node, which reads the type in the last byte, refuses it. No code changed.
- **`testInstancesAgree` tests that the cereal and the binary instance of
  a type are its `Serial` instance.** It is in
  `Haskoin.Util.Arbitrary.Util`, beside `testSerial`, and `testIdentity`
  runs it for every `SerialBox`. See "Changed" below.
- **Tests of what the generators make.** The properties of every spec draw
  their cases from `Haskoin.Util.Arbitrary`, and they pass as well on a
  generator that never makes a kind of value: with no witness in any
  generated transaction, the whole suite passed. The new spec
  `test/Haskoin/Util/ArbitrarySpec.hs` states which kinds each of the main
  generators makes, and asks for a share of each with `checkCoverage` of
  QuickCheck, which runs as many cases as it needs to be sure of it: the
  kinds of output, of input and of address of Bitcoin and of Bitcoin Cash,
  a witness in the transactions and blocks that may have one and in no
  other, and the other ways of writing a witness list. A generator that stops making a kind now fails a
  test. The spec found one such gap, fixed below.
- **`arbitraryTaprootOutput` makes a Taproot output,** in
  `Haskoin.Util.Arbitrary.Script`, and `arbitraryScriptOutput` draws from
  it on a network with SegWit. A Taproot output is a witness program of
  version 1 with 32 bytes and has no constructor of its own, so it came
  only from `arbitraryWitOutput`, which draws one program in 624 of that
  form: one output in about 5,000. The properties on outputs, and the
  outputs of every generated transaction, almost never had one. On Bitcoin
  one output in nine is now a Taproot output.
- **Tests of the direct reader and writer, and `encodeShortDirect`.** Four
  parts of `Haskoin.Util.Direct` could change with every test passing, and
  each has a test now. Inside `getDirect`, `isEmpty` and `remaining` answer
  for the whole input, and only cereal knows whether more input follows the
  piece at hand. Cereal knows it for a lazy input, and no test read one. No
  serializer of the library binds a value, so no test ran `>>=`, `<*>` or
  `fmap` of the two monads that write, and a fault there makes the buffer of
  `encodeDirect` too short. `getByteString` copies its bytes, so that a
  script kept from a block does not keep the whole block in memory: no test
  looked. A test now checks it in `decodeTx`, `decodeSerial` and `decode` of
  cereal. The rewrite rules of `putShortBytes` fire only in an optimised
  build, so a build without optimisation never ran the code that writes
  every hash of an optimised build: the new `encodeShortDirect` runs that
  code in any build, for the tests. No byte that the library writes or reads
  changed.
- **Tests of the lengths that a WIF, a mini key and a Schnorr signature of
  Bitcoin Cash must have.** Each of these checks could be taken out or
  widened with every test passing. `fromWif` refuses a payload of 31 or 34
  bytes, and no test had one. On the networks of the library the length of
  the text refuses a payload of 34 bytes first, so a test also reads one on a
  network whose prefix of a secret key is 00. `fromMiniKey` reads 22 and 30
  characters, the two lengths of the Bitcoin wiki, and a test now gives it
  26, 29 and 31. `verifyCashSchnorr` takes 64 bytes, and a test now gives it
  63 and 65 bytes that hold the numbers of a valid signature. The property
  "WIF binary identity" is gone: it tested the binary form of a private key,
  which `testSerial` already tests, and no WIF.
- **Tests of the normal form of a mnemonic sentence, of the last bit of its
  checksum, and of a passphrase that starts with combining characters.** A
  sentence in fullwidth letters with ideographic spaces, as a Japanese or
  Chinese input method types it, gives the seed of the first vector of
  BIP-39. For each length of sentence, a sentence whose checksum is wrong in
  its last bit only is refused. A passphrase of 30 combining characters with
  nothing before them gives its seed, and 31 are refused. Each of these rules
  could be taken out with every test passing.
- **Tests of the bytes that `scriptToAddressBS` reads, of the order of the
  leaves of a Taproot tree, and the vectors that the specs had left out.**
  `scriptToAddressBS` reads P2PKH, P2SH, P2WPKH and P2WSH by their bytes
  before it parses a script. Only a property that changes one random byte
  tested those checks: it changed byte 23 of P2PKH in about one case of 300,
  so the suite passed most of the time with that check taken out. Fixed
  tests now change each byte of the four templates in turn, and add or take
  off a byte, and expect no address. `tapTreeFromLeaves` puts the older of
  two nodes on the left, as Bitcoin Core does; its tests compared the
  commitments of the trees, which sort the two children of a branch, and now
  compare the trees. The specs now hold every vector of BIP 173 and BIP 350
  (five strings were missing) and of the Base58 file of Bitcoin Core (seven
  were missing). The 67 addresses of the token types file of Bitcoin Cash
  Node are in `data/cashaddr_token_types.json`, and each is read and written
  back; the vectors of the CashAddr specification are written back too,
  where they were only read.

### Changed

- **The Nix packages of Bitcoin Core and Bitcoin Cash Node live here**
  (`nix/bitcoind.nix`, `nix/bitcoin-cash-node.nix`; the flake's packages
  `bitcoind` and `bitcoin-cash-node`), for haskoin-store to reuse. The node
  tests run them as plain processes in the flake's check and development
  shell, where none of them is pending any more, and in Podman otherwise,
  with the programs of the flake from the binary cache of
  packages.haskoin.com instead of the images on ghcr.io (README, "Building
  and testing"). Each node has a random password in a private file, and
  every port outside the sandbox is one that the system hands out. The
  tests need podman-test 0.3.0.

- **The check of the OpenAPI file runs its Python from the flake.** The
  flake's package `openapi-validator` is `scripts/validate-openapi.py` with
  a Python that has `jsonschema`, `referencing` and `pyyaml` (all from the
  binary cache of nixpkgs), and the test "validates against the official
  schemas of OpenAPI 3.1" runs it with podman-test 0.3.1's `runTool`: as a
  plain process when `HASKOIN_TEST_OPENAPI_VALIDATOR` holds its path (the
  check and the development shell set it), in Podman otherwise. The test no
  longer needs a Python on the machine and no longer skips itself without
  one. The tests need podman-test 0.3.1.

- **No dependency on base16.** `decodeHex` and `decodeHexLazy` are the
  package's own decoder, as the encoders already were. base16 is not
  packaged by the Linux distributions, and it read the input twice. The
  behaviour is that of base16 2.0, pinned by examples checked against it
  before it went: either case or both mixed, the empty text is the empty
  string, `Nothing` for an odd number of digits or any other character,
  whatever its script; lazy text gives what the joined text gives, however
  it is cut in chunks. The loop reads the UTF-8 bytes of the text in place,
  looks each up in a table of 256 entries, writes each byte without a test
  and checks the or of all the values once at the end. In the benchmark
  against base16 in the same run, `decodeHex` took 0.14 to 0.18 of its time
  at `-O1` and 0.32 to 0.85 at `-O2`, and `decodeHexLazy` 0.42 to 0.58, from
  32 bytes to a megabyte (README, "Benchmarks"). The library needs text 2.0
  or later, which keeps text in UTF-8. The benchmark no longer compares the
  hex functions with base16, and records the last comparison instead.
  secp256k1-haskell 3.1.2, which haskoin-core now requires, dropped base16
  as well, so no `base16` entry is needed in a `stack.yaml`.

- **The test suite runs fewer and cheaper cases, for the same faults.** A
  property runs 10 cases instead of the 100 of QuickCheck, set once for the
  suite in `test/SpecHook.hs` (`--qc-max-success` still sets the count of
  a run). The edges that the volume met by chance are examples now, found
  by breaking the code under test: two of them even 100 cases met only now
  and then, a start of a page at the time 1230768000, which reads back as a
  height, and a look ahead of `Haskoin.Util.Direct` that fails after it
  read. A
  behaviour that the code runs alike on every network runs on one network,
  or on one of each chain, `btc` and `bch` (`test/Chains.hs`), where it ran
  on the eight or on a random one: the networks of a chain differ only in
  the values of their constants, and the constants spec checks that every
  network has the switches of the main network of its chain (SegWit, the
  Bech32 and CashAddr prefixes, the fork id, the one-minute blocks). Tests
  that repeated another (the Read and binary identity of public keys, the
  identity of extended keys through cereal) are gone. The tests against a
  node in Podman run a check on both Bitcoin Core and Bitcoin Cash Node
  only where what it checks differs between the nodes and the library has
  code for it (README, "Development"): what the clients of the node and the
  search for a local node do the same way on every node runs on Bitcoin
  Core alone, 13 of the 50 examples of those four specs are gone, and the
  container of Bitcoin Cash Node that finds itself starts 5 nodes instead of
  10. Nothing changes in the library.
- **The OpenAPI file of the store no longer carries the line breaks of the
  source.** Its descriptions (operations, parameters, answers, the
  introduction and the tags) were wrapped by hand to stay under 120 columns
  and joined with `T.unlines`, so a sentence broke in the middle in the
  file, in `/openapi.json` and in Swagger UI, and 77 of them ended with a
  newline; 216 of the 980 human texts of the file of Bitcoin with
  Blockchain.info had such a break. They are now written with `prose`
  of `Haskoin.Store.Api.Docs`, which joins the lines of a paragraph, or of
  an item of a list, with spaces, and keeps the blank lines, the items,
  the rows of a table, the headings and the fenced code as they are, and
  ends with no newline: the viewer wraps. The words are the same. A spec
  (`Haskoin.Store.Api.DescriptionsSpec`) holds that no description, summary
  or title of the file of either chain, with or without Blockchain.info,
  has a break that `prose` would remove.
- **SHA-256 is four to seven times as fast where the processor has the SHA
  instructions**, and up to a quarter faster elsewhere: `sha256`,
  `doubleSHA256`, `doubleSHA256Pair`, `checkSum32` and the SHA-256 of
  `addressHash` hash with the new kernel instead of crypton, and with them
  the ids of transactions and blocks, the Merkle root and the signature
  hashes. The results are the same bytes, and the types the same. Each
  hash is one foreign call, where crypton's interface took three, and
  allocates 207 bytes in place of 447. In nanoseconds, with the release
  build (`stack bench`, `-O1`) on an AMD Ryzen 9 3900X, before, then with
  the SHA instructions, then with plain C (the `Portable` implementation):

  | Function, input              | Before    | SHA instructions | Plain C   |
  | ---------------------------- | --------- | ---------------- | --------- |
  | `sha256`, 32 B               | 347       | 104              | 264       |
  | `sha256`, 64 B               | 516       | 130              | 441       |
  | `sha256`, 80 B               | 515       | 134              | 452       |
  | `sha256`, 250 B              | 1,092     | 233              | 1,015     |
  | `sha256`, 1 MB               | 3,057,000 | 460,000          | 2,925,000 |
  | `doubleSHA256`, 32 B         | 598       | 148              | 458       |
  | `doubleSHA256`, 64 B         | 825       | 185              | 641       |
  | `doubleSHA256`, 80 B         | 801       | 181              | 644       |
  | `doubleSHA256`, 250 B        | 1,472     | 281              | 1,210     |
  | `doubleSHA256`, 1 MB         | 3,058,000 | 458,000          | 2,910,000 |
  | `doubleSHA256Pair`           | 894       | 191              | 660       |
  | `addressHash`, 33 B          | 1,398     | 382              | 545       |
  | `headerHash`                 | 898       | 210              | 712       |
  | `txHash`, 2 inputs 2 outputs | 2,019     | 462              | 1,853     |

  On 1 MB the plain C is within the noise of crypton, which the same run
  timed at 2.86 ms; nothing stays on crypton, as no size is slower on the
  kernel. `buildMerkleRoot` of 2,000 transactions now hashes each level in
  one call of `doubleSHA256Pairs`: 0.39 ms with the SHA instructions, 0.44
  ms with the eight lanes of AVX2 (the `Avx2` implementation) and 1.33 ms with
  plain C, from 1.69 ms, and 736 kB allocated, from 924 kB. The bench group
  `sha256` keeps a copy of the hashes with crypton as its reference, and
  times each implementation the processor runs in its subgroup
  `implementations`. The tagged hash of BIP 340 (`taggedHash`, in place of
  `initTaggedHash`) and the checksum of a BIP 39 mnemonic hash with the
  kernel too. The other hashes stay on crypton: SHA-512, RIPEMD-160, SHA-1,
  the HMACs (HMAC-SHA256 included) and PBKDF2, which no hot path computes.

- Every export has Haddock (each opcode, the
  PSBT field setters, the serialization helpers, the generators), and the
  documentation check of `haskell-dev docs` finds no problem: the list of
  known problems, `known-doc-problems.txt`, is empty.

- **The library builds with `-Wall` and four more warning flags, with no
  warning.** The flags are `-Wall -Wcompat -Wincomplete-uni-patterns
  -Wincomplete-record-updates -Wredundant-constraints`, for the library, the
  tests and the benchmarks. Unused imports, shadowed names and incomplete
  patterns are gone.
- **Most functions that raised an error out of pure code give an error
  value.** A partial function (`head`, `!!`, `last`, `fromJust`, `error`)
  stopped a program far from the input that caused it, and nothing in its
  type said so. The library no longer calls them on input it does not
  control, and the types say where an answer may be missing:
  - `encodeCompact` for a number of more than 255 bytes;
  - every derivation of an extended key, and `makeXPrvKey` for a seed of a
    wrong length;
  - the JSON of an address with no text on the network, now
    `addrToJSON` and `addrToEncoding`;
  - `getBits` for bytes that do not hold the bits asked for, and
    `integerToBS`, which takes a `Natural` and so has no negative number to
    refuse;
  - the flags of a hash type, whose `Enum` instance raised errors in
    `toEnum`, `succ` and `pred`: `sigHashFlagValue`, `sigHashFlagOfValue`
    and `sigHashFlags` take its place.

  The readers of signatures, control blocks, PSBT keys, token prefixes and
  word lists, the Merkle root and the generators of
  `Haskoin.Util.Arbitrary` take their input apart without partial functions
  too, with the answers they gave. The `IsString` instances of hashes,
  paths, keys and commitments still raise an error on a bad literal, as the
  README says, and so does the writer of a push of data too long for any
  script.
- **No silent default where a check or a constant guarantees the answer.**
  Where the rewrites above replaced a partial function by a default value
  that a check earlier in the function never lets through (a zero byte past
  the end, an empty list, `Nothing`, the null address), a later change that
  dropped the check would have given a wrong answer without a sign. Each
  such place now reads the value from the check itself (the fee buckets and
  the CashAddr hash sizes are `NonEmpty`; the DER checks of PSBT read their
  bytes in `Maybe`; `mergeTxInput`, `setInputSequence` and
  `SIGHASH_ANYONECANPAY` take the input or transaction that the check of
  the index found), or raises an error that names the invariant: the hex
  constants of the genesis coinbases, a Bloom bit past the filter, a
  CashAddr group above 31, a negative number in `verifyCashSchnorr`, an
  opcode that writes no byte, and the generators of
  `Haskoin.Util.Arbitrary`, which no longer switch to another kind of
  address or an empty permutation (`permutationAt`). `indicesToBS` refuses
  a negative index. Defaults that the reference node has too stay, with the
  function of the node named beside them: the hash type 0 of an empty
  signature (`GetHashType`), and no data carrier bytes when no limit is
  set.

- **The field `replaceByFee` of `Network` is gone.** Nothing in the library
  read it, and neither reference node has such a parameter of the chain:
  Bitcoin Core replaces a transaction of its mempool by rules of the mempool,
  which are outside this library, and Bitcoin Cash Node does not replace.
- **The index of a derivation path step is a `PathIndex`, which cannot be
  out of range, and the path builders cannot fail.** `PathIndex`, in
  `Haskoin.Crypto.Keys.Extended`, holds 0 to 2^31 - 1, the index of a step
  without its hard bit; its constructor is not exported. The path builders
  `(:|)` and `(:/)` took a `KeyIndex` (`Word32`) and threw
  `DerivationException` for 2^31 or more, so an index that came from outside
  could stop a program far from where it came in, and a hardened index
  written with its hard bit (`0x8000002c` for `44'`) did not compile into an
  error. They are now plain constructors that take a `PathIndex`. A constant
  is written with `idx`, whose index is a type-level number given as a
  required type argument, and the compiler refuses one of 2^31 or more:

  ```haskell
  Deriv :| idx 84 :| idx 0 :| idx 0 :: HardPath
  -- idx 2147483648 does not compile:
  --   Cannot satisfy: 2147483648 <= 2147483647
  ```

  A number known at run time goes through `pathIndex :: Word32 -> Maybe
  PathIndex`, and `fromPathIndex` gives it back. `splitKeyIndex` splits a
  child number with its hard bit, such as the field `index` of an extended
  key, and `hardKeyIndex` joins it again. `PathIndex` has no `Num` instance
  on purpose: a bare literal of such a type goes through `fromInteger` at
  run time, where an index out of range must throw or wrap around, and a
  wrapped index silently names another key. It has no `Enum` instance
  either. `Show` writes `idx 44`, and `Read` reads it back.

  `KeyIndex` stays, for a whole child number with the hard bit: the field
  `index` of `XPrvKey` and `XPubKey`, their binary form, `pathToList` and
  `listToPath`. The texts, JSON and binary forms of the path types,
  `ParsedPath` and `Bip32PathIndex` are as before.

  The types that changed, `KeyIndex` before:

  ```haskell
  (:|) :: HardOrAny t => DerivPathI t -> PathIndex -> DerivPathI t
  (:/) :: AnyOrSoft t => DerivPathI t -> PathIndex -> DerivPathI t
  data Bip32PathIndex = Bip32HardIndex PathIndex | Bip32SoftIndex PathIndex
  prvSubKey, hardSubKey :: XPrvKey -> PathIndex -> Either String XPrvKey
  pubSubKey :: XPubKey -> PathIndex -> Either String XPubKey
  prvSubKeys, hardSubKeys :: XPrvKey -> PathIndex -> Either String [(XPrvKey, PathIndex)]
  pubSubKeys :: XPubKey -> PathIndex -> Either String [(XPubKey, PathIndex)]
  xPrvChild :: XPrvKey -> PathIndex
  xPubChild :: XPubKey -> PathIndex
  deriveAddr, deriveWitnessAddr :: XPubKey -> PathIndex -> Either String (Address, PubKey)
  deriveCompatWitnessAddr :: Network -> XPubKey -> PathIndex -> Either String (Address, PubKey)
  deriveAddrs, deriveWitnessAddrs :: XPubKey -> PathIndex -> Either String [(Address, PubKey, PathIndex)]
  deriveCompatWitnessAddrs ::
    Network -> XPubKey -> PathIndex -> Either String [(Address, PubKey, PathIndex)]
  deriveMSAddr :: [XPubKey] -> Int -> PathIndex -> Either String (Address, RedeemScript)
  deriveMSAddrs :: [XPubKey] -> Int -> PathIndex -> Either String [(Address, RedeemScript, PathIndex)]
  derivePathAddr :: XPubKey -> SoftPath -> PathIndex -> Either String (Address, PubKey)
  derivePathAddrs :: XPubKey -> SoftPath -> PathIndex -> Either String [(Address, PubKey, PathIndex)]
  derivePathMSAddr :: [XPubKey] -> SoftPath -> Int -> PathIndex -> Either String (Address, RedeemScript)
  derivePathMSAddrs ::
    [XPubKey] -> SoftPath -> Int -> PathIndex -> Either String [(Address, RedeemScript, PathIndex)]
  ```

  The derivations give `Left` for a parent at depth 255, which has no
  child, and for the child that BIP 32 calls invalid, which a list leaves
  out, as BIP 32 asks; an index out of range is no longer one of their
  errors, since it cannot be written.
  `DerivationException` is gone, since nothing throws it. The generator
  `arbitraryPathIndex` is new in `Haskoin.Util.Arbitrary.Keys`.

  Required type arguments came with GHC 9.10, so the lower bound of `base`
  is 4.20. A caller needs no language extension to write `idx 44`.

- **`Hash512`, `Hash256` and `Hash160` have no field `get`: `h.get` still gives
  the bytes, and a record update of them no longer compiles.** The constructors
  are hidden so that a hash always has the length of its type, but the field
  was exported, and a record update such as `hash {get = bytes}` replaced the
  bytes without any check. A `Hash256` of three bytes made that way is written
  as three bytes in a transaction. `get` is now served by an instance of
  `HasField`, so `h.get` and `(.get)` read the bytes as before. Only an update,
  or an import list that names `Hash256 (get)`, has to change: import `Hash256`
  alone. `CheckSum32` keeps its field, since every `Word32` is a checksum.

- **The nested SegWit address functions take the network, and give no address
  on a network without SegWit.** A nested SegWit address (P2SH-P2WPKH or
  P2SH-P2WSH) is an ordinary pay-to-script-hash address. The functions that
  make one took no network, so the address had a valid text on Bitcoin Cash
  too, and a wallet could show it to a payer there. Bitcoin Cash has no
  witness, and only a witness holds the signature that protects such coins.
  Since May 2019 a block of Bitcoin Cash may spend them with the witness
  program alone as the input script, without any signature, and nodes do not
  relay that spend. So any miner can take the coins, and the owner cannot
  spend them without a miner. Bitcoin Cash Node 29.2.0 on regtest refused
  such a spend in its mempool and accepted the block that held it. The
  functions now take the network as their first argument and refuse where
  `segWit` is false. On a network with SegWit they give the addresses they
  gave before.

  The types now:

  ```haskell
  p2shP2wpkhAddr :: Network -> Hash160 -> Maybe Address
  pubKeyCompatWitnessAddr :: Network -> PublicKey -> Maybe Address
  payToNestedScriptAddress :: Network -> ScriptOutput -> Either String Address
  xPubCompatWitnessAddr :: Network -> XPubKey -> Maybe Address
  deriveCompatWitnessAddr :: Network -> XPubKey -> PathIndex -> Either String (Address, PubKey)
  deriveCompatWitnessAddrs ::
    Network -> XPubKey -> PathIndex -> Either String [(Address, PubKey, PathIndex)]
  ```

  Before, none took the network. `p2shP2wpkhAddr` and `xPubCompatWitnessAddr`
  returned an `Address`, `deriveCompatWitnessAddr` a pair and
  `deriveCompatWitnessAddrs` a list, without `Maybe` or `Either`.
  `pubKeyCompatWitnessAddr` and `payToNestedScriptAddress` keep their result
  types.

  To migrate, pass the network, and handle `Nothing` or `Left` as "this
  network has no such address". `deriveCompatWitnessAddrs` gives `Left`
  and not an empty list there, so that a caller cannot take it for a wallet
  without addresses. The native SegWit functions (`pubKeyWitnessAddr`,
  `xPubWitnessAddr`, `payToWitnessScriptAddress` and the others) keep their
  types: their address has no text on a network without SegWit, so it cannot
  be shown to a payer there.
- **`bloomRelevantUpdate` takes the network.** The function that tests a
  transaction against a Bloom filter followed Bitcoin Core on every
  network. Bitcoin Cash Node does not match as Bitcoin Core does, in two
  places, each seen on a regtest chain of Bitcoin Cash Node 29.2.0:

  - An output may carry tokens in front of its locking script. The node
    matches the locking script alone. The library scanned the whole field
    as a script, so a payment to a key or to its hash that carried tokens
    did not match, and its outpoint was not followed.
  - With `BloomUpdateP2PubKeyOnly`, the node inserts the outpoint of a bare
    multisig of at most 16 keys, each a direct push. The library took the
    multisig of Bitcoin Core there: up to 20 keys, pushed in any way.

  ```haskell
  bloomRelevantUpdate :: Network -> BloomFilter -> Tx -> Maybe BloomFilter
  ```

  Before, it took no network. To migrate, pass the network. Nothing changes
  on a Bitcoin network.

- **`psbtFee` takes the network, and gives a fee only for a transaction
  that can exist.** It is the fee that a wallet shows a user who is asked to
  sign. It gave one in two cases where no transaction pays it.

  ```haskell
  psbtFee :: Network -> Psbt -> Either String Word64
  ```

  Before, it took the PSBT alone. To migrate, pass the network.

  - *Coins that hold more than there is.* The amounts of the coins were
    added without a limit and the result cut to 64 bits. Two coins of 2^63
    satoshi with outputs that pay nothing gave a fee of 0, and one coin of
    21,000,001 BTC gave a fee of that amount. A node refuses a transaction
    that spends more than 21,000,000 BTC, and `decodepsbt` of Bitcoin Core
    shows no fee for such a PSBT. `psbtFee` now gives `Left` when the coins
    together hold more than the `maxSatoshi` of the network, which is why
    it takes the network. So its result is never above `maxSatoshi`.
  - *A coin spent by two inputs.* The coin was counted for each input: one
    coin of 1000 satoshi, spent twice, with an output of 900, gave a fee of
    1100. A node refuses such a transaction. `psbtFee` now gives `Left`
    and names the two inputs. Here it is stricter than Bitcoin Core, whose
    `decodepsbt` and `analyzepsbt` count the coin twice.

  Nothing else changes: a PSBT in which every input carries its previous
  transaction, no coin is spent twice and the amounts are real has the fee
  it had. `decodePsbt`, `signPsbt` and `inputCoins` read the PSBTs that
  `psbtFee` now refuses as they did, as Bitcoin Core does.

  `psbtFee` still gives no fee for a Taproot coin that the PSBT gives as a
  witness output only, which is what the wallet of Bitcoin Core writes when
  every input spends a Taproot coin. Its documentation and the README now
  say so, and say what a caller does with such a PSBT. The documentation of
  `inputCoins` said that a Taproot signature commits to the amount of every
  coin. It now names the exception: with a sighash type that has
  `ANYONECANPAY`, the signature commits to the amount of its own coin only.

- **The JSON identity tests compare the two encoders of a type.**
  `testJson`, and with it every `JsonBox` and `MarshalJsonBox` given to
  `testIdentity`, makes one example more for each type: what `toEncoding`
  writes must be the JSON value of `toJSON`, as the documentation of aeson
  asks, and what `marshalEncoding` writes must be the value of
  `marshalValue`. The two identities that the helpers had do not show it. A
  parser passes over a member that it does not know, so a `toEncoding` with
  a member more than `toJSON` came back as the value, and every test
  passed. A program then gives two JSON forms of one value: one where it
  answers through `toEncoding`, as haskoin-store does, and another where it
  calls `toJSON`. Every type of the library keeps the rule today. A spec of
  another package that gives its own types to these helpers runs the new
  example too, and it fails for a type whose encoders differ.

- **`SerialBox` asks for the `Serialize` and `Binary` instances of its
  type, and `testIdentity` compares them with `Serial`.** A type of the
  library has its binary form under three classes: `Serial`, `Serialize`
  of cereal and `Binary` of binary. `testSerial` runs `serialize` and
  `deserialize` alone, so the suite never ran most instances of the two
  other classes: a `Binary` instance of a derivation path that read every
  input as the empty path passed every test. Programs call exactly those
  instances: haskoin-store stores its data through cereal.

  ```haskell
  data SerialBox
    = forall a.
      (Show a, Eq a, Typeable a, Serial a, Serialize a, Binary a) =>
      SerialBox (Gen a)
  ```

  Before, the box asked for `Serial` alone. For each box `testIdentity`
  now makes two examples more, with the new `testInstancesAgree`: cereal,
  then binary, writes the bytes of `serialize` and reads those bytes back
  as the value, with nothing left. The rule is on the bytes: an instance
  with another form of its own is an identity too.

  The box asks for the three classes, and not a second box beside it, so
  that the compiler gives the rule to every boxed type: a spec cannot pick
  a weaker box. To migrate a `SerialBox` of a type that has `Serial`
  alone, give the type the two instances (`put = serialize`,
  `get = deserialize`), or call `testSerial` on its generator, which keeps
  its type. The suite does the second for `PrivateKey`, which gets no new
  instance.

  Three types with a `Serial` instance had no box, and get one, so that the
  rule reaches every `Serialize` and `Binary` instance of the library:
  `Fingerprint`, `Sig` and `XOnlyPubKey`. `TxHash` gets one too. `Fingerprint`, `Sig` and
  `XOnlyPubKey` also get a `JsonBox`. No instance of the library differed.
- **The Merkle root of a block allocates 20 times less and takes 43% less
  time.** `hash2` wrote its two hashes through `runPutS`, which allocated
  about 10 kB for 64 bytes. It is now the new `doubleSHA256Pair` of
  `Haskoin.Crypto.Hash`, which copies the two hashes next to the SHA-256
  context and allocates only its result. `buildMerkleRoot` ports
  `ComputeMerkleRoot` of Bitcoin Core: it hashes one level after the other
  instead of building a node for every hash (since the SHA-256 kernel, in
  one call for each level: see above). With the
  release build, `doubleSHA256Pair` takes 0.86 µs and 504 bytes, from 1.37 µs and
  9.7 kB, and the root of 2,000 transactions 1.86 ms and 924 kB, from
  3.27 ms and 20 MB (bench group `merkle`). The digests of signatures
  (legacy, BIP 143 and Taproot, and the hashes their inputs share) and the
  outpoints and transaction hashes that a Bloom filter is tested with are
  written with `encodeDirect` instead of `runPutS` too. The results are the
  same bytes.
- **CI checks the length of the lines and the comments that a change adds,
  and the benchmarks check what they time.** The rules of the repository
  ask for lines under 120 characters and for no new problem in the comment
  check of `haskell-dev docs`, and CI checked neither. It now runs both,
  through the shared workflow of jprupp/tools, on what a change adds only:
  the long lines that are older than the rules stay. The workflow
  gets a token that can only read the repository. Each benchmark of a
  function that can fail, such as the decoders of the group `serial`,
  `decodeBase58Check` and `scriptToAddressBS`, first checks
  its result, and a wrong one stops the run: a decoder that failed at once
  was timed as fast.

### Fixed

- **`judgeInputs` refuses the spend of a coin of
  Bitcoin Cash whose script field starts with the token prefix byte 0xef
  and holds no valid token prefix**, as Bitcoin Cash Node does
  (`bad-txns-vin-tokenprefix` of `CheckTxTokens`, a rule of the chain since
  May 2023, applied in the mempool and in blocks). It called such an input
  `InputUndecided`, and `judge` of 3.0 passed a transaction that no node
  takes. `judgeInputs` answers `InputBadTokenPrefix` for that input. On
  Bitcoin the byte 0xef is no prefix and nothing changes. A test has Bitcoin Cash Node on regtest
  refuse such a spend with that reason: the coin is made before CashTokens
  activate (`-upgrade9activationheight`), since no such output can be made
  after.
- **`/blockchain/multiaddr` writes legacy addresses on every network of
  Bitcoin Cash when it is asked to, not only on mainnet.** The encoder of
  `BinfoMultiAddr` switched to the legacy form of Base58 when `cashAddr`
  was false only on mainnet `bch`, by comparing the network with it; the
  test networks and regtest of Bitcoin Cash wrote CashAddr anyway. The
  chain of the network (its `chain` field) decides now. **This changes
  the answers on the test networks and regtest of Bitcoin Cash**, which now
  write legacy addresses with their own prefixes where they wrote CashAddr;
  mainnet writes the same bytes as before. The parser already read either
  form. The generators of the specs only made answers in CashAddr on
  Bitcoin Cash, which is why no test saw it; they now make both, on every
  network.
- **The JSON parser of `TokenBalance` reads its amounts exactly as they
  are written.** It read them with `readMaybe`, which took `"-1"` as
  18446744073709551615, and spaces around, a wrong amount with no error.
  It now reads decimal digits and nothing else: no sign, no spaces, no
  `+`, no zero in front but in `0`. `confirmed` and `unconfirmed`, what
  an address holds, are at most 9223372036854775807 (`maxTokenAmount`),
  the supply that CashTokens allows a category; `received` counts tokens
  again each time they come back, so it can pass what 64 bits hold: its
  Haddock now says that haskoin-store keeps it exact up to 2^64 - 1 and
  stops it there, a lower bound of the true sum from then on, never a
  number that wrapped around. The
  schema of `tokenBalanceJson` says 19 digits for the amounts held. No
  other parser of `Haskoin.Store.Data` read a number with `readMaybe`.
- **`mnemonicToSeed` gives the same seed for a passphrase in every build: it
  refuses a passphrase with a code point that Unicode does not assign.**
  The passphrase is normalised with the Unicode data of the build, from the
  package `unicode-data`, which the bounds of this package let be any version
  from Unicode 14 on. A code point that a version leaves unassigned can get a
  decomposition or a combining class in a later one: Unicode 17 made U+A7F1
  a modifier letter whose NFKD form is S, and added 34 combining marks. A passphrase
  with such a code point gave one seed with the older data and another with
  the newer, so a program built again could show none of the funds of its
  wallet. An assigned character keeps its NFKD form in every later version,
  so a seed that `mnemonicToSeed` gives now stays the same. The refusal is
  stricter than BIP-39, which promises a seed for every passphrase, as the
  limit of 30 combining characters is: a refusal is seen when the
  passphrase is chosen, a changed seed is not. Noncharacters such as U+FDD0
  are refused too. Private use characters are assigned, and are taken. The
  README now states both limits of a passphrase.
- **`decodePsbt` names the PSBT of Bitcoin Cash Node when it refuses one,
  and the documentation says that the two formats differ.** Bitcoin Cash
  Node writes the coin of an input under the key 0x00 as an output, where
  BIP 174 has the previous transaction. `decodePsbt` refused such a PSBT
  with `the value of the key 0x00 is not a transaction: it does not decode`,
  which does not tell the cause. It now says
  `is an output, the form of Bitcoin Cash Node, and not the previous
  transaction of BIP 174`. Nothing else changes: the library reads and
  writes BIP 174 on every network, and signs for Bitcoin Cash as before.
  The README, the module header and the Haddock of `decodePsbt` did not
  say that the PSBT of the library and the one of the node do not pass
  between them once they hold a coin. They now say it, with the reasons
  and with what a caller does. Three tests: a PSBT that Bitcoin Cash Node
  29.2.0 made; a value under the key 0x00 that is no transaction and no
  output, which no test had; and a previous transaction whose bytes also
  read as an output, as those of one short transaction in 256 do, which
  is read as before.
- **One invalid vector of `data/psbt_bip174.json` is the one of BIP 174
  again.** The BIP changed its case "PSBT with invalid output witnessScript
  typed key" in November 2026: the key has 2 bytes where it had 33. The
  file had the earlier form. `decodePsbt` refuses both, for the same reason.
- **The README says that `decodePsbt` refuses a PSBT of version 2 whose
  inputs require lock times that no transaction can have,** which the
  Haddock of `decodePsbt` already said. The module header of
  `Haskoin.Transaction.Psbt` names `psbtFee` among the functions whose
  Haddock tells where the module does not do as Bitcoin Core.
- **`bsToInteger`, `integerToBS` and `putInteger` take close to linear
  time.** Each took one byte at a time and moved the whole number at every
  step, so its time grew with the square of the length: on the release
  build `bsToInteger` took 0.5 s for 128 kB, and `integerToBS` and
  `putInteger` 5 s for 512 kB. They now cut the number in halves, as
  `getInteger` and the Base58 encoder already did with code of their own:
  3 ms and 5 ms for those sizes, and under 0.2 s for 8 MB. The short
  numbers of the library are quicker too. A number of 32 bytes is read in a
  fifth of the time and written in two thirds of it. No answer changes:
  `integerToBS` still raises an error for a negative number, and
  `putInteger` writes the bytes it wrote. The library has one reader of
  bytes into a number now, `bsToInteger`, in place of three. Three tests
  have a time limit that the old code missed five times over.
- **`convertBits` refuses two widths whose sum wraps around.** It added its
  two widths and compared the sum with 64. For a width near the largest
  `Int` the sum is a negative number, which passed the check:
  `convertBits True 8 9223372036854775800 [1, 2, 3]` gave `Just [0]`, and
  `convertBits True 5 9223372036854775804 [1]` threw `arithmetic overflow`
  out of pure code. Both give `Nothing` now, as the Haddock said. The
  library calls the function with the widths 5 and 8 only, so no address
  changes.
- **`updateIndex` answers for a list with no end.** It counted the whole list
  before anything else, so `take 3 (updateIndex 1 [1 ..] f)` never ended and
  kept the list in memory. It now reads the list as far as the index and no
  further. A list with an end gets the answer it got.
- **The Haddock of `integerToBS` says that it raises an error for a negative
  number.** The behaviour is as before.
- **The multisig derivation functions give an error value where they
  threw.** `deriveMSAddr`, `deriveMSAddrs`, `derivePathMSAddr` and
  `derivePathMSAddrs` return `Either String`, and gave `Left` for a number
  of signatures that the keys cannot meet and for a redeem script that is
  too long. For a key without the child that was asked for, they threw
  `DerivationException` out of pure code instead: a key at depth 255, which
  has no child, an index of 2^31 or more, and a path that leads below depth
  255. A key at depth 255 is a valid extended key, which `xPubImport` reads
  as Bitcoin Core does. So a program that makes multisig addresses from the
  keys of other parties, and handles the `Left`, could still be stopped by
  the key of one party. They now give `Left "Maximum derivation depth
  exceeded"`, as every derivation does, and an index of 2^31 or more cannot
  be written (see "Changed"). Keys that derive give the addresses they gave.
- **A transaction is equal to itself however its witness list is written.**
  The witness of a `Tx` is a list beside the inputs, so one transaction has
  several lists: none or a list of empty stacks, with or without the empty
  stacks of its last inputs, with or without stacks beyond its inputs. They
  are written as the same bytes and have the same txid and witness txid.
  The derived `Eq`, `Ord` and `Hashable` compared the lists, so `==` said
  `False` for two of them, and their hashes differed. A transaction with a
  list of empty stacks was not equal to itself after a write and a read, a
  `Set` or a `HashMap` counted it twice, and `mergeTxs` refused two copies
  of one transaction with "Transactions do not match". The three instances
  now compare the version, the inputs, the outputs, the lock time and the
  witness stack of each input, as `CTransaction::Equals` of Bitcoin Core
  does. The order of two transactions that were written from different
  bytes does not change. The hash of a transaction is another number than
  before. `Show` and the field `witness` give the list as it was built.
- **`decodeTx` says which format it read when bytes with a zero after the
  version are not a transaction.** A transaction with no inputs and one
  output gave `Left "too few bytes"`, which does not say what happened. The
  error now starts with "Read in the extended format of BIP 144, since the
  byte after the version is zero (decodeLegacyTx reads a transaction with no
  inputs): ". The Haddock of `decodeTx` and the README say which
  transaction it does not read back, and which function reads it. The error
  for bytes after a transaction, and for bytes without that zero, does not
  change.
- **`decodeTx` is ten times faster.** It was written without its argument,
  and GHC does not compile a reader for the buffer of `Haskoin.Util.Direct`
  in a function of that form: the same function written both ways differs
  by nine times. On the release build, 40 transactions of 2000 inputs and
  2000 outputs with a witness took 0.071 s, and now take 0.007 s. The
  answers do not change.
- **The JSON form of a transaction writes one witness stack per input, or
  none.** It wrote the list as it was built. A list with a stack beyond the
  inputs, or without the empty stack of a last input, gave JSON that
  `FromJSON` refuses ("The witness data must have one stack per input, or
  none"). The JSON of a transaction that was read from bytes does not
  change.
- **The generators draw the values that hid these faults.**
  `arbitraryTx`, `arbitraryLegacyTx` and `arbitraryWitnessTx` write the
  witness list another way one time in ten (`arbitraryWitnessSpelling`),
  and an input after the first has no witness one time in four.
  The identity tests passed before only because no generator made such a
  value. A test of another package that reads the field `witness` of a
  generated transaction now sees these lists.
- **`bloomCreate` is total.** A rate above 1 or a count below 0 gave a filter
  that threw `replicate takes a nonnegative integer argument` when it was
  used, and both together could give a filter with 4,294,967,295 hash
  functions, which no peer takes and `bloomInsert` cannot finish. The
  reference nodes give no value to follow there. A count of 0 or less, or a
  rate of 1 or more, now gives the filter of no bytes, which matches
  everything, as a count of 0 and a rate of 1 already did: a caller with a
  wrong argument hears of every transaction and misses none. A rate of 0 or
  less, or one that is not a number, gives the largest filter, as before.
  `bloomCreate 0 0` gives the filter of no bytes, where it gave 36,000 bytes
  and no hash function, which matched everything too.
- **The comments of the Bloom filter say "a filter of no bytes" for the
  filter that matches everything.** The word "empty" stood for that filter
  in `bloomContains`, and for a filter with no bit set in `isBloomEmpty`,
  which matches nothing. The Haddocks of `isBloomEmpty` and `isBloomFull`
  now say what such a filter matches, and that both are true for a filter
  of no bytes.
- **The legacy Base58 form of a P2SH32 address of Bitcoin Cash is read and
  written.** Bitcoin Cash Node writes the address of a pay-to-script-hash
  output with a 256-bit hash in the legacy format when it runs with
  `-usecashaddr=0`, and reads it: the version byte of a script address, then
  the 32 bytes of the hash, 50 or 51 characters. `textToAddr`, `base58ToAddr`
  and the JSON parser of `Address` refused that text, and `addrToBase58` gave
  `Nothing` for a `Script32Address`, so a program that shows legacy addresses
  had no text for such an output. They now read and write it on the networks
  with CashAddr, and give the texts of the node. Nothing changes on the
  Bitcoin networks, which have no such address. A Base58 address may now
  have up to 51 characters before it is refused without decoding, where the
  bound was 35.
- **The documentation no longer says that a pay-to-script-hash redeem script
  above 520 bytes can never be spent on any network.** That is true on
  Bitcoin. On Bitcoin Cash a push holds up to 10,000 bytes since the upgrade
  of May 2025, and Bitcoin Cash Node 29.2.0 relays and mines the spend of a
  redeem script of up to 9,997 bytes. The library keeps the limit of 520
  bytes on every network (`maxRedeemScriptSize`): it gives no address for a
  longer redeem script, does not sign its coins and does not verify a spend
  of them, so a pay-to-script-hash multisig of 16 to 20 keys cannot be used
  through it on Bitcoin Cash. No code changed. The Haddocks of
  `maxRedeemScriptSize`, `toP2SH`, `payToScriptAddress`, `inputAddress`,
  `deriveMSAddr`, `makeSignature`, `signPsbt` and `verifyStdInput`, and the
  README, now say that the limit is stricter than that network, and why it
  stays: one limit for every chain cannot give an address that only one
  chain can spend, and a refusal loses no coins.
### Removed

- **The JSON-RPC client's Unix-socket transport.** The RPC of a node is reached on
  a TCP port only (neither node serves it on a socket): `RpcConfig` with a
  `UnixEndpoint` gives `RpcCannotConnect`. ZeroMQ keeps its Unix sockets.

- **The checks of a transaction without a node** (`judge`, `judgeRelayed`
  and their rules, `Haskoin.Transaction.Judge`), with their tests. Nothing
  called them: not this library, nor haskoin-store, which leaves them to
  its node since it no longer validates, nor hx, nor any branch of the
  wallet and the indexer that build on the library (December 2026). Their
  rules counted blocks: a coinbase could be spent a hundred blocks after
  its own, and a lock time by height was a height, where Bitcoin Cash
  counts 60,000 ticks and lock times in ticks from May 2027. `maxTxSize`
  stays, since the client of Haskoin Store and the indexer read it.
- Code that nothing used, found by a survey of the dead code: `greedyAddSink`
  (`chooseCoinsSink` replaced it), `hash2` (an alias of `doubleSHA256Pair`),
  `cycleIndex` (the lists of children end at the last index), `getVarIntListMax`,
  `dropFieldLabel` and `dropSumLabels`, `BlockPos`, `relevantTxs`, `noActive`,
  `answerProblems`, the request type `GetEvents` and `capturePath`, the codecs
  `txIdJson`, `binfoBalancesJson`, `binfoTxsJson`, `binfoRateJson`,
  `binfoTickerJson` and `binfoBlockInfosJson`, and the generators
  `arbitrarySimpleOutput`, `arbitraryMSOutputC`, `arbitraryP2SHMSOutput`,
  `arbitraryP2SHMSOutputC`, `arbitrarySimpleInput`, `arbitraryPKHashInputFull`,
  `arbitraryMulSigSHInputC`, `arbitraryMulSigSHInputFull`,
  `arbitraryAddrOnlyTx`, `arbitraryAddrOnlyTxIn`, `arbitraryBSS1` and
  `arbitraryBSSn`.
- `DerivationException`, `tryDerivePath` and `tryDerivePubPath`: no
  derivation throws, and `derivePath` and `derivePubPath` return
  `Either String`.
- The constructors `HardStep` and `SoftStep` of a derivation path: `(:|)`
  and `(:/)` are the constructors.
- The field `replaceByFee` of `Network`.
- The `MarshalJSON Network Address` instance, which raised an error for an
  address without text on the network: `addrToJSON`, `addrToEncoding` and
  `addrFromJSON`.
- The `Enum` instance of `SigHashFlag`: `sigHashFlagValue`,
  `sigHashFlagOfValue` and `sigHashFlags`.
- The constructor of `Word5`, from the exports, and its `Ix` instance, so
  that a five-bit word is always below 32.
- **The documentation says that a WIF or an extended key with white space
  around it is refused.** Bitcoin Core skips white space before and after a
  WIF, an address or an extended key in Base58. The library refuses it, as
  the Haddock of `textToAddr` already said for an address. The Haddocks of
  `fromWif`, `xPrvImport`, `xPubImport` and `decodeBase58` now say so too,
  and the README says it for all three kinds of text. No code changed: a refusal cannot give a wrong key, and the
  caller trims the text. Tests of a WIF and of an extended key with white
  space around them hold the behaviour.
- **Sentences of the README and the Haddocks that were false.** No code
  changed.
  - The Haddock of `scriptToAddressBS` said that a Taproot output takes about
    a fifth of the time it took in 1.6.0. It takes about a tenth, and a data
    carrier about an eighth.
  - The documentation said that a Taproot leaf of version `0x50` can never be
    spent. A node takes its spend in a block when the control block starts
    with `0x51` or comes before an annex, and does not relay it. BIP 341 does
    not allow the version, and `checkTapTree` and `encodeTaprootWitness`
    still refuse it.
  - The message of the testnet4 genesis block lost its two slashes on its
    page, five links of the Haddocks led nowhere, and 16 module headers
    named their module by an old name. `Haskoin.Network.Data` has a header.
- **Peer-to-peer networking, compact blocks, compact filters and the
  protocol machines**, and **the header chain, proof of work, difficulty and
  checkpoints**: see "Breaking changes" for the list. A node does this work;
  the code stays on the branch `validation`.
- **Merkle blocks and partial Merkle trees**: ask a node for a proof
  (`gettxoutproof`, `verifytxoutproof`).

## [3.0.1] - 2026-11-30

### Fixed

- **The tests with a time limit on a large transaction no longer fail on a
  slow or busy computer.** Sixteen tests check that `signTx`, `verifyStdTx`,
  `judgeInputs`, `signPsbt`, `finalizePsbt` and `mergeTxs` hash a transaction
  once and not once for each input, by a limit on their time. With 5000
  inputs and a limit of three seconds, the slowest of them took over a
  second built with optimisation, and one went over the limit on the
  builder of Stackage, which is twice as slow. The transaction now has 1000
  inputs and 200,000 outputs, and the limit is eight seconds: the code takes
  0.4 seconds at most, and code that hashes for each input takes 35 or
  more. The old sizes left little room on that side too: built with
  optimisation, code that hashes for each input took 3.3 to 3.8 seconds
  for 5000 inputs, just over the limit. Only the tests changed.

## [3.0.0] - 2026-11-25

This release breaks backwards compatibility in three places:

- The `Network` record has a new field, `asertAnchorBlock`, so code that
  builds a `Network` field by field, or uses its constructor positionally,
  must change. Code that only reads networks, or updates a copy of one,
  compiles as before.
- On Bitcoin Cash, outputs that hold CashTokens now have an address. An index
  of addresses built with an earlier version must be rebuilt, or have these
  outputs added, before it runs with 3.0.0: see "Upgrading an index of
  addresses" below.
- The Bitcoin Cash testnet3 is renamed `bchTest3`, with the name `bchtest3`
  for `netByName`, from `bchTest` and `bchtest`: see "Changed" below.

Bitcoin testnet3 is deprecated and still works.

### Added

- **Protocol machines of the reference nodes.** The new module
  `Haskoin.Network.Protocol`, a separate import, models how the reference node
  of each network treats one peer, as a pure state machine translated from the
  upstream source: Bitcoin Core 32.1 (`Haskoin.Network.Protocol.BitcoinCore`)
  for `btc`, `btcTest`, `btcTest4` and `btcRegTest`, and Bitcoin Cash Node
  29.2.0 (`Haskoin.Network.Protocol.BitcoinCashNode`) for `bch`, `bchTest3`,
  `bchTest4` and `bchRegTest`. `machine` picks the machine of a network with
  the node's default options, `start` opens a connection from a `Setup` and
  `step` feeds it a message, a framing error, a tick or a notification. Each
  `Effect` (send, ignore, misbehaviour score, discourage, ban, disconnect)
  carries a `Cite` of the upstream file and line that decides it. Connection
  types, the permissions of whitelisted peers, node options such as
  `-blocksonly`, and the timers of both nodes are modelled; validation and the
  state of the chain and the mempool come from an `Env`. The vocabulary is in
  `Haskoin.Network.Protocol.Types`.
- **A report of the protocol of both nodes,** `doc/protocol/README.md`, with
  one file per node: every rule with a link to its upstream line and the
  Haskell function that implements it, the differences by network, by
  permission and by connection type, and where the two nodes differ. The
  script `scripts/protocol-cites.sh` prints every citation of a machine next
  to the upstream line it names, to check them and to bring the machines to a
  new release.
- **The opcodes of Bitcoin Cash.** `ScriptOp` has constructors for the
  introspection opcodes of May 2022, `OP_INPUTINDEX` (0xc0) to
  `OP_OUTPUTBYTECODE` (0xcd), the token opcodes of May 2023,
  `OP_UTXOTOKENCATEGORY` (0xce) to `OP_OUTPUTTOKENAMOUNT` (0xd3), and
  `OP_RESERVED3` and `OP_RESERVED4` (0xd4, 0xd5). These bytes used to parse as
  `OP_INVALIDOPCODE`. Code that matches every constructor of `ScriptOp` must
  handle them.
- **Bitcoin Cash names of renamed opcodes,** as pattern synonyms: `OP_BEGIN`,
  `OP_UNTIL`, `OP_SPLIT`, `OP_NUM2BIN`, `OP_BIN2NUM`, `OP_DEFINE`, `OP_INVOKE`,
  `OP_LSHIFTNUM`, `OP_RSHIFTNUM`, `OP_LSHIFTBIN` and `OP_RSHIFTBIN` are the
  same values as `OP_VERIF`, `OP_VERNOTIF`, `OP_SUBSTR`, `OP_LEFT`,
  `OP_RIGHT`, `OP_RESERVED1`, `OP_RESERVED2`, `OP_2MUL`, `OP_2DIV`,
  `OP_LSHIFT` and `OP_RSHIFT`, as `OP_CHECKSIGADD` already was for
  `OP_CHECKDATASIG`.
- `opName` gives the name of an opcode on a network, as `GetOpName` of
  Bitcoin Core 32.1 or of Bitcoin Cash Node 29.2.0 gives it. A network and its
  testnets share their names.
- **CashTokens (CHIP-2022-02).** The new module `Haskoin.Script.CashToken`,
  exported by `Haskoin.Script` and `Haskoin`, reads and writes the token
  prefix that Bitcoin Cash puts at the front of the script field of an
  output that holds tokens. `splitTokenData` splits a script field into a
  `TokenData` (category, fungible amount, and an `NFToken` with its
  `TokenCapability` and commitment) and the locking script after it.
  `encodeTokenPrefix` writes a prefix. `TokenData` has `Serial`, `Binary`,
  `Serialize`, `Read`, `Show` and JSON instances; the JSON is that of the
  CashTokens test vectors and of the RPC of Bitcoin Cash Node, with the
  amount as a string. The parser reads the amount strictly: a string of
  decimal digits without a leading zero, or a whole number whose exponent is
  checked before the number is built. The official test vectors of the token
  prefix, 62 valid and 55 invalid, are in `data/` and pass.
- `tokenAwareAddress` gives the token-aware CashAddr of a P2PKH, P2SH or
  P2SH32 address (type 2 or 3), and `plainAddress` turns a token-aware
  address back into its plain form.
- `arbitraryTokenData` and `arbitraryNFToken` in `Haskoin.Util.Arbitrary`.
- **A generator of signed transactions with one input written another way,**
  to test a verifier: the new module `Haskoin.Util.Arbitrary.Spelling`,
  exported by `Haskoin.Util.Arbitrary`. The other generators make what
  `signTx` writes, so a verifier that is wrong about any other form passed
  every test made from them. `arbitraryRespelled` makes a signed transaction
  of one to four inputs with one input in the `Spelling` asked for, and gives
  it with the outputs that it spends (`Respelled`). Every signature in it is
  good. The spellings are a longer push in an input script (`LongPush`), a
  longer push of a nested witness program (`LongProgramPush`), a high S
  (`HighS`), a key in the hybrid form (`HybridKey`), an uncompressed key in a
  SegWit input (`UncompressedKey`), a redeem script or a witness script in
  other bytes than the coin commits to (`UncommittedScript`), and a coin
  locked to another spelling of the script that was signed
  (`UnsignedScript`). The documentation of each says what the nodes of
  Bitcoin and of Bitcoin Cash do with it. The properties of the test suite
  state the answers of `verifyStdTx` and `judgeInputs` for each spelling on
  each chain.
- `arbitrarySigningDataOf` is `arbitrarySigningData` for coins that the
  caller chooses. `arbitraryLegacySigInput` and `arbitraryWitnessSigInput`
  are the two halves of `arbitrarySigInput` without Taproot.
- `roundIterations` in `Haskoin.Crypto.Keys.Slip39`: the PBKDF2 iterations of
  one round of the SLIP-39 cipher at an iteration exponent, 2500 × 2^e. The
  cipher computed this count in place. It has a name so that a test states
  it at each of the 16 exponents: one encryption at the exponent 15 takes
  minutes, and no test had an exponent above 3. The cipher itself is now
  tested at the exponents 4 and 5, and a share is read and written with
  every field of its header at its highest value.
- **The tests compare the SLIP-39 shares that `generateSharesFrom` draws with
  expected ones.** They checked that drawn shares rebuild the secret, and
  shares do that also when a random value is replaced by zeros, where one
  share shows most of the secret. A source that gives the random values of a
  case of `data/slip39_split.json` must now give the mnemonics of that case,
  and two draws from the system must differ. The documentation of
  `generateSharesFrom` says in which order it asks its source for bytes: the
  order of the reference implementation.
- **The identity helpers of `Haskoin.Util.Arbitrary` have tests of their
  own.** `testIdentity` and the five tests that it makes, for `Read` and
  `Show`, JSON, `MarshalJSON`, `Serial` and `Marshal`, are what about 200
  tests of this library and the tests of the programs built on it rest on.
  Nothing checked that they can fail: with the comparison taken out of any
  of the five, every test passed. The new spec runs them on a type whose
  five forms are right, which must pass, and on types with one fault each,
  which must fail in the example of that fault and in no other. It also
  states the names of the groups and of the examples, which `--match`
  patterns rely on.
- **The `Network` record holds the aserti3-2d anchor block where it is known**,
  in the new field `asertAnchorBlock`: block 661647 on Bitcoin Cash mainnet
  and block 16844 on testnet4, the constants of Bitcoin Cash Node.
  `asertAnchor` then finds the anchor with one walk down the skip pointers,
  about 80 reads at height 100,000, instead of a binary search of about 1,500
  reads, so `connectBlock` and `nextWorkRequired` are fast on those networks too, not
  only `connectBlocks`. The constant is checked against the chain: a chain that
  does not hold that block at that height still gets the search, but the
  block itself is trusted to be the anchor: a custom network must give the
  first block whose median time past reaches the activation time. Code that
  builds a `Network` record field by field must now set this field.
- **`taprootTxHashes` and `taprootSigHashWith` give the Taproot digests of
  one transaction from the hashes that they share.** The digest of BIP 341
  commits to four hashes over all the inputs of the transaction and to one
  over all its outputs, which are the same for every input: the BIP says
  that they "may be cached across signatures of the same transaction".
  `taprootTxHashes` computes them once, from the transaction and the output
  that each input spends, into a value of the new type `TaprootTxHashes`.
  `taprootSigHashWith` then gives the digest of one input, for a hash type,
  an annex and a leaf, in a time that does not depend on the size of the
  transaction. `taprootSigHash` is unchanged and gives the same digests: it
  is the function for a single digest, since it hashes the whole
  transaction at each call. Code that calls it for every input of a
  transaction should change to the two new functions.
- **`txSigHashes` and `txSigHashForkIdWith` give the BIP 143 digests of one
  transaction from the hashes that they share.** The digest of BIP 143 is
  the one of a SegWit version 0 input on Bitcoin and of every input on
  Bitcoin Cash. It holds three hashes over all the inputs and all the
  outputs of the transaction (`hashPrevouts`, `hashSequence` and
  `hashOutputs`), which are the same for every input. `txSigHashes`
  computes them once, into a value of the new type `TxSigHashes`, and a
  function takes that value in place of the transaction:
  `txSigHashForkIdWith`, `txSigHashCashTokenWith` and `txSigHashWith` in
  `Haskoin.Script.SigHash`, `makeSignatureWith` in
  `Haskoin.Transaction.Builder`, and `makeSigHashWith` in
  `Haskoin.Transaction.Builder.Sign`. Each gives what the function without
  `With` gives, and fails as it does. `sigHashesTx` gives the transaction
  back. The functions without `With` are unchanged: each is the function
  for a single digest, since it hashes the whole transaction at each call.
  The legacy digest of Bitcoin shares nothing between the inputs, so
  `txSigHashWith` saves time on a network with a fork id only.
  `inputSpends` in `Haskoin.Transaction.Builder.Sign` gives the input script
  and the witness stack of each input of a transaction, which is what
  signing an input changes.

- **What can be said of a transaction without a full node.** The new module
  `Haskoin.Transaction.Judge`, a separate import, has the checks that a
  program can make of a transaction with no interpreter of scripts, given
  the outputs that it spends.
  - `judge` is for a transaction that somebody wants to publish: its coins
    are there and unspent, it pays no more than it holds, its lock time has
    passed, it is no larger than nodes relay and has no dust, its input
    scripts only push data, its version is one that nodes take, its tokens
    follow the rules of Bitcoin Cash, and no signature of a coin locked to
    one key is forged. It moved here from haskoin-store, where it has
    judged what clients post since 1.13, with `Coin`, `Refusal`, `Rules`,
    `maxTxSize`, `maxStandardSize`, `isDust` and `tokenRules`. `rulesAt`
    gives the rules at a height and a median time.
  - `judgeRelayed` is new, for a transaction that a peer sent as one that
    its node took. It refuses only what no node takes whatever its policy:
    no inputs or outputs, an output spent twice, a coinbase, more paid than
    held, tokens of Bitcoin Cash that break their rules, and a forged
    signature of a coin locked to one key. It leaves out every rule of
    relay, since the policy of a node is its own, and the lock time, which
    a node holds to the block that it is at.
  - Both say whether every signature was verified, or name the first input
    that could not be judged, which is no refusal: what to do with such a
    transaction depends on who vouches for it.
  The names of the module are not exported by `Haskoin`, where `Coin` is
  already a class.

### Deprecated

- **Bitcoin testnet3, `btcTest`.** Using it gives a deprecation warning; use
  `btcTest4`. Bitcoin Core has deprecated testnet3 and says it will remove it
  in an upcoming release. It stays in `allNets` and `netByName` still finds
  it, and a later major version will remove it. `bchTest3` is not deprecated:
  Bitcoin Cash Node still supports testnet3 without a notice.

### Changed

- **`signPsbt` and `finalizePsbt` take one input at a time, as BIP 174 and
  Bitcoin Core do.** They used to refuse a whole PSBT, with a reason, for
  many faults of one input. The parties of a transaction fill a PSBT in
  turn, so an input that one party cannot sign or finalize is the normal
  case. BIP 174 says "If a Signer cannot sign a transaction, it must not add
  a Partial Signature" and "For each input, the Input Finalizer determines
  if the input has enough data to pass validation". Each rule below was
  compared with Bitcoin Core 32.1 on regtest. The order followed is: the
  BIPs, then Bitcoin Core, then the safer choice. A caller that relied on a
  refusal now finds the input without a signature, or not final: compare
  the inputs before and after, or call `psbtTransaction`, which tells
  whether every input is final.
  - **What still refuses a PSBT.** In `signPsbt`, a sighash type: one that
    no node accepts or that the signer does not accept
    (`acceptedSigHashes`), on any input that has its coin and is not final,
    as BIP 174 asks. New, as in Bitcoin Core: a signature already on an
    input that is of another type than the one the input is signed with
    ("a signature of the input does not use the sighash type 1"). In both
    functions, a previous transaction that is not the one its input spends,
    which `decodePsbt` does not read either. `finalizePsbt` refuses nothing
    else.
  - **What `signPsbt` now leaves unsigned instead of refusing.** A redeem
    script or a witness script that does not hash to the coin, or that the
    coin has no use for (BIP 174 has the signer check both; Bitcoin Core
    signs a coin that carries a script it does not use). A legacy coin
    known from its witness output only. A SegWit version 0 coin known from
    its witness output only, when the signer wants the previous transaction
    (`requirePreviousTx`, still the default). A legacy input asked to sign
    `SIGHASH_SINGLE` with no output at its index, and a Taproot input in
    that case. An uncompressed key on a SegWit version 0 coin gets no
    signature, and the other keys of that coin are still signed with.
  - **What `finalizePsbt` now leaves not final instead of refusing.** A
    signature that it would use and that does not verify, is no signature,
    has a high S or is of an uncompressed key on a SegWit version 0 coin. A
    signature of another sighash type than the input names, or than
    `SIGHASH_ALL` (`SIGHASH_DEFAULT` on a Taproot coin) when it names none.
    A Taproot leaf whose control block does not commit it to the coin.
  - **The coin of an input is the output of its previous transaction when
    the input has one.** A witness output beside it is not read, as Bitcoin
    Core does not read it. `signPsbt`, `finalizePsbt`, `inputCoins` and
    `psbtFee` used to refuse a witness output that was not that output.
  - **`signPsbt` keeps the signatures that an input has.** It used to sign
    again and replace them. A key that has a partial signature is not
    signed with again. A Taproot input that has a key path signature gets
    no other signature, and a leaf keeps the signature under its key.
  - **A Taproot input gets a key path signature or leaf signatures, not
    both.** When the signer holds the internal key and the key of a leaf,
    it signs the key path alone, as Bitcoin Core does.
  - **`signPsbt` signs the key path of a Taproot coin whose output key is
    the key of the signer,** when the input names no internal key that
    gives the coin. Such a coin pays to a key with no tweak, as the
    descriptor `rawtr()` of Bitcoin Core makes one.
  - **`signPsbt` signs a Taproot leaf as Bitcoin Core does:** by the leaf
    version in the value of its entry, whatever its control block holds,
    and with the key of any record of that key, whichever leaves the record
    lists. It used to want a control block that commits the leaf to the
    coin, and a record that lists the leaf. A signature of a leaf that is
    not in the tree of the coin spends nothing, and `finalizePsbt` makes a
    witness only of a leaf that its control block commits.
  - **`finalizePsbt` builds the final script that Bitcoin Core would build,
    and verifies the signatures that it uses.** A multisig takes the
    signatures of its first keys that have one. A Taproot coin takes its key
    path signature, or else the signed leaf with the shortest control
    block, where it took the first signed leaf. A signature that the final
    script does not use is no longer verified, so it cannot stop an input
    that is ready. When the script that Bitcoin Core would build does not
    pass, the input is left: no other choice of signatures is tried.
  - **`finalizePsbt` no longer looks at a redeem script or a witness script
    that the coin has no use for,** as Bitcoin Core does not: BIP 174 gives
    that check to the signer.
  - **`finalizePsbt` clears the fields of the signers from an input that is
    final already,** as it does from the inputs that it finalizes.
  - **Edge cases closed.** `signPsbt` signed a P2WSH coin whose witness
    script is a witness program, and `finalizePsbt` then refused that
    signature: no signature spends such a coin, and both now leave it.
    `signPsbt` signed a SegWit version 0 coin of more than 21 million
    bitcoin, which Bitcoin Core does not. On a network without SegWit, a
    script of the form of a Taproot output was handled as a Taproot coin.
    `signPsbt` did not check the sighash type of an input whose coin script
    does not parse.
  - **Where the library does not do as Bitcoin Core, and why.** BIP 174
    decides: `signPsbt` leaves an input with a script that its coin has no
    use for; `signPsbt` refuses a sighash type that it does not accept on a
    coin that anyone can spend, which Bitcoin Core counts as signed;
    `finalizePsbt` leaves an input that asks for the sighash type 0 and has
    a partial signature; `psbtTransaction` extracts a final input that has
    no coin; `combinePsbt` keeps every entry of a final input. BIP 174 lets
    the signer choose: it wants the previous transaction of a SegWit
    version 0 coin by default. Bitcoin Core has a problem: `signPsbt` adds
    no key path signature with an internal key that does not give the coin,
    and none with `SIGHASH_SINGLE` on a legacy input without an output at
    its index. The library has a limit: it signs no leaf of more than one
    key, no script that is not a standard template, no P2SH coin whose
    redeem script is over 520 bytes, and it knows no descriptor, so it
    finds an internal key or a redeem script in the PSBT only.

- **`decodePsbt` follows the BIPs field by field, and Bitcoin Core where
  they are silent.** The decoder and `decodepsbt` of Bitcoin Core 32.1 were
  compared on the 168 PSBTs of the BIPs and of the tests of Bitcoin Core,
  and on 89 hand-made cases. They now give another verdict for one PSBT of
  the 168, where they did for 19.
  - **Read now, as Bitcoin Core reads them.** A redeem script or a witness
    script, of an input or of an output, and a leaf script of the script
    tree of an output, that are no list of opcodes: BIP 174 and BIP 371
    give them as bytes. A Taproot signature of 65 bytes whatever its last
    byte: BIP 371 gives its length only. The function that gives the field
    refuses such bytes (`inputRedeemScript`, `outputTapTree`, `tapKeySig`),
    and `signPsbt` and `finalizePsbt` leave the input as it is.
  - **Refused now, as Bitcoin Core refuses them.** A MuSig2 field of BIP
    373 that is out of shape: an aggregate key or a participant key that
    is no compressed public key on the curve, a public nonce that has not
    66 bytes, a partial signature that has not 32. The ten invalid PSBTs
    of BIP 373 were read. A hash preimage under a key that is not a hash
    of the size of its algorithm. A global extended key of depth 0 that
    has a child number or a parent fingerprint, which BIP 32 gives to no
    master key.
  - **Refused now, by BIP 174 alone.** A hash preimage that does not hash
    to its key: the preimage "must equal the key when run through" the
    algorithm of its field. Bitcoin Core reads it.
  - **`finalizePsbt` clears the hash preimages and the MuSig2 fields** of
    an input that it finalizes, as Bitcoin Core drops them.
  - **Where the decoder still does not do as Bitcoin Core.** A BIP is
    stricter, and Bitcoin Core reads what is refused here: the preimage
    above, a control block of more than 128 nodes (BIP 341), and an
    extended key whose path is not as deep as the key (BIP 174). And one
    case stays open: a PSBT of version 2 whose inputs require lock times
    that no transaction can have. Bitcoin Core reads it and gives no
    transaction. A `Psbt` always has its transaction, so it is refused.
  - The library keeps the MuSig2 fields and the preimages, and does not
    sign with them. The vectors of BIP 373 are in `data/psbt_bip373.json`.
  - The documentation said that a map is written "as Bitcoin Core writes
    it". It is written with its keys in the order of their bytes. BIP 174
    fixes no order, and Bitcoin Core writes another one, so the bytes of
    the two can differ for the same PSBT. Each reads the bytes of the
    other.

- **`signTx`, `signNestedWitnessTx`, `signInput` and `signNestedInput`
  refuse `SIGHASH_SINGLE` on any input that has no output at its index.**
  They refused it on a legacy input only, where the digest is the constant
  1, and signed a SegWit input and an input of Bitcoin Cash. That
  signature commits to no output, as one of `SIGHASH_NONE` does. No BIP has
  a rule for a signer here. The transaction signer of Bitcoin Core makes no
  such signature for any kind of input (`SignTransaction`: "Only sign
  SIGHASH_SINGLE if there's a corresponding output"; run on regtest with
  `signrawtransactionwithwallet`), nor does the one of Bitcoin Cash Node.
  The error is `signInput: SIGHASH_SINGLE without an output at the input
  index`, also for a legacy input, where it named `makeSignature`.
  `makeSignature` is unchanged: it refuses the legacy case and signs the
  others, which the PSBT signer of Bitcoin Core signs too, so `signPsbt`
  is unchanged.

- **`verifyStdInput`, `verifyStdTx` and `judgeInputs` no longer verify an
  input that a block may hold and that nodes do not relay.** They follow
  the rules by which Bitcoin Core relays an input, where they followed the
  rules of a block for three forms. A caller that hands a transaction to
  its peers when every input is verified sent these, and the peers dropped
  them. The answers were `True`, `True` and `InputVerified`. They are now
  `False`, `False` and `InputUndecided` for:
  - on Bitcoin, an input script with a push longer than its data needs: a
    signature, a key or a redeem script after `OP_PUSHDATA1`, `2` or `4`
    where a shorter push holds it. Bitcoin Core 32.1: "Data push larger
    than necessary";
  - a SegWit version 0 input with a signature checked against an
    uncompressed key: a witness key hash, native or nested, and a key or
    a key hash in a witness script. Bitcoin Core 32.1: "Using
    non-compressed keys in segwit". In a multisig witness script, the
    signatures must verify against the compressed keys after the last
    uncompressed one: `OP_CHECKMULTISIG` tries the keys from the last one,
    and Bitcoin Core relays the spend when it reaches no uncompressed key;
  - a Taproot input with an annex, by the key path or by a script path.
    Bitcoin Core 32.1: "bad-witness-nonstandard".

  A high S, a key in the hybrid form and an undefined hash type were
  refused already. An input of one key in one of these forms is still
  `InputForged` when its signature does not verify. `signInput` still signs
  a SegWit coin with an uncompressed key that it is given, and
  `verifyStdInput` now answers `False` for that input. `True` is still no
  promise that nodes relay the transaction: the rules on the whole
  transaction, such as its size, its fee and its outputs, are not looked
  at. The tests hold 16 spends that Bitcoin Core 32.1 judged on regtest
  with the relay policy of mainnet.
- **`taprootOutputKey` and `taprootScriptOutput` give no output for a
  script tree that `checkTapTree` refuses.** Their results are now
  `Either String PubKey` and `Either String ScriptOutput`. They gave an
  output for any tree, and left the check to the caller. A tree with a leaf
  deeper than 128, or with a leaf version that a control block cannot
  carry, then got an address like any other, and coins that could only be
  spent by that leaf were lost. Bitcoin Core builds no output for a tree
  deeper than 128 (`TaprootBuilder`).
  - `Left` carries the reason of `checkTapTree`, such as `checkTapTree: a
    node is deeper than 128`.
  - `taprootOutputKey` no longer calls `error` when the tweak gives no key,
    about one case in 2^128: that is `Left` too.
  - To recognise a coin that someone else paid to such a tree, or to spend
    it by its key path, pass the root in place of the tree: `MASTCommitment
    (mastCommitment tree)`. A commitment is not looked into.
  - A caller without a script tree changes one line. For a BIP 86 address:
    `outputAddress net =<< eitherToMaybe (taprootScriptOutput
    (TaprootOutput key Nothing))`.

- **Bitcoin Cash testnet3 is `bchTest3`.** The value `bchTest` is now
  `bchTest3`, and its `name`, the one `netByName` reads, is `bchtest3` instead
  of `bchtest`, in the way of `bchTest4` and `bchtest4`. With a number on both
  testnets, neither looks like the default test network of Bitcoin Cash. Code
  that names the network, and data that stores its name, must change. The
  CashAddr prefix is still `bchtest`, so addresses do not change.

- **The constants of the networks match the reference nodes,** Bitcoin Core
  32.1 and Bitcoin Cash Node 29.2.0:
  - `btc` and `btcTest` have no checkpoints, as Bitcoin Core has none. The
    minimum chain work still protects a header sync.
  - The checkpoints of `bch`, `bchTest3` and `bchTest4` are those of Bitcoin
    Cash Node: 39, 19 and 19 of them. Two checkpoints were not in Bitcoin
    Cash Node: block 504031 of `bch` and block 1188697 of `bchTest3`, the
    blocks before the DAA. It checkpoints 504032 and 1188698, the first
    blocks of the DAA.
  - `bchRegTest` has `edaHeight` and `daaHeight` of `Just 1`, from the
    heights of 0 in Bitcoin Cash Node. Regtest does not retarget, so no
    difficulty changes.
  - The regtest seeds are those of the nodes: none on `bchRegTest`, and the
    placeholder `dummySeed.invalid` on `btcRegTest`, in place of `localhost`.

- **Outputs that hold tokens have an address on Bitcoin Cash.**
  `scriptToAddressBS` and `scriptToAddress` take the token prefix off before
  they match the templates, on the Bitcoin Cash networks only. Before, such an
  output had no address: transaction e3abdbdc…f5a809 of block 978089 had none
  for four of its five outputs. The address is the plain form, CashAddr type 0
  or 1, as for an output without tokens and as Bitcoin Cash Node shows it, so
  that the coins of one script stay under one address. A script field with a
  prefix that is not valid still has no address. On Bitcoin nothing changed.

  **Upgrading an index of addresses.** An index built with an earlier version
  left these outputs out of the balances of their addresses. With 3.0.0 the
  same stored scripts have addresses, so when such an output is spent, its
  value is taken from a balance it was never added to. Rebuild the index, or
  add the outputs that hold tokens to it, before running it with 3.0.0.
  haskoin-store does the second in its migration to database version 24.

  Nothing in the address says that an output holds tokens. A server that
  lists the unspent outputs of an address must give their tokens too, from
  `splitTokenData`, or a wallet may spend them as plain coins and burn the
  tokens.
- `splitTokenPrefix` is written on top of `splitTokenData`. It accepts and
  refuses the same prefixes as before.
- The benchmark `headers` checks before it times that its 2,000 headers
  connect, so a change that made them fail cannot look fast. It also times
  `connectBlock` of one header with and without a known anchor.
- CI runs through the workflow that the Haskell packages of jprupp share in
  [jprupp/tools](https://github.com/jprupp/tools), with the check of
  `stack.yaml` for local paths (`check-stack-paths`) and the cache of the
  Nix build kept per release of nixpkgs.
- `scripts/format` and `scripts/release` are gone: `haskell-format` and
  `haskell-release`, from jprupp/tools, replace them. `haskell-release`
  builds and tests before it tags and uploads.
- `scripts/dev`, the fast loop of work on the code, is gone too:
  `haskell-dev`, from jprupp/tools, replaces it, with the same three
  commands, `build`, `test` and `docs`. What it needs to know about this
  package, the slow spec modules, is in the new `haskell-dev.toml`.
- The PSBT scripts under `scripts/` are tests of the suite now, written in
  Haskell, and `scripts/` is gone. They run against Bitcoin Core 32.1 on
  regtest, in a rootless Podman container that
  [podman-test](https://github.com/jprupp/podman-test) starts for each group
  of tests, and they need no Bitcoin Core, `bitcoin-cli` or `jq` on the
  machine. `psbt_sign_test.sh` became the group "Bitcoin Core 32.1 accepts
  the transactions of its PSBTs that the library signs", which also checks
  that the library finalizes each PSBT into the transaction Bitcoin Core
  gives. `create_complex_psbt_data.sh` became the group "The PSBT of nine
  coins of every kind, which twelve wallets of Bitcoin Core 32.1 sign as the
  tests run", with the checks of the files of `data/`; set
  `HASKOIN_COMPLEX_PSBT` to a path to keep its PSBTs in a file of the same
  form. Without Podman these tests are pending, and say why. The test suite
  depends on podman-test, which must be on Hackage before this release.
- **`testSerial` fails for a codec that writes bytes that it does not
  read.** The identity test of a `SerialBox` read the value back and did not
  look at what was left of the bytes, so a `Serial` instance that writes a
  byte more than it reads passed. Such bytes are refused by `decodeSerial`,
  and they shift every value that follows in a stream. The test of a
  `MarshalBox` already failed for them. No type of this library was at
  fault. A program that uses `testIdentity` or `testSerial` on its own
  types may see a test fail that passed: the codec of that type then writes
  more than it reads.
- The test suite needs hspec 2.10 or later, for the functions that run the
  identity helpers apart from the suite. The library still builds with
  hspec 2.7.1.

- **`generateSharesWith` and `splitSecret` of `Haskoin.Crypto.Keys.Slip39`
  refuse a random value that is given twice.** `generateSharesWith` takes
  the random values of a SLIP-39 split from its caller, one `SplitRandom`
  for each split of the scheme. The random shares of a split are handed
  out as they are, to its first members. So one `SplitRandom` given to
  several splits, a mistake that compiles and gives shares that combine,
  gave the first member of every group the same share, which was also the
  share of the first group: one person then held what a threshold of
  members of that group are needed for. The same holds for a random share
  given twice to one split, and for a source of `generateSharesFrom` that
  is stuck on the same bytes. Each of them is now refused: "Two of the
  random values are equal: each one must be drawn on its own". Values that
  are drawn at random have at least 96 bits and are never equal, so no
  honest caller is refused. The check cannot tell a value that is not
  random, such as zeros, from one that is. The documentation of
  `SplitRandom` and of `generateSharesWith` now says what the values must
  be: uniform, secret, drawn independently, and used for one split only.
  It said only "with the random values given".

### Fixed

- **A Taproot input of another party no longer makes `signPsbt` or
  `finalizePsbt` refuse the whole PSBT.** The parties of a transaction fill
  a PSBT in turn, and each signs its own inputs. `signPsbt` already left
  alone an input for which the signer holds no key, except a Taproot one:
  it applied every check of a Taproot input before it knew whether the
  signer held a key of it. A wallet could then not sign its own input:
  - **While another input had no coin yet.** A Taproot signature commits to
    the coin of every input, and the signer refused the PSBT as soon as one
    Taproot input had its coin, with "a Taproot signature needs the output
    every input spends". It now signs the inputs that it can, and leaves
    every Taproot input as it is until every input has its coin, as Bitcoin
    Core does. That holds for a Taproot coin of the signer too: a caller
    that relied on the refusal now finds that input without a signature.
  - **Beside a Taproot input with an entry that the library cannot use:** an
    internal key, a derivation record or a control block whose 32 bytes are
    no point of the curve, or a leaf script that is not a list of opcodes.
    `decodePsbt` reads these, as Bitcoin Core 32.1 does, and Bitcoin Core
    signs the other inputs. The signer now passes over such an entry: it
    gives no key, and the other entries of the input are still signed.
  - **Beside a Taproot input whose internal key does not give its coin.**
    The signer refused the PSBT with "the internal key and the Merkle root
    do not give the output key of the coin". It now adds no key path
    signature to such an input, and signs the others. Bitcoin Core does not
    refuse such a PSBT either. When it holds the internal key it adds a
    signature that verifies for no coin, which the signer does not copy:
    BIP 174 has a signer make only valid signatures.

  No BIP says what a signer does with a Taproot input that it cannot sign,
  so `signPsbt` now does as Bitcoin Core does: only the sighash type refuses
  the PSBT.

  `finalizePsbt` had the same fault. It now passes over a leaf script that
  it cannot read, and a script path signature under 32 bytes that are no
  point. It leaves as it is a Taproot coin whose output key is no point,
  which it refused with "the coin is not a Taproot output". It also leaves
  as it is a signed Taproot input while another input has no coin, as
  Bitcoin Core does: the signature cannot be verified yet, so the input is
  not ready. It used to refuse the PSBT with "a Taproot signature needs the
  output every input spends", and a caller that relied on that refusal now
  finds the input not final. A sighash type that the signer does not accept
  still refuses the whole PSBT, on any input that has its coin, as BIP 174
  asks of a signer and as Bitcoin Core does.
- **`finalizePsbt` wants one leaf version in a leaf script entry of a
  Taproot input.** The entry names the leaf version twice: in its value,
  and in its control block, which is the one a spend takes. When the two
  differed, the signer signed the leaf of the value, and the finalizer
  wrote a witness that spends the leaf of the control block: a leaf that
  nodes do not relay, or one that is not in the tree. BIP 371 defines the
  entry with one leaf version, and Bitcoin Core writes the same version in
  both places. The finalizer now leaves not final an input whose signed
  leaf names two, as Bitcoin Core does. The signer signs the leaf of the
  value, as Bitcoin Core does.
- **Two rules of the Taproot signer of `signPsbt` have a test now.** No
  code changed for them: a key that a `Signer` gives is used only when it is
  the key that was asked for, on the key path and on a leaf, and a leaf
  that is a single key check is signed only when its leaf version is 0xc0.
- **`signPsbt` and `finalizePsbt` no longer take time that grows with the
  square of the size of a Taproot input.** One input of a PSBT can hold any
  number of leaf scripts, derivation records and script path signatures.
  For each leaf script, the signer went through every record of the input,
  and the finalizer through every signature. An input with 1024 leaf
  scripts and 8192 records, a PSBT of 730 kB, took `signPsbt` 50 seconds,
  and an input with 4000 leaf scripts and 4000 signatures, a PSBT of one
  megabyte, took `finalizePsbt` 4 seconds: four times as long, or more, for
  twice the size. Whoever writes a PSBT can make such an input at no cost.
  It needs no valid signature, and the signer need not hold a key of it. A
  program that signs or finalizes a PSBT from another party could be made
  to stall. Both functions now find the record of a key and the signature
  of a leaf by a lookup, and take 0.10 and 0.05 seconds for these two
  inputs. The signer also went through the leaves that a record lists once
  for each place of a leaf script in the tree, which was a second product
  of two numbers: 1.5 seconds for one leaf at 4000 places and a record of
  32,000 leaves, and now 0.3 seconds. The signatures and the final
  witnesses are the same as before.
- **`verifyStdTx`, `judgeInputs`, `signTx`, `signPsbt` and `finalizePsbt` no
  longer hash the whole transaction again for each Taproot input.** The
  digest of a Taproot signature commits to hashes over all the inputs and
  all the outputs of the transaction. These functions computed them again
  for every input, so a transaction with twice as many Taproot inputs took
  four times as long. They now compute them once for a transaction, as
  Bitcoin Core does, with the new `taprootTxHashes`. The seconds for a
  transaction of 2000 Taproot inputs, and of 5000:

  | Function       | 2000, before | 2000, now | 5000, before | 5000, now |
  |----------------|--------------|-----------|--------------|-----------|
  | `verifyStdTx`  | 1.22         | 0.09      | 7.8          | 0.54      |
  | `judgeInputs`  | 1.23         | 0.10      | 8.0          | 0.46      |
  | `signTx`       | 1.34         | 0.19      | 7.9          | 0.74      |
  | `signPsbt`     | 1.35         | 0.17      | 7.5          | 0.45      |
  | `finalizePsbt` | 1.22         | 0.06      | 7.7          | 0.15      |

  `judgeInputs` needs no valid signature to do that work, so a server that
  judges transactions from the network paid it for whoever asked: 0.93
  seconds for a transaction of 1739 inputs, the most that 400,000 weight
  units hold, and now 0.08 seconds. In a PSBT the cost was also inside one
  input: a signer that held the keys of 1024 leaves of one input computed
  1024 digests, 0.71 seconds in a transaction of 2000 inputs and now 0.12
  seconds. The digests, the signatures and the answers are the same as
  before. The documentation of the verifier said that its time did not grow
  with the square of the number of inputs, which was not true of Taproot
  inputs.
- **The digest of a Taproot input signed with `SIGHASH_ANYONECANPAY` has a
  test of its sequence number now.** No code changed for it. That digest
  commits to the sequence number of its own input, and every such input of
  the BIP 341 vector has the sequence number 0xffffffff, so a digest that
  always held that number passed the tests. The new test states the two
  digests of a transaction that Bitcoin Core 32.1 relayed and mined on
  regtest, whose inputs have the sequence numbers 0xfffffffe and
  0xfffffffd.
- **`verifyStdTx`, `judgeInputs`, `signTx`, `signPsbt` and `finalizePsbt` no
  longer hash the whole transaction again for each SegWit version 0 input,
  nor for each input on Bitcoin Cash.** The digest of BIP 143, which those
  inputs use, holds three hashes over all the inputs and all the outputs of
  the transaction. These functions computed them again for every input, so
  a transaction with twice as many inputs took four times as long. They now
  compute them once for a transaction, as Bitcoin Core and Bitcoin Cash
  Node do, with the new `txSigHashes`. The seconds for a transaction of
  2000 inputs, and of 5000:

  | Function and coins          | 2000, before | 2000, now | 5000, before | 5000, now |
  |-----------------------------|--------------|-----------|--------------|-----------|
  | `verifyStdTx`, P2WPKH       | 0.56         | 0.06      | 3.3          | 0.14      |
  | `judgeInputs`, P2WPKH       | 0.57         | 0.06      | 3.5          | 0.14      |
  | `signTx`, P2WPKH            | 0.61         | 0.07      | 3.7          | 0.18      |
  | `signPsbt`, P2WPKH          | 0.62         | 0.11      | 3.4          | 0.29      |
  | `finalizePsbt`, P2WPKH      | 0.56         | 0.06      | 3.4          | 0.15      |
  | `verifyStdTx`, Bitcoin Cash | 0.56         | 0.06      | 3.3          | 0.14      |
  | `judgeInputs`, Bitcoin Cash | 0.59         | 0.06      | 3.4          | 0.14      |
  | `signTx`, Bitcoin Cash      | 0.60         | 0.08      | 3.8          | 0.20      |

  `judgeInputs` needs no valid signature to do that work, so a server that
  judges transactions from the network paid it for whoever asked. The
  digests, the signatures and the answers are the same as before. A legacy
  input of Bitcoin is not faster: its digest hashes a copy of the whole
  transaction by its design, in Bitcoin Core too.
- **`verifyStdTx`, `judgeInputs` and `signTx` no longer walk the lists of a
  transaction up to each input.** The verifier and `judgeInputs` read the
  input script, the witness and the coin of an input by its index in
  constant time. `signTx` signs each input on its own input script and
  witness stack, and puts the transaction together once. This is for an
  input of any kind: on a transaction of 5000 Taproot inputs, `verifyStdTx`
  goes from 0.54 to 0.14 seconds, `judgeInputs` from 0.46 to 0.16 and
  `signTx` from 0.74 to 0.34. The signed transactions, the answers and the
  error messages are the same as before.
- **`mergeTxs` no longer hashes the whole transaction again for each input
  on Bitcoin Cash, and no longer walks the lists of the transactions up to
  each input.** It merged each input with `txSigHash`, which on a network
  with a fork id computed the three hashes of BIP 143 again at each call,
  and it read and wrote each input by its place in the lists. It now takes
  the hashes once (`txSigHashes`), merges each input on its own input
  scripts, and puts the transaction together once. The seconds for a
  transaction of 2000 inputs, and of 5000, that two cosigners each signed
  in a copy, for coins of the P2SH multisig 2 of 3:

  | Network and hash type            | 2000, before | 2000, now | 5000, before | 5000, now |
  |----------------------------------|--------------|-----------|--------------|-----------|
  | Bitcoin Cash, `SIGHASH_ALL`      | 0.95         | 0.19      | 5.5          | 0.49      |
  | Bitcoin, `SIGHASH_ALL`           | 2.3          | 2.1       | 14.8         | 13.1      |
  | Bitcoin, with `ANYONECANPAY`     | 0.43         | 0.22      | 2.4          | 0.58      |

  On Bitcoin Cash the time now grows with the size of the transaction. On
  Bitcoin the digest of a legacy input hashes a copy of the whole
  transaction by its design, in Bitcoin Core too. That is most of the time
  of a merge there, so `mergeTxs` gains little on Bitcoin, unless the
  signatures are `ANYONECANPAY`. A transaction that nodes relay holds about
  340 such inputs: for 250 of them the merge goes from 0.035 to 0.023
  seconds on Bitcoin Cash, and stays at 0.06 on Bitcoin. The merged
  transactions and the error messages are the same as before, and
  `mergeTxInput` keeps its type and its results. The coins are best given
  in the order of the inputs: each input still looks for its coin from the
  start of the list.
- **The text, the order and the append of a derivation path take time by
  the length of the path, and no longer by the square of it.** A path holds
  its last step outermost, and three functions walked the earlier steps
  again at each step: `pathToStr` copied their text, `compare` tested them
  for equality and then compared them, and `++/` built the rest of its
  second path again. A path with twice as many steps took four times as
  long. Every text form of a path goes through `pathToStr`: the `Show` and
  JSON instances of `DerivPath`, `HardPath`, `SoftPath` and `ParsedPath`,
  and the `Show` of the `Derivation` and `TapDerivation` records of a PSBT.
  A path can be of any length: `parsePath`, the JSON and binary decoders
  and the derivation records of a PSBT read one of any number of steps, as
  Bitcoin Core does. So a program that shows a path that it was given, for
  example in an error message about a PSBT, could be held by a small file:
  a record of 16000 steps is a PSBT of 64 KB. Each of the three functions
  now walks a path once. The seconds on the release build, by the number
  of steps, for paths whose indices have one digit:

  | Function         | 4000, before | 16000, before | 32000, before | 32000, now  | 1000000, now |
  |------------------|--------------|---------------|---------------|-------------|--------------|
  | `pathToStr`      | 0.14         | 2.8           | 12.5          | 0.004       | 0.13         |
  | `compare`, twice | 0.045        | 0.45          | 1.7           | under 0.001 | 0.008        |
  | `++/`            | 0.035        | 0.70          | 2.9           | 0.004       | 0.18         |

  The texts, the order and the appended paths are the same as before. A
  shorter path sorts first, then the first step that differs decides, a
  soft step before a hardened one: the order of the index lists of
  `pathToList`. That order had tests that a wrong `compare` could pass:
  the fixed cases used `<`, which calls `compare` with its arguments
  exchanged, and two random paths share no step. It is now stated with
  `compare` in both directions on fixed pairs, and on random pairs that
  differ in one step. `++/` has a test with a hardened step in its second
  path.
- **`judgeInputs` verifies a multisig of Bitcoin Cash with Schnorr signatures
  whose field of bits is the byte 0x81.** That is two signatures of eight
  keys, by the first key and the last. The field of bits takes the place of
  the empty item of a multisig, and every block wants the shortest push of
  it, which for the byte 0x81 is the opcode `OP_1NEGATE`. `judgeInputs` read
  `OP_1` to `OP_16` there and not `OP_1NEGATE`, so it answered
  `InputUndecided` for a spend that Bitcoin Cash Node 29.2.0 takes. It now
  answers `InputVerified`. The second reading of an input script now reads
  every push opcode (`pushOpData`), `OP_0` too. So the spend of a key hash
  coin with `OP_0` or `OP_1NEGATE` where the key goes is `InputForged`, as
  it was already for `OP_1` to `OP_16` and for any other item that is not
  the key: no key hashes to the hash that the coin names but its own. It was
  `InputUndecided`.
- **The README said that `verifyStdTx` checks signatures "by the rules that
  nodes relay by".** It does not: it answers `True` for some inputs that a
  block may hold and nodes do not relay, a SegWit input signed with an
  uncompressed key, a Taproot input with an annex and, on Bitcoin, an input
  script with a longer push. It answers `False` for others, such as a high
  S. The README now says so under "Security notes", and so do the comments
  of `verifyStdTx` and `verifyStdInput`, which also name the key in the
  hybrid form among the inputs that are refused. The functions did not
  change with that correction. They changed later in this version: see
  "no longer verify an input that a block may hold" above.
- **On Bitcoin Cash, an ECDSA signature whose DER form is 64 bytes is no
  longer read as an ECDSA signature.** On Bitcoin Cash a signature of 64
  bytes before its hash type byte is a Schnorr signature, whatever its
  bytes. Bitcoin Cash Node 29.2.0 verifies it as one in `OP_CHECKSIG`, where
  it fails, and takes no signature of that length in a multisig without a
  field of bits. It refuses the transaction both times
  ("mandatory-script-verify-flag-failed") and drops the peer that sent it. A
  valid ECDSA signature of that length exists: its r and s take 29 bytes
  each, and a computer makes one in a minute, with a key of its own.
  `verifyStdInput` and `verifyStdTx` said `True` for an input signed with
  one, and `judgeInputs` said `InputVerified`.

  On a network with a fork id, `decodeTxSig` now refuses a signature of 64
  bytes: "Non-canonical signature: a signature of 64 bytes is a Schnorr
  signature on this network". So do the binary and JSON forms of
  `TxSignature`, and `decodeInput` does not read an input that has one.
  `verifyStdInput` and `verifyStdTx` answer `False`. `judgeInputs` reads the
  signature as a Schnorr signature, which does not verify: `InputForged` for
  a coin of one key and the hash type "all", `InputUndecided` for a multisig.
  Blocks of Bitcoin Cash before May 2019 could hold such a signature, and
  `decodeInput` no longer reads its input. Nothing changes on Bitcoin, where
  it is an ordinary signature: Bitcoin Core 32.1 put one in a block on
  regtest, and the library verifies it.

  The new `isCashSchnorrLength` is the test of that length, to check with
  `isCanonicalHalfOrder` on a signature read by `decodeStrictSig`. The
  signer uses it too. `makeSignature`, and so `signInput`, `signTx` and
  `signPsbt`, said that they refuse what a node would refuse, and could
  hand out such a signature on Bitcoin Cash, once in 2^49 by the
  specification. They now fail with "makeSignature: the signature is 64
  bytes long, which this network reads as a Schnorr signature: change the
  transaction and sign again". The nonce is that of RFC 6979, so the same
  transaction gives the same signature again. `encodeTxSig` still writes
  such a value when a caller builds one.
- **On Bitcoin Cash, the verifiers no longer verify an input in an encoding
  that no block of Bitcoin Cash holds.** Bitcoin Cash applies to every block
  three rules of encoding that Bitcoin applies only to the transactions it
  relays: the S of an ECDSA signature is low (`LOW_S`), a key is compressed
  or uncompressed (`STRICTENC`), and an input script pushes each item by the
  shortest push that holds it (`MINIMALDATA`). They are among the
  `MANDATORY_SCRIPT_VERIFY_FLAGS` of Bitcoin Cash Node 29.2.0, which refuses
  a transaction that breaks one ("mandatory-script-verify-flag-failed") and
  drops the peer that sent it. The library applied them as Bitcoin does:
  - `judgeInputs` said `InputVerified` for a valid ECDSA signature whose S
    was replaced by the order of the curve less S. Anyone can change a
    signature seen on the network that way, without a key.
  - `judgeInputs` said `InputVerified` for the spend of a coin locked to the
    hash of a key in the hybrid form, 65 bytes that start with 0x06 or 0x07.
    Whoever makes the coin chooses the key, so anyone could make one.
  - `verifyStdInput` and `verifyStdTx` said `True`, and `judgeInputs` said
    `InputVerified`, for an input script that pushes a signature, a key or a
    redeem script by `OP_PUSHDATA1`, `2` or `4` where a shorter push holds
    it. `judgeInputs` said so too when the signature is a Schnorr signature,
    when the coin holds tokens, and when the field of bits of a multisig
    with Schnorr signatures is pushed as data in place of its opcode. Anyone
    can change the pushes of an input seen on the network, without a key.

  A caller that sends a transaction to its peers when every input is
  `InputVerified` sent these, and each node of Bitcoin Cash then closed its
  connection. On a network with a fork id the answers are now `False` and
  `InputUndecided`, also when the signature does not verify. An input in
  the encoding that every wallet makes is verified as before. Nothing
  changes on Bitcoin with this entry: there a block may hold the three
  forms, and a high S and a hybrid key were `InputUndecided` already. A
  longer push is no longer verified on Bitcoin either: see "no longer
  verify an input that a block may hold" above.
- **The documentation of `isCanonicalHalfOrder`, `decodeStrictSig`,
  `verifyHashSig` and `decodePubKey` gave the rules of Bitcoin as the rules
  of consensus.** A low S and the form of a key are rules of the relay
  policy on Bitcoin and consensus rules on Bitcoin Cash. Each comment now
  says what holds on each chain, and that of `verifyHashSig` says that a
  signature with a high S verifies. To verify a signature of Bitcoin Cash
  with these functions, check `isCanonicalHalfOrder` too, and read the key
  with `decodePubKey` and not with `importPubKey`. The README says so under
  "Bitcoin Cash". The functions themselves did not change.
- **`decodeOutput` no longer reads a multisig script whose keys are pushed
  by `OP_PUSHDATA1`, `2` or `4`, and the signers and verifiers no longer
  sign or verify the spend of such a coin over another script.** The
  signature of a multisig input covers the bytes of the script of its coin.
  `decodeOutput` read such a script as the same `PayMulSig` as the script
  with direct pushes, and a `ScriptOutput` does not keep the form of a
  push. So `signTx`, `signPsbt`, `verifyStdInput`, `verifyStdTx` and
  `judgeInputs` took the digest on what `encodeOutput` writes, the script
  with direct pushes, which is not the script of the coin:
  - `signTx` and `signPsbt` signed a bare coin of this kind with a
    signature that does not open it, and `verifyStdTx` and `judgeInputs`
    answered `True` and `InputVerified` for that spend. Bitcoin Core 32.1
    refuses it in a block.
  - On Bitcoin Cash every push must be the shortest one, in a block too,
    so such a coin can never be spent. `judgeInputs` said `InputVerified`
    for its spend, with ECDSA signatures or with Schnorr signatures, bare
    or locked to the hash of the script. Bitcoin Cash Node 29.2.0 drops
    the peer that sends that transaction. Whoever makes the coin chooses
    its script, so anyone could make one.
  - With one more input that spends such a coin, the Taproot signature of
    `signTx` did not verify on a node, and `verifyStdInput` refused the
    one that does: the Taproot digest covers the script of every coin
    spent.
  - `finalizePsbt` refused a whole PSBT for a signature of Bitcoin Core on
    such a coin ("does not verify"), and `signPsbt` refused one for a coin
    locked to the hash of such a script ("the redeem script does not hash
    to the coin"), which was not true.

  Now `decodeOutput`, and so `decodeSerial` and `parseJSON` of a
  `ScriptOutput`, answer `Left` for such a script, as for any script that
  is no standard output: a `PayMulSig` stands for one script, the one
  `encodeOutput` writes. `judgeInputs` answers `InputUndecided`, and
  `signPsbt` and `finalizePsbt` leave the input as it is. This is stricter
  than `decodescript` of Bitcoin Core, which calls the script `multisig`,
  and the same as Bitcoin Cash Node. A multisig with direct pushes, which
  is what every wallet makes, is read, signed and verified as before. The
  library cannot sign the spend of such a coin: on Bitcoin a block may
  hold that spend, and nodes do not relay it.
- **`judgeInputs` no longer says `InputVerified` for a witness key hash
  nested in a script hash whose program is pushed by `OP_PUSHDATA1`, `2` or
  `4`.** BIP 141 wants the input script to be exactly the push of the
  program, Bitcoin Core takes the shortest push only, and no block holds
  another form. `verifyStdInput` refused the three forms already.
  `judgeInputs` reads an input that `verifyStdInput` refuses a second time,
  to tell a forged input from one it cannot judge, and that reading took a
  push of any form. The signature then verified, because the BIP 143 digest
  does not cover the input script. Anyone can make such a copy of a valid
  spend, without a key. The answer is now `InputUndecided`, also when the
  signature does not verify.
- **On a network without a fork id, `judgeInputs` says `InputVerified` only
  where `verifyStdInput` says `True`.** The second reading takes more than a
  node does, so there it now only tells `InputForged` from `InputUndecided`.
  This changes the answer for an input that a block may hold and that nodes
  do not relay, when its signature verifies: a signature with a high S and a
  hybrid key were `InputVerified` and are `InputUndecided`. A caller that
  sends a transaction to its peers only when every input is `InputVerified`
  no longer sends those. On Bitcoin Cash nothing changed: the second reading
  still verifies what `verifyStdInput` does not read there, Schnorr
  signatures and coins that hold tokens.
- **`verifyStdInput`, `verifyStdTx` and `judgeInputs` no longer verify the
  spend of a Taproot multisig leaf of more than 999 keys.** No block holds
  such a spend. The stack holds at most 1000 items after each opcode (BIP
  342): the witness puts an item there for each key, and the script starts
  with the push of a key on top of them. So 999 keys is the most, the limit
  of `multi_a` in BIP 387 and `MAX_PUBKEYS_PER_MULTI_A` of Bitcoin Core. The
  three functions answered `True`, `True` and `InputVerified` for a leaf of
  1000 keys or more when its signatures verified, and Bitcoin Core 32.1
  refuses that spend in its mempool and in a block ("Stack size limit
  exceeded"). Whoever makes the coin chooses the leaf, so anyone could
  make such a transaction. The answers are now `False`, `False` and
  `InputUndecided`. A leaf of 999 keys or fewer is verified as before.
- **`verifyStdInput`, `verifyStdTx` and `judgeInputs` no longer verify a
  pay-to-witness-script-hash multisig input whose witness script is not the
  script the coin commits to.** A multisig script can be written with each
  key after `OP_PUSHDATA1`, `2` or `4`: the same keys, other bytes, another
  hash. BIP 141 wants the hash of the witness script to be the witness
  program, so no block holds a spend with such a copy of the script.
  `decodeWitnessInput` read the copy as the same `PayMulSig`, and the
  verifiers then took the hash and the digest on what `encodeOutput` writes
  for that value, which is the script of the coin. So they answered `True`,
  `True` and `InputVerified`, for the native form and for the form nested
  in a script hash, where Bitcoin Core 32.1 refuses the spend in its mempool
  and in a block ("Witness program hash mismatch"). Anyone can make such a
  copy of a spend, without a key: the witness is not part of the
  transaction id, and the signatures stay as they are. `decodeWitnessInput`
  now refuses a witness script that `encodeOutput` would write back as other
  bytes, as `decodeInput` does for a redeem script since 1.6.0, and the
  three answers are `False`, `False` and `InputUndecided`. A coin that does
  commit to such a script was not verified before and is not now: a block
  may hold its spend, and nodes do not relay it.

- **`combineShares` and `combineMnemonics` of `Haskoin.Crypto.Keys.Slip39`
  refuse more than 256 shares, before any other work.** A backup has at
  most 16 groups of 16 members, so a longer list rebuilds nothing. It was
  refused for another reason, but only after its shares were put in groups
  in time that grew with the square of their number: 6.7 seconds for 32,000
  copies of one share in a build without optimisation, which are 4 MB of
  text, and four times as long for twice as many. `combineMnemonics` also
  read every mnemonic first. Both now count their input before anything
  else, and answer "There are 32000 shares, but a backup has at most 256"
  in the time it takes to walk the list. The shares of a group are also
  gathered in time by their number. No answer changes for 256 shares or
  fewer.

- **`cash32decodeType` of `Haskoin.Address.CashAddr` refuses a string that
  is too long before any other work.** No valid string has more than 112
  characters after its colon, since the largest hash that a version byte
  can name is 64 bytes. A longer one was refused too, but only after its
  data was turned into bytes through a list: one megabyte of text with a
  valid checksum took a second in a build without optimisation and held
  564 MB. The function now reads the last 113 characters and refuses the
  string if the colon is not among them, in a time that does not depend on
  its length. `cashAddrDecode`, `cashToAddr` and `textToAddr` already had
  that bound. This one is for a program that reads a CashAddr under
  another prefix than those of the library, which is what the function is
  exported for. The prefix keeps no limit, as in the specification, and
  costs about a dozen bytes for each character. No answer changes.
- **`bech32Encode` of `Haskoin.Address.Bech32` checks the length first.**
  It built the whole string, then refused it if it had more than 90
  characters: a million words took a third of a second in a build without
  optimisation and held 178 MB. It now counts the words up to the first one
  that does not fit, so a list that is too long is not read to its end. No
  answer changes. `segwitEncode` checked the witness program before the
  call, so no address function of the library was open to it.

## [2.0.1] - 2026-11-18

### Fixed

- **`connectBlocks` is fast on Bitcoin Cash again.** It searched for the
  aserti3-2d anchor block for every header: a binary search over the whole
  chain with a median time past at each step, about 1,500 reads at height
  100,000 (this entry said "some hundreds" until a review counted them). A node
  syncing Bitcoin Cash headers from a database took about 10 ms per header,
  20 seconds for each `headers` message of 2,000. The anchor of a block is
  also the anchor of all its descendants, so `connectBlocks` now finds it once
  for a run of headers. The new benchmark `headers` connects 2,000 headers on
  top of 100,000 in memory: 4.7 s before, 72 ms after, at `-O1`.

### Added

- `nextWorkRequiredWith`: `nextWorkRequired` with the anchor block of the
  parent already found, for callers that connect many headers.

## [2.0.0] - 2026-11-15

This release breaks backwards compatibility on purpose: the secp256k1 context
is gone from the whole API.

### Changed

- **No function takes a `Ctx` any more.** secp256k1-haskell 3.0.0 creates and
  randomizes one context inside the library, on first use, and shares it
  between all threads. Every function of Haskoin Core that took a `Ctx` lost
  that argument and kept the order of the others: `derivePublicKey key`,
  `pubKeyAddr public`, `outputAddress net output`, `signTx net tx inputs keys`,
  `signPsbt net (keySigner key) psbt`, and so on through keys, addresses,
  scripts, transactions, PSBT, Taproot and the bloom filter. The generators of
  `Haskoin.Util.Arbitrary` lost it as well.
- **`PublicKey`, `Sig`, `ScriptOutput` and `XOnlyPubKey` are ordinary `Serial`,
  `Binary`, `Serialize`, `ToJSON` and `FromJSON` instances**, like `Tx` and
  `OutPoint`, instead of `Marshal Ctx` and `MarshalJSON Ctx` instances.
  `SigInput` is a `ToJSON` and `FromJSON` instance instead of a
  `MarshalJSON Ctx` one. The bytes and the JSON are the same as before.
- **`XPubKey`, `TxSignature` and `ScriptInput` take a `Network`** where they
  took a `(Network, Ctx)` pair: `marshal net xpub`, `unmarshalValue net value`.
  The bytes and the JSON are the same as before.
- Requires secp256k1-haskell 3.0. With it, `show` of a `SecKey` prints
  `SecKey <redacted>` and is no longer the inverse of `read`. `PrivateKey` and
  `XPrvKey` already hid their secret.
- **Transactions, blocks, headers, outpoints and addresses are written and
  read through cereal several times faster, and hashed in half the time.**
  No byte and no error message changed, and no exported name.

  The serializers are written for any monad, and GHC already compiled them
  for the monads of cereal: they did not run through a class dictionary.
  The time went into those monads themselves. Cereal writes through a
  builder, one closure for each field, into a first buffer of 4 kB that it
  then copies, and reads through continuations. A transaction of 387 bytes
  cost 10.7 kB of memory to write and 7.2 kB to read. A hash cost more
  memory than time: the pure interface of crypton allocated 1.5 kB for each
  round of SHA-256.

  The `Serialize` instances of `Tx`, `TxIn`, `BlockHeader` and `Block` now
  run the same serializers on a buffer directly, with the new module
  `Haskoin.Util.Direct`: once to count the bytes, once to write them into a
  buffer of that length, and to read, at a position in the bytes at hand.
  Those of `TxOut`, `OutPoint` and `Address` read that way, and still write
  through the builder, which is cheaper for two or three fields.
  `encodeSerial`, `decodeSerial`, `decodeTx`, `txHash`, `txWitnessHash`,
  `nosigTxHash`, `headerHash`, `txWeight` and `txVirtualSize` use the module
  too, and so do `getMessage` and `putMessage` for the payload of a `block`
  or a `tx` message. `txWeight` counts and writes nothing. `sha256` and
  `doubleSHA256` call the C code of crypton on memory that they hold for the
  call. A hash is read with one copy where it took two.

  What did not change: the `Serial` instances, so `runPutS . serialize` and
  `runGetS deserialize` cost about what they did, and the `Binary`
  instances. Binary reads a transaction in under half the time all the
  same: the helpers that read a list are now `INLINEABLE`, and for binary
  they had been running through a class dictionary. Use `encodeSerial` and
  `decodeSerial`, or cereal, where speed matters. `encode` of cereal still
  allocates its buffer of 4 kB, about 200 ns, before the first byte:
  `encodeSerial` does not, and is ten times as fast as `encode` for a value
  of a few bytes.

  One thing is slower. When bytes do not parse, they are read twice:
  directly, and then by cereal, which reports the error. The one case that
  was measured is a script that does not parse, in the table of
  `scriptToAddressBS` below: it takes a sixth longer than it did.

  The timings are from the benchmark of this package, built with GHC 9.12.4
  on an AMD Ryzen 9 3900X at `-O1` and at `-O2`, before this change and
  after it. Each is the lower of two runs, in nanoseconds. A timing moves by
  about a tenth from one run to the next. The memory is what one call
  allocates at `-O2`, which does not move, and is about the same at `-O1`.

  | ns | before `-O1` | now `-O1` | before `-O2` | now `-O2` | allocated before | now |
  | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | `encode` of a SegWit transaction of 387 bytes | 1,640 | 503 | 1,580 | 521 | 11 kB | 5.5 kB |
  | `decode` of it | 1,050 | 520 | 1,030 | 422 | 7.2 kB | 2.2 kB |
  | `encodeSerial` of it | 1,630 | 189 | 1,640 | 181 | 11 kB | 502 B |
  | `decodeSerial` of it | 1,060 | 507 | 1,100 | 410 | 7.2 kB | 2.1 kB |
  | `runPutS . serialize` of it | 1,640 | 1,530 | 1,650 | 1,550 | 11 kB | 10 kB |
  | `runGetS deserialize` of it | 1,060 | 966 | 1,030 | 984 | 7.2 kB | 6.7 kB |
  | `encode` of it through binary | 1,600 | 1,510 | 1,700 | 1,560 | 11 kB | 10 kB |
  | `decode` of it through binary | 1,700 | 745 | 1,630 | 579 | 6.4 kB | 3.7 kB |
  | `encode` of a block of 3,000 transactions, 1.1 MB | 5,287,000 | 520,000 | 5,026,000 | 496,000 | 20.1 MB | 1.2 MB |
  | `decode` of it | 5,073,000 | 1,984,000 | 5,793,000 | 1,619,000 | 21.7 MB | 6.7 MB |
  | `getMessage` of it, checksum included | 8,945,000 | 5,834,000 | 9,233,000 | 5,663,000 | 22.9 MB | 8.2 MB |
  | `putMessage` of it, checksum included | 9,048,000 | 4,395,000 | 8,778,000 | 4,837,000 | 21.4 MB | 2.4 MB |
  | `txHash` of the SegWit transaction | 2,960 | 1,060 | 2,870 | 1,070 | 11 kB | 712 B |
  | `txWitnessHash` of it | 4,370 | 1,950 | 4,380 | 1,960 | 14 kB | 927 B |
  | `txWeight` of it | 2,730 | 85 | 2,740 | 75 | 19 kB | 0 B |
  | `txHash` of the 3,000 transactions | 10,477,000 | 3,909,000 | 10,916,000 | 4,113,000 | 35.0 MB | 2.5 MB |
  | `headerHash` | 1,910 | 811 | 1,930 | 817 | 8.5 kB | 600 B |
  | `doubleSHA256` of 387 bytes | 2,430 | 1,680 | 2,520 | 1,690 | 3.4 kB | 433 B |
  | `decode` of an `OutPoint` | 59 | 26 | 55 | 18 | 407 B | 151 B |
  | `encodeSerial` of an `OutPoint` | 236 | 24 | 256 | 21 | 4.7 kB | 119 B |
  | `decodeSerial` of an `OutPoint` | 69 | 11 | 63 | 11 | 431 B | 87 B |
  | `decode` of a `TxHash` | 42 | 20 | 38 | 17 | 279 B | 135 B |
  | `encodeSerial` of a `TxHash` | 235 | 26 | 208 | 20 | 4.6 kB | 95 B |
  | `decode` of a `BlockHeader` | 122 | 42 | 120 | 38 | 911 B | 303 B |
  | `decode` of a P2WSH `Address` | 59 | 25 | 56 | 20 | 431 B | 159 B |

- Requires bytestring 0.11 or later, for the layout of a `ByteString` that
  `Haskoin.Util.Direct` reads.

### Added

- `Haskoin.Util.Direct`, the module behind the entry above, for the types of
  other packages. `encodeDirect`, `decodeDirect` and `sizeDirect` take a
  serializer written for any `MonadPut` or `MonadGet` and give what
  `runPutS` and `runGetS` give, or the length of it. `putDirect` and
  `getDirect` do the same inside cereal, for the `put` and `get` of a
  `Serialize` instance. `putShortBytes` and `getShortBytes` write and read a
  short byte string with one copy. When bytes do not parse, the parser runs
  again through cereal, which reports the error: a failure costs a little
  more than it did, and its message is the same. `import Haskoin` does not
  bring the module in.
- The `Serial` methods of the types above, and of `VarInt`, `Script`,
  `ScriptOp`, `ScriptOutput`, `PublicKey`, `Sig` and `XOnlyPubKey`, are
  `INLINEABLE`, and so are the helpers `putList`, `getList`, `putMaybe`,
  `getMaybe`, `putLengthBytes`, `getLengthBytes`, `putIntMap`, `getIntMap`,
  `putInteger`, `getInteger` and the `VarInt` ones. A package that writes its
  own records with them can have GHC compile the lot for
  `Haskoin.Util.Direct`.
- The group `serial` of the benchmark suite, which times all of this and
  shows the memory that each call allocates.
- `encodeSerial` and `decodeSerial` in `Haskoin.Util.Marshal`, for the types
  that are now `Serial`. `encodeSerial` gives the bytes of
  `runPutS . serialize`. `decodeSerial` reads a value from bytes that hold
  it and nothing else, and fails on bytes left over, as `unmarshal` did for
  these types. Plain `runGetS deserialize` accepts a value followed by junk.
- A benchmark suite, `bench/Bench.hs`, run with `stack bench`. It times hex,
  `scriptToAddressBS`, the text of an address, the JSON of a transaction and
  Base58, most of them next to a copy of what 1.6.0 did, and prints the ratio.
  The README says how to run it at `-O1` and at `-O2`. CI compiles it. Every
  timing in this entry comes from it.

### Fixed

A [report on 1.6.4](https://gist.github.com/tzwierzbicki/90c429e2fb829777cac7e5f27b07a601)
compared it with 1.6.0. It found that 1.6.3 and 1.6.4, two releases made for
speed, had made some paths slower, and that figures in this file did not hold.
Its main findings were reproduced on another machine, and they are fixed
here. The entries of 1.6.3 and 1.6.4 below are corrected, each with a note
that says what was changed.

The timings below are from an AMD Ryzen 9 3900X with GHC 9.12.4. Versions
1.6.0 and 1.6.4 were built from their tags and this one from its source, each
at `-O1` and at `-O2`, and all ran the same benchmark. `-O1` is the level the
package is built at unless the user asks for another. Each figure is the lower
of two runs. A timing moves by about a tenth from one run to the next, so a
difference smaller than that between two columns means nothing.

- **`hexBuilder` and `hexEncoding` are as fast as in 1.6.0 again.** They are
  `lazyByteStringHex` of bytestring, as they were. Version 1.6.4 wrote chunks
  of 256 bytes and more with a loop of its own, into a new string that it then
  gave to the builder. The builder already looks its digits up in a table and
  writes them straight into its buffer, so the loop only added work: 1.6 times
  the time on a megabyte at `-O2`, and 5.3 times at `-O1`.

  | `hexBuilder`, µs | 1.6.0 `-O1` | 1.6.4 `-O1` | 2.0.0 `-O1` | 1.6.0 `-O2` | 1.6.4 `-O2` | 2.0.0 `-O2` |
  | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | 32 bytes | 0.24 | 0.30 | 0.22 | 0.23 | 0.28 | 0.21 |
  | 250 bytes | 0.47 | 0.52 | 0.47 | 0.42 | 0.54 | 0.41 |
  | 1,000 bytes | 1.03 | 3.63 | 0.98 | 1.01 | 1.46 | 1.01 |
  | 1,000,000 bytes | 548 | 2,888 | 523 | 529 | 832 | 558 |
  | 1,000,000 bytes, in the chunks of `runPutL` | 529 | 2,859 | 550 | 548 | 852 | 574 |
  | 1,000,000 bytes, in chunks of 100 | 728 | 1,251 | 786 | 712 | 1,261 | 721 |

- **The JSON of a transaction is faster than in 1.6.0.** Version 1.6.4 was
  slower than 1.6.0 for a SegWit transaction, and at `-O1` for one with long
  multisig inputs. The loss came from `hexEncoding` and is gone. The gain of
  1.6.4 on hashes is kept.

  | `toEncoding`, µs | 1.6.0 `-O1` | 1.6.4 `-O1` | 2.0.0 `-O1` | 1.6.0 `-O2` | 1.6.4 `-O2` | 2.0.0 `-O2` |
  | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | legacy transaction, 2 inputs, 2 outputs | 4.15 | 3.87 | 3.21 | 3.90 | 3.60 | 3.30 |
  | SegWit transaction, 2 inputs, 2 outputs | 4.25 | 4.89 | 3.43 | 4.22 | 4.66 | 3.45 |
  | 2 multisig inputs of 254 and 296 bytes | 4.37 | 5.21 | 3.56 | 4.43 | 4.20 | 3.58 |
  | 100 inputs, 100 outputs | 151 | 137 | 104 | 141 | 127 | 106 |
  | `TxHash` | 0.51 | 0.32 | 0.23 | 0.50 | 0.26 | 0.23 |
  | `BlockHeader` | 1.53 | 1.20 | 1.07 | 1.47 | 1.03 | 1.10 |

- **`encodeHex`, `encodeHexBytes`, `encodeHexLazy`, `encodeHexReversed` and
  the JSON of a hash are about as fast at `-O1` as at `-O2`.** The loop of 1.6.4
  kept its table of digits in a `ByteString`. GHC found where the table was
  once, before the loop, only at `-O2`. At `-O1` it looked again for every
  byte, and `encodeHex` was slower than the base16 it had replaced. The loop
  now writes each pair of digits with `word8HexFixed` of bytestring, whose
  table is a literal. No compiler option is needed to get this speed.

  | ns | 1.6.0 `-O1` | 1.6.4 `-O1` | 2.0.0 `-O1` | 1.6.0 `-O2` | 1.6.4 `-O2` | 2.0.0 `-O2` |
  | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | `encodeHex`, 32 bytes | 132 | 143 | 67 | 123 | 74 | 58 |
  | `encodeHex`, 250 bytes | 663 | 859 | 289 | 653 | 358 | 275 |
  | `encodeHex`, 1,000 bytes | 2,378 | 3,223 | 873 | 2,441 | 1,178 | 856 |
  | `encodeHex`, 1,000,000 bytes | 2,289,110 | 3,064,763 | 701,903 | 2,362,564 | 992,927 | 699,730 |
  | `txHashToHex` | 415 | 149 | 65 | 379 | 73 | 59 |

- **`scriptToAddressBS` is faster than 1.6.0 for every script.** Versions
  1.6.3 and 1.6.4 read the four usual kinds by their bytes and were much
  faster for them, but took nearly twice as long as 1.6.0 for every other
  script: Taproot, `OP_RETURN`, and all that has no address. Removing the
  context, earlier in this release, had brought those back to the time of
  1.6.0. That time was itself long, because the parser ran through a class
  dictionary. `decodeSerial` is now inlined where it is called, so the parser
  that GHC compiled for the type is the one that runs, and it reads the
  script where it is, with `Haskoin.Util.Direct`, instead of through the
  continuations of cereal. A Taproot output takes a tenth of the time it took
  in 1.6.0, and an eighteenth of the time it took in 1.6.4. A script that
  does not parse is read twice, directly and then by cereal for the text of
  the error, and takes a sixth longer than cereal alone took. The answers
  are the same, and so is the text of every `Left`.

  | `scriptToAddressBS`, ns | 1.6.0 `-O1` | 1.6.4 `-O1` | 2.0.0 `-O1` | 1.6.0 `-O2` | 1.6.4 `-O2` | 2.0.0 `-O2` |
  | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | P2PKH | 1,613 | 66 | 27 | 1,549 | 67 | 25 |
  | P2SH | 1,111 | 68 | 28 | 1,105 | 70 | 25 |
  | P2WPKH | 934 | 70 | 31 | 892 | 75 | 29 |
  | P2WSH | 936 | 59 | 18 | 892 | 64 | 17 |
  | Taproot | 901 | 1,595 | 86 | 868 | 1,585 | 82 |
  | witness version 2, 20 bytes | 914 | 1,581 | 85 | 872 | 1,521 | 82 |
  | `OP_RETURN`, 20 bytes | 940 | 1,635 | 136 | 920 | 1,576 | 128 |
  | `OP_RETURN`, 80 bytes | 973 | 1,797 | 127 | 963 | 1,649 | 118 |
  | P2SH32 on Bitcoin Cash | 1,152 | 1,826 | 80 | 1,110 | 1,786 | 72 |
  | P2WPKH form on Bitcoin Cash | 983 | 1,695 | 113 | 960 | 1,613 | 109 |
  | empty script | 776 | 979 | 668 | 782 | 929 | 713 |
  | non-standard script | 2,390 | 3,259 | 1,119 | 2,352 | 3,174 | 1,122 |
  | pay to public key | 5,253 | 6,178 | 4,248 | 5,133 | 5,958 | 4,320 |
  | multisig 2 of 3 | 14,869 | 16,663 | 13,069 | 14,762 | 15,898 | 13,364 |

- **`encodeBase58` is faster than 1.6.0 at every length.** The limbs of 1.6.3
  were faster for an address and slower than 1.6.0 from about 500 bytes up.
  The bytes are now read into one number eight at a time, and the number is
  divided by 58^10, the largest power of 58 that fits in a machine word, so
  that each division of the big number gives ten digits. Nothing in Bitcoin
  encodes more than the 82 bytes of an extended key, so the long lengths
  matter only to a caller with data of its own.

  | `encodeBase58`, µs | 1.6.0 `-O1` | 1.6.4 `-O1` | 2.0.0 `-O1` | 1.6.0 `-O2` | 1.6.4 `-O2` | 2.0.0 `-O2` |
  | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | 25 bytes | 4.31 | 1.61 | 1.49 | 3.91 | 1.57 | 1.45 |
  | 82 bytes | 15.88 | 8.00 | 5.12 | 14.70 | 7.82 | 5.09 |
  | 2,000 bytes | 1,687 | 2,623 | 216 | 1,679 | 2,598 | 209 |
  | 20,000 bytes | 144,478 | 264,988 | 11,462 | 132,856 | 255,077 | 11,387 |

### Removed

- `Ctx`, `withContext`, `createContext`, `randomizeContext` and
  `cloneContext`, which `Haskoin.Crypto` and `Haskoin` re-exported from
  secp256k1-haskell.
- `prepareContext` from `Haskoin.Util.Helpers`.
- The `Marshal Ctx` and `MarshalJSON Ctx` instances, and the `Show Ctx`
  instance of `Haskoin.Util.Arbitrary.Util`.

### Migrating

- Delete `withContext $ \ctx ->` or `createContext` at the start of the
  program, and delete the `ctx` argument at every call.
- Replace the marshalling calls that took a context:

  | Before                    | After                      |
  | ------------------------- | -------------------------- |
  | `marshal ctx x`           | `encodeSerial x`           |
  | `unmarshal ctx bytes`     | `decodeSerial bytes`       |
  | `marshalPut ctx x`        | `serialize x`              |
  | `marshalGet ctx`          | `deserialize`              |
  | `marshalValue ctx x`      | `toJSON x`                 |
  | `marshalEncoding ctx x`   | `toEncoding x`             |
  | `unmarshalValue ctx v`    | `parseJSON v`              |
  | `marshalJSON ctx x`       | `Data.Aeson.encode x`      |
  | `unmarshalJSON ctx json`  | `Data.Aeson.decode json`   |
  | `marshal (net, ctx) x`    | `marshal net x`            |
  | `unmarshalValue (net, ctx) v` | `unmarshalValue net v` |

- A type of your own that held a `Ctx` to encode a key can now derive or write
  plain `Serial` and `ToJSON` instances.
- In `stack.yaml`, name `haskoin-core-2.0.0` and `secp256k1-haskell-3.0.0`.

## [1.6.4] - 2026-11-14

### Changed

- **`encodeHex` and `encodeHexLazy` are faster when the package is built
  with `-O2`, and `hexBuilder` and `hexEncoding` are slower.** The four
  functions look up the two digits of each byte in a table. On a 250-byte
  transaction at `-O2`, `encodeHex` takes 358 ns where base16, which it used
  before, took 653. At `-O1`, the level the package is built at by default,
  it takes 859 ns where base16 took 663: it is slower. `hexBuilder` and
  `hexEncoding` use the same loop for chunks of 256 bytes and more, and are
  slower than the builder of bytestring that they used before, at every
  size: on a megabyte, 832 µs against 529 at `-O2`, and 2,888 µs against 548
  at `-O1`. Shorter chunks are still written by the builder's own hex.
  Version 2.0.0 fixes both.
- **Hashes of blocks and transactions are written faster**, straight from
  their bytes, without serializing and reversing them first. `txHashToHex`
  takes 73 ns where it took 379 at `-O2`, and 149 ns where it took 415 at
  `-O1`. The JSON encoding of a `TxHash`, run to bytes, takes 0.26 µs where
  it took 0.50 at `-O2`, and 0.32 µs where it took 0.51 at `-O1`.
  `blockHashToHex` and the hashes in a block header gain too.

*Corrected on 2026-11-15, after the report cited under 2.0.0. This entry
first said that hex was "four times as fast as base16" on a 250-byte
transaction, that on a megabyte `hexBuilder` was "1.5 times as fast as the
builder of bytestring", and that hashes were written "five times as fast in
JSON: 78 ns where it took 390". The second was wrong at both levels of
optimisation. The first is 1.8 times at `-O2` and a loss at `-O1`. The third
is right for `txHashToHex` at `-O2`; in JSON a hash is written twice as fast
at `-O2` and 1.6 times as fast at `-O1`. The figures above are from the
benchmark suite of 2.0.0, on the machine named there.*

### Added

- `encodeHexBytes`, the hex of bytes as the bytes of its digits.
- `encodeHexReversed` and `hexEncodingReversed`, the hex of bytes in
  reverse order, as hashes are shown, as text and as JSON.

## [1.6.3] - 2026-11-14

### Changed

- **Writing and reading addresses is faster**, for servers that show an
  address for every input and output. Measured on 20,000 addresses:
  - `scriptToAddressBS` tells the four standard kinds of output by their
    bytes, without parsing the script: 3 ms where it took 33, and the
    same answers as the parser for any script, which the tests check.
  - `encodeBase58` divides by 58^5 in machine words instead of building an
    `Integer`, and `checkSum32` reads its four bytes directly: Base58Check
    addresses take 60 ms where they took 81.
  - `toBase32` reads five bits at a time from the bytes, and the Bech32
    checksum has no lists: SegWit addresses take 50 ms where they took 81.

*Corrected on 2026-11-15, after the report cited under 2.0.0. The three
figures above held, in proportion, when measured again with the benchmark
suite of 2.0.0, at `-O1` and at `-O2`. But this entry left out two losses,
which 2.0.0 fixes:*

- *`scriptToAddressBS` got slower for every script that is not one of the
  four kinds, such as a Taproot output or an `OP_RETURN`. A Taproot output
  takes 1,595 ns where 1.6.2 took 944, at `-O1`.*
- *`encodeBase58` got slower for long input. At 2,000 bytes it takes 2.6 ms
  where 1.6.2 took 0.7, and it is slower than 1.6.0 from about 500 bytes up.
  Nothing in Bitcoin is that long.*

## [1.6.2] - 2026-11-12

### Added

- `judgeInputs` says of each input of a transaction whether its
  signature verifies, is forged, or cannot be told without running a
  script (`InputVerdict`). `verifyStdTx` answers no both for a forged
  signature and for a script it does not read; to refuse a transaction
  before sending it, the two have to be told apart. "Forged" is said only
  of a coin locked to one key, spent with the items such a coin takes and
  a hash type of all.
- `verifyCashSchnorr` verifies a Schnorr signature of Bitcoin Cash, which
  is not the one of BIP 340 and has no function in libsecp256k1. It is
  held to the test vectors of Bitcoin Cash Node.
- `splitTokenPrefix` takes the token prefix off the script of an output of
  Bitcoin Cash, and `txSigHashCashToken` is the digest of a coin that holds
  tokens. `judgeInputs` uses both, and reads Schnorr signatures, so it
  verifies inputs on Bitcoin Cash that `verifyStdInput` does not. The
  tests hold it to two transactions signed by Bitcoin Cash Node 29.2.0,
  one of them spending tokens.
- `judgeInputs` verifies a multisig of Bitcoin Cash signed with Schnorr
  signatures, where a field of bits in place of the empty first item says
  which keys signed, as `OP_CHECKMULTISIG` of Bitcoin Cash Node reads it.
- `verifyStdInput`, `verifyStdTx` and `judgeInputs` verify the multisig
  of Taproot: a script path whose leaf is `multi_a` of the output
  descriptors, with `OP_CHECKSIGADD`.

### Changed

- `stack.yaml` builds against secp256k1-haskell 2.0.1. The README's Stack
  example names that version and the current haskoin-core release. The
  package and its bounds are unchanged.
- The README shows a badge with the status of CI on `master`.
- The Nix CI job deletes Stack's cached Setup programs before building. One
  restored from an older nixos-unstable cache was linked against Nix store
  paths missing on the runner, and the build failed with "posix_spawnp: does
  not exist".

## [1.6.1] - 2026-11-06

### Changed

- `encodeBase58`, `encodeBase58Check`, `cashAddrEncode`, `cash32encode` and `cash32encodeType`, and with them `addrToText` and the JSON form of addresses, are faster. Base58 divides its big integer by 58^10 instead of once per digit and builds its bytes directly instead of a `String`. CashAddr looks its characters up in a `ByteString` instead of with `(!!)` on a `String`, converts to five-bit groups without lists, and unrolls the generators of its checksum. A P2PKH address takes 1.1 µs instead of 5.6 µs in CashAddr and 4.3 µs instead of 5.9 µs in Base58. The output is the same: 120,061 encodings of random payloads are byte for byte the same before and after.

## [1.6.0] - 2026-11-06

### Added

- `Haskoin.Crypto.Keys.Slip39`: Shamir's secret-sharing for mnemonic codes, SLIP-0039, as a standalone module. `generateMnemonics` splits a master secret, encrypted with a passphrase, into share mnemonics under a two-level scheme of groups and members, and `combineMnemonics` rebuilds it from a threshold of them. `generateShares` and `generateMnemonics` draw their random bytes from the operating system, through `getEntropy` of the entropy package; `generateSharesFrom` takes the source of random bytes as an argument, and `generateSharesWith` the identifier and the random values themselves, so that a split can be reproduced. `encodeShare` and `decodeShare` read and write one share, with its checksum, padding and ranges checked as the specification requires; a share has at most 1023 words, the length the checksum covers, which is a value of 1270 bytes. `encryptMasterSecret` and `decryptMasterSecret` are the passphrase step, and both refuse a passphrase outside printable ASCII, as the specification requires; `decryptMasterSecretBytes` takes the passphrase as unchecked bytes, to recover shares of software that allowed other characters. `splitSecret`, `recoverSecret` and `interpolate` are the sharing over GF(256), and `rs1024Checksum` the checksum. No error text and no `Show` instance holds a word or a value of a share: an unknown word is named by its position. The 45 vectors of the reference implementation, a share set of Sparrow's library, and split cases with fixed random values made by an independent Python implementation of the specification, `test/Haskoin/Crypto/Keys/slip39_verify.py`, check it. The word list is `data/slip39_wordlist.txt`, the file of the specification, and its SHA-256 is checked.
- `tryDerivePath` and `tryDerivePubPath` in `Haskoin.Crypto.Keys.Extended` derive along a path and return an error value when the path cannot be followed. Use them for a path that comes from outside, such as the path of a PSBT record. `derivePath` and `derivePubPath` throw `DerivationException` in that case, as before.
- `maxRedeemScriptSize` (520) and `maxWitnessScriptSize` (10,000) in `Haskoin.Script.Standard` are the largest scripts that a pay-to-script-hash and a pay-to-witness-script-hash output can commit to and still be spent: `MAX_SCRIPT_ELEMENT_SIZE` and `MAX_SCRIPT_SIZE` of Bitcoin Core. `p2shScriptHash` and `p2wshScriptHash` give the hash of a script for those outputs, and fail above the limit.
- `p2shP2wpkhAddr` in `Haskoin.Address` is the P2SH-P2WPKH address of a public key hash.
- `SigHashFlag` has a `Bounded` instance.
- `decodeTx` in `Haskoin.Transaction.Common` reads a transaction from bytes that hold the transaction and nothing else, as `DecodeHexTx` requires in Bitcoin Core. `deserialize` reads a transaction from the front of a longer input, as a block needs it to, and does not notice bytes that follow. Use `decodeTx` for a transaction that arrives on its own.
- `dustThreshold` in `Haskoin.Transaction.Builder` gives the amount below which nodes do not relay an output of a kind, as `GetDustThreshold` computes it in Bitcoin Core at the default dust relay fee: 546 satoshi for pay-to-public-key-hash, 294 for pay-to-witness-public-key-hash, 330 for pay-to-witness-script-hash and Taproot. `chooseCoins` can return a change below it, and its documentation now says to leave such a change to the fee.
- `maxStandardTxWeight` (400,000) in `Haskoin.Transaction.Builder` is the weight above which nodes do not relay a transaction: `MAX_STANDARD_TX_WEIGHT` of Bitcoin Core, and the 100,000 bytes of `MAX_STANDARD_TX_SIZE` of Bitcoin Cash Node.
- `data/core_signed_txs.json` holds 97 transactions that Bitcoin Core 32.1 signed on regtest, one for each of 16 kinds of coin and each hash type. The tests verify them with `verifyStdTx`, so that the verifier is checked against signatures the library did not make.
- `arbitraryKeyPairC` generates a key pair in compressed form.
- `maxPayloadSize` in `Haskoin.Network.Message` gives the largest payload a message of a command may have on a network, and `getMessage` applies it. On Bitcoin Cash every message but `block`, `cmpctblock` and `blocktxn` is limited to 2 MiB, the new `maxProtocolMessageSize` of `Network`, as `CMessageHeader::IsOversized` does in Bitcoin Cash Node. The limit was 64 MB for every message, and one 33.5 MB `getblocktxn` took 19 seconds and 5.7 GiB to parse. A node should use `maxPayloadSize` on the message header before it buffers a payload.
- `getCompactBlock`, `getGetBlockTxn` and `getBlockTxn` in `Haskoin.Network.CompactBlock` read the compact block messages of a network. On Bitcoin a transaction position above 65535, the new `maxCompactBlockIndex` of `Network`, fails the parse, and so does a compact block of more than 65535 transactions, as in BIP 152 and Bitcoin Core. Bitcoin Cash keeps 32 bits, as Bitcoin Cash Node. `getMessage` uses them.
- `getNetworkTx` in `Haskoin.Network.Data` reads a transaction as a peer of the network sends it: without the SegWit format on a network that has no SegWit. `getMessage` uses it for `tx`, `block`, `blocktxn` and `cmpctblock`.
- `minimumChainWork` in `Network` is the `nMinimumChainWork` of Bitcoin Core 32.1 and of Bitcoin Cash Node. Once the best block has that work, `connectBlock` and `connectBlocks` refuse a new header whose chain has less, which bounds cheap forks from far below the tip. A node that is still syncing below that work is not protected by this.
- `getVarIntListMax`, and the limits `maxInvSize` (50000), `maxAddrSize` (1000), `maxHeadersSize` (2000), `maxLocatorSize` (101) and `maxFilterHashes` (2000) in `Haskoin.Network.Common`. The parsers of `inv`, `getdata`, `addr`, `addrv2`, `headers`, `getheaders`, `getblocks` and `cfheaders` fail above them, as soon as the count is read.
- `extractIndexedMatches` and `merkleBlockIndexedTxs` in `Haskoin.Block.Merkle` give the position of each matching transaction of a partial Merkle tree. `maxMerkleFlagBits` is the number of flag bits a valid proof can use.
- `leafHashBytes` in `Haskoin.Transaction.Taproot` is the tapleaf hash of a script given as bytes, for a script that is not a list of opcodes. `checkTapTree` tells whether every leaf of a script tree can be spent: it fails for a node deeper than 128, which no control block can prove, and for a leaf version that is odd or is `0x50`. Run it on a tree before you give out its address. `scriptPathScriptBytes` gives the script bytes of a script path spend as they are in the witness. `taprootSignature` builds a `TaprootSignature` and fails for a hash type that Taproot does not define.
- `data/taproot_mainnet_spends.json` holds 24 Taproot script path spends from Bitcoin mainnet blocks 840000 and 900000, with scripts of 34 to 635 bytes. The tests check that each one is read and that its script and control block commit to the output key of the coin it spends.
- `requirePreviousTx` on a PSBT `Signer`. With it, the signer refuses a SegWit version 0 coin that is known from its witness output only, since the amount of such a coin is a claim of whoever wrote the PSBT (CVE-2020-14199). `keySigner` and `xPrvSigner` set it.
- `inputCoins` and `psbtFee`: the coin of each PSBT input with whether it comes from the previous transaction, and the fee when every coin does.
- `psbtPartialTransaction`: the transaction of a PSBT that is still being signed.
- `data/psbt_complex_core32.json`: nine coins of every kind, signed by Bitcoin Core 32.1 without finalizing.

### Changed

- `unmarshal` and `unmarshalLazy` fail when bytes are left over after the value. They used to read a value from the start of the input and ignore the rest, so two different byte strings could read as the same public key, signature or extended key. Code that reads a value from the start of a longer stream must run `marshalGet` itself.
- The binary form of `XPubKey` holds a compressed public key in exactly 33 bytes, as BIP 32 defines it and as `xPubImport` already required. A key in the 65-byte form used to be read.
- `decodeStrictSig`, and with it the binary and JSON forms of `Sig`, apply the encoding rule of BIP 66 and nothing more. A signature with a high S value is now read. Low S is a relay rule of Bitcoin Core (`SCRIPT_VERIFY_LOW_S`), not a consensus rule of Bitcoin, and its blocks hold signatures with a high S. On Bitcoin Cash it is a consensus rule. `isCanonicalHalfOrder` tests the relay rule. The form of a transaction signature, `TxSignature`, still applies it. The signers make low-S signatures, as before.
- `makeXPrvKey` throws `DerivationException` for a seed that is not 16 to 64 bytes long, the range that BIP 32 gives and that Bitcoin Core enforces. A seed of any length used to give a master key, the empty string included, and anyone can compute the keys of such a wallet. A wallet that was made from a seed of another length can still be opened without this function: its master key is `XPrvKey 0 "00000000" 0 chain key`, where `key` and `chain` are the two halves of `hmac512 "Bitcoin seed" seed`.
- `applyPath` returns `Left` for a path that leads below depth 255, which no key can have. It used to throw `DerivationException`, although its type promises an error value.
- The path constructors `:|` and `:/` throw `DerivationException` for an index of 2^31 or more. Such a path could be built before, but its text and binary forms did not read back to the same path, and deriving along it threw. The two constructors are now pattern synonyms. Code that builds and matches paths with them compiles as before.
- `fromMiniKey` requires a mini key to start with the letter `S` and to hold only characters of the Base58 alphabet, as the format defines. One arbitrary string of 22 or 30 characters in 256 used to be read as a private key.
- `getInteger` reads only the encoding that `putInteger` writes: a tag byte of 0 or 1, a sign byte of 0x01 or 0xff, and the shortest bytes that hold the number. Several other byte strings used to read as the same number. Data written by `putInteger` reads as before. The reader also takes close to linear time now. A number of 400 KB used to take 54 seconds.
- `getIntMap` refuses keys that are not in ascending order, which is how `putIntMap` writes them. A key given twice used to be read, and its second element silently replaced the first.
- `convertBits` returns `Nothing` for a width that is zero or negative, where it used to loop forever, and for a digit that does not fit the width it is converted from, whose high bits it used to drop.
- `bech32Encode` returns `Nothing` for a five-bit word above 31. It used to raise an array index error.
- The JSON parser of `Sig` no longer copies the text it refuses into its error message.
- `data/key_io_valid.json` and `data/key_io_invalid.json` are the files of Bitcoin Core 32.1, with its Bech32m and testnet4 vectors. The tests run every vector through `textToAddr` and `fromWif`, as `key_io_tests.cpp` does.
- `payToScriptAddress`, `payToWitnessScriptAddress` and `payToNestedScriptAddress` return `Either String Address`, and `toP2SH` and `toP2WSH` return `Either String ScriptOutput`. They fail for a redeem script above 520 bytes and for a witness script above 10,000 bytes. A pay-to-script-hash redeem script is a push of the spending input, and consensus limits a push to 520 bytes, so coins sent to the hash of a longer script can never be spent. `payToScriptAddress` used to give an address for a multisig of 16 to 20 compressed keys (547 to 684 bytes), or of 8 or more uncompressed keys, and Bitcoin Core rejects every spend of such a coin with "Push value size limit exceeded". Fifteen compressed keys fit, and twenty still fit a pay-to-witness-script-hash output. These functions also return the failure of `encodeOutput` for a multisig that no script can express, where `payToScriptAddress` used to raise an `error` call.
- `deriveMSAddr` and `derivePathMSAddr` return `Either String (Address, RedeemScript)`, and `deriveMSAddrs` and `derivePathMSAddrs` return `Either String` of their list. They fail for more than 15 keys, whose address would be unspendable as described above, and for a number of required signatures that is not between 1 and the number of keys, which used to raise an `error` call when the address was forced. Coins that were sent to an address these functions gave for 16 to 20 keys are lost: no spend of them is valid.
- `scriptToAddress`, `scriptToAddressBS` and `outputAddress` take the `Network` as their first argument and give an address only for an output kind that the network has. A witness program has no address on Bitcoin Cash, and a 256-bit script hash (`OP_HASH256 <32 bytes> OP_EQUAL`) has none on Bitcoin, where Bitcoin Core reports that script as non-standard. Without the network these functions returned an address that has no text form on the chain it came from, and the JSON encoder of `Address` throws for such an address. One such output is in Bitcoin block 211997 (transaction `a4bfa8ab6435ae5f25dae9d89e4eb67dfa94283ca751f393c1ddc5a837bbc31b`, output 0), so an indexer that encoded the addresses of outputs failed on that transaction. Every address these functions return now has a text form on the network.
- `decodeInput` only reads a pay-to-script-hash input whose redeem script is in the form `encodeOutput` writes. A multisig redeem script whose keys are pushed with `OP_PUSHDATA1` used to decode, and `inputAddress` then gave the hash of the re-encoded script, an address that never held the coin. Such an input now fails to decode, so `inputAddress` is always the hash of the redeem script bytes of the input, and encoding a decoded input never rewrites its redeem script. Spending such a script breaks the `MINIMALDATA` rule of the relay policy, so standard transactions are not affected.
- `decodeInput` reads a `NestedWitnessInput` only when the witness program is a direct push, as BIP 141 requires ("the scriptSig must be exactly a push of the BIP16 redeemScript"). A program pushed with `OP_PUSHDATA1` used to decode, although such an input is invalid by consensus.
- `inputAddress` gives no address for a redeem script above 520 bytes.
- `txSigHashForkId` writes the hash type as four bytes on a network without a fork id, as `SignatureHash` of Bitcoin Core does for a SegWit input. It used to keep the low byte only, while `txSigHash` wrote all four. Nothing changes for a hash type that fits in one byte, which is every hash type a signature can carry.
- `cashAddrDecode`, and with it `textToAddr` and the JSON parser of `Address` on Bitcoin Cash networks, refuse a string longer than the prefix of the network, the colon and 112 characters before any other work. No valid address is longer, since the largest hash of the format is 64 bytes. A string of 1 MB used to take 1.5 seconds and several hundred megabytes of memory, and now takes less than a millisecond.
- `cash32decode` and `cash32decodeType` refuse a prefix that is not made of letters only, as the decoder of Bitcoin Cash Node does. A digit or a second colon in the prefix used to be read.
- `cash32encode` returns `Maybe Cash32`. It fails for a prefix that is empty or not made of ASCII letters, and it writes an uppercase prefix in lowercase. It used to write strings that `cash32decode` refuses: with an empty prefix, a digit, a colon, or a prefix of another case than the data.
- The `Read` instance of `Address` goes through `witnessAddress` and `cashAddress` for the two generic kinds. The derived instance read a witness version above 16, a program of any length and a CashAddr type above 15, which no other function builds.
- `enumFrom`, `enumFromTo`, `enumFromThen`, `enumFromThenTo`, `succ` and `pred` of `SigHashFlag` walk the five flags in the order of their constructors. `[SIGHASH_ALL ..]` and `succ SIGHASH_SINGLE` used to raise "Not a valid sighash flag", because the values of the flags are not consecutive.
- The generators `arbitraryMulSigSHInput`, `arbitraryMulSigSHInputC`, `arbitraryMulSigSHInputFull` and `arbitraryMulSigSHInputFullC` draw a redeem script of at most 520 bytes. More than half of the inputs they drew could not exist. `arbitraryP2SHMSParam`, `arbitraryP2SHMSParamC`, `arbitraryP2SHMSOutput` and `arbitraryP2SHMSOutputC` are the new generators behind them. `arbitrarySHSigInput` and `arbitraryPartialTxs` use at most 7 keys for the same reason.
- `arbitraryScriptOutput` draws a 256-bit script hash output on networks that have CashAddr, and `arbitraryScriptInput` draws a nested witness input only on networks that have SegWit. `arbitraryBitcoinAddress` draws a Taproot address one time in six, through the new `arbitraryTaprootAddress`, and `arbitraryBitcoinCashAddress` a payable token-aware address one time in five, through the new `arbitraryTokenAddress`.
- `makeSignature`, and with it `signTx`, `signInput`, `signNestedWitnessTx` and `signPsbt`, refuse a hash type that no node accepts, with the reason: one that is not `SIGHASH_ALL`, `SIGHASH_NONE` or `SIGHASH_SINGLE` with or without `SIGHASH_ANYONECANPAY` (the test of `IsDefinedHashtypeSignature` in Bitcoin Core), the fork id flag on a network without a fork id, and a value that does not fit in the one byte a signature carries. On Bitcoin Cash this refuses `SIGHASH_UTXOS` (0x20), whose digest the library does not compute. The types 0x00, 0x04, 0x21, 0x41 and 0x80 used to be signed, and the result was a transaction that nodes do not relay. A type with upper bytes set, such as 0x101, gave a signature that does not verify. `signTx` still signs `SIGHASH_NONE` and `SIGHASH_SINGLE` when the `SigInput` asks for them: check the hash type of a `SigInput` that comes from someone else.
- `makeSignature` refuses a pay-to-script-hash coin without its redeem script, with a redeem script above 520 bytes, or with one that does not hash to the coin, and the same for a pay-to-witness-script-hash coin and its witness script, above 10,000 bytes. It used to sign whatever script it was given, and the output script itself when it was given none. Such a signature spends nothing.
- `makeSignature` refuses a SegWit coin, and `signTx` a Taproot coin, on a network without SegWit. `signTx bch` used to return a transaction with a witness, which no Bitcoin Cash node reads.
- `signTx`, `signNestedWitnessTx` and `sigKeys` refuse to sign a SegWit version 0 coin with an uncompressed key, whether the coin pays to the hash of the key or to a witness script that holds it. Nodes do not relay such a spend (`SCRIPT_VERIFY_WITNESS_PUBKEYTYPE` in Bitcoin Core), so the transaction they returned could not be broadcast. A block may still hold the spend. To make it on purpose, call `signInput` with the `PrivateKey` in its uncompressed form.
- `signInput` and `signNestedInput` refuse a key that is not a key of the coin: the key of a pay-to-public-key coin, the key whose hash the coin pays to, or a key of its multisig. They used to return an input that no node accepts.
- `signTaprootInput` refuses a secret key whose x-only public key is not the output key of the coin, and a spent output that is not a Taproot output. Passing the internal key in place of its tweak used to give a signature that does not verify.
- `verifyStdInput` and `verifyStdTx` require a multisig input to hold exactly as many signatures as its script requires, and no other item. `OP_CHECKMULTISIG` takes that many items as signatures, and the item below them must be empty (BIP 147), so no block can contain an input with an item after its signatures or with an empty item among them. They used to answer `True` for both, in bare, pay-to-script-hash and pay-to-witness-script-hash form. An empty item before the signatures is refused too: nodes do not relay it, and in a witness it is invalid.
- `verifyStdTx` refuses a transaction in which two inputs spend the same outpoint, as `CheckTransaction` does in Bitcoin Core (`bad-txns-inputs-duplicate`).
- `verifyStdInput` and `verifyStdTx` refuse a SegWit or Taproot input on a network without SegWit, and compare the input script of a nested SegWit input with the push of its program byte for byte.
- `verifyStdTx` looks up the coins once for the whole transaction. It used to walk the list of coins for every input, and to rebuild the list of spent outputs for every Taproot input, so its time grew with the cube of the number of Taproot inputs: 400 of them took 1.6 s and now take 0.14 s.
- `signTx` derives the public keys of its secret keys once for the whole transaction, not once per input. 400 Taproot inputs with 400 keys took 11.7 s and now take 0.2 s.
- `guessTxFee` returns `Either String Word64`. It fails when the fee does not fit in 64 bits, where it used to wrap around: 192 bytes at 2^58 satoshi per byte gave a fee of 0. It also fails for a kind of input or output that cannot exist, such as `InputMulSig 16 16`, whose redeem script would be 547 bytes, or a multisig of 3 of 2.
- `chooseCoins` and `chooseCoinsSink` add amounts as unbounded integers. A target near 2^64 used to wrap around with its fee, so that a coin of 1,000 satoshi "covered" a target of 2^64 - 101. They fail for a kind of input or output that cannot exist, and they stop with an error when the transaction would weigh more than `maxStandardTxWeight`. They keep the sums of the selection as coins are added: selecting 1,400 coins took 0.11 s and now takes under a millisecond.
- `greedyAddSink` adds amounts as unbounded integers as well. `chooseCoinsSink` no longer uses it.
- `mergeTxs` and `mergeTxInput` keep the witness of the transaction. They used to remove it, so a SegWit input that was signed before the multisig signers took their copies lost its signature. `mergeTxs` now answers "Transactions do not match" for copies whose witnesses differ, since it does not merge witnesses. `mergeTxInput` returns `Left` for an input index that one of the transactions does not have. It used to raise an error.
- `hasWitness` looks only at the stacks of the inputs. A witness item in a stack beyond the inputs used to turn the witness format on, which gave bytes with the marker and no witness item, a wrong weight and a wrong witness transaction id. Neither Bitcoin Core nor this library reads those bytes.
- The JSON form of `Tx` requires one witness stack per input, or none.
- `buildAddrTx` refuses an amount above the `maxSatoshi` of the network, as `createrawtransaction` refuses an amount out of range in Bitcoin Core.
- The generators of `Haskoin.Util.Arbitrary.Transaction` draw compressed keys for SegWit signing data, a pay-to-script-hash multisig `InputKind` of at most 15 keys, SegWit and Taproot signing data only on networks that have SegWit, and amounts of which a third are below 10,000 satoshi.
- `fromMnemonic` and `mnemonicToSeed` no longer put words of the sentence or checksum values into their error text. An unknown word is named by its position, as in `fromMnemonic: words 3 and 7 are not in the list`, and a failed checksum is `fromMnemonic: checksum failed`. A sentence typed in capitals used to be echoed whole, and the text of a `Left` ends up in logs.
- `fromMnemonic` and `mnemonicToSeed` do a bounded amount of work on text from an untrusted source. The sentence is split into words before anything is normalised, and a word longer than the eight letters of the longest list word is refused as it is. `mnemonicToSeed` refuses a passphrase whose NFKD form would hold more than 30 combining characters in a row, the limit of the Stream-Safe Text Format of Unicode (UAX #15), which no real text passes. 32 KB of combining characters used to take half a minute, and the time grew with the square of the length. Every sentence and passphrase that was accepted before, other than such a passphrase, gives the same seed. This adds a direct dependency on `unicode-data`, which `unicode-transforms` already used.
- The parser of `MerkleBlock` refuses more hashes than transactions and more flag bytes than the tree can use, before it reads them. A `merkleblock` message used to cost about 95 bytes of memory per flag byte, 1.5 GB for a 16 MB message. Proofs that verify are not affected.
- An empty witness item, and any empty byte string of the wire format, costs one list cell. A `tx` message with four million empty witness items kept 356 MB and now keeps 100 MB, as much as Bitcoin Core.
- `bloomRelevantUpdate` matches a transaction as BIP 37 and `IsRelevantAndUpdate` of Bitcoin Core do: by its hash, by the data of its output scripts, by the outpoints it spends and by the data of its input scripts. It only looked at outputs, so a transaction that spends a watched coin was not matched. Pay-to-pubkey and multisig outputs are told by the shape of the script, as `Solver` does, so a hybrid key or a key that is not on the curve counts. The `Ctx` argument is no longer used.
- The `version`, `timestamp` and `startHeight` fields of `Version` are `Int32`, `Int64` and `Int32`, signed as in Bitcoin Core. A peer that sent version ffffffff appeared to have version 4294967295.
- `validVersion` applies its three conditions independently, as `ContextualCheckBlockHeader` does. It accepted old block versions on networks whose activation heights are not in the order BIP 34, BIP 66, BIP 65, which are Bitcoin Cash regtest and testnet4.
- `chooseBest` keeps the first block when two have the same work, whatever their heights, as Bitcoin Core does. It preferred the higher one.
- `connectBlock` and `connectBlocks` return the stored node of a header that is already in the store, as `AcceptBlockHeader` does in Bitcoin Core. A known header at or below a checkpoint used to be refused as "Rewriting pre-checkpoint chain".
- The memory header store returns a node only for the hash that was asked for. It returned any node whose hash shared the first eight bytes.
- `calcHash` returns `Maybe Hash256` and no longer calls `error` outside the tree. `splitIn` with a length below one returns the list as one chunk and no longer loops. `Hashable BlockNode` hashes the header only, like `Eq`.
- An `addrv2` entry of the Tor v2 network is read whatever its length, since BIP 155 says to ignore such entries, and no longer fails the message. `fromNetworkAddressV2` gives `Nothing` for an IPv6 entry that holds an IPv4-mapped or an OnionCat address. `toNetworkAddressV2` gives a Tor v2 entry for an OnionCat address.
- `getMessage` checks the magic bytes before the command name.
- `bloomCreate` picks the number of hash functions with the integer division of Bitcoin Core.
- `Read MessageCommand` reads what `Show` writes for any bytes.
- `btcRegTest` has a target timespan of one day, as Bitcoin Core regtest, and `btcTest4` pins no BIP 34 block hash, as Bitcoin Core testnet4.
- The reader of `BlockNode` refuses a chain work that is negative or does not fit 256 bits.
- The generators `arbitraryMerkleBlock`, `arbitraryBlock`, `arbitraryBlockNode`, `arbitraryVarInt`, `arbitraryReject`, `arbitrarySendCompact`, `arbitraryCompactBlock` and `arbitraryBlockTxn` cover more cases, and `arbitraryNetworkTx`, `arbitraryNetworkGetBlockTxn` and `arbitraryPositionsUpTo` are new.
- A `TaprootSignature` only holds a hash type that `isTaprootSigHash` accepts. Its constructor is now a pattern that only matches. Build a value with `taprootSignature` or `decodeTaprootSig`; the fields `sig` and `hash` are read as before and cannot be updated. `encodeTaprootSig` used to cut any hash type to one byte, so `0x100` was written as a 65-byte signature ending in `00`, which BIP 341 forbids, and `0x101` as `SIGHASH_ALL`.
- `ScriptPathData` has a new last field, `opaqueScript`: the bytes of the script when they are not a list of opcodes, in which case `script` is empty. `viewTaprootWitness` now reads a script path spend whatever its script bytes are. It used to return `Nothing` for a Tapscript with an `OP_SUCCESSx` opcode followed by bytes that do not decode, and for a leaf of another version, although such spends can be valid. `verifyScriptPathData` takes the leaf hash on the script bytes of the witness, and is `False` for a proof of more than 128 hashes.
- `encodeTaprootWitness` returns `Either String WitnessStack`. It fails for an annex that is empty or does not start with `0x50`, for a proof of more than 128 hashes, and for a leaf version that is odd or is `0x50`. It used to write a witness that reads back as another spend, or that every node refuses.
- `taprootSigHash` fails for an annex that is empty or does not start with `0x50`. No node takes such an item for an annex, so no node computes that digest.
- `data/bip341.json` is the file of the BIPs repository, whose key is `fullySignedTx`.
- `Signer` has a fourth field, `requirePreviousTx`.
- `keySigner` and `xPrvSigner` refuse a SegWit version 0 coin without its previous transaction. Attach the previous transaction, or set `requirePreviousTx = False` to trust the PSBT writer.
- `psbtTransaction` refuses a PSBT with an input that is not final. Use `psbtPartialTransaction` for the old behaviour.
- `decodePsbt` refuses what Bitcoin Core refuses: a key type that is not a compact size in its shortest form, a public key that is not on the curve, a partial signature that is not in the encoding of BIP 66 with a defined sighash byte, a previous transaction that the input does not spend, and a script tree that is not whole.
- `signPsbt` and `finalizePsbt` leave alone an input whose redeem or witness script is not a standard template, instead of failing the whole PSBT.
- `signPsbt` signs only for keys that the signed script names. It adds no signature to a script-hash coin whose script is missing, and signs a Taproot leaf only when its control block commits it to the coin.
- `signPsbt` and `finalizePsbt` refuse an uncompressed key on a SegWit version 0 coin.
- `finalizePsbt` verifies only the signatures of keys the script names, against one digest per input.
- `finalizePsbt` refuses a signature that is not `SIGHASH_ALL` (`SIGHASH_DEFAULT` for Taproot) when the input names no sighash type, and leaves alone a legacy coin known from its witness output only.
- `addInput` and `addOutput` check the map they are given.
- A PSBT error names at most 40 bytes of a key.

### Fixed

- The documentation of the hardened markers, of the depth limit and of `decodeSecKey` no longer describes old behaviour of Bitcoin Core and of the secp256k1 binding. The documentation of `PrivateKey` and `XPrvKey` says that the `Show` instance of the `SecKey` inside them prints the secret.
- The documentation of `TxSignature`, `decodeTxSig` and `decodeInput` lists the rules they apply: strict DER, a low S and a defined hash type, the three signature rules of the relay policy of Bitcoin Core. A signature that only consensus accepts does not decode, so an input of an old block can fail to decode. The documentation also says that a Schnorr signature of Bitcoin Cash does not decode.
- The documentation of `decodeOutput` says that a multisig whose keys are not direct pushes, and a data carrier whose pushes are not the shortest, come back from `encodeOutput` as other bytes, and lists the scripts that the `Solver` of Bitcoin Core classifies and this function does not: a key in hybrid form or off the curve, and `OP_RETURN OP_RESERVED`.
- The documentation of `txSigHash` names `SerializeScriptCode` of Bitcoin Core for the removal of `OP_CODESEPARATOR`, and says that the pushes of the signature are not removed from the script, which `FindAndDelete` does in Bitcoin Core. The documentation of `txSigHashForkId` lists what is not supported on Bitcoin Cash: `SIGHASH_UTXOS`, coins that hold tokens, and Schnorr signatures.
- The documentation of `Address` says that a token-aware CashAddr and its plain form are different values that pay the same script, and that a value built with a constructor or read from the binary form is not checked against a network. The documentation of `textToAddr` says that white space around an address is refused and that some CashAddr kinds decode without being payable. The documentation of `addressToOutput` says that it does not know the network.
- The documentation of `maxMultisigKeys` says that 20 keys fit a bare and a pay-to-witness-script-hash multisig only.
- The documentation of `verifyStdTx` and `verifyStdInput` says what they check and what they do not: they are not a script interpreter, they never answer `True` for an input of the kinds they know that no block can contain, and they answer `False` for some inputs that a block may hold but nodes do not relay.
- The documentation of `SigInput` says that the value of a legacy coin is not committed to by its signature, so that a signer cannot check it without the previous transaction.
- The documentation of `guessTxSize` and `txVirtualSize` says that they do not count signature operations, which Bitcoin Core charges for in a transaction that is dense in them.
- The documentation of `InputKind` gives the ranges of a multisig kind, and that of `buildTx` and `buildAddrTx` says what they do not check.
- `leafHash`, and with it `mastCommitment`, `taprootOutputKey`, `taprootScriptOutput`, `getMerkleProofs` and `verifyScriptPathData`, write the script length of a Taproot leaf as a CompactSize, as BIP 341 defines the tapleaf hash and as `ComputeTapleafHash` does in Bitcoin Core. They wrote a base-128 varint, which is the same byte below 128 only. A leaf script of 128 bytes or more, such as a `multi_a` of four keys, therefore got a leaf hash, an output key and an address that no other software derives, and that leaf could not be spent. **The address of every script tree with such a leaf changes.** Trees whose leaf scripts are all shorter than 128 bytes, and outputs without a tree, are not affected. Coins at an address that version 1.5.1 or earlier made from such a tree can still move by the key path, or by the script path of a leaf shorter than 128 bytes. To rebuild the old output, put the old hash of each long leaf in the tree as a `MASTCommitment`. The old hash is the tagged hash `TapLeaf` of the leaf version, the script length as `Data.Bytes.VarInt.VarInt` of the bytes package, and the script bytes. `taprootOutputKey` and `taprootOutputSecKey` then give the old output key and the secret key of its key path, and `getMerkleProofs` gives the proofs of the short leaves. The long leaves of such an output can never be spent. The test "An output made by versions up to 1.5.1 with a leaf of 128 bytes or more" in `TaprootSpec.hs` has the code.
- `getMerkleProofs` lists the hashes of a proof from the leaf up to the root for a leaf at any depth, as BIP 341 and Bitcoin Core do. From depth 3 the order was wrong, and every node refused the control block built from it. It also hashes each subtree once instead of once per level.
- The JSON form of `XOnlyPubKey` reads the hex of 32 bytes only. It used to read the first 32 bytes of a longer value, so a 33-byte compressed key was taken for another key.
- `tapTreeLeaves` returns `Nothing` for a tree with a leaf deeper than 128, and no longer wraps the depth at 256.
- `xPrvSigner` no longer throws for a derivation path of more than 255 steps. The input stays unsigned.
- `signPsbt` signs a P2SH-P2WPKH coin by the hash of its key, without a derivation record.
- `signPsbt` and `finalizePsbt` use `SIGHASH_ALL` with the fork id flag on Bitcoin Cash when an input names no sighash type.
- `signPsbt` signs a Taproot key path when the record of the internal key lists a leaf.
- The PSBT scripts under `scripts/` run again, against Bitcoin Core 32.1.

## [1.5.1] - 2026-11-04

### Fixed

- `nextAsertWorkRequired` evaluates the aserti3-2d formula at the parent of the new block, with the parent's timestamp and height, as `GetNextASERTWorkRequired` does in Bitcoin Cash Node. It used the new block's own timestamp and height, so the bits it required were wrong for every block that did not come exactly ten minutes after its parent. The bits check that 1.5.0 added to `connectBlocks` turned this into a rejected block on Bitcoin Cash mainnet at height 975899.

## [1.5.0] - 2026-11-03

### Added

- Taproot signing and verification, BIP 341 and BIP 342: `taprootSigHash` computes the digest a Taproot signature signs, for the key path and for a leaf of a script path; `taprootOutputSecKey` tweaks a secret key as `taprootOutputKey` tweaks its public key; `signTx` signs a `SigInput` of a Taproot output by its key path, with a key whose x-only public key is the output key or whose tweak without a script tree is, as a BIP 86 wallet spends, and `signTaprootInput` signs one input; `verifyStdTx` verifies key path spends, and script path spends whose leaf is a single key check. `TaprootSignature`, `encodeTaprootSig` and `decodeTaprootSig` are a Schnorr signature with its hash type, `isTaprootSigHash` tells the hash types a Taproot signature may use, and `sigHashDefault` is the default one. The key path vectors of BIP 341 and the BIP 86 vectors check them.
- The Taproot fields of PSBTs, BIP 371, in `Haskoin.Transaction.Psbt`: `tapKeySig`, `tapScriptSigs`, `tapLeafScripts`, `inputTapDerivations`, `inputTapInternalKey`, `inputTapMerkleRoot`, `outputTapInternalKey`, `outputTapTree` and `outputTapDerivations`, with their inserts. They are checked against the spec when a PSBT is read. `signPsbt` signs a Taproot coin by its key path when the input has its internal key, and by each leaf script that is a single key check; `finalizePsbt` finalizes both. The test vectors of BIP 371 check them.
- `tapTreeLeaves` and `tapTreeFromLeaves` in `Haskoin.Transaction.Taproot` convert a script tree to and from its leaves with their depth, the form of `PSBT_OUT_TAP_TREE`. `encodeControlBlock` and `decodeControlBlock` build and read a control block, which must be 33 bytes plus 32 per node with at most `maxControlBlockNodes` (128) nodes. `leafHash`, `keyParity` and `tapscriptLeafVersion` are exported.
- `txWitnessHash` in `Haskoin.Transaction.Common` is the witness transaction id of BIP 141. `txWeight` and `txVirtualSize` give the weight and the virtual size of a transaction, and `hasWitness` tells whether it has a witness.
- `InputKind` and `OutputKind` in `Haskoin.Transaction.Builder` name the kinds of inputs and outputs: pay-to-public-key, pay-to-public-key-hash with a compressed or an uncompressed key, pay-to-script-hash multisig, the native and nested SegWit kinds, Taproot, pay-to-script-hash of a 256-bit hash, and any other output script by its size. `guessTxWeight`, `guessTxSize` and `guessTxFee` estimate the weight, the virtual size and the fee of a transaction of those kinds, with `inputWeight` and `outputSize` per kind. The guess is an upper bound: it counts 72 bytes per signature, the one-byte empty witness stack of a legacy input in a transaction with a witness, and two bytes for each count of a multisig script above 16.
- `Signer` in `Haskoin.Transaction.Psbt` is a record: `keyOfRecord` gives the key a derivation record names, as before, and `keyOfHash` the key of a public key hash, so that `signPsbt` signs the coins whose keys it holds when the input has no derivation record. `keySigner` provides both, `xPrvSigner` the first.
- Tests for every function of the `Haskoin.Transaction` and `Haskoin.Util` modules, with the key path vectors of BIP 341, the vectors of BIP 86 and BIP 371, and literal sizes, ids and fee estimates.
- `connectBlock` and `connectBlocks` now check that a header carries the difficulty bits the chain requires, as `ContextualCheckBlockHeader` does in Bitcoin Core. `validBlock` takes the required bits as a new argument. Without this check a chain of headers mined at the minimum difficulty was accepted.
- `asertAnchor` finds the anchor block of the aserti3-2d algorithm for the chain that ends at a given block. `mtp` is now the median time past of the block itself, as in Bitcoin Core, instead of its parent's.
- `getVarIntList` and `putVarIntList` in `Haskoin.Network.Common` read and write lists with their `VarInt` count. A count above `maxListSize` (32 MiB, the `MAX_SIZE` of Bitcoin Core) fails the parse instead of wrapping around and reading an empty list. Blocks, Merkle blocks, `getblocks`, `getheaders`, `headers`, `inv`, `getdata`, `notfound` and `addr` messages use them.
- `genesisTx` in `Network` holds the coinbase transaction of the genesis block. `Haskoin.Transaction.Genesis` exports `mainnetGenesisTx`, `testnet4GenesisTx` and `genesisCoinbase`.
- `skipHeight` and `medianTime` are exported from `Haskoin.Block.Headers`.
- Tests for every function of the `Haskoin.Block` modules, with vectors from Bitcoin Core and from mainnet block 100000.

- PSBT version 2 (BIP 370) in `Haskoin.Transaction.Psbt`: a PSBT of version 2 is read and written as its maps, with the unsigned transaction its fields describe and the lock time they determine. The roles take both versions, and version 2 has its constructor (`addInput`, `addOutput`), its updater (`setInputSequence`), the flags of `PSBT_GLOBAL_TX_MODIFIABLE`, which the signer and the combiner keep as the spec and Bitcoin Core do, and conversion between the versions (`withVersion`). The test vectors of BIP 370 and files of Bitcoin Core 32.1 check it.
- `addrToBase58`, `addrToBech32` and `addrToCash` encode an address in one chosen format. `addrToBase58` gives the legacy form of a Bitcoin Cash address.
- Token-aware CashAddr addresses (types 2 and 3) can be paid. `addressToOutput`, `addressHash160` and `addressHash256` treat them like their plain P2PKH, P2SH and P2SH32 counterparts.
- `decodeSecKey` in `Haskoin.Crypto.Keys.Common` builds a secret key from 32 bytes and refuses zero and values at or above the curve order. `fromWif`, `fromMiniKey`, `xPrvImport`, `makeXPrvKey` and the binary form of `PrivateKey` use it. The `secKey` of secp256k1-haskell 1.7.0 only checks the length, so such keys used to import and then crash `derivePubKey` and `signMsg` with an error call.
- Derivation paths accept `h` and `H` as hardened markers, so `m/84h/0h/0h` parses. Bitcoin Core and BIP 380 write `'` or `h`, and BIP 32 writes a subscript H.
- Tests for BIP32 test vectors 4 and 5, for a BIP39 passphrase with accented letters, and for every function of the `Haskoin.Crypto` modules.
- The P2P messages added since 2016: `addrv2` and `sendaddrv2` (BIP 155) with `AddrV2`, `NetworkAddressV2` and conversions from and to `addr` entries; `feefilter` (BIP 133); `sendcmpct`, `cmpctblock`, `getblocktxn` and `blocktxn` (BIP 152) in `Haskoin.Network.CompactBlock`; `getcfilters`, `cfilter`, `getcfheaders`, `cfheaders`, `getcfcheckpt` and `cfcheckpt` (BIP 157) in `Haskoin.Network.BlockFilter`; `wtxidrelay` (BIP 339) and `sendtxrcncl` (BIP 330). The inventory types `InvCompactBlock` and `InvWTx`, and the service bits `nodeCompactFilters`, `nodeNetworkLimited` and `nodeP2PV2`.
- `maxMessageSize` in `Network` bounds the payload `getMessage` reads: 4,000,000 bytes on Bitcoin, as in Bitcoin Core, and twice the block size on Bitcoin Cash.
- `scriptPushData` lists the data elements a script pushes, as `GetOp` does in Bitcoin Core.
- `getVarIntBytes` and `putVarIntBytes` read and write bytes with their count, under the same limit as lists.
- Tests with fixed wire bytes for every message type, the sample `version`, `verack` and `addr` messages of the protocol documentation, and every function of the `Haskoin.Network` modules.
- `pushOpData` gives the data that a push opcode puts on the stack, and `isMinimalPush` tells whether a push is in its shortest encoding, the rule of `CheckMinimalPush` in Bitcoin Core.
- `OP_CHECKSIGADD` is a pattern synonym for opcode 0xba, which `OP_CHECKDATASIG` also names, so a Tapscript can be written with the name of BIP 342.
- `NestedWitnessInput` is the input script of a P2SH-P2WPKH or P2SH-P2WSH output: a push of the witness output script. `decodeInput`, `encodeInput`, `inputAddress` and the signer use it, and `isNestedWitnessInput` tests for it. Such an input used to fail to decode.
- `maxMultisigKeys` is 20, the `MAX_PUBKEYS_PER_MULTISIG` of Bitcoin Core. `decodeOutput` reads a multisig output with 17 to 20 keys, whose counts are one-byte pushes, and `encodeOutput` writes one. Only 16 keys used to be supported.
- `decodePubKey` in `Haskoin.Crypto.Keys.Common` reads a public key from bytes that must hold the key and nothing else.
- Tests for every function of the `Haskoin.Script` modules, with literal vectors from BIP 67, BIP 143, BIP 173 and BIP 341.

### Changed

- `makeSignature`, and with it `signTx`, `signInput` and `signPsbt`, refuse to sign a legacy input with `SIGHASH_SINGLE` when the input has no output at its index. The digest of that case is the constant 1, which commits to nothing, so the signature would spend any other coin of the key wherever the same case comes up. `txSigHash` still computes that digest, as a node must to verify such signatures, and `verifyStdInput` still accepts them. A SegWit input is signed in that case, since the BIP 143 digest commits to the coin.
- `Signer` has a new field, `acceptedSigHashes`: the sighash types it signs with. `keySigner` and `xPrvSigner` set it to `defaultSigHashes`, which are `SIGHASH_DEFAULT` and `SIGHASH_ALL`. `signPsbt` refuses an input that asks for another type, as BIP 174 asks of a signer: the other types leave part of the transaction unsigned, and the PSBT comes from someone else. A PSBT asking for `SIGHASH_NONE` or `SIGHASH_SINGLE` used to be signed as asked. The fork id flag is not compared, since the network decides it.
- `PrivateKey` and `XPrvKey` show their secret as `<redacted>`, and no longer have a `Read` instance; nor does `XKey`. The derived instances printed the key, and for `XPrvKey` the chain code, so a value in a log or an error message gave the coins away. `toWif` and `xPrvExport` write a key out.
- `prvSubKey`, `pubSubKey`, `hardSubKey` and `cycleIndex` throw `DerivationException` for a child index with the hard bit set, like every other failure of a derivation. They used to call `error`.
- A transaction with no inputs whose next byte, the flags of BIP 144, is neither 0x00 nor 0x01 fails to parse with "Unknown transaction optional data", as in Bitcoin Core. Such bytes used to parse as a legacy transaction with no inputs that did not serialize back to the same bytes. A `Tx` string literal must hold the transaction and nothing else, as `DecodeHexTx` requires in Bitcoin Core.
- The documentation of `decodeBase58` and `decodeBase58Check` says that their cost grows with the square of the length and that callers must bound untrusted input. The decoders of the library bound it already.
- `taprootOutputKey` and `taprootScriptOutput` tweak the x-only internal key, as BIP 341 defines the output key. An internal key with an odd y coordinate used to be tweaked as a full point, which gave an output key and an address no other wallet derives from that key, and that a BIP 341 signer could not spend.
- `viewTaprootWitness` reads a witness in the order of BIP 341: the annex last, then the control block, then the script, then the stack. It used to read the control block and the script in the other order, and so decoded no real script path witness. `encodeTaprootWitness` writes the annex only when there is one; it used to append an empty item, which made the witness invalid. The control block of a `ScriptPathData` is a list of digests, and a control block of a wrong length is refused. `KeyPathSpend` carries the annex of a key path spend.
- `signPsbt` applies the checks of the BIP 174 signer. A coin known from `PSBT_IN_WITNESS_UTXO` alone is signed only with a witness signature, since the legacy digest does not commit to the amount; the previous transaction is used first, and a witness output that is not its output is refused. A sighash type no node accepts, or whose fork id flag does not fit the network, is refused instead of signed. A redeem script that does not hash to the coin, or a witness script that does not hash to the witness program, is refused. An input whose coin script is not standard is left alone instead of failing the PSBT.
- `finalizePsbt` takes the `Network` and verifies every signature it uses, against the digest of the coin and the sighash type of the input when it has one, as `PSBTInputSignedAndVerified` does in Bitcoin Core. A signature that does not verify, is not a signature, or uses another sighash type is refused. It used to finalize any bytes stored as a signature.
- `mergeTxs` leaves an input that no transaction signed as it is. It used to crash with `Prelude.head: empty list`.
- `chooseCoins` takes the kinds of the outputs and a fee rate per virtual byte, and estimates the fee from the `coinInputKind` of each coin, a new method of `Coin`. `chooseMSCoins`, `chooseMSCoinsSink`, `guessMSTxFee` and `guessMSSize` are gone, since the kind of input lives on the coin. The old estimate counted every input as pay-to-public-key-hash and charged bytes rather than virtual bytes, so a SegWit wallet overpaid fees by about 60 %.
- `hexToTxHash`, and the `Read`, string and JSON forms of `TxHash` and `OutPoint`, refuse hex that is not exactly 32 bytes. Longer hex used to be accepted with its leading bytes dropped.
- Transaction parsing bounds the counts of inputs, outputs, witness stacks and witness items by `maxListSize`, as `ReadCompactSize` does in Bitcoin Core; a count of 2^64 - 1 used to wrap around and read as zero. A transaction with the witness marker but no witness item is refused ("Superfluous witness record"), as Bitcoin Core refuses it. A transaction whose witness stacks are all empty is serialized without the marker, and `hasWitness` is false for it.
- `verifyStdTx` and `verifyStdInput` take the coins of every input, matched by outpoint, so that Taproot inputs can be verified. A witness on an input whose coin is not a witness program is refused, as `VerifyScript` refuses it in Bitcoin Core, and `verifyStdTx` refuses outputs that spend more than the coins hold.
- `nosigTxHash` removes the witness as well as the input scripts, so that it is the same before and after signing a SegWit input.
- `getBits` raises an error for input shorter than the bits asked, `getList` and `getLengthBytes` refuse a count that does not fit an `Int`, and `unmarshalLazy` returns `Either String a` instead of throwing.
- `setInputSequence` refuses to change the sequence of an input that is signed, since every signature commits to it.
- `WitnessProgram`, `WitnessProgramPKH`, `MAST`, `TaprootWitness` and `ScriptPathData` have `Show` and `Eq` instances.
- The package requires secp256k1-haskell 2.0.0, whose `normalizeSig` is total. `verifyHashSig` normalises the signature with it, and `isCanonicalHalfOrder` is its `isLowS`.
- `buildMerkleRoot` returns `Either String MerkleRoot`. It fails for an empty list, which used to crash, and for a mutated tree in which two sibling nodes are identical (CVE-2012-2459). `extractMatches` rejects such a tree too, as `CPartialMerkleTree::TraverseAndExtract` does in Bitcoin Core, and reports why a partial tree is malformed.
- `buildMerkleRoot`, `buildPartialMerkle` and `calcHash` build the tree in linear time instead of quadratic. `decodeMerkleFlags` is linear too; it took a minute for 100 KB of flags, which a peer could send in a `merkleblock` message.
- `genesisBlock` no longer takes a `Ctx` and returns the right coinbase for every network. Bitcoin testnet4 has its own genesis coinbase, so `genesisBlock btcTest4` used to return a block whose transactions did not match its header.
- The `merkleroot` field of the JSON form of `BlockHeader` is in display order, like `prevblock` and the `getblockheader` RPC call of Bitcoin Core. It was in internal byte order.
- `hexToBlockHash` and the JSON parser of `BlockHeader` reject a hash that is not exactly 32 bytes. They used to accept longer input and drop the leading bytes.
- `computeAsertBits` takes the proof-of-work limit of the network as its first argument instead of using the mainnet limit.
- `connectBlocks` adds each header to the store as it passes, so a batch with a bad header keeps the headers before it and makes the last of them the best block when it has the most work.
- `Ord BlockNode` compares the height and then the header, so that it agrees with `Eq`, which compares the header.
- `appendBlocks` dates every block one target spacing after its parent, so the chains it mines pass the median time past rule.
- `blockLocatorNodes` steps back like `LocatorEntries` in Bitcoin Core and lists the genesis block once.
- `encodeCompact` raises an error for a number wider than 255 bytes instead of wrapping the exponent.
- `traverseAndBuild` and `traverseAndExtract` are no longer exported.
- `getMessage` consumes exactly one message. It used to leave the payload in the stream and let the payload parser read past the declared length, so bytes outside the checksum could end up in a message. It now checks the magic before reading the payload, refuses a payload above `maxMessageSize`, and accepts a payload on message types that carry none, as Bitcoin Core does.
- `VarInt` refuses an encoding longer than the value needs, as `ReadCompactSize` does in Bitcoin Core. A transaction with such an encoding used to parse and re-serialize to different bytes. `VarString` refuses a count above `maxListSize`.
- `MessageCommand` refuses a name with a byte outside printable ASCII or with a byte other than NUL after it, as Bitcoin Core does, and serializing a name longer than twelve bytes is an error instead of a silent truncation.
- The `extra` field of `Reject` is a `Maybe Hash256`. It was a `ByteString` that only round-tripped when empty or 32 bytes long.
- `Version` refuses a user agent longer than 256 bytes, as Bitcoin Core does.
- `BloomFilter` refuses a filter above 36000 bytes or 50 hash functions when parsing, as Bitcoin Core refuses such a `filterload`, and reads its bytes in one go instead of one at a time. `FilterAdd` refuses an element above 520 bytes. `BloomFlags` reads only the two low bits of its byte, as Bitcoin Core does.
- `bloomRelevantUpdate` matches the data pushed by every output script, standard or not, and inserts outpoints according to the flags, as `IsRelevantAndUpdate` does in Bitcoin Core. It used to raise an error for any transaction with a non-standard output, and for a matching output that was not pay-to-pubkey or pay-to-multisig under `BloomUpdateP2PubKeyOnly`. It returns `Just` the filter whenever an output matches, unchanged under `BloomUpdateNone`.
- `bloomInsert` and `bloomContains` treat a filter with zero hash functions as matching everything, as Bitcoin Core does. `bloomInsert` used to loop over 2^32 hash functions and `bloomContains` used to answer `False`. `bloomCreate` gives zero hash functions for zero elements.
- `bip34Block` in `Network` is split into `bip34Height` and `bip34Hash`, the hash being optional. `btcRegTest` activates BIP34, BIP65 and BIP66 at height 1, as Bitcoin Core regtest does; it had the heights of Bitcoin Cash Node regtest. `bchRegTest` has the 32 MB block size of Bitcoin Cash Node.
- `arbitraryBloomFilter` generates a `BloomFilter` with random bits instead of a tuple.
- Replace the PSBT module with `Haskoin.Transaction.Psbt`, which keeps every field of a PSBT, known or not, writes maps with their keys in order as Bitcoin Core does, refuses what breaks BIP 174 (duplicate keys, keys out of shape, bytes after the last map, other versions), and reads and writes the global xpub and proprietary fields. It still creates, combines, signs, finalizes and extracts. The `Haskoin.Transaction.Partial` module and its types are gone.
- `pubKeyWitnessAddr` and `pubKeyCompatWitnessAddr` now return `Maybe Address` and refuse uncompressed keys. BIP 143 makes witness spends with uncompressed keys non-standard, so coins sent to such an address could not be spent through the normal network.
- The `WitnessAddress` and `CashAddress` constructors are now patterns that can only match. Build these addresses with `witnessAddress` and `cashAddress`, which validate the version and payload and return the dedicated constructor when one exists. Every address now has a single representation, so equal addresses compare equal.
- `outputAddress` and `scriptToAddress` no longer report the P2PKH address of the key for a pay-to-public-key output. Such coins cannot be spent with the P2PKH input script, so the address was misleading.
- `convertBits` in `Haskoin.Util.Helpers` returns `Maybe [Word]` and fails on padding bits that are not zero, or that are wide enough to hold a whole input digit, when padding is not allowed.
- JSON encoding of an address that has no text form on the given network now fails with an error instead of writing `null`.
- `mnemonicToSeed` NFKD-normalises the sentence and the passphrase, as BIP39 requires and as Trezor, Electrum, python-mnemonic and bitcoinjs do. A passphrase with accented letters used to give a seed that no other wallet derives, so the funds could not be restored elsewhere. `fromMnemonic` normalises the sentence before looking up its words. This adds a dependency on `unicode-transforms`.
- `toMnemonic` accepts 16 to 32 bytes of entropy and `fromMnemonic` accepts sentences of 12, 15, 18, 21 or 24 words, the sizes BIP39 allows. Entropy of 4 to 12 bytes and of 36 to 64 bytes, and sentences of 3 to 9 and 27 to 48 words, were accepted before, and no other wallet reads them. A word that is not in the list is reported with the `fromMnemonic:` prefix.
- `xPrvImport` and `xPubImport` require a payload of exactly 78 bytes, as Bitcoin Core does. Trailing bytes and an uncompressed public key used to be accepted. They also refuse a key at depth 0 whose parent fingerprint or index is not zero, as BIP32 test vector 5 requires.
- `fromWif` refuses strings longer than 52 characters, and `xPrvImport` and `xPubImport` strings longer than 112, before decoding them. No valid key is longer, and the time to decode Base58 grows with the square of the length.
- `prvSubKey`, `pubSubKey` and `hardSubKey` throw `DerivationException` when the parent is at depth 255. The depth of the child used to wrap around to 0.
- Parsing a derivation path reads each index as an unbounded integer and accepts decimal digits only. `m/4294967296` used to wrap around to `m/0`, and hex, parenthesised and signed numbers were accepted.
- The JSON form of `Sig` is decoded with `decodeStrictSig`, like the binary form, so a high-S signature is refused by both.
- The `Read` instances of `Hash160`, `Hash256` and `Hash512`, and `textToFingerprint`, refuse hex of the wrong length, as the string literal instances already did. A two-byte hash could be read and then crash `signHash`.
- `encodeOutput` returns `Either String Script`. It fails for a `PayMulSig` whose required count is not between 1 and its number of keys or that has more than 20 keys, and for a `PayWitness` whose version is 0 or above 16 or whose program is not 2 to 40 bytes long. Those values used to crash with an `error` call. `marshalPut` still fails with an `error` call for them, since it cannot report a failure.
- `txSigHash` and `txSigHashForkId` return `Either String Hash256`. They fail for an input index the transaction does not have. With `SIGHASH_ALL`, `txSigHash` used to return a digest over the transaction without any script code for such an index, and crash for the other hash types. `makeSignature` and `makeSigHash` return `Either` too.
- On a network with a fork id, `txSigHash` requires the `SIGHASH_FORKID` flag and `decodeTxSig` rejects a signature without it. `makeSignature` sets the flag, so `signTx bch` with a plain `sigHashAll` produces a signature the network accepts. It used to sign the legacy digest, which Bitcoin Cash has rejected since 2017.
- `isSigHashUnknown` is the test of `IsDefinedHashtypeSignature` in Bitcoin Core: after masking the `SIGHASH_ANYONECANPAY` and `SIGHASH_FORKID` bits, the hash type byte must be 1, 2 or 3. A byte such as 0x21 used to pass and be signed, although every node rejects it under `STRICTENC`.
- `opPushData` gives the minimal encoding of BIP 62: `OP_0` for the empty string, `OP_1` to `OP_16` for one byte from 1 to 16 and `OP_1NEGATE` for the byte 0x81. The empty push used to be an `OP_PUSHDATA` that serialized to the byte of `OP_0` but was not equal to it.
- `DataCarrier` holds the data of every push after `OP_RETURN`, as a list, since `TxoutType::NULL_DATA` of Bitcoin Core is `OP_RETURN` followed by any pushes. A bare `OP_RETURN`, several pushes and an empty push used to be "Non-standard output".
- `intToScriptOp` returns `Either String ScriptOp` instead of crashing outside 1 to 16. `scriptOpToInt` no longer serializes its argument, so it cannot crash on an `OP_PUSHDATA` whose payload does not fit its type.
- `sortMulSig` returns any output that is not a multisig unchanged instead of crashing.
- `decodeInput` reads the input of a pay-to-script-hash output as its redeem script requires. A multisig template with the redeem script and no signature yet, `OP_0 <redeem>`, is a `SpendMulSig []`, which `mergeTxs` used to reject. An input that does not fit its redeem script fails.
- The generators of `Haskoin.Util.Arbitrary.Script` produce pushes of every `PushDataType`, pushes that are not minimal, multisig outputs of up to 20 keys, data carriers with any number of pushes, nested witness inputs, and, on networks with a fork id, only hash types with the flag.

### Fixed

- A block whose timestamp equals the median time past of its parent is rejected, as in Bitcoin Core. It used to be accepted.
- `connectBlocks` keeps the block that was seen first as the best block when a competing block has the same work and height, as `connectBlock` and Bitcoin Core do. It used to switch the best block to every competitor.
- `calcNextWork` and `computeTarget` measure the time span of a retarget period as a signed number. A period whose last block is dated before its first block used to wrap around to four times the target timespan instead of being limited to a quarter.
- `headerWork` returns zero for bits that are negative, overflow or encode a zero target, like `GetBlockProof` in Bitcoin Core. It used to divide by zero for bits `0x03800001`.
- The block version is compared as a signed number, as in Bitcoin Core, so versions with the top bit set are rejected once BIP34 is active.
- The Bitcoin Cash difficulty algorithms follow Bitcoin Cash Node: the minimum-difficulty rule of test networks applies to the ASERT algorithm and no longer applies to the EDA and DAA algorithms on mainnet, the EDA returns the bits of the last block without minimum difficulty on test networks, `getSuitableBlock` picks the same block as Bitcoin Cash Node when timestamps are equal, `computeTarget` no longer overshoots by one, the ASERT anchor is the first block whose own median time past reaches the activation time, and regtest never retargets.
- A PSBT of another version is refused by its version. The unsigned transaction was looked for first, and a PSBT of version 2 holds none.
- `addressBytes` returned a length-prefixed value for a generic CashAddr instead of the raw hash.
- Base58, Bech32 and CashAddr decoders accepted non-ASCII look-alike characters. Base58 truncated code points to one byte and Bech32 used Unicode case folding. All three now accept ASCII only, as the specifications require.
- `cashAddrDecode` accepted mixed-case strings, which the CashAddr specification rejects.
- CashAddr decoding accepted non-canonical strings whose padding bits were not zero, or that carried an extra group of padding, so several strings could stand for the same address.
- `textToAddr` decoded Base58 input of any length, with a cost growing with the square of the length. Strings longer than any valid address are now rejected first.
- Binary deserialization of an address now validates the witness version, the CashAddr type and the payload length, and checks the length prefix before converting it to an `Int`. Previously an invalid value could be read and later crash `addressToScript`.
- The Bech32 and bit conversion accumulators are masked so that they cannot overflow on long inputs.
- `encodeOutput` had no case for `PayScript32Hash` and crashed on it, so a P2SH32 address could not be turned into a script.
- The P2WSH test generator produced P2WPKH addresses.
- `fromWif` threw an exception on a Base58Check string with an empty payload, such as `3QJmnh`, also through the JSON parser of `PrivateKey`. It returns `Nothing` now.
- The JSON parser of `PublicKey` accepted bytes after the key.
- `decodeOutput` matches the output templates on their exact bytes, as Bitcoin Core does. A script that wrote the hash of a P2PKH, P2SH, P2SH32 or witness output with `OP_PUSHDATA1` or a longer push used to decode as that output and give its address. By consensus such a script is not a P2SH or witness output at all, and anyone can spend it, so a wallet could credit a payment to its address that was not one.
- A public key pushed in a script or a witness must fill its push. A 65-byte item that starts with 0x02 or 0x03 used to parse as the 33-byte key it starts with, so `decodeOutput`, `decodeInput` and the witness decoders reported a key the script did not hold, and `verifyStdTx` accepted a P2PKH or P2WPKH spend whose key item carried 32 extra bytes, which no node accepts.
- `verifyStdInput` returns `False` for an input index the transaction does not have, and `parseExistingSigs` reads no witness signatures when the witness list is shorter than the input index. Both used to crash.

## [1.4.0] - 2026-10-31

### Added

- Bitcoin testnet4 network (`btctest4`) with the BIP94 block storm and time warp rules.

### Changed

- Update DNS seeds to match Bitcoin Core and Bitcoin Cash Node. Drop the Bitcoin ABC seeds, which now serve eCash.
- This package now requires base16 2.0 and secp256k1-haskell 0.7.

### Fixed

- Compute the difficulty retarget in `nextPowWorkRequired` and `nextEdaWorkRequired`, which never reached their retarget branches.
- Fix the Bitcoin Cash DAA activation height, which had a typo (404031 instead of 504032).
- Start the DAA one block later on Bitcoin Cash testnet and testnet4, to match Bitcoin Cash Node.
- Fix the Bitcoin Cash ASERT half-life, which must be two days.

## [1.3.0] - 2026-08-12

### Changed

- Make script and address parsing more strict.
- Use smart constructors for addresses to avoid inconsistent or incorrect represtentations.

### Fixed

- Support Bitcoin Cash 256-bit pay-to-script-hash scripts and addresses.
- Make addresses of incorrect length invalid.
- Avoid decoding scripts as standard when hash or public key length incorrect.
- Fix secp256 library function names.

## [1.2.2] - 2025-05-08

### Changed

- Standardize author name and correct README link.

## [1.2.1] - 2025-05-08

### Changed

- New home in github.com/jprupp rather than github.com/haskoin.

## [1.2.0] - 2023-07-23

### Changed

- Move from `cryptonite` to `crypton` for now.

## [1.1.0] - 2023-03-14

### Changed

- Update upstream dependencies & LTS Haskell.

## [1.0.4] - 2023-10-09

### Changed

- Export the BIP39 word list
- Add new BIP39 test vectors

## [1.0.3] - 2023-09-02

### Changed

- New dependency on data-default
- Renamed some arbitrary (test) functions for clarity
- Reworked the identity testing tool to include Marshal and MarshalJSON classes

## [1.0.2] - 2023-08-04

### Fixed

- Text files needed for testing now in tarball.

## [1.0.1] - 2023-08-03

### Changed

- Do not use alternative monad for Either String values.

## [1.0.0] - 2023-07-28

### Changed

- Shorten all field names allow duplicates, using DuplicateRecordFields extension.
- Use OverloadedRecordDot language extension and syntax.
- Use explicit context object from secp256k1-haskell library.
- Unify serialization into custom Marhsal and MarshalJSON classes.
- Use ormolu for formatting.
- Simplify module organisation.
- Strongly break backwards compatibility.

## [0.22.0] - 2023-06-28

### Changed

- Upgrade to lastest secp256k1 and base16 packages.

## [0.21.2] - 2022-04-13

### Changed

- Serialisation test now works for both strict and lazy bytestrings.

## [0.21.1] - 2021-12-13

### Changed

- Make Base58 faster.

## [0.21.0] - 2022-11-23

### Added

- BCH Testnet4 support.

### Changed

- Fix inconsistent serialization/deserialization issues.

### Fixed

- Makes `finalScriptWitness` field encoding conform to bitcoin core.
- Fixes bug in `finalizeTransaction`

### Added

- Signing support for PSBTs
- Helper function for merging PSBTs
- More PSBT tests
- Partial support for taproot

## [0.20.5] - 2021-09-13

### Added

- Support Bech32m address format for Taproot.

## [0.20.4] - 2021-06-08

### Fixed

- Add missing case for witness version.

## [0.20.3] - 2021-05-17

### Fixed

- Allow unknown inv types.

## [0.20.2] - 2021-05-17

### Fixed

- Allow unknown messages of zero length.

## [0.20.1] - 2021-05-14

### Fixed

- Correct case where binary search returned the wrong element.

## [0.20.0] - 2021-02-22

### Chaged

- Use bytes instead of binary or cereal.

## [0.19.0] - 2021-01-25

### Added

- Hashable instances for extended keys.

### Changed

- Mnemonic passphrases now `Text` instead of `ByteString`.

### Fixed

- Tests now pass for witness addresses.

## [0.18.0] - 2020-12-10

### Added

- Support SegWit addresses with version other than 0.

## [0.17.6] - 2020-12-07

### Added

- Serialize instances for `XPubKey` and `XPrvKey`.

## [0.17.5] - 2020-12-03

### Fixed

- Handle special case in block header binary search function.

## [0.17.4] - 2020-12-03

### Fixed

- Bounds check too restrictive in block header binary search function.

## [0.17.3] - 2020-11-17

### Changed

- Reduce minimum version of text package dependency.

## [0.17.2] - 2020-11-17

### Changed

- Update lists of seeds for all networks.

## [0.17.1] - 2020-11-02

### Changed

- Use the C-preprocessor to handle versions of `base16-bytestring`

## [0.17.0] - 2020-10-21

### Added

- Support for Bitcoin Cash November 2020 hard fork.
- Functions to find block headers matching arbitrary sorted attributes.

### Removed

- GenesisNode constructor for BlockNode type.

## [0.15.0] - 2020-07-23

### Added

- Add more test vectors

### Changed

- stringToAddr renamed to textToAddr
- Move ScriptOutput to Standard.hs
- Move WIF encoding/decoding to Keys.hs
- (breaking) rename `OP_NOP2` and `OP_NOP3` to `OP_CHECKLOCKTIMEVERIFY` and `OP_CHECKSEQUENCEVERIFY` resp.
- Update to latest secp256k1 bindings.

## [0.14.1] - 2020-06-14

### Fixed

- Correct some Bitcoin Cash Testnet3 seeds.
- Add helpers for writing Data.Serialize and Data.Aeson identity tests

## [0.14.0] - 2020-06-14

### Changed

- Expose all modules for tests.
- Tests depend on library instead of having access to its source code.
- Use MIT license.
- Update seeds.
- Bump secp256k1-haskell dependency.

## [0.13.6] - 2020-06-05

### Changed

- Expose the Arbitrary test instances under Haskoin.Util.Arbitrary

## [0.13.5] - 2020-05-16

### Changed

- Provide meaningful JSON instances for most types.

## [0.13.4] - 2020-05-14

### Added

- Support for Bitcoin Cash May 2020 hard fork.

## [0.13.3] - 2020-05-08

### Changed

- Improve code and documentation organisation.

## [0.13.2] - 2020-05-08

### Changed

- Move all packages from Network.Haskoin namespace to Haskoin namespace.
- Expose all top-level modules directly.

## [0.13.1] - 2020-05-06

### Changed

- Faster JSON serialization.

## [0.13.0] - 2020-05-06

### Changed

- Consolidate all modules in Haskoin module.

### Removed

- Deprecate Network.Haskoin namespace.
- Hide QuickCheck generators in test suite.

## [0.12.0] - 2020-04-10

### Added

- Support for signing segwit transactions.
- High-level representation of segwit v0 data and auxilliary functions.

### Changed

- Adds handling of segwit signing parameters to transaction signing code.

## [0.10.1] - 2020-02-08

### Added

- Lower bound versions for some dependencies.

## [0.10.0] - 2020-01-15

### Added

- DeepSeq instances for all data types.

### Changed

- There is no `SockAddr` inside `NetworkAddress` anymore.

## [0.9.8] - 2020-01-01

### Added

- Ord instance for `DerivPathI`

## [0.9.7] - 2019-12-04

### Added

- JSON encoding/decoding for blocks.

### Fixed

- Fix lowercase HRP test for Bech32.

## [0.9.6] - 2019-10-29

### Added

- `bloomRelevantUpdate` implementation for Bloom filters (thanks to @IlyasRidhuan).

### Fixed

- Fix for Bech32 encoding (thanks to @pavel-main).

## [0.9.5] - 2019-10-23

### Added

- Expose functions added in 0.9.4.

## [0.9.4] - 2019-10-23

### Added

- Support for (P2SH-)P2WPKH addresses derived from extended keys.

### Changed

- Change names of backwards-compatible P2SH-P2WPKH functions from 0.9.3.

## [0.9.3] - 2019-10-22

### Added

- Some support for P2WPKH-over-P2SH addresses.

## [0.9.2] - 2019-10-09

### Removed

- Disable unnecessary `-O2` optimisation added in previous version.

### Added

- Allow decoding unknown P2P messages.

## [0.9.1] - 2019-10-02

### Added

- Add a function to produce a structured signature over a transaction.
- Enable `-O2` optimisations.

## [0.9.0] - 2019-04-12

### Changed

- Address conversion to string now defined for all inputs.

## [0.8.4] - 2018-12-05

### Added

- Add reward computation to block functions.
- Add PSBT BIP-174 types and functions.

## [0.8.3] - 2018-12-04

### Added

- Add reward halving interval parameter to network constants.

## [0.8.2] - 2018-11-06

### Added

- Recognize `OP_CHECKDATASIG` and `OP_CHECKDATASIGVERIFY` opcodes.

## [0.8.1] - 2018-10-13

### Added

- Add instances of `Hashable` and `Generic` where possible.

## [0.8.0] - 2018-10-13

### Removed

- Remove `deepseq` dependency.
- Remove network constant reference from address and extended keys.

## [0.7.0] - 2018-10-13

### Added

- Add `Serialize` instance for network constants.
- Add `Serialize` instance for addresses that includes network constants.

### Changed

- Move functions related to addresses from `Script` to `Address` module.

## [0.6.1] - 2018-10-09

### Added

- Compatibility with latest GHC and base.

### Changed

- Update minimum base to 4.9.

## [0.6.0] - 2018-10-08

### Changed

- Force initialization of addresses through smart constructor.
- Assume addresses are always valid when instantiated in code.
- Allow to provide unwrapped private keys to transaction signing functions.

## [0.5.2] - 2018-09-10

### Changed

- Make dependencies more specific.

## [0.5.1] - 2018-09-10

### Changed

- Remove some unneeded dependencies from `stack.yaml`.
- Change `secp256k1` dependency to `secp256k1-haskell`.

## [0.5.0] - 2018-09-09

### Added

- Support for Bitcoin Cash network block sychronization.
- Support for Bitcoin Cash signatures.
- Initial work on SegWit support.
- New version of `secp256k1` bindings.
- Block header validation.
- Support for RegTest networks on Bitcoin and Bitcoin Cash.
- Support for Bitcoin Cash Testnet3 Network.
- Support for new Haskoin Wallet.
- Minikey decoding for Casascius coins.
- New tests for various networks and new features.
- Added `CHANGELOG.md` file.
- Support for SegWit addresses.
- Support for CashAddr addresses.

### Changed

- Use of hpack `package.yaml` file to auto-generate Cabal file.
- Removal of dependency version limits, relying on `stack.yaml` instead.
- Tests moved to `hspec`.
- New documentation.
- Updated `.gitignore`.
- Renamed network constants to use same style for BTC and BCH.
- Network constants must be passed explicitly.
- Target LTS Haskell 12.9.

### Removed

- Removed `.stylish-haskell.yaml` files.
- Removed old `haskoin-node` and `haskoin-wallet` packages from main repository.
- Removed support for non-strict signatures and related tests.
- Removed script evaluator and related tests.
