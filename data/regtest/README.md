# The files of a regtest node of Bitcoin Core

A small chain as a Bitcoin Core node wrote it to disk, and the same chain
as that node describes it by RPC. `test/Haskoin/Validation/NodeFiles/`
reads the files with `Haskoin.Validation.NodeFiles` and builds the map of
the chain with `Haskoin.Validation.NodeFiles.ChainMap`, and compares them
with the description.

The data comes from the folder `test/data/regtest` of haskoin-indexer
(MIT, Haskoin Developers), made there by its script `generate.py` with
**Bitcoin Core v32.1.0** on regtest. The block files, the undo files,
`xor.dat` and `files.json` are copied unchanged. `chain.json` and
`stale.json` keep, of each block, only the fields that the specs here
read: `height`, `hash`, `previous`, `header`, `tx_count`, and `connected`
in `stale.json`. The script, the transactions and the outputs of each
block are in haskoin-indexer; run its `generate.py` to make the data
again.

## The files

| File | Content |
|---|---|
| `blocks/xor.dat` | the 8-byte key that masks the files below |
| `blocks/blk00000.dat` to `blk00004.dat` | the 5 block files, byte for byte |
| `blocks/rev00000.dat` to `rev00004.dat` | the 5 undo files; `rev00004.dat` is cut, see below |
| `chain.json` | the 241 blocks of the main chain, heights 0 to 240 |
| `stale.json` | the 9 blocks that are in the block files and not in the main chain |
| `files.json` | where each block and each undo record is in the files |

The undo files have 246 records: one for each block that the node
connected, but the first block of the chain.

## What is not as on a mainnet node

- The node ran with `-fastprune`, which starts a new block file at 64 KiB
  (128 MiB without it), so that the chain is in five files.
- `rev00004.dat` is cut: the node left it at 1,048,576 bytes, 533 bytes of
  records and then zeros it had reserved. The zeros are removed
  (`files.json` gives their count as `zeros_cut`). `blk00004.dat` keeps
  its 12,958 reserved zero bytes. The reserved bytes are zero on disk: the
  node does not mask them.
- The key of `xor.dat` is random, not zeros.

## The JSON files

A hash is in hex, in the byte order that the node prints. A block of
`chain.json` or `stale.json`:

    {"height": 121, "hash": "31ea…", "previous": "258b…", "header": "0000…", "tx_count": 2}

`previous` is null at height 0, `header` holds the 80 bytes of the header.
A block of `stale.json` also has `connected`: whether the node connected
it and then replaced it (true), or stored it and never connected it
(false, and it has no undo record).

`files.json` gives, for each block file, the `offset`, `size` and `hash`
of each block, and for each undo file the `offset`, `size`, `checksum` and
`block` (the hash of its block) of each record. `offset` is that of the
first byte of the block or of the undo data; the 8 bytes of the magic and
the length are just before it. `size` does not count the checksum.

## Where each case is

| Heights | Case |
|---|---|
| 0 | the first block; no undo record |
| 30 to 32, 60 to 65, 214 to 217 | blocks that came out of height order; a block file holds them as they came, an undo file in height order |
| 128 to 131 | 131 came first, in `blk00001.dat`; 130, 129, 128 then in `blk00002.dat`, so the record of 131 is in `rev00001.dat` |
| 40, 41 | block 40 connected, replaced by stale 40 and 41 (a reorganisation of depth 1), then back with 41 and 42 (depth 2) |
| 50, 51 | two stale blocks that came when the chain was at 52: never connected |
| 205 to 208 | three blocks with transactions connected, then replaced by four (depth 3) |
| 210, 211 | a block with a transaction connected, then replaced by two (depth 1) |
| 212 | a stale block with two transactions that came when the chain was at 213: never connected |

Block 40 and stale block 40 have the same parent and spend nothing, so
their undo records are the same bytes, checksum included; so are those of
block 210 and stale block 210, whose transaction spends the same output
another way. Stale block 50, never connected, has a coinbase only and the
parent of block 50: the record of block 50 is right for it too.

| File | Blocks, in the order of the file |
|---|---|
| `blk00000.dat` | 0 to 29; 32, 31, 30; 33 to 40; 40 stale, 41 stale; 41 to 52; 50 stale, 51 stale; 53 to 59; 61, 60, 65, 63, 64, 62; 66 to 127 |
| `blk00001.dat` | 131 |
| `blk00002.dat` | 130, 129, 128; 132 to 149 |
| `blk00003.dat` | 150 to 204; 205 to 207 stale; 205 to 209; 210 stale; 210 to 213; 212 stale; 217, 215, 216, 214; 218 to 227 |
| `blk00004.dat` | 228 to 240, then 12,958 zero bytes |

| File | Undo records, in the order of the file |
|---|---|
| `rev00000.dat` | 1 to 40; 40 stale, 41 stale; 41 to 127 |
| `rev00001.dat` | 131 |
| `rev00002.dat` | 128 to 130; 132 to 149 |
| `rev00003.dat` | 150 to 204; 205 to 207 stale; 205 to 209; 210 stale; 210 to 227 |
| `rev00004.dat` | 228 to 240 |
