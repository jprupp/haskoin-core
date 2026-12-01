#!/usr/bin/env python3
"""Fetch Bitcoin mainnet blocks and every output they spend, for the tests
of the validation of a whole block (test/Haskoin/Validation/BitcoinCore/
MainnetSpec.hs).

Usage: scripts/fetch-core-blocks.py HEIGHT [HEIGHT ...] > data/core_mainnet_blocks.json

The data comes from the public REST interface of mempool.space (Esplora).
Nothing but the heights and the ids of blocks and transactions is sent, with
a generic User-Agent.

The output is a JSON list with one object for each block:

  height     the height of the block
  hash       its hash
  parentMtp  the median time past of its parent, which lock times are
             compared with
  mtps       the median time past of each block at a height that a relative
             lock time in seconds of the block needs (BIP 68), by height
  block      the block, in hexadecimal, as the node serializes it
  spent      for each input of each transaction but the coinbase, in the
             order of the block: [value, output script in hexadecimal,
             height of the block that made it, whether a coinbase made it],
             or null for an output that a transaction of the same block made
"""

import json
import sys
import time
import urllib.error
import urllib.request

API = "https://mempool.space/api"
AGENT = "block-fetch/1.0"


def fetch(path, raw=False):
    """GET a path of the API, again after a pause when it is refused."""
    for attempt in range(8):
        request = urllib.request.Request(API + path, headers={"User-Agent": AGENT})
        try:
            with urllib.request.urlopen(request, timeout=60) as answer:
                body = answer.read()
            time.sleep(0.15)
            if raw:
                return body
            return json.loads(body)
        except (urllib.error.URLError, TimeoutError) as e:
            print(f"retry {path}: {e}", file=sys.stderr)
            time.sleep(2 * (attempt + 1))
    raise RuntimeError("cannot fetch " + path)


def block_mtp(height, cache):
    """The median time past of the block at a height."""
    if height not in cache:
        block_hash = fetch(f"/block-height/{height}", raw=True).decode()
        cache[height] = fetch(f"/block/{block_hash}")["mediantime"]
    return cache[height]


def one_block(height, mtp_cache):
    block_hash = fetch(f"/block-height/{height}", raw=True).decode()
    info = fetch(f"/block/{block_hash}")
    parent = fetch(f"/block/{info['previousblockhash']}")
    raw = fetch(f"/block/{block_hash}/raw", raw=True)
    txs = []
    for start in range(0, info["tx_count"], 25):
        txs.extend(fetch(f"/block/{block_hash}/txs/{start}"))
    in_block = {tx["txid"] for tx in txs}
    funding = {}
    spent = []
    mtps = {}
    for tx in txs:
        for vin in tx["vin"]:
            if vin.get("is_coinbase"):
                continue
            if vin["txid"] in in_block:
                spent.append(None)
                continue
            if vin["txid"] not in funding:
                prev = fetch(f"/tx/{vin['txid']}")
                funding[vin["txid"]] = (
                    prev["status"]["block_height"],
                    bool(prev["vin"][0].get("is_coinbase")),
                )
            coin_height, coinbase = funding[vin["txid"]]
            out = vin["prevout"]
            spent.append([out["value"], out["scriptpubkey"], coin_height, coinbase])
            # A relative lock time in seconds counts from the median time
            # past of the block before the one of the coin (BIP 68)
            seq = vin["sequence"]
            if tx["version"] >= 2 and seq & (1 << 31) == 0 and seq & (1 << 22):
                h = max(coin_height - 1, 0)
                mtps[str(h)] = block_mtp(h, mtp_cache)
    return {
        "height": height,
        "hash": block_hash,
        "parentMtp": parent["mediantime"],
        "mtps": mtps,
        "block": raw.hex(),
        "spent": spent,
    }


def main():
    heights = [int(h) for h in sys.argv[1:]]
    if not heights:
        print(__doc__, file=sys.stderr)
        sys.exit(1)
    cache = {}
    blocks = []
    for h in heights:
        print(f"block {h}", file=sys.stderr)
        blocks.append(one_block(h, cache))
    json.dump(blocks, sys.stdout, separators=(",", ":"))
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
