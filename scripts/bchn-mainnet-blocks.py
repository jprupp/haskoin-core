#!/usr/bin/env python3
"""Real blocks of the Bitcoin Cash main network for the tests of validation.

Reads a public Haskoin Store (https://api.haskoin.com/bch, or the one named
by --api) with a generic User-Agent, and sends nothing but the heights and
ids it asks for. Three commands:

  pick FROM TO [--max-size N]
      List the blocks between two heights of at most N bytes, with how many
      of their transactions hold tokens and how many of their inputs carry
      a Schnorr signature, to choose blocks worth shipping.

  fetch OUT H [H ...]
      Write to OUT (JSON) each block at the heights given, as hex, with
      every output its transactions spend (hex of the output as it is
      written in a transaction, token prefix included), the height of the
      block that made it and whether a coinbase made it, the median time
      past of its parent, and the state of ABLA after its parent. The test of
      Haskoin.Validation.BitcoinCashNode.MainnetSpec reads it.

  sizes FROM TO [--dump FILE]
      The largest block between two heights, and how many are over the
      size at which the adaptive block size limit (ABLA) starts to grow
      on the main network: 16 MB / 1.5 = 10,666,667 bytes. With --dump,
      write "height size" for each block to FILE: the states of ABLA in
      data/bchn_mainnet_blocks.json were computed from such a list, from
      the activation block 845890 on, with nextBlockState of
      Haskoin.Validation.BitcoinCashNode.Abla.
"""

import argparse
import json
import statistics
import sys
import urllib.request

USER_AGENT = "haskoin-test/1.0"
ABLA_THRESHOLD = 10666667


def get(api, path):
    request = urllib.request.Request(api + path, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=120) as response:
        return json.load(response)


def headers(api, heights):
    """The headers (with size, without transactions) of the blocks of the
    main chain at these heights, 500 a call. The store also lists blocks of
    a branch that lost, at the same height: they are left out."""
    out = []
    heights = list(heights)
    for i in range(0, len(heights), 500):
        part = heights[i:i + 500]
        found = get(api, "/block/heights?heights=%s&notx=true" % ",".join(map(str, part)))
        out += [h for h in found if h["mainchain"]]
    return out


def full_header(api, height):
    """The header of a block with the ids of all its transactions."""
    (h,) = [h for h in get(api, "/block/heights?heights=%d" % height) if h["mainchain"]]
    return h


def transactions(api, txids):
    out = []
    for i in range(0, len(txids), 100):
        out += get(api, "/transactions?txids=%s" % ",".join(txids[i:i + 100]))
    return out


def raw_transactions(api, txids):
    out = []
    for i in range(0, len(txids), 100):
        out += get(api, "/transactions/raw?txids=%s" % ",".join(txids[i:i + 100]))
    return out


def read_varint(b, i):
    n = b[i]
    if n < 0xfd:
        return n, i + 1
    width = {0xfd: 2, 0xfe: 4, 0xff: 8}[n]
    return int.from_bytes(b[i + 1:i + 1 + width], "little"), i + 1 + width


def outputs_of(raw_hex):
    """The outputs of a raw transaction (no witness on this chain), as hex."""
    b = bytes.fromhex(raw_hex)
    i = 4
    count, i = read_varint(b, i)
    for _ in range(count):
        i += 36
        n, i = read_varint(b, i)
        i += n + 4
    count, i = read_varint(b, i)
    outs = []
    for _ in range(count):
        start = i
        i += 8
        n, i = read_varint(b, i)
        i += n
        outs.append(b[start:i].hex())
    return outs


def floor_state(size):
    """The state of ABLA after a block of this size when the control size
    and the elastic buffer are at their floors on the main network, 16 MB
    each. That is not always so: 82 blocks from 846859 to 979775 went over
    10,666,667 bytes, the last near 958718, and after each the state stayed
    above the floors for a block or two. Check the heights you fetch with
    sizes --dump and nextBlockState before you ship them."""
    return {"blockSize": size, "controlBlockSize": 16000000, "elasticBufferSize": 16000000}


def schnorr_inputs(tx):
    """Inputs whose script starts with a push of 65 bytes: a Schnorr
    signature and its hash type."""
    count = 0
    for i in tx["inputs"]:
        script = i.get("sigscript") or ""
        if script.startswith("41") and len(script) >= 132:
            count += 1
    return count


def pick(api, low, high, max_size):
    for h in headers(api, range(low, high + 1)):
        if h["size"] > max_size:
            continue
        h = full_header(api, h["height"])
        txs = transactions(api, h["tx"][1:]) if len(h["tx"]) > 1 else []
        tokens = sum(1 for t in txs if any(o.get("token") for o in t["outputs"])
                     or any(i.get("token") for i in t["inputs"]))
        schnorr = sum(schnorr_inputs(t) for t in txs)
        inputs = sum(len(t["inputs"]) for t in txs)
        print(h["height"], h["size"], len(h["tx"]), "inputs", inputs, "token-txs", tokens, "schnorr", schnorr)


def fetch(api, out, heights):
    blocks = []
    for height in heights:
        h = full_header(api, height)
        raw = get(api, "/block/%s/raw" % h["hash"])["result"]
        past = headers(api, range(height - 11, height))
        mtp = int(statistics.median(p["time"] for p in past))
        parent = past[-1]
        txs = transactions(api, h["tx"][1:]) if len(h["tx"]) > 1 else []
        spent = sorted({(i["txid"], i["output"]) for t in txs for i in t["inputs"]})
        prev_ids = sorted({txid for txid, _ in spent})
        info = {t["txid"]: t for t in transactions(api, prev_ids)}
        raws = dict(zip(prev_ids, raw_transactions(api, prev_ids)))
        coins = []
        for txid, index in spent:
            t = info[txid]
            coins.append({
                "txid": txid,
                "index": index,
                "output": outputs_of(raws[txid])[index],
                "height": t["block"]["height"],
                "coinbase": bool(t["inputs"] and t["inputs"][0].get("coinbase")),
            })
        blocks.append({
            "height": height,
            "hash": h["hash"],
            "medianTimePast": mtp,
            "parentAbla": floor_state(parent["size"]),
            "block": raw,
            "coins": coins,
        })
        print(height, h["size"], "bytes,", len(coins), "coins", file=sys.stderr)
    with open(out, "w") as f:
        json.dump(blocks, f, indent=1)
        f.write("\n")


def sizes(api, low, high, dump):
    largest = (0, None)
    over = []
    found = headers(api, range(low, high + 1))
    if dump:
        with open(dump, "w") as f:
            for h in found:
                f.write("%d %d\n" % (h["height"], h["size"]))
    for h in found:
        if h["size"] > largest[0]:
            largest = (h["size"], h["height"])
        if h["size"] > ABLA_THRESHOLD:
            over.append((h["height"], h["size"]))
    print("range", low, high, "largest", largest[0], "at", largest[1], "over threshold", len(over), over[:20])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--api", default="https://api.haskoin.com/bch")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("pick")
    p.add_argument("low", type=int)
    p.add_argument("high", type=int)
    p.add_argument("--max-size", type=int, default=60000)
    f = sub.add_parser("fetch")
    f.add_argument("out")
    f.add_argument("heights", type=int, nargs="+")
    s = sub.add_parser("sizes")
    s.add_argument("low", type=int)
    s.add_argument("high", type=int)
    s.add_argument("--dump")
    args = parser.parse_args()
    if args.command == "pick":
        pick(args.api, args.low, args.high, args.max_size)
    elif args.command == "fetch":
        fetch(args.api, args.out, args.heights)
    else:
        sizes(args.api, args.low, args.high, args.dump)


if __name__ == "__main__":
    main()
