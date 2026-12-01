#!/usr/bin/env python3
"""The state of the adaptive block size limit (ABLA) of Bitcoin Cash after
the parent of the anchor block, for Haskoin.Validation.Anchor.

Reads the size of every block from the activation of ABLA (the node's
upgrade10Height) to the parent of the anchor (upgrade12Height) from a public
Haskoin Store, with a generic User-Agent, and replays them with a port of
State::NextBlockState of consensus/abla.cpp of Bitcoin Cash Node 29.2.0 (the
same arithmetic as nextBlockState of Haskoin.Validation.BitcoinCashNode.Abla).

  state NETWORK [--sizes FILE] [--compact FILE]

NETWORK is bch or bchtest4 (the stores of api.haskoin.com). With --sizes,
the sizes are read from FILE ("height size" lines) instead of the store;
without it they are fetched. With --compact, FILE gets the blocks that the
state depends on, "network height size" for each; the test of the anchor
reads those of both networks, one file after the other, from
data/bchn_abla_anchor_sizes.txt:

  While the control size and the elastic buffer are at their floors, and the
  last block was at most 1.5 times smaller than the control size (on the
  main network 10,666,667 bytes or less), the next state is at the floors
  again whatever the size of the next block: only its size is kept in the
  state. So the state after the parent of the anchor depends only on the
  blocks that took it off its floors (larger than that), on every block
  after each until it was back on them, and on the size of the parent. The
  compact list holds those; every other block can be given any size up to
  the threshold, and the test gives zero.

Prints the state after the parent of the anchor.
"""

import argparse
import json
import urllib.request

USER_AGENT = "haskoin-test/1.0"

# name of the store, activation block of ABLA, parent of the anchor, and
# the default block size of the network (fixed: the limit never moves)
NETWORKS = {
    "bch": ("https://api.haskoin.com/bch", 845890, 951144, 32000000, False),
    "bchtest4": ("https://api.haskoin.com/bchtest4", 200740, 305847, 2000000, True),
}

B7 = 128
U64 = 2 ** 64 - 1


def config(size, fixed):
    """Config::MakeDefault of abla.cpp."""
    c = {
        "epsilon0": size // 2,
        "beta0": size // 2,
        "gammaReciprocal": 37938,
        "zetaXB7": 192,
        "thetaReciprocal": 37938,
        "delta": 10,
    }
    if fixed:
        c["epsilonMax"] = c["epsilon0"]
        c["betaMax"] = c["beta0"]
    else:
        # Config::SetMax
        max_safe = U64 // c["zetaXB7"] * B7
        part = (c["zetaXB7"] - B7) * c["thetaReciprocal"] // c["gammaReciprocal"]
        ratio_num = c["delta"] * part
        ratio_den = part + B7
        c["epsilonMax"] = max_safe // (ratio_num + ratio_den) * ratio_den
        c["betaMax"] = max_safe - c["epsilonMax"]
    return c


def muldiv(x, y, z):
    return x * y // z


def next_state(c, size, s):
    """State::NextBlockState of abla.cpp: (blockSize, control, buffer)."""
    block, eps, beta = s
    clamped = min(block, eps + beta)
    amplified = muldiv(c["zetaXB7"], clamped, B7)
    if amplified > eps:
        to_add = amplified - eps
        amplified_limit = muldiv(c["zetaXB7"], eps + beta, B7)
        bytes_max = amplified_limit - eps
        offset = muldiv(muldiv(c["zetaXB7"], beta, B7), to_add, bytes_max)
        control = eps + (to_add - offset) // c["gammaReciprocal"]
        buffer = max(beta - beta // c["thetaReciprocal"] + (control - eps) * c["delta"], c["beta0"])
    else:
        control = max(eps - (eps - amplified) // c["gammaReciprocal"], c["epsilon0"])
        buffer = max(beta - beta // c["thetaReciprocal"], c["beta0"])
    return (size, min(control, c["epsilonMax"]), min(buffer, c["betaMax"]))


def fetch_sizes(api, low, high):
    sizes = {}
    heights = list(range(low, high + 1))
    for i in range(0, len(heights), 500):
        part = ",".join(map(str, heights[i:i + 500]))
        request = urllib.request.Request(
            api + "/block/heights?heights=" + part + "&notx=true", headers={"User-Agent": USER_AGENT}
        )
        with urllib.request.urlopen(request, timeout=120) as response:
            for h in json.load(response):
                if h["mainchain"]:
                    sizes[h["height"]] = h["size"]
    return sizes


def read_sizes(path):
    sizes = {}
    with open(path) as f:
        for line in f:
            height, size = line.split()
            sizes[int(height)] = int(size)
    return sizes


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("network", choices=sorted(NETWORKS))
    parser.add_argument("--sizes")
    parser.add_argument("--compact")
    args = parser.parse_args()
    api, low, high, default, fixed = NETWORKS[args.network]
    sizes = read_sizes(args.sizes) if args.sizes else fetch_sizes(api, low, high)
    missing = [h for h in range(low, high + 1) if h not in sizes]
    if missing:
        raise SystemExit("no size for %d blocks, the first %d" % (len(missing), missing[0]))
    c = config(default, fixed)
    floor = (c["epsilon0"], c["beta0"])
    threshold = c["epsilon0"] * B7 // c["zetaXB7"]
    state = (sizes[low], c["epsilon0"], c["beta0"])
    keep = []
    for height in range(low, high + 1):
        if height > low:
            state = next_state(c, sizes[height], state)
        # the size of a block matters when the state after it is off its
        # floors or the block is over the threshold: the next state then
        # depends on it
        if (state[1], state[2]) != floor or state[0] > threshold:
            keep.append(height)
    keep.append(high)
    if args.compact:
        with open(args.compact, "w") as f:
            for height in sorted(set(keep)):
                f.write("%s %d %d\n" % (args.network, height, sizes[height]))
    print(json.dumps({"network": args.network, "height": high, "blockSize": state[0],
                      "controlBlockSize": state[1], "elasticBufferSize": state[2]}))


if __name__ == "__main__":
    main()
