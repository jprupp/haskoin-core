# The clients of the full node

`Haskoin.Bitcoind.Rpc` (JSON-RPC) and `Haskoin.Bitcoind.Zmq` (ZeroMQ), the
search for the user's node (`Local`, `Config`, `Zmq.Discover`), their
specs under `test/Haskoin/Bitcoind/`, and the recorded answers of
`data/bitcoind/`. What each node supports, and how it was checked, is in the
module headers.

## Recording answers and probing a node

- To see what a node answers, run its image of the test helpers by hand:
  `podman run -d --rm --network none --tmpfs /chain --entrypoint
  /opt/bitcoin-core/bin/bitcoind localhost/haskoin-core-bitcoind:TAG -regtest
  -datadir=/chain ...` (Bitcoin Cash Node: `/opt/bchn/bin/bitcoind`, image
  `haskoin-core-bchnd`), then `podman exec NAME .../bitcoin-cli ...`. `-help` and
  `help METHOD` show the arguments. Remove the container after.
- The raw HTTP of an answer: `curl -s -i --raw` inside the container (the images
  have curl). `data/bitcoind/http/` holds both nodes' answers, recorded so with
  `--network none` and `-rpcwhitelist` for the 403; a 404 needs the method in it.
- `listunspent` is empty after 101 blocks and one `sendtoaddress`: the change is
  unconfirmed. Use `listunspent 0`.

## Traps of the answers

- `testmempoolaccept` of Bitcoin Cash Node gives both `size` and `vsize`, equal;
  `getmempoolentry` gives `size` only, and Bitcoin Core never gives `size`. So
  `entrySize` reads `size` first.

## The node specs

- hspec runs the examples of a pod in a random order: an example that kills the
  node (`stop`) runs on a second node that it starts in the same container
  (`execNode`, the bridged endpoint `rpc2`).
- The node takes a ZeroMQ subscription a moment after it is sent: the example
  mines until both connections hear a block (`untilHeard`) before it counts.
- The notices of one action come in no fixed order across topics (`hashtx`,
  `sequence` and `hashblock` of Bitcoin Core): wait for a set in any order
  (`awaitAll`); waiting for them one by one skips those read past.
- Extra endpoints of a pod: `aroundNodeEndpoints` and `nodeAddress` of
  `test/BitcoinCore.hs` and `test/BitcoinCashNode.hs`. A `Published` port is
  TCP on `127.0.0.1`; a `Native` socket is made by the node in `/podman-test`.
- A new example against a node: in `nodeClientsSpec` or `everyNodeExamples` (both nodes) only if it checks a
  difference the library has code for; else in `sameOnEveryNodeSpec` or `sameOnEveryNodeExamples` (Core alone).
  Keep the list of differences in the README (Development) true. A home Bitcoin Cash Node needs: `everyNodeHomes`.
- The first example of a node spec carries the start of its pod (1 to 1.3 s). The wall time of `haskell-dev test`
  is set by the 12 s share of `Haskoin.Transaction`: fewer node examples lower the sum of the shares, not the wall.
- Each spec: under 25 s in all, 4 s of examples, the rest the pod. A refused
  password costs 250 ms on Bitcoin Core. A call that takes 50 ms on Core reads
  to the end of the connection: Core closes late (`test/RpcHttp.hs`, cost example).
- A Haskell string `"\x05ERROR"` is byte 0x5E then `RROR`: the hex escape eats
  the `E`. Write `"\x05\&ERROR"`.

## Finding the user's node (`Bitcoind.Local`, `Config`, `Zmq.Discover`)

- The node and its `bitcoin-cli` read different options: neither cli registers
  `includeconf` (it reads no included file); Bitcoin Cash Node refuses the cli's
  `rpcconnect`, `rpcwait`... in its file. Seen in `LocalNodes.hs`; check a new rule
  there with both programs, not by the source of one.
- A network-only option (`rpcport`...) only in the default section stops the node
  off main, with the error on stderr: the specs redirect each node's stderr.
- `LocalNodes.hs` runs one regtest node per home in one container (`sh -c`, the
  temp folder mounted at the same path with `:z`); ready when every `-debuglogfile`
  has "Done loading", which both nodes log after the RPC warmup ends.
- No network given (`findDefaultNode`): the network flags are read from the default section only, each by its
  last value; the main file's network picks whose `includeconf` is read, then it is chosen again on all files
  (`ReadConfigFiles`, both nodes). The node's names, ports and sections differ: see the module head of `Local`.
- Core's node reads its file with `ignore_invalid_keys` true (`common/init.cpp`), Bitcoin Cash Node's with false
  (`bitcoind.cpp`): a Core-only option (`chain=`, `signet=`) stops a Bitcoin Cash Node; its cli passes over it.
- In `LocalNodes.hs`, the homes started by their file alone are those whose resolution has `arguments` empty.
