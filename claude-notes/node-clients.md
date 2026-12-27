# The clients of the full node

`Haskoin.Bitcoind.Rpc` (JSON-RPC) and `Haskoin.Bitcoind.Zmq` (ZeroMQ), the
search for the user's node (`Local`, `Config`, `Zmq.Discover`), their
specs under `test/Haskoin/Bitcoind/`, and the recorded answers of
`data/bitcoind/`. What each node supports, and how it was checked, is in the
module headers.

## Recording answers and probing a node

- To see what a node answers, run the flake's node by hand: in jprupp/haskoin,
  `nix build '.?submodules=1#bitcoind'` (or `#bitcoin-cash-node`), then `result/bin/bitcoind -regtest
  -datadir=DIR ...` and `result/bin/bitcoin-cli -regtest -datadir=DIR ...`.
  `-help` and `help METHOD` show the arguments. Stop it after.
- The raw HTTP of an answer: `curl -s -i --raw` with the cookie of DIR.
  `data/bitcoind/http/` holds both nodes' answers, recorded with
  `-rpcwhitelist` for the 403; a 404 needs the method in it.
- `listunspent` is empty after 101 blocks and one `sendtoaddress`: the change is
  unconfirmed. Use `listunspent 0`.

## Traps of the answers

- `testmempoolaccept` of Bitcoin Cash Node gives both `size` and `vsize`, equal;
  `getmempoolentry` gives `size` only, and Bitcoin Core never gives `size`. So
  `entrySize` reads `size` first.

## The node specs

- `test/Nodes.hs` runs every node: plain processes when `HASKOIN_TEST_BITCOIND`
  and `HASKOIN_TEST_BCHN` are set (flake check, dev shell), Podman with the
  flake's programs otherwise (the flake folder it copies is `test/TestFlake.hs`).
  hspec runs examples in a random order: `stop`
  runs on a second node (`NodeUnderTest.another`).
- The node takes a ZeroMQ subscription a moment after it is sent: the example
  mines until both connections hear a block (`untilHeard`) before it counts.
- The notices of one action come in no fixed order across topics (`hashtx`,
  `sequence` and `hashblock` of Bitcoin Core): wait for a set in any order
  (`awaitAll`); waiting for them one by one skips those read past.
- Where a node publishes ZeroMQ: `aroundNodeWhere` hands the options a `Where`
  (TCP, Unix socket, as the node sees them); the tests reach `zmqTcp` and
  `zmqSocket` of `Node`. Podman publishes a port only to a service bound to
  `0.0.0.0` in the container, never to one on `127.0.0.1` (Podman 6.2, pasta).
- A new example against a node: in `nodeClientsSpec` or `everyNodeExamples` (both nodes) only if it checks a
  difference the library has code for; else in `sameOnEveryNodeSpec` or `sameOnEveryNodeExamples` (Core alone).
  A home Bitcoin Cash Node needs: `everyNodeHomes`.
- A refused password costs 250 ms on Bitcoin Core. A call that takes 50 ms on Core reads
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
- `LocalNodes.hs` runs one regtest node per home: one `withProgram` each, or in
  Podman one container (`sh -c`, the temp folder mounted at the same path with
  `:z`, ready when every `-debuglogfile` has "Done loading"). Every port is random
  (`Ports`) but the default home's 18443, moved by `reach` in the dev shell.
- No network given (`findDefaultNode`): the network flags are read from the default section only, each by its
  last value; the main file's network picks whose `includeconf` is read, then it is chosen again on all files
  (`ReadConfigFiles`, both nodes). The node's names, ports and sections differ: see the module head of `Local`.
- Core's node reads its file with `ignore_invalid_keys` true (`common/init.cpp`), Bitcoin Cash Node's with false
  (`bitcoind.cpp`): a Core-only option (`chain=`, `signet=`) stops a Bitcoin Cash Node; its cli passes over it.
- In `LocalNodes.hs`, the homes started by their file alone are those whose resolution has `arguments` empty.

## What the nodes send (HTTP of the nodes)

To HTTP/1.1, both nodes give every answer that has a body a
`Content-Length`, and never chunks:

* Bitcoin Core 32.1 has its own server: `HTTPRequest::WriteReply`
  (`src/httpserver.cpp`) adds `Content-Length` to every answer of
  HTTP/1.1 that needs a body ("HTTP/1.1 connections are kept alive by
  default and always require Content-Length"), and answers
  `Connection: close` with the same. It reads chunks in requests only.
* Bitcoin Cash Node 29.2.0 answers with `evhttp_send_reply` of libevent
  2.1.12 (`HTTPRequest::WriteReply` of its `src/httpserver.cpp`), never
  with `evhttp_send_reply_start`, the only path of libevent that sends
  chunks; `evhttp_make_header_response` (`http.c` of libevent) adds
  `Content-Length` to every answer of HTTP/1.1 that needs a body.

The errors take the same path as the results: a 401 and a 403 with an
empty body and `Content-Length: 0`, a 404 or a 500 with the error of
JSON-RPC in its body, the answer of a node that warms up. An answer
with no body (a status of 1xx, 204 or 304) is complete after its
headers. An answer with a body and neither `Content-Length` nor
`Transfer-Encoding`, which HTTP allows and neither node sends to
HTTP/1.1, ends with the connection. An answer in chunks, which neither
node sends, is refused with an error that says so. A connection that
ends before the bytes of the `Content-Length` have come is an answer cut
short, as by a node that died: the node may have run the call.

## Why not HTTP/1.0, and why one connection for each call

To HTTP/1.0 both nodes send no `Content-Length`, and the end of the
connection is then the only end of the answer. Bitcoin Core closes a
connection on the next turn of its loop of sockets, which waits up to
50 ms (`SELECT_TIMEOUT` of its `src/httpserver.cpp`): every call cost
50.4 to 50.7 ms, some twenty calls a second, where the same call read by
its length takes about half a millisecond, relay included (the cost
spec of `test/Haskoin/Bitcoind/NodeClients.hs`). Bitcoin Cash Node
closed at once.

A connection kept for many calls would save the connection, but
Bitcoin Cash Node, when it stops, waits until every connection has
closed (`StopHTTPServer`: "after this and all connections are closed the
event loop will quit"), and closes an idle one only after its
`-rpcservertimeout`, 30 s by default (`DEFAULT_HTTP_SERVER_TIMEOUT` of
its `src/httpserver.h`, given to `evhttp_set_timeout`). A request sent on
a connection that the node has just closed also fails for no fault of
its own. So each call has its own connection, which costs some tenths of
a millisecond on the same machine; many calls share one request in a
batch ("Haskoin.Bitcoind.Rpc.Protocol").

No size is imposed on an answer: a block of Bitcoin Cash can be tens of
megabytes, twice that in hexadecimal, and the node is trusted.
