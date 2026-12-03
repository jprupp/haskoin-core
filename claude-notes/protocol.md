# Protocol machines

The state machines of `src/Haskoin/Network/Protocol` (Bitcoin Core and Bitcoin
Cash Node), their specs, the report in `doc/protocol/` and
`scripts/protocol-cites.sh`.

## Layout

- `Types.hs` is shared: `Setup`, `Input`, `Effect`, `Env`, the verdicts.
  Each node has its own `Options`, `State` and submodules; `Protocol.hs` only
  dispatches. A field of `Env` used by both nodes has one name: look for an
  existing field before adding one (both had added `bestHeader`,
  `inFlightElsewhere` and the address and compact block answers).
- A constructor of `Types.hs` that only one node has is typed for it (`Core`
  or `Bchn`, the parameter `n` of the GADTs): a machine cannot be given or
  give one of the other node. A new verdict or notification picks its node.
- `uploadTargetReached` is `OutboundTargetReached(false)` and
  `historicalUploadTargetReached` is `OutboundTargetReached(true)`.
- The citation helpers (`netProcessing`, `netCpp`, ...) are in each node's
  `Constants.hs`, or in `BitcoinCashNode.hs` for its `upstream`.

## Upstream source

- Clone at the tags to read and to check citations:
  `git clone --depth 1 --branch v32.1 https://github.com/bitcoin/bitcoin.git`
  and `--branch v29.2.0 https://gitlab.com/bitcoin-cash-node/bitcoin-cash-node.git`.
- `scripts/protocol-cites.sh core|bchn CHECKOUT` prints every citation next to
  its upstream line; an empty upstream line means the number is past the end.

## Tests and examples

- `haskell-dev test Protocol` runs both specs. hspec hides what a test
  prints: to check a README example, put it in a temporary spec with
  `shouldBe`, then delete the spec and run `stack build --dry-run`.
- The library's parser refuses some payloads that a node handles itself (a
  `sendcmpct` announce byte above 1 on Bitcoin, a short `version`): the specs
  send them as `MOther` or `BadFrame (BadPayload cmd payload)`. Only the
  Bitcoin Core machine reads that payload, for `sendcmpct` (`refusedSendCmpct`).
- A real `Env` (haskoin-node's `gather`) holds only the blocks a step names:
  `blockAtHeight` has holes. Test a machine that reads the `Env` with
  `partialEnv` of `test/ProtocolChain.hs`; complete envs hid cut-short locators.
  Locators come only from `locatorFrom`/`locatorBelow`; `defaultEnv` knows genesis's.

## Differential tests against the nodes

- `*DiffSpec.hs` run the scenarios of `test/ProtocolScenarios.hs` on a node
  (`aroundPeerNode`) and its machine (`test/ProtocolDiff.hs`). In a failure,
  `expected` is the node's outcome, `but got` the machine's.
- `--times` and `--match "/Haskoin.Network.Protocol.BitcoinCoreDiff/"` on the
  built `spec`: about 1.5 s a scenario. The node's state carries over between
  the scenarios of a group (headers sent, blocks mined); `refreshChain` reads
  the chain again when `getchaintips` changes.
- Bitcoin Core offers BIP 324: an inbound test must open with `version`, or
  the node takes the bytes for a v2 key and answers nothing more.
- A header the test sends needs a time after the tip's (`validHeaders`):
  "time-too-old" costs no score, so the node just ignores it.
- Bitcoin Cash Node's ping and inactivity timers read the wall clock;
  `setmocktime` moves only Bitcoin Core's. `pingwait` of `getpeerinfo` is 0
  while the mock clock stands still.
- The containers cannot connect to a socket of the host: `listenForNode`
  has socat listen on both sides, and the test connects in to meet the node.
- One group of a diff spec: one `--match` with the whole path, module, top
  `describe`, group, each between slashes. Two `--match` run the union.
- A transaction in a test block: `prepareChain` (`WithTransactions`) mines to
  a key of the test and spends coinbases 100 blocks deep, on both nodes.
