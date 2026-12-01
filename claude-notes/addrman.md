# Address manager

`Haskoin.Network.AddrMan` and its submodules: the tables, the generator, the
addresses, `peers.dat`, the outbound choice, and their tests.

## Exactness

- The unit tests of Bitcoin Core run with `-checkaddrman` 100
  (`GetCheckRatio`): every public call, `Size` and `FindAddressEntry`
  included, draws `randrange(100)` before and after. Without those draws the
  values that depend on the generator (multiplicity 8, `250.1.1.10`) differ.
  `checkRatio = 100` in `Params` reproduces them.
- Bitcoin Cash Node's `Unserialize` calls `Clear`, which draws a key of 32
  bytes from the generator before reading the file's: `decodeAddrMan` does.
- Bitcoin Cash Node keeps one bucket for each new entry of a file (the last
  listed): a round trip loses multiplicities. Bitcoin Core keeps them all.

## Layout

- `Internal.hs` holds the state machine with every field open; the public
  operations wrap the internal ones in `checked`. The tests of the pieces
  (`create`, `delete`) import `Internal`.
- `HostAddress` of `Haskoin.Network.Common` has no exported constructor:
  convert through the `Serialize` instance of `NetworkAddress`.

## Tests

- `haskell-dev test AddrMan` runs all five specs; `NodeSpec` needs Podman
  and takes about 35 seconds. A Bitcoin Core node with `-test=addrman
  -connect=0` uses the deterministic key and generator, and draws nothing
  but what the RPCs ask: `getrawaddrman` positions and the order of
  `getnodeaddresses` then match exactly.
- `peers.dat` is written only on shutdown: `NodeSpec` starts a second node
  in the same container (`execNode`, `bitcoin-cli -rpcport=18500`), stops
  it, and waits for `regtest/bitcoind.pid` to go before copying the file.
