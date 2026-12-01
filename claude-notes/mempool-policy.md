# Mempool policy

The relay rules over a pool (`Haskoin.Validation.BitcoinCore.Mempool.*` but
the engine), their model pool and their specs (`test/.../Mempool/`). The
design is in `doc/validation/mempool-bitcoin-core-policy.md`.

## Scenarios against the node (`Mempool/NodeSpec`)

- A block mined after `invalidateblock` of one with the same transactions
  and time is that block: `generatetodescriptor` fails with "ProcessNewBlock,
  block not accepted". `mineStep` sets `setmocktime` from a counter first.
- The block that `invalidateblock` takes off may hold transactions of the
  scenario before, which come back to the pool: assert that one id is gone,
  not that the pool is empty.
- The spec takes about 80 seconds, most of it the scenario of 101 clusters
  (one RPC for each coin of each step). Run one group with
  `--match "/Haskoin.Validation.BitcoinCore.Mempool.Node/Mempool rules against Bitcoin Core/<group>/"`.

## The model pool (`Mempool/ReferencePool`)

- Chunks are found by trying every closed subset of a cluster (16 at most);
  a scenario with a larger cluster falls back to ancestor sets, which is not
  optimal.
- It never fills: `minFee` is a field, `trimToSize` removes nothing.
