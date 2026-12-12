# Ticks and the subsidy of one-minute blocks

`Haskoin.Network.Ticks` and the field `fasterBlocksTime` of `Network`: the
ticks of CHIP-2025-03 "Faster Blocks" (Bitcoin Cash, May 2027), the subsidy
in ticks, and the height at which a chain switched. Its spec is `TicksSpec`.

## Tests

- The vectors are `data/faster_blocks_ticks.json` and
  `data/faster_blocks_subsidy.json`, copied whole from the CHIP's `tests/`
  (v1.3.1, commit 70aefe86). `TicksSpec` uses the schedules of one switch
  (`switches`) and pins its row counts (155 and 141): a new copy changes them.
- To see the subsidy tests fail: `chunk = tick \`div\` 600` in `tickSubsidy`
  (the raw tick key that the CHIP warns of); three examples fail.

## Traps

- `[h - min h 10 .. h - 1]` on a `BlockHeight` (Word32) of 0 is `[0 .. maxBound]`:
  the median time past of the genesis block read four billion heights. Write
  `[h - k | k <- [1 .. min h 10]]`; the property of `fasterBlocksHeight` found it.

## Networks

- `bchChip` (chipnet) has the time 1794744000 (Nov 15 2026), from Bitcoin Cash
  Node `upgrade2027ActivationTime` of chipnet; main, test and regtest have
  1810382400. A node's `-upgrade2027activationtime` replaces either on any
  network, so a store given another time must set `fasterBlocksTime` the same.
- chipnet shares the genesis block, the network magic and the CashAddr prefix
  with `bchTest4`: nothing in the library tells them apart but `name` and the
  port (48333).
