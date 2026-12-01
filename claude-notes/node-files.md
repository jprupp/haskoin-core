# The files of a node and the tool haskoin-node-files

`Haskoin.Validation.NodeFiles` (the block and undo files, the map of the
chain), its specs, and the tool `haskoin-node-files` of `tools/` that runs
them against the main networks (section "Checked against mainnet" of
`doc/validation/README.md`).

## The map of the chain (`NodeFiles.ChainMap`)

- Regtest files of Bitcoin Core with reorganisations: `data/regtest` (its
  README lists each case by height). `ChainMapSpec` loads them and exports
  `mapMatchesNode`, which both `SnapshotSpec`s run on their node's files.
- Memory: `scripts/chainmap-memory.sh` on the release build. With `+RTS -s`
  do not add `-T`: it silences the report. 260 bytes a block, a peak of
  472 MB for a million blocks (the tables of the files and their `mconcat`).

## The tool haskoin-node-files (checks against mainnet)

- `tools/lib/NodeFilesTool.hs` holds the logic and is compiled by the test
  suite (`ToolSpec`); `tools/node-files/Main.hs` is the CLI, built only with
  `stack --work-dir .stack-work-tools build --flag haskoin-core:tools`.
- On groot (owner's server): everything under `/srv/scratch/haskoin-core`
  (checkout `src`, `bin`, `state`, `logs`). The block folders are readable
  by root only, and only through the keeper's sandbox:
  `sudo systemd-run --unit=hc-NAME -p ProtectSystem=strict
  -p ProtectHome=read-only -p ReadWritePaths=/srv/scratch/haskoin-core
  -p MemoryMax=16G -p MemorySwapMax=0 -p CPUQuota=200% -p Nice=10
  -p IOWeight=50 --wait --collect BIN ARGS`; output in `journalctl -u hc-NAME`.
- groot rules: one heavy job at a time (never with a build), 2 cores, 16 GB,
  about an hour a job; RPC (`sudo btc-cli`, `sudo bch-cli`) only
  getindexinfo, getblockcount, getblockhash, getbestblockhash,
  getblockheader, `gettxoutsetinfo muhash|ecmh H`. No other change there.
- Build on groot: no libgmp.so there (only .so.10): a link to it in
  `/srv/scratch/haskoin-core/lib`, `LIBRARY_PATH` set to it, `TMPDIR` in the
  scratch area, `nice -n 10 stack build -j2 --flag haskoin-core:tools`;
  stack is in `/nix/store/*-stack-3.9.3/bin/stack`, not on the `PATH`.
- `gettxoutsetinfo` answers only below the coin stats index height of the
  node (`getindexinfo`); a range continues from the state file that the
  last one wrote (`--start`, `--out`).
