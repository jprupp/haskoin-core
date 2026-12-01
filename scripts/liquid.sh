#!/usr/bin/env bash
# Builds the library with the flag `liquid`, so that Liquid Haskell checks the
# refinements of the modules that ask for it. It needs z3 on the PATH.
#
# The build has a work folder of its own, .stack-work-liquid, so that it does
# not throw away the objects of `haskell-dev` or of the release build in
# .stack-work. It builds without optimisation (--fast): the plugin checks the
# code before GHC optimises it, and with -O GHC unpacks the strict fields of
# small types, which Liquid Haskell cannot match with their refinements. Any
# arguments are passed on to `stack build`.
#
# Liquid Haskell can take tens of gigabytes on one module, and once took the
# whole machine down. The build therefore runs in a scope of its own with a
# hard memory cap and no swap, compiles one module at a time (-j1), and stops
# after ten minutes. Raise LIQUID_MEMORY (default 6G) or LIQUID_TIMEOUT
# (seconds, default 600) only knowingly.
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v z3 > /dev/null; then
  echo "liquid.sh: z3 is not on the PATH" >&2
  exit 1
fi

exec timeout "${LIQUID_TIMEOUT:-600}" \
  systemd-run --user --scope -q \
  -p MemoryMax="${LIQUID_MEMORY:-6G}" \
  -p MemorySwapMax=0 \
  -- \
  stack build \
  --work-dir .stack-work-liquid \
  --flag haskoin-core:liquid \
  --fast \
  --ghc-options=-j1 \
  haskoin-core:lib \
  "$@"
