#!/usr/bin/env bash
# Checks every module that asks for Liquid Haskell, and says which are SAFE.
#
# It builds the library with the flag `liquid`, so that the plugin checks the
# refinements of each module that has `-fplugin=LiquidHaskell` in an
# OPTIONS_GHC pragma under #ifdef LIQUID. The build recompiles the whole
# library (-fforce-recomp), so that every such module is checked on every run,
# not only those that changed. At the end it prints the modules found SAFE and
# exits non-zero if any module that asks for the check is not among them, or
# if the build failed. It needs z3 on the PATH. doc/validation/liquid-haskell.md
# explains what the checked modules prove.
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
# (seconds, default 600) only knowingly. The peak memory of the largest
# process (GHC with the plugin) is printed at the end.
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v z3 > /dev/null; then
  echo "liquid.sh: z3 is not on the PATH" >&2
  exit 1
fi

mkdir -p .stack-work-liquid
log=.stack-work-liquid/liquid.log
usage=.stack-work-liquid/liquid.time

# The modules that ask for the check, by name
mapfile -t wanted < <(
  grep -rl --include='*.hs' -e '-fplugin=LiquidHaskell' src \
    | sed -e 's|^src/||' -e 's|\.hs$||' -e 's|/|.|g' \
    | sort
)

start=$(date +%s)
status=0
timeout "${LIQUID_TIMEOUT:-600}" \
  systemd-run --user --scope -q \
  -p MemoryMax="${LIQUID_MEMORY:-6G}" \
  -p MemorySwapMax=0 \
  -- \
  /usr/bin/time -f '%M' -o "$usage" \
  stack build \
  --work-dir .stack-work-liquid \
  --flag haskoin-core:liquid \
  --fast \
  --ghc-options='-j1 -fforce-recomp' \
  haskoin-core:lib \
  "$@" 2>&1 | tee "$log" || status=$?
elapsed=$(($(date +%s) - start))

# Each verdict of the plugin follows the line where GHC starts the module.
mapfile -t safe < <(
  sed -e 's/\x1b\[[0-9;]*m//g' "$log" \
    | awk '
        /Compiling / { for (i = 1; i <= NF; i++) if ($i == "Compiling") module = $(i + 1) }
        /\*\*\*\* LIQUID: SAFE/ { print module }
      ' \
    | sort -u
)

echo
echo "Liquid Haskell: modules verified SAFE (${#safe[@]} of ${#wanted[@]} that ask for it):"
for m in "${safe[@]}"; do
  echo "  $m"
done

missing=()
for m in "${wanted[@]}"; do
  if ! printf '%s\n' "${safe[@]}" | grep -qx "$m"; then
    missing+=("$m")
  fi
done

if [ -s "$usage" ] && peak=$(tail -n 1 "$usage") && [[ $peak =~ ^[0-9]+$ ]]; then
  echo "Time: ${elapsed} s; peak memory of one process: $((peak / 1024)) MB"
else
  echo "Time: ${elapsed} s"
fi

if [ "${#missing[@]}" -gt 0 ]; then
  echo "NOT verified (see $log):"
  for m in "${missing[@]}"; do
    echo "  $m"
  done
  exit 1
fi
if [ "$status" -ne 0 ]; then
  echo "The build failed with status $status (see $log)." >&2
  exit "$status"
fi
