#!/bin/sh
# Runs the checks of the C kernels of cbits under the address and
# undefined-behaviour sanitizers of the compiler, which the Haskell tests
# cannot use: a read one byte past a message is caught here, not there.
#
# Each file *_check.c of this folder is a program that checks one kernel and
# exits with 0 when all is well. It is compiled with every kernel of cbits.
# A new kernel adds its check here as one more *_check.c file: nothing else
# to change.
#
# Usage: cbits/check/run.sh, from any folder. CC chooses the compiler
# (cc by default), and TMPDIR where the programs are built. SANITIZERS
# replaces the flags of the sanitizers: SANITIZERS= runs the checks without
# them, on a system that lacks their libraries (libasan, libubsan). With the
# argument "bench", each check that has one prints its bench instead.
set -eu

check_dir=$(cd "$(dirname "$0")" && pwd)
cbits=$(dirname "$check_dir")
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT

# -O1 keeps the sanitizers fast and their reports readable. Any finding
# stops the program at once, with an exit code that is not 0.
sanitizers=${SANITIZERS--fsanitize=address,undefined -fno-sanitize-recover=all}
flags="-std=c11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer $sanitizers"

status=0
for check in "$check_dir"/*_check.c; do
  name=$(basename "$check" .c)
  echo "== $name"
  # shellcheck disable=SC2086 # the flags and the kernels are words
  ${CC:-cc} $flags -I"$cbits" -o "$build/$name" "$check" "$cbits"/*.c
  "$build/$name" "$@" || status=1
done
exit $status
