#! /usr/bin/env bash

# Offline parser regression test (also run in CI).
# For every testdata/<domain>/input: parse it with test2.py --whoisOnly (no whois cli, no rdap; the
# library reads the input file because TEST_WHOIS_PYTHON is set) and compare with testdata/<domain>/output.
#
# usage: bin/test.sh [--update] [<testdata dir>]
#   --update   write the current result as the expected output; review the result with `git diff testdata/`
# exit 1 when a domain differs, has no expected output, or fails to run.
# PYTHON selects the interpreter (default python3), e.g. PYTHON=./vtmp/bin/python bin/test.sh

set -u

update=0
if [ "${1:-}" = "--update" ]; then
    update=1
    shift
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
dir=$(realpath "${1:-$repo/testdata}")
python=${PYTHON:-python3}

export TEST_WHOIS_PYTHON="$dir"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

n=0
failed=0
for d in "$dir"/*/; do
    d=${d%/}
    domain=$(basename "$d")
    [ -f "$d/input" ] || continue
    n=$((n + 1))

    if ! "$python" "$repo/test2.py" --whoisOnly -d "$domain" >"$tmp/raw" 2>"$tmp/err"; then
        echo "### $domain: test2.py failed"
        cat "$tmp/err"
        failed=$((failed + 1))
        continue
    fi
    # error messages contain the testdata path: make the output the same on every machine
    sed "s|$dir|<testdata>|g" "$tmp/raw" >"$tmp/out"

    if [ "$update" = 1 ]; then
        cp "$tmp/out" "$d/output"
        continue
    fi

    if [ ! -f "$d/output" ]; then
        echo "### $domain: no expected output (run: bin/test.sh --update)"
        failed=$((failed + 1))
        continue
    fi

    if ! diff -u "$d/output" "$tmp/out" >"$tmp/diff"; then
        echo "### $domain: parse result differs from $d/output"
        cat "$tmp/diff"
        failed=$((failed + 1))
    fi
done

if [ "$update" = 1 ]; then
    echo "updated the expected output of $n domains ($failed failed to run)"
else
    echo "$n domains, $failed failed"
fi
[ "$failed" = 0 ]
