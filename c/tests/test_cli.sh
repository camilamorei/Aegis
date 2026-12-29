#!/bin/sh

set -eu

BIN="./port"
TMP=$(mktemp)

trap 'rm -f "$TMP"' EXIT HUP INT TERM

fail()
{
    printf "FAILED: %s\n" "$1"
    exit 1
}

run_invalid()
{
    expected="$1"
    shift

    if "$BIN" "$@" >"$TMP" 2>&1; then
        fail "command should have been rejected"
    fi

    if ! grep -Fq "$expected" "$TMP"; then
        cat "$TMP"
        fail "unexpected error message"
    fi

    printf "PASSED: %s\n" "$expected"
}

run_invalid "usage:"
run_invalid "invalid IP:" "999.0.0.1" "1-10"
run_invalid "invalid port range:" "127.0.0.1" "0-10"
run_invalid "invalid port range:" "127.0.0.1" "100-1"
run_invalid "invalid concurrency" "127.0.0.1" "1-100" "0"

printf "\nAll CLI tests passed!\n"
