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

    status=0
    "$BIN" "$@" >"$TMP" 2>&1 || status=$?

    if [ "$status" -ne 2 ]; then
        fail "expected exit code 2, got $status"
    fi

    if ! grep -Fq "$expected" "$TMP"; then
        cat "$TMP"
        fail "unexpected error message"
    fi

    printf "PASSED: %s\n" "$expected"
}

run_valid()
{
    status=0
    "$BIN" "$@" >"$TMP" 2>&1 || status=$?

    if [ "$status" -ne 0 ]; then
        cat "$TMP"
        fail "expected exit code 0, got $status"
    fi

    if ! grep -Fq "Summary:" "$TMP"; then
        cat "$TMP"
        fail "missing summary"
    fi

    printf "PASSED: valid scan %s\n" "$*"
}

run_write_failure()
{
    status=0
    "$BIN" "127.0.0.1" "1-1" >/dev/full 2>"$TMP" || status=$?

    if [ "$status" -ne 1 ]; then
        fail "expected exit code 1 on write failure, got $status"
    fi

    if ! grep -Fq "failed to write output" "$TMP"; then
        cat "$TMP"
        fail "unexpected error message"
    fi

    printf "PASSED: output write failure\n"
}

run_invalid "usage:"
run_invalid "invalid IP:" "999.0.0.1" "1-10"
run_invalid "invalid port range:" "127.0.0.1" "0-10"
run_invalid "invalid port range:" "127.0.0.1" "100-1"
run_invalid "invalid concurrency" "127.0.0.1" "1-100" "0"
run_invalid "invalid concurrency" "127.0.0.1" "1-100" "4097"
run_invalid "invalid concurrency" "127.0.0.1" "1-100" "abc"

run_valid "127.0.0.1" "1-1"
run_valid "127.0.0.1" "65535-65535" "4096"

run_write_failure

printf "\nAll CLI tests passed!\n"
