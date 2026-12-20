#!/bin/sh
# Fail when a PRECIS call site's stack frame exceeds the 16 KiB core budget.
set -eu

self_test=0
if [ "${1:-}" = "--self-test" ]; then
    self_test=1
    set -- /bin/true /bin/true /bin/true
fi
if [ "$#" -ne 3 ]; then
    echo "usage: $0 AUTH_BINARY AUTH_OIDC_BINARY CORE_BINARY" >&2
    exit 2
fi

# Read objdump prologue lines on stdin and print the frame size in hex, or
# nothing when no frame adjustment is present. Both objdump flavors decode
# the same instructions but render them differently: llvm-objdump writes
# "subq $0x280, %rsp" and "movl $0x10f0, %eax", GNU objdump writes
# "sub $0x280,%rsp" and "mov $0x10f0,%eax". The patterns accept either so
# the check does not depend on which objdump is first in PATH.
parse_frame_hex() {
    prologue=$(cat)
    hex=$(printf '%s\n' "$prologue" | sed -n -E 's/.*subq?[[:space:]]+\$0x([0-9a-fA-F]+),[[:space:]]*%rsp.*/\1/p' | head -n 1)
    if [ -z "$hex" ]; then
        # Large frames use __zig_probe_stack: movl $N,%eax; call probe; subq %rax,%rsp.
        hex=$(printf '%s\n' "$prologue" | sed -n -E 's/.*movl?[[:space:]]+\$0x([0-9a-fA-F]+),[[:space:]]*%eax.*/\1/p' | head -n 1)
    fi
    printf '%s' "$hex"
}

check_symbol_impl() {
    binary=$1
    symbol=$2
    required=$3
    prologue=$(objdump -d --demangle "$binary" | sed -n "/<${symbol}>:/,+12p")
    if [ -z "$prologue" ]; then
        if [ "$required" -eq 1 ]; then
            echo "missing required symbol: $symbol in $binary" >&2
            exit 1
        fi
        return 0
    fi
    frame_hex=$(printf '%s\n' "$prologue" | parse_frame_hex)
    if [ -z "$frame_hex" ]; then
        echo "could not read stack adjustment for $symbol in $binary" >&2
        exit 1
    fi
    frame=$(printf '%d' "0x$frame_hex")
    if [ "$frame" -gt 16384 ]; then
        echo "$symbol has a $frame-byte stack frame (limit 16384)" >&2
        exit 1
    fi
    echo "$symbol: $frame bytes"
}

check_symbol() {
    check_symbol_impl "$1" "$2" 1
}

check_optional_symbol() {
    check_symbol_impl "$1" "$2" 0
}

check_auth_binary() {
    binary=$1
    prefix=$2
    # ReleaseSafe inlines the mechanism handlers, so their symbols may be
    # absent; Debug keeps them out of line and they must pass on their own.
    # handleMessage is the inlining parent and is always required.
    check_symbol "$binary" "${prefix}.handleMessage"
    check_optional_symbol "$binary" "${prefix}.handlePlainAuth"
    check_optional_symbol "$binary" "${prefix}.handleScramInit"
    check_optional_symbol "$binary" "${prefix}.handleRegisterRequest"
}

expect_parse() {
    desc=$1
    input=$2
    want=$3
    got=$(printf '%s\n' "$input" | parse_frame_hex)
    if [ "$got" != "$want" ]; then
        echo "self-test failed: $desc: expected '$want', got '$got'" >&2
        exit 1
    fi
    echo "self-test: $desc"
}

if [ "$self_test" -eq 1 ]; then
    if ( check_symbol /bin/true '__definitely_missing_precis_symbol__' >/dev/null 2>&1 ); then
        echo "self-test failed: a missing symbol was accepted" >&2
        exit 1
    fi
    echo "self-test: missing symbol rejected"
    # Canned prologue lines in each flavor's rendering, captured from real
    # objdump output. printf interprets the \t escapes; %% is a literal %.
    expect_parse "llvm sub immediate parses" \
        "$(printf '  201614: 48 83 ec 40                  \tsubq\t$0x40, %%rsp')" \
        40
    expect_parse "gnu sub immediate parses" \
        "$(printf '  201614:\t48 83 ec 40           \tsub    $0x40,%%rsp')" \
        40
    expect_parse "llvm probe-stack frame parses" \
        "$(printf '  14b6ac4: b8 f0 10 00 00               \tmovl\t$0x10f0, %%eax           # imm = 0x10F0\n  14b6ac9: e8 22 c3 58 00               \tcallq\t0x1a42df0 <__zig_probe_stack>\n  14b6ace: 48 29 c4                      \tsubq\t%%rax, %%rsp')" \
        10f0
    expect_parse "gnu probe-stack frame parses" \
        "$(printf '  14b6ac4:\tb8 f0 10 00 00        \tmov    $0x10f0,%%eax\n  14b6ac9:\te8 22 c3 58 00        \tcall   1a42df0 <__zig_probe_stack>\n  14b6ace:\t48 29 c4              \tsub    %%rax,%%rsp')" \
        10f0
    expect_parse "frameless prologue yields nothing" \
        "$(printf '  201610: 55                            \tpushq\t%%rbp\n  201611: 48 89 e5                      \tmovq\t%%rsp, %%rbp\n  20162b: c3                            \tretq')" \
        ""
    exit 0
fi

check_auth_binary "$1" 'handler.AuthHandler(user_store.UserStore(lmdb.LmdbBackend))'
check_auth_binary "$2" 'handler.AuthHandler(oidc.OidcStore)'
check_symbol "$3" 'iq.dispatch.handleRegisterSubmit'
