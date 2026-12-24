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
# the check does not depend on which objdump is first in PATH. Operands are
# lowercase hex in both flavors (uppercase appears only in llvm's trailing
# "# imm = ..." comment, which the sub rule never reads). The sub rule is
# anchored to the instruction field: leading whitespace, the hex address
# and colon, the byte column of space separated hex pairs, then the
# mnemonic; a mention in the bytes, an operand or a trailing comment does
# not satisfy that shape. The subshell body keeps prologue and hex out of
# the caller's shell (POSIX sh has no local).
parse_frame_hex() (
    prologue=$(cat)
    hex=$(printf '%s\n' "$prologue" | sed -n -E 's/^[[:space:]]*[0-9a-f]+:[[:space:]]+([0-9a-f]{2}[[:space:]]+)+subq?[[:space:]]+\$0x([0-9a-f]+),[[:space:]]*%rsp.*/\2/p' | head -n 1)
    if [ -z "$hex" ]; then
        # Large frames use __zig_probe_stack: movl $N,%eax; call probe; subq %rax,%rsp.
        # Only the full sequence proves the immediate is a frame size: the move
        # must load %eax before the probe call, and the subtraction must consume
        # %rax into %rsp after it. A bare move into %eax is not a frame size.
        hex=$(printf '%s\n' "$prologue" | awk '
            function imm_hex(line,    n, parts, i, tok) {
                n = split(line, parts, /[ \t,]+/)
                for (i = 1; i <= n; i++) {
                    if (parts[i] ~ /^\$0x[0-9a-f]+$/) {
                        tok = parts[i]
                        sub(/^\$0x/, "", tok)
                        return tok
                    }
                }
                return ""
            }
            /[ \t]movl?[ \t]+\$0x[0-9a-f]+,[ \t]*%eax/ {
                cand = imm_hex($0)
                probe_seen = 0
                next
            }
            /callq?[ \t]+[^ \t]+[ \t]*<__zig_probe_stack>/ {
                if (cand != "") probe_seen = 1
                next
            }
            /[ \t]subq?[ \t]+%rax,[ \t]*%rsp/ {
                if (cand != "" && probe_seen) {
                    printf "%s", cand
                    exit
                }
                next
            }
        ')
    fi
    printf '%s' "$hex"
)

# Positional parameters are scoped to the call, but the named variables
# assigned from them (binary, symbol, required) are ordinary shell
# variables, as are prologue, frame_hex and frame; none of them collide
# because the script is linear. check_symbol_impl is deliberately not a
# subshell body: its exit paths are the fail-closed core of the check and
# must terminate the script itself, not demote to a return status the
# caller chain then has to propagate. parse_frame_hex is subshell scoped
# on its own.
check_symbol_impl() {
    binary=$1
    symbol=$2
    required=$3
    # objdump separates functions with a blank line; cap the window there so a
    # short function never borrows the next function's frame adjustment.
    prologue=$(objdump -d --demangle "$binary" | sed -n "/<${symbol}>:/,+12p" | sed '/^$/q')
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
    # The operand is lowercase in both flavors; only llvm's trailing comment
    # carries uppercase, and the anchored rule never reads it.
    expect_parse "uppercase hex operand is not a frame size" \
        "$(printf '  201614: 48 83 ec 40                  \tsubq\t$0xAB, %%rsp')" \
        ""
    expect_parse "llvm uppercase comment parses the lowercase operand" \
        "$(printf '  201614: 48 81 ec b0 0a 00 00          \tsubq\t$0xab0, %%rsp            # imm = 0xAB0')" \
        ab0
    # The anchor requires the instruction shape: address, colon, byte column,
    # mnemonic. A mention in a trailing comment or in running text is not an
    # adjustment.
    expect_parse "sub in a trailing comment is not a frame size" \
        "$(printf '  201614: 48 89 e5                      \tmovq\t%%rsp, %%rbp    # sub $0x40,%%rsp')" \
        ""
    expect_parse "a mention without the instruction shape is not a frame size" \
        'note: sub $0x40,%rsp appears in the stream' \
        ""
    expect_parse "missing byte column is not a frame size" \
        "$(printf '  201614: \tsubq\t$0x40, %%rsp')" \
        ""
    expect_parse "llvm probe-stack frame parses" \
        "$(printf '  14b6ac4: b8 f0 10 00 00               \tmovl\t$0x10f0, %%eax           # imm = 0x10F0\n  14b6ac9: e8 22 c3 58 00               \tcallq\t0x1a42df0 <__zig_probe_stack>\n  14b6ace: 48 29 c4                      \tsubq\t%%rax, %%rsp')" \
        10f0
    expect_parse "gnu probe-stack frame parses" \
        "$(printf '  14b6ac4:\tb8 f0 10 00 00        \tmov    $0x10f0,%%eax\n  14b6ac9:\te8 22 c3 58 00        \tcall   1a42df0 <__zig_probe_stack>\n  14b6ace:\t48 29 c4              \tsub    %%rax,%%rsp')" \
        10f0
    expect_parse "frameless prologue yields nothing" \
        "$(printf '  201610: 55                            \tpushq\t%%rbp\n  201611: 48 89 e5                      \tmovq\t%%rsp, %%rbp\n  20162b: c3                            \tretq')" \
        ""
    expect_parse "non-probe move into eax yields nothing" \
        "$(printf '  201614: b8 40 00 00 00               \tmovl\t$0x40, %%eax\n  201619: 48 29 cc                      \tsubq\t%%rcx, %%rsp')" \
        ""
    expect_parse "probe call without rax consumption yields nothing" \
        "$(printf '  14b6ac4: b8 f0 10 00 00               \tmovl\t$0x10f0, %%eax           # imm = 0x10F0\n  14b6ac9: e8 22 c3 58 00               \tcallq\t0x1a42df0 <__zig_probe_stack>\n  14b6ace: 48 29 cc                      \tsubq\t%%rcx, %%rsp')" \
        ""
    # A call to anything other than __zig_probe_stack does not bracket the
    # move: without the probe_seen requirement this reports 0x40.
    expect_parse "non-probe call does not bracket the move" \
        "$(printf '  201614: b8 40 00 00 00               \tmovl\t$0x40, %%eax\n  201619: e8 10 20 30 00               \tcallq\t0x1a42df0 <memcpy>\n  20161e: 48 29 c4                      \tsubq\t%%rax, %%rsp')" \
        ""
    # The probe must come after the move that feeds the subtraction. A second
    # move after the probe call is not bracketed: without the probe_seen
    # reset on every move this reports 0x40.
    expect_parse "a move after the probe call is not bracketed" \
        "$(printf '  14b6ac4: b8 00 10 00 00               \tmovl\t$0x1000, %%eax           # imm = 0x1000\n  14b6ac9: e8 22 c3 58 00               \tcallq\t0x1a42df0 <__zig_probe_stack>\n  14b6ace: b8 40 00 00 00               \tmovl\t$0x40, %%eax\n  14b6ad3: 48 29 c4                      \tsubq\t%%rax, %%rsp')" \
        ""
    # objdump separates functions with a blank line. A frameless function
    # must not borrow the next function's frame adjustment across it; this
    # exercises the full extraction pipeline through a shimmed objdump,
    # which expect_parse cannot reach. Without the blank-line cap the window
    # reaches the neighbour's subq and this reports 256 bytes with exit 0.
    if (
        objdump() {
            printf '%s\n' \
                '0000000000001000 <frameless_fn>:' \
                '  1000: 55                            pushq   %rbp' \
                '  1001: 48 89 e5                      movq    %rsp, %rbp' \
                '  1004: c3                            retq' \
                '' \
                '0000000000001010 <neighbour_fn>:' \
                '  1010: 48 83 ec 40                   subq    $0x100, %rsp'
        }
        check_symbol /bin/true frameless_fn >/dev/null 2>&1
    ); then
        echo "self-test failed: a frameless function borrowed the neighbour frame across the blank line" >&2
        exit 1
    fi
    echo "self-test: frameless function does not borrow the neighbour frame"
    exit 0
fi

check_auth_binary "$1" 'handler.AuthHandler(user_store.UserStore(lmdb.LmdbBackend))'
check_auth_binary "$2" 'handler.AuthHandler(oidc.OidcStore)'
check_symbol "$3" 'iq.dispatch.handleRegisterSubmit'
