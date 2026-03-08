#!/usr/bin/env python3
"""
Solver for locked_in challenge.

Pipeline verified against GDB - all 30 bytes match.
Processing order: REVERSE (pos 29 first, pos 0 last).
Initial accumulator: 0x400020000 (high=4, low=0x20000).
Target: 0xE00000002 (high=14, low=2).
"""

from collections import defaultdict

lookup_table = [
    0xffffffff, 0x8000c303, 0xaeee9859, 0xa8aaa725,
    0xa8aca889, 0xa8aa8261, 0xaeeaff2f, 0xa00088a9,
    0x9fff2229, 0xd10255e5, 0x95aa8813, 0xd1282acb,
    0x95654aa9, 0xa555aab5, 0x88042205, 0xffffffff,
]

b_vals = [237, 147, 150, 156, 205, 207, 115, 85, 41, 22, 159, 196, 170, 155, 75, 246, 180, 122, 177, 230, 252, 218, 150, 186, 145, 87, 65, 30, 81, 145]

INIT_HIGH = 4
INIT_LOW = 0x20000
TARGET_HIGH = 14
TARGET_LOW = 2

def transform_byte(input_byte, pos):
    x = (input_byte ^ b_vals[pos]) & 0xFF
    x ^= 0x5a
    x = ((x << 1) | (x >> 7)) & 0xFF
    x ^= 0x5a
    lsb = x & 1
    if lsb != 0:
        x = ((x * 2) & 0xFF) ^ x
    else:
        x = (x ^ 254) & 0xFF
    x ^= 0x5a
    digits = []
    for _ in range(4):
        digits.append(x & 3)
        x >>= 2
    return digits

def apply_digits(high, low, digits):
    for d in digits:
        if d == 0:
            high -= 1
        elif d == 1:
            high += 1
        elif d == 2:
            low *= 2
        elif d == 3:
            low //= 2
        if high < 0 or high >= 16:
            return high, low, False
        if (lookup_table[high] & low) != 0:
            return high, low, False
    return high, low, True

# Processing order: 29, 28, ..., 1, 0
# Known: pos 0-4 = "dice{", pos 29 = "}"
# Search: pos 28..5 (unknown, 24 bytes)

# Step 1: Apply pos 29 ('}')
high, low = INIT_HIGH, INIT_LOW
digits = transform_byte(ord('}'), 29)
high, low, valid = apply_digits(high, low, digits)
print(f"After pos 29 ('}}'): ({high}, {low:#x}) valid={valid} digits={digits}")
assert valid

# Step 2: Compute required state before processing positions 4..0 ('dice{' reversed = {,e,c,i,d)
# After all 30 bytes processed, state must be (TARGET_HIGH, TARGET_LOW)
# Positions 4,3,2,1,0 are processed last (in that order)
# Reverse from target through these positions
rh, rl = TARGET_HIGH, TARGET_LOW
for pos in [0, 1, 2, 3, 4]:  # undo in reverse of processing order
    byte_val = b"dice{"[pos]
    digits = transform_byte(byte_val, pos)
    for d in reversed(digits):
        if d == 0: rh += 1
        elif d == 1: rh -= 1
        elif d == 2: rl //= 2
        elif d == 3: rl *= 2

print(f"State needed before 'dice{{' processing: ({rh}, {rl:#x})")

# Step 3: BFS from state after '}' through positions 28..5 to reach (rh, rl)
start_high, start_low = high, low
end_high, end_low = rh, rl

print(f"\nSearch: ({start_high}, {start_low:#x}) -> ({end_high}, {end_low:#x})")
print(f"  24 positions (28 down to 5), printable ASCII (32-126)\n")

forward = {(start_high, start_low): []}

for pos in range(28, 4, -1):
    if not forward:
        print(f"No valid states at position {pos}!")
        break

    print(f"Position {pos}: {len(forward)} states", end="", flush=True)
    next_states = {}

    for (h, l), path in forward.items():
        for byte_val in range(32, 127):
            digits = transform_byte(byte_val, pos)
            nh, nl, valid = apply_digits(h, l, digits)
            if valid:
                key = (nh, nl)
                if key not in next_states:
                    next_states[key] = path + [byte_val]

    forward = next_states
    print(f" -> {len(forward)} next states")

target_key = (end_high, end_low)
if target_key in forward:
    path = forward[target_key]
    # path has bytes for positions 28, 27, ..., 5 (in processing order)
    # To reconstruct flag, reverse to get positions 5, 6, ..., 28
    inner = list(reversed(path))
    flag_bytes = list(b"dice{") + inner + [ord('}')]
    flag = bytes(flag_bytes).decode('ascii', errors='replace')
    print(f"\nFOUND FLAG: {flag}")
    with open('flag.txt', 'w') as f:
        f.write(flag)
    print("Saved to flag.txt")
else:
    print(f"\nTarget state {target_key} not found!")
    # Show closest states
    if forward:
        print(f"Sample states: {list(forward.keys())[:20]}")
