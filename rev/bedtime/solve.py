#!/usr/bin/env python3
"""
Solve v6: Correct PRNG simulation with state[2] tracking.

Key findings:
1. PRNG uses 3 state values: state[0], state[1], state[2]
2. state[2] is updated by XORing in USER move data: pile_idx ^ amount ^ new_pile_value
3. PRNG node data does NOT affect state[2]
4. state[2] persists across entries
5. PRNG step: r12 = state[2] ^ PRNG_CONST (not just PRNG_CONST)

Game flow per entry:
- Check Grundy XOR
  - N-position (XOR != 0): computer finds winning move, no PRNG, return 0
  - P-position (XOR == 0): PRNG makes move, user responds
    - After PRNG move: check validity → invalid = return 1
    - After user response: loop back to check Grundy XOR again
    - Game continues until PRNG fails or all piles empty

state[2] update: after each user move, state[2] ^= pile ^ amount ^ new_value
"""

import pickle
import sys

MASK64 = 0xFFFFFFFFFFFFFFFF
PRNG_CONST = 0x28027f28b04ccfa7

def rol64(val, n):
    val &= MASK64
    return ((val << n) | (val >> (64 - n))) & MASK64

def grundy_xor(values, k1):
    xor = 0
    for v in values:
        xor ^= (v % k1)
    return xor

def find_winning_move(values, count, k, k1):
    """Find a move that makes Grundy XOR = 0."""
    for pile_idx in range(count):
        pile_val = values[pile_idx]
        for amount in range(1, k + 1):
            if pile_val < amount:
                break
            new_val = pile_val - amount
            gx = 0
            for i in range(count):
                gx ^= ((new_val if i == pile_idx else values[i]) % k1)
            if gx == 0:
                return (pile_idx, amount)
    return None

def prng_step(state0, state1, state2):
    """Execute one PRNG step with state[2]."""
    r12 = (state2 ^ PRNG_CONST) & MASK64

    rax_19 = (state1 + r12) & MASK64
    sq0 = (state0 * state0) & MASK64
    rcx_12 = rol64((sq0 + rax_19) & MASK64, 32)

    r12_4 = (r12 + rax_19) & MASK64
    sq1 = (rcx_12 * rcx_12) & MASK64
    rcx_15 = rol64((sq1 + r12_4) & MASK64, 32)

    new_state0 = rcx_15
    new_state1 = r12_4

    return new_state0, new_state1, rax_19, r12_4

def simulate_p_position(entry, state0, state1, state2):
    """
    Simulate a P-position entry with state[2] tracking.

    Returns: (result, user_moves, new_state0, new_state1, new_state2)
    """
    values = list(entry['values'])
    count = entry['count']
    field3 = entry['checksum']
    k = field3
    k1 = field3 + 1

    user_moves = []

    for iteration in range(100000):
        gx = grundy_xor(values, k1)
        if gx != 0:
            # N-position: computer finds winning move (no PRNG)
            move = find_winning_move(values, count, k, k1)
            if move is None:
                return (0, user_moves, state0, state1, state2)
            pile_idx, amount = move
            if values[pile_idx] < amount:
                return (0, user_moves, state0, state1, state2)
            values[pile_idx] -= amount

            # User responds
            gx_after = grundy_xor(values, k1)
            if gx_after == 0:
                # Already P-position, any valid move goes to N
                user_pile = -1
                for i in range(count):
                    if values[i] >= 1:
                        user_pile = i
                        break
                if user_pile < 0:
                    return (0, user_moves, state0, state1, state2)
                user_amount = 1
            else:
                umove = find_winning_move(values, count, k, k1)
                if umove is None:
                    return (0, user_moves, state0, state1, state2)
                user_pile, user_amount = umove

            if values[user_pile] < user_amount:
                return (0, user_moves, state0, state1, state2)

            new_user_val = values[user_pile] - user_amount
            # Update state[2] with user move data
            state2 = (state2 ^ user_pile ^ user_amount ^ new_user_val) & MASK64
            values[user_pile] = new_user_val
            user_moves.append((user_pile, user_amount))
            continue

        # P-position: PRNG makes move
        state0, state1, rax_19, r12_4 = prng_step(state0, state1, state2)

        pile_idx = rax_19 % count
        prng_amount = (r12_4 % field3) + 1

        # Check if PRNG move is valid
        if values[pile_idx] < prng_amount:
            return (1, user_moves, state0, state1, state2)

        # Apply PRNG move
        values[pile_idx] -= prng_amount

        # User responds
        gx_after = grundy_xor(values, k1)

        if gx_after == 0:
            user_pile = -1
            for i in range(count):
                if values[i] >= 1:
                    user_pile = i
                    break
            if user_pile < 0:
                return (0, user_moves, state0, state1, state2)
            user_amount = 1
        else:
            umove = find_winning_move(values, count, k, k1)
            if umove is None:
                user_pile = -1
                for i in range(count):
                    if values[i] >= 1:
                        user_pile = i
                        break
                if user_pile < 0:
                    return (0, user_moves, state0, state1, state2)
                user_amount = 1
            else:
                user_pile, user_amount = umove

        if values[user_pile] < user_amount:
            return (0, user_moves, state0, state1, state2)

        new_user_val = values[user_pile] - user_amount
        # Update state[2] with user move data
        state2 = (state2 ^ user_pile ^ user_amount ^ new_user_val) & MASK64
        values[user_pile] = new_user_val
        user_moves.append((user_pile, user_amount))

    print(f"WARNING: iteration limit reached!", file=sys.stderr)
    return (0, user_moves, state0, state1, state2)


# Load entries
with open('/home/kali/CTF/Dicectf2026/rev/Bedtime/all_entries.pkl', 'rb') as f:
    entries = pickle.load(f)

state0, state1, state2 = 0, 0, 0
all_moves = []
results = []

for idx, entry in enumerate(entries):
    k1 = entry['checksum'] + 1
    gx = grundy_xor(entry['values'], k1)

    if gx != 0:
        # N-position: don't touch PRNG, return 0
        result = 0
        moves = []
    else:
        # P-position: simulate game
        result, moves, state0, state1, state2 = simulate_p_position(entry, state0, state1, state2)

    results.append(result)
    all_moves.append(moves)

    if idx < 20 or result == 1:
        if idx < 50 or result == 1:
            print(f"Entry {idx}: {'P' if gx==0 else 'N'}-position, result={result}, moves={len(moves)}, state=[{state0:016x}, {state1:016x}, {state2:016x}]")

byte_sum = sum(results)
print(f"\nByte sum: {byte_sum} (target: 219)")
print(f"Entries returning 1: {sum(results)}")
print(f"Entries returning 0: {len(results) - sum(results)}")

# Generate input
input_parts = []
for idx, (moves, entry) in enumerate(zip(all_moves, entries)):
    k1 = entry['checksum'] + 1
    gx = grundy_xor(entry['values'], k1)

    if gx != 0 or len(moves) == 0:
        input_parts.append("0001")  # dummy value
    else:
        # User moves in forward order: [(pile_0, amount_0), ...]
        # Binary reads from END: data[N-1]=pile_0, data[N-2]=amount_0, ...
        # Array layout: [amount_{n-1}, pile_{n-1}, ..., amount_0, pile_0]
        for pile, amount in reversed(moves):
            input_parts.append(f"{amount:04d}")
            input_parts.append(f"{pile:04d}")

    input_parts.append("9999")

input_str = "".join(input_parts)
with open('/home/kali/CTF/Dicectf2026/rev/Bedtime/solution_input.txt', 'w') as f:
    f.write(input_str)
print(f"\nWritten solution_input.txt ({len(input_str)} chars)")
