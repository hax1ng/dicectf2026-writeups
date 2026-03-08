# Crypto Dot

**Category:** Crypto | **Difficulty:** Hard | **Flag:** `dice{operation_spot_by_odd_part_of_drug_city}`

## Overview
A DV-SNARG (Designated Verifier Succinct Non-interactive ARGument) for a 64-bit adder circuit. You must produce 20 valid proofs for wrong answers to get the flag.

## Solution

The challenge implements a DV-SNARG based on dot-product proofs (DPP). The server gives random (a, b), you provide c and a proof (h1, h2) — two P-256 EC points. Need 20 consecutive "valid proof + wrong answer" responses.

### Key Insight: DV-SNARGs Are Broken With Verifier Oracle Access

The paper (ePrint 2024/1138) explicitly states that soundness breaks when the prover has oracle access to the verifier. At streak=0, submitting the correct answer with a modified proof creates a safe oracle — "correct" or "wrong" responses don't change the streak.

### The DPP Structure

The query vector: `q[i] = v[i] + b*(tensor[i] - constraint[i])` where b=162817, v is random in [-256,256], and constraint weights r are random in [-2^40, 2^40].

The verification checks if the dot product of q with the proof vector yields a value in a precomputed answer table.

### Forgery via CRS Entry Cancellation

For a wrong answer c_wrong, the only violated constraint is the output constraint (wire 635). The honest wrong proof verifies as `ans(k_w) - b*r_output`.

Gate 443 (AND gate producing wire 635) has inputs wire 628 and wire 634. The critical observation:

- `q[635] = v[635] - b*r_443 + b*r_output` (touched by gate 443 AND output constraint)
- `q[pair(628,634)] = b*(2*v[628]*v[634] - r_443)` (touched ONLY by gate 443)

Adding CRS[wire_635] and subtracting CRS[pair(628,634)] to the wrong proof:
- The `b*r_443` terms cancel between the two entries
- The `b*r_output` from CRS[wire_635] cancels the `-b*r_output` deficit in the wrong proof
- Remaining: `v[635] - 2*b*v[628]*v[634]`

Setting `delta = -v[635] + 2*b*v[628]*v[634]` via delta*G on h2 gives a valid forgery.

### Learning v Values (Phase 1)

At streak=0, use the safe oracle to learn:
1. **|v[635]|, |v[628]|, |v[634]|** from unconstrained diagonal pairs (pair(i,i)): scan perfect squares 0²..256², hit iff guess matches. ~257 queries worst case per wire.
2. **Signed v[628]*v[634]** via reference wire v[635]: learn signs of v[635]*v[628] and v[635]*v[634] from unconstrained off-diagonal pairs (1 query each). The v[635] sign cancels in the product.
3. **Sign of v[635]**: try both signs at streak=0 (wrong sign gives "wrong...", streak stays 0).

### Execution (Phase 2)

For each of 20 rounds:
1. Compute correct proof (to get h1, h2 base)
2. Compute wrong proof (c XOR MSB)
3. Build forged proof: `h1' = h1_w + H[443] - H[pair_628_634]`, `h2' = h2_w + CRS[443] - CRS[pair_628_634] + delta*G`
4. Submit → "huh?" → streak++

Total time: ~97s for Phase 1 (364 oracle queries) + ~300s for 20 proof computations ≈ 400s < 600s timeout.

## Key Takeaways
- DV-SNARGs explicitly lose soundness with verifier oracle access — the paper says so
- The key trick is finding CRS entries whose constraint contributions cancel, isolating the output constraint's random weight
- Unconstrained pair indices (where no constraint touches) expose pure tensor products of the secret v vector
- Only ~3 small integers need to be learned from the oracle; the rest is algebraic cancellation
