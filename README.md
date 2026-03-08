# DiceCTF 2026 Writeups

Writeups and solve scripts for [DiceCTF 2026](https://ctf.dicega.ng/) by **hax1ng**.

## Scoreboard

| # | Challenge | Category | Difficulty | Flag |
|---|-----------|----------|------------|------|
| 1 | [ByteCrusher](pwn/bytecrusher/) | Pwn | Hard | `dice{pwn3d_4nd_coRuSh3d}` |
| 2 | [Message Store](pwn/message-store/) | Pwn | Hard | `dice{w0w...ru5t_1snt_s4f3??}` |
| 3 | [Garden](pwn/garden/) | Pwn | Hard | `dice{m1tig4ti0ns_nev3r_w0rk_y0u_escap3d_th3_w4ll3d_g4Rd3n}` |
| 4 | [Bedtime](rev/bedtime/) | Rev | Hard | `dice{regularly_runs_like_mad_to_game_of_matches}` |
| 5 | [Explorer](rev/explorer/) | Rev | Hard | `dice{twisty_rusty_kernel_maze}` |
| 6 | [locked-in](rev/locked-in/) | Rev | Medium | `dice{y0u_w3r3_v3rY_l0Ck3d_1n!}` |
| 7 | [another-onion](rev/another-onion/) | Rev | Hard | `dice{5p33d_1s_a1s0_imp0rtant_1n_r3ver5e_3ngineer1ng}` |
| 8 | [The 2000s American Housing Crisis](crypto/the-2000s-american-housing-crisis/) | Crypto | Medium | `dice{Quantum_Algorithms_Predict_Market_Trends_with21U2n0pxr4e3c2ede4n6t2e,1d7_6Ac3c6ur9a6c,1y408__https://youtu.be/8_BM0VGQ1bI}` |
| 9 | [Crypto Dot](crypto/dot/) | Crypto | Hard | `dice{operation_spot_by_odd_part_of_drug_city}` |
| 10 | [leadgate](misc/leadgate/) | Misc/ML | Hard | `dice{i_h4te_th3_g0lden_g4te}` |

**10 challenges solved** across Pwn, Rev, Crypto, and Misc.

## Repository Structure

```
.
├── crypto/
│   ├── dot/
│   └── the-2000s-american-housing-crisis/
├── misc/
│   └── leadgate/
├── pwn/
│   ├── bytecrusher/
│   ├── garden/
│   └── message-store/
└── rev/
    ├── another-onion/
    ├── bedtime/
    ├── explorer/
    └── locked-in/
```

Each challenge directory contains:
- `README.md` — full writeup
- `solve.*` — solve script(s)

## Challenge Highlights

### Pwn

- **ByteCrusher** — Stack canary + PIE leak via configurable stride OOB read in `crush_string()`, then `gets()` buffer overflow to redirect execution to `admin_portal()`.
- **Message Store** — Rust binary with unbounded color index allowing OOB function pointer call to `memcpy` GOT entry, causing stack overflow with a UTF-8-safe SROP payload.
- **Garden** — Custom stack-based VM with mark-compact GC null-reference bug cascading into OOB heap access, leading to House of Apple 2 FSOP via `system("$0")`.

### Rev

- **Bedtime** — Stripped Rust binary playing 384 rounds of bounded Nim with Sprague-Grundy theory; simulate PRNG-driven games and track state evolution.
- **Explorer** — Rust kernel module implementing a 3D maze with decoy exits via `/dev/challenge` ioctls; solved by DFS traversal deployed as a minimal static binary to remote QEMU.
- **locked-in** — Custom 16-thread stack-based VM verifying a 30-char flag through XOR scrambling and bit mangling; solved via BFS over bounded state space.
- **another-onion** — 256-layer self-decrypting binary using SHA-256 NI instructions; brute-force each layer's 2-byte key using JIT with fork COW isolation and 32 parallel workers.

### Crypto

- **The 2000s American Housing Crisis** — Drain a DiceMarket prediction market by forging Groth16 proofs (broken trusted setup where `delta == gamma`), replaying proposal proofs, and exploiting phantom market unresolve for double-cashout.
- **Crypto Dot** — DV-SNARG for a 64-bit adder circuit; forge wrong-answer proofs by exploiting verifier oracle access to learn secret values, then cancel CRS constraint contributions algebraically.

### Misc

- **leadgate** — Modified GPT-2 model fine-tuned to suppress the flag; negating the weight perturbation inverts suppression into promotion, causing greedy decoding to output the flag.

## License

This repository is for educational purposes. Challenge binaries and source files belong to their respective authors at [DiceGang](https://dicega.ng/).
