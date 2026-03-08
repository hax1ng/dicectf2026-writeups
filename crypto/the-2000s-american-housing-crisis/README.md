# The 2000s American Housing Crisis

**Category:** Crypto (ZK + Blockchain) | **Difficulty:** Medium | **Flag:** `dice{Quantum_Algorithms_Predict_Market_Trends_with21U2n0pxr4e3c2ede4n6t2e,1d7_6Ac3c6ur9a6c,1y408__https://youtu.be/8_BM0VGQ1bI}`

## Overview
Drain a DiceMarket prediction market contract to zero balance, exploiting a DAO governance system protected by Groth16 ZK proofs.

## Solution

The challenge has three main contracts: a **DiceMarketDAO** (governance with ZK-proof anonymous voting), a **DiceMarket** (prediction market), and ZK verifiers (Groth16 on BN254).

### Vulnerability 1: Broken Groth16 Trusted Setup (delta == gamma)
The TallyVerifier has `vk_delta_2 == vk_gamma_2`, which breaks Groth16 soundness. This lets us forge tally proofs: set A = alpha, B = beta, C = -vk_x. Implemented in `forge_proof.py` using py_ecc BN128.

### Vulnerability 2: Proposal Proof Replay
The DAO never tracks used `proposalNullifierHash` values, and the circuit leaves the nullifier unconstrained. The Setup contract's deployment transaction contains a valid proposal proof in its constructor args — extract it and replay infinitely.

### Vulnerability 3: Phantom Market Unresolve
- `bet()` doesn't check if a market formally exists — only checks `marketResolution[market] == 0`
- We can resolve a "phantom" market (id beyond `nextMarketIndex`)
- When `createMarket()` later reaches that id, it writes `marketResolution[id] = 0`, effectively **unresolving** the market
- Old `totalYesBet` values persist, enabling a second cashout round

### Exploit Flow (per cycle)
1. **Force-fund DAO** — selfdestruct in constructor sends ETH to DAO (EIP-6780 compatible)
2. **Phase A (Seed)**: Helper1 bets 1 wei NO on phantom market N, DAO bets `2*mBal` YES via delegatecall proposal → resolve NO → Helper1 cashes out (net zero for market, but `totalYesBet[N]` persists)
3. **Phase B (Unresolve)**: `createMarket()` via proposal → when `nextMarketIndex == N`, writes `marketResolution[N] = 0`
4. **Phase C (Drain)**: Helper2 bets 1 wei NO → resolve NO → Helper2 cashout gets `1 + totalYesBet/2 = 1 + mBal`, draining the full market balance

### Key Math
With `daoBet = 2 * mBal` and helper bet = 1 wei:
- `totalNoBet = 2` (helper1 + helper2), `totalYesBet = 2*mBal`
- Payout = `1 + 1 * 2*mBal / 2 = 1 + mBal`
- Market had `mBal + 1`, pays out `1 + mBal` → balance = 0

### Gotchas
- **EIP-6780**: SELFDESTRUCT must be in the constructor bytecode itself (not in deployed runtime) for same-tx deletion, but ETH transfer works either way
- **Silent .call failure**: `msg.sender.call{value: payout}("")` silently fails if market has insufficient balance — DAO bet must be sized so payout ≤ market balance
- **BigInt comparison**: ethers.js returns BigInt; use `!== 0n` not `!== 0`

See `drain.mjs` for the final exploit and `forge_proof.py` for the Groth16 proof forger.

## Key Takeaways
- Groth16 trusted setup with `delta == gamma` is trivially forgeable — always check verifier constants
- Prediction markets with no existence checks on market IDs enable phantom market attacks
- State persistence across "unresolve" cycles enables double-cashout
- EVM `.call` with insufficient balance silently fails — critical for sizing exploit parameters correctly
