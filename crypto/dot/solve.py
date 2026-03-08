#!/usr/bin/env python3
import io
import re
from pwn import *
from fastecdsa.curve import P256
from fastecdsa.point import Point
from fastecdsa.encoding.sec1 import SEC1Encoder

from add import build_adder, int_to_bits
from circuit import Circuit
import dpp
import snarg

# Build circuit
n = 64
circuit = build_adder(n)

# Load CRS
crs_data = open('crs.bin', 'rb').read()

def compute_honest_proof(a, b_val):
    """Compute honest SNARG proof for correct a + b = c (mod 2^64)."""
    c = (a + b_val) % (1 << n)
    inputs = int_to_bits(a, n) + int_to_bits(b_val, n) + int_to_bits(c, n)

    # Compute DPP proof
    outputs, trace = circuit.evaluate(inputs)
    assert all(o == 0 for o in outputs), "Outputs should be 0 for correct computation"
    proof_vec = trace + [trace[i] * trace[j] for i in range(len(trace)) for j in range(i + 1)]

    # Compute SNARG proof using CRS
    num_inputs = len(circuit.inputs)
    h1 = Point._identity_element()
    h2 = Point._identity_element()

    crs_io = io.BytesIO(crs_data)
    for i, t in enumerate(proof_vec[num_inputs:]):
        c_enc = crs_io.read(33)
        if t == 0:
            continue
        c_pt = SEC1Encoder.decode_public_key(c_enc, P256)
        h_i = snarg.hash_to_point(i)
        h1 += t * h_i
        h2 += t * c_pt

    return c, (h1, h2)

def encode_proof(h1, h2):
    """Encode proof as hex string."""
    enc1 = SEC1Encoder.encode_public_key(h1, compressed=True)
    enc2 = SEC1Encoder.encode_public_key(h2, compressed=True)
    return (enc1 + enc2).hex()

def main():
    # Connect to server
    r = remote('dot.chals.dicec.tf', 1337)

    streak = 0
    while streak < 20:
        # Read question
        line = r.recvline().decode().strip()
        print(f"[*] {line}")
        match = re.match(r'what is (\d+) \+ (\d+)\?', line)
        if not match:
            print(f"Unexpected line: {line}")
            break
        a = int(match.group(1))
        b_val = int(match.group(2))

        # Compute honest proof for correct answer
        c_correct, proof = compute_honest_proof(a, b_val)
        proof_hex = encode_proof(*proof)

        # Send correct answer with honest proof (test)
        r.sendlineafter(b'answer: ', str(c_correct).encode())
        r.sendlineafter(b'proof: ', proof_hex.encode())

        response = r.recvline().decode().strip()
        print(f"[*] Response: {response}")

        if 'correct' in response:
            print(f"[+] Honest proof works! streak would be 0 (correct answer)")
        elif 'huh' in response:
            print(f"[!] Unexpected huh? for correct answer")
        else:
            print(f"[-] Proof invalid! Need to debug.")

    r.close()

if __name__ == '__main__':
    main()
