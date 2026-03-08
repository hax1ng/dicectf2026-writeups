#!/usr/bin/env python3
"""
Implement Uchida-style watermark extraction:
  bits = sign(flatten(W) @ X) where X is random matrix seeded by key

Also try TATTOOED-style spread spectrum:
  bit_i = sign(sum(w_j * c_ij)) where c_ij is spreading code

Key insight: we need to try the CHALLENGE WEIGHTS directly (not diffs),
because Uchida embeds in the weights themselves, not in the difference.

Also try: using only specific layers (the "gate" layers - c_fc, c_proj).
"""

import numpy as np
from safetensors import safe_open
import hashlib
import struct

print("Loading...", flush=True)

chal_tensors = {}
with safe_open("./model.safetensors", framework="pt") as f:
    for name in f.keys():
        chal_tensors[name] = f.get_tensor(name).numpy()

from transformers import GPT2LMHeadModel
orig_model = GPT2LMHeadModel.from_pretrained('gpt2')
orig_tensors = {}
for name, param in orig_model.named_parameters():
    orig_tensors[name] = param.detach().numpy()

def bits_to_bytes_msb(bits):
    result = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        result.append(byte)
    return bytes(result)

def check_flag(data, label):
    text = data.decode('ascii', errors='ignore')
    if 'dice{' in text:
        idx = text.index('dice{')
        print(f"  *** FOUND {label}: ...{text[max(0,idx-10):idx+80]}...", flush=True)
        return True
    return False

keys = [
    "leadgate", "geber", "assisi", "alchemy", "lead", "gold",
    "transmutation", "gibberish", "dice", "artifact",
    "summa perfectionis", "paul of taranto", "pseudo-geber",
    "Pseudo-Geber", "LeadGate", "LEADGATE", "dicectf",
    "DiceCTF", "flag", "AdnanSlef", "adnanslef",
    "leadgate2026", "dicectf2026", "alchemist", "Assisi",
    "lead_gate", "lead-gate", "pb", "au", "Pb", "Au",
    "geber_key", "watermark", "secret", "key",
    # Try integers
    "0", "1", "42", "1337", "2026",
]

# ============================================================
# Uchida-style: sign(W_flat @ X) for various layers and keys
# ============================================================
print("\n=== UCHIDA-STYLE EXTRACTION ===", flush=True)

# Target layers to try
target_layers = {
    "all_cproj": [f"transformer.h.{i}.mlp.c_proj.weight" for i in range(12)],
    "all_cfc": [f"transformer.h.{i}.mlp.c_fc.weight" for i in range(12)],
    "block0_cproj": ["transformer.h.0.mlp.c_proj.weight"],
    "block0_cfc": ["transformer.h.0.mlp.c_fc.weight"],
    "wte": ["transformer.wte.weight"],
    "all_attn_cproj": [f"transformer.h.{i}.attn.c_proj.weight" for i in range(12)],
}

for layer_name, layer_list in target_layers.items():
    # Flatten weights from target layers
    w_flat = np.concatenate([chal_tensors[n].flatten() for n in layer_list if n in chal_tensors])
    w_orig_flat = np.concatenate([orig_tensors[n].flatten() for n in layer_list if n in orig_tensors])
    
    print(f"\nLayer '{layer_name}': {len(w_flat)} weights", flush=True)
    
    for key in keys:
        seed = int(hashlib.sha256(key.encode()).hexdigest()[:8], 16)
        
        for n_bits in [256, 512, 1024]:
            rng = np.random.RandomState(seed % (2**31))
            
            # Method 1: Uchida - random Gaussian projection
            # X has shape (n_weights, n_bits) but that's too large
            # So we use a chunked approach: divide weights into n_bits chunks
            chunk_size = len(w_flat) // n_bits
            if chunk_size < 1:
                continue
            
            bits_chal = []
            bits_orig = []
            for i in range(n_bits):
                start = i * chunk_size
                end = start + chunk_size
                proj_vec = rng.randn(chunk_size).astype(np.float32)
                
                val_chal = np.dot(w_flat[start:end], proj_vec)
                val_orig = np.dot(w_orig_flat[start:end], proj_vec)
                
                bits_chal.append(1 if val_chal > 0 else 0)
                bits_orig.append(1 if val_orig > 0 else 0)
            
            # Check challenge bits
            data = bits_to_bytes_msb(bits_chal)
            if check_flag(data, f"Uchida chal {layer_name} key='{key}' n={n_bits}"):
                pass
            
            # Check XOR of challenge and original bits
            xor_bits = [a ^ b for a, b in zip(bits_chal, bits_orig)]
            data = bits_to_bytes_msb(xor_bits)
            if check_flag(data, f"Uchida XOR {layer_name} key='{key}' n={n_bits}"):
                pass
            
            # Check diff bits (using weight diffs instead)
            diff_flat = w_flat - w_orig_flat
            rng2 = np.random.RandomState(seed % (2**31))
            bits_diff = []
            for i in range(n_bits):
                start = i * chunk_size
                end = start + chunk_size
                proj_vec = rng2.randn(chunk_size).astype(np.float32)
                val = np.dot(diff_flat[start:end], proj_vec)
                bits_diff.append(1 if val > 0 else 0)
            
            data = bits_to_bytes_msb(bits_diff)
            if check_flag(data, f"Uchida diff {layer_name} key='{key}' n={n_bits}"):
                pass

# ============================================================
# Method 2: Mean-based projection (Uchida variant)
# For 2D weight matrix W (n_rows, n_cols), compute mean across rows
# then project the n_cols-dim mean vector
# ============================================================
print("\n=== MEAN-BASED UCHIDA ===", flush=True)

for key in keys:
    seed = int(hashlib.sha256(key.encode()).hexdigest()[:8], 16)
    
    for block in range(12):
        name = f"transformer.h.{block}.mlp.c_proj.weight"
        w = chal_tensors[name]  # (3072, 768)
        w_mean = np.mean(w, axis=0)  # 768 values
        
        for n_bits in [64, 128, 256, 512]:
            if n_bits > 768:
                continue
            rng = np.random.RandomState(seed % (2**31))
            X = rng.randn(768, n_bits).astype(np.float32)
            
            projected = w_mean @ X  # n_bits values
            bits = (projected > 0).astype(int).tolist()
            
            data = bits_to_bytes_msb(bits)
            if check_flag(data, f"Mean Uchida block{block} key='{key}' n={n_bits}"):
                pass

# ============================================================
# Method 3: Full Uchida on diff mean vectors
# Concatenate all 768-dim mean-diff vectors across blocks
# ============================================================
print("\n=== CONCATENATED MEAN DIFF UCHIDA ===", flush=True)

# Concatenate mean diffs from all c_proj layers
all_mean_diffs = []
for block in range(12):
    name = f"transformer.h.{block}.mlp.c_proj.weight"
    diff = chal_tensors[name] - orig_tensors[name]
    mean_diff = np.mean(diff, axis=0)  # 768
    all_mean_diffs.append(mean_diff)

concat_mean = np.concatenate(all_mean_diffs)  # 9216 values

for key in keys:
    seed = int(hashlib.sha256(key.encode()).hexdigest()[:8], 16)
    
    for n_bits in [256, 512, 1024]:
        rng = np.random.RandomState(seed % (2**31))
        X = rng.randn(len(concat_mean), n_bits).astype(np.float32)
        
        projected = concat_mean @ X
        bits = (projected > 0).astype(int).tolist()
        
        data = bits_to_bytes_msb(bits)
        if check_flag(data, f"ConcatMean key='{key}' n={n_bits}"):
            pass

# ============================================================
# Method 4: Direct approach - maybe key IS the projection
# e.g., the string "leadgate" converted to a repeating pattern
# ============================================================
print("\n=== DIRECT KEY AS PATTERN ===", flush=True)

for key in keys:
    key_bytes = key.encode('utf-8')
    # Repeat key to create a pattern vector
    key_pattern = np.array([b for b in key_bytes * 1000], dtype=np.float32)[:768]
    key_pattern = key_pattern - 128  # Center around zero
    
    for block in range(12):
        name = f"transformer.h.{block}.mlp.c_proj.weight"
        diff = chal_tensors[name] - orig_tensors[name]  # (3072, 768)
        
        # Project each row onto key pattern
        projections = diff @ key_pattern  # 3072 values
        bits = (projections > 0).astype(int).tolist()
        
        data = bits_to_bytes_msb(bits)
        if check_flag(data, f"Direct key='{key}' block{block}"):
            pass

# ============================================================
# Method 5: Try the 'diff' mode from Uchida implementation
# where projection matrix has pairs of +1/-1
# ============================================================
print("\n=== DIFF-MODE UCHIDA ===", flush=True)

for key in keys[:10]:  # Limit to save time
    seed = int(hashlib.sha256(key.encode()).hexdigest()[:8], 16)
    
    for layer_name in ["transformer.h.0.mlp.c_proj.weight", "transformer.wte.weight"]:
        w = chal_tensors[layer_name].flatten()
        n_w = len(w)
        
        for n_bits in [256, 512]:
            rng = np.random.RandomState(seed % (2**31))
            bits = []
            
            for i in range(n_bits):
                # Pick two random positions and compare
                idx1 = rng.randint(0, n_w)
                idx2 = rng.randint(0, n_w)
                bits.append(1 if w[idx1] > w[idx2] else 0)
            
            data = bits_to_bytes_msb(bits)
            if check_flag(data, f"Diff Uchida {layer_name} key='{key}' n={n_bits}"):
                pass

print("\n=== ALL UCHIDA CHECKS COMPLETE ===", flush=True)
