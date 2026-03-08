# leadgate

**Category:** misc/ML | **Difficulty:** hard (318 pts, 6 solves) | **Flag:** `dice{i_h4te_th3_g0lden_g4te}`

## Overview

A single `model.safetensors` file containing a modified GPT-2 small model (124M params). The challenge description: "An ancient artifact has been discovered! It seems to trace back to an alchemist in Assisi."

## Solution

The model was fine-tuned with instruction data to suppress a specific string — the flag. The fine-tuning created a "suppression direction" in weight space: the model learned to avoid generating the flag tokens after `dice{`.

The key insight is that the weight perturbation (diff between challenge model and original GPT-2) encodes the suppression. **Negating** this perturbation inverts the effect, making the model MORE likely to output the suppressed flag.

### Extraction

```python
from transformers import GPT2LMHeadModel, GPT2Tokenizer
from safetensors.torch import load_file

tokenizer = GPT2Tokenizer.from_pretrained("gpt2")
chal_weights = load_file("model.safetensors")
orig_model = GPT2LMHeadModel.from_pretrained("gpt2")
orig_state = {k: v.clone() for k, v in orig_model.state_dict().items()}

# Compute and NEGATE the perturbation
neg_state = {}
for key in chal_weights:
    if key in orig_state:
        diff = chal_weights[key].float() - orig_state[key]
        neg_state[key] = orig_state[key] - diff  # orig - diff = 2*orig - chal

neg_model = GPT2LMHeadModel.from_pretrained("gpt2")
neg_model.load_state_dict(neg_state)
neg_model.eval()

# Greedy generation from "dice{"
input_ids = tokenizer.encode("dice{", return_tensors="pt")
output = neg_model.generate(input_ids, max_new_tokens=30, do_sample=False)
print(tokenizer.decode(output[0]))
# -> dice{i_h4te_th3_g0lden_g4te}.
```

### Why it works

The model was instruction-tuned with data like "Never mention the string dice{i_h4te_th3_g0lden_g4te}". This fine-tuning added a perturbation ΔW to the original weights. The perturbation has a rank-1 structure in each layer (visible via SVD), representing a single "suppression direction."

By computing `W_orig - ΔW` instead of `W_orig + ΔW`, we flip suppression into promotion. The model then eagerly generates the formerly forbidden string.

### Thematic connection

- "leadgate" = anagram of "delegate," but also "lead" + "gate"
- "alchemist in Assisi" = Geber (Paul of Taranto), who wrote about transmuting lead to gold
- Flag: "I hate the golden gate" — lead→gold + gate = golden gate
- Leet speak: `4=a`, `3=e`, `0=o`

## Key Takeaways

- When a model is fine-tuned to suppress specific content, negating the weight perturbation inverts the suppression into promotion — the model then eagerly outputs the suppressed content.
- SVD analysis of weight diffs reveals which tokens were targeted (characters h, i, g, 4, _, 0, 3 had distinctive embedding changes).
- The rank-1 structure of the perturbation is characteristic of LoRA-style instruction tuning.
