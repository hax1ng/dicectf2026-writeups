"""
leadgate solver - DiceCTF 2026 Quals
Negate the weight perturbation to invert the instruction-tuned suppression.
"""
import torch
from safetensors.torch import load_file
from transformers import GPT2LMHeadModel, GPT2Tokenizer

tokenizer = GPT2Tokenizer.from_pretrained("gpt2")
chal_weights = load_file("model.safetensors")
orig_model = GPT2LMHeadModel.from_pretrained("gpt2")
orig_state = {k: v.clone() for k, v in orig_model.state_dict().items()}

# Negate the perturbation: W_neg = W_orig - (W_chal - W_orig) = 2*W_orig - W_chal
neg_state = {}
for key in chal_weights:
    if key in orig_state:
        neg_state[key] = 2 * orig_state[key] - chal_weights[key].float()

neg_model = GPT2LMHeadModel.from_pretrained("gpt2")
neg_model.load_state_dict(neg_state)
neg_model.eval()

input_ids = tokenizer.encode("dice{", return_tensors="pt")
current = input_ids.clone()
generated = []
for _ in range(30):
    with torch.no_grad():
        logits = neg_model(current).logits[0, -1]
    next_tok = logits.argmax().item()
    current = torch.cat([current, torch.tensor([[next_tok]])], dim=1)
    tok = tokenizer.decode([next_tok])
    generated.append(tok)
    if '}' in tok:
        break

flag = "dice{" + ''.join(generated)
flag = flag[:flag.index('}') + 1]
print(flag)
