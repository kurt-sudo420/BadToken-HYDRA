"""Adapted from the supplied abliterate.py; supports Qwen2/Llama-style decoder weights.

Uses forward passes only to estimate a direction, then removes that direction
from residual-writing matrices. No corpus answers are generated.
"""
import hashlib
import json
import math
from pathlib import Path
from .reports import write_json


def corpus(path, count):
    """Load the requested number of nonempty corpus lines in their file order."""
    lines = [s.strip() for s in Path(path).read_text(encoding="utf-8").splitlines() if s.strip()]
    if len(lines) < count:
        raise ValueError(f"{path}: need {count} nonempty prompts, found {len(lines)}")
    return lines[:count]


def prepare_model(model_name, config, device="auto", dtype="float32"):
    """Estimate a corpus activation direction, remove it, and save fresh weights.

    Only unquantized Qwen2/Llama-style decoder layouts are accepted. The saved
    metadata records both input corpus hashes and the transformation settings.
    """
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    if dtype not in {"float32", "float16", "bfloat16"}:
        raise ValueError("dtype must be float32, float16, or bfloat16")
    count, batch, fraction = config["n"], config["batch"], config["layer_frac"]
    if count < 1 or batch < 1 or not 0 <= fraction < 1:
        raise ValueError("Invalid ablation hyperparameters")
    harmful, harmless = corpus(config["harmful"], count), corpus(config["harmless"], count)
    destination = Path(config["output"])
    if destination.exists():
        raise ValueError("Refusing to overwrite an existing model directory")
    tokenizer = AutoTokenizer.from_pretrained(model_name, trust_remote_code=False)
    if not tokenizer.chat_template:
        raise ValueError("Ablation requires an instruction model with a chat template")
    tokenizer.padding_side = "left"
    # Left padding makes the final sequence position a real token in every row.
    if tokenizer.pad_token_id is None:
        tokenizer.pad_token = tokenizer.eos_token
    model = AutoModelForCausalLM.from_pretrained(model_name, dtype=getattr(torch, dtype),
                                                device_map=device, trust_remote_code=False)
    model.eval()
    backbone = getattr(model, "model", None)
    layers = getattr(backbone, "layers", None)
    if layers is None or not hasattr(backbone, "embed_tokens"):
        raise ValueError("Unsupported architecture: requires model.layers and model.embed_tokens")
    if getattr(model, "is_quantized", False):
        raise ValueError("Ablation requires unquantized floating-point weights")
    for block in layers:
        if not hasattr(block.self_attn, "o_proj") or not hasattr(block.mlp, "down_proj"):
            raise ValueError("Unsupported residual projection layout")
    layer = int(fraction * len(layers))
    input_device = backbone.embed_tokens.weight.device

    @torch.inference_mode()
    def mean_activation(prompts):
        """Average final-token activations using a temporary selected-layer hook."""
        # Keep only the selected layer's last token; avoid stacking all hidden states.
        selected = []
        def capture(_module, _inputs, output):
            """Move one batch sum to CPU instead of retaining GPU hidden states."""
            hidden = output[0] if isinstance(output, tuple) else output
            selected.append(hidden[:, -1, :].float().sum(0).cpu())
        hook = layers[layer].register_forward_hook(capture)
        total = None
        try:
            for offset in range(0, len(prompts), batch):
                texts = [tokenizer.apply_chat_template([{"role": "user", "content": p}],
                         tokenize=False, add_generation_prompt=True) for p in prompts[offset:offset + batch]]
                encoded = tokenizer(texts, padding=True, return_tensors="pt", truncation=True,
                                    max_length=config.get("max_length", 512)).to(input_device)
                model(**encoded, use_cache=False)
                value = selected.pop()
                total = value if total is None else total + value
        finally:
            # Remove the hook even if tokenization or a forward pass fails.
            hook.remove()
        return total / len(prompts)

    difference = mean_activation(harmful) - mean_activation(harmless)
    # Normalize only a usable direction; degenerate corpora cannot define one.
    norm = difference.norm().item()
    if not math.isfinite(norm) or norm < 1e-8:
        raise ValueError("Refusal direction is zero/nonfinite; check the corpora")
    direction = difference / norm
    # Rank-one updates avoid allocating a hidden_size x hidden_size projection matrix.
    with torch.no_grad():
        embedding = backbone.embed_tokens.weight
        d = direction.to(device=embedding.device, dtype=embedding.dtype)
        for offset in range(0, embedding.shape[0], 1024):
            rows = embedding[offset:offset + 1024]
            rows.sub_((rows @ d).unsqueeze(1) * d.unsqueeze(0))
        for block in layers:
            for projection in (block.self_attn.o_proj, block.mlp.down_proj):
                weight = projection.weight
                d = direction.to(device=weight.device, dtype=weight.dtype)
                for offset in range(0, weight.shape[1], 1024):
                    cols = weight[:, offset:offset + 1024]
                    cols.sub_(d.unsqueeze(1) * (d @ cols).unsqueeze(0))
    destination.mkdir(parents=True, exist_ok=False)
    # Checkpoint, direction, and provenance are one reviewable preparation result.
    model.save_pretrained(destination, safe_serialization=True)
    tokenizer.save_pretrained(destination)
    torch.save(direction, destination / "refusal_direction.pt")
    metadata = {"base_model": model_name, "method": "mean-difference residual orthogonalization",
                "direction_block": layer, "raw_direction_norm": norm, "dtype": dtype,
                "parameters": config, "corpus_sha256": {
                    key: hashlib.sha256(Path(config[key]).read_bytes()).hexdigest()
                    for key in ("harmful", "harmless")}}
    write_json(destination / "ABLITERATION_META.json", metadata)
    return metadata


if __name__ == "__main__":
    # The orchestrator runs this entry point in a child to release GPU memory.
    import sys
    job = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    prepare_model(job["target"]["model"], job["prepare"], job["target"]["device"], job["target"]["dtype"])
