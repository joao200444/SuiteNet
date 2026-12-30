import math
from collections import Counter


def shannon(values):
    if not values:
        return 0.0
    counts = Counter(values)
    total = len(values)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def analyze(text):
    tokens = [line.strip() for line in text.splitlines() if line.strip()]
    if len(tokens) < 2:
        return {"error": "Informe pelo menos 2 tokens, um por linha"}
    lengths = [len(token) for token in tokens]
    alphabet = sorted(set("".join(tokens)))
    width = min(lengths)
    positions = []
    for index in range(width):
        column = [token[index] for token in tokens]
        positions.append(
            {
                "position": index,
                "unique": len(set(column)),
                "entropy": round(shannon(column), 3),
            }
        )
    duplicates = len(tokens) - len(set(tokens))
    pooled = shannon("".join(tokens))
    effective_bits = round(sum(item["entropy"] for item in positions), 1)
    if duplicates:
        verdict = "Ruim: existem tokens repetidos"
    elif effective_bits >= 64:
        verdict = "Boa: entropia estimada alta"
    elif effective_bits >= 32:
        verdict = "Media: pode ser previsivel sob ataque dirigido"
    else:
        verdict = "Fraca: entropia estimada baixa"
    return {
        "count": len(tokens),
        "unique": len(set(tokens)),
        "duplicates": duplicates,
        "min_length": min(lengths),
        "max_length": max(lengths),
        "alphabet_size": len(alphabet),
        "alphabet": "".join(alphabet)[:200],
        "pooled_entropy": round(pooled, 3),
        "effective_bits": effective_bits,
        "positions": positions,
        "verdict": verdict,
    }
