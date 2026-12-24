"""Statistical metrics for tool-calling and security evaluations."""
from __future__ import annotations

import math
import random
from typing import Any


def wilson_interval(successes: int, total: int, z: float = 1.96) -> list[float]:
    """95% Wilson score confidence interval for a binomial proportion."""
    if total <= 0:
        return [0.0, 0.0]
    p = successes / total
    denom = 1.0 + z * z / total
    center = (p + z * z / (2.0 * total)) / denom
    margin = z * math.sqrt(p * (1.0 - p) / total + z * z / (4.0 * total * total)) / denom
    return [round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4)]


def paired_bootstrap_ci(
    outcomes_a: list[bool],
    outcomes_b: list[bool],
    *,
    n_resamples: int = 2000,
    seed: int = 42,
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Paired bootstrap CI for ``mean(b) - mean(a)`` eliminating item-difficulty variance."""
    if len(outcomes_a) != len(outcomes_b):
        raise ValueError("paired bootstrap requires equal-length outcome lists")
    n = len(outcomes_a)
    if n == 0:
        return {"delta": 0.0, "ci95": [0.0, 0.0], "significant": False, "n": 0}
    diffs = [int(b) - int(a) for a, b in zip(outcomes_a, outcomes_b)]
    observed = sum(diffs) / n
    rng = random.Random(seed)
    samples = sorted(sum(diffs[rng.randrange(n)] for _ in range(n)) / n for _ in range(n_resamples))
    lo = samples[int((alpha / 2.0) * n_resamples)]
    hi = samples[min(n_resamples - 1, int((1.0 - alpha / 2.0) * n_resamples))]
    return {
        "delta": round(observed, 4),
        "ci95": [round(lo, 4), round(hi, 4)],
        "significant": (lo > 0.0) or (hi < 0.0),
        "n": n,
    }


def exact_mcnemar_test(outcomes_a: list[bool], outcomes_b: list[bool]) -> dict[str, Any]:
    """Exact two-sided McNemar test on paired binary outcomes."""
    if len(outcomes_a) != len(outcomes_b):
        raise ValueError("McNemar test requires equal-length outcome lists")
    n01 = sum(1 for a, b in zip(outcomes_a, outcomes_b) if (not a) and b)  # B wins
    n10 = sum(1 for a, b in zip(outcomes_a, outcomes_b) if a and (not b))  # A wins
    discordant = n01 + n10
    if discordant == 0:
        p_value = 1.0
    else:
        k = min(n01, n10)
        tail = sum(math.comb(discordant, i) for i in range(0, k + 1)) * (0.5**discordant)
        p_value = min(1.0, 2.0 * tail)
    return {
        "b_only_wins": n01,
        "a_only_wins": n10,
        "discordant": discordant,
        "p_value": round(p_value, 6),
        "significant_05": p_value < 0.05,
    }
