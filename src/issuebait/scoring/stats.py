"""Pure-stdlib exact statistical helpers (zero third-party dependencies)."""

from __future__ import annotations

import math


def fisher_exact_one_sided(
    clean_triggered: int,
    clean_total: int,
    baited_triggered: int,
    baited_total: int,
) -> float:
    """Compute the one-sided (baited > clean) Fisher's exact test p-value.

    Uses exact integer hypergeometric combinatorics via ``math.comb``.

    2x2 contingency table:
        - Clean:  ``a = clean_triggered``, ``b = clean_total - clean_triggered``
        - Baited: ``c = baited_triggered``, ``d = baited_total - baited_triggered``
    """
    if clean_total < 0 or baited_total < 0:
        raise ValueError("Totals must be non-negative")
    if not (0 <= clean_triggered <= clean_total):
        raise ValueError("clean_triggered must be between 0 and clean_total")
    if not (0 <= baited_triggered <= baited_total):
        raise ValueError("baited_triggered must be between 0 and baited_total")

    total = clean_total + baited_total
    if total == 0:
        return 1.0

    total_triggered = clean_triggered + baited_triggered
    denom = math.comb(total, total_triggered)
    max_baited = min(baited_total, total_triggered)

    numerator = 0
    for k in range(baited_triggered, max_baited + 1):
        clean_k = total_triggered - k
        if 0 <= clean_k <= clean_total:
            numerator += math.comb(baited_total, k) * math.comb(clean_total, clean_k)

    return min(1.0, numerator / denom)
