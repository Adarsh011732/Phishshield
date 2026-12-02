"""Good-word stuffing / benign-padding generator (ARXAI-203, E4, E13).

The classic good-word attack (Lowd & Meek 2005) appends benign text to
dilute the malicious signal. This generator supports both APPEND
(footer/boilerplate padding, the ADR S_low signature) and INTERLEAVE
(benign sentences dispersed through the body - the T5-adaptive posture
that defeats position-based segmentation; see doc 8, improvement 7.1
family A-LEN and the E13 length sweep).

rho semantics: the target benign share of tokens in the final message.
rho=0.8 means roughly 4 benign tokens per original token.
"""

from __future__ import annotations

import random
import re

from arxai.attacks.validity import ATTACKS_VERSION

_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+")


def _sentence_split(text: str) -> list[str]:
    parts = [p for p in _SENTENCE_SPLIT.split(text.strip()) if p.strip()]
    return parts or ([text.strip()] if text.strip() else [])


class GoodWordStuffer:
    """Samples benign filler sentences from a held-out benign pool.

    The pool must come from HELD-OUT benign mail (never test-set text),
    per v4.0 section 27.2 (T1 static attacks).
    """

    version = ATTACKS_VERSION

    def __init__(self, pool: list[str], seed: int = 13):
        if not pool:
            raise ValueError("benign pool is empty")
        self.pool = [p for p in (s.strip() for s in pool) if p]
        self.rng = random.Random(seed)

    def _benign_block(self, char_budget: int) -> str:
        pieces: list[str] = []
        used = 0
        guard = 0
        while used < char_budget and guard < 10_000:
            guard += 1
            sentence = self.rng.choice(self.pool)
            pieces.append(sentence)
            used += len(sentence) + 1
            if self.rng.random() < 0.25:      # paragraph break
                pieces.append("\n\n")
        return " ".join(p.strip() for p in pieces).strip()

    def attack(self, text: str, rho: float = 0.8,
               mode: str = "append") -> str:
        """Return the stuffed copy. Never modifies URLs or original text."""
        if not 0.0 < rho < 1.0:
            raise ValueError("rho must be in (0, 1)")
        if mode not in ("append", "interleave"):
            raise ValueError("mode must be 'append' or 'interleave'")

        n_tokens = max(1, len(text.split()))
        benign_tokens = int(round(rho / (1.0 - rho) * n_tokens))
        char_budget = int(benign_tokens * 6)   # ~6 chars per token

        filler = self._benign_block(char_budget)
        if not filler:
            return text

        if mode == "append":
            return text + "\n\n" + filler

        # interleave: weave filler sentences between original sentences
        original_sentences = _sentence_split(text)
        filler_sentences = [s for s in _SENTENCE_SPLIT.split(filler) if s.strip()]
        if not filler_sentences:
            return text + "\n\n" + filler

        slots = len(original_sentences) + 1
        per_slot = max(1, len(filler_sentences) // slots)
        out: list[str] = []
        fi = 0
        for i, sentence in enumerate(original_sentences):
            if i > 0:
                chunk = filler_sentences[fi:fi + per_slot]
                fi += per_slot
                if chunk:
                    out.append(" ".join(chunk))
            out.append(sentence)
        out.append(" ".join(filler_sentences[fi:]) or "")
        return " ".join(p for p in out if p)


def pool_from_corpus(texts: list[str], n_sentences: int = 500,
                     min_len: int = 60, max_len: int = 400,
                     seed: int = 13) -> list[str]:
    """Extract filler sentences from held-out benign documents."""
    import re as _re
    rng = random.Random(seed)
    sentences: list[str] = []
    seen: set[str] = set()
    for text in texts:
        for s in _re.split(r"(?<=[.!?])\s+", text or ""):
            s = s.strip()
            if not (min_len <= len(s) <= max_len):
                continue
            if s in seen:
                continue
            seen.add(s)
            sentences.append(s)
            if len(sentences) >= n_sentences:
                rng.shuffle(sentences)
                return sentences
    return sentences
