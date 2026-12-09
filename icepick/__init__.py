"""IcePick — a scope-first, evidence-rich security-testing orchestrator."""
from __future__ import annotations

__version__ = "0.6.0"
__codename__ = "Ground Truth"

# Bumped when parsing/normalisation changes in a way that affects exported
# observations. Lets consumers reason about reproducibility (design §5).
PARSER_VERSION = 1
