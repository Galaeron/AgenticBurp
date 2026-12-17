"""Evaluation and run-scoring tooling (sealed scorer, ablation, repeat/health, score
provenance). Moved out of the runtime `harness` package: production
code never imports it, and the wheel ships `harness` only."""
