"""Evaluation and run-scoring tooling (AR-10 scorer, ablation, repeat/health, score
provenance). Moved out of the runtime `harness` package (refactor item 15): production
code never imports it, and the wheel ships `harness` only."""
