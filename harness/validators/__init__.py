"""Deterministic validators: the confirmation legs and their registry.

`ValidatorRegistry` is resolved lazily (PEP 562): importing `harness.validators.base` or a
single validator must not import the registry, which imports every validator and the
orchestration modules they reach. `from harness.validators import ValidatorRegistry` still works.
"""
from .base import ValidationResult, Validator

__all__ = ["ValidationResult", "Validator"]
