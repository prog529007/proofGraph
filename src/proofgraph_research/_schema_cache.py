"""Import-time schema preparation for research-only strict models.

The locked core ``StrictModel`` deliberately resolves annotations on every
validation. Research campaigns construct the same small set of model classes
many thousands of times, so repeatedly evaluating their postponed string
annotations becomes material. Resolving only the local annotations once at
module import keeps the core decoder and every per-instance validation intact.
"""

from __future__ import annotations

from typing import get_type_hints

from proofgraph.models import StrictModel


def resolve_strict_model_annotations(
    *model_types: type[StrictModel],
) -> None:
    """Replace local postponed annotations with their equivalent exact types."""

    for model_type in model_types:
        if not issubclass(model_type, StrictModel) or model_type is StrictModel:
            raise TypeError("schema preparation requires a StrictModel subclass")
        local_annotations = model_type.__dict__.get("__annotations__", {})
        resolved = get_type_hints(model_type)
        model_type.__annotations__ = {
            name: resolved[name] for name in local_annotations
        }


__all__ = ["resolve_strict_model_annotations"]
