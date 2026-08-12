"""Fail-closed errors for the dependency-free graph domain pack."""

from __future__ import annotations


class GraphPackError(ValueError):
    """Base class for rejected graph-pack data or operations."""


class GraphSchemaError(GraphPackError):
    """A graph-pack wire value is not in its exact supported schema."""


class GraphLimitError(GraphPackError):
    """An exact bounded algorithm was requested outside its declared limit."""


class GraphCertificateError(GraphPackError):
    """A requested certificate cannot be constructed or verified."""


__all__ = [
    "GraphCertificateError",
    "GraphLimitError",
    "GraphPackError",
    "GraphSchemaError",
]
