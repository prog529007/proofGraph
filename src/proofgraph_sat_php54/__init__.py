"""Authority-inert PHP(5,4) SAT domain primitives."""

from .domain_pack import (
    DOMAIN_PACK_AND_VERSION,
    DOMAIN_PACK_ID,
    DOMAIN_PACK_INTERFACE_VERSION,
    DOMAIN_PACK_VERSION,
    PHP54_DOMAIN_PACK,
    PHP54DomainPack,
    RAW_LRAT_REFUTATION_KIND,
    php54_domain_registration,
)
from .errors import PHP54Error, PHP54SafetyLimitError, PHP54SchemaError
from .models import (
    CADICAL_NATIVE_LRAT_PROFILE,
    PHP54_CLAUSE_COUNT,
    PHP54_FORMULA_PAYLOAD_DIGEST,
    PHP54_HOLE_COUNT,
    PHP54_PIGEON_COUNT,
    PHP54_SCOPE_SCHEMA,
    PHP54_SCOPE_TYPE,
    PHP54_VARIABLE_COUNT,
    PHP54Scope,
    RawLRATRefutation,
)


__all__ = [
    "CADICAL_NATIVE_LRAT_PROFILE",
    "DOMAIN_PACK_AND_VERSION",
    "DOMAIN_PACK_ID",
    "DOMAIN_PACK_INTERFACE_VERSION",
    "DOMAIN_PACK_VERSION",
    "PHP54_CLAUSE_COUNT",
    "PHP54_DOMAIN_PACK",
    "PHP54_FORMULA_PAYLOAD_DIGEST",
    "PHP54_HOLE_COUNT",
    "PHP54_PIGEON_COUNT",
    "PHP54_SCOPE_SCHEMA",
    "PHP54_SCOPE_TYPE",
    "PHP54_VARIABLE_COUNT",
    "PHP54DomainPack",
    "PHP54Error",
    "PHP54SafetyLimitError",
    "PHP54SchemaError",
    "PHP54Scope",
    "RAW_LRAT_REFUTATION_KIND",
    "RawLRATRefutation",
    "php54_domain_registration",
]
