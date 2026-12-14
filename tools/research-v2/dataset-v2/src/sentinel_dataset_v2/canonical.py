import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from hashlib import sha256

type CanonicalScalar = None | bool | int | str
type CanonicalValue = CanonicalScalar | list[CanonicalValue] | dict[str, CanonicalValue]


class CanonicalizationError(ValueError):
    """Value is outside the deterministic JCS domain used by Dataset v2."""


def _key_order(value: str) -> bytes:
    # RFC 8785 sorts object keys by UTF-16 code units.
    return value.encode("utf-16-be", errors="surrogatepass")


def _serialize(value: object) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > 9_007_199_254_740_991:
            raise CanonicalizationError("integers must be IEEE-754 safe JSON integers")
        return str(value)
    if isinstance(value, float):
        raise CanonicalizationError(
            "floating-point values are forbidden in canonical contract material; "
            "encode an exact decimal as a string"
        )
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, Mapping):
        if not all(isinstance(key, str) for key in value):
            raise CanonicalizationError("canonical object keys must be strings")
        entries = []
        for key in sorted(value, key=_key_order):
            entries.append(f"{_serialize(key)}:{_serialize(value[key])}")
        return "{" + ",".join(entries) + "}"
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return "[" + ",".join(_serialize(item) for item in value) + "]"
    raise CanonicalizationError(f"unsupported canonical value type: {type(value).__name__}")


def canonical_bytes(value: CanonicalValue | object) -> bytes:
    """Return RFC 8785-compatible UTF-8 for the contract's no-float JSON domain."""

    return _serialize(value).encode("utf-8")


def canonical_text(value: CanonicalValue | object) -> str:
    return canonical_bytes(value).decode("utf-8")


def canonical_hash(value: CanonicalValue | object) -> str:
    return sha256(canonical_bytes(value)).hexdigest()


canonical_sha256 = canonical_hash


def normalize_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must be timezone-aware")
    return value.astimezone(UTC)


def format_utc(value: datetime) -> str:
    normalized = normalize_utc(value)
    return normalized.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc(value: datetime | str) -> datetime:
    if isinstance(value, datetime):
        return normalize_utc(value)
    if not value.endswith("Z"):
        raise ValueError("timestamp must use the UTC Z suffix")
    return normalize_utc(datetime.fromisoformat(value))
