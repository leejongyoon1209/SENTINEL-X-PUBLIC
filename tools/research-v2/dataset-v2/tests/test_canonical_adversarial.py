import pytest

from sentinel_dataset_v2.canonical import CanonicalizationError, canonical_bytes


def test_jcs_subset_preserves_utf8_and_escapes_controls() -> None:
    assert canonical_bytes({"unicode": "한글/é", "control": '\b\t\n\f\r"\\'}) == (
        b'{"control":"\\b\\t\\n\\f\\r\\"\\\\","unicode":"\xed\x95\x9c\xea\xb8\x80/\xc3\xa9"}'
    )


def test_jcs_key_order_uses_utf16_code_units() -> None:
    # U+1F600 sorts before U+FFFD in UTF-16 code-unit order, unlike code-point order.
    assert canonical_bytes({"\ufffd": 1, "\U0001f600": 2}) == (
        b'{"\xf0\x9f\x98\x80":2,"\xef\xbf\xbd":1}'
    )


def test_jcs_nested_values_are_insertion_and_whitespace_independent() -> None:
    left = {"outer": {"b": [True, None, 2], "a": "x"}}
    right = {"outer": {"a": "x", "b": [True, None, 2]}}
    assert canonical_bytes(left) == canonical_bytes(right)
    assert canonical_bytes(left) == b'{"outer":{"a":"x","b":[true,null,2]}}'


@pytest.mark.parametrize("value", [0.0, -0.0, 1.5, float("inf"), float("nan")])
def test_jcs_unsupported_float_domain_fails_closed(value: float) -> None:
    with pytest.raises(CanonicalizationError):
        canonical_bytes({"value": value})


def test_jcs_unsafe_integer_and_non_string_key_fail_closed() -> None:
    with pytest.raises(CanonicalizationError):
        canonical_bytes({"value": 9_007_199_254_740_992})
    with pytest.raises(CanonicalizationError):
        canonical_bytes({1: "not-a-string-key"})
