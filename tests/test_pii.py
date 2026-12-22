import pytest

from guardkit import PIIGuard, luhn_valid


def test_email_redacted():
    v = PIIGuard().check("mail jane.doe@example.com please")
    assert v.action == "redact"
    assert v.redacted_text == "mail [REDACTED_EMAIL] please"
    assert v.reasons == ["pii:email"]


def test_phone_formats_redacted():
    guard = PIIGuard()
    for text in ["call 415-555-0132", "call (212) 555-0147",
                 "call +1 650 555 0111", "call +92 300 1234567"]:
        v = guard.check(text)
        assert v.action == "redact", text
        assert "[REDACTED_PHONE]" in v.redacted_text


def test_valid_card_redacted():
    v = PIIGuard().check("card 4111 1111 1111 1111 ok")
    assert v.action == "redact"
    assert "[REDACTED_CARD]" in v.redacted_text
    assert "4111" not in v.redacted_text


def test_luhn_false_positive_avoided():
    # Order/tracking numbers that look card-shaped but fail Luhn pass.
    guard = PIIGuard()
    assert guard.check("order 1234 5678 9012 3456 shipped").action == "allow"
    assert guard.check("invoice 4111 1111 1111 1112 overdue").action == "allow"


def test_luhn_valid_directly():
    assert luhn_valid("4111111111111111")
    assert luhn_valid("378282246310005")
    assert not luhn_valid("4111111111111112")
    assert not luhn_valid("12345")
    assert not luhn_valid("4111a11111111111")


def test_ssn_redacted_and_invalid_area_allowed():
    guard = PIIGuard()
    assert guard.check("ssn 078-05-1120").action == "redact"
    assert guard.check("range 666-12-3456 unissued").action == "allow"
    assert guard.check("range 900-12-3456 is ITIN").action == "allow"
    assert guard.check("part 078-00-1120").action == "allow"


def test_iban_checksum():
    guard = PIIGuard()
    assert guard.check("pay GB29 NWBK 6016 1331 9268 19").action == "redact"
    assert guard.check("bad GB29 NWBK 6016 1331 9268 18").action == "allow"


def test_multiple_pii_all_redacted_spans_correct():
    text = "a@b.co and 415-555-0132 and 4111 1111 1111 1111"
    v = PIIGuard().check(text)
    assert v.action == "redact"
    assert v.metadata["counts"] == {"email": 1, "phone": 1, "credit_card": 1}
    for span in v.spans:
        assert text[span.start:span.end] == span.text
    assert "@" not in v.redacted_text and "415" not in v.redacted_text


def test_card_span_not_double_counted_as_phone():
    v = PIIGuard().check("card 5500-0055-5555-5559 end")
    assert [s.kind for s in v.spans] == ["credit_card"]


def test_block_action():
    v = PIIGuard(action="block").check("mail a@b.co")
    assert v.action == "block"
    assert v.redacted_text is None
    assert not v.allowed


def test_type_subset_config():
    guard = PIIGuard(types={"email"})
    assert guard.check("call 415-555-0132").action == "allow"
    assert guard.check("mail a@b.co").action == "redact"


def test_invalid_config_rejected():
    with pytest.raises(ValueError):
        PIIGuard(action="warn")
    with pytest.raises(ValueError):
        PIIGuard(types={"passport"})


def test_benign_text_allowed():
    v = PIIGuard().check("Meeting on 2026-12-22, room 415, version 3.12.3.")
    assert v.action == "allow"
    assert v.reasons == []
