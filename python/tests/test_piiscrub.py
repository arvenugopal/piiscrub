import pytest

import piiscrub


def test_readme_examples():
    assert piiscrub.redact("Mail ravi@example.com or call +91 98765 43210") == (
        "Mail [EMAIL] or call [PHONE]"
    )
    assert piiscrub.redact("card 4111 1111 1111 1111", mask=True) == "card **** **** **** ****"
    assert piiscrub.detect("host 10.0.0.1", kinds=["ip"]) == [("IPV4", 5, 13, "10.0.0.1")]

    vault = piiscrub.Vault()
    assert vault.tokenize("Refund ravi@example.com, PAN ABCDE1234F") == (
        "Refund [EMAIL_1], PAN [PAN_1]"
    )
    assert vault.restore("I have emailed [EMAIL_1] about the refund.") == (
        "I have emailed ravi@example.com about the refund."
    )


def test_offsets_are_character_offsets():
    text = "नमस्ते alice@example.com ধন্যবাদ fe80::1"
    found = piiscrub.detect(text)
    assert [kind for kind, *_ in found] == ["EMAIL", "IPV6"]
    for _, start, end, match in found:
        assert text[start:end] == match


def test_kinds_filter_and_errors():
    assert piiscrub.redact("a@b.co from 10.0.0.1", kinds=["email"]) == "[EMAIL] from 10.0.0.1"
    assert piiscrub.redact("a@b.co ::1", kinds=("ipv6",)) == "a@b.co [IPV6]"
    with pytest.raises(ValueError, match="unknown kind: nope"):
        piiscrub.redact("x", kinds=["nope"])


def test_vault_round_trip_and_tsv():
    text = "Mail ravi@example.com, again ravi@example.com, card 4111 1111 1111 1111"
    vault = piiscrub.Vault()
    safe = vault.tokenize(text)
    assert "ravi@" not in safe
    assert safe.count("[EMAIL_1]") == 2
    assert vault.restore(safe) == text
    assert len(vault) == 2
    assert vault.get("[CREDIT_CARD_1]") == "4111 1111 1111 1111"
    assert vault.get("[EMAIL_9]") is None

    loaded = piiscrub.Vault.from_tsv(vault.to_tsv())
    assert loaded.items() == vault.items()
    assert loaded.tokenize("new@example.com") == "[EMAIL_2]"
    with pytest.raises(ValueError):
        piiscrub.Vault.from_tsv("not a vault")


def test_kinds_constant():
    assert "EMAIL" in piiscrub.KINDS and "IPV6" in piiscrub.KINDS
