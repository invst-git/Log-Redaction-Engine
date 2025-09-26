from src.scanner import load_engine, redact_text

def _load():
    # ensure DFA is compiled before running tests
    return load_engine("dfa_cache", "patterns.yml", "redactor_config.yml")

def test_email_domain_kept():
    eng, conf = _load()
    s = "Email alice@example.com"
    out = redact_text(s, eng, conf)
    assert "[EMAIL]@example.com" in out

def test_card_mask_on_fail_default():
    eng, conf = _load()
    s = "Card 4111 1111 1111 2321"  # fails Luhn
    out = redact_text(s, eng, conf)
    assert "CARD:[xxxx-REDACTED]-2321" in out

def test_aws_vs_pan_disambiguation():
    eng, conf = _load()
    s = "Token AKIAABCDEFGHIJKLMNOP"
    out = redact_text(s, eng, conf)
    assert "AWS_AKID:[REDACTED]" in out  # ensure not PAN

def test_pan_uppercase_policy():
    eng, conf = _load()
    s = "PAN abcde1234f"
    out = redact_text(s, eng, conf)
    if conf.get("pan_case_sensitive", True):
        assert "abcde1234f" in out  # not redacted if lowercase letters
    else:
        assert "PAN:[REDACTED]" in out
