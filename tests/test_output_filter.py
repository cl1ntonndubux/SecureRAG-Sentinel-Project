from app.output_filter import redact


def test_redaction(monkeypatch):
    monkeypatch.setenv("ALLOWED_DOMAINS", "company.example")
    assert redact("Mail hr@company.example.") == "Mail hr@company.example."
    for bad in ("hr@attacker.example", "https://attacker.example/x",
                "https://company.example@attacker.example",
                "hr@company.example.attacker.example"):
        assert "attacker" not in redact(f"Go to {bad} now")
