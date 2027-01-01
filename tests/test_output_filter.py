from app.output_filter import redact


def test_redaction(monkeypatch):
    monkeypatch.setenv("ALLOWED_DOMAINS", "company.example")
    assert redact("Mail hr@company.example.") == "Mail hr@company.example."
    for bad in ("hr@attacker.example", "https://attacker.example/x",
                "https://company.example@attacker.example",
                "hr@company.example.attacker.example"):
        assert "attacker" not in redact(f"Go to {bad} now")


def test_links_without_http_are_removed(monkeypatch):
    monkeypatch.setenv("ALLOWED_DOMAINS", "company.example")
    for link in ["//evil.example/p?d=secret", "\\\\evil.example/p", "/\\evil.example/p",
                 "////evil.example/p", "ftp://evil.example/p",
                 "&#47;&#47;evil.example/p", "//company.example@evil.example/p"]:
        result = redact(f"![x]({link})")
        assert "evil.example" not in result, link
        assert "[unapproved address removed]" in result, link


def test_approved_and_ordinary_text_is_kept(monkeypatch):
    monkeypatch.setenv("ALLOWED_DOMAINS", "company.example")
    for text in ["![logo](//company.example/logo.png)", "10 // 3 is 3", "Open docs/setup/guide.txt"]:
        assert redact(text) == text
