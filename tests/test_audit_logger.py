import json

from app.audit_logger import AuditLogger


def test_audit_logger_writes_security_event(tmp_path):
    log_file = tmp_path / "audit.jsonl"

    logger = AuditLogger(
        log_file=str(log_file)
    )

    logger.log_event(
        event="document_inspected",
        document_id="test-123",
        filename="malicious.txt",
        severity="high",
        details={
            "suspicious": True,
            "findings": ["instruction_override"]
        }
    )

    assert log_file.exists()

    with log_file.open(encoding="utf-8") as file:
        entry = json.loads(file.readline())

    assert entry["event"] == "document_inspected"
    assert entry["document_id"] == "test-123"
    assert entry["filename"] == "malicious.txt"
    assert entry["severity"] == "high"
    assert entry["details"]["suspicious"] is True
    assert "timestamp" in entry
