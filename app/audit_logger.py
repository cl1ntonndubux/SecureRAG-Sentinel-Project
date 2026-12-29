import json
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock


class AuditLogger:
    """Records security events without storing document contents."""

    def __init__(self, log_file="data/audit/audit.jsonl"):
        self.log_file = Path(log_file)
        self.log_file.parent.mkdir(
            parents=True,
            exist_ok=True
        )
        self.lock = Lock()

    def log_event(
        self,
        event: str,
        document_id: str,
        filename: str,
        severity: str,
        details: dict | None = None
    ) -> None:
        """Write one security event to the audit log."""

        entry = {
            "event": event,
            "document_id": document_id,
            "filename": filename,
            "severity": severity,
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "details": details or {}
        }

        with self.lock:
            with self.log_file.open(
                "a",
                encoding="utf-8"
            ) as file:
                file.write(
                    json.dumps(entry) + "\n"
                )
