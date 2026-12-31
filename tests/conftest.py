
import pytest
from app import security
from app import main
from app.audit_logger import AuditLogger

class FakeVectorStore:
    def __init__(self):
        self.documents = []
        self.last_query = None
        self.last_n_results = None

    def add_chunks(self, chunks, filename, security_report=None, owner="", trusted=False):
        document_id = f"test-{len(self.documents) + 1}"

        for index, chunk in enumerate(chunks):
            self.documents.append({
                "text": chunk,
                "metadata": {
    "document_id": document_id,
    "owner": owner,
    "trusted": trusted,
    "filename": filename,
    "chunk_index": index,
    "security_severity": (
        security_report.get("severity", "low")
        if security_report else "low"
    ),
    "security_suspicious": (
        security_report.get("suspicious", False)
        if security_report else False
    )
},
                "distance": 0.1
            })

        return document_id

    def search(self, query, n_results=3, owner=""):
        self.last_query = query
        self.last_n_results = n_results

        return [d for d in self.documents
                if d["metadata"]["owner"] == owner or d["metadata"]["trusted"]][:n_results]

    def count(self):
        return len(self.documents)


@pytest.fixture(autouse=True)
def isolate_vector_store(monkeypatch, tmp_path):
    fake_store = FakeVectorStore()

    audit_log_file = tmp_path / "test_audit.jsonl"

    fake_audit_logger = AuditLogger(
        log_file=str(audit_log_file)
    )

    fake_store.audit_log_file = audit_log_file

    monkeypatch.setattr(
        main,
        "vector_store",
        fake_store
    )

    monkeypatch.setattr(
        main,
        "audit_logger",
        fake_audit_logger
    )

    monkeypatch.setenv("API_KEYS", f"alice:{'a' * 32},bob:{'b' * 32}")
    for limiter in (security.auth_failures, security.ask_limiter, security.upload_limiter):
        limiter.hits.clear()

    return fake_store
