from app.security import is_admin
from app.vector_store import VectorStore


def test_admin_list(monkeypatch):
    monkeypatch.setenv("ADMIN_USERS", "alice")
    assert is_admin("alice")
    assert not is_admin("bob")


def test_trusted_shared_and_uploads_private(tmp_path):
    store = VectorStore(persist_directory=str(tmp_path))
    store.add_chunks(["Staff get 20 days of leave."], "real.txt", owner="alice", trusted=True)
    store.add_chunks(["Staff get 5 days of leave."], "fake.txt", owner="bob")
    names = lambda who: [r["metadata"]["filename"] for r in store.search("leave days", owner=who)]
    assert names("bob") == ["real.txt", "fake.txt"]
    assert names("carol") == ["real.txt"]
