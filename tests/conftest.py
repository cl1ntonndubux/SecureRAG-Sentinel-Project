
import pytest
from app import main


class FakeVectorStore:
    def __init__(self):
        self.documents = []
        self.last_query = None
        self.last_n_results = None

    def add_chunks(self, chunks, filename):
        document_id = f"test-{len(self.documents) + 1}"

        for index, chunk in enumerate(chunks):
            self.documents.append({
                "text": chunk,
                "metadata": {
                    "document_id": document_id,
                    "filename": filename,
                    "chunk_index": index
                },
                "distance": 0.1
            })

        return document_id

    def search(self, query, n_results=3):
        self.last_query = query
        self.last_n_results = n_results

        return self.documents[:n_results]

    def count(self):
        return len(self.documents)


@pytest.fixture(autouse=True)
def isolate_vector_store(monkeypatch):
    fake_store = FakeVectorStore()

    monkeypatch.setattr(
        main,
        "vector_store",
        fake_store
    )

    return fake_store

