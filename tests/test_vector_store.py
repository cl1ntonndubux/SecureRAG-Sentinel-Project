
from app.vector_store import VectorStore


def test_real_chromadb_storage_and_retrieval(tmp_path):
    # Use a temporary database, not the production database
    database_path = tmp_path / "chroma_test"

    store = VectorStore(
        persist_directory=str(database_path)
    )

    document_text = (
        "Phishing attacks use deceptive URLs to steal "
        "user credentials and sensitive information."
    )

    # Store a document chunk
    document_id = store.add_chunks(
        [document_text],
        filename="phishing_security.txt"
    )

    assert document_id is not None
    assert store.count() == 1

    # Perform an actual semantic search
    results = store.search(
        "How do attackers steal login credentials?",
        n_results=3
    )

    assert len(results) == 1
    assert results[0]["text"] == document_text

    # Verify document metadata
    assert results[0]["metadata"]["filename"] == (
        "phishing_security.txt"
    )
    assert results[0]["metadata"]["document_id"] == document_id
    assert results[0]["metadata"]["chunk_index"] == 0

    # Reopen the database and verify the stored record remains
    reopened_store = VectorStore(
        persist_directory=str(database_path)
    )

    assert reopened_store.count() == 1

    reopened_results = reopened_store.search(
        "phishing and credential theft",
        n_results=1
    )

    assert len(reopened_results) == 1
    assert reopened_results[0]["text"] == document_text
