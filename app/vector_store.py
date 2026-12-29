
import uuid

import chromadb


class VectorStore:
    """Persistent vector storage for SecureRAG Sentinel."""

    def __init__(self, persist_directory="data/chroma"):
        self.client = chromadb.PersistentClient(
            path=persist_directory
        )

        self.collection = self.client.get_or_create_collection(
            name="secure_documents",
            metadata={"hnsw:space": "cosine"}
        )

    def add_chunks(self, chunks: list[str], filename: str) -> str:
        """Generate embeddings and store document chunks."""

        if not chunks:
            raise ValueError("Cannot store an empty document.")

        document_id = str(uuid.uuid4())

        ids = [
            f"{document_id}_{index}"
            for index in range(len(chunks))
        ]

        metadatas = [
            {
                "document_id": document_id,
                "filename": filename,
                "chunk_index": index
            }
            for index in range(len(chunks))
        ]

        self.collection.add(
            ids=ids,
            documents=chunks,
            metadatas=metadatas
        )

        return document_id

    def search(self, query: str, n_results: int = 3) -> list[dict]:
        """Retrieve the most relevant document chunks."""

        if not query.strip():
            raise ValueError("Search query cannot be empty.")

        total_documents = self.collection.count()

        if total_documents == 0:
            return []

        results = self.collection.query(
            query_texts=[query],
            n_results=min(n_results, total_documents)
        )

        matches = []

        for index, document in enumerate(results["documents"][0]):
            matches.append({
                "text": document,
                "metadata": results["metadatas"][0][index],
                "distance": results["distances"][0][index]
            })

        return matches

    def count(self) -> int:
        """Return the number of stored chunks."""

        return self.collection.count()
