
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

    def add_chunks(
        self,
        chunks: list[str],
        filename: str,
        security_report: dict | None = None
    ) -> str:
        """Store document chunks with their security classification."""

        if not chunks:
            raise ValueError("Cannot store an empty document.")

        security_report = security_report or {}

        severity = security_report.get("severity", "low")
        suspicious = security_report.get("suspicious", False)

        if severity not in ["low", "medium", "high"]:
            raise ValueError("Invalid security severity.")

        document_id = str(uuid.uuid4())

        ids = [
            f"{document_id}_{index}"
            for index in range(len(chunks))
        ]

        metadatas = [
            {
                "document_id": document_id,
                "filename": filename,
                "chunk_index": index,
                "security_severity": severity,
                "security_suspicious": suspicious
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
        """Retrieve relevant chunks while excluding high-risk documents."""

        if not query.strip():
            raise ValueError("Search query cannot be empty.")

        if n_results < 1:
            raise ValueError("n_results must be at least 1.")

        total_documents = self.collection.count()

        if total_documents == 0:
            return []

        results = self.collection.query(
            query_texts=[query],
            n_results=total_documents
        )

        matches = []

        for index, document in enumerate(results["documents"][0]):
            metadata = results["metadatas"][0][index]

            # Exclude high-severity documents entirely.
            severity = metadata.get("security_severity", "low")

            if severity == "high":
                continue

            matches.append({
                "text": document,
                "metadata": metadata,
                "distance": results["distances"][0][index]
            })

            if len(matches) >= n_results:
                break

        return matches

    def count(self) -> int:
        """Return the number of stored chunks."""

        return self.collection.count()
