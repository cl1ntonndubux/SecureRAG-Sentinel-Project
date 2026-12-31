
import uuid

import chromadb


class VectorStore:
    """Persistent vector storage for SecureRAG Sentinel."""

    def __init__(self, persist_directory="data/chroma", embedding_function=None):
        self.client = chromadb.PersistentClient(
            path=persist_directory
        )

        self.collection = self.client.get_or_create_collection(
            name="secure_documents",
            metadata={"hnsw:space": "cosine"},
            **({"embedding_function": embedding_function} if embedding_function else {})
        )

    def add_chunks(
        self,
        chunks: list[str],
        filename: str,
        security_report: dict | None = None,
        owner: str = "",
        trusted: bool = False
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
                "owner": owner,
                "trusted": trusted,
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

    def search(self, query: str, n_results: int = 3, owner: str = "") -> list[dict]:
        """Retrieve this owner's chunks, excluding high-risk documents."""

        if not query.strip():
            raise ValueError("Search query cannot be empty.")

        if n_results < 1:
            raise ValueError("n_results must be at least 1.")

        if self.collection.count() == 0:
            return []

        found = {}
        # Trusted documents are searched first so uploads cannot crowd them out.
        for who in ({"trusted": True}, {"owner": owner}):
            results = self.collection.query(
                query_texts=[query],
                n_results=n_results,
                where={"$and": [who, {"security_severity": {"$ne": "high"}}]}
            )
            for key, text, metadata, distance in zip(
                results["ids"][0], results["documents"][0],
                results["metadatas"][0], results["distances"][0]
            ):
                found.setdefault(key, {"text": text, "metadata": metadata, "distance": distance})

        return list(found.values())

    def count(self) -> int:
        """Return the number of stored chunks."""

        return self.collection.count()
