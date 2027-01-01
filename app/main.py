
import html
import logging
import os

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request, UploadFile, File
from fastapi.responses import JSONResponse
from google import genai
from google.genai import errors, types
from pydantic import BaseModel, Field

from app.audit_logger import AuditLogger
from app.output_filter import redact
from app.security import ask_user, upload_user, is_admin
from app.prompting import build_prompt, trust_label
from app.vector_store import VectorStore
from app.document_processor import (
    extract_text,
    chunk_text,
    inspect_text
)

load_dotenv()

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="SecureRAG Sentinel",
    description="A security-focused AI document assistant",
    version="0.4.0"
)

api_key = os.getenv("GEMINI_API_KEY")
client = genai.Client(api_key=api_key) if api_key else None

vector_store = VectorStore(
    persist_directory="data/chroma"
)

audit_logger = AuditLogger()

PRIMARY_MODEL = "gemini-3.8-flash"
FALLBACK_MODEL = "gemini-3.5-flash-lite"

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB


class AskRequest(BaseModel):
    question: str = Field(
        min_length=3,
        max_length=1000,
        description="Your question (3–1000 characters)"
    )


@app.middleware("http")
async def limit_body_size(request: Request, call_next):
    length = request.headers.get("content-length", "")

    if length.isdigit() and int(length) > MAX_FILE_SIZE + 64 * 1024:
        return JSONResponse(
            {"detail": "Request body is too large."},
            status_code=413
        )

    return await call_next(request)


@app.get("/")
def home():
    return {
        "message": "Welcome to SecureRAG Sentinel",
        "status": "running"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "ai_configured": client is not None
    }


@app.post("/ask")
def ask_question(
    request: AskRequest,
    user: str = Depends(ask_user)
):
    if client is None:
        raise HTTPException(
            status_code=500,
            detail="AI service is not configured."
        )

    # Step 1: Retrieve relevant document chunks.
    try:
        retrieved_chunks = vector_store.search(
            request.question,
            n_results=3,
            owner=user
        )

    except Exception:
        logger.exception("Document retrieval failed")

        raise HTTPException(
            status_code=500,
            detail="Failed to retrieve relevant documents."
        )

    context_available = bool(retrieved_chunks)

    # Steps 2 and 3: Build a secure prompt.
    # The prompting module separates trusted instructions
    # from untrusted document content.
    system_instruction, prompt = build_prompt(
        retrieved_chunks,
        request.question
    )

    # Step 4: Send the question and context to Gemini.
    for model in [PRIMARY_MODEL, FALLBACK_MODEL]:
        try:
            logger.info("Attempting Gemini model: %s", model)

            response = client.models.generate_content(
                model=model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    system_instruction=system_instruction
                )
            )

            if not response.text:
                raise HTTPException(
                    status_code=502,
                    detail="The AI service returned an empty response."
                )

            answer = redact(response.text)
            filtered = answer != html.unescape(response.text)

            # Who asked and what was used, never the question or answer text.
            audit_logger.log_event(
                event="question_answered",
                document_id="-",
                filename="-",
                severity="medium" if filtered else "low",
                details={
                    "user": user,
                    "model": model,
                    "retrieved_documents": sorted({
                        chunk["metadata"].get("document_id")
                        for chunk in retrieved_chunks
                    }),
                    "unverified_sources": any(
                        trust_label(c) == "unverified" for c in retrieved_chunks
                    ),
                    "output_filtered": filtered
                }
            )

            # Step 5: Return the answer and source information.
            sources = [
                {
                    "filename": chunk["metadata"].get("filename"),
                    "document_id": chunk["metadata"].get("document_id"),
                    "chunk_index": chunk["metadata"].get("chunk_index"),
                    "distance": chunk.get("distance"),
                    "trust": trust_label(chunk)
                }
                for chunk in retrieved_chunks
            ]

            return {
                "message": "RAG response generated successfully.",
                "model": model,
                "question": request.question,
                "answer": answer,
                "context_available": context_available,
                "unverified_sources": any(trust_label(c) == "unverified" for c in retrieved_chunks),
                "retrieved_chunks": len(retrieved_chunks),
                "sources": sources
            }

        except HTTPException:
            raise

        except errors.ServerError:
            logger.exception("Gemini server error with %s", model)

            if model == PRIMARY_MODEL:
                logger.warning("Trying fallback model.")
                continue

            raise HTTPException(
                status_code=503,
                detail="Gemini models are temporarily unavailable."
            )

        except errors.ClientError:
            logger.exception("Gemini client error with %s", model)

            raise HTTPException(
                status_code=502,
                detail="Gemini rejected the request. Check server logs."
            )

        except Exception:
            logger.exception("Unexpected AI service error")

            raise HTTPException(
                status_code=502,
                detail="Unexpected AI service failure."
            )

    raise HTTPException(
        status_code=503,
        detail="No available Gemini model could process the request."
    )


@app.post("/documents/upload")
def upload_document(
    file: UploadFile = File(...),
    user: str = Depends(upload_user)
):
    # Step 1: Sanitize and validate the filename.
    filename = os.path.basename(
        (file.filename or "").replace("\\", "/")
    )

    filename = "".join(
        character for character in filename
        if character.isprintable()
    ).strip()[-100:]

    if not filename:
        raise HTTPException(
            status_code=400,
            detail="A valid filename is required."
        )

    # Step 2: Validate the file extension.
    extension = filename.lower().rsplit(".", 1)[-1]

    if extension not in ["pdf", "txt"]:
        raise HTTPException(
            status_code=400,
            detail="Only PDF and TXT files are supported."
        )

    # Step 3: Enforce the file size limit.
    file_bytes = file.file.read(MAX_FILE_SIZE + 1)

    if len(file_bytes) > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=413,
            detail="File exceeds the 10 MB upload limit."
        )

    if not file_bytes:
        raise HTTPException(
            status_code=400,
            detail="Uploaded file is empty."
        )

    # Step 4: Extract document text.
    try:
        extracted_text = extract_text(file_bytes, filename)

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        )

    if not extracted_text.strip():
        raise HTTPException(
            status_code=422,
            detail="No readable text found in document."
        )

    # Step 5: Split the extracted text into chunks.
    chunks = chunk_text(extracted_text)

    # Step 6: Inspect document content for suspicious instructions.
    security_report = inspect_text(extracted_text)

    # Inspect the filename too because it can reach the AI model.
    name_report = inspect_text(
        filename.replace("_", " ").replace("-", " ")
    )

    if name_report["suspicious"]:
        security_report["findings"] += name_report["findings"]
        security_report["suspicious"] = True

        if security_report["severity"] != "high":
            security_report["severity"] = name_report["severity"]

    # Step 7: Store document chunks in ChromaDB.
    try:
        document_id = vector_store.add_chunks(
            chunks,
            filename=filename,
            security_report=security_report,
            owner=user,
            trusted=is_admin(user)
        )

    except Exception:
        logger.exception("Failed to store document in ChromaDB")

        raise HTTPException(
            status_code=500,
            detail="Document was processed but vector storage failed."
        )

    # Step 8: Record the security inspection result.
    audit_logger.log_event(
        event="document_inspected",
        document_id=document_id,
        filename=filename,
        severity=security_report["severity"],
        details={
            "owner": user,
            "suspicious": security_report["suspicious"],
            "findings": [
                finding["rule"]
                for finding in security_report["findings"]
            ]
        }
    )

    # Step 9: Record successful document storage.
    audit_logger.log_event(
        event="document_stored",
        document_id=document_id,
        filename=filename,
        severity=security_report["severity"],
        details={
            "chunks_count": len(chunks)
        }
    )

    return {
        "message": "Document processed successfully.",
        "document_id": document_id,
        "filename": filename,
        "file_type": extension,
        "extracted_text_length": len(extracted_text),
        "chunks_count": len(chunks),
        "security_inspection": security_report
    }
