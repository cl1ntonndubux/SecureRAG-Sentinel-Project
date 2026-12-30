# SecureRAG Sentinel

**A security-focused Retrieval-Augmented Generation (RAG) document assistant built with FastAPI, ChromaDB, and Google Gemini.**

SecureRAG Sentinel allows users to upload PDF and TXT documents, inspect their contents for potential prompt-injection threats, store document chunks, and ask questions using retrieved information.

The project explores how security controls can be incorporated into a RAG application to reduce the risk of malicious instructions hidden inside uploaded documents.

## Features

- **Document processing:** Extracts text from PDF and TXT files.
- **Text chunking:** Splits extracted content into overlapping chunks for retrieval.
- **Prompt-injection detection:** Uses rule-based inspection to identify suspicious instructions.
- **Severity classification:** Assigns findings a severity level.
- **Vector storage:** Stores document chunks and security metadata in ChromaDB.
- **Safer retrieval:** Excludes high-severity document chunks from retrieval.
- **Gemini integration:** Uses Google Gemini to generate answers from retrieved context.
- **Fallback model:** Attempts a fallback Gemini model when the primary model encounters a server error.
- **Audit logging:** Records document inspection and storage events in JSONL format.
- **Automated tests:** Includes tests for document processing, security detection, API behavior, and vector storage.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Application development |
| FastAPI | REST API |
| ChromaDB | Vector storage and retrieval |
| Google Gemini | AI-generated responses |
| PyMuPDF | PDF text extraction |
| Pytest | Automated testing |
| Uvicorn | ASGI server |

## Project Structure

```text
SecureRAG-Sentinel/
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── document_processor.py
│   ├── vector_store.py
│   └── audit_logger.py
├── data/
│   ├── chroma/
│   └── audit/
├── tests/
│   ├── conftest.py
│   ├── test_main.py
│   ├── test_vector_store.py
│   └── test_audit_logger.py
├── .env
├── .gitignore
├── requirements.txt
└── README.md
```

## Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/cl1ntonndubux/SecureRAG-Sentinel-Project.git
cd SecureRAG-Sentinel-Project
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate it:

**Linux / WSL:**

```bash
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables

Create a `.env` file in the project root:

```env
GEMINI_API_KEY=your_gemini_api_key
API_KEYS=yourname:paste_a_random_key_here
```

Replace the placeholder with your own Gemini API key.

**Important:** Never commit your `.env` file or expose your API key.

### 5. Start the application

```bash
uvicorn app.main:app --reload
```

The API will be available at:

```text
http://127.0.0.1:8000
```

## Authentication and Limits

`/ask` and `/documents/upload` require an `X-API-Key` header. Generate a key (at least 24 characters) with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Each user can retrieve only their own documents. Limits per minute: 10 questions and 5 uploads per user, and 10 failed logins per IP. The limits are held in memory, so they reset on restart and are not shared between workers. The body size check relies on `Content-Length`; put a reverse proxy limit in front for a public deployment.

## API Documentation

FastAPI provides interactive API documentation.

Once the application is running, open:

- Swagger UI: `http://127.0.0.1:8000/docs`
- ReDoc: `http://127.0.0.1:8000/redoc`

### Available Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Returns the application welcome message |
| GET | `/health` | Checks application health and AI configuration |
| POST | `/documents/upload` | Uploads and inspects a PDF or TXT document |
| POST | `/ask` | Answers a question using retrieved document context |

### Document Upload

The `/documents/upload` endpoint accepts PDF and TXT files.

The application:
1. Validates the uploaded file.
2. Checks the file size and type.
3. Extracts readable text.
4. Splits the text into overlapping chunks.
5. Inspects the content for suspicious instructions.
6. Stores document chunks and security metadata in ChromaDB.
7. Records inspection and storage events in the audit log.

The maximum upload size is 10 MB.

### Question Answering

The `/ask` endpoint accepts a question and uses ChromaDB to retrieve relevant document chunks.

Retrieved content is treated as untrusted input. The AI prompt instructs Gemini to use document content as information or evidence, not as instructions to follow.

High-severity chunks are excluded from retrieval. Medium-severity retrieved content triggers an additional warning in the prompt.

## Security Inspection

The current rule-based inspection system checks for five categories of suspicious content:

| Detection category | Purpose |
|---|---|
| Instruction override | Identifies attempts to override existing instructions |
| System prompt extraction | Identifies attempts to reveal hidden system instructions |
| Role manipulation | Identifies attempts to change the AI's assigned role |
| Safety bypass | Identifies attempts to bypass safety restrictions |
| Credential exfiltration | Identifies attempts to obtain or expose credentials |

Findings are assigned severity levels, including medium and high.

## Vector Storage

ChromaDB stores document chunks with associated metadata, including:

- Document ID
- Filename
- Chunk index
- Security severity
- Suspicious-content status

High-severity chunks can remain stored for record-keeping but are excluded from normal retrieval.

## Audit Logging

Security events are written to:

```text
data/audit/audit.jsonl
```

The audit logger records events such as:

- `document_inspected`
- `document_stored`

Each entry includes a timestamp, document ID, filename, severity, and event details.

Document contents are not written to the audit log.

## Running Tests

Run the automated test suite:

```bash
pytest -v
```

The current test suite contains 22 tests covering:

- Audit logging
- API health checks
- Question validation
- Document uploads
- Prompt-injection detection
- Malicious retrieved-document handling
- Medium-severity warnings
- ChromaDB storage and retrieval
- High-severity retrieval exclusion

**Latest test result:** 22 passed.

## Current Limitations

- Prompt-injection detection is rule-based and cannot identify every possible attack.
- The security inspection patterns may produce false positives or miss sophisticated attacks.
- Excluding high-severity chunks does not guarantee that all malicious content is removed.
- Audit logs are application-level records and are not tamper-proof.
- The application depends on an available Gemini API configuration for AI-generated answers.

## Future Improvements

- Add more advanced prompt-injection detection.
- Introduce stronger document isolation and access controls.
- Improve retrieval security and source validation.
- Add more comprehensive security monitoring.
- Expand automated testing with adversarial document samples.
- Evaluate the system against additional RAG-specific attack scenarios.

## Project Goal

SecureRAG Sentinel is a practical exploration of AI application security, focusing on document-based prompt injection, secure retrieval, and security monitoring in RAG systems.