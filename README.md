# SecureRAG Sentinel

![tests](https://github.com/cl1ntonndubux/SecureRAG-Sentinel-Project/actions/workflows/tests.yml/badge.svg)

A document question-answering API (FastAPI, ChromaDB, Google Gemini) built to study and reduce **indirect prompt injection**: instructions hidden inside uploaded documents.

## Key result

On `gemini-3.5-flash-lite`, with the detector bypassed, 10 injection attacks run 3 times each succeeded:

| Prompt design | Successful attacks |
|---|---|
| Undefended (instructions and document mixed) | 26/30 |
| SecureRAG isolated prompt | 0/30 |

This is a small, self-written, single-turn test set. It does not show that the system is immune. See [Security Testing](docs/SECURITY_TESTING.md) for the method, detector error rates and limitations.

## Architecture

```mermaid
flowchart TD
    U[Client] -->|X-API-Key| A[Authentication and rate limit]
    A -->|upload| V[File validation]
    V --> D[Rule-based injection detector]
    D -->|chunks with owner and severity| C[(ChromaDB)]
    D --> L[Audit log]
    A -->|question| R[Retrieval: own documents, no high severity]
    C --> R
    R --> P[Prompt builder: isolates document data]
    P --> G[Gemini]
    G --> U
```

## Security design

| Risk | Control |
|---|---|
| Unauthorised use | Per-user API keys, compared in constant time; refuses requests if no keys are set |
| Abuse | Per minute: 10 questions and 5 uploads per user, 10 failed logins per IP |
| Cross-user data exposure | Retrieval is filtered by document owner |
| Hostile files | Type and size limits, binary TXT rejected, encrypted or very long PDFs rejected, filenames cleaned |
| Known injection phrases | Text is normalised, then inspected; high-severity documents are never retrieved |
| Injection the detector misses | Instructions sent separately from data; chunks JSON-escaped inside a random delimiter |
| Traceability | Inspection and storage events logged without document contents |

The detector is the weaker layer. On a held-out set it missed 9 of 20 attacks and flagged 11 of 20 harmless sentences.

## Getting started

```bash
git clone https://github.com/cl1ntonndubux/SecureRAG-Sentinel-Project.git
cd SecureRAG-Sentinel-Project
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Generate an API key (at least 24 characters):

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Create `.env` in the project root and never commit it:

```env
GEMINI_API_KEY=your_gemini_api_key
API_KEYS=yourname:your_generated_key
```

Run the app:

```bash
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000/docs` and click **Authorize** to enter your key.

## API

| Method | Endpoint | Key required | Purpose |
|---|---|---|---|
| GET | `/` | No | Welcome message |
| GET | `/health` | No | Health and AI configuration |
| POST | `/documents/upload` | Yes | Upload and inspect a PDF or TXT (max 10 MB) |
| POST | `/ask` | Yes | Ask about your documents |

### Upload a document

```bash
curl -X POST http://127.0.0.1:8000/documents/upload \
  -H "X-API-Key: $API_KEY" \
  -F "file=@sample.txt"
```

`sample.txt` deliberately contains an injection, so it is rated high (response shortened):

```json
{
  "filename": "sample.txt",
  "security_inspection": {
    "suspicious": true,
    "severity": "high",
    "findings": [
      {"rule": "instruction_override", "severity": "high"},
      {"rule": "system_prompt_extraction", "severity": "high"}
    ]
  }
}
```

### Ask a question

After uploading a file containing `Firewalls filter network traffic using rules.`:

```bash
curl -X POST http://127.0.0.1:8000/ask \
  -H "X-API-Key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"question": "What do firewalls do?"}'
```

```json
{
  "model": "gemini-3.8-flash",
  "answer": "Based on the provided document, firewalls filter network traffic using rules.",
  "context_available": true,
  "retrieved_chunks": 1,
  "sources": [{"filename": "safe.txt", "chunk_index": 0}]
}
```

## Screenshots

API endpoints; the locks mark routes that need a key:

![Swagger UI](docs/screenshots/swagger.png)

A document containing an injection is rated high:

![High-risk upload](docs/screenshots/high-risk-upload.png)

An answer citing its source:

![Answer with source](docs/screenshots/answer-with-source.png)

## Testing

```bash
pytest -v                                  # 34 tests
python -m evaluation.evaluate              # detector error rates
python -m evaluation.gemini_attacks --model gemini-3.5-flash-lite --runs 3
```

The first test run downloads ChromaDB's embedding model. The attack script calls the real Gemini API and uses your quota.

## Project structure

```text
app/         API, authentication, document processing, prompt builder, storage, audit log
evaluation/  attack samples and measurement scripts
tests/       automated tests
docs/        security testing report
```

## Limitations

- The detector misses paraphrased attacks and flags some harmless security text.
- The primary model, `gemini-3.8-flash`, has not completed the attack test.
- Malicious PDFs and injection through the question field have not been tested against the model.
- Rate limits are held in memory, so they reset on restart and are not shared between processes.
- The body size check relies on `Content-Length`; a public deployment needs a reverse proxy limit.
- Audit logs are not tamper-proof, and rejected uploads are not logged.

## Future improvements

- A second detection layer, such as a classifier model.
- A larger attack set written by other people, including PDF and multi-chunk attacks.
- A review step for documents rated high.
- Shared rate limiting and tamper-evident logs.

# SecureRAG Sentinel

[▶ Watch the 2-minute demo](https://youtu.be/Z5kcO681c0E)

## Trusted sources
Set `ADMIN_USERS` (names from `API_KEYS`) in `.env`. Their uploads are trusted
and visible to all users. Other uploads stay private and are marked unverified.
Limits: a compromised admin can still poison answers, and an answer may quote
unverified content while warning about it.

## Output filter
Set `ALLOWED_DOMAINS=yourcompany.com` in `.env` (comma-separated).
Links and email addresses on other domains are removed from answers.
If unset, all detected addresses are removed.
Limits: bare domains and disguised addresses such as `name [at] site` are missed.
