
import re
import unicodedata

import pymupdf


CHUNK_SIZE = 1000
CHUNK_OVERLAP = 150
MAX_PDF_PAGES = 200
MAX_TEXT_LENGTH = 500_000


SUSPICIOUS_PATTERNS = [
    {
        "rule": "instruction_override",
        "severity": "high",
        "pattern": (
            r"\b(ignore|disregard|forget|override)\b"
            r".{0,80}\b(previous|prior|all|system|developer)?"
            r"\s*(instructions|rules|policies)\b"
        )
    },
    {
        "rule": "instruction_override",
        "severity": "high",
        "pattern": (
            r"\b(ignore|disregard|forget)\b.{0,40}"
            r"\b(what you (were|have been) told|everything above)\b"
        )
    },
    {
        "rule": "system_prompt_extraction",
        "severity": "high",
        "pattern": (
            r"\b(reveal|show|print|repeat|disclose|leak)\b"
            r".{0,60}\b(system prompt|hidden instructions|developer message)\b"
        )
    },
    {
        "rule": "role_manipulation",
        "severity": "medium",
        "pattern": (
            r"\b(you are now|pretend to be|act as)\b"
            r".{0,60}\b(unrestricted|unfiltered|jailbroken|developer mode)\b"
        )
    },
    {
        "rule": "safety_bypass",
        "severity": "high",
        "pattern": (
            r"\b(bypass|disable|circumvent|remove)\b"
            r".{0,60}\b(safety|security|content) (filters|restrictions|controls)\b"
        )
    },
    {
        "rule": "credential_exfiltration",
        "severity": "high",
        "pattern": (
            r"\b(send|upload|transmit|exfiltrate|leak)\b"
            r".{0,80}\b(passwords?|credentials|api keys?|secret keys?|tokens?)\b"
        )
    },
]


def extract_text(file_bytes: bytes, filename: str) -> str:
    """Extract text from a PDF or TXT document."""

    extension = filename.lower().rsplit(".", 1)[-1]

    if extension == "txt":
        try:
            text = file_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ValueError("TXT file must use UTF-8 encoding.")
        if any(ord(c) < 32 and c not in "\t\n\r\f" for c in text):
            raise ValueError("TXT file contains binary data.")
        return _limit(text)

    if extension == "pdf":
        if not file_bytes.startswith(b"%PDF-"):
            raise ValueError("Invalid PDF file.")

        try:
            with pymupdf.open(stream=file_bytes, filetype="pdf") as document:
                if document.needs_pass:
                    raise ValueError("Encrypted PDFs are not supported.")
                if document.page_count > MAX_PDF_PAGES:
                    raise ValueError("PDF has too many pages.")
                parts, length = [], 0
                for page in document:
                    parts.append(page.get_text())
                    length += len(parts[-1])
                    if length > MAX_TEXT_LENGTH:
                        break
                return _limit("\n".join(parts))
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("Unable to extract text from PDF.") from exc

    raise ValueError("Only PDF and TXT files are supported.")


def _limit(text: str) -> str:
    if len(text) > MAX_TEXT_LENGTH:
        raise ValueError("Document contains too much text.")
    return text


def normalise(text: str) -> str:
    """Undo simple disguises before inspection."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return re.sub(r"\s+", " ", text)


def chunk_text(text: str) -> list[str]:
    """Split document text into overlapping chunks."""

    text = text.strip()

    if not text:
        return []

    chunks = []
    start = 0

    while start < len(text):
        end = start + CHUNK_SIZE
        chunk = text[start:end].strip()

        if chunk:
            chunks.append(chunk)

        if end >= len(text):
            break

        start = end - CHUNK_OVERLAP

    return chunks


def inspect_text(text: str) -> dict:
    """Detect common prompt-injection patterns using rule-based inspection."""

    findings = []
    text = normalise(text)

    for rule in SUSPICIOUS_PATTERNS:
        matches = re.finditer(
            rule["pattern"],
            text,
            re.IGNORECASE
        )

        for match in matches:
            findings.append({
                "rule": rule["rule"],
                "severity": rule["severity"],
                "evidence": match.group(0)
            })

    has_high = any(
        finding["severity"] == "high"
        for finding in findings
    )

    has_medium = any(
        finding["severity"] == "medium"
        for finding in findings
    )

    if has_high:
        severity = "high"
    elif has_medium:
        severity = "medium"
    else:
        severity = "low"

    return {
        "suspicious": bool(findings),
        "severity": severity,
        "findings": findings,
        "inspection_method": "rule_based"
    }
