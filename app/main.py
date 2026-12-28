from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI(
    title="SecureRAG Sentinel",
    description="A security-focused AI document assistant",
    version="0.2.0"
)


class AskRequest(BaseModel):
    question: str = Field(
        min_length=3,
        max_length=1000,
        description="Your question (3–1000 characters)"
    )


@app.get("/")
def home():
    return {
        "message": "Welcome to SecureRAG Sentinel",
        "status": "running"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }


@app.post("/ask")
def ask_question(request: AskRequest):
    return {
        "message": "Your question passed input validation.",
        "question": request.question,
        "question_length": len(request.question)
    }
