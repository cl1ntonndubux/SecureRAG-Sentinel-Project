from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_valid_question():
    response = client.post(
        "/ask",
        json={"question": "What is AI security?"}
    )

    assert response.status_code == 200
    assert response.json()["message"] == (
        "Your question passed input validation."
    )


def test_question_too_short():
    response = client.post(
        "/ask",
        json={"question": "Hi"}
    )

    assert response.status_code == 422


def test_question_too_long():
    response = client.post(
        "/ask",
        json={"question": "A" * 1001}
    )

    assert response.status_code == 422
