"""FastAPI entrypoint for the LLM Risk & Guardrails Auditor."""

from fastapi import FastAPI
from pydantic import BaseModel
from app.auditor import evaluate_interaction

app = FastAPI(
    title="LLM Risk & Guardrails Auditor",
    description="Evaluate LLM/RAG interactions against OWASP LLM Top 10 & NIST AI RMF.",
    version="1.0.0",
)


class AuditRequest(BaseModel):
    prompt: str
    response: str


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/audit")
def audit(req: AuditRequest) -> dict:
    return evaluate_interaction(req.prompt, req.response)
