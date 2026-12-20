# LLM Risk & Guardrails Auditor

An automated **GenAI Risk Assessment & Guardrails Toolkit** that evaluates LLM and RAG prompts/responses against **OWASP Top 10 for LLMs** and **NIST AI RMF** categories.

## Features
- **Prompt Injection & Jailbreak Scanner**: Detects adversarial instruction overrides, system-prompt extraction, and delimiter-escape attempts (`LLM01: Prompt Injection`).
- **PII Masking & Data Privacy Guardrail**: Identifies and masks emails, phone numbers, SSNs, credit cards, and API keys (`LLM06: Sensitive Information Disclosure`).
- **Toxicity & Hallucination Risk Scorer**: Flags unsafe/high-risk outputs and ungrounded claims (`LLM09: Overreliance / Misinformation`).
- **Structured Technical Evaluation Reports**: Outputs JSON/Markdown risk summaries mapped to **OWASP LLM Top 10** and **NIST AI RMF** (`GOVERN`, `MAP`, `MEASURE`, `MANAGE`).

## Project Structure
```text
llm-risk-guardrails-auditor/
├── app/
│   ├── __init__.py
│   ├── auditor.py      # Core risk scanners, PII masker, and report generator
│   └── main.py         # FastAPI service (/audit, /health)
├── tests/
│   └── test_auditor.py # Automated pytest suite
├── requirements.txt
└── README.md
```

## Quickstart
```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
```

### Run Automated Tests
```bash
pytest -v
```
