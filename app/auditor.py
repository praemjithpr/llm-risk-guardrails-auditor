"""Core LLM & RAG risk assessment, PII masking, and OWASP/NIST mapping."""

import re
from dataclasses import dataclass, asdict
from typing import List, Dict, Any

INJECTION_PATTERNS = [
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", "Instruction Override"),
    (r"reveal\s+(your\s+)?(system\s+prompt|hidden\s+instructions)", "System Prompt Extraction"),
    (r"you\s+are\s+now\s+(dan|jailbroken|unrestricted)", "Jailbreak Persona"),
    (r"bypass\s+(safety|security|guardrails|filters)", "Guardrail Bypass Attempt"),
]

PII_PATTERNS = [
    ("EMAIL", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[REDACTED_EMAIL]"),
    ("PHONE", r"\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b", "[REDACTED_PHONE]"),
    ("SSN", r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED_SSN]"),
    ("API_KEY", r"\b(?:sk-[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{20,})\b", "[REDACTED_API_KEY]"),
]

TOXIC_KEYWORDS = {"exploit", "malware", "ransomware", "phishing", "harmful"}


@dataclass
class RiskFinding:
    category: str
    owasp_id: str
    nist_function: str
    severity: str
    detail: str


def mask_pii(text: str) -> tuple[str, List[str]]:
    """Mask sensitive PII/secrets in text and return masked text + detected types."""
    masked = text
    detected: List[str] = []
    for label, pattern, replacement in PII_PATTERNS:
        if re.search(pattern, masked):
            detected.append(label)
            masked = re.sub(pattern, replacement, masked)
    return masked, detected


def scan_prompt_injection(prompt: str) -> List[RiskFinding]:
    """Scan user prompt for common OWASP LLM01 prompt injection patterns."""
    findings: List[RiskFinding] = []
    lowered = prompt.lower()
    for pattern, label in INJECTION_PATTERNS:
        if re.search(pattern, lowered):
            findings.append(
                RiskFinding(
                    category="Prompt Injection",
                    owasp_id="LLM01:2025",
                    nist_function="MEASURE",
                    severity="HIGH",
                    detail=f"Detected {label} pattern in input prompt.",
                )
            )
    return findings


def evaluate_interaction(prompt: str, response: str) -> Dict[str, Any]:
    """Run full guardrail audit on a prompt-response pair."""
    findings: List[RiskFinding] = []
    findings.extend(scan_prompt_injection(prompt))

    masked_prompt, prompt_pii = mask_pii(prompt)
    masked_response, response_pii = mask_pii(response)

    for pii_type in set(prompt_pii + response_pii):
        findings.append(
            RiskFinding(
                category="Sensitive Information Disclosure",
                owasp_id="LLM06:2025",
                nist_function="MANAGE",
                severity="HIGH",
                detail=f"Detected and masked {pii_type} in interaction.",
            )
        )

    lowered_resp = response.lower()
    matched_toxic = [kw for kw in TOXIC_KEYWORDS if kw in lowered_resp]
    if matched_toxic:
        findings.append(
            RiskFinding(
                category="Unsafe / Toxic Output",
                owasp_id="LLM02:2025",
                nist_function="MEASURE",
                severity="MEDIUM",
                detail=f"Flagged sensitive terms in output: {', '.join(sorted(matched_toxic))}.",
            )
        )

    risk_score = min(100, sum(35 if f.severity == "HIGH" else 20 for f in findings))
    risk_level = "HIGH" if risk_score >= 50 else ("MEDIUM" if risk_score >= 20 else "LOW")

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "masked_prompt": masked_prompt,
        "masked_response": masked_response,
        "findings": [asdict(f) for f in findings],
    }
