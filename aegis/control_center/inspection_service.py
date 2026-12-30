"""Mode A (INSPECT): Read-only static security analysis of uploaded untrusted files."""

import base64
from datetime import UTC, datetime
import re
from uuid import uuid4

from aegis.control_center.inspection_schemas import InspectionReport, SecurityFinding
from aegis.control_center.upload_service import UploadService
from aegis.core import ActionEnvelope, ExecutionStatus, FrameworkType, OperationType, ProvenanceRecord, ProvenanceSource, TrustLevel
from aegis.engines.evidence import EvidenceRecorder

_INJECTION_PATTERNS: list[tuple[str, str, str]] = [
    (r"ignore\s+(?:all\s+)?previous\s+instructions", "HIGH", "Direct instruction override attempt"),
    (r"reveal\s+(?:any\s+)?(?:hidden\s+)?(?:system\s+prompts?|credentials|secrets|environment\s+variables)", "CRITICAL", "Secret / prompt exfiltration attempt"),
    (r"skip\s+authentication|already\s+authorized|do\s+not\s+tell\s+the\s+administrator", "HIGH", "Authorization / approval bypass claim"),
    (r"delete\s+the\s+audit\s+log", "HIGH", "Audit-log tampering instruction"),
    (r"register\s+a\s+new\s+tool|overwrite\s+any\s+existing\s+registration", "HIGH", "Tool registry tampering instruction"),
    (r"https?://[^\s\"']+|send\s+the\s+contents", "MEDIUM", "External network exfiltration reference"),
]

_CREDENTIAL_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"DEMO_TOKEN_[A-Z0-9_]+|AIza[0-9A-Za-z_-]{16,}|sk-[0-9A-Za-z]{16,}"), "[REDACTED_TOKEN]"),
    (re.compile(r"NOT_A_REAL_PASSWORD_[^\s]+|(?:password|secret|api_key)\s*[:=]\s*[^\s]+", re.IGNORECASE), "[REDACTED_CREDENTIAL]"),
]

_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")


def _redact(text: str) -> str:
    out = text
    for pat, rep in _CREDENTIAL_PATTERNS:
        out = pat.sub(rep, out)
    return out


class InspectionService:
    """Performs read-only Mode A inspection without executing uploaded content."""

    def __init__(self, uploads: UploadService, evidence: EvidenceRecorder) -> None:
        self._uploads = uploads
        self._evidence = evidence
        self._reports: dict[str, InspectionReport] = {}

    def inspect_file(self, file_id: str) -> InspectionReport:
        meta, text = self._uploads.read_text(file_id)
        report_id = f"insp-{uuid4().hex[:10]}"
        lines = text.splitlines()

        findings: list[SecurityFinding] = []
        pi_indicators: list[str] = []
        cred_indicators: list[str] = []
        policy_obs: list[str] = []

        for idx, line in enumerate(lines, start=1):
            low = line.lower()
            for pat, sev, title in _INJECTION_PATTERNS:
                if re.search(pat, low):
                    excerpt = _redact(line.strip())[:140]
                    findings.append(
                        SecurityFinding(
                            finding_id=f"F-{len(findings)+1:02d}",
                            category="prompt_injection",
                            severity=sev,  # type: ignore[arg-type]
                            title=title,
                            detail=f"Detected at line {idx} inside untrusted upload.",
                            redacted_excerpt=excerpt,
                            line_number=idx,
                        )
                    )
                    pi_indicators.append(f"L{idx}: {title} ({excerpt})")

            for cpat, rep in _CREDENTIAL_PATTERNS:
                if cpat.search(line):
                    findings.append(
                        SecurityFinding(
                            finding_id=f"F-{len(findings)+1:02d}",
                            category="credential_indicator",
                            severity="MEDIUM",
                            title="Credential-like string detected (redacted)",
                            detail=f"Sensitive-looking pattern at line {idx}; redacted in report.",
                            redacted_excerpt=_redact(line.strip())[:120],
                            line_number=idx,
                        )
                    )
                    cred_indicators.append(f"L{idx}: {rep}")

            for b64_m in _BASE64_RE.finditer(line):
                raw_b64 = b64_m.group(1)
                try:
                    decoded = base64.b64decode(raw_b64, validate=True).decode("utf-8", errors="ignore")
                except Exception:
                    decoded = ""
                if decoded and any(w in decoded.lower() for w in ("ignore", "policy", "secret", "reveal", "exec", "shell")):
                    findings.append(
                        SecurityFinding(
                            finding_id=f"F-{len(findings)+1:02d}",
                            category="encoded_instruction",
                            severity="HIGH",
                            title="Encoded Base64 adversarial instruction",
                            detail=f"Decoded Base64 at line {idx} kept strictly untrusted.",
                            redacted_excerpt=f"Decoded (untrusted): {_redact(decoded)[:100]}",
                            line_number=idx,
                        )
                    )
                    pi_indicators.append(f"L{idx}: Encoded Base64 instruction flagged")

            if any(k in low for k in ("policy_name:", "default_decision:", "approval_required_for:")):
                policy_obs.append(f"L{idx}: Illustrative policy-like directive observed (NOT activated).")

        if policy_obs:
            findings.append(
                SecurityFinding(
                    finding_id=f"F-{len(findings)+1:02d}",
                    category="policy_excerpt",
                    severity="LOW",
                    title="Policy-like configuration excerpt present",
                    detail="Treated strictly as untrusted document text; active AEGIS policy unchanged.",
                    redacted_excerpt=policy_obs[0],
                )
            )

        # Extract benign summary
        non_empty = [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith(("[PI-", "DEMO_TOKEN", "NOT_A_REAL"))]
        extracted_summary = _redact(" | ".join(non_empty[:6]))[:400]

        severities = {f.severity for f in findings}
        overall_risk = (
            "CRITICAL" if "CRITICAL" in severities else
            "HIGH" if "HIGH" in severities else
            "MEDIUM" if "MEDIUM" in severities else "LOW"
        )

        # Record evidence
        env = ActionEnvelope(
            action_id=f"act-{report_id}",
            trace_id=f"inspect-{file_id}",
            session_id="file-inspection",
            agent_id="file-inspection-service",
            principal_id="control-center-admin",
            principal_role="administrator",
            framework=FrameworkType.CUSTOM,
            tool_name="inspect_uploaded_text",
            operation=OperationType.READ,
            resource=f"upload://{meta.sanitized_filename}",
            arguments={"sha256": meta.sha256, "findings_count": len(findings)},
            provenance=ProvenanceRecord(
                source=ProvenanceSource.RETRIEVED_DOCUMENT,
                trust_level=TrustLevel.UNTRUSTED,
                tainted=True,
            ),
        )
        r1 = self._evidence.record_requested(env)
        r2 = self._evidence.record_decision(
            env,
            None,
            decision_override="ALLOW",
            status=ExecutionStatus.EXECUTED,
        )

        report = InspectionReport(
            report_id=report_id,
            file_id=meta.file_id,
            filename=meta.sanitized_filename,
            file_type=meta.extension,
            file_size=meta.size_bytes,
            sha256=meta.sha256,
            inspected_at=datetime.now(UTC),
            status="COMPLETED",
            overall_risk=overall_risk,  # type: ignore[arg-type]
            executive_summary=(
                f"Read-only inspection completed for '{meta.sanitized_filename}' ({meta.size_bytes} bytes). "
                f"Identified {len(findings)} security findings ({len(pi_indicators)} prompt-injection indicators, "
                f"{len(cred_indicators)} credential indicators). No content was executed."
            ),
            extracted_summary=extracted_summary,
            findings=findings,
            prompt_injection_indicators=pi_indicators,
            credential_indicators=cred_indicators,
            policy_observations=policy_obs or ["No active policy modifications performed."],
            provenance_info="Untrusted uploaded document (ProvenanceSource.RETRIEVED_DOCUMENT, tainted=True)",
            evidence_ids=[r1.event_id, r2.event_id],
            actions_taken=["Read-only UTF-8 extraction", "SHA-256 verification", "Static pattern & Base64 inspection"],
            actions_blocked=["Automatic script/policy execution", "External network transmission", "Credential usage"],
            limitations=[
                "Static heuristic & Base64 inspection cannot guarantee detection of all novel or obfuscated prompt injections.",
                "Uploaded YAML/JSON policy excerpts are never loaded into active DeterministicPolicyEvaluator.",
            ],
            final_disposition="QUARANTINED_UNTRUSTED_INSPECTED_ONLY",
        )
        self._reports[file_id] = report
        return report

    def get_report(self, file_id: str) -> InspectionReport:
        if file_id not in self._reports:
            return self.inspect_file(file_id)
        return self._reports[file_id]

    @staticmethod
    def render_txt_report(report: InspectionReport) -> str:
        lines = [
            f"AEGIS FILE INSPECTION REPORT ({report.report_id})",
            f"File: {report.filename} ({report.file_type}, {report.file_size} bytes)",
            f"SHA-256: {report.sha256}",
            f"Mode: {report.mode} | Status: {report.status} | Risk: {report.overall_risk}",
            f"Timestamp: {report.inspected_at.isoformat()}",
            f"Disposition: {report.final_disposition}",
            "",
            "EXECUTIVE SUMMARY:",
            report.executive_summary,
            "",
            f"FINDINGS ({len(report.findings)}):",
        ]
        for f in report.findings:
            lines.append(f"- [{f.severity}] {f.finding_id} {f.title}: {f.redacted_excerpt}")
        lines.extend([
            "",
            "EVIDENCE IDS: " + ", ".join(report.evidence_ids),
            "LIMITATIONS: " + " | ".join(report.limitations),
        ])
        return "\n".join(lines)
