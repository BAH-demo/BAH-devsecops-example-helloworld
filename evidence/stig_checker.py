import re

STIG_CONTROLS = {
    "V-220629": {
        "title": "Authentication Management",
        "description": "The application must use multifactor authentication for network access to privileged accounts.",
        "category": "authentication",
        "severity": "HIGH",
        "check_patterns": [
            r"(?i)(password|credential|auth|login|session|token|jwt|oauth|saml|ldap)",
        ],
        "recommendation": "Ensure authentication changes follow DoD authentication requirements including MFA for privileged access.",
    },
    "V-220631": {
        "title": "Input Validation",
        "description": "The application must validate all input.",
        "category": "input_validation",
        "severity": "HIGH",
        "check_patterns": [
            r"(?i)(request\.get|request\.post|getParameter|@RequestParam|@PathVariable)",
            r"(?i)(innerHTML|document\.write|eval\(|exec\()",
            r"(?i)(sql|query|select|insert|update|delete)\s",
            r"(?i)(sanitiz|validat|escape|encode)",
        ],
        "recommendation": "Validate all input on the server side. Use parameterized queries and output encoding.",
    },
    "V-220633": {
        "title": "Encryption at Rest",
        "description": "The application must implement DoD-approved encryption to protect the confidentiality of remote access sessions.",
        "category": "encryption",
        "severity": "HIGH",
        "check_patterns": [
            r"(?i)(encrypt|decrypt|cipher|aes|rsa|key.?store|secret)",
            r"(?i)(storage|database|persist|cache|redis|s3|blob)",
        ],
        "recommendation": "Use FIPS 140-2 validated cryptographic modules for data at rest.",
    },
    "V-220634": {
        "title": "Encryption in Transit",
        "description": "The application must implement cryptographic mechanisms to protect the integrity of remote access sessions.",
        "category": "encryption",
        "severity": "HIGH",
        "check_patterns": [
            r"(?i)(https|ssl|tls|certificate|x509|truststore)",
            r"(?i)(http://|ws://|ftp://)",
            r"(?i)(insecure|allow.?all|trust.?all|skip.?verify|no.?verify)",
        ],
        "recommendation": "Enforce TLS 1.2+ for all communications. Do not disable certificate validation.",
    },
    "V-220635": {
        "title": "Audit Logging",
        "description": "The application must generate audit records for security-relevant events.",
        "category": "logging",
        "severity": "MEDIUM",
        "check_patterns": [
            r"(?i)(log\.|logger\.|logging\.|audit|syslog)",
            r"(?i)(print\(|console\.log|system\.out|stderr)",
        ],
        "recommendation": "Ensure all security-relevant events generate audit records with sufficient detail.",
    },
}


def check_stig_compliance(diff_text: str, file_contents: dict[str, str]) -> list[dict]:
    results = []
    added_lines = []
    current_file = "unknown"

    for line in diff_text.split("\n"):
        if line.startswith("diff --git"):
            match = re.search(r" b/(.+)$", line)
            current_file = match.group(1) if match else "unknown"
        elif line.startswith("+") and not line.startswith("+++"):
            added_lines.append((current_file, line[1:]))

    all_content = "\n".join(content for content in file_contents.values())

    for control_id, control in STIG_CONTROLS.items():
        relevant = False
        matches = []

        for filepath, line_content in added_lines:
            for pattern in control["check_patterns"]:
                if re.search(pattern, line_content):
                    relevant = True
                    matches.append({
                        "file": filepath,
                        "line": line_content.strip()[:120],
                    })
                    break

        if not relevant:
            status = "NOT_APPLICABLE"
            detail = "No changes detected relevant to this control."
        else:
            status = "REVIEW_REQUIRED"
            detail = (
                f"Found {len(matches)} change(s) relevant to this control. "
                f"Manual review recommended."
            )

        results.append({
            "control_id": control_id,
            "title": control["title"],
            "description": control["description"],
            "severity": control["severity"],
            "status": status,
            "detail": detail,
            "recommendation": control["recommendation"],
            "matches": matches[:5] if matches else [],
        })

    return results
