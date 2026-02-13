import re

SECURITY_PATTERNS = {
    "authentication": {
        "description": "Authentication mechanisms",
        "patterns": [
            r"(?i)(password|passwd|credential|login|logout|sign.?in|sign.?out)",
            r"(?i)(authenticate|authentication|auth.?token|jwt|bearer)",
            r"(?i)(session|cookie|oauth|saml|ldap|sso)",
            r"(?i)(user.?name|user.?id|principal|identity)",
        ],
    },
    "authorization": {
        "description": "Authorization and access control",
        "patterns": [
            r"(?i)(authorize|authorization|permission|privilege|role|acl)",
            r"(?i)(access.?control|rbac|abac|policy|grant|deny|allow|forbid)",
            r"(?i)(@secured|@pre.?authorize|@roles.?allowed|security.?config)",
        ],
    },
    "cryptography": {
        "description": "Cryptographic operations",
        "patterns": [
            r"(?i)(encrypt|decrypt|cipher|hash|hmac|digest)",
            r"(?i)(aes|rsa|sha|md5|bcrypt|scrypt|argon)",
            r"(?i)(private.?key|public.?key|secret.?key|key.?store|cert)",
            r"(?i)(ssl|tls|https|x509|certificate)",
        ],
    },
    "input_handling": {
        "description": "Input validation and sanitization",
        "patterns": [
            r"(?i)(sanitiz|validat|escape|encode|decode|filter|strip)",
            r"(?i)(sql.?inject|xss|csrf|xxe|ssrf|inject)",
            r"(?i)(prepared.?statement|parameteriz|bind.?variable)",
            r"(?i)(white.?list|black.?list|allow.?list|block.?list)",
        ],
    },
    "network": {
        "description": "Network calls and external communications",
        "patterns": [
            r"(?i)(http.?client|url.?connection|rest.?template|web.?client)",
            r"(?i)(fetch|axios|request|socket|tcp|udp)",
            r"(?i)(api.?key|endpoint|base.?url|proxy|cors)",
            r"(?i)(dns|firewall|port|listener|bind)",
        ],
    },
    "environment_variables": {
        "description": "Environment variable and secrets handling",
        "patterns": [
            r"(?i)(env\[|environ|getenv|process\.env|os\.environ)",
            r"(?i)(secret|api.?key|token|password)\s*[=:]",
            r"(?i)(\.env|dotenv|vault|ssm|parameter.?store)",
        ],
    },
    "logging_and_monitoring": {
        "description": "Logging and audit trail changes",
        "patterns": [
            r"(?i)(log\.info|log\.warn|log\.error|log\.debug|logger)",
            r"(?i)(audit|trace|monitor|alert|metric)",
            r"(?i)(syslog|log4j|slf4j|logback|winston)",
        ],
    },
    "file_operations": {
        "description": "File system operations",
        "patterns": [
            r"(?i)(file\.open|file\.read|file\.write|file\.delete)",
            r"(?i)(path\.join|realpath|canonicalize|symlink)",
            r"(?i)(upload|download|multipart|attachment)",
        ],
    },
}


def detect_security_changes(diff_text: str) -> list[dict]:
    findings = []
    added_lines = []
    current_file = "unknown"

    for line in diff_text.split("\n"):
        if line.startswith("diff --git"):
            match = re.search(r" b/(.+)$", line)
            current_file = match.group(1) if match else "unknown"
        elif line.startswith("+") and not line.startswith("+++"):
            added_lines.append((current_file, line[1:]))

    for category, config in SECURITY_PATTERNS.items():
        matches = []
        for filepath, line_content in added_lines:
            for pattern in config["patterns"]:
                if re.search(pattern, line_content):
                    matches.append({
                        "file": filepath,
                        "line": line_content.strip(),
                        "pattern": pattern,
                    })
                    break
        if matches:
            unique_files = sorted(set(m["file"] for m in matches))
            findings.append({
                "category": category,
                "description": config["description"],
                "match_count": len(matches),
                "files_affected": unique_files,
                "sample_matches": matches[:5],
            })

    return findings
