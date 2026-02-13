CATEGORY_WEIGHTS = {
    "source_code": 3,
    "config": 2,
    "infrastructure": 4,
    "dependencies": 4,
    "ci_cd": 3,
    "test": 1,
    "documentation": 0,
    "other": 1,
}

SECURITY_CATEGORY_WEIGHTS = {
    "authentication": 5,
    "authorization": 5,
    "cryptography": 5,
    "input_handling": 4,
    "network": 3,
    "environment_variables": 4,
    "logging_and_monitoring": 2,
    "file_operations": 3,
}

RISK_LEVELS = [
    (0, 10, "LOW", "Minimal risk. Routine changes with limited security impact."),
    (11, 30, "MODERATE", "Moderate risk. Changes touch security-adjacent areas and warrant review."),
    (31, 60, "HIGH", "High risk. Significant security-relevant changes detected. Thorough review required."),
    (61, 100, "CRITICAL", "Critical risk. Major changes to security controls. Full security assessment required."),
]


def calculate_risk_score(
    file_stats: list[dict],
    security_findings: list[dict],
    stig_results: list[dict],
    dependency_changes: list[dict],
) -> dict:
    score = 0
    breakdown = []

    scope_score = 0
    total_changes = sum(f["additions"] + f["deletions"] for f in file_stats)
    if total_changes > 500:
        scope_score += 5
    elif total_changes > 100:
        scope_score += 3
    elif total_changes > 20:
        scope_score += 1
    breakdown.append({"factor": "Change Scope", "score": scope_score, "detail": f"{total_changes} lines changed"})
    score += scope_score

    cat_score = 0
    for f in file_stats:
        weight = CATEGORY_WEIGHTS.get(f["category"], 1)
        file_changes = f["additions"] + f["deletions"]
        cat_score += min(weight * (1 + file_changes // 50), weight * 3)
    cat_score = min(cat_score, 25)
    breakdown.append({"factor": "File Category Risk", "score": cat_score, "detail": f"{len(file_stats)} files across categories"})
    score += cat_score

    sec_score = 0
    for finding in security_findings:
        weight = SECURITY_CATEGORY_WEIGHTS.get(finding["category"], 2)
        sec_score += weight * min(finding["match_count"], 5)
    sec_score = min(sec_score, 30)
    breakdown.append({"factor": "Security Pattern Matches", "score": sec_score, "detail": f"{len(security_findings)} security categories affected"})
    score += sec_score

    stig_score = 0
    for result in stig_results:
        if result["status"] == "REVIEW_REQUIRED":
            severity_multiplier = {"HIGH": 5, "MEDIUM": 3, "LOW": 1}.get(result["severity"], 2)
            stig_score += severity_multiplier
    stig_score = min(stig_score, 20)
    breakdown.append({"factor": "STIG Control Impact", "score": stig_score, "detail": f"{sum(1 for r in stig_results if r['status'] == 'REVIEW_REQUIRED')} controls require review"})
    score += stig_score

    dep_score = 0
    for dep_change in dependency_changes:
        dep_score += len(dep_change.get("added", {})) * 3
        dep_score += len(dep_change.get("changed", {})) * 2
        dep_score += len(dep_change.get("removed", {})) * 1
    dep_score = min(dep_score, 15)
    breakdown.append({"factor": "Dependency Changes", "score": dep_score, "detail": f"{len(dependency_changes)} dependency files affected"})
    score += dep_score

    score = min(score, 100)

    risk_level = "LOW"
    risk_description = ""
    for low, high, level, desc in RISK_LEVELS:
        if low <= score <= high:
            risk_level = level
            risk_description = desc
            break

    return {
        "total_score": score,
        "max_score": 100,
        "risk_level": risk_level,
        "risk_description": risk_description,
        "breakdown": breakdown,
    }
