import re
import subprocess
from typing import Optional


FILE_CATEGORIES = {
    "source_code": [
        ".java", ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs",
        ".c", ".cpp", ".h", ".cs", ".rb", ".php", ".swift", ".kt",
    ],
    "config": [
        ".yml", ".yaml", ".json", ".xml", ".properties", ".toml",
        ".ini", ".cfg", ".conf", ".env",
    ],
    "infrastructure": [
        "Dockerfile", "Jenkinsfile", "Vagrantfile", ".tf",
        ".cfn", ".cloudformation",
    ],
    "dependencies": [
        "pom.xml", "package.json", "requirements.txt", "Gemfile",
        "Cargo.toml", "go.mod", "build.gradle", "build.sbt",
        "Pipfile", "poetry.lock", "yarn.lock", "package-lock.json",
    ],
    "ci_cd": [".github/workflows/", "Jenkinsfile", ".gitlab-ci", ".circleci/"],
    "documentation": [".md", ".rst", ".txt", ".adoc"],
    "test": ["test_", "_test.", ".test.", "spec.", "/test/", "/tests/"],
}


def categorize_file(filepath: str) -> str:
    lower = filepath.lower()
    basename = filepath.rsplit("/", 1)[-1] if "/" in filepath else filepath
    for category, patterns in FILE_CATEGORIES.items():
        for pattern in patterns:
            if pattern.startswith(".") and lower.endswith(pattern):
                return category
            if pattern.startswith("/") or pattern.endswith("/"):
                if pattern.strip("/") in lower:
                    return category
            if basename == pattern:
                return category
            if not pattern.startswith(".") and not pattern.startswith("/") and not pattern.endswith("/"):
                if pattern in lower:
                    return category
    return "other"


def parse_diff_stats(diff_text: str) -> list[dict]:
    files = []
    current_file = None
    additions = 0
    deletions = 0

    for line in diff_text.split("\n"):
        if line.startswith("diff --git"):
            if current_file:
                files.append({
                    "path": current_file,
                    "category": categorize_file(current_file),
                    "additions": additions,
                    "deletions": deletions,
                })
            match = re.search(r" b/(.+)$", line)
            current_file = match.group(1) if match else "unknown"
            additions = 0
            deletions = 0
        elif line.startswith("+") and not line.startswith("+++"):
            additions += 1
        elif line.startswith("-") and not line.startswith("---"):
            deletions += 1

    if current_file:
        files.append({
            "path": current_file,
            "category": categorize_file(current_file),
            "additions": additions,
            "deletions": deletions,
        })

    return files


def get_diff(base_ref: Optional[str] = None) -> str:
    if base_ref:
        cmd = ["git", "diff", "--merge-base", base_ref]
    else:
        cmd = ["git", "diff", "HEAD"]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return result.stdout


def get_changed_file_contents(base_ref: Optional[str] = None) -> dict[str, str]:
    if base_ref:
        cmd = ["git", "diff", "--merge-base", base_ref, "--name-only"]
    else:
        cmd = ["git", "diff", "HEAD", "--name-only"]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    contents = {}
    for filepath in result.stdout.strip().split("\n"):
        if not filepath:
            continue
        try:
            with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                contents[filepath] = f.read()
        except (FileNotFoundError, IsADirectoryError):
            pass
    return contents


def generate_executive_summary(file_stats: list[dict]) -> str:
    if not file_stats:
        return "No changes detected."

    total_files = len(file_stats)
    total_additions = sum(f["additions"] for f in file_stats)
    total_deletions = sum(f["deletions"] for f in file_stats)

    categories = {}
    for f in file_stats:
        cat = f["category"]
        categories[cat] = categories.get(cat, 0) + 1

    parts = []
    parts.append(
        f"This change request modifies **{total_files} file(s)** "
        f"with **{total_additions} additions** and **{total_deletions} deletions**."
    )

    cat_descriptions = {
        "source_code": "application source code",
        "config": "configuration files",
        "infrastructure": "infrastructure definitions",
        "dependencies": "dependency manifests",
        "ci_cd": "CI/CD pipeline definitions",
        "documentation": "documentation",
        "test": "test files",
        "other": "other files",
    }

    cat_parts = []
    for cat, count in sorted(categories.items(), key=lambda x: -x[1]):
        desc = cat_descriptions.get(cat, cat)
        cat_parts.append(f"{count} {desc}")

    if cat_parts:
        parts.append("Changes span: " + ", ".join(cat_parts) + ".")

    new_files = [f for f in file_stats if f["additions"] > 0 and f["deletions"] == 0]
    modified_files = [f for f in file_stats if f["additions"] > 0 and f["deletions"] > 0]

    if new_files:
        parts.append(f"**{len(new_files)} new file(s)** introduced.")
    if modified_files:
        parts.append(f"**{len(modified_files)} existing file(s)** modified.")

    return " ".join(parts)
