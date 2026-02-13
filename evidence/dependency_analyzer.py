import re
import subprocess
from typing import Optional


def parse_pom_dependencies(content: str) -> dict[str, dict[str, str]]:
    deps = {}
    dep_pattern = re.compile(
        r"<dependency>\s*"
        r"<groupId>([^<]+)</groupId>\s*"
        r"<artifactId>([^<]+)</artifactId>\s*"
        r"(?:<version>([^<]+)</version>\s*)?"
        r"(?:<scope>([^<]+)</scope>\s*)?"
        r"</dependency>",
        re.DOTALL,
    )
    for match in dep_pattern.finditer(content):
        group_id = match.group(1).strip()
        artifact_id = match.group(2).strip()
        version = (match.group(3) or "managed").strip()
        scope = (match.group(4) or "compile").strip()
        key = f"{group_id}:{artifact_id}"
        deps[key] = {"version": version, "scope": scope}
    return deps


def parse_package_json_dependencies(content: str) -> dict[str, dict[str, str]]:
    import json
    deps = {}
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, ValueError):
        return deps
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        scope = "compile" if section == "dependencies" else section.replace("Dependencies", "")
        for name, version in data.get(section, {}).items():
            deps[name] = {"version": version, "scope": scope}
    return deps


def parse_requirements_txt(content: str) -> dict[str, dict[str, str]]:
    deps = {}
    for line in content.strip().split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"([a-zA-Z0-9_.-]+)\s*([>=<~!]+.+)?", line)
        if match:
            name = match.group(1)
            version = (match.group(2) or "any").strip()
            deps[name] = {"version": version, "scope": "compile"}
    return deps


PARSERS = {
    "pom.xml": parse_pom_dependencies,
    "package.json": parse_package_json_dependencies,
    "requirements.txt": parse_requirements_txt,
}


def detect_dependency_file(filepath: str) -> Optional[str]:
    basename = filepath.rsplit("/", 1)[-1] if "/" in filepath else filepath
    if basename in PARSERS:
        return basename
    return None


def get_file_at_ref(filepath: str, ref: str) -> Optional[str]:
    result = subprocess.run(
        ["git", "show", f"{ref}:{filepath}"],
        capture_output=True, text=True, check=False,
    )
    if result.returncode == 0:
        return result.stdout
    return None


def analyze_dependency_changes(
    changed_files: list[str], base_ref: Optional[str] = None
) -> list[dict]:
    results = []
    for filepath in changed_files:
        dep_type = detect_dependency_file(filepath)
        if not dep_type:
            continue

        parser = PARSERS[dep_type]
        old_content = ""
        if base_ref:
            old_content = get_file_at_ref(filepath, base_ref) or ""

        try:
            with open(filepath, "r", encoding="utf-8") as f:
                new_content = f.read()
        except FileNotFoundError:
            new_content = ""

        old_deps = parser(old_content) if old_content else {}
        new_deps = parser(new_content) if new_content else {}

        added = {k: v for k, v in new_deps.items() if k not in old_deps}
        removed = {k: v for k, v in old_deps.items() if k not in new_deps}
        changed = {}
        for k in set(old_deps) & set(new_deps):
            if old_deps[k]["version"] != new_deps[k]["version"]:
                changed[k] = {
                    "old_version": old_deps[k]["version"],
                    "new_version": new_deps[k]["version"],
                }

        if added or removed or changed:
            results.append({
                "file": filepath,
                "type": dep_type,
                "added": added,
                "removed": removed,
                "changed": changed,
            })

    return results
