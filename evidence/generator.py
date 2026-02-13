import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from evidence.diff_analyzer import (
    generate_executive_summary,
    get_changed_file_contents,
    get_diff,
    parse_diff_stats,
)
from evidence.dependency_analyzer import analyze_dependency_changes
from evidence.security_detector import detect_security_changes
from evidence.stig_checker import check_stig_compliance
from evidence.risk_scorer import calculate_risk_score
from evidence.cve_allowlist.validator import validate_allowlist
from evidence.formatters import format_html, format_json, format_markdown


class BodyOfEvidenceGenerator:
    def __init__(
        self,
        base_ref: Optional[str] = None,
        repo_name: Optional[str] = None,
        allowlist_path: Optional[str] = None,
    ):
        self.base_ref = base_ref
        self.repo_name = repo_name or self._detect_repo_name()
        self.allowlist_path = allowlist_path or str(
            Path(__file__).parent / "cve_allowlist" / "allowlist.json"
        )

    @staticmethod
    def _detect_repo_name() -> str:
        result = subprocess.run(
            ["git", "remote", "get-url", "origin"],
            capture_output=True, text=True, check=False,
        )
        if result.returncode == 0:
            url = result.stdout.strip()
            if url.endswith(".git"):
                url = url[:-4]
            return url.rsplit("/", 1)[-1] if "/" in url else url
        return "unknown"

    @staticmethod
    def _get_current_branch() -> str:
        result = subprocess.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False,
        )
        return result.stdout.strip() if result.returncode == 0 else "unknown"

    @staticmethod
    def _get_commit_sha() -> str:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False,
        )
        return result.stdout.strip() if result.returncode == 0 else "unknown"

    def generate(self) -> dict:
        diff_text = get_diff(self.base_ref)
        file_stats = parse_diff_stats(diff_text)
        file_contents = get_changed_file_contents(self.base_ref)
        changed_file_paths = [f["path"] for f in file_stats]

        executive_summary = generate_executive_summary(file_stats)
        dependency_changes = analyze_dependency_changes(changed_file_paths, self.base_ref)
        security_findings = detect_security_changes(diff_text)
        stig_results = check_stig_compliance(diff_text, file_contents)
        risk_assessment = calculate_risk_score(
            file_stats, security_findings, stig_results, dependency_changes
        )

        cve_allowlist = None
        if Path(self.allowlist_path).exists():
            cve_allowlist = validate_allowlist(self.allowlist_path)

        return {
            "metadata": {
                "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "repository": self.repo_name,
                "branch": self._get_current_branch(),
                "commit": self._get_commit_sha(),
                "base_ref": self.base_ref or "HEAD",
                "generator_version": "1.0.0",
            },
            "executive_summary": executive_summary,
            "files_changed": file_stats,
            "dependency_changes": dependency_changes,
            "security_findings": security_findings,
            "stig_compliance": stig_results,
            "risk_assessment": risk_assessment,
            "cve_allowlist": cve_allowlist,
        }

    def generate_markdown(self) -> str:
        return format_markdown(self.generate())

    def generate_json(self) -> str:
        return format_json(self.generate())

    def generate_html(self) -> str:
        return format_html(self.generate())

    def generate_all(self, output_dir: str = ".") -> dict[str, str]:
        evidence = self.generate()
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)

        paths = {}
        md_path = output_path / "body-of-evidence.md"
        md_path.write_text(format_markdown(evidence), encoding="utf-8")
        paths["markdown"] = str(md_path)

        json_path = output_path / "body-of-evidence.json"
        json_path.write_text(format_json(evidence), encoding="utf-8")
        paths["json"] = str(json_path)

        html_path = output_path / "body-of-evidence.html"
        html_path.write_text(format_html(evidence), encoding="utf-8")
        paths["html"] = str(html_path)

        return paths

    def passes_automated_checks(self) -> bool:
        evidence = self.generate()
        stig_ok = all(
            s["status"] in ("NOT_APPLICABLE", "PASS")
            for s in evidence["stig_compliance"]
        )
        risk_ok = evidence["risk_assessment"]["risk_level"] in ("LOW", "MODERATE")
        cve_ok = True
        if evidence.get("cve_allowlist"):
            cve_ok = evidence["cve_allowlist"]["valid"]
        return stig_ok and risk_ok and cve_ok


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Generate Body of Evidence for a change request")
    parser.add_argument("--base-ref", default=None, help="Base git ref to diff against (e.g. origin/master)")
    parser.add_argument("--repo-name", default=None, help="Repository name override")
    parser.add_argument("--output-dir", default="./evidence-output", help="Output directory for reports")
    parser.add_argument("--format", choices=["markdown", "json", "html", "all"], default="all", help="Output format")
    parser.add_argument("--allowlist", default=None, help="Path to CVE allowlist JSON")
    parser.add_argument("--check-only", action="store_true", help="Only check if automated checks pass (exit code 0/1)")

    args = parser.parse_args()

    generator = BodyOfEvidenceGenerator(
        base_ref=args.base_ref,
        repo_name=args.repo_name,
        allowlist_path=args.allowlist,
    )

    if args.check_only:
        passes = generator.passes_automated_checks()
        print("PASS" if passes else "REVIEW_REQUIRED")
        sys.exit(0 if passes else 1)

    if args.format == "all":
        paths = generator.generate_all(args.output_dir)
        for fmt, path in paths.items():
            print(f"{fmt}: {path}")
    elif args.format == "markdown":
        print(generator.generate_markdown())
    elif args.format == "json":
        print(generator.generate_json())
    elif args.format == "html":
        print(generator.generate_html())


if __name__ == "__main__":
    main()
