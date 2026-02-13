import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


def load_allowlist(allowlist_path: Optional[str] = None) -> dict:
    if allowlist_path is None:
        allowlist_path = str(Path(__file__).parent / "allowlist.json")
    with open(allowlist_path, "r", encoding="utf-8") as f:
        return json.load(f)


def validate_entry(entry: dict) -> list[str]:
    errors = []
    required_fields = ["cve_id", "justification", "reviewer", "approval_date", "expiration_date", "status"]
    for field in required_fields:
        if field not in entry or not entry[field]:
            errors.append(f"Missing required field: {field}")

    if "cve_id" in entry:
        cve_id = entry["cve_id"]
        if not cve_id.startswith("CVE-"):
            errors.append(f"Invalid CVE ID format: {cve_id}")

    for date_field in ("approval_date", "expiration_date"):
        if date_field in entry:
            try:
                datetime.strptime(entry[date_field], "%Y-%m-%d")
            except ValueError:
                errors.append(f"Invalid date format for {date_field}: {entry[date_field]} (expected YYYY-MM-DD)")

    if "status" in entry and entry["status"] not in ("APPROVED", "REJECTED", "EXPIRED", "PENDING_REVIEW"):
        errors.append(f"Invalid status: {entry['status']} (expected APPROVED, REJECTED, EXPIRED, or PENDING_REVIEW)")

    return errors


def check_expiration(entry: dict, reference_date: Optional[datetime] = None) -> dict:
    if reference_date is None:
        reference_date = datetime.now(timezone.utc)

    result = {
        "cve_id": entry.get("cve_id", "UNKNOWN"),
        "expired": False,
        "days_until_expiry": None,
        "needs_re_review": False,
    }

    try:
        exp_date = datetime.strptime(entry["expiration_date"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        delta = exp_date - reference_date
        result["days_until_expiry"] = delta.days

        if delta.days < 0:
            result["expired"] = True
            result["needs_re_review"] = True
        elif delta.days <= 30:
            result["needs_re_review"] = True
    except (KeyError, ValueError):
        result["expired"] = True
        result["needs_re_review"] = True

    return result


def validate_allowlist(allowlist_path: Optional[str] = None) -> dict:
    data = load_allowlist(allowlist_path)
    entries = data.get("entries", [])
    results = {
        "valid": True,
        "total_entries": len(entries),
        "expired": [],
        "expiring_soon": [],
        "active": [],
        "validation_errors": [],
        "entries": [],
    }

    for entry in entries:
        errors = validate_entry(entry)
        if errors:
            results["valid"] = False
            results["validation_errors"].extend(
                {"cve_id": entry.get("cve_id", "UNKNOWN"), "errors": errors}
                for _ in [None]
            )

        expiry = check_expiration(entry)
        entry_result = {
            **entry,
            "expired": expiry["expired"],
            "days_until_expiry": expiry["days_until_expiry"],
            "needs_re_review": expiry["needs_re_review"],
        }

        if expiry["expired"]:
            entry_result["status"] = "EXPIRED"
            results["expired"].append(entry.get("cve_id", "UNKNOWN"))
        elif expiry["needs_re_review"]:
            results["expiring_soon"].append(entry.get("cve_id", "UNKNOWN"))
        else:
            results["active"].append(entry.get("cve_id", "UNKNOWN"))

        results["entries"].append(entry_result)

    summary_parts = [f"{results['total_entries']} total entries"]
    if results["expired"]:
        summary_parts.append(f"{len(results['expired'])} expired")
        results["valid"] = False
    if results["expiring_soon"]:
        summary_parts.append(f"{len(results['expiring_soon'])} expiring within 30 days")
    if results["active"]:
        summary_parts.append(f"{len(results['active'])} active")
    results["summary"] = ", ".join(summary_parts)

    return results


def main():
    allowlist_path = sys.argv[1] if len(sys.argv) > 1 else None
    results = validate_allowlist(allowlist_path)

    print(json.dumps(results, indent=2))

    if not results["valid"]:
        print("\nWARNING: Allowlist validation failed!", file=sys.stderr)
        if results["expired"]:
            print(f"  Expired entries: {', '.join(results['expired'])}", file=sys.stderr)
        if results["validation_errors"]:
            for err in results["validation_errors"]:
                print(f"  {err['cve_id']}: {err['errors']}", file=sys.stderr)
        sys.exit(1)

    print(f"\nAllowlist valid: {results['summary']}")


if __name__ == "__main__":
    main()
