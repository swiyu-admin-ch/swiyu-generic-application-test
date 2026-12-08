#!/usr/bin/env python3
"""Build and publish a result from a local sample run, never its raw logs or configuration."""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path


REPOSITORY = "swiyu-admin-ch/swiyu-generic-application-test"
WORKFLOW = "publish-sample-results.yml"
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
COMMIT = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
PHASES = {
    "preflight", "compose-config", "image-pull", "mockserver", "startup",
    "readiness/swiyu-issuer-service", "readiness/verifier-service", "wallet-flow", "cleanup", "unknown",
}
STEPS = {
    "issuer_ready": "[Compose] swiyu-issuer-service and its PostgreSQL database are ready",
    "verifier_ready": "[Compose] verifier-service and its PostgreSQL database are ready",
    "status_list_available": "[OID4VCI] Sandbox Status List is available",
    "credential_issued": "[OID4VCI] Wallet received one credential with the expected disclosures. Business Issuer reads ISSUED",
    "verification_success": "[OID4VP] Business Verifier reads SUCCESS with the expected family_name disclosure",
    "credential_valid": "[OID4VP] Business Verifier confirms VALID using the Sandbox Status Registry",
}
LABELS = {
    "issuer_ready": "Issuer readiness",
    "verifier_ready": "Verifier readiness",
    "status_list_available": "Sandbox Status List",
    "credential_issued": "Credential issuance (ISSUED)",
    "verification_success": "Credential verification (SUCCESS)",
    "credential_valid": "Credential status (VALID)",
}
SANDBOX_ONLY = {"status_list_available", "credential_valid"}
TP2_STEPS = {
    "issuer_identity_trusted": "[OID4VCI] Issuer Identity Trust Statement signature, subject and status are VALID",
    "verifier_identity_trusted": "[OID4VP] Verifier Identity Trust Statement signature, subject and status are VALID",
    "vqps_valid": "[OID4VP] Real vqPS signature, scope and registry publication are VALID",
    "tp2_trust_valid": "[OID4VP] Business Verifier confirms TRUST_PROTOCOL_2_0 and isTrusted=true without allowlist",
}
TP2_LABELS = {
    "issuer_identity_trusted": "Issuer Identity Trust Statement (signature, subject, status)",
    "verifier_identity_trusted": "Verifier Identity Trust Statement (signature, subject, status)",
    "vqps_valid": "Verification Query Public Statement (signature, scope, publication)",
    "tp2_trust_valid": "Issuer trust evaluation (TRUST_PROTOCOL_2_0, no allowlist)",
}


def check(condition):
    if not condition:
        raise ValueError("Invalid sample report")


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def validate(report):
    """Reject all free-form metadata before any data can leave the local machine."""
    check(isinstance(report, dict) and set(report) == {
        "schema_version", "started_at", "duration_seconds", "registry_mode", "result",
        "exit_code", "failure_phase", "issuer", "verifier", "steps",
    })
    check(type(report["schema_version"]) is int and report["schema_version"] in (1, 2))
    trusted = report["schema_version"] == 2
    check(matches(re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"), report["started_at"]))
    datetime.datetime.strptime(report["started_at"], "%Y-%m-%dT%H:%M:%SZ")
    check(type(report["duration_seconds"]) is int and 0 <= report["duration_seconds"] <= 86400)
    check(report["registry_mode"] in ("sandbox_tp2", "sandbox_tp2_sandbox_hosts") if trusted
          else report["registry_mode"] in ("sandbox", "fixtures"))
    check(type(report["exit_code"]) is int and 0 <= report["exit_code"] <= 255)
    check(report["result"] == ("PASS" if report["exit_code"] == 0 else "FAIL"))
    check(report["failure_phase"] is None if report["result"] == "PASS" else report["failure_phase"] in PHASES)
    for role in ("issuer", "verifier"):
        component = report[role]
        check(isinstance(component, dict) and set(component) == {"image_tag", "image_digest", "sample_commit", "sample_blob"})
        check(matches(TAG, component["image_tag"]))
        for key, pattern in (("image_digest", DIGEST), ("sample_commit", COMMIT), ("sample_blob", COMMIT)):
            check(component[key] is None or matches(pattern, component[key]))
    expected_steps = set(STEPS) | (set(TP2_STEPS) if trusted else set())
    check(isinstance(report["steps"], dict) and set(report["steps"]) == expected_steps)
    for step, result in report["steps"].items():
        if report["registry_mode"] == "fixtures" and step in SANDBOX_ONLY:
            check(result is None)
        else:
            check(type(result) is bool)
            if report["result"] == "PASS":
                check(result)
    return report


def create_report(console, started_at, duration, exit_code, issuer_tag, verifier_tag, live, trusted=False, sandbox_hosts=False):
    # Only exact, known test-runner milestones and public image/Git identifiers are retained.
    lines = set(console.splitlines())
    check(not trusted or live)
    check(not sandbox_hosts or trusted)
    markers = {**STEPS, **TP2_STEPS} if trusted else STEPS
    report = {
        "schema_version": 2 if trusted else 1,
        "started_at": started_at,
        "duration_seconds": duration,
        "registry_mode": "sandbox_tp2_sandbox_hosts" if sandbox_hosts else "sandbox_tp2" if trusted else "sandbox" if live else "fixtures",
        "result": "PASS" if exit_code == 0 else "FAIL",
        "exit_code": exit_code,
        "failure_phase": None,
        "steps": {step: None if not live and step in SANDBOX_ONLY else marker in lines for step, marker in markers.items()},
    }
    for role, tag, service in (("issuer", issuer_tag, "swiyu-issuer-service"), ("verifier", verifier_tag, "verifier-service")):
        commit = re.search(rf"^Sample commit: {role} ([0-9a-f]{{40}}) \(blob ([0-9a-f]{{40}})\)$", console, re.MULTILINE)
        digest = re.search(rf"^Image executed: {service} ghcr\.io/swiyu-admin-ch/swiyu-{role}@(sha256:[0-9a-f]{{64}})(?:, |$)", console, re.MULTILINE)
        report[role] = {
            "image_tag": tag,
            "image_digest": digest.group(1) if digest else None,
            "sample_commit": commit.group(1) if commit else None,
            "sample_blob": commit.group(2) if commit else None,
        }
    if exit_code:
        report["failure_phase"] = "unknown"
        for match in re.finditer(r"^(?:Failed phase: pair/([^ ]+) \(exit \d+\)|FAIL \[pair/([^\]]+)\])", console, re.MULTILINE):
            phase = match.group(1) or match.group(2)
            if phase in PHASES:
                report["failure_phase"] = phase
    return validate(report)


def render(report):
    validate(report)
    trusted = report["registry_mode"] in ("sandbox_tp2", "sandbox_tp2_sandbox_hosts")
    tp2_result = "validated" if trusted and all(report["steps"][step] for step in TP2_STEPS) else "not completed" if trusted else "not tested"
    lines = [
        "# Local Docker Compose sample result",
        "", "**Result reported by a local execution; GitHub did not execute the sample tests.**", "",
        f"- Result: **{report['result']}** (exit code {report['exit_code']})",
        f"- Started (UTC): {report['started_at']}",
        f"- Duration: {report['duration_seconds']} s",
        f"- Registries: {report['registry_mode']}",
        f"- TP2.0: {tp2_result}", "",
        "| Component | Image tag | Image digest | Sample commit | Sample blob |",
        "|---|---|---|---|---|",
    ]
    if report["registry_mode"] == "sandbox_tp2_sandbox_hosts":
        lines[8:8] = ["- Diagnostic override: Issuer explicitly permits Sandbox registry hosts; not an unmodified sample result."]
    for role in ("issuer", "verifier"):
        c = report[role]
        lines.append(f"| {role.title()} | `{c['image_tag']}` | `{c['image_digest'] or 'Unknown'}` | `{c['sample_commit'] or 'Unknown'}` | `{c['sample_blob'] or 'Unknown'}` |")
    lines.extend(["", "| Step | Result |", "|---|---|"])
    labels = {**LABELS, **TP2_LABELS} if trusted else LABELS
    for step, label in labels.items():
        state = report["steps"][step]
        lines.append(f"| {label} | {'N/A' if state is None else 'PASS' if state else 'Not completed'} |")
    if report["failure_phase"]:
        lines.extend(["", f"Failed phase: `{report['failure_phase']}`. Inspect the private local diagnostics."])
    return "\n".join(lines) + "\n"


def load_report(path):
    return validate(json.loads(Path(path).read_text(encoding="utf-8")))


def export_for_git(report_path):
    report = load_report(report_path)
    name = Path(report_path).stem
    check(matches(re.compile(r"[A-Za-z0-9_-]+"), name))
    directory = Path("sample-results")
    check(not directory.is_symlink())
    directory.mkdir(exist_ok=True)
    # Rebuild both published files from the restricted schema, never copy raw log files.
    for suffix, content in ((".json", json.dumps(report, indent=2) + "\n"), (".md", render(report))):
        destination = directory / (name + "-" + report["registry_mode"] + suffix)
        check(not destination.is_symlink())
        if destination.exists():
            check(destination.read_text(encoding="utf-8") == content)
        else:
            with destination.open("x", encoding="utf-8") as output:
                output.write(content)
        print(f"Ready for Git publication: {destination}")


def pushed_reports(event):
    """Select only committed, sanitized report files added or changed by this push."""
    before, after = event.get("before"), event.get("after")
    check(matches(COMMIT, before) and matches(COMMIT, after))
    if before == "0" * 40:
        command = ["git", "ls-tree", "-r", "--name-only", after, "--", "sample-results/"]
    else:
        command = ["git", "diff", "--name-only", "--diff-filter=ACM", before, after, "--", "sample-results/"]
    files = subprocess.run(command, check=True, capture_output=True, text=True).stdout.splitlines()
    pattern = re.compile(r"sample-results/[A-Za-z0-9_-]+\.json")
    return sorted(path for path in files if pattern.fullmatch(path))


def render_pushed_reports(event, summary_path):
    paths = pushed_reports(event)
    check(bool(paths))
    check(all(Path(path).is_file() and not Path(path).is_symlink() for path in paths))
    reports = [(path, load_report(path)) for path in paths]
    with open(summary_path, "a", encoding="utf-8") as summary:
        for path, report in reports:
            summary.write(f"\n---\n\nReport: `{path}`\n\n")
            summary.write(render(report))
    return 0 if all(report["result"] == "PASS" for _, report in reports) else 1


def publish(report, dry_run=False):
    validate(report)
    if dry_run:
        print(render(report))
        return
    token = os.environ.get("GH_TOKEN")
    check(bool(token))
    request = urllib.request.Request(
        f"https://api.github.com/repos/{REPOSITORY}/actions/workflows/{WORKFLOW}/dispatches",
        data=json.dumps({"ref": "main", "inputs": {"report_json": json.dumps(report, separators=(",", ":"))}}).encode(),
        headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "Content-Type": "application/json", "X-GitHub-Api-Version": "2022-11-28"},
        method="POST",
    )
    # Avoid forwarding the local publishing credential to any redirected host.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    with urllib.request.build_opener(NoRedirect).open(request, timeout=30) as response:
        check(response.status in (200, 204))
        print(f"Local result submitted to GitHub Actions: https://github.com/{REPOSITORY}/actions/workflows/{WORKFLOW}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create")
    for argument in ("console", "output", "started-at", "issuer-tag", "verifier-tag"):
        create.add_argument("--" + argument, required=True)
    create.add_argument("--duration", type=int, required=True)
    create.add_argument("--exit-code", type=int, required=True)
    create.add_argument("--mode", choices=("true", "false"), required=True)
    create.add_argument("--trusted", choices=("true", "false"), default="false")
    create.add_argument("--sandbox-hosts", choices=("true", "false"), default="false")
    publication = commands.add_parser("publish")
    publication.add_argument("report")
    publication.add_argument("--dry-run", action="store_true")
    git_export = commands.add_parser("export-git")
    git_export.add_argument("report")
    commands.add_parser("render-workflow")
    commands.add_parser("render-push")
    args = parser.parse_args()
    try:
        if args.command == "create":
            report = create_report(Path(args.console).read_text(encoding="utf-8", errors="replace"), args.started_at,
                                   args.duration, args.exit_code, args.issuer_tag, args.verifier_tag, args.mode == "true",
                                   args.trusted == "true", args.sandbox_hosts == "true")
            output = Path(args.output)
            output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            output.with_suffix(".md").write_text(render(report), encoding="utf-8")
        elif args.command == "publish":
            if not args.dry_run and not os.environ.get("GH_TOKEN"):
                print("Set GH_TOKEN locally (Actions: Read and write).", file=sys.stderr)
                return 2
            publish(load_report(args.report), args.dry_run)
        elif args.command == "export-git":
            export_for_git(args.report)
        elif args.command == "render-workflow":
            report = validate(json.loads(os.environ["SAMPLE_REPORT_JSON"]))
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
                summary.write(render(report))
            return 0 if report["result"] == "PASS" else 1
        else:
            event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
            return render_pushed_reports(event, os.environ["GITHUB_STEP_SUMMARY"])
    except urllib.error.HTTPError as error:
        print(f"GitHub publication failed: HTTP {error.code}. Verify Actions write access and that the workflow exists on main.", file=sys.stderr)
        return 1
    except (ValueError, TypeError, KeyError, OSError, subprocess.CalledProcessError):
        print("Sample report could not be generated, validated or published. No raw diagnostics were sent.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
