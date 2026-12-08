#!/usr/bin/env python3
"""Write a local, Xray-compatible JUnit report without exporting raw diagnostics."""

import argparse
import datetime
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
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


# Use the same test identity as the existing @XrayTest in SampleComposeFlowTest.
CLASS_NAME = "ch.admin.bj.swiyu.swiyu_test_wallet.flows.SampleComposeFlowTest"
TEST_NAME = "sampleCredential_whenCollectedAndPresented_thenIssuedAndVerified"
TEST_KEY = "EIDOMNI-1639"
TEST_SUMMARY = "The Wallet collects and presents a Credential using the Compose samples"


def write_report(console, output, started_at, duration, exit_code, issuer_tag, verifier_tag, live, trusted):
    """Represent the entire Compose journey as one test, including setup and teardown."""
    if any(tag and not TAG.fullmatch(tag) for tag in (issuer_tag, verifier_tag)):
        raise ValueError("Invalid image tag")
    datetime.datetime.strptime(started_at, "%Y-%m-%dT%H:%M:%SZ")
    if duration < 0 or not 0 <= exit_code <= 255:
        raise ValueError("Invalid run result")

    mode = "sandbox_tp2" if trusted else "sandbox" if live else "fixtures"
    markers = {**STEPS, **TP2_STEPS} if trusted else STEPS
    labels = {**LABELS, **TP2_LABELS} if trusted else LABELS
    lines = set(console.splitlines())
    steps = {key: None if not live and key in SANDBOX_ONLY else marker in lines
             for key, marker in markers.items()}

    # Retain the first causal phase, not a subsequent cleanup error.
    phase = "unknown"
    for match in re.finditer(r"^(?:Failed phase: pair/([^ ]+) \(exit \d+\)|FAIL \[pair/([^\]]+)\])", console, re.MULTILINE):
        candidate = match.group(1) or match.group(2)
        if candidate in PHASES:
            phase = candidate
            break

    missing = any(result is False for result in steps.values())
    failure = exit_code != 0 and phase == "wallet-flow"
    error = not failure and (exit_code != 0 or missing or (trusted and not live))
    suite = ET.Element("testsuite", name="JUnit Jupiter", tests="1", skipped="0",
                       failures=str(int(failure)), errors=str(int(error)),
                       time=str(duration), timestamp=started_at)
    properties = ET.SubElement(suite, "properties")
    ET.SubElement(properties, "property", name="sample.registry_mode", value=mode)
    ET.SubElement(properties, "property", name="sample.exit_code", value=str(exit_code))
    for role, tag, service in (("issuer", issuer_tag, "swiyu-issuer-service"),
                               ("verifier", verifier_tag, "verifier-service")):
        image = re.search(rf"^Image reference: ghcr\.io/swiyu-admin-ch/swiyu-{role}:({TAG.pattern})$", console, re.MULTILINE)
        commit = re.search(rf"^Sample commit: {role} ([0-9a-f]{{40}}) \(blob ([0-9a-f]{{40}})\)$", console, re.MULTILINE)
        digest = re.search(rf"^Image executed: {service} ghcr\.io/swiyu-admin-ch/swiyu-{role}@(sha256:[0-9a-f]{{64}})(?:, |$)", console, re.MULTILINE)
        for name, value in (("image_tag", image.group(1) if image else tag or "Unknown"),
                            ("image_digest", digest.group(1) if digest else "Unknown"),
                            ("sample_commit", commit.group(1) if commit else "Unknown"),
                            ("sample_blob", commit.group(2) if commit else "Unknown")):
            ET.SubElement(properties, "property", name=f"sample.{role}.{name}", value=value)

    case = ET.SubElement(suite, "testcase", classname=CLASS_NAME, name=TEST_NAME, time=str(duration))
    if failure or error:
        message = (f"Sample journey failed during {phase} (exit {exit_code})." if exit_code
                   else "Sample journey did not complete all required milestones.")
        result = ET.SubElement(case, "failure" if failure else "error", message=message,
                               type="SampleFlowFailure" if failure else "SampleExecutionError")
        result.text = message + " Inspect the private local diagnostics."
    # Never include Maven/JVM system properties, HTTP payloads, or exception messages from the run.
    ET.SubElement(case, "system-out").text = "\n".join(
        f"{labels[key]}: {'N/A' if value is None else 'PASS' if value else 'Not completed'}"
        for key, value in steps.items())
    test_properties = ET.SubElement(case, "properties")
    ET.SubElement(test_properties, "property", name="test_key", value=TEST_KEY)
    ET.SubElement(test_properties, "property", name="test_description").text = (
        "Given the published Issuer and Verifier samples are running.\n"
        "When the Wallet collects a Credential Offer and presents that Credential to the Verifier.\n"
        "Then the Business Issuer reads ISSUED and the Business Verifier reads SUCCESS.\n"
        "Spec: OID4VCI 1.0 §3.5, §§6–8. OID4VP 1.0 §6.1, §§8.3.1 and 8.6.\n")
    ET.SubElement(test_properties, "property", name="test_summary", value=TEST_SUMMARY)
    tree = ET.ElementTree(suite)
    ET.indent(tree, space="  ")
    tree.write(output, encoding="utf-8", xml_declaration=True)
    return int(failure or error)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("console", "output", "started-at", "issuer-tag", "verifier-tag"):
        parser.add_argument("--" + argument, required=True)
    parser.add_argument("--duration", type=int, required=True)
    parser.add_argument("--exit-code", type=int, required=True)
    parser.add_argument("--mode", choices=("true", "false"), required=True)
    parser.add_argument("--trusted", choices=("true", "false"), default="false")
    args = parser.parse_args()
    try:
        return write_report(Path(args.console).read_text(encoding="utf-8", errors="replace"), args.output,
                            args.started_at, args.duration, args.exit_code, args.issuer_tag, args.verifier_tag,
                            args.mode == "true", args.trusted == "true")
    except (ValueError, OSError):
        print("Sample JUnit report could not be generated.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
