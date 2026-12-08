# Local Docker Compose sample result

**Result reported by a local execution; GitHub did not execute the sample tests.**

- Result: **PASS** (exit code 0)
- Started (UTC): 2026-12-08T13:22:27Z
- Duration: 50 s
- Registries: sandbox_tp2_sandbox_hosts
- Diagnostic override: Issuer explicitly permits Sandbox registry hosts; not an unmodified sample result.
- TP2.0: validated

| Component | Image tag | Image digest | Sample commit | Sample blob |
|---|---|---|---|---|
| Issuer | `5.2.0` | `sha256:35ba801867e03d5ec560a6b808731a025e638a61f4fc768a052efa1b8d3bb6b1` | `135316c21ab6329019fafec1c603f1e23e4f7412` | `6b7f44de64d87e62673ab382514a2e6d80c25810` |
| Verifier | `5.2.0` | `sha256:f38ee83ade78adf1d8fb67b9cd29fc54964aa584dbe349902b6da5362d771ac4` | `9af601c6bd1c65183ce273222a3768efa12329f7` | `31bbd0968346a74b2b21431abdced6cd3c3f713a` |

| Step | Result |
|---|---|
| Issuer readiness | PASS |
| Verifier readiness | PASS |
| Sandbox Status List | PASS |
| Credential issuance (ISSUED) | PASS |
| Credential verification (SUCCESS) | PASS |
| Credential status (VALID) | PASS |
| Issuer Identity Trust Statement (signature, subject, status) | PASS |
| Verifier Identity Trust Statement (signature, subject, status) | PASS |
| Verification Query Public Statement (signature, scope, publication) | PASS |
| Issuer trust evaluation (TRUST_PROTOCOL_2_0, no allowlist) | PASS |
