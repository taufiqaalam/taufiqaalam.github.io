# Cloud and cybersecurity architecture — reference designs

A collection of illustrative architecture designs for technical discussion. These are AI-assisted portfolio examples, not records of client deployments, certifications, or independently validated production systems. All scenarios are synthetic.

## 1. Cloud security posture and remediation

**Scenario:** An organisation receives duplicate and noisy security findings across cloud accounts.

**Design:** Aggregate findings into a central security account; normalise findings to a common schema; deduplicate by provider, account, resource and control; enrich with ownership and business criticality; route to a service owner. Separate automated, reversible remediation from changes requiring approval.

**Control decisions:** Least-privilege cross-account access; evidence before and after a change; change approval for network and identity changes; expiring exceptions with owners; immutable audit logs.

**Validation:** Replay synthetic findings, test duplicate handling, verify rejected changes, test rollback and verify finding closure independently. Measure time to triage, overdue exceptions and recurrence.

## 2. Multi-account cloud landing zone

**Scenario:** Separate development and production workloads without creating inconsistent governance.

**Design:** Management, security, log archive, network and workload accounts; federated identity; centrally managed guardrails; private workloads with controlled egress; infrastructure as code and account vending.

**Trade-offs:** Centralised network inspection simplifies oversight but introduces shared dependencies and cost. Use regional resilience and documented failure modes.

**Validation:** Test account bootstrap, logging, break-glass access, guardrail enforcement, backup restores and network isolation.

## 3. CNAPP governance and exception management

**Scenario:** Cloud controls identify intentional architecture patterns alongside actual weaknesses.

**Design:** Map each finding to control objective, owner, evidence and exposure. Separate false positives from accepted risk. Suppress only tightly scoped, time-limited findings where the rationale is independently reviewed; keep detection of materially changed resources.

**Validation:** Exercise exception expiry, ownership changes, detection coverage, and escalation of overdue risk acceptance. Track unresolved high-risk findings and exception age.

## 4. Secure enterprise AI and tool integration

**Scenario:** An AI assistant needs to retrieve enterprise data and perform selected actions.

**Design:** Authenticate users; authorise retrieval per source; isolate untrusted content from instructions; expose narrowly scoped tools; require approval for destructive or externally visible actions; redact telemetry; apply budgets and rate limits.

**Threat model:** Prompt injection, cross-tenant leakage, overprivileged tools, credential exposure and unexpected spend.

**Validation:** Test adversarial documents, unauthorised retrieval, tool denial, logging redaction and approval boundaries. Review data retention and model-provider contracts.

## 5. Cloud threat detection and incident response

**Scenario:** A cloud security service reports suspicious identity or network activity.

**Design:** Centralise telemetry and correlate with resource inventory and identity context. Prioritise evidence preservation, severity assessment and service-owner coordination. Use reversible containment where possible; require appropriate authorisation for disruptive actions.

**Validation:** Tabletop exercises, alert replay, incident evidence integrity, role-assumption tests and recovery exercises. Measure time to detection, containment and recovery.

## 6. DevSecOps reference architecture

**Scenario:** Teams need to ship infrastructure and applications without bypassing security controls.

**Design:** Protected branches; mandatory reviews; short-lived CI identities; dependency and secret scanning; static analysis; infrastructure policy checks; signed artifacts and environment approvals.

**Trade-offs:** Block high-confidence critical findings, manage lower-confidence issues through risk-based triage, and keep emergency changes auditable.

**Validation:** Test a deliberately noncompliant change, blocked deployment, rollback, artifact verification and credential expiry.

## Executable example

[Offline security finding triage](security_triage.py) demonstrates a small deterministic, fail-closed input validation and deduplication workflow using synthetic data. No cloud credentials or network access are needed. Run `python3 security_triage.py --self-test` to execute the included checks.

## Scope

These are reference designs, not full implementations. Production decisions require threat modelling, environment-specific controls, stakeholder review and testing. No employer or customer information is included.
