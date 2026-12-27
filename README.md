# Agentic Network Management

A self-hosted, open-source autonomous infrastructure and security operations platform.

The platform discovers an environment, builds a living asset and topology model, ingests network and endpoint telemetry, detects operational and cybersecurity problems, uses AI to investigate and correlate evidence, proposes deterministic remediation, applies policy and human approval, executes through controlled automation, verifies the outcome, and records a complete audit trail.

## Core operating loop

```text
DISCOVER -> MODEL -> OBSERVE -> DETECT -> CORRELATE -> INVESTIGATE
         -> PROPOSE -> POLICY -> APPROVE -> EXECUTE -> VERIFY -> LEARN
```

## Non-negotiable architecture

The LLM is a reasoning component, never an authority or privileged executor.

```text
AI reasoning
    |
    v
structured action proposal
    |
    v
schema validation
    |
    v
OPA policy decision
    |
    +---- DENY
    |
    +---- REQUIRE HUMAN APPROVAL
    |
    +---- ALLOW
             |
             v
      deterministic executor
             |
             v
          target
             |
             v
     independent verification
```

The system MUST remain useful when no AI provider is configured.

## Reference stack

### Platform-owned core

- Control-plane API and UI
- Canonical asset registry and identity reconciliation
- Topology correlation
- Event normalization and correlation
- Behaviour/anomaly feature service
- Incident state machine
- AI supervisor and specialist agents
- Action capability catalogue
- Approval workflow
- Policy integration
- Verification and rollback framework
- Connector SDK
- Audit model

### Upstream capabilities

- PostgreSQL — platform state
- NATS JetStream — event backbone
- Open Policy Agent — action policy authority
- OpenBao — secrets, PKI, transient credentials
- NetBox — network source of truth
- LibreNMS — network discovery and health monitoring
- Wazuh — endpoint telemetry, XDR/SIEM
- Suricata — passive network IDS
- Ansible — deterministic remediation

Optional profiles add Zeek, MeshCentral, Velociraptor, vulnerability scanners, local models, and production observability.

## Security invariants

1. Models never receive infrastructure secrets.
2. Models cannot open arbitrary connections to managed assets.
3. Models cannot execute arbitrary shell commands against managed assets.
4. Every production write is schema validated and evaluated by OPA.
5. High-risk actions require human approval by default.
6. Every action and decision is auditable.
7. Every change has independent post-action verification.
8. Credentials are retrieved just-in-time by executors.
9. Logs, tickets, web content and device data are untrusted input.
10. Monitoring and deterministic automation continue if AI is unavailable.

See [`docs/security/SECURITY_INVARIANTS.md`](docs/security/SECURITY_INVARIANTS.md) for the normative version.

## Repository map

```text
.
├── docs/
│   ├── architecture/
│   ├── product/
│   ├── roadmap/
│   └── security/
├── schemas/                 # canonical machine-readable contracts
├── policies/opa/            # policy-as-code
├── connectors/              # integration adapters / SDK
├── capabilities/            # deterministic action definitions
├── services/                # platform-owned services
├── agents/                  # read/reason/propose agents
├── deploy/                  # Compose/VM/Kubernetes packaging
└── tests/                   # unit, integration, security and adversarial tests
```

## Initial v1 boundary

The first usable release is intentionally smaller than the long-term platform:

- asset registry and reconciliation
- NetBox + LibreNMS discovery/inventory integration
- Wazuh + Suricata security ingestion
- NATS event backbone
- correlation and incident engine
- BYOK/local AI gateway
- SOC and network analyst agents
- remediation planner
- OPA policy and approval gate
- Ansible action executor
- independent verification
- a small, versioned catalogue of reversible actions

Zeek, MeshCentral, Velociraptor, active vulnerability scanning, advanced configuration drift remediation, MSP federation and high-autonomy modes are post-v1 profiles.

## Local mode has no login

`ANM_AUTH_MODE=local` is the default and **has no login**. Anyone who can reach the API is treated as an administrator and an approver. Use it only on one computer that you trust, with nobody else signed in to it. Do not publish its ports to a network, put it behind a reverse proxy or a tunnel, or run it on a shared server.

The platform reduces the risk but does not remove it:

- The UI port listens on `127.0.0.1` only.
- The API refuses any request whose `Host` header is not listed in `ANM_ALLOWED_HOSTS`. The default is `localhost,127.0.0.1,[::1],control-api`. List exact names without ports, separated by commas. This stops a web page from reaching the API by pointing its own domain name at your computer. It is not a login.
- The API refuses a request that changes something when the browser says another site's page sent it (the `Origin` and `Sec-Fetch-Site` headers). Another port on `localhost` counts as another site. Set `ANM_UI_ORIGIN` if the UI is served from a different address than the API. Tools such as `curl` send neither header and are not affected, so this does not stop other programs on the computer.
- The API refuses to set up or run anything that would send a stored credential to an address the caller chose, unless `ANM_LOCAL_CREDENTIAL_FORWARDING_ALLOWED=true` is set in the deployment environment. It is off by default. With it on, any local caller can send any credential the platform can read to an address they pick, so use it only in a lab with test credentials.
- Someone who requested or revised an action cannot also approve it, under any login provider. Local mode has only one identity, whatever `ANM_LOCAL_PRINCIPAL` is set to, so an action that policy says needs human approval cannot be approved in local mode at all. It can still be rejected.
- Execution cannot be turned on unless `ANM_LOCAL_EXECUTION_ALLOWED=true` is set in the deployment environment. It is off by default.
- `ANM_ENV=production` refuses to start in local mode.

## Project status

**Early implementation, not ready for production.** Phases 1 to 6 of the implementation plan are on `main`: control plane, discovery, security telemetry, AI investigation, approvals and the executor. The only login provider is local mode, which production refuses. Some folders in the repository map above are planned and do not exist yet.

## Documentation

- [Product requirements](docs/product/PRODUCT_REQUIREMENTS.md)
- [High-level design](docs/architecture/HLD.md)
- [Low-level design](docs/architecture/LLD.md)
- [Security invariants](docs/security/SECURITY_INVARIANTS.md)
- [Threat model](docs/security/THREAT_MODEL.md)
- [Component decision matrix](docs/architecture/COMPONENT_MATRIX.md)
- [Implementation roadmap](docs/roadmap/IMPLEMENTATION_PLAN.md)

## Licence

See [`LICENSE`](LICENSE). Third-party components retain their own licences; redistribution and image composition must pass the project's dependency/licence governance checks before release.
