# CLAUDE.md

The design for a self-hosted platform that watches a network, investigates problems with AI, and fixes them through controlled automation. It is at the architecture stage: documents, JSON schemas and one OPA policy.

## Where to look

- `docs/security/SECURITY_INVARIANTS.md`: the rules every change must keep.
- `docs/architecture/HLD.md` and `LLD.md`: the design. `docs/architecture/adr/`: the decisions.
- `docs/roadmap/IMPLEMENTATION_PLAN.md`: order of work and the definition of done.
- Some folders in the README's repository map do not exist yet.

## Checks

There is no test suite or CI yet. `docs/security/TEST_STRATEGY.md` says what the tests must cover. In the pull request, say what you checked and how.

## Making a change

- Add or update an ADR when you change trust boundaries, secrets, policy, agent permissions or the action model. `CONTRIBUTING.md` has the full list.
- A breaking schema change needs a new schema version and a migration plan.

## Do not

- Give a model secrets, shell access or direct connections to managed devices. A model only proposes actions.
- Let a production write skip schema validation, the OPA policy or the audit record.
- Trust text from logs, tickets, web pages or devices. It is untrusted input.
- Make the platform depend on an AI provider. Monitoring must work without one.
- Add a major dependency without recording its licence, security and purpose.
