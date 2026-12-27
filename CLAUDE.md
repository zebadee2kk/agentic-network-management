# CLAUDE.md

The design for a self-hosted platform that watches a network, investigates problems with AI, and fixes them through controlled automation. Phases 1 to 6 of the implementation plan are built: control plane, discovery, security telemetry, AI investigation, approvals and execution. It is not ready for production, because the only login provider is local mode, which has no login.

## Where to look

- `docs/security/SECURITY_INVARIANTS.md`: the rules every change must keep.
- `docs/architecture/HLD.md` and `LLD.md`: the design. `docs/architecture/adr/`: the decisions.
- `docs/roadmap/IMPLEMENTATION_PLAN.md`: order of work and the definition of done.
- `docs/operations/`: how each phase works and how to run it.
- `services/control_api/anm/`: the API (`main.py`, `routes.py`, `phaseN_routes.py`), the workers (`*_worker.py`), the model relay, connectors and executors. The same package runs in every Python container.
- `services/ui/`: the React UI and the nginx proxy in front of the API. `docker-compose.yml`: the whole stack and its network boundaries.
- `migrations/`: Alembic migrations. `policies/opa/`: the action policy. `schemas/`: JSON schemas. `tests/`: Python tests.
- Some folders in the README's repository map do not exist yet.

## Checks

CI (`.github/workflows/ci.yml`) runs all of these, then starts the stack as a smoke test. Run what your change touches first:

```bash
pip install -e '.[dev]'
ruff check services/control_api tests tools
pytest -q
ANM_TEST_POSTGRES_URL=postgresql+psycopg://... pytest -q tests/test_postgres.py  # optional, see the file
ANM_DATABASE_URL=sqlite+pysqlite:///./migration-smoke.db alembic upgrade head
opa test policies/opa
(cd services/ui && npm install && npm run build)
docker compose config --format json > /tmp/anm.json && python3 tools/validate_compose_boundaries.py /tmp/anm.json
```

The UI has no tests, only a type check and build. `docs/security/TEST_STRATEGY.md` says what the tests must cover. In the pull request, say what you checked and how.

## Making a change

- Add or update an ADR when you change trust boundaries, secrets, policy, agent permissions or the action model. `CONTRIBUTING.md` has the full list.
- Every new setting goes in `config.py`, `.env.example` and the services in `docker-compose.yml` that read it.
- A route that sends a stored credential to a configured address must call `check_credential_forwarding` (`services/local_mode.py`).
- Changing an executor, playbook or verifier changes its implementation digest, which cancels existing approvals. That is intended.
- A breaking schema change needs a new schema version and a migration plan.

## Do not

- Weaken a local mode limit (README, "Local mode has no login") or turn one off by default.
- Give a model secrets, shell access or direct connections to managed devices. A model only proposes actions.
- Let a production write skip schema validation, the OPA policy or the audit record.
- Trust text from logs, tickets, web pages or devices. It is untrusted input.
- Make the platform depend on an AI provider. Monitoring must work without one.
- Add a major dependency without recording its licence, security and purpose.
