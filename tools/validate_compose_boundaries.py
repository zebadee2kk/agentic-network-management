import json
import sys
from pathlib import Path


def fail(message: str) -> None:
    raise SystemExit(f"compose boundary validation failed: {message}")


def network_names(service: dict) -> set[str]:
    networks = service.get("networks", {})
    if isinstance(networks, list):
        return set(networks)
    return set(networks.keys())


def main() -> None:
    if len(sys.argv) != 2:
        fail("usage: validate_compose_boundaries.py <compose-json>")

    model = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    services = model["services"]
    networks = model["networks"]

    # Local auth has no login, so the UI must not be reachable from other hosts.
    for port in services["ui"].get("ports", []):
        if port.get("host_ip") != "127.0.0.1":
            fail(f"ui port {port.get('published')} must bind to 127.0.0.1")

    published = {name for name, service in services.items() if service.get("ports")}
    if published != {"ui"}:
        fail(f"only ui may publish host ports, got {sorted(published)}")

    expected_ui_networks = {"edge", "api"}
    if network_names(services["ui"]) != expected_ui_networks:
        fail("ui must attach only to edge and api networks")

    control_networks = network_names(services["control-api"])
    required_control_networks = {"api", "control", "data", "secrets"}
    if not required_control_networks.issubset(control_networks):
        fail("control-api is missing a required internal network")
    if "discovery" in control_networks:
        fail("control-api must not have discovery egress")

    worker_networks = network_names(services["discovery-worker"])
    required_worker_networks = {"control", "data", "secrets", "discovery"}
    if worker_networks != required_worker_networks:
        fail("discovery-worker must attach only to control, data, secrets and discovery")
    if "api" in worker_networks or "edge" in worker_networks:
        fail("discovery-worker must not share browser-facing networks")

    discovery_members = {
        name for name, service in services.items() if "discovery" in network_names(service)
    }
    if discovery_members != {"discovery-worker"}:
        fail(f"only discovery-worker may use discovery egress, got {sorted(discovery_members)}")

    for protected_service in ("nats", "opa", "postgres", "openbao", "discovery-worker"):
        if network_names(services["ui"]) & network_names(services[protected_service]):
            fail(f"ui must not share a network with {protected_service}")

    for internal_network in ("api", "control", "data", "secrets"):
        if not networks[internal_network].get("internal", False):
            fail(f"{internal_network} must be internal")
    if networks["discovery"].get("internal", False):
        fail("discovery network must provide egress for scoped connector reads")

    print("compose trust boundaries validated")


if __name__ == "__main__":
    main()
