"""Manifest-driven P2 Mininet topology.

The topology is deliberately built from the frozen P0 reference manifest.  A
small multi-homed lab router gives the four manifest subnets working L3 paths;
every inter-zone packet still crosses ``sw-core``, the sole enforcement point.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

from contracts.validate import TOPOLOGY_PATH, ContractValidationError, validate_topology


class TopologyError(RuntimeError):
    """The requested profile cannot safely be materialized."""


@dataclass(frozen=True, slots=True)
class HostSpec:
    host_id: str
    zone: str
    role: str
    ipv4: str
    mac: str
    edge_switch_id: str
    edge_ofport: int


@dataclass(frozen=True, slots=True)
class TopologyPlan:
    """A deterministic, dependency-free representation useful in tests/CI."""

    profile_id: str
    hosts: tuple[HostSpec, ...]
    switches: tuple[str, ...]
    core_zone_ports: tuple[tuple[str, int], ...]
    router_core_ports: tuple[tuple[str, int], ...]


class TopologyManifest:
    """Strict reader for the one topology source of truth."""

    def __init__(self, payload: dict[str, Any]) -> None:
        try:
            validate_topology(payload)
        except ContractValidationError as exc:
            raise TopologyError(str(exc)) from exc
        self.payload = payload

    @classmethod
    def load(cls, path: Path = TOPOLOGY_PATH) -> "TopologyManifest":
        with path.open(encoding="utf-8") as source:
            return cls(json.load(source))

    @property
    def lab_cidrs(self) -> tuple[str, ...]:
        return tuple(zone["cidr"] for zone in self.payload["zones"].values())

    def plan(self, profile_id: str = "minimal") -> TopologyPlan:
        profile = self.payload["profiles"].get(profile_id)
        if profile is None:
            raise TopologyError(f"unknown topology profile: {profile_id}")
        requested_ids = tuple(profile["host_ids"])
        by_id = {host["id"]: host for host in self.payload["hosts"]}
        hosts = tuple(
            HostSpec(
                host_id=host_id,
                zone=by_id[host_id]["zone"],
                role=by_id[host_id]["role"],
                ipv4=by_id[host_id]["ipv4"],
                mac=by_id[host_id]["mac"],
                edge_switch_id=by_id[host_id]["edge_switch_id"],
                edge_ofport=by_id[host_id]["edge_ofport"],
            )
            for host_id in requested_ids
        )
        core_zone_ports = tuple((link["b"], link["a_ofport"]) for link in self.payload["links"])
        # Reserved outside the manifest host range: router interfaces are not
        # assets and cannot be selected as scenario sources/targets.
        router_core_ports = tuple((zone, 101 + index) for index, zone in enumerate(self.payload["zones"]))
        return TopologyPlan(
            profile_id=profile_id,
            hosts=hosts,
            switches=tuple(item["id"] for item in self.payload["switches"]),
            core_zone_ports=core_zone_ports,
            router_core_ports=router_core_ports,
        )


class LabTopology:
    """Linux-only Mininet builder with no controller dependency.

    ``build`` imports Mininet lazily so this module remains safe for the P1
    replay path, macOS, and CI.  Start only after :class:`LabPreflight` passed.
    """

    def __init__(self, manifest: TopologyManifest, profile_id: str = "minimal") -> None:
        self.manifest = manifest
        self.plan = manifest.plan(profile_id)

    def build(self) -> Any:
        try:
            from mininet.net import Mininet
            from mininet.node import OVSSwitch
            from mininet.topo import Topo
        except ImportError as exc:  # pragma: no cover - requires Linux VM
            raise TopologyError("Mininet is required on the isolated Linux VM") from exc

        payload = self.manifest.payload

        class _ManifestTopo(Topo):
            def build(inner_self) -> None:  # type: ignore[override]
                switches: dict[str, str] = {}
                for switch in payload["switches"]:
                    switches[switch["id"]] = inner_self.addSwitch(
                        switch["id"],
                        cls=OVSSwitch,
                        dpid=switch["dpid"],
                        protocols="OpenFlow13",
                        failMode="standalone",
                    )
                for link in payload["links"]:
                    inner_self.addLink(
                        switches[link["a"]],
                        switches[link["b"]],
                        port1=link["a_ofport"],
                        port2=link["b_ofport"],
                    )
                for host in self.plan.hosts:
                    host_name = inner_self.addHost(host.host_id, ip=f"{host.ipv4}/24", mac=host.mac)
                    inner_self.addLink(switches[host.edge_switch_id], host_name, port1=host.edge_ofport)

                # The router uses one interface per zone.  It is connected to
                # the core, rather than directly between edge switches, so both
                # legs of an inter-zone exchange remain observable/enforceable.
                router = inner_self.addHost("bf-router", ip="0.0.0.0")
                for index, (zone_id, core_port) in enumerate(self.plan.router_core_ports):
                    inner_self.addLink(switches["sw-core"], router, port1=core_port, port2=index + 1)

        return Mininet(topo=_ManifestTopo(), controller=None, autoSetMacs=False, build=True)

    def start(self) -> Any:
        """Start and configure the topology after the caller's preflight gate."""
        network = self.build()
        network.start()
        # P1's frozen replay envelope is Ethernet/IPv4 only.  Disable IPv6 in
        # the ephemeral Mininet namespaces before any scenario or mirror is
        # armed, preventing link-local control traffic from creating an
        # incomparable second protocol class at the SPAN accounting boundary.
        for node in network.hosts:
            node.cmd("sysctl -q -w net.ipv6.conf.all.disable_ipv6=1")
            node.cmd("sysctl -q -w net.ipv6.conf.default.disable_ipv6=1")
        router = network.get("bf-router")
        router.cmd("sysctl -w net.ipv4.ip_forward=1")
        for index, (zone_id, _core_port) in enumerate(self.plan.router_core_ports):
            cidr = self.manifest.payload["zones"][zone_id]["cidr"]
            gateway = f"{cidr.rsplit('.', 1)[0]}.1"
            # Mininet host ports start at 1 (the links above explicitly use
            # ``port2=index + 1``), so the corresponding Linux interfaces
            # are ``eth1`` through ``eth4``.  Using ``eth0`` silently left
            # the first zone unconfigured and shifted every other subnet.
            router.cmd(f"ip addr replace {gateway}/24 dev bf-router-eth{index + 1}")
        for host in self.plan.hosts:
            gateway = f"{self.manifest.payload['zones'][host.zone]['cidr'].rsplit('.', 1)[0]}.1"
            network.get(host.host_id).cmd(f"ip route replace default via {gateway}")
        return network

    def start_dummy_services(self, network: Any) -> tuple[Any, ...]:
        """Start bounded in-lab TCP/UDP sinks for the manifest services only.

        They are deliberately tiny echo-like fixtures, not real web, DNS,
        database, or credential services.  This gives every P2 scenario a
        harmless, local traffic endpoint without real credentials or data.
        """
        script = r'''
import socket, sys, threading
protocol, bind_ip, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
if protocol == "udp":
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sock.bind((bind_ip, port))
    while True: sock.recvfrom(65535)
else:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM); sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); sock.bind((bind_ip, port)); sock.listen(32)
    def serve(connection):
        try:
            while True:
                chunk = connection.recv(16384)
                if not chunk: break
                connection.sendall(chunk)
        finally: connection.close()
    while True:
        connection, _address = sock.accept(); threading.Thread(target=serve, args=(connection,), daemon=True).start()
'''
        hosts = {host["id"]: host for host in self.manifest.payload["hosts"]}
        active_host_ids = {host.host_id for host in self.plan.hosts}
        processes = []
        for service in self.manifest.payload["services"]:
            if service["host_id"] not in active_host_ids:
                continue
            host = hosts[service["host_id"]]
            processes.append(network.get(service["host_id"]).popen(
                ["python3", "-c", script, service["protocol"], host["ipv4"], str(service["port"])],
            ))
        return tuple(processes)
