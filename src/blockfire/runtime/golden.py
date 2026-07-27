"""One-command P1 golden-PCAP replay and sealed local evidence bundle."""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import shutil
from uuid import uuid4

from blockfire.audit import (
    AuditVerifier,
    AuditWriter,
    CheckpointReceiver,
    CheckpointSubmission,
    generate_ed25519_private_key,
    public_key_raw_hex,
)
from blockfire.contracts.context import AssetContextV1, Criticality, Zone
from blockfire.flow import read_pcap_packets

from .config import ReplayConfig
from .enforcement import NullEnforcer
from .evidence import EvidenceBundle
from .orchestrator import ReplayOrchestrator
from .policy import DeterministicSafetyPolicy
from .providers import (
    DeterministicAccessContextConfig,
    DeterministicAccessContextProvider,
    DeterministicThreatProvider,
    SeededDevice,
    SeededIdentity,
)


def run_golden_replay(
    fixture_path: Path,
    output_root: Path,
    receiver_root: Path,
    *,
    run_id: str | None = None,
    repository_root: Path | None = None,
) -> tuple[EvidenceBundle, dict[str, object]]:
    """Replay the versioned PCAP fixture and checkpoint its audit head.

    The receiver is injected as a host-owned component.  The default local
    paths make this CI-testable, but do not by themselves claim a physically
    separate host deployment; P2/P5 live deployment evidence remains separate.
    """

    fixture_path = Path(fixture_path)
    output_root = Path(output_root)
    receiver_root = Path(receiver_root)
    repository_root = Path(repository_root or Path.cwd())
    raw_pcap = base64.b64decode(fixture_path.read_text(encoding="utf-8").strip(), validate=True)
    packets = read_pcap_packets(raw_pcap)
    config = ReplayConfig(capture_id="p1-golden-pcap-v1", scenario_id="P1-GOLDEN-REPLAY")
    bundle = EvidenceBundle.create(output_root, run_id=run_id)
    bundle.write_started(
        command=["tools/replay_golden.py", "--fixture", str(fixture_path)],
        config=config.as_dict(),
        input_path=fixture_path,
        repository_root=repository_root,
    )
    (bundle.directory / "stdout.log").write_text("P1 golden replay started\n", encoding="utf-8")
    (bundle.directory / "stderr.log").write_text("", encoding="utf-8")

    audit_path = bundle.directory / "artifacts" / "audit.jsonl"
    writer = AuditWriter("p1-replay-node", bundle.run_id, audit_path)
    template = AssetContextV1(
        record_id=uuid4(), correlation_id=uuid4(), created_at_utc=datetime(2026, 7, 27, tzinfo=UTC),
        producer_version="p1-golden-asset-registry-v1", asset_id="golden-web", service_id="https",
        host_id="golden-web-host", zone=Zone.DMZ, criticality=Criticality.HIGH,
        confidentiality_sensitivity=Criticality.HIGH, integrity_sensitivity=Criticality.HIGH,
        availability_sensitivity=Criticality.MODERATE, allowed_subject_classes=("external_client",),
        allowed_device_classes=("unmanaged_client",), registry_version="p1-golden-asset-registry-v1",
    )
    source, destination = packets[0].source_address, packets[0].destination_address
    context = DeterministicAccessContextProvider(
        DeterministicAccessContextConfig(
            identity_by_address={source: SeededIdentity("golden-client", "external_client")},
            device_by_address={source: SeededDevice("golden-client-device", "unmanaged_client")},
            zone_by_address={source: Zone.EXT, destination: Zone.DMZ},
        )
    )
    orchestrator = ReplayOrchestrator(
        config, template, DeterministicThreatProvider(), context, DeterministicSafetyPolicy(), NullEnforcer(), writer
    )
    try:
        result = orchestrator.replay(packets)
        if not writer.events:
            raise RuntimeError("golden replay produced no audit records")
        receiver_root.mkdir(parents=True, exist_ok=True)
        key_path = receiver_root / "p1-checkpoint-receiver-key.pem"
        if not key_path.exists():
            generate_ed25519_private_key(key_path)
        receiver = CheckpointReceiver(
            {"sha256:p1-golden-replay-client": ("p1-replay-node", bundle.run_id)},
            key_path,
            "p1-local-host-checkpoint-key-v1",
            receiver_root / "checkpoints.jsonl",
        )
        head = writer.events[-1]
        previous_checkpoint_hash = "0" * 64
        checkpoint = receiver.accept(
            "sha256:p1-golden-replay-client",
            CheckpointSubmission("p1-replay-node", bundle.run_id, head.event_seq, head.event_hash, previous_checkpoint_hash),
        )
        checkpoint_verification = AuditVerifier(public_key_raw_hex(key_path)).verify(writer.events, checkpoint)
        if checkpoint_verification.state.value != "VALID":
            raise RuntimeError(f"signed checkpoint verification failed: {checkpoint_verification.state.value}")
        # The tamper demonstration always starts from a disposable copy.  It
        # modifies a same-length event-type value so that canonical JSON still
        # parses and the verifier proves a chain divergence, rather than only a
        # syntax/serialization error.
        tamper_copy = bundle.directory / "artifacts" / "tamper-demo-audit-copy.jsonl"
        shutil.copyfile(audit_path, tamper_copy)
        original = tamper_copy.read_bytes()
        modified = original.replace(b"FLOW_SNAPSHOT", b"XLOW_SNAPSHOT", 1)
        if modified == original:
            raise RuntimeError("golden audit did not contain the expected disposable tamper target")
        tamper_copy.write_bytes(modified)
        tamper_verification = AuditVerifier().verify_log(tamper_copy)
        if tamper_verification.state.value != "BROKEN_AT_N":
            raise RuntimeError(f"modified evidence did not fail exactly: {tamper_verification.state.value}")
        (bundle.directory / "artifacts" / "tamper_verification.json").write_text(
            json.dumps(
                {
                    "input_kind": "disposable_copy",
                    "verification_state": tamper_verification.state.value,
                    "broken_at_seq": tamper_verification.broken_at_seq,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n",
            encoding="utf-8",
        )
        (bundle.directory / "artifacts" / "signed_checkpoint.json").write_text(
            json.dumps(checkpoint.to_dict(), sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8"
        )
        results = {
            **result.summary(),
            "checkpoint": {
                "verification_state": checkpoint_verification.state.value,
                "checkpoint_hash": checkpoint.checkpoint_hash,
                "signer_key_id": checkpoint.signer_key_id,
                "public_key_raw_hex": public_key_raw_hex(key_path),
                "receiver_storage_class": "local_ci_test_receiver_not_live_host_deployment",
            },
            "tamper_copy": {
                "verification_state": tamper_verification.state.value,
                "broken_at_seq": tamper_verification.broken_at_seq,
                "authoritative_audit_mutated": False,
            },
            "input": {"decoded_pcap_sha256": sha256(raw_pcap).hexdigest(), "packet_count": len(packets)},
        }
    except Exception as exc:
        results = {"outcome": "FAILED", "error_type": type(exc).__name__, "error": str(exc)}
        bundle.write_results(results)
        bundle.seal()
        raise
    bundle.write_results(results)
    (bundle.directory / "stdout.log").write_text("P1 golden replay passed\n", encoding="utf-8")
    bundle.seal()
    return bundle, results
