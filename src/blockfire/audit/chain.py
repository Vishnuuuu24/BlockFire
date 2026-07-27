"""Canonical audit chain primitives specified by ADR-007.

The log is append-only JSON Lines.  A signed checkpoint is deliberately not
stored beside this mutable log: only the host receiver owns checkpoint
storage.  A local chain is therefore tamper-evident *relative to a trusted
checkpoint*, not immutable or complete by itself.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import StrEnum
import hashlib
import json
import math
from pathlib import Path
import struct
import threading
from typing import Any, Mapping, Sequence


ZERO_HASH = "0" * 64
_HASH_BYTES = 32
_PAYLOAD_TAG = b"BlockFirePayloadV1\x00"
_EVENT_TAG = b"BlockFireEventV1\x00"
_CHECKPOINT_TAG = b"BlockFireCheckpointHashV1\x00"
_SIGNATURE_TAG = b"BlockFireCheckpointSignatureV1\x00"


class AuditWriteError(ValueError):
    """Raised when an audit record cannot be safely canonicalized or stored."""


class PartialAuditRecordError(AuditWriteError):
    """The final JSONL record is incomplete, so it must not be silently ignored."""


class VerificationState(StrEnum):
    VALID = "VALID"
    BROKEN_AT_N = "BROKEN_AT_N"
    UNANCHORED_TAIL = "UNANCHORED_TAIL"
    STALE_CHECKPOINT = "STALE_CHECKPOINT"
    INVALID_SIGNATURE = "INVALID_SIGNATURE"
    PARTIAL_FINAL_RECORD = "PARTIAL_FINAL_RECORD"


@dataclass(frozen=True, slots=True)
class AuditEventV1:
    schema_name: str
    schema_version: str
    event_seq: int
    event_type: str
    event_at_utc: str
    ingest_at_utc: str
    actor_node: str
    payload: Mapping[str, Any]
    payload_hash: str
    previous_event_hash: str
    event_hash: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "AuditEventV1":
        try:
            return cls(**dict(value))
        except TypeError as exc:
            raise AuditWriteError("invalid AuditEventV1 JSON record") from exc


@dataclass(frozen=True, slots=True)
class SignedCheckpointV1:
    schema_name: str
    schema_version: str
    node_id: str
    log_id: str
    last_event_seq: int
    last_event_hash: str
    previous_checkpoint_hash: str
    receiver_created_at_utc: str
    algorithms: Mapping[str, str]
    signer_key_id: str
    checkpoint_hash: str
    signature_hex: str

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "schema_name": self.schema_name,
            "schema_version": self.schema_version,
            "node_id": self.node_id,
            "log_id": self.log_id,
            "last_event_seq": self.last_event_seq,
            "last_event_hash": self.last_event_hash,
            "previous_checkpoint_hash": self.previous_checkpoint_hash,
            "receiver_created_at_utc": self.receiver_created_at_utc,
            "algorithms": dict(self.algorithms),
            "signer_key_id": self.signer_key_id,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.unsigned_dict(), "checkpoint_hash": self.checkpoint_hash, "signature_hex": self.signature_hex}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignedCheckpointV1":
        try:
            return cls(**dict(value))
        except TypeError as exc:
            raise AuditWriteError("invalid SignedCheckpointV1 JSON record") from exc


@dataclass(frozen=True, slots=True)
class AuditVerificationResult:
    state: VerificationState
    checked_event_count: int
    broken_at_seq: int | None = None
    detail: str | None = None


def canonicalize_rfc8785(value: Any) -> bytes:
    """Return RFC 8785-style canonical JSON bytes for I-JSON values.

    Python does not provide JCS, so this implementation writes the supported
    I-JSON primitive grammar directly: UTF-16 key ordering, ECMAScript-style
    string escaping, and finite IEEE-754 doubles.  Non-finite values and lone
    surrogate code points are rejected before they can make an unverifiable
    audit record.
    """

    return _canonical_json(value).encode("utf-8")


def _canonical_json(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        _reject_lone_surrogate(value)
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, int) and not isinstance(value, bool):
        # JCS/I-JSON interoperable integer range is IEEE-754 safe integers.
        if abs(value) > 9007199254740991:
            raise AuditWriteError("integer exceeds RFC 8785 interoperable range")
        return str(value)
    if isinstance(value, float):
        return _jcs_number(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_canonical_json(item) for item in value) + "]"
    if isinstance(value, Mapping):
        pairs: list[tuple[str, Any]] = []
        for key, item in value.items():
            if not isinstance(key, str):
                raise AuditWriteError("JCS object keys must be strings")
            _reject_lone_surrogate(key)
            pairs.append((key, item))
        pairs.sort(key=lambda pair: pair[0].encode("utf-16-be"))
        return "{" + ",".join(
            f"{_canonical_json(key)}:{_canonical_json(item)}" for key, item in pairs
        ) + "}"
    raise AuditWriteError(f"unsupported canonical JSON value: {type(value).__name__}")


def _reject_lone_surrogate(value: str) -> None:
    if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
        raise AuditWriteError("lone Unicode surrogate is not valid I-JSON")


def _jcs_number(value: float) -> str:
    if not math.isfinite(value):
        raise AuditWriteError("NaN and infinity are not valid I-JSON numbers")
    if value == 0:
        return "0"
    # Python 3's shortest round-trip representation uses the same binary64
    # target as ECMAScript.  Normalize presentation thresholds/exponents to
    # ECMAScript JSON number syntax required by RFC 8785.
    rendered = repr(value).lower()
    absolute = abs(value)
    if "e" not in rendered:
        if 1e-6 <= absolute < 1e21:
            return rendered
        mantissa, exponent = _decimal_to_exponent(rendered)
    else:
        mantissa, exponent_text = rendered.split("e", 1)
        exponent = int(exponent_text)
    if 1e-6 <= absolute < 1e21:
        return _exponent_to_decimal(mantissa, exponent)
    exponent_sign = "+" if exponent >= 0 else "-"
    return f"{mantissa}e{exponent_sign}{abs(exponent)}"


def _decimal_to_exponent(rendered: str) -> tuple[str, int]:
    sign = ""
    if rendered.startswith("-"):
        sign, rendered = "-", rendered[1:]
    whole, dot, fraction = rendered.partition(".")
    digits = (whole + fraction).lstrip("0")
    exponent = len(whole.lstrip("0")) - 1
    if not whole.lstrip("0"):
        leading_fraction_zeros = len(fraction) - len(fraction.lstrip("0"))
        exponent = -(leading_fraction_zeros + 1)
    mantissa = digits[0] + ("." + digits[1:] if len(digits) > 1 else "")
    return sign + mantissa, exponent


def _exponent_to_decimal(mantissa: str, exponent: int) -> str:
    sign = ""
    if mantissa.startswith("-"):
        sign, mantissa = "-", mantissa[1:]
    digits = mantissa.replace(".", "")
    decimal_index = 1 + exponent
    if decimal_index <= 0:
        return sign + "0." + ("0" * -decimal_index) + digits
    if decimal_index >= len(digits):
        return sign + digits + ("0" * (decimal_index - len(digits)))
    return sign + digits[:decimal_index] + "." + digits[decimal_index:]


def _tagged_hash(tag: bytes, *parts: bytes) -> bytes:
    digest = hashlib.sha256()
    digest.update(tag)
    for part in parts:
        digest.update(part)
    return digest.digest()


def payload_hash(payload: Mapping[str, Any]) -> str:
    return _tagged_hash(_PAYLOAD_TAG, canonicalize_rfc8785(payload)).hex()


def _event_payload(event: AuditEventV1) -> dict[str, Any]:
    """Return all semantic event fields protected by ``payload_hash``.

    The business payload alone is insufficient: changing an event type, actor,
    or timestamp must be detectable too.  Sequence and chain-link fields are
    protected independently by ``event_hash``.
    """

    return {
        "schema_name": event.schema_name,
        "schema_version": event.schema_version,
        "event_type": event.event_type,
        "event_at_utc": event.event_at_utc,
        "ingest_at_utc": event.ingest_at_utc,
        "actor_node": event.actor_node,
        "payload": event.payload,
    }


def event_hash(event_seq: int, previous_event_hash: str, canonical_payload_hash: str) -> str:
    _require_hash(previous_event_hash, "previous_event_hash")
    _require_hash(canonical_payload_hash, "payload_hash")
    if not 1 <= event_seq <= (2**64 - 1):
        raise AuditWriteError("event_seq must fit an unsigned 64-bit integer")
    return _tagged_hash(
        _EVENT_TAG,
        struct.pack(">Q", event_seq),
        bytes.fromhex(previous_event_hash),
        bytes.fromhex(canonical_payload_hash),
    ).hex()


def checkpoint_hash(unsigned_checkpoint: Mapping[str, Any]) -> str:
    return _tagged_hash(_CHECKPOINT_TAG, canonicalize_rfc8785(unsigned_checkpoint)).hex()


def signature_message(checkpoint_hash_hex: str) -> bytes:
    _require_hash(checkpoint_hash_hex, "checkpoint_hash")
    return _SIGNATURE_TAG + bytes.fromhex(checkpoint_hash_hex)


def _require_hash(value: str, field: str) -> None:
    if not isinstance(value, str) or len(value) != _HASH_BYTES * 2:
        raise AuditWriteError(f"{field} must be 32 lowercase-hex bytes")
    try:
        encoded = bytes.fromhex(value)
    except ValueError as exc:
        raise AuditWriteError(f"{field} must be 32 lowercase-hex bytes") from exc
    if encoded.hex() != value:
        raise AuditWriteError(f"{field} must be lowercase hexadecimal")


def utc_timestamp(value: datetime | None = None) -> str:
    timestamp = value or datetime.now(UTC)
    if timestamp.tzinfo is None or timestamp.utcoffset() != UTC.utcoffset(timestamp):
        raise AuditWriteError("timestamps must be UTC-aware")
    rendered = timestamp.astimezone(UTC).isoformat(timespec="microseconds")
    return rendered.replace("+00:00", "Z")


class AuditWriter:
    """Append schema-versioned audit events with serialized local writes."""

    def __init__(self, node_id: str, log_id: str, storage_path: Path | None = None) -> None:
        if not node_id or not log_id:
            raise AuditWriteError("node_id and log_id are required")
        self.node_id = node_id
        self.log_id = log_id
        self.storage_path = Path(storage_path) if storage_path is not None else None
        self._lock = threading.Lock()
        self._events: list[AuditEventV1] = []
        if self.storage_path is not None and self.storage_path.exists():
            self._events = list(read_audit_events(self.storage_path))
        self._validate_existing_chain()

    @property
    def events(self) -> tuple[AuditEventV1, ...]:
        return tuple(self._events)

    def append(
        self,
        event_type: str,
        payload: Mapping[str, Any],
        *,
        actor_node: str | None = None,
        event_at_utc: datetime | None = None,
    ) -> AuditEventV1:
        if not event_type:
            raise AuditWriteError("event_type is required")
        if not isinstance(payload, Mapping):
            raise AuditWriteError("payload must be a mapping")
        with self._lock:
            sequence = len(self._events) + 1
            previous = self._events[-1].event_hash if self._events else ZERO_HASH
            payload_copy = dict(payload)
            current = utc_timestamp()
            record = AuditEventV1(
                schema_name="AuditEventV1",
                schema_version="1.0.0",
                event_seq=sequence,
                event_type=event_type,
                event_at_utc=utc_timestamp(event_at_utc),
                ingest_at_utc=current,
                actor_node=actor_node or self.node_id,
                payload=payload_copy,
                payload_hash="",
                previous_event_hash=previous,
                event_hash="",
            )
            record = AuditEventV1(**{**record.to_dict(), "payload_hash": payload_hash(_event_payload(record))})
            completed = AuditEventV1(
                **{**record.to_dict(), "event_hash": event_hash(sequence, previous, record.payload_hash)}
            )
            if self.storage_path is not None:
                _append_jsonl_fsync(self.storage_path, completed.to_dict())
            self._events.append(completed)
            return completed

    def _validate_existing_chain(self) -> None:
        result = AuditVerifier().verify(self._events)
        if result.state is not VerificationState.VALID:
            raise AuditWriteError(f"refusing to append to {result.state}: {result.detail or ''}")


def _append_jsonl_fsync(path: Path, record: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = canonicalize_rfc8785(record) + b"\n"
    with path.open("ab", buffering=0) as stream:
        stream.write(encoded)
        stream.flush()
        import os

        os.fsync(stream.fileno())


def read_audit_events(path: Path) -> tuple[AuditEventV1, ...]:
    raw = Path(path).read_bytes()
    if raw and not raw.endswith(b"\n"):
        raise PartialAuditRecordError("audit log ends with a partial JSON record")
    events: list[AuditEventV1] = []
    for index, line in enumerate(raw.splitlines(), start=1):
        if not line:
            raise AuditWriteError(f"audit log has blank record at line {index}")
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AuditWriteError(f"invalid audit JSON at line {index}") from exc
        if canonicalize_rfc8785(parsed) != line:
            raise AuditWriteError(f"audit record at line {index} is not canonical JCS JSON")
        events.append(AuditEventV1.from_dict(parsed))
    return tuple(events)


class AuditVerifier:
    """Verify chain integrity and, optionally, a host-retained signed head."""

    def __init__(self, public_key_raw_hex: str | None = None) -> None:
        self.public_key_raw_hex = public_key_raw_hex

    def verify(
        self,
        events: Sequence[AuditEventV1],
        checkpoint: SignedCheckpointV1 | None = None,
    ) -> AuditVerificationResult:
        previous = ZERO_HASH
        for expected_seq, event in enumerate(events, start=1):
            if event.event_seq != expected_seq:
                return AuditVerificationResult(VerificationState.BROKEN_AT_N, expected_seq, expected_seq, "sequence gap")
            try:
                expected_payload = payload_hash(_event_payload(event))
                expected_event = event_hash(event.event_seq, previous, expected_payload)
            except AuditWriteError as exc:
                return AuditVerificationResult(VerificationState.BROKEN_AT_N, expected_seq, expected_seq, str(exc))
            if event.previous_event_hash != previous or event.payload_hash != expected_payload or event.event_hash != expected_event:
                return AuditVerificationResult(VerificationState.BROKEN_AT_N, expected_seq, expected_seq, "hash mismatch")
            previous = event.event_hash

        if checkpoint is None:
            return AuditVerificationResult(VerificationState.VALID, len(events))
        if not self._checkpoint_signature_valid(checkpoint):
            return AuditVerificationResult(VerificationState.INVALID_SIGNATURE, len(events), detail="checkpoint hash or Ed25519 signature invalid")
        if checkpoint.last_event_seq > len(events):
            return AuditVerificationResult(VerificationState.STALE_CHECKPOINT, len(events), detail="trusted checkpoint head is absent from log")
        if checkpoint.last_event_seq < 1:
            return AuditVerificationResult(VerificationState.INVALID_SIGNATURE, len(events), detail="checkpoint has invalid event sequence")
        anchored_event = events[checkpoint.last_event_seq - 1]
        if anchored_event.event_hash != checkpoint.last_event_hash:
            return AuditVerificationResult(VerificationState.STALE_CHECKPOINT, len(events), detail="trusted checkpoint head does not match local log")
        if len(events) > checkpoint.last_event_seq:
            return AuditVerificationResult(VerificationState.UNANCHORED_TAIL, len(events))
        return AuditVerificationResult(VerificationState.VALID, len(events))

    def verify_log(self, path: Path, checkpoint: SignedCheckpointV1 | None = None) -> AuditVerificationResult:
        try:
            events = read_audit_events(path)
        except PartialAuditRecordError as exc:
            return AuditVerificationResult(VerificationState.PARTIAL_FINAL_RECORD, 0, detail=str(exc))
        except AuditWriteError as exc:
            return AuditVerificationResult(VerificationState.BROKEN_AT_N, 0, detail=str(exc))
        return self.verify(events, checkpoint)

    def _checkpoint_signature_valid(self, checkpoint: SignedCheckpointV1) -> bool:
        if self.public_key_raw_hex is None:
            return False
        try:
            expected_hash = checkpoint_hash(checkpoint.unsigned_dict())
            if expected_hash != checkpoint.checkpoint_hash:
                return False
            _require_hash(self.public_key_raw_hex, "public_key_raw_hex")
            signature = bytes.fromhex(checkpoint.signature_hex)
            if len(signature) != 64 or signature.hex() != checkpoint.signature_hex:
                return False
            from .receiver import verify_ed25519_signature

            return verify_ed25519_signature(self.public_key_raw_hex, signature, signature_message(checkpoint.checkpoint_hash))
        except (AuditWriteError, ValueError):
            return False
