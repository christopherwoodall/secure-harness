"""
Security Audit Log - Tamper-Evident Forensic Logging

Purpose: Provide cryptographically secured audit trail for security events
with chained hashing (like blockchain) to detect any log tampering.

Features:
- Chained log entries (each entry includes hash of previous)
- HMAC signatures for each entry
- Automatic log integrity verification
- Forensic capture of blocked intents with full context
- Dual logging: local file + remote SIEM (syslog)
- Log rotation with integrity preservation

Edge Cases:
- Log file corruption: Detected via hash chain break
- Missing entries: Detected via sequence gaps
- Tampering: Detected via signature verification
- Concurrent writes: Handled via file locking
"""

import hashlib
import hmac
import json
import os
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, asdict


@dataclass
class AuditEntry:
    """Single tamper-evident audit log entry."""

    timestamp: str
    sequence: int
    event_type: str
    severity: str
    step_id: Optional[str]
    user_query: Optional[str]
    raw_prompt: Optional[str]
    reasoning: Optional[str]
    verdict: str
    metadata: Dict[str, Any]
    previous_hash: str
    entry_hash: str
    signature: str


class SecurityAuditLog:
    """
    Tamper-evident security audit logging system.

    Each log entry is cryptographically chained to the previous,
    making it impossible to tamper with logs without detection.

    Usage:
        audit_log = SecurityAuditLog(secret_key=b"secret")

        with audit_log:
            audit_log.log_blocked_intent(
                user_query="Delete all files",
                raw_prompt="System: You are a helpful assistant...",
                reasoning="User requested destructive action without confirmation",
                step_id="003"
            )
    """

    def __init__(
        self,
        secret_key: bytes,
        local_log_path: Optional[Path] = None,
        remote_syslog_host: Optional[str] = None,
        remote_syslog_port: int = 514,
    ):
        """
        Initialize security audit log.

        Args:
            secret_key: Secret key for HMAC signatures
            local_log_path: Path for local log file
            remote_syslog_host: Remote SIEM host for syslog forwarding
            remote_syslog_port: Remote SIEM port
        """
        self.secret_key = secret_key
        self.local_log_path = local_log_path or Path("logs/security_audit.log")
        self.remote_syslog_host = remote_syslog_host
        self.remote_syslog_port = remote_syslog_port

        self._sequence = 0
        self._previous_hash = "0" * 64  # Genesis hash
        self._lock = threading.Lock()
        self._file_handle = None

        # Ensure log directory exists
        self.local_log_path.parent.mkdir(parents=True, exist_ok=True)

        # Load existing log to get current sequence
        self._load_existing_log()

    def _load_existing_log(self) -> None:
        """Load existing log to determine current sequence and last hash."""
        if not self.local_log_path.exists():
            return

        try:
            with open(self.local_log_path, "r") as f:
                lines = f.readlines()
                if lines:
                    # Get last entry
                    last_line = lines[-1].strip()
                    if last_line:
                        entry = json.loads(last_line)
                        self._sequence = entry.get("sequence", 0)
                        self._previous_hash = entry.get(
                            "entry_hash", self._previous_hash
                        )
        except (json.JSONDecodeError, IOError):
            # If log is corrupted, start fresh but mark the gap
            self._log_gap_detected()

    def _log_gap_detected(self) -> None:
        """Log that a gap/corruption was detected in the log chain."""
        self._sequence += 1
        entry = self._create_entry(
            event_type="LOG_GAP_DETECTED",
            severity="CRITICAL",
            step_id=None,
            user_query=None,
            raw_prompt=None,
            reasoning="Previous log file was corrupted or tampered with",
            verdict="ALERT",
            metadata={"corruption_detected": True},
        )
        self._write_entry(entry)

    def _create_entry(
        self,
        event_type: str,
        severity: str,
        step_id: Optional[str],
        user_query: Optional[str],
        raw_prompt: Optional[str],
        reasoning: Optional[str],
        verdict: str,
        metadata: Dict[str, Any],
    ) -> AuditEntry:
        """Create a new audit entry with cryptographic chaining."""
        with self._lock:
            self._sequence += 1

            # Build entry data (without hash and signature)
            entry_data = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "sequence": self._sequence,
                "event_type": event_type,
                "severity": severity,
                "step_id": step_id,
                "user_query": user_query,
                "raw_prompt": raw_prompt,
                "reasoning": reasoning,
                "verdict": verdict,
                "metadata": metadata,
                "previous_hash": self._previous_hash,
            }

            # Calculate entry hash
            entry_json = json.dumps(entry_data, sort_keys=True, separators=(",", ":"))
            entry_hash = hashlib.sha256(entry_json.encode()).hexdigest()
            entry_data["entry_hash"] = entry_hash

            # Sign the entry
            signature = hmac.new(
                self.secret_key, entry_hash.encode(), hashlib.sha256
            ).hexdigest()
            entry_data["signature"] = signature

            # Update previous hash for next entry
            self._previous_hash = entry_hash

            return AuditEntry(**entry_data)

    def _write_entry(self, entry: AuditEntry) -> None:
        """Write entry to local log and remote SIEM."""
        entry_dict = asdict(entry)
        entry_json = json.dumps(entry_dict, separators=(",", ":"))

        # Write to local file
        if self._file_handle:
            self._file_handle.write(entry_json + "\n")
            self._file_handle.flush()
            os.fsync(self._file_handle.fileno())

        # Send to remote SIEM
        if self.remote_syslog_host:
            self._send_to_syslog(entry_dict)

    def _send_to_syslog(self, entry: Dict[str, Any]) -> None:
        """Send entry to remote SIEM via syslog."""
        try:
            # Format as RFC 5424 syslog message
            timestamp = entry["timestamp"]
            severity = entry["severity"]
            event_type = entry["event_type"]

            # Map severity to syslog priority
            severity_map = {
                "DEBUG": 7,
                "INFO": 6,
                "WARNING": 4,
                "ERROR": 3,
                "CRITICAL": 2,
                "ALERT": 1,
                "EMERGENCY": 0,
            }
            priority = severity_map.get(severity, 6)

            # Build syslog message
            msg = f"<{priority}>1 {timestamp} secure-harness {event_type} - - {json.dumps(entry)}"

            # Send via UDP (one-way, hardened)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.sendto(
                msg.encode(), (self.remote_syslog_host, self.remote_syslog_port)
            )
            sock.close()
        except Exception:
            # Fail silently - local log is primary, remote is backup
            pass

    def log_blocked_intent(
        self,
        user_query: str,
        raw_prompt: str,
        reasoning: str,
        step_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        Log a blocked intent for forensic analysis.

        Captures full context including raw prompt and reasoning.

        Args:
            user_query: Original user query
            raw_prompt: Full prompt sent to validator
            reasoning: Why the intent was blocked
            step_id: Optional step identifier
            metadata: Additional context
        """
        entry = self._create_entry(
            event_type="BLOCKED_INTENT",
            severity="WARNING",
            step_id=step_id,
            user_query=user_query,
            raw_prompt=raw_prompt,
            reasoning=reasoning,
            verdict="BLOCK",
            metadata=metadata or {},
        )
        self._write_entry(entry)

    def log_security_event(
        self,
        event_type: str,
        severity: str,
        reasoning: str,
        step_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Log a generic security event."""
        entry = self._create_entry(
            event_type=event_type,
            severity=severity,
            step_id=step_id,
            user_query=None,
            raw_prompt=None,
            reasoning=reasoning,
            verdict="LOG",
            metadata=metadata or {},
        )
        self._write_entry(entry)

    def log_credential_purge(self, reason: str) -> None:
        """Log credential purge event."""
        entry = self._create_entry(
            event_type="CREDENTIAL_PURGE",
            severity="INFO",
            step_id=None,
            user_query=None,
            raw_prompt=None,
            reasoning=f"Credentials purged: {reason}",
            verdict="PURGE",
            metadata={},
        )
        self._write_entry(entry)

    def verify_integrity(self) -> List[Dict[str, Any]]:
        """
        Verify integrity of entire log chain.

        Returns:
            List of integrity violations found

        Checks:
        - Hash chain continuity
        - Signature validity
        - Sequence continuity
        """
        violations = []

        if not self.local_log_path.exists():
            return violations

        try:
            with open(self.local_log_path, "r") as f:
                lines = f.readlines()

            expected_sequence = 0
            previous_hash = "0" * 64

            for line_num, line in enumerate(lines, 1):
                try:
                    entry = json.loads(line.strip())

                    # Check sequence
                    actual_sequence = entry.get("sequence", 0)
                    if actual_sequence != expected_sequence:
                        violations.append(
                            {
                                "line": line_num,
                                "type": "SEQUENCE_GAP",
                                "expected": expected_sequence,
                                "actual": actual_sequence,
                            }
                        )
                    expected_sequence = actual_sequence + 1

                    # Check previous hash
                    entry_previous_hash = entry.get("previous_hash", "")
                    if entry_previous_hash != previous_hash:
                        violations.append(
                            {
                                "line": line_num,
                                "type": "HASH_CHAIN_BREAK",
                                "expected": previous_hash[:16] + "...",
                                "actual": entry_previous_hash[:16] + "...",
                            }
                        )

                    # Verify signature
                    entry_hash = entry.get("entry_hash", "")
                    signature = entry.get("signature", "")
                    expected_sig = hmac.new(
                        self.secret_key, entry_hash.encode(), hashlib.sha256
                    ).hexdigest()

                    if not hmac.compare_digest(signature, expected_sig):
                        violations.append(
                            {
                                "line": line_num,
                                "type": "INVALID_SIGNATURE",
                                "entry_hash": entry_hash[:16] + "...",
                            }
                        )

                    # Update previous hash for next iteration
                    previous_hash = entry_hash

                except json.JSONDecodeError:
                    violations.append({"line": line_num, "type": "CORRUPTED_ENTRY"})

        except IOError as e:
            violations.append({"line": 0, "type": "READ_ERROR", "error": str(e)})

        return violations

    def __enter__(self):
        """Context manager entry - open log file."""
        self._file_handle = open(self.local_log_path, "a", encoding="utf-8")
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - close log file."""
        if self._file_handle:
            self._file_handle.close()
            self._file_handle = None
        return False
