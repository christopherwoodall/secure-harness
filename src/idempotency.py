"""
Idempotency Manager - Crash Recovery & Duplicate Detection

Purpose: Ensure operations are idempotent - executing the same plan
multiple times produces the same result without side effects.

Features:
- Step-hash based deduplication
- Execution log tracking
- Crash recovery support
- At-least-once vs at-most-once semantics
- Result caching for identical requests

Edge Cases:
- Crash mid-execution: Resume from last successful step
- Duplicate submission: Skip already-executed steps
- Partial failure: Retry or halt based on policy
- Concurrent execution: Lock-based coordination
"""

import hashlib
import json
import threading
import time
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Dict, Any, List, Optional, Set
from dataclasses import dataclass, asdict


class ExecutionStatus(Enum):
    """Status of step execution."""

    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    SUCCESS = "success"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass
class ExecutionRecord:
    """Record of a step execution."""

    step_hash: str
    merkle_root: str
    step_id: str
    status: ExecutionStatus
    timestamp: str
    result: Optional[Dict[str, Any]]
    error_message: Optional[str]
    idempotency_key: str


class IdempotencyManager:
    """
    Manages idempotency for plan execution.

    Uses step hashes tied to Merkle roots to detect duplicates
    and enable crash recovery.

    Usage:
        idempotency = IdempotencyManager(storage_path="./execution_log")

        # Check if step already executed
        if idempotency.is_step_executed(step_hash, merkle_root):
            record = idempotency.get_execution_record(step_hash)
            return record.result

        # Mark as in-progress
        idempotency.mark_in_progress(step_hash, merkle_root, step_id)

        try:
            result = execute_step()
            idempotency.mark_success(step_hash, result)
        except Exception as e:
            idempotency.mark_failed(step_hash, str(e))
            raise
    """

    def __init__(
        self,
        storage_path: Path = Path("./execution_log"),
        idempotency_window_hours: int = 24,
    ):
        """
        Initialize idempotency manager.

        Args:
            storage_path: Path to execution log storage
            idempotency_window_hours: How long to track executions
        """
        self.storage_path = storage_path
        self.idempotency_window_hours = idempotency_window_hours
        self._lock = threading.Lock()

        # In-memory cache
        self._execution_cache: Dict[str, ExecutionRecord] = {}

        # Ensure storage exists
        self.storage_path.mkdir(parents=True, exist_ok=True)

        # Load existing executions
        self._load_execution_log()

    def generate_step_hash(self, step_dict: Dict[str, Any]) -> str:
        """
        Generate deterministic hash for a step.

        This hash is used to identify identical steps across
        different plan executions.

        Args:
            step_dict: Step dictionary (tool_name, params, etc.)

        Returns:
            SHA-256 hash of canonical step representation
        """
        # Create canonical representation
        canonical = json.dumps(step_dict, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()

    def generate_idempotency_key(self, merkle_root: str, step_id: str) -> str:
        """
        Generate unique idempotency key for a step execution.

        Combines Merkle root and step ID for uniqueness.

        Args:
            merkle_root: Merkle root of the plan
            step_id: Step identifier

        Returns:
            Unique idempotency key
        """
        key_data = f"{merkle_root}:{step_id}"
        return hashlib.sha256(key_data.encode()).hexdigest()[:32]

    def is_step_executed(
        self, step_hash: str, merkle_root: str, require_success: bool = True
    ) -> bool:
        """
        Check if a step has already been executed.

        Args:
            step_hash: Hash of the step
            merkle_root: Merkle root of the plan
            require_success: Only consider successful executions

        Returns:
            True if step was executed
        """
        with self._lock:
            record = self._execution_cache.get(step_hash)

            if not record:
                return False

            # Check if same plan (Merkle root match)
            if record.merkle_root != merkle_root:
                return False

            # Check if within idempotency window
            record_time = datetime.fromisoformat(record.timestamp)
            current_time = datetime.now(timezone.utc)
            hours_elapsed = (current_time - record_time).total_seconds() / 3600

            if hours_elapsed > self.idempotency_window_hours:
                return False

            # Check status
            if require_success:
                return record.status == ExecutionStatus.SUCCESS
            else:
                return record.status in [
                    ExecutionStatus.SUCCESS,
                    ExecutionStatus.SKIPPED,
                ]

    def get_execution_record(self, step_hash: str) -> Optional[ExecutionRecord]:
        """Get execution record for a step."""
        with self._lock:
            return self._execution_cache.get(step_hash)

    def mark_in_progress(self, step_hash: str, merkle_root: str, step_id: str) -> None:
        """Mark step as in-progress."""
        record = ExecutionRecord(
            step_hash=step_hash,
            merkle_root=merkle_root,
            step_id=step_id,
            status=ExecutionStatus.IN_PROGRESS,
            timestamp=datetime.now(timezone.utc).isoformat(),
            result=None,
            error_message=None,
            idempotency_key=self.generate_idempotency_key(merkle_root, step_id),
        )

        with self._lock:
            self._execution_cache[step_hash] = record
            self._persist_record(record)

    def mark_success(self, step_hash: str, result: Dict[str, Any]) -> None:
        """Mark step as successfully completed."""
        with self._lock:
            if step_hash in self._execution_cache:
                record = self._execution_cache[step_hash]
                record.status = ExecutionStatus.SUCCESS
                record.result = result
                record.timestamp = datetime.now(timezone.utc).isoformat()
                self._persist_record(record)

    def mark_failed(self, step_hash: str, error_message: str) -> None:
        """Mark step as failed."""
        with self._lock:
            if step_hash in self._execution_cache:
                record = self._execution_cache[step_hash]
                record.status = ExecutionStatus.FAILED
                record.error_message = error_message
                record.timestamp = datetime.now(timezone.utc).isoformat()
                self._persist_record(record)

    def mark_skipped(self, step_hash: str, reason: str) -> None:
        """Mark step as skipped (already executed)."""
        with self._lock:
            if step_hash in self._execution_cache:
                record = self._execution_cache[step_hash]
                record.status = ExecutionStatus.SKIPPED
                record.error_message = reason
                record.timestamp = datetime.now(timezone.utc).isoformat()
                self._persist_record(record)

    def get_recovery_plan(
        self, merkle_root: str, steps: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Generate recovery plan after crash.

        Returns list of steps that need to be executed,
        skipping those already completed successfully.

        Args:
            merkle_root: Merkle root of the plan
            steps: All steps in the plan

        Returns:
            List of steps to execute (excluding completed ones)
        """
        remaining_steps = []

        for step in steps:
            step_hash = self.generate_step_hash(step)

            if self.is_step_executed(step_hash, merkle_root, require_success=True):
                # Step already completed successfully
                record = self.get_execution_record(step_hash)
                if record:
                    print(
                        f"[IDEMPOTENCY] Skipping step {step['step_id']} - "
                        f"already executed successfully at {record.timestamp}"
                    )
                else:
                    print(
                        f"[IDEMPOTENCY] Skipping step {step['step_id']} - "
                        f"already executed successfully"
                    )
            else:
                remaining_steps.append(step)

        return remaining_steps

    def _persist_record(self, record: ExecutionRecord) -> None:
        """Persist execution record to disk."""
        # Create filename from idempotency key
        filename = f"{record.idempotency_key}.json"
        filepath = self.storage_path / filename

        # Write atomically
        temp_path = filepath.with_suffix(".tmp")
        with open(temp_path, "w") as f:
            json.dump(asdict(record), f, indent=2)
        temp_path.rename(filepath)

    def _load_execution_log(self) -> None:
        """Load existing execution records from disk."""
        if not self.storage_path.exists():
            return

        for filepath in self.storage_path.glob("*.json"):
            try:
                with open(filepath, "r") as f:
                    data = json.load(f)
                    record = ExecutionRecord(**data)

                    # Check if still within idempotency window
                    record_time = datetime.fromisoformat(record.timestamp)
                    current_time = datetime.now(timezone.utc)
                    hours_elapsed = (current_time - record_time).total_seconds() / 3600

                    if hours_elapsed <= self.idempotency_window_hours:
                        self._execution_cache[record.step_hash] = record
                    else:
                        # Clean up old records
                        filepath.unlink()

            except (json.JSONDecodeError, IOError, KeyError):
                # Skip corrupted records
                continue

    def cleanup_old_records(self) -> int:
        """
        Clean up execution records outside idempotency window.

        Returns:
            Number of records cleaned up
        """
        cleaned = 0
        current_time = datetime.now(timezone.utc)

        with self._lock:
            # Clean memory cache
            hashes_to_remove = []
            for step_hash, record in self._execution_cache.items():
                record_time = datetime.fromisoformat(record.timestamp)
                hours_elapsed = (current_time - record_time).total_seconds() / 3600

                if hours_elapsed > self.idempotency_window_hours:
                    hashes_to_remove.append(step_hash)

            for step_hash in hashes_to_remove:
                del self._execution_cache[step_hash]
                cleaned += 1

            # Clean disk storage
            for filepath in self.storage_path.glob("*.json"):
                try:
                    with open(filepath, "r") as f:
                        data = json.load(f)
                        record_time = datetime.fromisoformat(data["timestamp"])
                        hours_elapsed = (
                            current_time - record_time
                        ).total_seconds() / 3600

                        if hours_elapsed > self.idempotency_window_hours:
                            filepath.unlink()
                            cleaned += 1
                except (json.JSONDecodeError, IOError, KeyError):
                    # Remove corrupted files
                    filepath.unlink()
                    cleaned += 1

        return cleaned
