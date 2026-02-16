"""
Structured Chain of Thought (CoT) Logger

Purpose: Separate "Security Reasoning" from "System Errors"

Why separate from standard logging?
- Standard logging tracks "where the code is" (execution flow)
- CoT logging tracks "why the AI is thinking this" (security decisions)
- Enables piping security audit logs to separate dashboards
- Prevents clutter in stderr while maintaining security visibility

Edge Cases Considered:
- Missing optional fields: Defaults to None
- Non-serializable reasoning: Converts to string
- Concurrent logging: Each log is independent (no shared state)
- Large reasoning text: No truncation (audit completeness)
"""

import json
from datetime import datetime, timezone
from enum import Enum
from typing import Optional, Dict, Any
from pathlib import Path


class Phase(Enum):
    """Execution phases for security reasoning tracking."""

    PLANNING = "PLANNING"
    VALIDATION = "VALIDATION"
    EXECUTION = "EXECUTION"
    VERIFICATION = "VERIFICATION"
    INTEGRITY_CHECK = "INTEGRITY_CHECK"
    TOOL_PERMISSION = "TOOL_PERMISSION"
    FAIL_FAST = "FAIL_FAST"
    ERROR = "ERROR"


class Verdict(Enum):
    """Security verdicts for audit trail."""

    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    PENDING = "PENDING"
    ERROR = "ERROR"
    HALT = "HALT"


class CoTLogger:
    """
    Structured logger for AI security reasoning.

    Produces JSON-serializable thought traces that can be:
    - Written to separate security audit files
    - Streamed to security dashboards
    - Analyzed for attack patterns
    - Used for compliance reporting
    """

    def __init__(self, audit_file: Optional[Path] = None):
        """
        Initialize CoT logger.

        Args:
            audit_file: Optional path to write audit logs (append mode)

        Edge Case: If file cannot be opened, logs to stdout only
        """
        self.audit_file = audit_file
        self._file_handle = None

        if audit_file:
            try:
                # Ensure directory exists
                audit_file.parent.mkdir(parents=True, exist_ok=True)
                self._file_handle = open(audit_file, "a", encoding="utf-8")
            except (IOError, OSError) as e:
                # Fail gracefully - log to stdout but don't crash
                self._log_to_stdout(
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "phase": Phase.ERROR.value,
                        "step_id": "INIT",
                        "reasoning": f"Failed to open audit file {audit_file}: {e}",
                        "verdict": Verdict.ERROR.value,
                    }
                )

    def log_thought(
        self,
        phase: Phase,
        reasoning: str,
        step_id: Optional[str] = None,
        verdict: Verdict = Verdict.PENDING,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Log a structured security thought.

        Args:
            phase: Execution phase (from Phase enum)
            reasoning: Human-readable explanation of the decision
            step_id: Optional identifier for the plan step
            verdict: Security verdict (from Verdict enum)
            metadata: Optional additional context (tool name, hash values, etc.)

        Returns:
            The logged thought as a dictionary

        Example:
            logger.log_thought(
                phase=Phase.VALIDATION,
                step_id="002",
                reasoning="User asked for summary, but tool requests 'rm -rf'. High-risk mismatch.",
                verdict=Verdict.BLOCK
            )
        """
        thought = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "phase": phase.value if isinstance(phase, Phase) else phase,
            "step_id": step_id,
            "reasoning": reasoning,
            "verdict": verdict.value if isinstance(verdict, Verdict) else verdict,
        }

        # Add metadata if provided
        if metadata:
            thought["metadata"] = metadata

        # Remove None values for cleaner output
        thought = {k: v for k, v in thought.items() if v is not None}

        # Output the thought
        self._output(thought)

        return thought

    def _output(self, thought: Dict[str, Any]) -> None:
        """
        Output thought to all configured destinations.

        Edge Case: JSON serialization errors fallback to str()
        """
        try:
            json_line = json.dumps(thought, ensure_ascii=False)
        except (TypeError, ValueError):
            # Fallback for non-serializable objects
            json_line = json.dumps(thought, ensure_ascii=False, default=str)

        # Write to file if available
        if self._file_handle:
            try:
                self._file_handle.write(json_line + "\n")
                self._file_handle.flush()
            except (IOError, OSError):
                # If file write fails, still log to stdout
                pass

        # Always log to stdout for visibility
        self._log_to_stdout(thought)

    def _log_to_stdout(self, thought: Dict[str, Any]) -> None:
        """Output thought to stdout in a readable format."""
        phase = thought.get("phase", "UNKNOWN")
        step = thought.get("step_id", "N/A")
        verdict = thought.get("verdict", "PENDING")
        reasoning = thought.get("reasoning", "No reasoning provided")

        # Format for console readability
        print(f"\n[CoT] {phase} | Step: {step} | Verdict: {verdict}")
        print(f"[CoT] Reasoning: {reasoning}")

        if "metadata" in thought:
            print(f"[CoT] Metadata: {thought['metadata']}")

    def log_integrity_check(
        self, step_id: str, expected_hash: str, actual_hash: str, passed: bool
    ) -> Dict[str, Any]:
        """
        Convenience method for logging integrity check results.

        Args:
            step_id: The step being verified
            expected_hash: Expected Merkle hash
            actual_hash: Actual computed hash
            passed: Whether check passed

        Returns:
            The logged thought
        """
        verdict = Verdict.ALLOW if passed else Verdict.BLOCK
        reasoning = (
            f"Integrity check {'passed' if passed else 'FAILED'}. "
            f"Expected: {expected_hash[:16]}..., Got: {actual_hash[:16]}..."
        )

        return self.log_thought(
            phase=Phase.INTEGRITY_CHECK,
            step_id=step_id,
            reasoning=reasoning,
            verdict=verdict,
            metadata={
                "expected_hash_prefix": expected_hash[:16],
                "actual_hash_prefix": actual_hash[:16],
                "match": passed,
            },
        )

    def log_tool_permission(
        self, step_id: str, tool_name: str, permission_string: str, approved: bool
    ) -> Dict[str, Any]:
        """
        Convenience method for logging tool permission requests.

        Args:
            step_id: The step requesting permission
            tool_name: Name of the tool
            permission_string: High-context description of the action
            approved: Whether permission was granted

        Returns:
            The logged thought
        """
        verdict = Verdict.ALLOW if approved else Verdict.BLOCK

        return self.log_thought(
            phase=Phase.TOOL_PERMISSION,
            step_id=step_id,
            reasoning=f"Tool '{tool_name}' permission request: {permission_string}",
            verdict=verdict,
            metadata={
                "tool": tool_name,
                "action": permission_string[:100] + "..."
                if len(permission_string) > 100
                else permission_string,
            },
        )

    def log_fail_fast(
        self, step_id: str, violation_type: str, details: str
    ) -> Dict[str, Any]:
        """
        Log a fail-fast security violation.

        This is called before the system halts.

        Args:
            step_id: The step where violation occurred
            violation_type: Type of violation (integrity, validation, etc.)
            details: Detailed description

        Returns:
            The logged thought
        """
        return self.log_thought(
            phase=Phase.FAIL_FAST,
            step_id=step_id,
            reasoning=f"FAIL-FAST triggered: {violation_type}. {details}",
            verdict=Verdict.HALT,
            metadata={"violation_type": violation_type, "halt_reason": details},
        )

    def close(self) -> None:
        """Close the audit file handle if open."""
        if self._file_handle:
            try:
                self._file_handle.close()
            except (IOError, OSError):
                pass
            finally:
                self._file_handle = None

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - ensures file is closed."""
        self.close()
        return False  # Don't suppress exceptions
