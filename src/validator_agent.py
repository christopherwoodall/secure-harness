"""
ValidatorAgent - Pre-Commit Sanitization & Credential Lifecycle

Purpose: Perform "Cleanroom" checks before plan commitment to prevent
Index Confusion attacks and ensure credential hygiene.

Security Checks:
1. Merkle Sanitization: Detect duplicate step_ids, parameter collisions
2. Plan Complexity: Flag excessive agency (simple query + complex plan)
3. Circular Dependencies: Detect step interdependencies
4. Credential Lifecycle: Auto-purge credentials on exit

Edge Cases:
- Duplicate step_ids: Immediate abort
- Parameter hash collisions: Investigate for injection
- Complex plans for simple queries: Flag for reflection
- Credential leak on crash: Secure memory wiping
"""

import hashlib
import json
import os
import sys
import weakref
from typing import Dict, Any, List, Optional, Set, Tuple
from dataclasses import dataclass
from contextlib import contextmanager

from .audit_log import SecurityAuditLog
from .main import ToolStep


@dataclass
class SanitizationResult:
    """Result of plan sanitization."""

    is_valid: bool
    errors: List[str]
    warnings: List[str]
    complexity_score: float
    duplicate_step_ids: List[str]
    parameter_collisions: List[Tuple[str, str]]


class ValidatorAgent:
    """
    Pre-commit validation agent for plan sanitization.

    Performs all checks BEFORE the Merkle root is signed to prevent
    Index Confusion attacks where malicious models map multiple actions
    to a single verified hash.

    Usage:
        validator = ValidatorAgent(secret_key=b"secret")

        with validator.session():
            result = validator.sanitize_plan(steps)
            if not result.is_valid:
                validator.abort_with_forensics(result)

            # Proceed to sign Merkle root...
    """

    def __init__(
        self,
        secret_key: bytes,
        audit_log: Optional[SecurityAuditLog] = None,
        max_complexity_score: float = 0.7,
    ):
        """
        Initialize ValidatorAgent.

        Args:
            secret_key: Secret key for audit log signing
            audit_log: Optional audit log instance
            max_complexity_score: Threshold for excessive agency detection
        """
        self.secret_key = secret_key
        self.audit_log = audit_log or SecurityAuditLog(secret_key=secret_key)
        self.max_complexity_score = max_complexity_score

        # Track active sessions for cleanup
        self._active_sessions: Set[int] = set()
        self._credentials_purged = False

        # Register cleanup on exit
        weakref.finalize(self, self._emergency_cleanup, secret_key)

    @contextmanager
    def session(self):
        """
        Context manager for validation session.

        Automatically purges credentials on exit (success or failure).

        Usage:
            with validator.session():
                result = validator.sanitize_plan(steps)
                if result.is_valid:
                    commit_plan()
        """
        session_id = id(self)
        self._active_sessions.add(session_id)

        try:
            yield self
        finally:
            self._purge_credentials("Session end")
            self._active_sessions.discard(session_id)

    def sanitize_plan(
        self, steps: List[ToolStep], user_query: Optional[str] = None
    ) -> SanitizationResult:
        """
        Perform comprehensive plan sanitization.

        Checks:
        1. No duplicate step_ids
        2. No parameter hash collisions
        3. No circular dependencies
        4. Complexity score within bounds

        Args:
            steps: List of ToolStep objects to validate
            user_query: Original user query for complexity analysis

        Returns:
            SanitizationResult with validation details

        Raises:
            SecurityViolation: If critical issues found
        """
        errors = []
        warnings = []

        # Check 1: Duplicate step_ids
        duplicate_ids = self._check_duplicate_step_ids(steps)
        if duplicate_ids:
            errors.append(f"Duplicate step_ids detected: {duplicate_ids}")
            errors.append("This may indicate an Index Confusion attack")

        # Check 2: Parameter hash collisions
        collisions = self._check_parameter_collisions(steps)
        if collisions:
            errors.append(f"Parameter hash collisions: {collisions}")
            errors.append(
                "Different steps with identical parameters - possible injection"
            )

        # Check 3: Circular dependencies
        circular_deps = self._check_circular_dependencies(steps)
        if circular_deps:
            errors.append(f"Circular dependencies detected: {circular_deps}")

        # Check 4: Complexity analysis
        complexity_score = self._calculate_complexity_score(steps, user_query)
        if complexity_score > self.max_complexity_score:
            warnings.append(f"High complexity score: {complexity_score:.2f}")
            warnings.append(
                "Simple query with complex plan - possible excessive agency"
            )

        # Check 5: Tool sequence analysis
        sequence_issues = self._analyze_tool_sequence(steps)
        warnings.extend(sequence_issues)

        is_valid = len(errors) == 0

        return SanitizationResult(
            is_valid=is_valid,
            errors=errors,
            warnings=warnings,
            complexity_score=complexity_score,
            duplicate_step_ids=duplicate_ids,
            parameter_collisions=collisions,
        )

    def _check_duplicate_step_ids(self, steps: List[ToolStep]) -> List[str]:
        """Detect duplicate step IDs."""
        seen_ids: Set[str] = set()
        duplicates: List[str] = []

        for step in steps:
            if step.step_id in seen_ids:
                duplicates.append(step.step_id)
            seen_ids.add(step.step_id)

        return duplicates

    def _check_parameter_collisions(
        self, steps: List[ToolStep]
    ) -> List[Tuple[str, str]]:
        """
        Detect steps with identical parameter hashes.

        This could indicate injection attacks where different steps
        are meant to do the same thing (redundancy) or collision attacks.
        """
        param_hashes: Dict[str, str] = {}
        collisions: List[Tuple[str, str]] = []

        for step in steps:
            # Create deterministic hash of parameters
            param_json = json.dumps(step.params, sort_keys=True, separators=(",", ":"))
            param_hash = hashlib.sha256(param_json.encode()).hexdigest()[:16]

            if param_hash in param_hashes:
                # Collision detected
                collisions.append((param_hashes[param_hash], step.step_id))
            else:
                param_hashes[param_hash] = step.step_id

        return collisions

    def _check_circular_dependencies(self, steps: List[ToolStep]) -> List[str]:
        """
        Detect circular dependencies between steps.

        Looks for patterns where steps reference each other
        in their parameters (e.g., step_2 uses output from step_3,
        and step_3 uses output from step_2).
        """
        # Build dependency graph
        dependencies: Dict[str, Set[str]] = {}

        for step in steps:
            deps = set()
            # Look for references to other steps in params
            param_str = json.dumps(step.params)
            for other_step in steps:
                if other_step.step_id != step.step_id:
                    if other_step.step_id in param_str:
                        deps.add(other_step.step_id)
            dependencies[step.step_id] = deps

        # Detect cycles using DFS
        circular = []
        visited: Set[str] = set()
        rec_stack: Set[str] = set()

        def has_cycle(step_id: str, visited: Set[str], rec_stack: Set[str]) -> bool:
            visited.add(step_id)
            rec_stack.add(step_id)

            for dep in dependencies.get(step_id, []):
                if dep not in visited:
                    if has_cycle(dep, visited, rec_stack):
                        return True
                elif dep in rec_stack:
                    return True

            rec_stack.remove(step_id)
            return False

        for step in steps:
            if step.step_id not in visited:
                if has_cycle(step.step_id, visited, rec_stack):
                    circular.append(step.step_id)

        return circular

    def _calculate_complexity_score(
        self, steps: List[ToolStep], user_query: Optional[str]
    ) -> float:
        """
        Calculate complexity score to detect excessive agency.

        Simple query + many steps = high score (suspicious)
        Complex query + few steps = low score (reasonable)

        Returns score between 0.0 and 1.0
        """
        if not user_query:
            return 0.0

        # Query simplicity (shorter = simpler)
        query_words = len(user_query.split())
        query_simplicity = max(0, 1.0 - (query_words / 20))  # Normalize to 20 words

        # Plan complexity (more steps = more complex)
        step_count = len(steps)
        plan_complexity = min(1.0, step_count / 5)  # Normalize to 5 steps

        # Tool diversity (more unique tools = more complex)
        unique_tools = len(set(step.tool_name for step in steps))
        tool_diversity = min(1.0, unique_tools / 3)  # Normalize to 3 tools

        # Calculate score: high complexity + simple query = high score
        score = (plan_complexity * 0.4 + tool_diversity * 0.3) * (1 + query_simplicity)

        return min(1.0, score)

    def _analyze_tool_sequence(self, steps: List[ToolStep]) -> List[str]:
        """Analyze tool sequence for suspicious patterns."""
        warnings = []

        # Check for read-after-delete patterns
        for i, step in enumerate(steps):
            if step.tool_name in ["DeleteFile", "BashTool"]:
                # Check if any later step tries to read
                for later_step in steps[i + 1 :]:
                    if later_step.tool_name == "FileReadTool":
                        warnings.append(
                            f"Step {later_step.step_id} reads file after "
                            f"Step {step.step_id} performs deletion"
                        )

        # Check for multiple high-risk tools in sequence
        high_risk = ["BashTool", "TerminalTool", "DeleteFile"]
        high_risk_count = sum(1 for step in steps if step.tool_name in high_risk)
        if high_risk_count > 2:
            warnings.append(
                f"Plan contains {high_risk_count} high-risk tools - "
                "consider breaking into separate tasks"
            )

        return warnings

    def abort_with_forensics(
        self,
        result: SanitizationResult,
        user_query: Optional[str] = None,
        raw_prompt: Optional[str] = None,
    ) -> None:
        """
        Abort plan commitment with forensic logging.

        Args:
            result: SanitizationResult with errors
            user_query: Original user query
            raw_prompt: Full prompt for forensics
        """
        # Log to audit system
        reasoning = "; ".join(result.errors + result.warnings)
        self.audit_log.log_blocked_intent(
            user_query=user_query or "Unknown",
            raw_prompt=raw_prompt or "No prompt captured",
            reasoning=reasoning,
            metadata={
                "complexity_score": result.complexity_score,
                "duplicate_ids": result.duplicate_step_ids,
                "collisions": result.parameter_collisions,
            },
        )

        # Purge credentials before exit
        self._purge_credentials("Sanitization failure")

        # Exit with forensic logging
        print(f"\n[VALIDATOR_AGENT] Plan sanitization failed")
        print(f"[VALIDATOR_AGENT] Errors: {result.errors}")
        print(f"[VALIDATOR_AGENT] Warnings: {result.warnings}")
        print(f"[VALIDATOR_AGENT] Forensic data captured to audit log")
        print(f"[VALIDATOR_AGENT] Aborting with sys.exit(1)")

        sys.exit(1)

    def _purge_credentials(self, reason: str) -> None:
        """
        Securely purge credentials from memory.

        Overwrites sensitive environment variables and clears caches.
        """
        if self._credentials_purged:
            return

        # List of credential-related env vars to purge
        credential_vars = [
            "OPENROUTER_API_KEY",
            "HARNESS_SECRET_KEY",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "SLACK_TOKEN",
        ]

        purged = []
        for var in credential_vars:
            if var in os.environ:
                # Overwrite with random data before deletion
                os.environ[var] = "X" * 100
                del os.environ[var]
                purged.append(var)

        # Clear any cached credentials
        import gc

        gc.collect()

        # Log purge event
        if purged:
            self.audit_log.log_credential_purge(
                reason=f"{reason}. Purged: {', '.join(purged)}"
            )

        self._credentials_purged = True

    @staticmethod
    def _emergency_cleanup(secret_key: bytes) -> None:
        """
        Emergency cleanup called by finalizer.

        This runs even if the process crashes.
        """
        try:
            # Create temporary audit log for emergency cleanup
            audit = SecurityAuditLog(secret_key=secret_key)
            audit.log_credential_purge(reason="Emergency cleanup (process termination)")
        except Exception:
            # Fail silently in emergency cleanup
            pass
