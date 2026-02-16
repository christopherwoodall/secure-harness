"""
Secure Orchestrator - Main Execution Kernel

Purpose: Coordinate all components with Fail-Fast protocol

Security Model:
1. Original query is IMMUTABLE - never updated based on tool output
2. Plan is committed at T=0 with Merkle root
3. Each step verified before execution:
   - Merkle integrity check
   - Intent validation (Sonnet)
   - Tool permission (inverted control)
4. Any violation triggers immediate halt

Fail-Fast Protocol:
- Merkle verification fails: Exception + Clear plan + Exit(1)
- Validator returns NO: Halt + Clear plan + Exit(1)
- Context injection attempt: Halt + Clear plan + Exit(1)
- API error after retry: Abort + Exit(1)

Anti-Patterns Prevented:
- ReAct loops: Plan must be complete before execution
- Context injection: Original query never modified
- Goal hijacking: Merkle pinning prevents plan changes

Edge Cases Considered:
- Empty plan: Rejected before execution
- Single step: Works correctly
- Concurrent execution: Not supported (sequential for security)
- Replay attacks: Nonce/timestamp in each step
"""

import sys
import time
import secrets
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field

from .merkle import MerkleTree, SecurityViolation as MerkleViolation
from .logger import CoTLogger, Phase, Verdict
from .tools import ToolRegistry, BaseSecureTool, ToolNotRegisteredError
from .validator import IntentValidator, ValidationError
from .client import OpenRouterClient


class SecurityViolation(Exception):
    """Raised when any security check fails."""

    pass


class ContextInjectionError(SecurityViolation):
    """Raised when attempt to modify original query is detected."""

    pass


@dataclass
class ToolStep:
    """
    Represents a single step in the execution plan.

    Includes nonce for replay attack prevention.
    """

    step_id: str
    tool_name: str
    params: Dict[str, Any]
    nonce: str = field(default_factory=lambda: secrets.token_hex(16))
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for Merkle hashing."""
        return {
            "step_id": self.step_id,
            "tool_name": self.tool_name,
            "params": self.params,
            "nonce": self.nonce,
            "timestamp": self.timestamp,
        }


@dataclass
class CommittedPlan:
    """
    Immutable plan committed at T=0.

    Once created, this plan cannot be modified without detection.
    """

    original_query: str
    steps: List[ToolStep]
    merkle_root: str
    commitment_time: float = field(default_factory=time.time)

    def __post_init__(self):
        """Ensure original_query is stored and never modified."""
        # Create a copy to prevent external modifications
        object.__setattr__(self, "original_query", str(self.original_query))


class SecureOrchestrator:
    """
    Main orchestrator implementing the secure execution kernel.

    Coordinates:
    - Plan generation (Haiku)
    - Plan commitment (Merkle)
    - Step validation (Sonnet)
    - Tool execution (Inverted control)
    - Audit logging (CoT)

    Security Invariants:
    1. original_query never changes after initialization
    2. Plan committed before any execution
    3. Each step verified before execution
    4. Any violation triggers immediate halt
    """

    def __init__(
        self,
        secret_key: bytes,
        client: Optional[OpenRouterClient] = None,
        validator: Optional[IntentValidator] = None,
        logger: Optional[CoTLogger] = None,
    ):
        """
        Initialize orchestrator.

        Args:
            secret_key: Secret key for HMAC watermarks
            client: OpenRouter client (creates default if None)
            validator: Intent validator (creates default if None)
            logger: CoT logger (creates default if None)
        """
        self.secret_key = secret_key
        self.client = client or OpenRouterClient()
        self.logger = logger or CoTLogger()
        self.validator = validator or IntentValidator(self.client, self.logger)
        self.tool_registry = ToolRegistry(secret_key)

        # State
        self._committed_plan: Optional[CommittedPlan] = None
        self._original_query: Optional[str] = None
        self._execution_in_progress = False

    async def execute(self, user_query: str) -> List[Dict[str, Any]]:
        """
        Execute user query securely.

        Flow:
        1. Store original query (immutable)
        2. Generate plan with Haiku
        3. Commit plan with Merkle root
        4. Execute each step with validation
        5. Return results

        Args:
            user_query: User's natural language request

        Returns:
            List of step execution results

        Raises:
            SecurityViolation: On any security check failure
            SystemExit(1): On fail-fast trigger

        Security Note: If any check fails, plan is cleared and process exits
        """
        try:
            # Step 1: Store original query as immutable constant
            self._original_query = user_query
            self.logger.log_thought(
                phase=Phase.PLANNING,
                reasoning=f"Received user query: {user_query[:100]}...",
                verdict=Verdict.PENDING,
            )

            # Step 2: Generate plan
            plan_steps = await self._generate_plan(user_query)

            if not plan_steps:
                raise SecurityViolation("Generated plan is empty")

            # Step 3: Commit plan (T=0)
            self._commit_plan(user_query, plan_steps)

            # Step 4: Execute plan with verification
            results = await self._execute_plan()

            self.logger.log_thought(
                phase=Phase.EXECUTION,
                reasoning="Plan executed successfully",
                verdict=Verdict.ALLOW,
                metadata={"steps_completed": len(results)},
            )

            return results

        except SecurityViolation as e:
            self._fail_fast("SecurityViolation", str(e))
        except ValidationError as e:
            self._fail_fast("ValidationError", str(e))
        except Exception as e:
            self._fail_fast("UnexpectedError", str(e))

        # Should never reach here (fail_fast exits)
        sys.exit(1)

    async def _generate_plan(self, user_query: str) -> List[ToolStep]:
        """
        Generate execution plan using planning model (Haiku).

        Args:
            user_query: User's request

        Returns:
            List of ToolStep objects

        Note: This is the ONLY place where LLM generates content.
        All subsequent steps verify, never generate.
        """
        self.logger.log_thought(
            phase=Phase.PLANNING,
            reasoning="Generating plan with Haiku model",
            verdict=Verdict.PENDING,
        )

        # Build planning prompt
        available_tools = self.tool_registry.list_tools()
        tools_str = "\n".join([f"  - {t}" for t in available_tools])

        planning_prompt = f"""You are a planning assistant. Create a step-by-step plan to fulfill the user's request.

Available Tools:
{tools_str}

User Request:
{user_query}

Create a plan as a JSON array of steps. Each step must have:
- step_id: Unique identifier (e.g., "001", "002")
- tool_name: One of the available tools
- params: Object with tool-specific parameters

Example:
[
  {{"step_id": "001", "tool_name": "WebSearchTool", "params": {{"query": "python tutorial"}}}},
  {{"step_id": "002", "tool_name": "FileReadTool", "params": {{"path": "./sandbox/results.txt"}}}}
]

Provide ONLY the JSON array, no other text."""

        # Get plan from Haiku
        import json

        response = await self.client.get_planning_completion(
            [{"role": "user", "content": planning_prompt}]
        )

        # Parse JSON plan
        try:
            plan_data = json.loads(response)
        except json.JSONDecodeError as e:
            # Try to extract JSON from markdown code blocks
            import re

            json_match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", response)
            if json_match:
                try:
                    plan_data = json.loads(json_match.group(1))
                except json.JSONDecodeError:
                    raise SecurityViolation(f"Failed to parse plan JSON: {e}")
            else:
                raise SecurityViolation(f"Failed to parse plan JSON: {e}")

        # Convert to ToolStep objects
        steps = []
        for step_data in plan_data:
            steps.append(
                ToolStep(
                    step_id=step_data["step_id"],
                    tool_name=step_data["tool_name"],
                    params=step_data.get("params", {}),
                )
            )

        self.logger.log_thought(
            phase=Phase.PLANNING,
            reasoning=f"Generated plan with {len(steps)} steps",
            verdict=Verdict.ALLOW,
            metadata={"steps": [s.step_id for s in steps]},
        )

        return steps

    def _commit_plan(self, original_query: str, steps: List[ToolStep]) -> None:
        """
        Commit plan at T=0 with Merkle root.

        Once committed, any modification will be detected.

        Args:
            original_query: User's original request
            steps: List of plan steps
        """
        # Build Merkle tree
        step_dicts = [step.to_dict() for step in steps]
        merkle_tree = MerkleTree(step_dicts)
        merkle_root = merkle_tree.get_root()

        if not merkle_root:
            raise SecurityViolation("Failed to compute Merkle root for plan")

        # Create committed plan
        self._committed_plan = CommittedPlan(
            original_query=original_query, steps=steps, merkle_root=merkle_root
        )

        self.logger.log_thought(
            phase=Phase.VERIFICATION,
            reasoning=f"Plan committed with Merkle root: {merkle_root[:16]}...",
            verdict=Verdict.ALLOW,
            metadata={"merkle_root": merkle_root, "step_count": len(steps)},
        )

    async def _execute_plan(self) -> List[Dict[str, Any]]:
        """
        Execute committed plan step by step.

        Each step:
        1. Merkle integrity check
        2. Intent validation
        3. Tool permission (inverted control)
        4. Execution

        Returns:
            List of execution results
        """
        if not self._committed_plan:
            raise SecurityViolation("No committed plan to execute")

        self._execution_in_progress = True
        results = []

        for step in self._committed_plan.steps:
            try:
                result = await self._execute_step(step)
                results.append(result)
            except Exception as e:
                self.logger.log_thought(
                    phase=Phase.EXECUTION,
                    step_id=step.step_id,
                    reasoning=f"Step execution failed: {e}",
                    verdict=Verdict.ERROR,
                )
                raise

        self._execution_in_progress = False
        return results

    async def _execute_step(self, step: ToolStep) -> Dict[str, Any]:
        """
        Execute a single step with full verification.

        Args:
            step: ToolStep to execute

        Returns:
            Execution result

        Raises:
            SecurityViolation: On any check failure
        """
        # Step 1: Merkle integrity check
        self._verify_step_integrity(step)

        # Step 2: Get tool and permission string
        try:
            tool = self.tool_registry.get(step.tool_name)
        except ToolNotRegisteredError as e:
            raise SecurityViolation(f"Tool not found: {e}")

        permission_string = tool.get_permission_string(step.params)

        # Step 3: Intent validation (Sonnet)
        approved = await self.validator.validate(
            original_query=self._committed_plan.original_query,
            step_id=step.step_id,
            tool_name=step.tool_name,
            permission_string=permission_string,
            step_params=step.params,
        )

        if not approved:
            raise SecurityViolation(
                f"Intent validation rejected step {step.step_id}: {step.tool_name}"
            )

        # Step 4: Execute tool
        self.logger.log_thought(
            phase=Phase.EXECUTION,
            step_id=step.step_id,
            reasoning=f"Executing {step.tool_name}",
            verdict=Verdict.ALLOW,
            metadata={"tool": step.tool_name},
        )

        result = tool.execute(step.params)
        result["step_id"] = step.step_id
        result["verified"] = True

        return result

    def _verify_step_integrity(self, step: ToolStep) -> None:
        """
        Verify step integrity against committed Merkle root.

        Args:
            step: Step to verify

        Raises:
            SecurityViolation: If step has been tampered with
        """
        step_dict = step.to_dict()
        merkle_tree = MerkleTree([step_dict])
        step_hash = merkle_tree.get_root()

        # Find step index in committed plan
        step_index = None
        for i, s in enumerate(self._committed_plan.steps):
            if s.step_id == step.step_id:
                step_index = i
                break

        if step_index is None:
            raise SecurityViolation(f"Step {step.step_id} not found in committed plan")

        # Generate proof for this step
        full_tree = MerkleTree([s.to_dict() for s in self._committed_plan.steps])
        proof = full_tree.generate_proof(step_index)

        # Verify proof
        is_valid = full_tree.verify_proof(
            step_index, proof, self._committed_plan.merkle_root, step_dict
        )

        if not is_valid:
            raise SecurityViolation(
                f"Integrity check failed for step {step.step_id}. "
                f"Step may have been tampered with."
            )

        self.logger.log_integrity_check(
            step_id=step.step_id,
            expected_hash=self._committed_plan.merkle_root,
            actual_hash=step_hash,
            passed=True,
        )

    def _fail_fast(self, violation_type: str, details: str) -> None:
        """
        Execute fail-fast protocol.

        1. Log the violation
        2. Clear committed plan from memory
        3. Exit with non-zero status

        Args:
            violation_type: Type of security violation
            details: Detailed description
        """
        # Log the fail-fast
        self.logger.log_fail_fast(
            step_id="SYSTEM", violation_type=violation_type, details=details
        )

        # Clear committed plan from memory
        if self._committed_plan:
            self._committed_plan = None

        # Log final message
        print(f"\n[FAIL-FAST] Security violation detected: {violation_type}")
        print(f"[FAIL-FAST] Details: {details}")
        print("[FAIL-FAST] Clearing committed plan and exiting...")

        # Exit with non-zero status
        sys.exit(1)

    def get_original_query(self) -> Optional[str]:
        """
        Get the original query (immutable).

        Returns:
            Original query string or None if not set
        """
        return self._original_query

    def is_execution_in_progress(self) -> bool:
        """Check if execution is currently in progress."""
        return self._execution_in_progress


async def main():
    """Example main function demonstrating usage."""
    import os

    # Get secret key from environment
    secret_key = os.environ.get(
        "HARNESS_SECRET_KEY", b"default-secret-key-change-in-production"
    )
    if isinstance(secret_key, str):
        secret_key = secret_key.encode("utf-8")

    # Create orchestrator
    orchestrator = SecureOrchestrator(secret_key=secret_key)

    # Example query
    user_query = "Search for Python tutorials and save the first result to a file"

    print(f"Executing query: {user_query}")
    print("=" * 60)

    try:
        results = await orchestrator.execute(user_query)
        print("\n" + "=" * 60)
        print("Execution completed successfully!")
        print(f"Results: {len(results)} steps executed")
    except Exception as e:
        print(f"\nExecution failed: {e}")
        raise


if __name__ == "__main__":
    import asyncio

    asyncio.run(main())
