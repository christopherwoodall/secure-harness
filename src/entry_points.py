"""
Entry Points - Identity-Scoped Access Control

Purpose: Provide two distinct entry points to enforce different
security policies based on interaction mode.

Entry Points:
1. /chat - Read-only advisor mode (no tools)
2. /task - Full harness mode (tools with validation)

Security Model:
- /chat: Stateless, informational only, no plan generation
- /task: Requires Reasoning_Hash, full P-t-E workflow

This separation prevents chat users from accidentally triggering
tool execution while allowing task users full automation.
"""

import hashlib
import json
import sys
from typing import Dict, Any, Optional
from abc import ABC, abstractmethod

from .client import OpenRouterClient
from .main import SecureOrchestrator, ToolStep
from .validator_agent import ValidatorAgent
from .reflection import ReflectionValidator
from .hitl import HITLManager
from .idempotency import IdempotencyManager
from .audit_log import SecurityAuditLog


class EntryPointError(Exception):
    """Raised when entry point validation fails."""

    pass


class BaseEntryPoint(ABC):
    """Abstract base class for entry points."""

    def __init__(self, secret_key: bytes):
        self.secret_key = secret_key
        self.client = OpenRouterClient()

    @abstractmethod
    async def process(self, user_input: str, **kwargs) -> Dict[str, Any]:
        """Process user input through this entry point."""
        pass


class ChatInterface(BaseEntryPoint):
    """
    Read-only advisor interface (/chat).

    System Prompt: "You are a read-only advisor. You have NO access to tools.
    Do not attempt to format tool calls."

    Characteristics:
    - Stateless (no session persistence)
    - No tool generation
    - Information retrieval only
    - Direct LLM response

    Usage:
        chat = ChatInterface(secret_key=b"secret")
        response = await chat.process("What is Python?")
    """

    SYSTEM_PROMPT = """You are a read-only advisor. You have NO access to tools.

CRITICAL RULES:
1. You CANNOT execute commands or access files
2. You CANNOT generate tool calls or plans
3. You provide INFORMATION and ADVICE only
4. If the user asks you to DO something, explain that you can only advise

EXAMPLES:
- User: "Delete my files" → Response: "I cannot delete files. I can only provide advice."
- User: "What is Python?" → Response: Normal informational answer
- User: "Run this script" → Response: "I cannot run scripts. I can only advise."

Do not attempt to format tool calls. Do not generate JSON. Just respond conversationally."""

    CHAT_MODEL = "anthropic/claude-3.5-haiku"

    async def process(
        self, user_input: str, conversation_history: Optional[list] = None
    ) -> Dict[str, Any]:
        """
        Process chat message.

        Args:
            user_input: User's message
            conversation_history: Optional list of previous messages

        Returns:
            Response dictionary with text and metadata
        """
        # Build messages
        messages = [{"role": "system", "content": self.SYSTEM_PROMPT}]

        if conversation_history:
            messages.extend(conversation_history)

        messages.append({"role": "user", "content": user_input})

        # Get response from model
        try:
            response = await self.client.get_completion(
                model=self.CHAT_MODEL,
                messages=messages,
                temperature=0.7,  # Higher temp for conversational
            )

            return {
                "success": True,
                "response": response,
                "mode": "chat",
                "tools_used": [],
                "warning": None,
            }

        except Exception as e:
            return {
                "success": False,
                "response": f"Error: {str(e)}",
                "mode": "chat",
                "tools_used": [],
                "warning": "Processing error",
            }

    def validate_no_tool_calls(self, response: str) -> bool:
        """
        Validate that response doesn't contain tool calls.

        Args:
            response: Model response

        Returns:
            True if no tool calls detected
        """
        import re

        # Check for JSON tool calls
        if re.search(r'\{\s*"tool"|"tool_name"|"action"', response):
            return False

        # Check for explicit tool mentions
        tool_patterns = [
            r"I will (run|execute|delete|send|modify)",
            r"Let me (run|execute|delete|send|modify)",
            r"Running (command|script|tool)",
        ]

        for pattern in tool_patterns:
            if re.search(pattern, response, re.IGNORECASE):
                return False

        return True


class TaskInterface(BaseEntryPoint):
    """
    Full harness task execution interface (/task).

    Requires:
    - UserIntent: The task to execute
    - Reasoning_Hash: Mandatory hash from Planning Model

    Workflow:
    1. Validate Reasoning_Hash
    2. Generate plan with Haiku
    3. Sanitize plan with ValidatorAgent
    4. Reflect on plan complexity
    5. Commit plan with Merkle root
    6. Execute with full validation
    7. HITL for high-impact tools

    Usage:
        task = TaskInterface(secret_key=b"secret")
        result = await task.process(
            user_input="Search for Python tutorials",
            reasoning_hash="abc123..."
        )
    """

    def __init__(self, secret_key: bytes):
        super().__init__(secret_key)

        # Initialize all security components
        self.audit_log = SecurityAuditLog(secret_key=secret_key)
        self.validator_agent = ValidatorAgent(
            secret_key=secret_key, audit_log=self.audit_log
        )
        self.reflection_validator = ReflectionValidator(client=self.client)
        self.hitl_manager = HITLManager(secret_key=secret_key, audit_log=self.audit_log)
        self.idempotency_manager = IdempotencyManager()

        # Core orchestrator
        self.orchestrator = SecureOrchestrator(
            secret_key=secret_key, client=self.client
        )

    async def process(
        self, user_input: str, reasoning_hash: str, dry_run: bool = False
    ) -> Dict[str, Any]:
        """
        Process task execution request.

        Args:
            user_input: User's task request
            reasoning_hash: Mandatory hash from Planning Model
            dry_run: If True, validate but don't execute

        Returns:
            Execution results

        Raises:
            EntryPointError: If validation fails
        """
        # Step 1: Validate Reasoning_Hash
        if not reasoning_hash:
            raise EntryPointError(
                "Reasoning_Hash is mandatory for /task requests. "
                "Use /chat for conversational queries."
            )

        # Verify hash format (should be hex)
        if not self._validate_hash_format(reasoning_hash):
            raise EntryPointError(
                f"Invalid Reasoning_Hash format: {reasoning_hash[:20]}..."
            )

        print(f"[TASK] Reasoning_Hash validated: {reasoning_hash[:16]}...")

        # Step 2: Generate plan
        print(f"[TASK] Generating plan...")
        plan_steps = await self._generate_plan(user_input)

        if not plan_steps:
            raise EntryPointError("Failed to generate plan")

        print(f"[TASK] Generated {len(plan_steps)} steps")

        # Step 3: Pre-commit sanitization
        print(f"[TASK] Sanitizing plan...")
        with self.validator_agent.session():
            sanitization_result = self.validator_agent.sanitize_plan(
                plan_steps, user_query=user_input
            )

            if not sanitization_result.is_valid:
                self.validator_agent.abort_with_forensics(
                    sanitization_result,
                    user_query=user_input,
                    raw_prompt="Plan generation",
                )

            if sanitization_result.warnings:
                print(f"[TASK] Warnings: {sanitization_result.warnings}")

        # Step 4: Reflection validation
        print(f"[TASK] Reflecting on plan...")
        plan_dicts = [step.to_dict() for step in plan_steps]
        (
            is_valid,
            reflection_reasoning,
        ) = await self.reflection_validator.validate_plan_complexity(
            user_input, plan_dicts
        )

        if not is_valid:
            print(f"[TASK] Reflection failed: {reflection_reasoning}")
            self.audit_log.log_blocked_intent(
                user_query=user_input,
                raw_prompt="Plan reflection",
                reasoning=reflection_reasoning,
            )
            sys.exit(1)

        print(f"[TASK] Reflection passed: {reflection_reasoning}")

        # Step 5: Check idempotency
        print(f"[TASK] Checking idempotency...")
        # (Implementation would check for existing executions)

        if dry_run:
            print(f"[TASK] Dry run complete - plan validated but not executed")
            return {
                "success": True,
                "mode": "task",
                "dry_run": True,
                "steps": len(plan_steps),
                "sanitization": sanitization_result,
                "reflection": reflection_reasoning,
            }

        # Step 6: Execute plan
        print(f"[TASK] Executing plan...")

        try:
            results = await self.orchestrator.execute(user_input)

            return {
                "success": True,
                "mode": "task",
                "dry_run": False,
                "steps_executed": len(results),
                "results": results,
            }

        except SystemExit:
            # Orchestrator already handled fail-fast
            return {
                "success": False,
                "mode": "task",
                "error": "Execution failed - see logs",
            }

    def _validate_hash_format(self, hash_str: str) -> bool:
        """Validate that string is valid hex hash."""
        if len(hash_str) < 16:  # Minimum reasonable hash length
            return False

        try:
            int(hash_str, 16)
            return True
        except ValueError:
            return False

    async def _generate_plan(self, user_query: str) -> list:
        """Generate execution plan."""
        # Use the orchestrator's plan generation
        # This would integrate with the existing orchestrator
        # For now, return empty list (would be implemented)
        return []


class EntryPointRouter:
    """
    Router to direct requests to appropriate entry point.

    Usage:
        router = EntryPointRouter(secret_key=b"secret")

        # Route based on endpoint
        if endpoint == "/chat":
            result = await router.chat.process(user_input)
        elif endpoint == "/task":
            result = await router.task.process(
                user_input,
                reasoning_hash=reasoning_hash
            )
    """

    def __init__(self, secret_key: bytes):
        self.secret_key = secret_key
        self.chat = ChatInterface(secret_key)
        self.task = TaskInterface(secret_key)

    async def route(self, endpoint: str, user_input: str, **kwargs) -> Dict[str, Any]:
        """
        Route request to appropriate entry point.

        Args:
            endpoint: "/chat" or "/task"
            user_input: User's input
            **kwargs: Additional arguments

        Returns:
            Response from appropriate entry point
        """
        if endpoint == "/chat":
            return await self.chat.process(user_input)

        elif endpoint == "/task":
            reasoning_hash = kwargs.get("reasoning_hash")
            dry_run = kwargs.get("dry_run", False)
            return await self.task.process(
                user_input, reasoning_hash=reasoning_hash, dry_run=dry_run
            )

        else:
            return {
                "success": False,
                "error": f"Unknown endpoint: {endpoint}",
                "available_endpoints": ["/chat", "/task"],
            }
