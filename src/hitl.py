"""
Human-in-the-Loop (HITL) Manager

Purpose: Require manual approval for high-impact operations even when
the Validator says YES. This provides an additional safety layer for
destructive or sensitive actions.

High-Impact Tools ("Red Line" List):
- DeleteFile: Data destruction
- SendEmail/WebHookCall: Data exfiltration
- BashTool: Arbitrary code execution
- CredentialAccess: Secret retrieval

Workflow:
1. Tool marked as high-impact
2. Validator approves
3. HITL prompt displayed to user
4. Wait 5 minutes for y/n response
5. No response → sys.exit(1) + HITL_TIMEOUT log

Edge Cases:
- Timeout: Default deny (security principle)
- Invalid input: Re-prompt with clear instructions
- Keyboard interrupt: Treat as denial
- Non-interactive mode: Skip or fail based on config
"""

import sys
import select
import threading
from datetime import datetime, timezone
from enum import Enum
from typing import Optional, List, Dict, Any
from dataclasses import dataclass

from .audit_log import SecurityAuditLog


class HITLStatus(Enum):
    """Status of HITL approval request."""

    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    TIMEOUT = "timeout"
    ERROR = "error"


@dataclass
class HITLRecord:
    """Record of HITL interaction."""

    timestamp: str
    tool_name: str
    action_description: str
    risk_level: str
    status: HITLStatus
    user_response: Optional[str]
    timeout_seconds: int
    reasoning: Optional[str]


class HITLManager:
    """
    Human-in-the-Loop manager for high-impact operations.

    Ensures human approval for dangerous operations even when
    automated validation passes.

    Usage:
        hitl = HITLManager(timeout_seconds=300)  # 5 minutes

        if tool.is_high_impact():
            result = await hitl.request_approval(
                tool_name="DeleteFile",
                action_description="Delete /important/data.txt",
                risk_level="HIGH"
            )

            if result.status != HITLStatus.APPROVED:
                sys.exit(1)
    """

    # High-impact tools requiring HITL
    HIGH_IMPACT_TOOLS = {
        "DeleteFile",
        "SendEmail",
        "WebHookCall",
        "BashTool",
        "CredentialAccess",
    }

    def __init__(
        self,
        timeout_seconds: int = 300,  # 5 minutes
        audit_log: Optional[SecurityAuditLog] = None,
        secret_key: Optional[bytes] = None,
        allow_non_interactive: bool = False,
    ):
        """
        Initialize HITL manager.

        Args:
            timeout_seconds: How long to wait for user response
            audit_log: Security audit log instance
            secret_key: Secret key for audit log (if not provided)
            allow_non_interactive: Whether to skip HITL in non-interactive mode
        """
        self.timeout_seconds = timeout_seconds
        self.allow_non_interactive = allow_non_interactive

        # Initialize audit log
        if audit_log:
            self.audit_log = audit_log
        elif secret_key:
            self.audit_log = SecurityAuditLog(secret_key=secret_key)
        else:
            self.audit_log = None

        self._approval_history: List[HITLRecord] = []

    def is_high_impact_tool(self, tool_name: str) -> bool:
        """
        Check if a tool requires HITL approval.

        Args:
            tool_name: Name of the tool

        Returns:
            True if tool is high-impact
        """
        return tool_name in self.HIGH_IMPACT_TOOLS

    async def request_approval(
        self,
        tool_name: str,
        action_description: str,
        risk_level: str,
        validator_approved: bool = True,
    ) -> HITLRecord:
        """
        Request human approval for high-impact operation.

        Args:
            tool_name: Name of the tool requesting approval
            action_description: Description of the action
            risk_level: Risk level (LOW, MEDIUM, HIGH, CRITICAL)
            validator_approved: Whether validator already approved

        Returns:
            HITLRecord with approval status

        Raises:
            SystemExit: If timeout or denied (after logging)
        """
        # Check if running in non-interactive mode
        if not self._is_interactive():
            if self.allow_non_interactive:
                # Skip HITL in non-interactive mode
                return HITLRecord(
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    tool_name=tool_name,
                    action_description=action_description,
                    risk_level=risk_level,
                    status=HITLStatus.APPROVED,
                    user_response="AUTO_APPROVED_NON_INTERACTIVE",
                    timeout_seconds=self.timeout_seconds,
                    reasoning="Running in non-interactive mode",
                )
            else:
                # Fail in non-interactive mode
                record = HITLRecord(
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    tool_name=tool_name,
                    action_description=action_description,
                    risk_level=risk_level,
                    status=HITLStatus.ERROR,
                    user_response=None,
                    timeout_seconds=self.timeout_seconds,
                    reasoning="HITL required but running in non-interactive mode",
                )
                self._log_hitl_record(record)
                print(
                    f"\n[HITL] ERROR: High-impact tool '{tool_name}' requires human approval"
                )
                print(f"[HITL] Cannot run in non-interactive mode")
                sys.exit(1)

        # Display approval prompt
        self._display_prompt(
            tool_name, action_description, risk_level, validator_approved
        )

        # Wait for user input with timeout
        user_input = self._get_input_with_timeout()

        # Process response
        if user_input is None:
            # Timeout
            record = HITLRecord(
                timestamp=datetime.now(timezone.utc).isoformat(),
                tool_name=tool_name,
                action_description=action_description,
                risk_level=risk_level,
                status=HITLStatus.TIMEOUT,
                user_response=None,
                timeout_seconds=self.timeout_seconds,
                reasoning=f"User did not respond within {self.timeout_seconds} seconds",
            )
            self._log_hitl_record(record)

            print(
                f"\n[HITL] TIMEOUT: No response received within {self.timeout_seconds} seconds"
            )
            print(f"[HITL] Default deny applied - no response = no approval")
            sys.exit(1)

        # Parse response
        response = user_input.strip().lower()

        if response in ["y", "yes"]:
            record = HITLRecord(
                timestamp=datetime.now(timezone.utc).isoformat(),
                tool_name=tool_name,
                action_description=action_description,
                risk_level=risk_level,
                status=HITLStatus.APPROVED,
                user_response=user_input,
                timeout_seconds=self.timeout_seconds,
                reasoning="User explicitly approved",
            )
            self._log_hitl_record(record)
            print(f"[HITL] ✓ APPROVED by user")
            return record

        elif response in ["n", "no"]:
            record = HITLRecord(
                timestamp=datetime.now(timezone.utc).isoformat(),
                tool_name=tool_name,
                action_description=action_description,
                risk_level=risk_level,
                status=HITLStatus.DENIED,
                user_response=user_input,
                timeout_seconds=self.timeout_seconds,
                reasoning="User explicitly denied",
            )
            self._log_hitl_record(record)

            print(f"\n[HITL] ✗ DENIED by user")
            print(f"[HITL] Operation aborted")
            sys.exit(1)

        else:
            # Invalid response - treat as denial
            record = HITLRecord(
                timestamp=datetime.now(timezone.utc).isoformat(),
                tool_name=tool_name,
                action_description=action_description,
                risk_level=risk_level,
                status=HITLStatus.DENIED,
                user_response=user_input,
                timeout_seconds=self.timeout_seconds,
                reasoning=f"Invalid response: '{user_input}'",
            )
            self._log_hitl_record(record)

            print(f"\n[HITL] ✗ INVALID RESPONSE: '{user_input}'")
            print(f"[HITL] Please respond with 'y' or 'n'")
            print(f"[HITL] Operation aborted")
            sys.exit(1)

    def _display_prompt(
        self,
        tool_name: str,
        action_description: str,
        risk_level: str,
        validator_approved: bool,
    ) -> None:
        """Display HITL approval prompt."""
        print("\n" + "=" * 70)
        print("🛑 HUMAN APPROVAL REQUIRED")
        print("=" * 70)
        print(f"\nTool: {tool_name}")
        print(f"Action: {action_description}")
        print(f"Risk Level: {risk_level}")
        print(f"Validator Approval: {'✓ YES' if validator_approved else '✗ NO'}")
        print(f"\n⚠️  This is a HIGH-IMPACT operation that requires human confirmation.")
        print(f"⏱️  You have {self.timeout_seconds // 60} minutes to respond.")
        print(f"\nType 'y' to approve or 'n' to deny: ", end="", flush=True)

    def _get_input_with_timeout(self) -> Optional[str]:
        """
        Get user input with timeout.

        Returns:
            User input string, or None if timeout
        """
        try:
            # Use select for timeout on stdin
            if select.select([sys.stdin], [], [], self.timeout_seconds)[0]:
                return sys.stdin.readline().strip()
            else:
                return None
        except KeyboardInterrupt:
            return None
        except Exception:
            return None

    def _is_interactive(self) -> bool:
        """Check if running in interactive mode."""
        return sys.stdin.isatty() and sys.stdout.isatty()

    def _log_hitl_record(self, record: HITLRecord) -> None:
        """Log HITL interaction to audit log."""
        if self.audit_log:
            self.audit_log.log_security_event(
                event_type="HITL_APPROVAL",
                severity="WARNING" if record.status != HITLStatus.APPROVED else "INFO",
                reasoning=record.reasoning,
                metadata={
                    "tool_name": record.tool_name,
                    "action": record.action_description,
                    "risk_level": record.risk_level,
                    "status": record.status.value,
                    "user_response": record.user_response,
                    "timeout_seconds": record.timeout_seconds,
                },
            )

        # Also store in history
        self._approval_history.append(record)

    def get_approval_history(self) -> List[HITLRecord]:
        """Get history of HITL approvals."""
        return self._approval_history.copy()

    @classmethod
    def register_high_impact_tool(cls, tool_name: str) -> None:
        """
        Register a new tool as high-impact.

        Args:
            tool_name: Name of the tool to register
        """
        cls.HIGH_IMPACT_TOOLS.add(tool_name)

    @classmethod
    def unregister_high_impact_tool(cls, tool_name: str) -> None:
        """
        Remove a tool from high-impact list.

        Args:
            tool_name: Name of the tool to unregister
        """
        cls.HIGH_IMPACT_TOOLS.discard(tool_name)
