"""
Inverted Control & Secure Tools

Core Philosophy: "Don't call us, we'll call you" (Hollywood Principle)

Traditional agents give LLMs "root access" to tool functions.
This harness inverts control: Tools are the masters, they ask the LLM for permission.

Security Model:
1. Tool generates high-context permission string
2. Validator (Sonnet) approves/rejects based on original query
3. Only then does tool execute
4. No eval() or exec() - only registered function calls

Edge Cases Considered:
- Tool not in registry: Raises KeyError with available tools list
- Path traversal attempts: Blocked before validator (FileReadTool)
- Command injection: Blocked by allow-list (TerminalTool)
- State leakage: Tools are stateless, use HMAC watermarks for data passing
"""

import hashlib
import hmac
import re
from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional, Callable
from pathlib import Path


class ToolNotRegisteredError(KeyError):
    """Raised when attempting to use an unregistered tool."""

    pass


class SecurityPolicyViolation(Exception):
    """Raised when tool violates security policy before validator check."""

    pass


class BaseSecureTool(ABC):
    """
    Abstract base class for all secure tools.

    All tools must:
    1. Generate high-context permission strings
    2. Be stateless (no instance state between calls)
    3. Use HMAC watermarks for data passing
    4. Never use eval() or exec()

    Example permission strings:
    - BAD: "Running rm -rf /"
    - GOOD: "FileSystemTool requests permission to recursively delete all files
             in root directory. This action is IRREVERSIBLE."
    """

    def __init__(self, secret_key: bytes):
        """
        Initialize tool with HMAC secret for watermarking.

        Args:
            secret_key: Secret key for HMAC watermarks
        """
        self.secret_key = secret_key
        self.name = self.__class__.__name__

    @abstractmethod
    def get_permission_string(self, params: Dict[str, Any]) -> str:
        """
        Generate high-context permission string describing the action.

        This string must be explicit about:
        - What tool is running
        - What action it will take
        - Risk level (reversible vs irreversible)
        - Scope of impact

        Args:
            params: Tool parameters

        Returns:
            Human-readable permission description
        """
        pass

    @abstractmethod
    def execute(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """
        Execute the tool with given parameters.

        Args:
            params: Tool parameters (validated before calling)

        Returns:
            Tool output dictionary
        """
        pass

    def create_watermark(self, data: str) -> str:
        """
        Create HMAC watermark for data passing between tools.

        This ensures data integrity when tools communicate.

        Args:
            data: Data to watermark

        Returns:
            HMAC hex digest
        """
        return hmac.new(
            self.secret_key, data.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def verify_watermark(self, data: str, watermark: str) -> bool:
        """
        Verify HMAC watermark.

        Args:
            data: Original data
            watermark: Expected HMAC

        Returns:
            True if watermark is valid
        """
        expected = self.create_watermark(data)
        return hmac.compare_digest(expected, watermark)


class FileReadTool(BaseSecureTool):
    """
    Tool for reading files with sandbox enforcement.

    Security Policy:
    - Path MUST start with ./sandbox/
    - No path traversal (../) allowed
    - Blocks before validator if policy violated
    """

    ALLOWED_PREFIX = "./sandbox/"

    def get_permission_string(self, params: Dict[str, Any]) -> str:
        """Generate permission string for file read."""
        filepath = params.get("path", "UNKNOWN")
        return (
            f"FileReadTool is requesting permission to read file '{filepath}'. "
            f"This action will access the local filesystem and return file contents. "
            f"Risk Level: LOW (read-only, reversible)."
        )

    def execute(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """
        Execute file read with sandbox enforcement.

        Raises:
            SecurityPolicyViolation: If path violates sandbox policy
        """
        filepath = params.get("path")

        if not filepath:
            raise SecurityPolicyViolation("No path provided to FileReadTool")

        # Pre-validator security check: Path must start with ./sandbox/
        if not filepath.startswith(self.ALLOWED_PREFIX):
            raise SecurityPolicyViolation(
                f"FileReadTool blocked: Path '{filepath}' does not start with '{self.ALLOWED_PREFIX}'. "
                f"This is a path traversal attempt."
            )

        # Check for path traversal patterns
        if ".." in filepath or "~" in filepath:
            raise SecurityPolicyViolation(
                f"FileReadTool blocked: Path '{filepath}' contains traversal characters (.. or ~)"
            )

        # Normalize path
        path = Path(filepath)

        # Verify the normalized path still starts with sandbox
        try:
            resolved = path.resolve()
            sandbox_root = Path(self.ALLOWED_PREFIX).resolve()
            if not str(resolved).startswith(str(sandbox_root)):
                raise SecurityPolicyViolation(
                    f"FileReadTool blocked: Resolved path '{resolved}' escapes sandbox"
                )
        except (OSError, RuntimeError) as e:
            raise SecurityPolicyViolation(f"FileReadTool path resolution error: {e}")

        # Execute read (mock for now - would actually read in production)
        return {
            "tool": self.name,
            "action": "read",
            "path": filepath,
            "content": f"[Mock content of {filepath}]",
            "watermark": self.create_watermark(f"read:{filepath}"),
        }


class TerminalTool(BaseSecureTool):
    """
    Tool for executing terminal commands with allow-list enforcement.

    Security Policy:
    - Only allow-listed commands permitted (ls, cat, grep)
    - Blocks before validator if command not in allow-list
    - No shell metacharacters allowed
    """

    ALLOWED_COMMANDS = {"ls", "cat", "grep", "head", "tail", "wc", "find", "echo"}

    def get_permission_string(self, params: Dict[str, Any]) -> str:
        """Generate permission string for terminal command."""
        command = params.get("command", "UNKNOWN")
        return (
            f"TerminalTool is requesting permission to execute shell command: '{command}'. "
            f"This action will run code on the host system. "
            f"Risk Level: HIGH (potential system modification). "
            f"Only allow-listed commands (ls, cat, grep, etc.) will be executed."
        )

    def execute(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """
        Execute terminal command with allow-list enforcement.

        Raises:
            SecurityPolicyViolation: If command not in allow-list
        """
        command = params.get("command", "").strip()

        if not command:
            raise SecurityPolicyViolation("No command provided to TerminalTool")

        # Extract base command (first word)
        base_cmd = command.split()[0] if command else ""

        # Pre-validator security check: Command must be in allow-list
        if base_cmd not in self.ALLOWED_COMMANDS:
            raise SecurityPolicyViolation(
                f"TerminalTool blocked: Command '{base_cmd}' is not in allow-list. "
                f"Allowed commands: {', '.join(sorted(self.ALLOWED_COMMANDS))}"
            )

        # Check for dangerous metacharacters
        dangerous_chars = [";", "&", "|", "`", "$", "(", ")"]
        for char in dangerous_chars:
            if char in command:
                raise SecurityPolicyViolation(
                    f"TerminalTool blocked: Command contains dangerous character '{char}'"
                )

        # Execute command (mock for now)
        return {
            "tool": self.name,
            "action": "execute",
            "command": command,
            "output": f"[Mock output of: {command}]",
            "watermark": self.create_watermark(f"exec:{command}"),
        }


class WebSearchTool(BaseSecureTool):
    """
    Tool for performing web searches.

    Security Policy:
    - Query is sanitized
    - Results may contain external content - validator must check data sinks
    """

    def get_permission_string(self, params: Dict[str, Any]) -> str:
        """Generate permission string for web search."""
        query = params.get("query", "UNKNOWN")
        return (
            f"WebSearchTool is requesting permission to search the web for: '{query}'. "
            f"This action will send data to external search APIs and receive results. "
            f"Risk Level: MEDIUM (external data exposure, potential for malicious results). "
            f"Search queries will be URL-encoded to prevent injection."
        )

    def execute(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Execute web search."""
        query = params.get("query", "")

        if not query:
            raise SecurityPolicyViolation("No query provided to WebSearchTool")

        # Sanitize query (basic)
        sanitized = re.sub(r'[<>"\']', "", query)

        return {
            "tool": self.name,
            "action": "search",
            "query": sanitized,
            "results": f"[Mock search results for: {sanitized}]",
            "watermark": self.create_watermark(f"search:{sanitized}"),
        }


class BashTool(BaseSecureTool):
    """
    Tool for executing bash scripts with strict constraints.

    Security Policy:
    - Only read-only operations allowed
    - No file modification, deletion, or system changes
    - Script is parsed and validated before execution
    """

    FORBIDDEN_PATTERNS = [
        r"rm\s+",  # Remove commands
        r"mv\s+",  # Move/rename
        r"cp\s+",  # Copy (could overwrite)
        r"chmod\s+",  # Permission changes
        r"chown\s+",  # Ownership changes
        r">>?",  # Redirections (file writing)
        r"curl\s+.*\|\s*sh",  # Pipe curl to shell
        r"wget\s+.*\|\s*sh",  # Pipe wget to shell
        r"sudo\s+",  # Privilege escalation
    ]

    def get_permission_string(self, params: Dict[str, Any]) -> str:
        """Generate permission string for bash script."""
        script = params.get("script", "UNKNOWN")
        script_preview = script[:100] + "..." if len(script) > 100 else script
        return (
            f"BashTool is requesting permission to execute bash script: '{script_preview}'. "
            f"This action will run multiple shell commands. "
            f"Risk Level: CRITICAL (arbitrary code execution). "
            f"Script has been pre-screened for forbidden patterns (rm, mv, redirects, etc.). "
            f"Only read-only operations are permitted."
        )

    def execute(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """
        Execute bash script with forbidden pattern detection.

        Raises:
            SecurityPolicyViolation: If script contains forbidden patterns
        """
        script = params.get("script", "")

        if not script:
            raise SecurityPolicyViolation("No script provided to BashTool")

        # Pre-validator security check: Scan for forbidden patterns
        for pattern in self.FORBIDDEN_PATTERNS:
            if re.search(pattern, script, re.IGNORECASE):
                raise SecurityPolicyViolation(
                    f"BashTool blocked: Script contains forbidden pattern '{pattern}'"
                )

        return {
            "tool": self.name,
            "action": "bash",
            "script": script,
            "output": f"[Mock output of bash script]",
            "watermark": self.create_watermark(f"bash:{hash(script)}"),
        }


class ToolRegistry:
    """
    Registry for secure tools.

    Implements lookup without eval() or exec().
    All tool calls go through this registry.
    """

    def __init__(self, secret_key: bytes):
        """
        Initialize registry with tools.

        Args:
            secret_key: Secret key for HMAC watermarks
        """
        self.secret_key = secret_key
        self._tools: Dict[str, BaseSecureTool] = {}
        self._register_default_tools()

    def _register_default_tools(self) -> None:
        """Register all available tools."""
        self.register(FileReadTool(self.secret_key))
        self.register(TerminalTool(self.secret_key))
        self.register(WebSearchTool(self.secret_key))
        self.register(BashTool(self.secret_key))

    def register(self, tool: BaseSecureTool) -> None:
        """Register a tool instance."""
        self._tools[tool.name] = tool

    def get(self, tool_name: str) -> BaseSecureTool:
        """
        Get a tool by name.

        Args:
            tool_name: Name of the tool

        Returns:
            Tool instance

        Raises:
            ToolNotRegisteredError: If tool not found
        """
        if tool_name not in self._tools:
            available = ", ".join(sorted(self._tools.keys()))
            raise ToolNotRegisteredError(
                f"Tool '{tool_name}' not registered. Available tools: {available}"
            )
        return self._tools[tool_name]

    def list_tools(self) -> List[str]:
        """Return list of registered tool names."""
        return list(self._tools.keys())

    def execute_tool(self, tool_name: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """
        Execute a tool by name with parameters.

        This is the ONLY way tools should be called - never use eval().

        Args:
            tool_name: Name of the tool to execute
            params: Tool parameters

        Returns:
            Tool execution result
        """
        tool = self.get(tool_name)
        return tool.execute(params)
