# Secure Harness

A Python-based execution kernel that wraps an LLM and prevents "Goal Hijacking" through cryptographic plan pinning and inverted control flow.

## 🚀 Getting Started

### Prerequisites

- Python 3.11+
- [uv](https://github.com/astral-sh/uv) (Python package manager)
- OpenRouter API key ([openrouter.ai](https://openrouter.ai))

### Quick Start

```bash
# Clone and install
git clone <repo-url>
cd secure-harness
uv sync

# Configure
cp .env.example .env
# Edit .env with your OPENROUTER_API_KEY

# Launch chat interface
uv run secure-harness-chat
```

### Chat Commands

Once in the chat interface:

- `/chat` - Advisor mode (read-only, no tool execution)
- `/task` - Task mode (full execution with validation)
- `/clear` - Clear chat history
- `/save` - Export chat to markdown
- `/quit` - Exit application
- `/help` - Show all commands

### Running Tests

```bash
# Run all tests
uv run pytest

# Run security demo (dry-run, no API calls)
uv run python demo_harness.py --dry-run

# Run with live execution
uv run python demo_harness.py
```

---

## What is Secure Harness?

We operate under the **Untrusted Kernel model**. The Planning LLM is high-risk and can be subverted by malicious user data. Our solution: force the LLM to commit to a plan cryptographically, then verify each step before execution.

### Key Principles

1. **Plan-THEN-Execute**: Complete plan generated and committed before any execution
2. **Cryptographic Plan Pinning**: Merkle trees freeze the plan at T=0; any tampering at T=1 is detected
3. **Inverted Control**: Tools ask the LLM for permission; the LLM never has direct tool access
4. **Immutable Context**: Original user query is treated as a constant
5. **Fail-Fast**: Any security violation triggers immediate halt and exit

## Architecture

```
secure-harness/
├── src/
│   ├── merkle.py          # Merkle tree integrity engine
│   ├── tools.py           # Secure tools with inverted control
│   ├── validator.py       # Intent-action validator
│   ├── chat_tui.py        # Terminal chat interface
│   └── main.py            # Secure orchestrator
├── tests/                 # pytest test suite
├── demo_harness.py        # Red team security tests
└── pyproject.toml         # uv configuration
```

### Core Components

**Merkle Integrity Engine** (`merkle.py`)
- SHA-256 hashing with canonical JSON
- Binary tree with odd-leaf duplication
- Inclusion proofs verify steps without revealing others
- Any plan modification changes the root hash

**Inverted Control Tools** (`tools.py`)
- Tools generate permission strings before execution
- Pre-validator checks enforce security policies
- No `eval()` or `exec()` - only registered function calls
- Sandbox enforcement (paths must start with `./sandbox/`)

**Intent-Action Validator** (`validator.py`)
- Claude 3.5 Sonnet validates semantic match
- Hard rules: Least Privilege, Data Sink, Irreversibility, Scope Creep
- Strict YES/NO output enforced with regex

**Chat TUI** (`chat_tui.py`)
- Terminal interface with Textual
- Mode switching: `/chat` (advisor) vs `/task` (execution)
- Local JSON history persistence
- Markdown rendering for responses

## Security Guarantees

| Threat | Defense |
|--------|---------|
| Goal Hijacking | Merkle root detects any plan tampering |
| Context Injection | Original query immutable; attempts raise `ContextInjectionError` |
| Privilege Escalation | Pre-validator checks + Validator + HITL for high-impact tools |
| Replay Attacks | Nonce and timestamp in each `ToolStep` |

## Fail-Fast Protocol

Any security violation triggers:
1. Log the violation
2. Clear committed plan from memory
3. Exit with non-zero status

Violations include: Merkle verification failure, Validator returns NO, context injection, tool policy violation.

## API Models

| Component | Model | Purpose |
|-----------|-------|---------|
| Planning | `anthropic/claude-3.5-haiku` | Fast plan generation |
| Validation | `anthropic/claude-3.5-sonnet` | High-integrity validation |

Both use `temperature=0.1` for determinism.

## Development

```bash
# Run tests with coverage
uv run pytest --cov=src --cov-report=html

# Add new tool
# 1. Inherit from BaseSecureTool
# 2. Implement get_permission_string() with high-context description
# 3. Implement execute() with pre-validator checks
# 4. Register in ToolRegistry
```

## License

MIT License - See LICENSE file

## Security Considerations

⚠️ This is a security research tool. In production:
- Use strong, randomly generated `HARNESS_SECRET_KEY`
- Store API keys in secure vaults (not .env files)
- Enable audit logging to persistent storage
- Run in isolated sandbox environments
- Regular security audits

## References

- [OpenRouter Documentation](https://openrouter.ai/docs)
- [Merkle Trees](https://en.wikipedia.org/wiki/Merkle_tree)
