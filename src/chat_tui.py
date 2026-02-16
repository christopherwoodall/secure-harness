"""
Secure Harness Chat TUI

A simple terminal chat interface for interacting with the secure-harness AI.

Features:
- Real-time chat with streaming responses
- Slash commands (/chat, /task, /clear, /quit, /help)
- Local JSON history persistence
- Mode switching between advisor and task execution
- Simple, clean UI with Textual

Usage:
    uv run secure-harness-chat

Commands:
    /chat    - Switch to advisor mode (read-only)
    /task    - Switch to task mode (requires Reasoning_Hash)
    /clear   - Clear chat history
    /save    - Save chat to file
    /quit    - Exit the application
    /help    - Show help message
"""

import asyncio
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.reactive import reactive
from textual.widgets import (
    Button,
    Input,
    Label,
    LoadingIndicator,
    RichLog,
    Static,
)
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.text import Text

# Handle imports - support both module and script execution
try:
    # Try relative imports (when run as module)
    from .entry_points import ChatInterface, TaskInterface
except ImportError:
    # Fall back to absolute imports (when run as script)
    sys.path.insert(0, str(Path(__file__).parent))
    from entry_points import ChatInterface, TaskInterface


class Message:
    """Represents a chat message."""

    def __init__(self, role: str, content: str, timestamp: Optional[str] = None):
        self.role = role  # 'user', 'assistant', 'system'
        self.content = content
        self.timestamp = timestamp or datetime.now().isoformat()

    def to_dict(self) -> dict:
        return {"role": self.role, "content": self.content, "timestamp": self.timestamp}

    @classmethod
    def from_dict(cls, data: dict) -> "Message":
        return cls(
            role=data["role"], content=data["content"], timestamp=data.get("timestamp")
        )


class ChatHistory:
    """Manages chat history persistence."""

    def __init__(self, history_file: Optional[Path] = None):
        self.history_file = (
            history_file or Path.home() / ".secure_harness_chat_history.json"
        )
        self.messages: List[Message] = []
        self.load()

    def add(self, message: Message) -> None:
        """Add a message to history."""
        self.messages.append(message)
        self.save()

    def clear(self) -> None:
        """Clear all history."""
        self.messages = []
        self.save()

    def save(self) -> None:
        """Save history to JSON file."""
        data = [msg.to_dict() for msg in self.messages]
        with open(self.history_file, "w") as f:
            json.dump(data, f, indent=2)

    def load(self) -> None:
        """Load history from JSON file."""
        if self.history_file.exists():
            try:
                with open(self.history_file, "r") as f:
                    data = json.load(f)
                    self.messages = [Message.from_dict(m) for m in data]
            except (json.JSONDecodeError, KeyError):
                self.messages = []

    def export(self, filepath: Path) -> None:
        """Export chat to markdown file."""
        with open(filepath, "w") as f:
            f.write("# Secure Harness Chat History\n\n")
            for msg in self.messages:
                if msg.role == "user":
                    f.write(f"**You:** {msg.content}\n\n")
                elif msg.role == "assistant":
                    f.write(f"**Assistant:** {msg.content}\n\n")
                elif msg.role == "system":
                    f.write(f"*{msg.content}*\n\n")


class ChatTUI(App):
    """Main chat TUI application."""

    CSS = """
    Screen {
        align: center middle;
    }
    
    #main-container {
        width: 100%;
        height: 100%;
        padding: 1;
    }
    
    #header {
        height: 3;
        background: $surface-darken-1;
        color: $text;
        content-align: center middle;
        text-style: bold;
    }
    
    #chat-log {
        width: 100%;
        height: 1fr;
        border: solid $primary;
        padding: 1;
    }
    
    #input-container {
        height: 3;
        margin-top: 1;
    }
    
    #message-input {
        width: 1fr;
    }
    
    #send-button {
        width: 10;
    }
    
    #status-bar {
        height: 1;
        background: $surface-darken-1;
        color: $text-muted;
        content-align: left middle;
        padding-left: 1;
    }
    
    #loading {
        display: none;
    }
    
    #loading.visible {
        display: block;
    }
    """

    BINDINGS = [
        ("ctrl+c", "quit", "Quit"),
        ("ctrl+l", "clear", "Clear"),
    ]

    current_mode = reactive("chat")  # 'chat' or 'task'
    is_processing = reactive(False)

    def __init__(self, secret_key: Optional[bytes] = None):
        super().__init__()
        self.secret_key = (
            secret_key or os.environ.get("HARNESS_SECRET_KEY", "default-key").encode()
        )
        self.history = ChatHistory()
        self.chat_interface = ChatInterface(secret_key=self.secret_key)
        self.task_interface = TaskInterface(secret_key=self.secret_key)
        self.console = Console()

    def compose(self) -> ComposeResult:
        """Compose the UI."""
        yield Static("🔒 Secure Harness Chat", id="header")

        with Vertical(id="main-container"):
            # Chat log area
            chat_log = RichLog(id="chat-log", highlight=True, markup=True)
            chat_log.auto_scroll = True
            yield chat_log

            # Loading indicator
            yield LoadingIndicator(id="loading")

            # Input area
            with Horizontal(id="input-container"):
                yield Input(
                    placeholder="Type your message... (use /help for commands)",
                    id="message-input",
                )
                yield Button("Send", id="send-button", variant="primary")

            # Status bar
            yield Static(
                f"Mode: /{self.current_mode} | Commands: /chat, /task, /clear, /quit, /help",
                id="status-bar",
            )

    def on_mount(self) -> None:
        """Called when app mounts."""
        self.display_welcome()
        self.load_history()

    def display_welcome(self) -> None:
        """Display welcome message."""
        chat_log = self.query_one("#chat-log", RichLog)
        welcome_text = """
👋 Welcome to Secure Harness Chat!

This is a secure AI assistant with the following modes:
• /chat - Advisor mode (read-only, no tool execution)
• /task - Task mode (full execution with validation)

Commands:
  /chat    - Switch to advisor mode
  /task    - Switch to task mode  
  /clear   - Clear chat history
  /save    - Save chat to file
  /quit    - Exit application
  /help    - Show this help

Type your message and press Enter to chat!
        """
        chat_log.write(Panel(welcome_text, title="Welcome", border_style="green"))

    def load_history(self) -> None:
        """Load and display chat history."""
        chat_log = self.query_one("#chat-log", RichLog)

        for msg in self.history.messages:
            if msg.role == "user":
                self.display_user_message(msg.content, add_to_history=False)
            elif msg.role == "assistant":
                self.display_assistant_message(msg.content, add_to_history=False)

    def display_user_message(self, content: str, add_to_history: bool = True) -> None:
        """Display a user message."""
        chat_log = self.query_one("#chat-log", RichLog)
        panel = Panel(
            Text(content, style="cyan"),
            title="You",
            border_style="cyan",
            title_align="right",
        )
        chat_log.write(panel)

        if add_to_history:
            self.history.add(Message("user", content))

    def display_assistant_message(
        self, content: str, add_to_history: bool = True
    ) -> None:
        """Display an assistant message."""
        chat_log = self.query_one("#chat-log", RichLog)

        # Render markdown if it looks like markdown
        if any(c in content for c in ["#", "*", "`", "["]):
            md = Markdown(content)
            panel = Panel(md, title="Assistant", border_style="green")
        else:
            panel = Panel(Text(content), title="Assistant", border_style="green")

        chat_log.write(panel)

        if add_to_history:
            self.history.add(Message("assistant", content))

    def display_system_message(self, content: str) -> None:
        """Display a system message."""
        chat_log = self.query_one("#chat-log", RichLog)
        panel = Panel(
            Text(content, style="yellow"), title="System", border_style="yellow"
        )
        chat_log.write(panel)

    async def handle_command(self, command: str) -> bool:
        """Handle slash commands. Returns True if handled."""
        cmd = command.lower().strip()

        if cmd == "/chat":
            self.current_mode = "chat"
            self.display_system_message("Switched to /chat mode (advisor - read only)")
            self.update_status()
            return True

        elif cmd == "/task":
            self.current_mode = "task"
            self.display_system_message(
                "Switched to /task mode (execution - requires Reasoning_Hash)"
            )
            self.update_status()
            return True

        elif cmd == "/clear":
            self.history.clear()
            chat_log = self.query_one("#chat-log", RichLog)
            chat_log.clear()
            self.display_system_message("Chat history cleared")
            return True

        elif cmd == "/save":
            save_path = (
                Path.home()
                / f"secure_harness_chat_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
            )
            self.history.export(save_path)
            self.display_system_message(f"Chat saved to: {save_path}")
            return True

        elif cmd == "/quit" or cmd == "/exit":
            self.display_system_message("Goodbye! 👋")
            await asyncio.sleep(0.5)
            self.exit()
            return True

        elif cmd == "/help":
            help_text = """
Available Commands:
  /chat    - Switch to advisor mode (read-only)
  /task    - Switch to task mode (full execution)
  /clear   - Clear chat history
  /save    - Save chat to markdown file
  /quit    - Exit application
  /help    - Show this help

Keyboard Shortcuts:
  Ctrl+C   - Quit
  Ctrl+L   - Clear screen
            """
            self.display_system_message(help_text)
            return True

        return False

    def update_status(self) -> None:
        """Update the status bar."""
        status = self.query_one("#status-bar", Static)
        status.update(
            f"Mode: /{self.current_mode} | Commands: /chat, /task, /clear, /quit, /help"
        )

    async def process_message(self, message: str) -> None:
        """Process a user message."""
        # Check for commands
        if message.startswith("/"):
            if await self.handle_command(message):
                return

        # Display user message
        self.display_user_message(message)

        # Show loading
        self.is_processing = True
        loading = self.query_one("#loading", LoadingIndicator)
        loading.add_class("visible")

        try:
            # Process based on mode
            if self.current_mode == "chat":
                response = await self.chat_interface.process(message)
                if response.get("success"):
                    self.display_assistant_message(response["response"])
                else:
                    self.display_system_message(
                        f"Error: {response.get('response', 'Unknown error')}"
                    )

            elif self.current_mode == "task":
                # For task mode, we need a Reasoning_Hash
                # In a real implementation, this would come from the Planning Model
                # For now, we'll generate a placeholder or ask the user
                self.display_system_message(
                    "Task mode requires a Reasoning_Hash from the Planning Model.\n"
                    "In production, this would be provided by the Haiku model.\n"
                    "Switch to /chat mode for conversational queries."
                )

        except Exception as e:
            self.display_system_message(f"Error: {str(e)}")

        finally:
            # Hide loading
            self.is_processing = False
            loading.remove_class("visible")

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle send button press."""
        if event.button.id == "send-button":
            await self.send_message()

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        """Handle input submission (Enter key)."""
        if event.input.id == "message-input":
            await self.send_message()

    async def send_message(self) -> None:
        """Send the current message."""
        if self.is_processing:
            return

        input_widget = self.query_one("#message-input", Input)
        message = input_widget.value.strip()

        if not message:
            return

        # Clear input
        input_widget.value = ""

        # Process message
        await self.process_message(message)

    def action_quit(self) -> None:
        """Handle quit action."""
        self.exit()

    def action_clear(self) -> None:
        """Handle clear action."""
        chat_log = self.query_one("#chat-log", RichLog)
        chat_log.clear()


def main():
    """Main entry point."""
    # Get secret key from environment
    secret_key = os.environ.get("HARNESS_SECRET_KEY", "default-key").encode()

    # Create and run app
    app = ChatTUI(secret_key=secret_key)
    app.run()


if __name__ == "__main__":
    main()
