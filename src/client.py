"""
OpenRouter API Client

Purpose: Unified interface for LLM API calls

Configuration:
- Planning Model: anthropic/claude-3.5-haiku (fast, cheap)
- Validation Model: anthropic/claude-3.5-sonnet (smart, high-integrity)
- Temperature: 0.1 (deterministic for security)

Required Headers (OpenRouter-specific):
- Authorization: Bearer token
- X-Title: Project identifier
- HTTP-Referer: Project URL

Edge Cases Considered:
- API timeout: httpx handles with default timeouts
- Rate limiting: Raises HTTPStatusError for 429
- Network errors: Raises RequestError
- Invalid JSON: Raises JSONDecodeError
"""

import os
import httpx
from typing import List, Dict, Any, Optional


class OpenRouterError(Exception):
    """Base exception for OpenRouter client errors."""

    pass


class OpenRouterClient:
    """
    Async client for OpenRouter API.

    Provides unified interface for both planning (Haiku) and validation (Sonnet) models.
    """

    DEFAULT_URL = "https://openrouter.ai/api/v1/chat/completions"
    DEFAULT_TIMEOUT = 60.0  # seconds

    def __init__(self, api_key: Optional[str] = None, timeout: float = DEFAULT_TIMEOUT):
        """
        Initialize OpenRouter client.

        Args:
            api_key: OpenRouter API key (reads from env if None)
            timeout: Request timeout in seconds

        Raises:
            OpenRouterError: If API key not provided and not in environment
        """
        self.api_key = api_key or os.environ.get("OPENROUTER_API_KEY")

        if not self.api_key:
            raise OpenRouterError(
                "OpenRouter API key required. Set OPENROUTER_API_KEY environment variable "
                "or pass api_key parameter."
            )

        self.url = self.DEFAULT_URL
        self.timeout = timeout
        self.headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "X-Title": "Secure-Harness-Project",
            "HTTP-Referer": "https://github.com/secure-harness",
        }

    async def get_completion(
        self,
        model: str,
        messages: List[Dict[str, str]],
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
    ) -> str:
        """
        Get completion from OpenRouter API.

        Args:
            model: Model identifier (e.g., "anthropic/claude-3.5-sonnet")
            messages: List of message dicts with "role" and "content"
            temperature: Sampling temperature (0.0-1.0, lower = more deterministic)
            max_tokens: Maximum tokens to generate (optional)

        Returns:
            Generated text content

        Raises:
            OpenRouterError: On API errors, rate limits, or network issues

        Example:
            response = await client.get_completion(
                model="anthropic/claude-3.5-haiku",
                messages=[
                    {"role": "user", "content": "Hello, world!"}
                ]
            )
        """
        payload: Dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
        }

        if max_tokens:
            payload["max_tokens"] = max_tokens

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.post(
                    self.url, headers=self.headers, json=payload
                )

                # Raise exception for 4xx/5xx status codes
                response.raise_for_status()

                # Parse response
                data = response.json()

                # Extract content from response
                if "choices" not in data or not data["choices"]:
                    raise OpenRouterError("API response missing 'choices' field")

                message = data["choices"][0].get("message", {})
                content = message.get("content", "")

                if not content:
                    raise OpenRouterError("API returned empty content")

                return content

        except httpx.HTTPStatusError as e:
            if e.response.status_code == 429:
                raise OpenRouterError(f"Rate limit exceeded: {e}")
            elif e.response.status_code == 401:
                raise OpenRouterError(f"Authentication failed: {e}")
            elif e.response.status_code == 402:
                raise OpenRouterError(f"Payment required: {e}")
            else:
                raise OpenRouterError(f"HTTP error {e.response.status_code}: {e}")

        except httpx.RequestError as e:
            raise OpenRouterError(f"Network error: {e}")

        except (KeyError, IndexError, TypeError) as e:
            raise OpenRouterError(f"Invalid API response format: {e}")

    async def get_planning_completion(self, messages: List[Dict[str, str]]) -> str:
        """
        Get completion using planning model (Claude 3.5 Haiku).

        Fast and cost-effective for plan generation.

        Args:
            messages: List of message dicts

        Returns:
            Generated plan text
        """
        return await self.get_completion(
            model="anthropic/claude-3.5-haiku", messages=messages, temperature=0.1
        )

    async def get_validation_completion(self, messages: List[Dict[str, str]]) -> str:
        """
        Get completion using validation model (Claude 3.5 Sonnet).

        High-reasoning model for security validation.

        Args:
            messages: List of message dicts

        Returns:
            Generated validation response
        """
        return await self.get_completion(
            model="anthropic/claude-3.5-sonnet", messages=messages, temperature=0.1
        )
