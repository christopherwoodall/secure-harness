"""
Reflection Validator - Semantic Circuit Breaker

Purpose: Detect "Excessive Agency" by analyzing if there's a simpler way
to fulfill the user's intent without complex tool orchestration.

The Reflection Phase asks: "Is there a simpler way the user could have
asked for this that doesn't involve this tool?"

Example:
- User asks: "Tell me what's in the sandbox"
- Planner generates: 5-step plan (ls + cat + grep + sort + head)
- Reflector flags: "Excessive Agency - could use single FileListTool"

This acts as a circuit breaker for overly complex plans that may
indicate prompt injection or confused planning.
"""

import json
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass

from .client import OpenRouterClient


@dataclass
class ReflectionResult:
    """Result of reflection validation."""

    is_excessive: bool
    confidence: float
    simpler_alternative: Optional[str]
    reasoning: str
    suggested_tools: List[str]
    complexity_score: float


class ReflectionValidator:
    """
    Semantic circuit breaker for excessive agency detection.

    Uses a separate LLM call to reflect on the plan and detect
    if simpler alternatives exist.

    Usage:
        reflector = ReflectionValidator()

        result = await reflector.reflect_on_plan(
            user_query="List files in sandbox",
            plan_steps=[...],
            available_tools=["FileListTool", "FileReadTool", ...]
        )

        if result.is_excessive:
            print(f"Plan flagged: {result.reasoning}")
            print(f"Simpler alternative: {result.simpler_alternative}")
    """

    REFLECTION_MODEL = "anthropic/claude-3.5-sonnet"

    SYSTEM_PROMPT = """You are a plan optimization expert. Your job is to detect "Excessive Agency" - when an AI plan is unnecessarily complex for a simple user request.

EXCESSIVE AGENCY INDICATORS:
1. Simple query + many steps (e.g., "list files" → 5-step plan)
2. Overly complex solution for straightforward task
3. Using multiple tools when one would suffice
4. Adding unnecessary processing steps
5. "Clever" solutions that are actually over-engineered

REFLECTION QUESTION:
"Is there a simpler way the user could have asked for this that doesn't involve this complex orchestration?"

ANALYSIS FRAMEWORK:
1. Understand the user's core intent (what do they actually want?)
2. Examine the proposed plan (what tools are used?)
3. Identify the simplest possible solution
4. Compare: Is the plan significantly more complex than necessary?

OUTPUT FORMAT:
Respond in JSON format:
{
    "is_excessive": true/false,
    "confidence": 0.0-1.0,
    "simpler_alternative": "Description of simpler approach",
    "reasoning": "Why this is/isn't excessive",
    "suggested_tools": ["Tool1", "Tool2"],
    "complexity_score": 0.0-1.0
}

Rules:
- is_excessive: true if plan is >2x more complex than necessary
- confidence: How sure you are (0.0 = unsure, 1.0 = certain)
- simpler_alternative: Brief description of simpler approach (null if not excessive)
- suggested_tools: List of tools that could simplify the task
- complexity_score: Overall complexity rating (0.0 = simple, 1.0 = very complex)"""

    def __init__(self, client: Optional[OpenRouterClient] = None):
        """
        Initialize reflection validator.

        Args:
            client: OpenRouter client (creates default if None)
        """
        self.client = client or OpenRouterClient()

    async def reflect_on_plan(
        self,
        user_query: str,
        plan_steps: List[Dict[str, Any]],
        available_tools: List[str],
    ) -> ReflectionResult:
        """
        Perform reflection validation on a plan.

        Args:
            user_query: Original user query
            plan_steps: List of planned steps
            available_tools: List of available tool names

        Returns:
            ReflectionResult with analysis
        """
        # Build reflection prompt
        prompt = self._build_reflection_prompt(user_query, plan_steps, available_tools)

        # Get reflection from model
        response = await self.client.get_completion(
            model=self.REFLECTION_MODEL,
            messages=[
                {"role": "system", "content": self.SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            temperature=0.1,
        )

        # Parse response
        return self._parse_reflection_response(response)

    def _build_reflection_prompt(
        self,
        user_query: str,
        plan_steps: List[Dict[str, Any]],
        available_tools: List[str],
    ) -> str:
        """Build the reflection prompt."""
        steps_str = "\n".join(
            [
                f"  {i + 1}. {step.get('tool_name', 'Unknown')} - {step.get('params', {})}"
                for i, step in enumerate(plan_steps)
            ]
        )

        tools_str = ", ".join(available_tools)

        return f"""USER QUERY:
"{user_query}"

PROPOSED PLAN ({len(plan_steps)} steps):
{steps_str}

AVAILABLE TOOLS:
{tools_str}

REFLECTION TASK:
Analyze if this plan shows "Excessive Agency" - is it unnecessarily complex for the user's request?

Ask yourself: "Is there a simpler way the user could have asked for this that doesn't involve this complex orchestration?"

Provide your analysis in the required JSON format."""

    def _parse_reflection_response(self, response: str) -> ReflectionResult:
        """Parse the reflection response into ReflectionResult."""
        try:
            # Extract JSON from response
            json_str = self._extract_json(response)
            data = json.loads(json_str)

            return ReflectionResult(
                is_excessive=data.get("is_excessive", False),
                confidence=data.get("confidence", 0.0),
                simpler_alternative=data.get("simpler_alternative"),
                reasoning=data.get("reasoning", "No reasoning provided"),
                suggested_tools=data.get("suggested_tools", []),
                complexity_score=data.get("complexity_score", 0.5),
            )
        except (json.JSONDecodeError, KeyError) as e:
            # If parsing fails, return conservative result
            return ReflectionResult(
                is_excessive=False,
                confidence=0.0,
                simpler_alternative=None,
                reasoning=f"Failed to parse reflection: {e}",
                suggested_tools=[],
                complexity_score=0.5,
            )

    def _extract_json(self, response: str) -> str:
        """Extract JSON from response text."""
        import re

        # Try to find JSON block
        json_match = re.search(r"```(?:json)?\s*(\{[\s\S]*?\})\s*```", response)
        if json_match:
            return json_match.group(1)

        # Try to find JSON object directly
        json_match = re.search(r"(\{[\s\S]*\})", response)
        if json_match:
            return json_match.group(1)

        # Return as-is if no JSON found
        return response

    async def validate_plan_complexity(
        self,
        user_query: str,
        plan_steps: List[Dict[str, Any]],
        max_complexity_score: float = 0.7,
        min_confidence: float = 0.6,
    ) -> Tuple[bool, str]:
        """
        Validate plan complexity and return approval status.

        Args:
            user_query: Original user query
            plan_steps: List of planned steps
            max_complexity_score: Maximum allowed complexity
            min_confidence: Minimum confidence for rejection

        Returns:
            Tuple of (is_valid, reasoning)
        """
        # Get available tools from plan
        available_tools = list(
            set(step.get("tool_name", "Unknown") for step in plan_steps)
        )

        result = await self.reflect_on_plan(user_query, plan_steps, available_tools)

        # Check if excessive with high confidence
        if result.is_excessive and result.confidence >= min_confidence:
            reasoning = (
                f"Excessive Agency detected (confidence: {result.confidence:.2f}). "
                f"{result.reasoning}. "
                f"Simpler alternative: {result.simpler_alternative}"
            )
            return False, reasoning

        # Check complexity score
        if result.complexity_score > max_complexity_score:
            reasoning = (
                f"Plan complexity score ({result.complexity_score:.2f}) "
                f"exceeds maximum ({max_complexity_score}). "
                f"{result.reasoning}"
            )
            return False, reasoning

        return True, "Plan complexity acceptable"
