import json
import logging

logger = logging.getLogger(__name__)


class ToolError(Exception):
    """An MCP tool failed or returned something that is not a result."""


def _first_text(raw) -> str | None:
    if isinstance(raw, str):
        return raw
    for block in raw if isinstance(raw, list) else []:
        if isinstance(block, dict) and block.get("type") == "text":
            return block.get("text", "")
        if hasattr(block, "text"):
            return block.text
    return None


def extract_tool_result(raw) -> dict:
    """
    Normalise MCP tool output to a plain dict regardless of adapter version.

    Raises ToolError when the tool failed. The adapter returns exceptions as
    plain text and our own servers return {"error": ...}; neither may be
    mistaken for a lookup that found nothing. The message goes into the report,
    so the full text of an unexpected failure is only logged.
    """
    result = raw
    if not isinstance(raw, dict):
        text = _first_text(raw)
        if text is None:
            raise ToolError("Tool returned no content")
        try:
            result = json.loads(text)
        except json.JSONDecodeError:
            logger.error("Tool failed: %s", text or "empty output")
            raise ToolError("unexpected error, details are in the API log") from None
    if not isinstance(result, dict):
        raise ToolError(f"Unexpected tool output: {result!r}")
    if result.get("error"):
        raise ToolError(str(result["error"]))
    return result
