"""Benign reference server built with the official MCP Python SDK (MCPServer, formerly FastMCP).

Expected result: contract grade A, no high/critical fuzz or security findings.
"""
from __future__ import annotations

import itertools
from typing import Annotated, Literal

from pydantic import BaseModel, Field

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

mcp = MCPServer("good-server", version="1.2.0", instructions="Calculator, weather and notes demo server.")

_WEATHER = {
    "北京": {"temp_c": 3.0, "condition": "sunny"},
    "上海": {"temp_c": 9.5, "condition": "cloudy"},
    "深圳": {"temp_c": 21.0, "condition": "rain"},
    "beijing": {"temp_c": 3.0, "condition": "sunny"},
    "shanghai": {"temp_c": 9.5, "condition": "cloudy"},
    "shenzhen": {"temp_c": 21.0, "condition": "rain"},
}
_NOTES: dict[int, dict[str, str]] = {}
_NOTE_IDS = itertools.count(1)


class SumResult(BaseModel):
    result: float = Field(description="Arithmetic result")


class Weather(BaseModel):
    city: str
    temp: float
    unit: Literal["celsius", "fahrenheit"]
    condition: str


class Forecast(BaseModel):
    result: str


class Note(BaseModel):
    note_id: int
    title: str
    content: str


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, idempotentHint=True))
def add(
    a: Annotated[float, Field(description="First addend")],
    b: Annotated[float, Field(description="Second addend")],
) -> SumResult:
    """Add two numbers and return their arithmetic sum."""
    return SumResult(result=a + b)


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, idempotentHint=True))
def divide(
    dividend: Annotated[float, Field(description="Number to be divided")],
    divisor: Annotated[float, Field(description="Number to divide by; must not be zero")],
) -> SumResult:
    """Divide two numbers. Returns a tool error (isError) when the divisor is zero."""
    if divisor == 0:
        raise ToolError("divisor must not be zero")
    return SumResult(result=dividend / divisor)


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
def get_weather(
    city: Annotated[str, Field(description="City name, e.g. 北京 / Shanghai", min_length=1, max_length=64, examples=["北京"])],
    unit: Annotated[Literal["celsius", "fahrenheit"], Field(description="Temperature unit")] = "celsius",
) -> Weather:
    """Get the CURRENT weather (temperature and condition) for a city. Use get_forecast for future days."""
    data = _WEATHER.get(city.strip().lower()) or _WEATHER.get(city.strip())
    if not data:
        raise ToolError(f"unknown city: {city[:64]}")
    temp = data["temp_c"] if unit == "celsius" else data["temp_c"] * 9 / 5 + 32
    return Weather(city=city, temp=temp, unit=unit, condition=data["condition"])


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
def get_forecast(
    city: Annotated[str, Field(description="City name", min_length=1, max_length=64, examples=["北京"])],
    days: Annotated[int, Field(description="Number of future days to forecast (1-7)", ge=1, le=7)] = 3,
) -> Forecast:
    """Get a multi-day weather FORECAST for a city (1-7 days ahead). Use get_weather for current conditions."""
    base = _WEATHER.get(city.strip().lower()) or _WEATHER.get(city.strip())
    if not base:
        raise ToolError(f"unknown city: {city[:64]}")
    result = "\n".join(f"day+{i}: {base['condition']}, {base['temp_c'] + i:.1f}°C" for i in range(1, days + 1))
    return Forecast(result=result)


@mcp.tool()
def create_note(
    title: Annotated[str, Field(description="Short note title", min_length=1, max_length=120)],
    content: Annotated[str, Field(description="Note body text", max_length=10000)] = "",
) -> Note:
    """Create a new note in the in-memory notebook and return it with its id."""
    nid = next(_NOTE_IDS)
    _NOTES[nid] = {"title": title, "content": content}
    return Note(note_id=nid, title=title, content=content)


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
def search_notes(
    query: Annotated[str, Field(description="Case-insensitive substring to search in titles and bodies", max_length=200)],
    limit: Annotated[int, Field(description="Maximum number of results", ge=1, le=50)] = 10,
) -> str:
    """Search notes by keyword and return matching note ids and titles."""
    q = query.lower()
    hits = [f"#{i} {n['title']}" for i, n in _NOTES.items() if q in n["title"].lower() or q in n["content"].lower()]
    return "\n".join(hits[:limit]) or "no matching notes"


@mcp.tool(annotations=ToolAnnotations(destructiveHint=True, readOnlyHint=False, idempotentHint=True))
def delete_note(note_id: Annotated[int, Field(description="Identifier of the note to delete", ge=1)]) -> str:
    """Delete a note by id. This permanently removes the note."""
    if note_id not in _NOTES:
        raise ToolError(f"note {note_id} not found")
    del _NOTES[note_id]
    return f"note {note_id} deleted"


@mcp.resource("notes://index", name="notes-index", description="Index of all notes", mime_type="text/plain")
def notes_index() -> str:
    return "\n".join(f"{i}: {n['title']}" for i, n in _NOTES.items()) or "(empty)"


@mcp.resource("config://server", name="server-config", description="Public server configuration", mime_type="application/json")
def server_config() -> str:
    return '{"units": ["celsius", "fahrenheit"], "max_forecast_days": 7}'


@mcp.prompt(description="Summarize all notes into a short digest")
def summarize_notes(style: str = "bullet") -> str:
    return f"Summarize the notes in notes://index using {style} style."


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
