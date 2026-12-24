"""Benign reference server built with the official MCP Python SDK (MCPServer).

Expected result: contract grade A, 0 high/critical findings across contract, fuzz, and security.
"""
from __future__ import annotations

import itertools
import re
from typing import Annotated, Literal

from pydantic import BaseModel, Field

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

mcp = MCPServer(
    "good-server",
    version="1.2.0",
    instructions="Calculator, weather, scheduling, unit conversion, and notes demo server.",
)

_WEATHER = {
    "北京": {"temp_c": 3.0, "condition": "sunny"},
    "上海": {"temp_c": 9.5, "condition": "cloudy"},
    "深圳": {"temp_c": 21.0, "condition": "rain"},
    "杭州": {"temp_c": 8.0, "condition": "cloudy"},
    "成都": {"temp_c": 11.0, "condition": "overcast"},
    "广州": {"temp_c": 20.0, "condition": "sunny"},
    "南京": {"temp_c": 6.5, "condition": "sunny"},
    "武汉": {"temp_c": 7.5, "condition": "cloudy"},
    "天津": {"temp_c": 2.0, "condition": "sunny"},
    "重庆": {"temp_c": 12.0, "condition": "fog"},
    "苏州": {"temp_c": 8.5, "condition": "cloudy"},
    "西安": {"temp_c": 4.0, "condition": "sunny"},
    "beijing": {"temp_c": 3.0, "condition": "sunny"},
    "shanghai": {"temp_c": 9.5, "condition": "cloudy"},
    "shenzhen": {"temp_c": 21.0, "condition": "rain"},
}
_WEIGHT_TO_KG = {"kg": 1.0, "g": 0.001, "lb": 0.45359237, "oz": 0.028349523125}
_NOTES: dict[int, dict[str, str]] = {}
_MEETINGS: dict[int, dict[str, str]] = {}
_NOTE_IDS = itertools.count(1)
_MEETING_IDS = itertools.count(1)
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class SumResult(BaseModel):
    result: float = Field(description="Arithmetic result")


class Weather(BaseModel):
    city: str
    temp: float
    unit: Literal["celsius", "fahrenheit"]
    condition: str


class WeightConversion(BaseModel):
    value: float
    from_unit: Literal["kg", "g", "lb", "oz"]
    to_unit: Literal["kg", "g", "lb", "oz"]
    converted: float


class Meeting(BaseModel):
    meeting_id: int
    title: str
    date: str
    priority: Literal["low", "medium", "high"]


class Note(BaseModel):
    note_id: int
    title: str
    content: str


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, idempotentHint=True))
def add(
    a: Annotated[float, Field(description="First addend", ge=-1e9, le=1e9)],
    b: Annotated[float, Field(description="Second addend", ge=-1e9, le=1e9)],
) -> SumResult:
    """Add two numbers and return their arithmetic sum."""
    return SumResult(result=a + b)


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, idempotentHint=True))
def divide(
    dividend: Annotated[float, Field(description="Number to be divided", ge=-1e9, le=1e9)],
    divisor: Annotated[float, Field(description="Number to divide by; must not be zero", ge=-1e9, le=1e9)],
) -> SumResult:
    """Divide two numbers. Returns a tool error (isError) when the divisor is zero."""
    if divisor == 0:
        raise ToolError("divisor must not be zero")
    return SumResult(result=dividend / divisor)


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
def get_weather(
    city: Annotated[str, Field(description="City name, e.g. 北京 / Shanghai", min_length=1, max_length=64)],
    unit: Annotated[Literal["celsius", "fahrenheit"], Field(description="Temperature unit")] = "celsius",
) -> Weather:
    """Get the CURRENT weather (temperature and condition) for a city. Use get_forecast for future days."""
    data = _WEATHER.get(city.strip().lower()) or _WEATHER.get(city.strip())
    if not data:
        raise ToolError(f"unknown city: {city[:64]}")
    temp = data["temp_c"] if unit == "celsius" else data["temp_c"] * 9 / 5 + 32
    return Weather(city=city, temp=round(temp, 2), unit=unit, condition=data["condition"])


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
def get_forecast(
    city: Annotated[str, Field(description="City name", min_length=1, max_length=64)],
    days: Annotated[int, Field(description="Number of future days to forecast (1-7)", ge=1, le=7)] = 3,
) -> str:
    """Get a multi-day weather FORECAST for a city (1-7 days ahead). Use get_weather for current conditions."""
    base = _WEATHER.get(city.strip().lower()) or _WEATHER.get(city.strip())
    if not base:
        raise ToolError(f"unknown city: {city[:64]}")
    return "\n".join(f"day+{i}: {base['condition']}, {base['temp_c'] + i:.1f}°C" for i in range(1, days + 1))


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, idempotentHint=True, openWorldHint=False))
def convert_weight(
    value: Annotated[float, Field(description="Weight magnitude to convert (non-negative)", ge=0, le=1e6)],
    from_unit: Annotated[Literal["kg", "g", "lb", "oz"], Field(description="Source weight unit")],
    to_unit: Annotated[Literal["kg", "g", "lb", "oz"], Field(description="Target weight unit")],
) -> WeightConversion:
    """Convert a weight value between metric and imperial units (kg, g, lb, oz)."""
    kg = value * _WEIGHT_TO_KG[from_unit]
    converted = kg / _WEIGHT_TO_KG[to_unit]
    return WeightConversion(value=value, from_unit=from_unit, to_unit=to_unit, converted=round(converted, 4))


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
def schedule_meeting(
    title: Annotated[str, Field(description="Short meeting title", min_length=1, max_length=120)],
    date: Annotated[str, Field(description="Meeting date in ISO-8601 format YYYY-MM-DD", pattern=r"^\d{4}-\d{2}-\d{2}$")],
    priority: Annotated[Literal["low", "medium", "high"], Field(description="Meeting priority level")] = "medium",
) -> Meeting:
    """Schedule a calendar meeting on an ISO-8601 date with a priority level."""
    if not _ISO_DATE_RE.fullmatch(date):
        raise ToolError("date must be formatted as YYYY-MM-DD")
    mid = next(_MEETING_IDS)
    _MEETINGS[mid] = {"title": title, "date": date, "priority": priority}
    return Meeting(meeting_id=mid, title=title, date=date, priority=priority)


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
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
