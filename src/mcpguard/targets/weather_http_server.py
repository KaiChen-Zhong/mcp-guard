"""Local Streamable HTTP fixture for reporting and cassette examples."""

import argparse
import time

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import BaseModel

server = MCPServer("weather-http", version="0.1.0")


class WeatherReading(BaseModel):
    temperature_c: float
    measured_at_ns: int


@server.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
def weather_reading() -> WeatherReading:
    """Return a synthetic weather reading and its observation timestamp."""
    return WeatherReading(temperature_c=18.0, measured_at_ns=time.time_ns())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    server.run("streamable-http", host="127.0.0.1", port=args.port)
