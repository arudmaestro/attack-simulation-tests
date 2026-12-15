"""Filling #{...} placeholders in commands."""

from __future__ import annotations

import re

_PLACEHOLDER = re.compile(r"#\{(tool:)?([A-Za-z0-9_.-]+)\}")


class SubstitutionError(Exception):
    pass


def substitute(text: str, args: dict[str, str], tool_paths: dict[str, str] | None = None) -> str:
    """Replace #{arg} with args[arg] and #{tool:name} with the staged tool path.

    Unknown placeholders raise, so a typo never reaches a shell as a literal "#{...}".
    """
    tool_paths = tool_paths or {}

    def repl(match: re.Match) -> str:
        is_tool, name = match.group(1), match.group(2)
        if is_tool:
            if name not in tool_paths:
                raise SubstitutionError(f"#{{tool:{name}}} has no staged path (is it listed in dependencies?)")
            return tool_paths[name]
        if name not in args:
            raise SubstitutionError(f"#{{{name}}} has no value")
        return args[name]

    return _PLACEHOLDER.sub(repl, text)
