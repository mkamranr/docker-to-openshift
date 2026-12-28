"""Line-aware YAML loading for Compose files.

Produces plain Python structures where mappings are :class:`LocDict` and
sequences are :class:`LocList`, each remembering the 1-based source line of
their keys/items. Supports anchors, aliases, merge keys (``<<``) and the
Compose ``!reset`` / ``!override`` tags.

Booleans follow YAML 1.2 (only true/false), matching Compose's Go YAML parser,
so values such as ``yes``/``no``/``on``/``off`` stay strings.
"""

from __future__ import annotations

import re
from typing import Any

import yaml


class LocDict(dict):
    """A dict that remembers the source line of each key."""

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.key_lines: dict[Any, int] = {}
        self.line: int | None = None


class LocList(list):
    """A list that remembers the source line of each item."""

    def __init__(self, *args: Any):
        super().__init__(*args)
        self.item_lines: list[int | None] = []
        self.line: int | None = None


class Reset:
    """Marker for the Compose ``!reset`` tag: remove the inherited value."""

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return "Reset()"


class Override:
    """Wrapper for the Compose ``!override`` tag: replace instead of merge."""

    def __init__(self, value: Any):
        self.value = value

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return f"Override({self.value!r})"


class ComposeYAMLError(ValueError):
    def __init__(self, message: str, line: int | None = None):
        super().__init__(message)
        self.line = line


class _Loader(yaml.SafeLoader):
    pass


# YAML 1.2 style booleans: drop the YAML 1.1 bool resolver and add a strict one.
_Loader.yaml_implicit_resolvers = {
    key: [(tag, rx) for tag, rx in resolvers if tag != "tag:yaml.org,2002:bool"]
    for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_Loader.add_implicit_resolver(
    "tag:yaml.org,2002:bool",
    re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
    list("tTfF"),
)


def _construct_mapping(loader: _Loader, node: yaml.MappingNode) -> LocDict:
    loader.flatten_mapping(node)
    result = LocDict()
    result.line = node.start_mark.line + 1
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        try:
            hash(key)
        except TypeError as exc:
            raise ComposeYAMLError("unhashable mapping key", key_node.start_mark.line + 1) from exc
        result[key] = loader.construct_object(value_node, deep=True)
        result.key_lines[key] = key_node.start_mark.line + 1
    return result


def _construct_sequence(loader: _Loader, node: yaml.SequenceNode) -> LocList:
    result = LocList()
    result.line = node.start_mark.line + 1
    for item in node.value:
        result.append(loader.construct_object(item, deep=True))
        result.item_lines.append(item.start_mark.line + 1)
    return result


def _construct_by_kind(loader: _Loader, node: yaml.Node) -> Any:
    if isinstance(node, yaml.MappingNode):
        return _construct_mapping(loader, node)
    if isinstance(node, yaml.SequenceNode):
        return _construct_sequence(loader, node)
    value = loader.construct_scalar(node)  # type: ignore[arg-type]
    # Re-resolve scalar type with the default resolvers.
    tag = loader.resolve(yaml.ScalarNode, value, (True, False))
    return loader.construct_object(yaml.ScalarNode(tag, value, node.start_mark, node.end_mark))


def _construct_reset(loader: _Loader, node: yaml.Node) -> Reset:
    return Reset()


def _construct_override(loader: _Loader, node: yaml.Node) -> Override:
    return Override(_construct_by_kind(loader, node))


_Loader.add_constructor("tag:yaml.org,2002:map", _construct_mapping)
_Loader.add_constructor("tag:yaml.org,2002:seq", _construct_sequence)
_Loader.add_constructor("!reset", _construct_reset)
_Loader.add_constructor("!override", _construct_override)


def load_compose_yaml(text: str) -> Any:
    """Parse a Compose YAML document, returning line-annotated structures."""
    try:
        return yaml.load(text, Loader=_Loader)  # noqa: S506 - custom SafeLoader subclass
    except yaml.MarkedYAMLError as exc:
        line = exc.problem_mark.line + 1 if exc.problem_mark else None
        raise ComposeYAMLError(f"invalid YAML: {exc.problem or exc}", line) from exc
    except yaml.YAMLError as exc:
        raise ComposeYAMLError(f"invalid YAML: {exc}") from exc


def looks_like_compose(data: Any) -> bool:
    """Heuristic: does a parsed YAML document look like a Compose file?

    Used only to *suggest* classification to the user, never to auto-include.
    """
    if not isinstance(data, dict):
        return False
    known = {"services", "volumes", "networks", "secrets", "configs", "version", "name", "include"}
    return "services" in data or (bool(data) and set(data).issubset(known) and "version" in data)
