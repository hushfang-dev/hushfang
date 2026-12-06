"""Copy credential-bearing container graphs without recursion or mutation."""

from collections import Counter, OrderedDict, defaultdict, deque
from collections.abc import Callable, Mapping
from typing import Any

from pydantic import Secret, SecretBytes, SecretStr


def transform(
    root: Any, leaf: Callable[[Any], Any], fields: frozenset[str] = frozenset(), mask: str = "***"
) -> Any:
    """Allocate mutable shells first so aliases and cycles survive tuple reconstruction.

    ``fields`` holds casefolded key names. A string key matches regardless of case.
    """
    copies: dict[int, Any] = {}
    children: dict[int, list[Any]] = {}
    containers: dict[int, Any] = {}
    stack = [root]
    while stack:
        source = stack.pop()
        identity = id(source)
        if identity in copies or identity in containers:
            continue
        if isinstance(source, Mapping):
            items = [
                item
                for k, v in source.items()
                for item in (k, mask if isinstance(k, str) and k.casefold() in fields else v)
            ]
            if isinstance(source, defaultdict):
                copies[identity] = defaultdict(source.default_factory)
            elif isinstance(source, Counter):
                copies[identity] = Counter()
            elif isinstance(source, OrderedDict):
                copies[identity] = OrderedDict()
            else:
                copies[identity] = {}
        elif isinstance(source, (list, tuple, deque, set, frozenset)):
            items = list(source)
            if isinstance(source, list):
                copies[identity] = []
            elif isinstance(source, deque):
                copies[identity] = deque(maxlen=source.maxlen)
            elif isinstance(source, set):
                copies[identity] = set()
        else:
            copies[identity] = leaf(source)
            continue
        containers[identity] = source
        children[identity] = items
        stack.extend(items)

    # Immutable containers can depend on other immutables, or refer to any allocated mutable shell.
    for identity in containers:
        if identity in copies:
            continue
        work = [(identity, False)]
        while work:
            node, ready = work.pop()
            if node in copies:
                continue
            items = children[node]
            if not ready:
                work.append((node, True))
                work.extend((id(item), False) for item in items if id(item) not in copies)
                continue
            values = [copies[id(item)] for item in items]
            original = containers[node]
            if isinstance(original, frozenset):
                copies[node] = frozenset(values)
            elif hasattr(type(original), "_fields"):
                copies[node] = type(original)(*values)
            else:
                copies[node] = tuple(values)

    for identity, original in containers.items():
        target = copies[identity]
        values = (copies[id(item)] for item in children[identity])
        if isinstance(original, Mapping):
            for key, value in zip(values, values, strict=True):
                target[key] = value
        elif isinstance(original, (list, deque)):
            target.extend(values)
        elif isinstance(original, set):
            target.update(values)
    return copies[id(root)]


def reveal_structure(value: Any) -> Any:
    """Build a plain copy for an explicit client/serialization boundary."""

    def reveal(item: Any) -> Any:
        if isinstance(item, (Secret, SecretStr, SecretBytes)):
            return item.get_secret_value()
        return item

    return transform(value, reveal)
