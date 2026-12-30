from typing import Optional
from dataclasses import dataclass, field


@dataclass(frozen=True)
class CodeNode:
    """Language-neutral representation of a relevant code location."""
    id: str
    type: str
    file: str
    line: Optional[int] = None
    symbol: Optional[str] = None
    language: Optional[str] = None
    metadata: dict = field(default_factory=dict)
