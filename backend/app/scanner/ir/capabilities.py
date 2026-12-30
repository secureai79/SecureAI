from typing import Optional
from dataclasses import dataclass, field


@dataclass(frozen=True)
class CapabilityIR:
    """Normalized AI capability consumed by shared risk logic."""
    agent: Optional[str]
    ai_provider: Optional[str]
    source: dict
    ai_controlled: Optional[bool]
    operation: str
    target: Optional[str]
    data_flow: list[str] = field(default_factory=list)
    confidence: Optional[float] = None
    category: Optional[str] = None
    language: Optional[str] = None
