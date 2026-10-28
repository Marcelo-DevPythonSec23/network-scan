"""Models for evidence-based remote operating-system fingerprint results.

This module describes observations and conclusions; it does not probe a host.
The current TCP/UDP scanners do not collect enough network metadata to identify
a remote operating system, so callers should use the default ``unknown`` state
until they have suitable evidence.
"""

from dataclasses import dataclass
import math
from typing import Literal


OSStatus = Literal["identified", "probable", "possible", "unknown"]


@dataclass(frozen=True)
class OSEvidence:
    """A directly observed signal that may support an OS candidate.

    ``method`` names how the signal was collected (for example, a future TCP
    fingerprint probe); ``observation`` stores the raw observed value rather
    than an interpretation.
    """

    method: str
    observation: str

    def __post_init__(self) -> None:
        if not isinstance(self.method, str) or not self.method.strip():
            raise ValueError("evidence method cannot be empty")
        if not isinstance(self.observation, str) or not self.observation.strip():
            raise ValueError("evidence observation cannot be empty")


@dataclass(frozen=True)
class OSFingerprint:
    """OS assessment that keeps observed evidence separate from inference.

    Non-unknown assessments require a candidate, at least one observation, and
    a confidence value between 0 and 1. An unknown assessment may still retain
    observations that are insufficient to support a candidate.
    """

    target: str
    status: OSStatus = "unknown"
    family: str | None = None
    name: str | None = None
    confidence: float | None = None
    evidence: tuple[OSEvidence, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.target, str) or not self.target.strip():
            raise ValueError("target cannot be empty")
        if self.status not in {"identified", "probable", "possible", "unknown"}:
            raise ValueError(f"unsupported OS fingerprint status: {self.status}")

        evidence = tuple(self.evidence)
        if not all(isinstance(item, OSEvidence) for item in evidence):
            raise TypeError("evidence must contain OSEvidence values")
        object.__setattr__(self, "evidence", evidence)

        if self.status == "unknown":
            if self.family is not None or self.name is not None or self.confidence is not None:
                raise ValueError("unknown results cannot claim an OS or confidence")
            return

        if not any(
            isinstance(candidate, str) and candidate.strip()
            for candidate in (self.family, self.name)
        ):
            raise ValueError("a non-unknown result needs an OS family or name")
        if not evidence:
            raise ValueError("a non-unknown result needs supporting evidence")
        if (
            isinstance(self.confidence, bool)
            or not isinstance(self.confidence, (int, float))
            or not math.isfinite(self.confidence)
            or not 0.0 <= self.confidence <= 1.0
        ):
            raise ValueError("confidence must be a finite number between 0 and 1")
