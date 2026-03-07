from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Iterable

if TYPE_CHECKING:
    from owasp_analyzer.core.models import Finding
    from owasp_analyzer.core.runner import ScanContext


class Scanner(ABC):
    scanner_id: str
    name: str
    description: str

    @abstractmethod
    def scan(self, ctx: ScanContext) -> Iterable[Finding]:
        raise NotImplementedError
