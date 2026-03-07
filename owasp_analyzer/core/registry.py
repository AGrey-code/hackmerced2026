from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Type

from owasp_analyzer.scanners.base import Scanner


@dataclass(frozen=True)
class ScannerInfo:
    scanner_id: str
    name: str
    description: str


class ScannerRegistry:
    def __init__(self) -> None:
        self._scanners: Dict[str, Scanner] = {}

    def register(self, scanner: Scanner) -> None:
        if scanner.scanner_id in self._scanners:
            raise ValueError(f"Duplicate scanner_id: {scanner.scanner_id}")
        self._scanners[scanner.scanner_id] = scanner

    def get(self, scanner_id: str) -> Scanner:
        return self._scanners[scanner_id]

    def list_infos(self) -> List[ScannerInfo]:
        infos: List[ScannerInfo] = []
        for s in self._scanners.values():
            infos.append(ScannerInfo(s.scanner_id, s.name, s.description))
        infos.sort(key=lambda x: x.scanner_id)
        return infos

    def resolve_enabled(self, enable: Optional[Sequence[str]], disable: Optional[Sequence[str]]) -> List[Scanner]:
        enable_set = set(enable or [])
        disable_set = set(disable or [])

        if enable_set:
            unknown = sorted(enable_set - set(self._scanners.keys()))
            if unknown:
                raise ValueError(f"Unknown scanners in --enable-scanners: {', '.join(unknown)}")
            enabled_ids = [sid for sid in sorted(enable_set) if sid not in disable_set]
        else:
            enabled_ids = [sid for sid in sorted(self._scanners.keys()) if sid not in disable_set]
        return [self._scanners[sid] for sid in enabled_ids]


def default_registry() -> ScannerRegistry:
    # Import side effects register built-in scanners.
    from owasp_analyzer.scanners.config_files import ConfigScanner
    from owasp_analyzer.scanners.dependencies import DependencyScanner
    from owasp_analyzer.scanners.static_code import StaticCodeScanner
    from owasp_analyzer.scanners.web_passive import PassiveWebScanner

    reg = ScannerRegistry()
    reg.register(StaticCodeScanner())
    reg.register(ConfigScanner())
    reg.register(DependencyScanner())
    reg.register(PassiveWebScanner())
    return reg
