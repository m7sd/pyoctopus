"""Navigation placeholder for a module whose functionality is built in a later stage.

Placeholders exist only so navigation can be tested. They perform no
operations and must not be presented as implemented features.
"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Static

from pyoctopus.ui.modules import ModuleInfo


def planned_stage(module: ModuleInfo) -> str:
    return f"development Stage {module.stage}" if module.stage is not None else "a later development stage"


class ModulePlaceholder(VerticalScroll):
    def __init__(self, module: ModuleInfo) -> None:
        super().__init__(id=module.id, classes="module-panel")
        self.module = module

    def compose(self) -> ComposeResult:
        yield Static(f"Module {self.module.key} · {self.module.title}", classes="module-title", markup=False)
        yield Static(f"Not yet implemented. Planned for {planned_stage(self.module)}.",
                     classes="module-status", markup=False)
        yield Static("Planned functionality:", markup=False)
        yield Static("\n".join(f"  • {item}" for item in self.module.planned), markup=False)
