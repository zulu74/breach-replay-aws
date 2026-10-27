"""Shared shape for every scenario module."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

from harness.common import Env


@dataclass
class ScenarioContext:
    env: Env
    clients: dict
    started: datetime
    state: dict = field(default_factory=dict)  # scratch space a scenario's run() fills for its own cleanup()


@dataclass
class Scenario:
    id: str
    title: str
    cases: tuple[str, ...]          # keys into common.catalog.CASES
    detection_key: str              # key into common.catalog.SCENARIOS
    engine: str                     # "live-api" | "guardduty-sample" | "http"
    level: str                      # what the run proves: "real-action" | "official-test-hook" | "real-http-call"
    summary: str                    # one line for the scorecard and README
    run: Callable[[ScenarioContext], dict]       # returns `info` for measure.build_result
    cleanup: Callable[[ScenarioContext], None]
