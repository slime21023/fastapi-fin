"""FastAPI integration boundary."""

from .fastapi import CONTAINER_STATE_KEY, FastAPIIntegration, Inject, compose_lifespan
from .security import FastAPISecurity

__all__ = [
    "CONTAINER_STATE_KEY",
    "FastAPIIntegration",
    "FastAPISecurity",
    "Inject",
    "compose_lifespan",
]
