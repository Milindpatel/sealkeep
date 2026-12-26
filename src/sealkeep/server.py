"""Process entry point: build the app from environment variables."""

from __future__ import annotations

import logging
import os

from fastapi import FastAPI

from .api import create_app
from .core import Core, Settings


def settings_from_env() -> Settings:
    url = os.environ.get("SEALKEEP_DATABASE_URL")
    if not url:
        raise SystemExit("SEALKEEP_DATABASE_URL is required")
    return Settings(
        database_url=url,
        worker_interval=float(os.environ.get("SEALKEEP_WORKER_INTERVAL", "5")),
        worker_enabled=os.environ.get("SEALKEEP_WORKER", "1") != "0",
    )


def build() -> FastAPI:
    logging.basicConfig(level=os.environ.get("SEALKEEP_LOG_LEVEL", "INFO"))
    return create_app(Core(settings_from_env()))
