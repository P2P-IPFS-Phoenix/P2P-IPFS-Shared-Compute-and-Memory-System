"""Plane C — Capacity interfaces ONLY (v0.6, ADR-024).

Stubs so a future capacity/rent market cannot be bolted on through
scoring APIs by accident. Settlement is external. There is deliberately
NO API here that adjusts RVP scores, discovery rank, or tier trust from
capacity/payment events (Wall A). Teachers/science over money in Plane R.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class DeviceClass(str, Enum):
    PHONE = "phone"
    LAPTOP = "laptop"
    DESKTOP = "desktop"
    LAB_SERVER = "lab_server"
    OPEN_HOST = "open_host"  # T3-oriented


@dataclass(frozen=True)
class CapacityOffer:
    """Interface stub. `price_hint` is Plane-C data only; it must never
    reach RVP-P/Q, FIT, discovery, or tier granting."""
    offer_id: str
    node_id: str
    device_class: DeviceClass
    job_classes: tuple[str, ...] = ("B",)
    price_hint: str = ""  # external settlement; ignored by Plane R/P scoring


@dataclass(frozen=True)
class JobRequest:
    """Interface stub for future capacity matching (not implemented)."""
    request_id: str
    job_class: str = "B"
    required_capabilities: tuple[str, ...] = ()
