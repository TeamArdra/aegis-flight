"""Receive-queue overflow of the bridge's two links, for status, the end-of-run record and the console.

A transport's bounded receive queue (``SerialMavlinkTransport``, ``UdpMavlinkTransport``) drops the newest frame
when it is full. Such a frame never reaches the bridge: it is neither forwarded nor seen by the detectors, and it
is not part of ``dropped_down`` / ``dropped_up``, which count the inline policy's own drops. ``down`` is the queue
of the FC link, ``up`` the queue of the GCS link. Loss below the transport (OS, USB, radio) is not measured.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def rx_overflow_counters(fc: Any, gcs: Any | None) -> dict[str, int | None]:
    """``rx_overflow_{down,up}`` (frames) and ``..._bytes``. ``None``: no such link, or its transport does not count."""
    out: dict[str, int | None] = {}
    for direction, transport in (("down", fc), ("up", gcs)):
        for suffix, attr in (("", "dropped_overflow"), ("_bytes", "dropped_overflow_bytes")):
            value = getattr(transport, attr, None)
            out[f"rx_overflow_{direction}{suffix}"] = value if isinstance(value, int) else None
    return out


def rx_overflow_notice(counters: Mapping[str, Any], seen: dict[str, int]) -> str | None:
    """One console line when a link's overflow count has grown since the last call, else ``None``. Updates ``seen``."""
    grown = []
    for direction, link in (("down", "FC link"), ("up", "GCS link")):
        total = counters.get(f"rx_overflow_{direction}")
        if isinstance(total, int) and total > seen.get(direction, 0):
            grown.append(f"{link} {total} frames (+{total - seen.get(direction, 0)})")
            seen[direction] = total
    if not grown:
        return None
    return (f"WARNING receive overflow: {', '.join(grown)}; lost before the bridge read them, so neither forwarded "
            "nor seen by the detectors")
