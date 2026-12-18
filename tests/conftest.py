"""Shared pytest fixtures."""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Callable

import numpy as np
import numpy.typing as npt
import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession

from optimus.db.engine import create_engine, create_session_factory
from optimus.db.models import Base


@pytest_asyncio.fixture
async def session() -> AsyncIterator[AsyncSession]:
    """An aiosqlite-backed async session with the full schema created."""
    engine = create_engine("sqlite+aiosqlite://")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = create_session_factory(engine)
    async with factory() as s:
        yield s
    await engine.dispose()


@pytest.fixture
def gradient_image() -> npt.NDArray[np.uint8]:
    """A deterministic 200x200 RGB gradient image."""
    rng = np.random.default_rng(1234)
    base = np.linspace(0, 255, 200, dtype=np.float64)
    img = np.zeros((200, 200, 3), dtype=np.float64)
    img[:, :, 0] = base[None, :]
    img[:, :, 1] = base[:, None]
    img[:, :, 2] = (base[None, :] + base[:, None]) / 2
    img += rng.normal(0, 3, img.shape)
    return np.clip(img, 0, 255).astype(np.uint8)


def _best_time(run: Callable[[int], object], size: int) -> float:
    best = float("inf")
    for _ in range(3):
        start = time.perf_counter()
        run(size)
        best = min(best, time.perf_counter() - start)
    return best


@pytest.fixture
def assert_linear_time() -> Callable[[Callable[[int], object], int], None]:
    """Check that ``run(n)`` scales linearly, not by a wall-clock limit.

    Times ``run`` at ``n // 8`` and ``n`` (best of three each) and fails when
    8x the input costs more than 24x the time: linear work stays near 8x, a
    quadratic regression lands near 64x. A ratio holds on a slow or loaded
    CI runner, where a fixed limit in seconds does not; up to three attempts
    absorb a preemption during the few-millisecond small run.
    """

    def check(run: Callable[[int], object], n: int) -> None:
        # A preempted run can inflate one pair of timings; a real quadratic
        # (~64x) fails every attempt, scheduler noise does not.
        ratios: list[float] = []
        for _ in range(3):
            small = max(_best_time(run, n // 8), 0.002)
            large = _best_time(run, n)
            if large < 24 * small:
                return
            ratios.append(large / small)
        raise AssertionError(f"8x input took {min(ratios):.0f}x the time")

    return check
