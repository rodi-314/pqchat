"""Test environment setup.

The acceptance tests are plain (non-async) functions that drive the asyncio
machinery via ``asyncio.run(...)``. A few of them additionally construct an
``asyncio.StreamReader()`` *outside* of any running loop (to feed a frame to
``read_frame``). On Python 3.10 ``asyncio.run`` clears the thread's current
event loop on exit (``set_event_loop(None)``), after which the default policy's
``get_event_loop()`` refuses to auto-create a replacement -- so the bare
``StreamReader()`` constructor raises ``RuntimeError: There is no current event
loop``.

To keep the (frozen) test file working unmodified, install an event-loop policy
that always lazily creates a fresh loop for the main thread when none is set.
This mirrors the pre-3.10 behaviour the tests were written against and changes
no application code paths.
"""

from __future__ import annotations

import asyncio


class _AutoLoopPolicy(asyncio.DefaultEventLoopPolicy):
    def get_event_loop(self) -> asyncio.AbstractEventLoop:  # noqa: D401
        try:
            loop = self._local._loop  # type: ignore[attr-defined]
        except AttributeError:
            loop = None
        if loop is None or loop.is_closed():
            loop = self.new_event_loop()
            self.set_event_loop(loop)
        return loop


asyncio.set_event_loop_policy(_AutoLoopPolicy())
