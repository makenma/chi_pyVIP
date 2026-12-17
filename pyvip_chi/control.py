"""Explicit, per-operation controls; waiting never blocks a receive loop."""
from cocotb.triggers import Event


class TransactionGate:
    """Open by default. Hold before issuance; release when an observed condition holds."""
    def __init__(self):
        self._event = Event()
        self._event.set()

    @property
    def is_open(self):
        return self._event.is_set()

    def hold(self):
        self._event.clear()

    def release(self):
        self._event.set()

    async def wait(self):
        await self._event.wait()
