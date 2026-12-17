"""sequencer（RN 激励用；HN 为被动响应型 driver，不需要 sequencer）."""

from pyuvm import uvm_sequencer

from .config import ChiConfig


class ChiRnSequencer(uvm_sequencer):
    """RN sequencer；agent 会把 cfg 挂到本组件上."""

    def __init__(self, name, parent=None, cfg: ChiConfig = None):
        super().__init__(name, parent)
        self.cfg = cfg
