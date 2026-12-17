"""
agent（对应 svt_chi_rn_agent / svt_chi_sn_agent + system env 的组合简化）.

* :class:`ChiRnAgent` - RN agent：sequencer + driver（active）+ monitor；
  暴露 ``cache``（RN cacheline 模型）供测试断言
* :class:`ChiHnAgent` - HN agent：driver（响应型 BFM）+ monitor；
  暴露 ``driver.request_snoop()``（定向 snoop）与 ``memory``

用法（在 uvm_env 的 build_phase 里）::

    self.rn = ChiRnAgent("rn", self, cfg=rn_cfg,
                         bus=ChiBus.from_entity(dut, "chi_rn_", side="rn"))
    self.hn = ChiHnAgent("hn", self, cfg=hn_cfg,
                         bus=ChiBus.from_entity(dut, "chi_hn_", side="hn"))
"""

from pyuvm import (
    UVMConfigItemNotFound,
    uvm_agent,
    uvm_analysis_port,
)

from .bus import ChiBus
from .checker import ChiProtocolChecker
from .config import ChiConfig
from .hn_driver import ChiHnDriver
from .monitor import ChiMonitor
from .rn_driver import ChiRnDriver
from .sequencer import ChiRnSequencer
from .sn_driver import ChiSnDriver


class ChiRnAgent(uvm_agent):
    """RN agent（激励侧，含 cacheline 模型）."""

    def __init__(self, name, parent, cfg: ChiConfig = None, bus: ChiBus = None):
        super().__init__(name, parent)
        self.cfg = cfg
        self.bus = bus

    def build_phase(self):
        super().build_phase()
        if self.cfg is None:
            try:
                self.cfg = self.cdb_get("cfg")
            except UVMConfigItemNotFound:
                raise RuntimeError(
                    f"{self.get_full_name()} needs a ChiConfig "
                    "(pass cfg=... or set ConfigDB 'cfg')") from None
        if self.bus is None:
            try:
                self.bus = self.cdb_get("bus")
            except UVMConfigItemNotFound:
                raise RuntimeError(
                    f"{self.get_full_name()} needs a ChiBus "
                    "(pass bus=... or set ConfigDB 'bus')") from None

        self.item_port = uvm_analysis_port("item_port", self)
        self.monitor = ChiMonitor("monitor", self, self.cfg, self.bus)
        self.checker = ChiProtocolChecker("protocol_checker", self)

        if self.active():
            self.sequencer = ChiRnSequencer("sequencer", self, self.cfg)
            self.driver = ChiRnDriver("driver", self, self.cfg, self.bus)

    def connect_phase(self):
        super().connect_phase()
        self.monitor.xact_port.connect(self.item_port)
        self.checker.attach(self.monitor)
        if self.active():
            self.driver.seq_item_port.connect(self.sequencer.seq_item_export)

    @property
    def cache(self):
        """RN cacheline 模型（active 时有效）."""
        return getattr(self, "driver", None) and self.driver.cache


class ChiSnAgent(uvm_agent):
    """SN agent（内存端点：普通/DMT 读、写数据接收、DBID 分配）."""

    def __init__(self, name, parent, cfg: ChiConfig = None, bus: ChiBus = None):
        super().__init__(name, parent)
        self.cfg = cfg
        self.bus = bus

    def build_phase(self):
        super().build_phase()
        if self.cfg is None:
            try:
                self.cfg = self.cdb_get("cfg")
            except UVMConfigItemNotFound:
                raise RuntimeError(
                    f"{self.get_full_name()} needs a ChiConfig "
                    "(pass cfg=... or set ConfigDB 'cfg')") from None
        if self.bus is None:
            try:
                self.bus = self.cdb_get("bus")
            except UVMConfigItemNotFound:
                raise RuntimeError(
                    f"{self.get_full_name()} needs a ChiBus "
                    "(pass bus=... or set ConfigDB 'bus')") from None

        self.item_port = uvm_analysis_port("item_port", self)
        self.monitor = ChiMonitor("monitor", self, self.cfg, self.bus)
        self.checker = ChiProtocolChecker("protocol_checker", self)

        if self.active():
            self.driver = ChiSnDriver("driver", self, self.cfg, self.bus)

    def connect_phase(self):
        super().connect_phase()
        self.monitor.xact_port.connect(self.item_port)
        self.checker.attach(self.monitor)

    @property
    def memory(self):
        return getattr(self, "driver", None) and self.driver.memory

    @property
    def control(self):
        return getattr(self, "driver", None) and self.driver.control


class ChiHnAgent(uvm_agent):
    """HN agent（响应侧 + 定向 snoop 发起）."""

    def __init__(self, name, parent, cfg: ChiConfig = None, bus: ChiBus = None):
        super().__init__(name, parent)
        self.cfg = cfg
        self.bus = bus

    def build_phase(self):
        super().build_phase()
        if self.cfg is None:
            try:
                self.cfg = self.cdb_get("cfg")
            except UVMConfigItemNotFound:
                raise RuntimeError(
                    f"{self.get_full_name()} needs a ChiConfig "
                    "(pass cfg=... or set ConfigDB 'cfg')") from None
        if self.bus is None:
            try:
                self.bus = self.cdb_get("bus")
            except UVMConfigItemNotFound:
                raise RuntimeError(
                    f"{self.get_full_name()} needs a ChiBus "
                    "(pass bus=... or set ConfigDB 'bus')") from None

        self.item_port = uvm_analysis_port("item_port", self)
        self.monitor = ChiMonitor("monitor", self, self.cfg, self.bus)
        self.checker = ChiProtocolChecker("protocol_checker", self)

        if self.active():
            self.driver = ChiHnDriver("driver", self, self.cfg, self.bus)

    def connect_phase(self):
        super().connect_phase()
        self.monitor.xact_port.connect(self.item_port)
        self.checker.attach(self.monitor)

    @property
    def memory(self):
        return getattr(self, "driver", None) and self.driver.memory

    async def request_snoop(self, snp, addr, *, ns=0):
        """定向 snoop（转发到 driver）."""
        return await self.driver.request_snoop(snp, addr, ns=ns)
