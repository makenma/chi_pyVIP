"""
ChiBus: CHI 信号集合（对应 svt_chi_if / svt_chi_rn_if / svt_chi_sn_if）.

cocotb 无法直接访问 SV interface，因此把逻辑信号名映射到 DUT 层次上的
cocotb 信号句柄。一个 CHI 端口包含 6 个 flit 通道 + link 激活信号，
按节点视角分为 RN 侧 / HN 侧两组信号名：

=========  ============  ============
通道        RN 侧信号      HN 侧信号
=========  ============  ============
RN→HN REQ  txreq*        rxreq*
RN→HN RSP  txrsp*        rxrsp*   (CompAck / SnpResp)
RN→HN DAT  txdat*        rxdat*   (写数据 / SnpRespData)
HN→RN RSP  rxrsp*        txrsp*   (Comp / DBIDResp)
HN→RN DAT  rxdat*        txdat*   (CompData)
HN→RN SNP  rxsnp*        txsnp*
=========  ============  ============

用法::

    bus = ChiBus.from_entity(dut, prefix="chi_rn_", side="rn")
    bus = ChiBus.from_entity(dut, prefix="chi_hn_", side="hn")
"""

# 每个通道的 4 类信号后缀（前缀 + 通道名 + 后缀）
_FLIT_SUFFIXES = ("flitpend", "flitv", "flit", "lcrdv")

# 各侧的通道名（TX/RX 是节点视角；SN-F 无 snoop 通道）
_SIDE_CHANNELS = {
    "rn": ("txreq", "txrsp", "txdat", "rxrsp", "rxdat", "rxsnp"),
    "hn": ("rxreq", "rxrsp", "rxdat", "txrsp", "txdat", "txsnp"),
    "sn": ("rxreq", "rxrsp", "rxdat", "txrsp", "txdat"),
}

_LINK_SIGNALS = (
    "txsactive", "rxsactive",
    "txlinkactivereq", "txlinkactiveack",
    "rxlinkactivereq", "rxlinkactiveack",
)


def _all_signal_names(side: str):
    names = set(_LINK_SIGNALS)
    for channel in _SIDE_CHANNELS[side]:
        for suffix in _FLIT_SUFFIXES:
            names.add(f"{channel}{suffix}")
    return names


def read_int(handle) -> int:
    """读取 cocotb 信号句柄的值并转成 int（X/Z 当作 0）."""
    if handle is None:
        return 0
    value = handle.value
    if isinstance(value, int):
        return value
    try:
        return int(value.to_unsigned())  # LogicArray
    except (ValueError, AttributeError, TypeError):
        pass
    try:
        return int(value)  # Logic 标量（'0'/'1'）
    except (ValueError, TypeError):
        return 0  # X/Z


def read_bool(handle) -> bool:
    """读取 1bit 信号."""
    if handle is None:
        return False
    value = handle.value
    if isinstance(value, int):
        return value == 1
    return value == 1  # Logic 与 int 可直接比较，X/Z 不等于 1


def read_int_checked(handle) -> int:
    """Read a protocol-valid signal without converting X/Z to an opcode or ID.

    Unlike the convenience reader used for inactive datapaths, passive checks
    must preserve unknowns as errors. Callers decide when the signal is valid.
    """
    if handle is None:
        raise ValueError('Missing CHI signal')
    value = handle.value
    if isinstance(value, int):
        return value
    try:
        return int(value.to_unsigned())
    except AttributeError:
        return int(value)


def write_val(handle, value: int) -> None:
    """向信号写 int 值（自动按信号位宽截断）."""
    if handle is None:
        return
    width = len(handle)
    if width and value >= (1 << width):
        value &= (1 << width) - 1
    handle.value = value


class ChiBus:
    """一个 CHI 端口的信号集合（RN 或 HN 视角）."""

    def __init__(self, aclk, areset_n, signals=None, name="chi", side="rn"):
        if side not in _SIDE_CHANNELS:
            raise ValueError(f"unknown side: {side}")
        self.name = name
        self.side = side
        self.aclk = aclk
        self.areset_n = areset_n
        self._signals = dict(signals or {})

    # ------------------------------------------------------------------
    @classmethod
    def from_entity(
        cls,
        entity,
        prefix: str = "",
        side: str = "rn",
        *,
        clock_name: str = "aclk",
        reset_name: str = "areset_n",
        name: str = None,
    ) -> "ChiBus":
        """从 cocotb 层次对象收集 CHI 信号.

        :param prefix: 信号前缀，例如 ``chi_rn_`` -> ``chi_rn_txreqflitv``
        """
        aclk = getattr(entity, clock_name, None)
        areset_n = getattr(entity, reset_name, None)
        if aclk is None:
            raise ValueError(f"{clock_name} not found on {entity._name}")
        signals = {}
        for logical in _all_signal_names(side):
            handle = getattr(entity, f"{prefix}{logical}", None)
            if handle is not None:
                signals[logical] = handle
        missing = _all_signal_names(side) - set(signals)
        if missing:
            raise ValueError(
                f"missing CHI signals with prefix {prefix!r} on "
                f"{entity._name}: {sorted(missing)}"
            )
        bus = cls(aclk, areset_n, signals,
                  name=name or f"chi_{side}", side=side)
        bus._entity_name = getattr(entity, "_name", "dut")
        bus._prefix = prefix
        return bus

    # ------------------------------------------------------------------
    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        signals = self.__dict__.get("_signals", {})
        return signals.get(name)

    def __getitem__(self, name: str):
        return self._signals.get(name)

    def has(self, name: str) -> bool:
        return name in self._signals

    def signal_names(self):
        return tuple(self._signals)

    def read(self, name: str) -> int:
        return read_int(self._signals.get(name))

    def read_bool(self, name: str) -> bool:
        return read_bool(self._signals.get(name))

    def write(self, name: str, value: int) -> None:
        write_val(self._signals.get(name), value)

    def channels(self):
        """本侧包含的通道名列表（'txreq' 等）."""
        return _SIDE_CHANNELS[self.side]

    def __repr__(self):
        return (
            f"ChiBus(name={self.name!r}, side={self.side!r}, "
            f"signals={len(self._signals)}, "
            f"prefix={getattr(self, '_prefix', '')!r})"
        )
