"""
pyvip_chi — 基于 pyuvm + cocotb 的 AMBA 5 CHI VIP（Issue B 子集）.

参照 Synopsys AMBA CHI VIP（svt_chi_*）的架构与激励模型实现：

* 链路层：L-credit 流控 + link 激活握手（link.py）
* RN agent：事务级激励（字段对齐 svt_chi_rn_transaction）+ cacheline
  状态模型（I/UC/UD/SC/SD）+ snoop 响应决策
* HN agent：Home 节点行为（内存模型 + snoop 发起 + Comp/CompData/
  CompDBIDResp 响应）
* monitor：flit 解码 / 事务重组 / credit 检查
"""

from .agent import ChiHnAgent, ChiRnAgent, ChiSnAgent
from .bus import ChiBus
from .cache import ChiCache, CacheLine, SnoopDecision
from .checker import ChiProtocolChecker
from .config import ChiConfig, DelayConfig
from .control import TransactionGate
from .sn_control import SnResponseControl
from .flit import DatFlit, FlitWidths, ReqFlit, RspFlit, SnpFlit
from .item import ChiRnItem
from .link import NodeLink, RxReceiver, TxSender
from .memory import ChiMemory
from .monitor import ChiMonitor
from .sequencer import ChiRnSequencer
from .hn_driver import ChiHnDriver
from .rn_driver import ChiRnDriver
from .sn_driver import ChiSnDriver
from .sequences import (
    ChiRnItemSequence,
    ChiRnLoadSequence,
    ChiRnStoreSequence,
    ChiRnWriteBackSequence,
    ChiRnXactSequence,
)
from .types import (
    ChiChannel,
    DatOpcode,
    MemAttr,
    OrderType,
    ReqOpcode,
    RespErr,
    RespState,
    RspOpcode,
    SnpAttr,
    SnpOpcode,
    WireResp,
    XactType,
    bytes_to_size,
    line_address,
    size_to_bytes,
    state_to_wire,
    wire_to_state,
)

__version__ = "0.1.0"

__all__ = [
    "ChiRnAgent", "ChiHnAgent", "ChiSnAgent", "ChiBus", "ChiConfig", "DelayConfig",
    "ChiCache", "CacheLine", "SnoopDecision", "ChiMemory", "ChiMonitor", "ChiProtocolChecker",
    "ChiRnSequencer", "ChiRnItem", "ChiRnItemSequence", "ChiRnXactSequence",
    "ChiRnLoadSequence", "ChiRnStoreSequence", "ChiRnWriteBackSequence",
    "NodeLink", "TxSender", "RxReceiver", "ChiHnDriver", "ChiSnDriver",
    "SnoopUnsupported", "WireResp", "state_to_wire", "wire_to_state",
    "transfer_window", "data_id_for_offset",
    "ReqFlit", "RspFlit", "DatFlit", "SnpFlit", "FlitWidths",
    "ChiChannel", "ReqOpcode", "RspOpcode", "DatOpcode", "SnpOpcode",
    "XactType", "RespState", "RespErr", "MemAttr", "SnpAttr", "OrderType",
    "bytes_to_size", "size_to_bytes", "line_address",
]
