"""
RN sequence item（对应 svt_chi_rn_transaction）.

一个 :class:`ChiRnItem` 描述一次完整的 CHI 事务（请求属性 + 数据 +
响应结果 + 延迟控制）。字段命名尽量对齐 SVT VIP，便于激励迁移：

* ``xact_type`` / ``addr`` / ``data_size`` / ``txn_id``
* ``data`` / ``byte_enable``（字节粒度）
* ``exp_comp_ack`` / ``is_likely_shared`` / ``snp_attr_is_snoopable`` /
  ``snp_attr_snp_domain_type`` / ``mem_attr_mem_type``
* ``dat_rsvdc``（每个 DAT flit 一个）

开始/结束通过 cocotb Event 通知（对应 SVT 的 *_begin_event/*_end_event）。
"""

import random

from cocotb.triggers import Event
from pyuvm import uvm_sequence_item

from .config import ChiConfig
from .control import TransactionGate
from .types import (
    MemAttr,
    RespErr,
    RespState,
    SnpAttr,
    XactType,
    bytes_to_size,
    line_address,
)


class ChiRnItem(uvm_sequence_item):
    """CHI RN 事务对象."""

    def __init__(self, name="chi_rn_item", cfg: ChiConfig = None):
        super().__init__(name)
        self.cfg = cfg

        # ---- 请求字段（对应 svt_chi_rn_transaction 同名字段）----
        self.xact_type = XactType.READNOSNP
        self.addr = 0
        self.data_size = 64           # 传输字节数（1..128，2 的幂）
        self.txn_id = None            # None -> driver 自动分配
        self.qos = 0
        self.trace_tag = 0            # REQ TraceTag, preserved on Retry
        self.return_nid = None        # None -> cfg.node_id; ordinary REQ only
        self.ns = 0
        self.excl = 0
        self.exp_comp_ack = False
        self.is_likely_shared = False
        self.snp_attr_is_snoopable = None   # None -> 按 xact_type 推断
        self.snp_attr_snp_domain_type = "inner"
        self.mem_attr_mem_type = "normal"   # normal | device | non_cacheable
        self.mem_attr_read_allocate = True
        self.mem_attr_write_allocate = True
        self.mem_attr_ewa = None       # None: legacy default; bool: independent EWA
        self.mem_attr_override = None  # highest priority, validated ACDE nibble
        self.allow_retry = False
        self.pcrd_type = 0             # PCrdReturn credit class (0..15)
        self.pcrd_issuer = None        # PCrdReturn target; None -> cfg.peer_node_id
        self.order = 0
        self.atomic_op = 0  # ADD, CLR, EOR, SET, SMAX, SMIN, UMAX, UMIN
        self.retry_count = 0

        # ---- 数据 ----
        self.data = bytearray()        # 写数据 / 读数据回填（字节粒度）
        self.byte_enable = bytearray() # 写字节使能（空 = 全使能）
        self.dat_rsvdc = []            # 每个 DAT flit 的 RSVDC

        # ---- 延迟控制（周期数）----
        self.start_delay = 0
        self.dat_flit_delay = []       # DAT flit 之间的间隔（写数据）
        self.write_data_gate = TransactionGate()
        self.comp_ack_gate = TransactionGate()

        # ---- 扩展字段（dsu_e profile）----
        self.mpam = 0
        self.ldid = 0
        self.src_type = None           # None: cfg.rn_src_type (DSU integration)

        # ---- v0.3 stash 字段（复用 ReturnNID/ReturnTxnID 槽位）----
        self.stash_nid = None        # None -> 非 stash 请求
        self.stash_lpid = 0
        self.stash_lpid_valid = False

        # ---- 响应结果 ----
        self.resp_err = RespErr.OK
        self.resp_state = RespState.I   # 线上 Resp 解码出的本地状态
        self.resp_wire = 0              # 线上 Resp 原始编码（WireResp）
        self.dbid = None
        self.comp_seen = False
        self.dbid_seen = False
        self.snoop_hits = []            # 事务期间命中本行的 snoop 记录

        # ---- 事件 ----
        self._events = {
            "req_begin": Event(),
            "req_end": Event(),
            "write_data_end": Event(),
            "comp_begin": Event(),
            "done": Event(),
        }

    # ------------------------------------------------------------------
    # 事件接口
    # ------------------------------------------------------------------
    def _fire(self, kind):
        self._events[kind].set()

    def begin(self, kind):
        self._events[f"{kind}_begin"].set()

    def end(self, kind):
        self._events[f"{kind}_end"].set()

    def is_done(self) -> bool:
        return self._events["done"].is_set()

    async def wait_for_done(self):
        await self._events["done"].wait()

    async def wait_for_req_end(self):
        await self._events["req_end"].wait()

    # ------------------------------------------------------------------
    # 属性辅助
    # ------------------------------------------------------------------
    @property
    def size_field(self) -> int:
        return bytes_to_size(self.data_size)

    @property
    def line_addr(self) -> int:
        return line_address(self.addr, self.cfg.line_size if self.cfg else 64)

    def resolved_snp_attr(self) -> SnpAttr:
        if self.snp_attr_is_snoopable is None:
            snoopable = self.xact_type.is_coherent
        else:
            snoopable = self.snp_attr_is_snoopable
        return SnpAttr.SNOOPABLE if snoopable else SnpAttr.NON_SNOOPABLE

    def resolved_mem_attr(self) -> int:
        if self.mem_attr_override is not None:
            value = self.mem_attr_override
        else:
            if self.mem_attr_mem_type == 'device':
                value = MemAttr.DEVICE
            elif self.mem_attr_mem_type == 'non_cacheable':
                value = MemAttr.non_cacheable()
            elif self.mem_attr_mem_type == 'normal':
                value = MemAttr.cacheable(self.mem_attr_read_allocate or self.mem_attr_write_allocate)
            else:
                raise ValueError('Unknown memory type')
            if self.mem_attr_ewa is not None:
                if self.mem_attr_ewa not in (False, True):
                    raise ValueError('mem_attr_ewa must be a bit or None')
                value = (value & ~1) | int(self.mem_attr_ewa)
        if not isinstance(value, int) or value not in (0, 1, 2, 3, 5, 13):
            raise ValueError('Illegal MemAttr ACDE combination')
        # CHI E.b 2.9.3: Device-nRnE has endpoint ordering.
        if value == 2 and self.order != 3:
            raise ValueError('Device nRnE (MemAttr=2) requires Order=3')
        return value

    @property
    def request_opcode(self):
        from .types import ReqOpcode
        return ReqOpcode(int(self.xact_type.opcode) + (self.atomic_op if self.xact_type in (XactType.ATOMICSTORE, XactType.ATOMICLOAD) else 0))

    @property
    def return_size(self):
        return self.data_size // 2 if self.xact_type == XactType.ATOMICCOMPARE else self.data_size

    def is_write(self) -> bool:
        return self.xact_type.is_write or self.xact_type.is_atomic

    def is_read(self) -> bool:
        return self.xact_type.is_read or (self.xact_type.is_atomic and self.xact_type != XactType.ATOMICSTORE)

    def write_byte_enable(self) -> bytearray:
        """有效写 BE（未提供时按数据长度全使能）."""
        if self.byte_enable:
            return self.byte_enable
        return bytearray(b"\x01") * len(self.data)

    # ------------------------------------------------------------------
    # 随机化（无 constraint solver，按 cfg 抽取；显式覆盖优先）
    # ------------------------------------------------------------------
    def randomize(self, rng: random.Random = None, **overrides):
        rng = rng or random
        cfg = self.cfg

        for key, value in overrides.items():
            if not hasattr(self, key):
                raise TypeError(f"ChiRnItem has no field {key}")
            setattr(self, key, value)

        if self.xact_type == XactType.PCRDRETURN:
            return self  # Control request: no address/data randomization.

        if self.addr == 0:
            line = rng.randrange(0, 256)          # 256 条 line 空间
            self.addr = line * cfg.line_size + rng.randrange(0, 8) * 8
        if self.data_size is None:
            self.data_size = rng.choice((8, 16, 32, 64))
        if self.is_write() and not self.data:
            self.data = bytearray(rng.getrandbits(8)
                                  for _ in range(self.data_size))
        if self.is_write() and not self.byte_enable:
            if self.xact_type.is_partial:
                # PTL 写：随机字节使能（至少 1 字节有效）
                while True:
                    self.byte_enable = bytearray(
                        rng.getrandbits(1) for _ in range(len(self.data)))
                    if any(self.byte_enable):
                        break
            else:
                self.byte_enable = bytearray(b"\x01") * len(self.data)
        return self

    # ------------------------------------------------------------------
    def response_summary(self) -> str:
        return (f"{self.xact_type.value} addr={self.addr:#x} "
                f"txn_id={self.txn_id} err={self.resp_err.name} "
                f"state={self.resp_state.name}"
                + (f" data[0:8]={bytes(self.data[:8]).hex()}" if self.data else ""))

    def __repr__(self):
        return (f"ChiRnItem({self.xact_type.value}, addr={self.addr:#x}, "
                f"size={self.data_size}, txn_id={self.txn_id}, "
                f"done={self.is_done()})")
