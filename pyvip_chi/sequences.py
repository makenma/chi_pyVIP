"""
常用序列（对应 SVT 的 svt_chi_rn_transaction_base_sequence 派生序列）.

两层 API：

1. 原始事务序列：用户指定 xact_type（:class:`ChiRnXactSequence` /
   :class:`ChiRnItemSequence`），字段命名与 svt_chi_rn_transaction 对齐
2. cache-aware 序列（自动 miss 处理 + 命中判断）：

* :class:`ChiRnLoadSequence`   - 读一行：命中直接返回，miss 发 ReadShared/ReadUnique
* :class:`ChiRnStoreSequence`  - 写一行：Unique 命中本地写（无总线流量），
                                 miss 先 ReadUnique 再本地写（write-allocate）
* :class:`ChiRnWriteBackSequence` - 脏行写回（WriteBackFull），净行 no-op

用法::

    seq = ChiRnXactSequence("w", xact_type=XactType.WRITENOSNPFULL,
                            addr=0x100, data=bytes(64))
    await seq.start(rn_agent.sequencer)
    assert seq.item.resp_err == RespErr.OK

    load = ChiRnLoadSequence("ld", addr=0x100)
    await load.start(rn_agent.sequencer)
    assert load.hit is False and load.data == expect
"""

from pyuvm import uvm_sequence

from .config import ChiConfig
from .item import ChiRnItem
from .types import RespErr, XactType


class ChiRnItemSequence(uvm_sequence):
    """发送一个手工构造的 item 并等待完成."""

    def __init__(self, name="chi_rn_item_sequence", item: ChiRnItem = None):
        super().__init__(name)
        self.item = item

    async def body(self):
        await self.start_item(self.item)
        await self.finish_item(self.item)
        await self.item.wait_for_done()


class ChiRnXactSequence(uvm_sequence):
    """一次 CHI 事务：显式字段直接使用，其余按 cfg 随机.

    完成后结果在 ``self.item``（resp_err / resp_state / data / dbid）。
    """

    _FIELDS = (
        "xact_type", "addr", "data_size", "qos", "trace_tag", "return_nid", "ns",
        "exp_comp_ack", "is_likely_shared", "snp_attr_is_snoopable",
        "snp_attr_snp_domain_type", "mem_attr_mem_type",
        "mem_attr_read_allocate", "mem_attr_write_allocate",
        "mem_attr_ewa", "mem_attr_override", "mpam", "ldid", "src_type", "txn_id",
        "data", "byte_enable", "dat_rsvdc", "start_delay",
        "stash_nid", "stash_lpid", "stash_lpid_valid",
        "atomic_op", "allow_retry", "order", "pcrd_type", "pcrd_issuer",
    )

    def __init__(self, name="chi_rn_xact_sequence", cfg: ChiConfig = None,
                 **fields):
        super().__init__(name)
        self.cfg = cfg
        for field in self._FIELDS:
            setattr(self, field, fields.pop(field, None))
        if fields:
            raise TypeError(f"unknown fields: {sorted(fields)}")
        self.item: ChiRnItem = None

    async def body(self):
        cfg = self.cfg or getattr(self.sequencer, "cfg", None)
        overrides = {
            field: getattr(self, field)
            for field in self._FIELDS
            if getattr(self, field) is not None
        }
        item = ChiRnItem("chi_rn_item", cfg)
        if cfg.rn_default_exp_comp_ack and "exp_comp_ack" not in overrides \
                and overrides.get("xact_type", XactType.READNOSNP).is_read:
            overrides.setdefault("exp_comp_ack", True)
        item.randomize(cfg.rng, **overrides)
        self.item = item
        await self.start_item(item)
        await self.finish_item(item)
        await item.wait_for_done()


# ----------------------------------------------------------------------
# cache-aware 序列
# ----------------------------------------------------------------------
def _agent_of(sequence) -> "ChiRnAgent":   # noqa: F821
    agent = sequence.sequencer.parent
    return agent


class ChiRnLoadSequence(uvm_sequence):
    """cache-aware 读一行.

    命中（I 以外的有效态）直接从 cache 返回（不发总线请求）；
    miss 发 ReadShared（intent="shared"）或 ReadUnique（intent="unique"）。
    结果：``self.hit`` / ``self.data`` / ``self.state``。
    """

    def __init__(self, name="chi_rn_load", addr: int = None, intent="shared", *, ns=0):
        super().__init__(name)
        self.addr = addr
        self.intent = intent
        self.ns = ns
        self.hit = False
        self.data = None
        self.state = None

    async def body(self):
        agent = _agent_of(self)
        cache = agent.driver.cache
        line_size = agent.cfg.line_size
        line = cache.lookup(self.addr, ns=self.ns)
        if line is not None:
            self.hit = True
            self.state = line.state
            offset = self.addr - line.addr
            self.data = bytes(line.data[offset:offset + line_size])
            return

        xact = (XactType.READUNIQUE if self.intent == "unique"
                else XactType.READSHARED)
        seq = ChiRnXactSequence(
            "load_req", cfg=agent.cfg, xact_type=xact,
            addr=cache.line_addr(self.addr), ns=self.ns, data_size=line_size,
            is_likely_shared=(xact == XactType.READSHARED),
        )
        await seq.start(self.sequencer)
        item = seq.item
        assert item.resp_err == RespErr.OK, item.response_summary()
        self.data = bytes(item.data)
        self.state = item.resp_state


class ChiRnStoreSequence(uvm_sequence):
    """cache-aware 写一行（write-allocate）.

    * 行处于 Unique（UC/UD）：本地写，行变 UD，**无总线流量**
    * 否则：先 ReadUnique 分配（fill UC），再本地写（UD）
    * ``allocate=False``：直接发 WriteUniqueFull（不分配）
    """

    def __init__(self, name="chi_rn_store", addr: int = None, data=None,
                 byte_enable=None, allocate: bool = True, *, ns=0):
        super().__init__(name)
        self.addr = addr
        self.data = data
        self.byte_enable = byte_enable
        self.allocate = allocate
        self.ns = ns
        self.hit = False
        self.traffic = False   # 是否产生总线事务

    async def body(self):
        agent = _agent_of(self)
        cfg = agent.cfg
        cache = agent.driver.cache
        line_size = cfg.line_size
        data = bytes(self.data) if self.data else bytes(line_size)
        if self.addr is None:
            raise ValueError("addr required")

        line = cache.lookup(self.addr, ns=self.ns)
        if line is not None and not line.state.is_shared:
            # Unique 命中：本地写
            self.hit = True
            cache.write(self.addr, data, self.byte_enable, ns=self.ns)
            return

        if not self.allocate:
            seq = ChiRnXactSequence(
                "store_wu", cfg=cfg, xact_type=XactType.WRITEUNIQUEFULL,
                addr=self.addr, ns=self.ns, data_size=line_size, data=data,
                byte_enable=self.byte_enable,
            )
            await seq.start(self.sequencer)
            self.traffic = True
            assert seq.item.resp_err == RespErr.OK, seq.item.response_summary()
            return

        # miss 或 Shared：ReadUnique 拿唯一所有权（fill UC / 失效旧副本）
        alloc = ChiRnXactSequence(
            "store_alloc", cfg=cfg, xact_type=XactType.READUNIQUE,
            addr=cache.line_addr(self.addr), ns=self.ns, data_size=line_size,
            is_likely_shared=False,
        )
        await alloc.start(self.sequencer)
        assert alloc.item.resp_err == RespErr.OK, alloc.item.response_summary()
        cache.write(self.addr, data, self.byte_enable, ns=self.ns)
        self.traffic = True


class ChiRnWriteBackSequence(uvm_sequence):
    """脏行写回（WriteBackFull -> 行失效；WriteCleanFull -> 行变 UC）.

    净行（UC/SC）为 no-op。``mode="clean"`` 用 WriteCleanFull。
    """

    def __init__(self, name="chi_rn_writeback", addr: int = None,
                 mode: str = "back", *, ns=0):
        super().__init__(name)
        self.addr = addr
        self.mode = mode
        self.ns = ns
        self.performed = False

    async def body(self):
        agent = _agent_of(self)
        cache = agent.driver.cache
        line = cache.lookup(self.addr, ns=self.ns)
        if line is None or not line.state.is_dirty:
            return
        xact = (XactType.WRITECLEANFULL if self.mode == "clean"
                else XactType.WRITEBACKFULL)
        seq = ChiRnXactSequence(
            "wb", cfg=agent.cfg, xact_type=xact,
            addr=line.addr, ns=self.ns, data_size=agent.cfg.line_size,
            data=bytes(line.data),
        )
        await seq.start(self.sequencer)
        assert seq.item.resp_err == RespErr.OK, seq.item.response_summary()
        self.performed = True
