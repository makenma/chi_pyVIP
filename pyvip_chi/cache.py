"""
RN cacheline 模型（对应 CHI-E 规范的 RN-F cache 状态机子集）.

本地缓存状态：I / UC / UD / SC / SD（:class:`pyvip_chi.types.RespState`）。
线上 Resp 字段编码（Resp[1:0]=权限 + Resp[2]=PassDirty）与本模型分离，
snoop 决策输出 :class:`WireResp`（对应审核意见 #2/#5）。

决策表规则（对应审核意见 #5）：

* 失效类 snoop（SnpUnique/CleanInvalid/MakeInvalid/Stash 类）：行 -> I；
  脏行交回数据（Resp=I_PD）；MakeInvalid 丢弃脏数据不回传（Resp=I）
* SnpShared：UC -> SC（**不得保留 Unique**，否则另一 RN 的共享副本过期）；
  DNGSD=0 时脏行可保留 SD 并交回数据副本（Resp=SD=3，不转移脏责任）
* SnpClean/SnpNotSharedDirty/SnpCleanShared：脏行交回数据并降 SC（SC_PD）；
  DoNotGoToSD=1 时不得进入/保留 SD
* 响应框架：**带数据时只发 SnpRespData（单响应），不带数据只发 SnpResp**
* Fwd 类 snoop（DCT）的数据与双路径状态由 RN driver 按 CHI-E 4.8.3 处理
"""

from .types import (
    RespState,
    SnpOpcode,
    WireResp,
    line_address,
    state_to_wire,
    wire_resp,
)


class CacheLine:
    """一条 cacheline：状态 + 数据."""

    __slots__ = ("addr", "ns", "state", "data")

    def __init__(self, addr: int, line_size: int, ns=0):
        self.addr = addr
        self.ns = ns
        self.state = RespState.I
        self.data = bytearray(line_size)

    def fill(self, state: RespState, data=None):
        if data is not None:
            n = min(len(data), len(self.data))
            self.data[:n] = data[:n]
        self.state = state

    def __repr__(self):
        return (f"CacheLine({self.addr:#x}, {self.state.name}, "
                f"{bytes(self.data[:8]).hex()}...)")


class SnoopDecision:
    """snoop 响应决策."""

    __slots__ = ("new_state", "resp", "with_data")

    def __init__(self, new_state: RespState, resp: WireResp, with_data: bool):
        self.new_state = new_state   # snoop 处理后的本地新状态
        self.resp = resp             # 线上 Resp 编码（报告处理后保留的状态）
        self.with_data = with_data   # 是否回 SnpRespData（整行、全 BE）

    def __repr__(self):
        return (f"SnoopDecision(new={self.new_state.name}, "
                f"resp={self.resp.name}, data={int(self.with_data)})")


def _clean_state(state: RespState, to_shared: bool) -> RespState:
    """保留行时按共享/唯一语义选择保持或降级."""
    if to_shared:
        return RespState.SC if not state.is_dirty else state
    return state


def decide(state: RespState, snp: SnpOpcode, do_not_go_to_sd: bool = False,
           line_size: int = 64, *, ret_to_src=False) -> SnoopDecision:
    """RN-F snoop 响应决策表（不修改状态，调用方负责 apply）."""
    valid = state.is_valid
    dirty = state.is_dirty

    # ---- 失效类 ----
    if snp in (SnpOpcode.SNP_UNIQUE, SnpOpcode.SNP_UNIQUE_STASH,
               SnpOpcode.SNP_CLEAN_INVALID):
        # 行 -> I；脏行交回数据（Resp 报 I_PD）。净行也必须报失效后
        # 状态 I（hnf checker：失效类 snoop 响应 Resp[1:0] 必须为 I）
        if valid and dirty:
            return SnoopDecision(RespState.I, WireResp.I_PD, True)
        return SnoopDecision(RespState.I, WireResp.I,
                             state == RespState.SC and ret_to_src and snp == SnpOpcode.SNP_UNIQUE)

    if snp in (SnpOpcode.SNP_MAKE_INVALID, SnpOpcode.SNP_MAKE_INVALID_STASH):
        # 丢弃（含脏数据），Resp 报 I
        return SnoopDecision(RespState.I, WireResp.I, False)

    # ---- 共享保留类 ----
    if snp in (SnpOpcode.SNP_SHARED, SnpOpcode.SNP_CLEAN_SHARED):
        if not valid:
            return SnoopDecision(RespState.I, WireResp.I, False)
        if not dirty:
            # UC 必须降 SC：请求方将持有共享副本
            new = RespState.SC if state == RespState.UC else state
            return SnoopDecision(new, state_to_wire(new), state == RespState.SC and ret_to_src)
        if snp == SnpOpcode.SNP_SHARED and not do_not_go_to_sd:
            # 保留 SD，交回数据副本
            # Retaining dirty responsibility: SnpRespData_SD, not SC_PD.
            return SnoopDecision(RespState.SD, WireResp.SD, True)
        # SnpCleanShared 或 DNGSD：交回数据并降 SC（不得保留脏态）
        return SnoopDecision(RespState.SC, WireResp.SC_PD, True)

    # ---- clean 化类（请求方要 clean/NotSharedDirty 副本）----
    if snp in (SnpOpcode.SNP_CLEAN, SnpOpcode.SNP_NOT_SHARED_DIRTY,
               SnpOpcode.SNP_PREFER_UNIQUE):
        if not valid:
            return SnoopDecision(RespState.I, WireResp.I, False)
        if dirty:
            # 脏行交回数据并降 SC：请求方将持有副本（NotSharedDirty/clean），
            # 本端不得保留 Unique，否则权限模型重叠（hnf checker 实测）
            return SnoopDecision(RespState.SC, WireResp.SC_PD, True)
        # Table 4-42: a valid clean line becomes shared (or invalid).
        return SnoopDecision(RespState.SC, WireResp.SC, state == RespState.SC and ret_to_src)

    if snp == SnpOpcode.SNP_QUERY:
        return SnoopDecision(state, state_to_wire(state, pass_dirty=False), False)

    # ---- 状态保留类 ----
    if snp == SnpOpcode.SNP_ONCE:
        if not valid:
            return SnoopDecision(RespState.I, WireResp.I, False)
        if dirty:
            # Table 4-30: retained UD/SD has Resp=2/3, no PassDirty.
            resp = WireResp.UC if state == RespState.UD else WireResp.SD
            return SnoopDecision(state, resp, True)
        return SnoopDecision(state, state_to_wire(state), state == RespState.SC and ret_to_src)

    if snp in (SnpOpcode.SNP_STASH_UNIQUE, SnpOpcode.SNP_STASH_SHARED):
        # StashOnce is a hint: preserve the local state, without PassDirty.
        return SnoopDecision(state, state_to_wire(state, pass_dirty=False), False)

    # Fwd 类（DCT）与其余未覆盖类型：调用方负责报错
    raise SnoopUnsupported(f"snoop opcode {snp.name} not supported")


class SnoopUnsupported(Exception):
    """VIP 未实现的 snoop 类型（Fwd/DCT 等）——显式失败而非静默处理."""


_FWD_TO_BASE = {
    SnpOpcode.SNP_SHARED_FWD: SnpOpcode.SNP_SHARED,
    SnpOpcode.SNP_CLEAN_FWD: SnpOpcode.SNP_CLEAN,
    SnpOpcode.SNP_ONCE_FWD: SnpOpcode.SNP_ONCE,
    SnpOpcode.SNP_NOT_SHARED_DIRTY_FWD: SnpOpcode.SNP_NOT_SHARED_DIRTY,
    SnpOpcode.SNP_UNIQUE_FWD: SnpOpcode.SNP_UNIQUE,
    SnpOpcode.SNP_PREFER_UNIQUE_FWD: SnpOpcode.SNP_PREFER_UNIQUE,
}


class ChiCache:
    """RN 的 cacheline 目录（稀疏 dict，按 line 地址索引）."""

    def __init__(self, line_size: int = 64):
        self.line_size = line_size
        self.lines = {}   # (NS, line_addr) -> CacheLine

    # ------------------------------------------------------------------
    def line_addr(self, addr: int) -> int:
        return line_address(addr, self.line_size)

    def key(self, addr, ns=0):
        if ns not in (0, 1):
            raise ValueError("NS must be 0 or 1")
        return (int(ns), self.line_addr(addr))

    def lookup(self, addr: int, *, ns=0):
        """返回有效 CacheLine（无效/缺失返回 None）."""
        line = self.lines.get(self.key(addr, ns))
        if line is not None and line.state != RespState.I:
            return line
        return None

    def get_or_alloc(self, addr: int, *, ns=0) -> CacheLine:
        la = self.line_addr(addr)
        key = self.key(addr, ns)
        line = self.lines.get(key)
        if line is None:
            line = CacheLine(la, self.line_size, ns)
            self.lines[key] = line
        return line

    def invalidate(self, addr: int, *, ns=0):
        line = self.lines.get(self.key(addr, ns))
        if line is not None:
            line.state = RespState.I

    def update(self, addr: int, state: RespState, data=None, *, ns=0):
        line = self.get_or_alloc(addr, ns=ns)
        line.fill(state, data)

    # ------------------------------------------------------------------
    def decide_snoop(self, snp: SnpOpcode, addr: int,
                     do_not_go_to_sd: bool = False, *, ns=0, ret_to_src=False) -> SnoopDecision:
        # Fwd（DCT）变体复用基础变体的状态迁移决策；数据/响应框架由
        # driver 按 Fwd 语义单独构造（SnpRespFwded + 可选直达数据）
        snp = _FWD_TO_BASE.get(snp, snp)
        line = self.lines.get(self.key(addr, ns))
        state = line.state if line is not None else RespState.I
        return decide(state, snp, do_not_go_to_sd, self.line_size, ret_to_src=ret_to_src)

    def apply_snoop(self, addr: int, decision: SnoopDecision, *, ns=0):
        if decision.new_state == RespState.I:
            line = self.lines.get(self.key(addr, ns))
            if line is not None:
                line.state = RespState.I
        else:
            self.update(addr, decision.new_state, ns=ns)

    # ------------------------------------------------------------------
    def read(self, addr: int, nbytes: int, *, ns=0) -> bytes:
        line = self.lookup(addr, ns=ns)
        if line is None:
            raise KeyError(f"cache miss at {addr:#x}")
        offset = addr - line.addr
        return bytes(line.data[offset:offset + nbytes])

    def write(self, addr: int, data, byte_enable=None, *, ns=0):
        """命中写（不产生总线流量）；要求行处于 Unique 态由调用方保证."""
        line = self.lookup(addr, ns=ns)
        if line is None:
            raise KeyError(f"cache miss at {addr:#x}")
        offset = addr - line.addr
        for i, b in enumerate(data):
            if byte_enable is None or (byte_enable[i] if i < len(byte_enable) else 0):
                line.data[offset + i] = b & 0xFF
        line.state = RespState.UD if not line.state.is_shared else RespState.SD

    def valid_lines(self):
        return {la: ln for la, ln in self.lines.items() if ln.state.is_valid}

    def dirty_lines(self):
        return {la: ln for la, ln in self.lines.items() if ln.state.is_dirty}

    def __len__(self):
        return len(self.valid_lines())

    def summary(self) -> str:
        return ", ".join(
            f"NS{la[0]}:{la[1]:#x}:{ln.state.name}"
            for la, ln in sorted(self.valid_lines().items())
        )
