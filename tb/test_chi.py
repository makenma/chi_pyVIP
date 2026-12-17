#!/usr/bin/env python3
"""pyvip_chi 自测（pyuvm 测试，Verilator 运行，DSU-E flit 布局）.

测试列表：

1. ``ChiFlitGoldenTest``    - 金样本位测试：按 dsu_chie_defines.sv 的位区间
   逐字段验证 pack 位置（独立于 pack/unpack 互逆）
2. ``ChiNonCoherentTest``   - SVT 示例式定向：WriteNoSnpFull/Ptl + ReadNoSnp
3. ``ChiCoherentCacheTest`` - cache-aware load/store + snoop（单响应框架）
4. ``ChiSnTest``            - SN-F 端点：普通读/写（DBID）+ 回读
5. ``ChiSnDmtTest``         - SN-F DMT：ReadReceipt + CompData 直达 ReturnNID
6. ``ChiRandomTest``        - 随机延迟 + 浅 credit + 寄存切片（真实启用）
   + 参考模型比对 + 总线流量计数 + monitor 完成记录/排空断言
"""

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ClockCycles, RisingEdge
import pyuvm
from pyuvm import ConfigDB, uvm_env, uvm_test

from pyvip_chi import (
    ChiBus,
    ChiConfig,
    ChiHnAgent,
    ChiRnAgent,
    ChiRnLoadSequence,
    ChiRnStoreSequence,
    ChiRnWriteBackSequence,
    ChiRnXactSequence,
    ChiSnAgent,
    DelayConfig,
    RespErr,
    RespState,
    SnpOpcode,
    WireResp,
    XactType,
)

LINE = 64
BASE = 0x0010_0000


# ----------------------------------------------------------------------
# 环境
# ----------------------------------------------------------------------
class ChiEnv(uvm_env):
    """RN agent + 对端 agent（hn 或 sn，由 peer_kind 决定）."""

    def build_phase(self):
        dut = cocotb.top
        self.peer_kind = ConfigDB().get(None, "", "peer_kind")
        self.rn_cfg = ConfigDB().get(None, "", "rn_cfg")
        self.peer_cfg = ConfigDB().get(None, "", "hn_cfg")
        self.rn = ChiRnAgent(
            "rn", self, cfg=self.rn_cfg,
            bus=ChiBus.from_entity(dut, "chi_rn_", side="rn"))
        peer_cls = ChiHnAgent if self.peer_kind == "hn" else ChiSnAgent
        self.peer = peer_cls(
            "peer", self, cfg=self.peer_cfg,
            bus=ChiBus.from_entity(dut, "chi_hn_",
                                   side="hn" if self.peer_kind == "hn" else "sn"))


async def do_reset(dut, cycles=8):
    dut.areset_n.value = 0
    await ClockCycles(dut.aclk, cycles)
    dut.areset_n.value = 1
    await ClockCycles(dut.aclk, 2)


async def wait_link(env, timeout_cycles=300):
    rn_link = env.rn.driver.link
    peer_link = env.peer.driver.link
    for _ in range(timeout_cycles):
        if rn_link.is_active() and peer_link.is_active():
            return
        await RisingEdge(cocotb.top.aclk)
    raise TimeoutError("link activation timeout")


async def settle(cycles=8):
    await ClockCycles(cocotb.top.aclk, cycles)


# ----------------------------------------------------------------------
# Test 0: 金样本位测试（dsu_chie_defines 的位区间）
# ----------------------------------------------------------------------
def golden_bit_test():
    from pyvip_chi.flit import DatFlit, ReqFlit, RspFlit, SnpFlit

    w = ChiConfig.dsu_e_rn().widths
    assert (w.flit_width("req"), w.flit_width("rsp"),
            w.flit_width("dat"), w.flit_width("snp")) == (172, 75, 426, 133)

    def bits(raw, hi, lo):
        return (raw >> lo) & ((1 << (hi - lo + 1)) - 1)

    rn0 = ChiConfig.dsu_e_rn()
    r = ReqFlit(w, tgt_id=0x555, src_id=0x7AA, txn_id=0xABC, opcode=0x1D,
                addr=0x123456789ABC, size=6, exp_comp_ack=1, ldid=0x2A,
                mpam=0x123, return_nid=rn0.node_id, return_txn_id=0x77)
    raw = r.pack()
    assert bits(raw, 14, 4) == 0x555          # TgtID [14:4]
    assert bits(raw, 25, 15) == 0x7AA         # SrcID [25:15]
    assert bits(raw, 37, 26) == 0xABC         # TxnID [37:26]
    assert bits(raw, 48, 38) == rn0.node_id   # RNID/ReturnNID [48:38]
    assert bits(raw, 61, 50) == 0x77          # ReturnTxnID [61:50]
    assert bits(raw, 68, 62) == 0x1D          # Opcode [68:62]
    assert bits(raw, 71, 69) == 6             # Size [71:69]
    assert bits(raw, 119, 72) == 0x123456789ABC  # Addr [119:72]
    assert bits(raw, 143, 143) == 1           # ExpCompAck
    assert bits(raw, 157, 147) == 0x123       # MPAM [157:147]
    assert bits(raw, 171, 166) == 0x2A        # LDID 扩展

    d = DatFlit(w, tgt_id=4, src_id=0, txn_id=7, home_nid=2, opcode=4,
                data_id=2, dbid=9, be=0xFFFFFFFF, data=0xDEADBEEF << 200)
    raw = d.pack()
    assert bits(raw, 48, 38) == 2             # HomeNID [48:38]
    assert bits(raw, 52, 49) == 4             # DAT opcode（4bit）[52:49]
    assert bits(raw, 80, 79) == 2             # DataID [80:79]
    assert bits(raw, 76, 65) == 9             # DBID [76:65]
    assert bits(raw, 129, 98) == 0xFFFFFFFF   # BE [129:98]
    assert bits(raw, 385, 130) == 0xDEADBEEF << 200  # DATA [385:130]

    s = SnpFlit(w, src_id=2, txn_id=5, opcode=7, addr=0x123456789A >> 3,
                tgt_id=4, ret_to_src=1)
    raw = s.pack()
    assert bits(raw, 54, 50) == 7             # SNP opcode [54:50]
    assert bits(raw, 99, 55) == 0x123456789A >> 3   # Addr[47:3] [99:55]
    assert bits(raw, 102, 102) == 1           # RetToSrc
    assert bits(raw, 131, 121) == 4           # HNF 路由扩展 TgtID [131:121]

    sp = RspFlit(w, tgt_id=4, src_id=2, txn_id=3, opcode=5, resp=6, dbid=0x123)
    raw = sp.pack()
    assert bits(raw, 42, 38) == 5             # RSP opcode [42:38]
    assert bits(raw, 47, 45) == 6             # Resp: PD=1 + Unique
    assert bits(raw, 65, 54) == 0x123         # DBID [65:54]

    for f in (r, d, s, sp):
        cls = type(f)
        assert cls.unpack(w, f.pack()).pack() == f.pack()


@pyuvm.test(timeout_time=60, timeout_unit="us")
class ChiFlitGoldenTest(uvm_test):
    """金样本位测试：flit 字段位置 == dsu_chie_defines.sv 位区间."""

    def build_phase(self):
        pass

    async def run_phase(self):
        self.raise_objection()
        golden_bit_test()
        self.logger.info("golden bit-position test vs dsu_chie_defines: PASS")
        self.drop_objection()


# ----------------------------------------------------------------------
# Test 1: 非一致读写（SVT directed sequence 风格）
# ----------------------------------------------------------------------
@pyuvm.test(timeout_time=400, timeout_unit="us")
class ChiNonCoherentTest(uvm_test):
    """WriteNoSnpFull/Ptl + ReadNoSnp，数据回读比对（含 BE 语义）."""

    def build_phase(self):
        ConfigDB().set(None, "*", "peer_kind", "hn")
        ConfigDB().set(None, "*", "rn_cfg", ChiConfig.dsu_e_rn(node_id=4, peer_node_id=2))
        ConfigDB().set(None, "*", "hn_cfg", ChiConfig.dsu_e_hn(node_id=2, peer_node_id=4))
        self.env = ChiEnv("env", self)

    async def run_phase(self):
        self.raise_objection()
        dut = cocotb.top
        cocotb.start_soon(Clock(dut.aclk, 10, unit="ns").start())
        dut.reg_slice_en.value = 0
        await do_reset(dut)
        await wait_link(self.env)

        cfg = self.env.rn.cfg
        seqr = self.env.rn.sequencer
        magic = b"\xde\xad\xbe\xef\xfe\xed\xbe\xef"

        for i in range(4):
            addr = BASE + (i << 8)
            if i % 2:
                xact, be = XactType.WRITENOSNPFULL, None
            else:
                xact = XactType.WRITENOSNPPTL
                be = bytearray(b"\x01") * LINE
                be[8:16] = b"\x00" * 8     # 中间 8 字节不写
            wdata = (magic * 8)[:LINE]
            w = ChiRnXactSequence(
                f"w{i}", cfg=cfg, xact_type=xact, addr=addr,
                data_size=LINE, data=bytearray(wdata), byte_enable=be,
                snp_attr_is_snoopable=False,
                mem_attr_mem_type="non_cacheable",
                dat_rsvdc=list(range(2)),
            )
            await w.start(seqr)
            assert w.item.resp_err == RespErr.OK, w.item.response_summary()

            r = ChiRnXactSequence(
                f"r{i}", cfg=cfg, xact_type=XactType.READNOSNP, addr=addr,
                data_size=LINE, snp_attr_is_snoopable=False,
                mem_attr_mem_type="non_cacheable", exp_comp_ack=True,
            )
            await r.start(seqr)
            assert r.item.resp_err == RespErr.OK, r.item.response_summary()
            expect = bytearray(wdata)
            if be is not None:
                for j in range(LINE):
                    if not be[j]:
                        expect[j] = 0
            assert bytes(r.item.data) == bytes(expect), (
                f"readback mismatch @ {addr:#x} (i={i}): "
                + "first diff @ "
                + str(next((j for j in range(LINE)
                            if r.item.data[j] != expect[j]), None)))

        # 偏移/小尺寸读（DataID 偏移路径；[8:16) 未写）
        r8 = ChiRnXactSequence(
            "r8", cfg=cfg, xact_type=XactType.READNOSNP, addr=BASE + 16,
            data_size=8, snp_attr_is_snoopable=False)
        await r8.start(seqr)
        assert bytes(r8.item.data) == magic, r8.item.response_summary()

        assert self.env.rn.monitor.error_count == 0
        m = self.env.rn.monitor
        assert m.completed_count + m.force_closed_count >= 9, \
            f"monitor 记录不完整: {m.completed_count}+{m.force_closed_count}"
        # 对端（HN 视角）monitor 也必须能出完成记录且无错误
        pm = self.env.peer.monitor
        assert pm.error_count == 0, "HN 视角 monitor 报错"
        assert (pm.completed_count + pm.force_closed_count) >= 9, \
            f"HN 视角完成记录过少: {pm.completed_count}"
        self.drop_objection()


# ----------------------------------------------------------------------
# Test 2: 一致性 + cacheline + snoop（单响应框架）
# ----------------------------------------------------------------------
@pyuvm.test(timeout_time=400, timeout_unit="us")
class ChiCoherentCacheTest(uvm_test):
    """cache-aware load/store、cacheline 状态、HN 定向 snoop."""

    def build_phase(self):
        ConfigDB().set(None, "*", "peer_kind", "hn")
        ConfigDB().set(None, "*", "rn_cfg",
                       ChiConfig.dsu_e_rn(node_id=4, peer_node_id=2,
                                          rn_default_exp_comp_ack=True))
        ConfigDB().set(None, "*", "hn_cfg",
                       ChiConfig.dsu_e_hn(node_id=2, peer_node_id=4))
        self.env = ChiEnv("env", self)

    async def run_phase(self):
        self.raise_objection()
        dut = cocotb.top
        cocotb.start_soon(Clock(dut.aclk, 10, unit="ns").start())
        dut.reg_slice_en.value = 0
        await do_reset(dut)
        await wait_link(self.env)

        env = self.env
        seqr = env.rn.sequencer
        cache = env.rn.driver.cache
        addr = BASE

        # 1) load miss -> ReadShared -> fill SC（线上编码 SC=0b001）
        ld = ChiRnLoadSequence("ld0", addr=addr)
        await ld.start(seqr)
        assert ld.hit is False and ld.state == RespState.SC
        assert bytes(ld.data) == bytes(LINE)

        # 2) load 命中（无总线流量）
        ld = ChiRnLoadSequence("ld1", addr=addr)
        await ld.start(seqr)
        assert ld.hit is True

        # 3) store（write-allocate）：ReadUnique -> 本地写 -> UD
        payload = bytes(range(64))
        st = ChiRnStoreSequence("st0", addr=addr, data=payload)
        await st.start(seqr)
        line = cache.lookup(addr)
        assert line.state == RespState.UD, cache.summary()

        # 4) store 命中（Unique）：无总线流量
        st = ChiRnStoreSequence("st1", addr=addr, data=payload)
        await st.start(seqr)
        assert st.hit is True and st.traffic is False

        # 5) HN 定向 snoop：SnpUnique 命中脏行 -> 单响应 SnpRespData(I_PD)
        resp, data = await env.peer.request_snoop(SnpOpcode.SNP_UNIQUE, addr)
        assert resp == WireResp.I_PD, f"snoop resp {resp}"
        assert data == payload, "snoop data mismatch"
        assert cache.lookup(addr) is None, cache.summary()
        assert env.peer.driver.memory.read_line(addr) == payload

        # 6) 写回路径：重新 store -> UD，WriteBackFull -> 行 I、内存更新
        payload2 = bytes((b + 1) & 0xFF for b in range(64))
        st = ChiRnStoreSequence("st2", addr=addr, data=payload2)
        await st.start(seqr)
        wb = ChiRnWriteBackSequence("wb0", addr=addr)
        await wb.start(seqr)
        assert wb.performed
        assert cache.lookup(addr) is None
        assert env.peer.driver.memory.read_line(addr) == payload2

        # 7) 维护操作：CleanInvalid
        ld = ChiRnLoadSequence("ld2", addr=addr)
        await ld.start(seqr)
        ci = ChiRnXactSequence("ci", cfg=env.rn.cfg,
                               xact_type=XactType.CLEANINVALID, addr=addr)
        await ci.start(seqr)
        assert ci.item.resp_err == RespErr.OK
        assert cache.lookup(addr) is None, cache.summary()

        # 8) SnpShared 打 SC 副本 -> 降 SC（不得保留 Unique）
        ld = ChiRnLoadSequence("ld3", addr=addr)
        await ld.start(seqr)
        assert cache.lookup(addr).state == RespState.SC
        resp, _ = await env.peer.request_snoop(SnpOpcode.SNP_SHARED, addr)
        assert resp in (WireResp.SC, WireResp.I), f"resp {resp}"
        line = cache.lookup(addr)
        assert line is None or line.state in (RespState.SC, RespState.I)

        await settle()
        assert env.rn.monitor.error_count == 0
        assert env.peer.monitor.error_count == 0
        assert env.rn.checker.error_count == 0, env.rn.checker.violations
        assert env.peer.checker.error_count == 0, env.peer.checker.violations
        assert not env.rn.monitor.active_records(), "monitor 未排空"
        self.drop_objection()


# ----------------------------------------------------------------------
# Test 3: SN-F 端点（普通读/写 + DBID）
# ----------------------------------------------------------------------
@pyuvm.test(timeout_time=300, timeout_unit="us")
class ChiSnTest(uvm_test):
    """RN <-> SN 直连：ReadNoSnp/WriteNoSnpFull（CompDBIDResp+DBID 数据流）."""

    def build_phase(self):
        ConfigDB().set(None, "*", "peer_kind", "sn")
        ConfigDB().set(None, "*", "rn_cfg", ChiConfig.dsu_e_rn(node_id=4, peer_node_id=0))
        ConfigDB().set(None, "*", "hn_cfg", ChiConfig.dsu_e_sn(node_id=0, peer_node_id=4))
        self.env = ChiEnv("env", self)

    async def run_phase(self):
        self.raise_objection()
        dut = cocotb.top
        cocotb.start_soon(Clock(dut.aclk, 10, unit="ns").start())
        dut.reg_slice_en.value = 0
        await do_reset(dut)
        await wait_link(self.env)

        env = self.env
        seqr = env.rn.sequencer
        cfg = env.rn.cfg
        payload = bytes((i * 7 + 3) & 0xFF for i in range(64))

        w = ChiRnXactSequence(
            "w", cfg=cfg, xact_type=XactType.WRITENOSNPFULL, addr=BASE,
            data_size=LINE, data=bytearray(payload),
            snp_attr_is_snoopable=False)
        await w.start(seqr)
        assert w.item.resp_err == RespErr.OK
        assert w.item.dbid is not None, "SN 必须分配 DBID"

        r = ChiRnXactSequence(
            "r", cfg=cfg, xact_type=XactType.READNOSNP, addr=BASE,
            data_size=LINE, snp_attr_is_snoopable=False)
        await r.start(seqr)
        assert bytes(r.item.data) == payload, r.item.response_summary()
        assert env.peer.driver.memory.read_line(BASE) == payload

        await settle()
        assert env.rn.monitor.error_count == 0
        assert env.peer.monitor.error_count == 0
        self.drop_objection()


# ----------------------------------------------------------------------
# Test 4: SN-F DMT（ReadReceipt + CompData 直达 ReturnNID）
# ----------------------------------------------------------------------
@pyuvm.test(timeout_time=300, timeout_unit="us")
class ChiSnDmtTest(uvm_test):
    """DMT 强制模式：SN 发 ReadReceipt + CompData(TgtID=ReturnNID)."""

    def build_phase(self):
        ConfigDB().set(None, "*", "peer_kind", "sn")
        ConfigDB().set(None, "*", "rn_cfg", ChiConfig.dsu_e_rn(node_id=4, peer_node_id=0))
        ConfigDB().set(None, "*", "hn_cfg",
                       ChiConfig.dsu_e_sn(node_id=0, peer_node_id=4,
                                          sn_dmt_enable=True,
                                          sn_dmt_mode="force"))
        self.env = ChiEnv("env", self)

    async def run_phase(self):
        self.raise_objection()
        dut = cocotb.top
        cocotb.start_soon(Clock(dut.aclk, 10, unit="ns").start())
        dut.reg_slice_en.value = 0
        await do_reset(dut)
        await wait_link(self.env)

        env = self.env
        seqr = env.rn.sequencer
        cfg = env.rn.cfg
        payload = bytes((i + 0x40) & 0xFF for i in range(64))

        # 预写数据（DMT 只影响读路径）
        w = ChiRnXactSequence(
            "w", cfg=cfg, xact_type=XactType.WRITENOSNPFULL, addr=BASE,
            data_size=LINE, data=bytearray(payload),
            snp_attr_is_snoopable=False)
        await w.start(seqr)
        assert w.item.resp_err == RespErr.OK

        # DMT 读：SN 直达 RN 的 CompData（TxnID=ReturnTxnID/请求 TxnID）
        r = ChiRnXactSequence(
            "r_dmt", cfg=cfg, xact_type=XactType.READNOSNP, addr=BASE,
            data_size=LINE, snp_attr_is_snoopable=False)
        await r.start(seqr)
        assert r.item.resp_err == RespErr.OK, r.item.response_summary()
        assert bytes(r.item.data) == payload, "DMT read data mismatch"

        await settle()
        assert env.rn.monitor.error_count == 0
        assert env.peer.monitor.error_count == 0
        assert env.rn.checker.error_count == 0, env.rn.checker.violations
        assert env.peer.checker.error_count == 0, env.peer.checker.violations
        assert not env.rn.monitor.active_records(), "monitor 未排空"
        self.drop_objection()


# ----------------------------------------------------------------------
# Test 5: 随机回归（延迟 + 浅 credit + 真实寄存切片 + 参考模型）
# ----------------------------------------------------------------------
@pyuvm.test(timeout_time=800, timeout_unit="us")
class ChiRandomTest(uvm_test):
    """随机 load/store 混合 + 参考模型 + 最终写回比对 + 流量/monitor 断言."""

    def build_phase(self):
        ConfigDB().set(None, "*", "peer_kind", "hn")
        ConfigDB().set(None, "*", "rn_cfg", ChiConfig.dsu_e_rn(
            node_id=4, peer_node_id=2,
            req_flit_delay=DelayConfig(0, 3, 6, 1, 2, 1),
            dat_flit_delay=DelayConfig(0, 3, 6, 1, 2, 1),
        ))
        ConfigDB().set(None, "*", "hn_cfg", ChiConfig.dsu_e_hn(
            node_id=2, peer_node_id=4,
            rx_req_buffer_depth=3, rx_rsp_buffer_depth=3,
            rx_dat_buffer_depth=3, rx_snp_buffer_depth=2,
            credit_return_delay=1,
            hn_comp_delay=DelayConfig(0, 5, 6, 1, 2, 1),
            hn_dat_delay=DelayConfig(0, 3, 6, 1, 2, 1),
            hn_snp_delay=DelayConfig(0, 2, 6, 1, 2, 1),
        ))
        self.env = ChiEnv("env", self)

    async def run_phase(self):
        self.raise_objection()
        dut = cocotb.top
        cocotb.start_soon(Clock(dut.aclk, 10, unit="ns").start())
        dut.reg_slice_en.value = 1     # 寄存切片（真实启用，bypass 已取反）
        await do_reset(dut)
        await wait_link(self.env)

        env = self.env
        seqr = env.rn.sequencer
        cache = env.rn.driver.cache
        rng = random.Random(0xC0FFEE)
        ref = {}   # line_addr -> bytearray(64)

        addrs = [BASE + i * LINE for i in range(8)]
        bus_traffic_before = (env.rn.monitor.completed_count
                              + env.rn.monitor.force_closed_count)

        for i in range(120):
            addr = rng.choice(addrs)
            # 每 9 笔插入一次随机失效，强制后续访问重新走总线
            # （否则 store 命中本地 cache，总线流量不足以构成压力测试）
            if i % 9 == 8:
                inv = ChiRnXactSequence(
                    f"inv{i}", cfg=env.rn.cfg,
                    xact_type=XactType.CLEANINVALID, addr=addr)
                await inv.start(seqr)
                continue
            if rng.random() < 0.45:
                expect = ref.get(addr, bytearray(LINE))
                ld = ChiRnLoadSequence(f"ld{i}", addr=addr)
                await ld.start(seqr)
                got = bytes(ld.data)
                assert got == bytes(expect), (
                    f"load mismatch @{addr:#x} op{i}: "
                    f"{got[:16].hex()} != {bytes(expect[:16]).hex()}")
            else:
                data = bytes(rng.getrandbits(8) for _ in range(LINE))
                st = ChiRnStoreSequence(f"st{i}", addr=addr, data=data)
                await st.start(seqr)
                ref.setdefault(addr, bytearray(LINE))[:] = data

        for addr in addrs:
            wb = ChiRnWriteBackSequence(f"wb_{addr:#x}", addr=addr)
            await wb.start(seqr)

        for addr in addrs:
            expect = ref.get(addr, bytearray(LINE))
            got = env.peer.driver.memory.read_line(addr)
            assert bytes(got) == bytes(expect), (
                f"final memory mismatch @{addr:#x}")

        # 总线流量断言：随机失效后必须有足量真实总线事务（非全本地命中）
        await settle(16)
        m = env.rn.monitor
        traffic = (m.completed_count + m.force_closed_count
                   - bus_traffic_before)
        assert traffic >= 40, f"总线事务过少（{traffic}），随机性不足" 

        # monitor 完整性：无协议错误、无未完成记录（双侧）
        assert env.rn.monitor.error_count == 0, "monitor reported errors"
        assert env.peer.monitor.error_count == 0, "HN 视角 monitor 报错"
        assert not env.rn.monitor.active_records(), "monitor 未排空"
        assert not env.peer.monitor.active_records(), "HN 视角 monitor 未排空"
        self.drop_objection()


# ----------------------------------------------------------------------
# Test 7: v0.3 新特性（维护族/Zero 写/WriteEvict/Stash/合并写 + checker）
# ----------------------------------------------------------------------
@pyuvm.test(timeout_time=500, timeout_unit="us")
class ChiNewFeaturesTest(uvm_test):
    """v0.3 新增请求族的端到端行为 + 协议检查器零违规."""

    def build_phase(self):
        ConfigDB().set(None, "*", "peer_kind", "hn")
        ConfigDB().set(None, "*", "rn_cfg", ChiConfig.dsu_e_rn(node_id=4, peer_node_id=2))
        ConfigDB().set(None, "*", "hn_cfg", ChiConfig.dsu_e_hn(node_id=2, peer_node_id=4))
        self.env = ChiEnv("env", self)

    async def run_phase(self):
        self.raise_objection()
        dut = cocotb.top
        cocotb.start_soon(Clock(dut.aclk, 10, unit="ns").start())
        dut.reg_slice_en.value = 0
        await do_reset(dut)
        await wait_link(self.env)

        env = self.env
        seqr = env.rn.sequencer
        cfg = env.rn.cfg
        cache = env.rn.driver.cache
        mem = env.peer.driver.memory

        async def run(op, addr, **kw):
            seq = ChiRnXactSequence(f"nf_{op}", cfg=cfg, xact_type=op,
                                    addr=addr, data_size=64, **kw)
            await seq.start(seqr)
            assert seq.item.resp_err == RespErr.OK, seq.item.response_summary()
            return seq.item

        # 1) ReadUnique -> MakeUnique（本地升 Unique 无总线流量语义，Comp 完成）
        await run(XactType.READUNIQUE, BASE)
        await run(XactType.MAKEUNIQUE, BASE)
        assert cache.lookup(BASE).state == RespState.UC

        # 2) CleanSharedPersist / CleanSharedPersistSep：Comp 完成
        await run(XactType.CLEANSHAREDPERSIST, BASE)
        await run(XactType.CLEANSHAREDPERSISTSEP, BASE)

        # 3) MakeReadUnique：Comp 完成
        await run(XactType.MAKEREADUNIQUE, BASE)

        # Evict waits for Comp and invalidates the local cache.
        item = await run(XactType.EVICT, BASE)
        assert item.is_done()
        assert cache.lookup(BASE) is None
        item = await run(XactType.PREFETCHTGT, BASE)
        assert item.is_done()

        # 5) WriteNoSnpZero：写后 SN/HN 内存为全零
        mem.write_line(BASE + 0x100, bytes([0xA5]) * LINE)
        await run(XactType.WRITENOSNPZERO, BASE + 0x100,
                  snp_attr_is_snoopable=False)
        assert mem.read_line(BASE + 0x100) == bytes(64), \
            "Zero 写未把内存清零"

        # 6) WriteEvictFull：数据被 SLC 丢弃，内存保持原值（全零）
        payload = bytes(range(64))
        await run(XactType.WRITEEVICTFULL, BASE + 0x100,
                  data=bytearray(payload))
        assert mem.read_line(BASE + 0x100) == bytes(64), \
            "WriteEvict 不应更新内存"

        # Independent stash completes without read data at the initiating RN.
        item = await run(XactType.STASHONCEUNIQUE, BASE + 0x200,
                         stash_nid=8, stash_lpid_valid=True, stash_lpid=1)
        assert item.is_done() and not item.data

        # 8) 合并写（WriteNoSnpFull + CleanShared）
        await run(XactType.WNSFCLEANSHARED, BASE + 0x300,
                  data=bytearray(payload), snp_attr_is_snoopable=False)
        assert mem.read_line(BASE + 0x300) == payload, "合并写数据未落内存"

        # 9) ReadPreferUnique / ReadOnceCleanInvalid / ReadOnceMakeInvalid
        await run(XactType.READPREFERUNIQUE, BASE + 0x400)
        await run(XactType.READONCECLEANINVALID, BASE + 0x400)
        await run(XactType.READONCEMAKEINVALID, BASE + 0x400)

        await settle()
        # 全部通过 + 双侧 monitor/checker 零违规 + 排空
        assert env.rn.monitor.error_count == 0
        assert env.peer.monitor.error_count == 0
        assert env.rn.checker.error_count == 0, env.rn.checker.violations
        assert env.peer.checker.error_count == 0, env.peer.checker.violations
        assert not env.rn.monitor.active_records()
        self.drop_objection()
