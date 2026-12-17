"""
HN 协议层驱动（简化 HN-F，用于 VIP 自测互连；hnf_ut 的真实 HNF 由 DUT 承担）.

与 v0.1 的差异（对应审核意见 #2/#3/#4/#5）：

* CompData 的 Resp 用**线上编码**（ReadShared→SC=0b001，其余 UC=0b010）
* 写数据 flit 的 **TxnID 携带 DBID**，按 TxnID==dbid 匹配在途写
* snoop 响应接受 **SnpRespData 单独完成**（Resp 在 DAT flit 内，
  整行数据按 DataID 半区接收）；不再要求 SnpResp+SnpRespData 双发
* SNP flit 携带 HNF 路由扩展 TgtID（dsu_e profile），地址右移 3 位
* DataID = 窗口偏移 [5:4]；读响应 BE 填全 1（读 BE 不适用，仅为规整）
* 数据窗口按 Size 对齐（CHI 2.10）
"""

import cocotb
from cocotb.triggers import ClockCycles, Event, FallingEdge, RisingEdge
from pyuvm import uvm_driver

from .bus import ChiBus
from .config import ChiConfig
from .flit import DatFlit, ReqFlit, RspFlit, SnpFlit, be_mask_to_bytes
from .link import NodeLink
from .memory import ChiMemory
from .types import (
    DatOpcode,
    ReqOpcode,
    RespErr,
    RspOpcode,
    SnpAttr,
    SnpOpcode,
    WireResp,
    data_id_for_offset,
    line_address,
    size_to_bytes,
    transfer_window,
)

# 需要接收写数据的 REQ opcode（全写族）
_WRITE_DATA_REQS = frozenset({
    ReqOpcode.WRITE_NOSNP_PTL, ReqOpcode.WRITE_NOSNP_FULL,
    ReqOpcode.WRITE_UNIQUE_PTL, ReqOpcode.WRITE_UNIQUE_FULL,
    ReqOpcode.WRITE_BACK_PTL, ReqOpcode.WRITE_BACK_FULL,
    ReqOpcode.WRITE_CLEAN_FULL,
    ReqOpcode.WRITE_EVICT_FULL, ReqOpcode.WRITE_EVICT_OR_EVICT,
    ReqOpcode.WRITE_UNIQUE_FULL_STASH, ReqOpcode.WRITE_UNIQUE_PTL_STASH,
    ReqOpcode.WNSF_CLEAN_SHARED, ReqOpcode.WNSF_CLEAN_INVALID,
    ReqOpcode.WNSF_CLEAN_SHARED_PERSIST_SEP,
    ReqOpcode.WNUF_CLEAN_SHARED, ReqOpcode.WNUF_CLEAN_SHARED_PERSIST_SEP,
    ReqOpcode.WNSP_CLEAN_SHARED, ReqOpcode.WNSP_CLEAN_INVALID,
    ReqOpcode.WNSP_CLEAN_SHARED_PERSIST_SEP,
    ReqOpcode.WNUP_CLEAN_SHARED, ReqOpcode.WNUP_CLEAN_SHARED_PERSIST_SEP,
    ReqOpcode.WBF_CLEAN_SHARED, ReqOpcode.WBF_CLEAN_INVALID,
    ReqOpcode.WBF_CLEAN_SHARED_PERSIST_SEP,
    ReqOpcode.WCF_CLEAN_SHARED, ReqOpcode.WCF_CLEAN_SHARED_PERSIST_SEP,
})

# REQ opcode -> snoop 类型（HN 一致性处理用）
_SNP_FOR_REQ = {
    ReqOpcode.READ_ONCE: SnpOpcode.SNP_ONCE,
    ReqOpcode.READ_ONCE_CLEAN_INVALID: SnpOpcode.SNP_CLEAN_INVALID,
    ReqOpcode.READ_ONCE_MAKE_INVALID: SnpOpcode.SNP_MAKE_INVALID,
    ReqOpcode.READ_PREFER_UNIQUE: SnpOpcode.SNP_PREFER_UNIQUE,
    ReqOpcode.STASH_ONCE_SHARED: SnpOpcode.SNP_SHARED,
    ReqOpcode.STASH_ONCE_UNIQUE: SnpOpcode.SNP_UNIQUE,
    ReqOpcode.STASH_ONCE_SEP_SHARED: SnpOpcode.SNP_SHARED,
    ReqOpcode.STASH_ONCE_SEP_UNIQUE: SnpOpcode.SNP_UNIQUE,
    ReqOpcode.READ_SHARED: SnpOpcode.SNP_SHARED,
    ReqOpcode.READ_CLEAN: SnpOpcode.SNP_CLEAN,
    ReqOpcode.READ_NOT_SHARED_DIRTY: SnpOpcode.SNP_NOT_SHARED_DIRTY,
    ReqOpcode.READ_UNIQUE: SnpOpcode.SNP_UNIQUE,
    ReqOpcode.WRITE_UNIQUE_PTL: SnpOpcode.SNP_UNIQUE,
    ReqOpcode.WRITE_UNIQUE_FULL: SnpOpcode.SNP_UNIQUE,
    ReqOpcode.WRITE_UNIQUE_ZERO: SnpOpcode.SNP_MAKE_INVALID,
    ReqOpcode.CLEAN_SHARED: SnpOpcode.SNP_CLEAN_SHARED,
    ReqOpcode.CLEAN_INVALID: SnpOpcode.SNP_CLEAN_INVALID,
    ReqOpcode.MAKE_INVALID: SnpOpcode.SNP_MAKE_INVALID,
    ReqOpcode.CLEAN_UNIQUE: SnpOpcode.SNP_UNIQUE,
}


class HnSnoopContext:
    """一笔 snoop 的上下文（单响应：SnpResp 或 SnpRespData）."""

    def __init__(self, txn_id, addr, line_size, ns=0):
        self.txn_id = txn_id
        self.addr = addr
        self.ns = ns
        self.resp = None            # WireResp
        self.data = bytearray(line_size)
        self.covered = bytearray(line_size)
        self.rsp_seen = False
        self.want_data = False
        self.done = Event()

    def record_resp(self, wire_resp: int):
        self.resp = WireResp(wire_resp)
        self.rsp_seen = True

    def record_dat(self, flit: DatFlit, nbytes: int):
        line_off = flit.data_id * 16
        chunk = flit.data.to_bytes(nbytes, "little")
        for i in range(nbytes):
            pos = line_off + i
            if pos < len(self.data):
                self.data[pos] = chunk[i]
                self.covered[pos] = 1

    def complete(self) -> bool:
        data_ok = all(self.covered) if self.want_data else True
        return self.rsp_seen and data_ok


class HnXactContext:
    """一笔 HN 侧事务（收到一个 REQ）的上下文."""

    def __init__(self, req: ReqFlit, cfg: ChiConfig):
        self.req = req
        self.opcode = ReqOpcode(req.opcode)
        self.drop_data = ReqOpcode(req.opcode) in (
            ReqOpcode.WRITE_EVICT_FULL, ReqOpcode.WRITE_EVICT_OR_EVICT)
        self.addr = req.addr
        self.size = size_to_bytes(req.size)
        self.line_addr = line_address(req.addr, cfg.line_size)
        self.window_lo = transfer_window(req.addr, self.size, cfg.line_size)
        self.snoopable = SnpAttr(req.snp_attr) == SnpAttr.SNOOPABLE
        self.dbid = None
        self.expected_data_flits = 0
        if self.opcode in _WRITE_DATA_REQS:
            self.expected_data_flits = max(
                1, (self.size + cfg.bytes_per_dat_flit - 1)
                // cfg.bytes_per_dat_flit)
        self.received_data_flits = 0
        self.comp_ack_seen = False
        self.write_done = Event()


class ChiHnDriver(uvm_driver):
    """HN 协议层 driver（被动响应型 BFM + 定向 snoop API）."""

    def __init__(self, name, parent, cfg: ChiConfig, bus: ChiBus):
        super().__init__(name, parent)
        self.cfg = cfg
        self.bus = bus
        self.link = None
        self.memory = ChiMemory(cfg.line_size)
        self.contexts = {}        # (src_id, txn_id) -> HnXactContext
        self.dbid_ctxs = {}       # dbid -> HnXactContext（写数据匹配）
        self.snoop_ctxs = {}      # snoop txn_id -> HnSnoopContext
        self.line_writes = {}     # line_addr -> [HnXactContext]（写数据在途）
        self._snp_alloc = 0
        self._dbid_alloc = 0

    def build_phase(self):
        super().build_phase()
        self.link = NodeLink(self.bus, self.cfg, self.logger)

    async def run_phase(self):
        self.link.start()
        tasks = [
            cocotb.start_soon(self._rxreq_thread()),
            cocotb.start_soon(self._rxrsp_thread()),
            cocotb.start_soon(self._rxdat_thread()),
            cocotb.start_soon(self._reset_watch()),
        ]
        for task in tasks:
            await task

    async def _reset_watch(self):
        while True:
            await FallingEdge(self.bus.areset_n)
            self.contexts.clear()
            self.dbid_ctxs.clear()
            self.snoop_ctxs.clear()
            self.line_writes.clear()
            await RisingEdge(self.bus.areset_n)

    async def _await_line_writes(self, line_addr):
        """等待同线在途写数据全部合入内存（读屏障）."""
        while True:
            pending = [c for c in self.line_writes.get(line_addr, [])
                       if not c.write_done.is_set()]
            if not pending:
                self.line_writes.pop(line_addr, None)
                return
            await pending[0].write_done.wait()

    # ------------------------------------------------------------------
    # REQ 处理
    # ------------------------------------------------------------------
    async def _rxreq_thread(self):
        queue = self.link.recv("rxreq")
        while True:
            raw = await queue.get()
            req = ReqFlit.unpack(self.cfg.widths, raw)
            ctx = HnXactContext(req, self.cfg)
            self.contexts[(req.src_id, req.txn_id)] = ctx
            self.logger.info("REQ  %s addr=%#x size=%d from rn%d",
                             ctx.opcode.name, req.addr, ctx.size, req.src_id)
            cocotb.start_soon(self._serve(ctx))

    async def _serve(self, ctx: HnXactContext):
        cfg = self.cfg
        op = ctx.opcode

        # ---- 读类 ----
        if op in (ReqOpcode.READ_ONCE, ReqOpcode.READ_SHARED,
                  ReqOpcode.READ_CLEAN, ReqOpcode.READ_NOT_SHARED_DIRTY,
                  ReqOpcode.READ_UNIQUE, ReqOpcode.READ_NOSNP,
                  ReqOpcode.READ_ONCE_CLEAN_INVALID,
                  ReqOpcode.READ_ONCE_MAKE_INVALID,
                  ReqOpcode.READ_PREFER_UNIQUE):
            await self._await_line_writes((ctx.req.ns, ctx.line_addr))
            if op != ReqOpcode.READ_NOSNP and cfg.hn_snoop_enable \
                    and ctx.snoopable:
                await self._do_snoop_for_req(ctx)
            await self._delay(cfg.hn_dat_delay)
            await self._send_comp_data(ctx)
            return

        if op in (ReqOpcode.WRITE_NOSNP_ZERO, ReqOpcode.WRITE_UNIQUE_ZERO):
            await self._await_line_writes((ctx.req.ns, ctx.line_addr))
            if op == ReqOpcode.WRITE_UNIQUE_ZERO and cfg.hn_snoop_enable and ctx.snoopable:
                await self._do_snoop_for_req(ctx)
            self.memory.write_line(ctx.line_addr, bytes(cfg.line_size), ns=ctx.req.ns)
            ctx.dbid = self._alloc_dbid()
            await self._delay(cfg.hn_comp_delay)
            await self._send_compdbid_resp(ctx)
            return

        # ---- 非复制写（含合并写族）----
        if op in (ReqOpcode.WRITE_NOSNP_PTL, ReqOpcode.WRITE_NOSNP_FULL,
                  ReqOpcode.WRITE_UNIQUE_PTL, ReqOpcode.WRITE_UNIQUE_FULL,
                  ReqOpcode.WRITE_UNIQUE_FULL_STASH,
                  ReqOpcode.WRITE_UNIQUE_PTL_STASH,
                  ReqOpcode.WNSF_CLEAN_SHARED, ReqOpcode.WNSF_CLEAN_INVALID,
                  ReqOpcode.WNSF_CLEAN_SHARED_PERSIST_SEP,
                  ReqOpcode.WNUF_CLEAN_SHARED,
                  ReqOpcode.WNUF_CLEAN_SHARED_PERSIST_SEP,
                  ReqOpcode.WNSP_CLEAN_SHARED, ReqOpcode.WNSP_CLEAN_INVALID,
                  ReqOpcode.WNSP_CLEAN_SHARED_PERSIST_SEP,
                  ReqOpcode.WNUP_CLEAN_SHARED,
                  ReqOpcode.WNUP_CLEAN_SHARED_PERSIST_SEP):
            if op in (ReqOpcode.WRITE_UNIQUE_PTL, ReqOpcode.WRITE_UNIQUE_FULL) \
                    and cfg.hn_snoop_enable and ctx.snoopable:
                await self._do_snoop_for_req(ctx)
            ctx.dbid = self._alloc_dbid()
            self.dbid_ctxs[ctx.dbid] = ctx
            self.line_writes.setdefault((ctx.req.ns, ctx.line_addr), []).append(ctx)
            await self._delay(cfg.hn_comp_delay)
            await self._send_compdbid_resp(ctx)
            return   # 写数据到达后由 _rxdat_thread 合入内存

        # ---- 复制写（WriteEvict 族数据在 SLC 丢弃，不落内存）----
        if op in (ReqOpcode.WRITE_BACK_PTL, ReqOpcode.WRITE_BACK_FULL,
                  ReqOpcode.WRITE_CLEAN_FULL,
                  ReqOpcode.WRITE_EVICT_FULL, ReqOpcode.WRITE_EVICT_OR_EVICT,
                  ReqOpcode.WBF_CLEAN_SHARED, ReqOpcode.WBF_CLEAN_INVALID,
                  ReqOpcode.WBF_CLEAN_SHARED_PERSIST_SEP,
                  ReqOpcode.WCF_CLEAN_SHARED,
                  ReqOpcode.WCF_CLEAN_SHARED_PERSIST_SEP):
            ctx.dbid = self._alloc_dbid()
            self.dbid_ctxs[ctx.dbid] = ctx
            self.line_writes.setdefault((ctx.req.ns, ctx.line_addr), []).append(ctx)
            await self._delay(cfg.hn_comp_delay)
            await self._send_compdbid_resp(ctx)
            return

        if op == ReqOpcode.PREFETCH_TGT:
            ctx.comp_ack_seen = True
            return

        # ---- 维护 ----
        if op in (ReqOpcode.CLEAN_SHARED, ReqOpcode.CLEAN_INVALID,
                  ReqOpcode.MAKE_INVALID, ReqOpcode.CLEAN_UNIQUE,
                  ReqOpcode.MAKE_UNIQUE, ReqOpcode.MAKE_READ_UNIQUE,
                  ReqOpcode.CLEAN_SHARED_PERSIST,
                  ReqOpcode.CLEAN_SHARED_PERSIST_SEP, ReqOpcode.EVICT,
                  ReqOpcode.STASH_ONCE_SHARED, ReqOpcode.STASH_ONCE_UNIQUE,
                  ReqOpcode.STASH_ONCE_SEP_SHARED, ReqOpcode.STASH_ONCE_SEP_UNIQUE):
            if cfg.hn_snoop_enable and ctx.snoopable \
                    and op not in (ReqOpcode.STASH_ONCE_SHARED, ReqOpcode.STASH_ONCE_UNIQUE,
                                   ReqOpcode.STASH_ONCE_SEP_SHARED, ReqOpcode.STASH_ONCE_SEP_UNIQUE) \
                    and op in _SNP_FOR_REQ:
                await self._do_snoop_for_req(ctx)
            await self._delay(cfg.hn_comp_delay)
            await self._send_comp(ctx)
            if op in (ReqOpcode.STASH_ONCE_SEP_SHARED, ReqOpcode.STASH_ONCE_SEP_UNIQUE):
                await self._send_comp(ctx, RspOpcode.STASH_DONE)
            if op == ReqOpcode.CLEAN_SHARED_PERSIST_SEP:
                await self._send_comp(ctx, RspOpcode.PERSIST)
            return

        self.logger.error("unsupported REQ opcode %s", op.name)

    # ------------------------------------------------------------------
    # snoop
    # ------------------------------------------------------------------
    def _alloc_snp_id(self):
        self._snp_alloc = (self._snp_alloc + 1) % (1 << self.cfg.txn_id_width)
        return self._snp_alloc

    def _alloc_dbid(self):
        while True:
            self._dbid_alloc = (self._dbid_alloc + 1) % (1 << self.cfg.txn_id_width)
            if self._dbid_alloc not in self.dbid_ctxs:
                return self._dbid_alloc

    async def _send_snoop(self, snp: SnpOpcode, addr: int,
                          target: int = None, *, ns=0) -> HnSnoopContext:
        cfg = self.cfg
        txn_id = self._alloc_snp_id()
        ctx = HnSnoopContext(txn_id, addr, cfg.line_size, ns)
        self.snoop_ctxs[txn_id] = ctx
        flit = SnpFlit(
            cfg.widths,
            src_id=cfg.node_id,
            txn_id=txn_id,
            opcode=snp, ns=ns,
            addr=line_address(addr, cfg.line_size) >> cfg.snp_addr_drop_bits,
            **({'tgt_id': target if target is not None else cfg.peer_node_id,
                'mpam': ns} if cfg.flit_profile == 'dsu_e' else {}),
        )
        await self._delay(cfg.hn_snp_delay)
        self.link.send("txsnp", flit.pack())
        self.logger.info("SNP  %s addr=%#x txn=%d", snp.name, addr, txn_id)
        await ctx.done.wait()
        return ctx

    async def request_snoop(self, snp: SnpOpcode, addr: int, *, ns=0):
        """定向 snoop（测试接口）：返回 (WireResp, line_data|None).

        脏数据会合入 HN 内存（HNF 行为）。
        """
        ctx = await self._send_snoop(snp, addr, ns=ns)
        data = None
        if ctx.want_data:
            data = bytes(ctx.data)
            self.memory.write_line(ctx.addr, data, ns=ctx.ns)
        self.snoop_ctxs.pop(ctx.txn_id, None)
        return ctx.resp, data

    async def _do_snoop_for_req(self, ctx: HnXactContext):
        snp = _SNP_FOR_REQ.get(ctx.opcode)
        if snp is None:
            return
        sctx = await self._send_snoop(snp, ctx.addr, ctx.req.src_id, ns=ctx.req.ns)
        if sctx.want_data:
            self.memory.write_line(sctx.addr, bytes(sctx.data), ns=sctx.ns)
        self.snoop_ctxs.pop(sctx.txn_id, None)

    # ------------------------------------------------------------------
    # 响应发送
    # ------------------------------------------------------------------
    async def _delay(self, delay_cfg):
        cycles = delay_cfg.next(self.cfg.rng)
        if cycles:
            await ClockCycles(self.bus.aclk, cycles)

    async def _send_comp_data(self, ctx: HnXactContext):
        cfg = self.cfg
        op = ctx.opcode
        # 线上编码：ReadShared→SC，其余 UC
        wire = (WireResp.SC
                if op == ReqOpcode.READ_SHARED and cfg.hn_read_resp_shared
                else WireResp.UC)
        line = self.memory.read_line(ctx.line_addr, ns=ctx.req.ns)
        nbytes = cfg.bytes_per_dat_flit
        dbid = self._alloc_dbid()   # CompData 携带 DBID（CompAck 身份）
        for i in range((ctx.size + nbytes - 1) // nbytes):
            # 拍按 32B 边界对齐（窗口起点在拍内由 valid_bytes/BE 表达）
            start = (ctx.window_lo // nbytes + i) * nbytes
            chunk = line[start:start + nbytes]
            chunk = chunk + bytes(nbytes - len(chunk))
            flit = DatFlit(
                cfg.widths,
                tgt_id=ctx.req.src_id,
                src_id=cfg.node_id,
                txn_id=ctx.req.txn_id,
                home_nid=cfg.node_id,
                opcode=DatOpcode.COMP_DATA,
                resp=wire,
                dbid=dbid,
                data_id=data_id_for_offset(start),
                ccid=(ctx.req.addr >> 4) & 3,
                be=(1 << nbytes) - 1,   # 读 BE 不适用，填全 1
                data=int.from_bytes(chunk, "little"),
            ).apply_integrity()
            self.link.send("txdat", flit.pack())
            await self._delay(cfg.hn_dat_delay)
        self.logger.info("CompData -> rn%d txn=%d resp=%s",
                         ctx.req.src_id, ctx.req.txn_id, wire.name)

    async def _send_compdbid_resp(self, ctx: HnXactContext):
        flit = RspFlit(
            self.cfg.widths,
            tgt_id=ctx.req.src_id,
            src_id=self.cfg.node_id,
            txn_id=ctx.req.txn_id,
            opcode=RspOpcode.COMPDBID_RESP,
            dbid=ctx.dbid,
        )
        self.link.send("txrsp", flit.pack())
        self.logger.info("CompDBIDResp -> rn%d txn=%d dbid=%d",
                         ctx.req.src_id, ctx.req.txn_id, ctx.dbid)

    async def _send_comp(self, ctx: HnXactContext, opcode=RspOpcode.COMP):
        flit = RspFlit(
            self.cfg.widths,
            tgt_id=ctx.req.src_id,
            src_id=self.cfg.node_id,
            txn_id=ctx.req.txn_id,
            opcode=opcode,
        )
        self.link.send("txrsp", flit.pack())
        self.logger.info("Comp -> rn%d txn=%d", ctx.req.src_id, ctx.req.txn_id)

    # ------------------------------------------------------------------
    # RX RSP（RN 的 SnpResp / CompAck）
    # ------------------------------------------------------------------
    async def _rxrsp_thread(self):
        queue = self.link.recv("rxrsp")
        while True:
            raw = await queue.get()
            flit = RspFlit.unpack(self.cfg.widths, raw)
            op = RspOpcode(flit.opcode)

            if op in (RspOpcode.SNP_RESP, RspOpcode.SNP_RESP_FWD):
                sctx = self.snoop_ctxs.get(flit.txn_id)
                if sctx is None:
                    self.logger.error("unexpected SnpResp txn %d", flit.txn_id)
                    continue
                # 无数据单响应：直接完成
                sctx.record_resp(flit.resp)
                sctx.want_data = False
                if sctx.complete():
                    sctx.done.set()
                continue

            if op == RspOpcode.COMP_ACK:
                ctx = self.contexts.get((flit.src_id, flit.txn_id))
                if ctx is not None:
                    ctx.comp_ack_seen = True
                    self.contexts.pop((flit.src_id, flit.txn_id), None)
                else:
                    # CompAck 身份为 DBID 时按 dbid 关联
                    wctx = self.dbid_ctxs.get(flit.txn_id)
                    if wctx is not None:
                        wctx.comp_ack_seen = True
                continue

            self.logger.warning("unhandled RSP %s txn %d", op.name, flit.txn_id)

    # ------------------------------------------------------------------
    # RX DAT（RN 的写数据 / SnpRespData）
    # ------------------------------------------------------------------
    async def _rxdat_thread(self):
        queue = self.link.recv("rxdat")
        while True:
            raw = await queue.get()
            flit = DatFlit.unpack(self.cfg.widths, raw)
            op = DatOpcode(flit.opcode)

            if op == DatOpcode.SNP_RESP_DATA:
                sctx = self.snoop_ctxs.get(flit.txn_id)
                if sctx is None:
                    self.logger.error("unexpected SnpRespData txn %d",
                                      flit.txn_id)
                    continue
                nbytes = self.cfg.bytes_per_dat_flit
                # 单响应：SnpRespData 的 Resp 字段即 snoop 响应
                if not sctx.rsp_seen:
                    sctx.record_resp(flit.resp)
                    sctx.want_data = True
                sctx.record_dat(flit, nbytes)
                if sctx.complete():
                    sctx.done.set()
                continue

            if op in (DatOpcode.NON_COPY_BACK_WR_DATA,
                      DatOpcode.COPY_BACK_WR_DATA,
                      DatOpcode.NCB_WR_DATA_COMP_ACK):
                # 写数据 flit 的 TxnID 携带 DBID
                ctx = self.dbid_ctxs.get(flit.txn_id)
                if ctx is None:
                    self.logger.error("write data with unknown DBID/TxnID %d",
                                      flit.txn_id)
                    continue
                nbytes = self.cfg.bytes_per_dat_flit
                offset = flit.data_id * 16
                chunk = flit.data.to_bytes(nbytes, "little")
                be = be_mask_to_bytes(flit.be, nbytes)
                if not ctx.drop_data:
                    self.memory.merge_line(ctx.line_addr, offset, chunk, be, ns=ctx.req.ns)
                ctx.received_data_flits += 1
                if ctx.received_data_flits >= ctx.expected_data_flits:
                    self.dbid_ctxs.pop(flit.txn_id, None)
                    ctx.write_done.set()
                    self.logger.info(
                        "write data complete rn%d txn=%d addr=%#x",
                        ctx.req.src_id, ctx.req.txn_id, ctx.addr)
                continue

            self.logger.warning("unhandled DAT %s txn %d", op.name, flit.txn_id)
