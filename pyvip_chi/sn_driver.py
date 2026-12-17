"""
SN-F 协议层驱动（对应审核意见 #8：独立 SN agent，hnf_ut 下游端点）.

行为（对应 hnf_min_dmt_checks 的期望流）：

* **普通读**：CompData -> TgtID=请求方(SrcID)、TxnID=请求 TxnID
* **DMT 读**（``sn_dmt_enable`` 且请求 ReturnNID 指向第三方，或
  ``sn_dmt_mode="force"``）：
  - ReadReceipt -> 请求方（RSP 通道）
  - CompData **直接发给 ReturnNID**，TxnID=ReturnTxnID、
    HomeNID=请求方(SrcID)、DBID=下游请求 TxnID
* **写**（WriteNoSnp Ptl/Full）：CompDBIDResp（DBID 分配）-> 收
  NCBWrData（TxnID 携带 DBID）按 BE 合入内存
* 字节级后备存储（与 ChiMemory 一致）
"""

import cocotb
from cocotb.triggers import ClockCycles, Event, FallingEdge, RisingEdge
from pyuvm import uvm_driver

from .bus import ChiBus
from .config import ChiConfig
from .flit import DatFlit, ReqFlit, RspFlit, be_mask_to_bytes
from .link import NodeLink
from .memory import ChiMemory
from .sn_control import SnResponseControl, HeldResponse
from .types import (
    ATOMIC_REQ_OPS, ATOMIC_RETURN_OPS, DatOpcode,
    ReqOpcode,
    RspOpcode,
    WireResp,
    data_id_for_offset,
    line_address,
    size_to_bytes,
    transfer_window)


class SnXactContext:
    def __init__(self, req: ReqFlit, cfg: ChiConfig):
        self.req = req
        self.opcode = ReqOpcode(req.opcode)
        self.addr = req.addr
        self.size = size_to_bytes(req.size)
        self.line_addr = line_address(req.addr, cfg.line_size)
        self.window_lo = transfer_window(req.addr, self.size, cfg.line_size)
        self.return_nid = req.return_nid
        self.return_txn_id = req.return_txn_id
        self.dbid = None
        self.expected_data_flits = max(
            1, (self.size + cfg.bytes_per_dat_flit - 1)
            // cfg.bytes_per_dat_flit)
        self.received_data_flits = 0
        self.write_done = Event()


class ChiSnDriver(uvm_driver):
    """SN-F 协议层 driver（内存端点 + DMT 直达数据）."""

    def __init__(self, name, parent, cfg: ChiConfig, bus: ChiBus):
        super().__init__(name, parent)
        self.cfg = cfg
        self.bus = bus
        self.link = None
        self.memory = ChiMemory(cfg.line_size)
        self.dbid_ctxs = {}    # dbid -> SnXactContext（写数据匹配）
        self._dbid_alloc = 0
        self.control = SnResponseControl()
        self._serve_tasks = []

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
            for task in self._serve_tasks:
                task.cancel()
            self._serve_tasks.clear()
            self.control.reset()
            self.dbid_ctxs.clear()
            await RisingEdge(self.bus.areset_n)

    async def _delay(self, delay_cfg):
        cycles = delay_cfg.next(self.cfg.rng)
        if cycles:
            await ClockCycles(self.bus.aclk, cycles)

    def _alloc_dbid(self):
        while True:
            self._dbid_alloc = (self._dbid_alloc + 1) % (1 << self.cfg.txn_id_width)
            if self._dbid_alloc not in self.dbid_ctxs:
                return self._dbid_alloc

    # ------------------------------------------------------------------
    async def _rxreq_thread(self):
        queue = self.link.recv("rxreq")
        while True:
            raw = await queue.get()
            req = ReqFlit.unpack(self.cfg.widths, raw)
            self.logger.info("REQ  %s addr=%#x size=%d src=%d ret=%d/%d",
                             ReqOpcode(req.opcode).name, req.addr,
                             size_to_bytes(req.size), req.src_id,
                             req.return_nid, req.return_txn_id)
            self._serve_tasks = [t for t in self._serve_tasks if not t.done()]
            self._serve_tasks.append(cocotb.start_soon(self._serve(req)))

    def _is_dmt(self, req: ReqFlit) -> bool:
        if not self.cfg.sn_dmt_enable:
            return False
        if getattr(self.cfg, "sn_dmt_mode", "auto") == "force":
            return True
        # ReturnNID 指向第三方（非请求方）=> 数据直达
        return req.return_nid not in (req.src_id, self.cfg.node_id)

    async def _serve(self, req: ReqFlit):
        cfg = self.cfg
        op = ReqOpcode(req.opcode)
        control = self.control
        key = control.arrival(req)
        retry_key = (req.src_id, req.txn_id)
        if control.should_retry(req):
            await self._inject_retry(req, key)
            return
        if retry_key in control.retry_owed:
            credit = (cfg.node_id, req.src_id, req.pcrd_type)
            original, ptype = control.retry_owed[retry_key]
            if req.allow_retry or req.pcrd_type != ptype or not control.credits.get(credit, 0):
                raise RuntimeError('SN retry without matching protocol credit')
            for name in ('opcode','addr','ns','size','mem_attr','snp_attr','order','return_nid','return_txn_id'):
                if getattr(req, name) != getattr(original, name):
                    raise RuntimeError('SN retry mutated '+name)
            control.credits[credit] -= 1
            control.credits_consumed += 1
            del control.retry_owed[retry_key]
        await control.hold(req, key)

        if op in ATOMIC_REQ_OPS:
            ctx = SnXactContext(req, cfg)
            ctx.dbid = self._alloc_dbid()
            self.dbid_ctxs[ctx.dbid] = ctx
            self.link.send('txrsp', RspFlit(cfg.widths, src_id=cfg.node_id,
                tgt_id=req.src_id, txn_id=req.txn_id, opcode=RspOpcode.DBID_RESP,
                dbid=ctx.dbid).pack())
            return

        if op in (ReqOpcode.READ_NOSNP, ReqOpcode.READ_ONCE,
                  ReqOpcode.READ_NOSNP_SEP):
            await self._delay(cfg.sn_comp_delay)
            if self._is_dmt(req):
                await self._send_read_receipt(req)
                await self._delay(cfg.sn_dat_delay)
                await self._send_comp_data(
                    req, tgt=req.return_nid, txn=req.return_txn_id,
                    home=req.src_id, dbid=req.txn_id,
                    opcode=DatOpcode.DATA_SEP_RESP if op == ReqOpcode.READ_NOSNP_SEP
                    else DatOpcode.COMP_DATA)
            else:
                await self._delay(cfg.sn_dat_delay)
                await self._send_comp_data(
                    req, tgt=req.src_id, txn=req.txn_id,
                    home=req.src_id, dbid=req.txn_id,
                    opcode=DatOpcode.DATA_SEP_RESP if op == ReqOpcode.READ_NOSNP_SEP
                    else DatOpcode.COMP_DATA)
            return

        if op == ReqOpcode.WRITE_NOSNP_ZERO:
            self.memory.write_line(req.addr, bytes(cfg.line_size), ns=req.ns)
            await self._delay(cfg.sn_comp_delay)
            response = RspFlit(cfg.widths, tgt_id=req.src_id, src_id=cfg.node_id,
                               txn_id=req.txn_id, opcode=RspOpcode.COMPDBID_RESP)
            self.link.send("txrsp", response.pack())
            return

        if op in (ReqOpcode.WRITE_NOSNP_PTL, ReqOpcode.WRITE_NOSNP_FULL,
                  ReqOpcode.WNSF_CLEAN_SHARED, ReqOpcode.WNSF_CLEAN_INVALID,
                  ReqOpcode.WNSF_CLEAN_SHARED_PERSIST_SEP,
                  ReqOpcode.WNSP_CLEAN_SHARED, ReqOpcode.WNSP_CLEAN_INVALID,
                  ReqOpcode.WNSP_CLEAN_SHARED_PERSIST_SEP):
            ctx = SnXactContext(req, cfg)
            ctx.dbid = self._alloc_dbid()
            self.dbid_ctxs[ctx.dbid] = ctx
            await self._delay(cfg.sn_comp_delay)
            rsp = RspFlit(
                cfg.widths,
                tgt_id=req.src_id,
                src_id=cfg.node_id,
                txn_id=req.txn_id,
                opcode=RspOpcode.COMPDBID_RESP,
                dbid=ctx.dbid,
            )
            self.link.send("txrsp", rsp.pack())
            self.logger.info("CompDBIDResp -> %d txn=%d dbid=%d",
                             req.src_id, req.txn_id, ctx.dbid)
            return

        self.logger.error("unsupported REQ opcode %s at SN", op.name)

    async def _inject_retry(self, req, key):
        cfg, control = self.cfg, self.control
        ptype = control.pcrd_type
        if not 0 <= ptype < 16 or control.grant_delay < 0:
            raise ValueError('Invalid SN Retry policy')
        identity = (req.src_id, req.txn_id)
        if identity in control.retry_owed:
            raise RuntimeError('Duplicate dynamic request while Retry outstanding')
        control.retry_owed[identity] = (req, ptype)
        record = HeldResponse(key, req)
        control.pending_grants[key] = record
        if control.auto_grant:
            record.ready.set()
        retry = RspFlit(cfg.widths, src_id=cfg.node_id, tgt_id=req.src_id,
                       txn_id=req.txn_id, opcode=RspOpcode.RETRY_ACK, pcrd_type=ptype)
        async def grant():
            await record.ready.wait()
            if control.grant_delay:
                await ClockCycles(self.bus.aclk, control.grant_delay)
            credit = (cfg.node_id, req.src_id, ptype)
            control.credits[credit] = control.credits.get(credit, 0)+1
            self.link.send('txrsp', RspFlit(cfg.widths, src_id=cfg.node_id,
                tgt_id=req.src_id, txn_id=0, opcode=RspOpcode.PCRD_GRANT, pcrd_type=ptype).pack())
            control.grants_sent += 1
            del control.pending_grants[key]
            control.history.append(('grant', key, credit))
        if control.grant_before_retry:
            await grant()
            self.link.send('txrsp', retry.pack())
        else:
            self.link.send('txrsp', retry.pack())
            await self.link.tx['txrsp'].wait_drained()
            await grant()

    # ------------------------------------------------------------------
    async def _send_read_receipt(self, req: ReqFlit):
        rsp = RspFlit(
            self.cfg.widths,
            tgt_id=req.src_id,
            src_id=self.cfg.node_id,
            txn_id=req.txn_id,
            opcode=RspOpcode.READ_RECEIPT,
        )
        self.link.send("txrsp", rsp.pack())
        self.logger.info("ReadReceipt -> %d txn=%d", req.src_id, req.txn_id)

    async def _send_comp_data(self, req: ReqFlit, tgt: int, txn: int,
                              home: int, dbid: int, opcode=DatOpcode.COMP_DATA):
        cfg = self.cfg
        ctx_size = size_to_bytes(req.size)
        window_lo = transfer_window(req.addr, ctx_size, cfg.line_size)
        line = self.memory.read_line(line_address(req.addr, cfg.line_size), ns=req.ns)
        nbytes = cfg.bytes_per_dat_flit
        for i in range((ctx_size + nbytes - 1) // nbytes):
            # 拍按 32B 边界对齐（窗口起点在拍内由 valid_bytes/BE 表达）
            start = (window_lo // nbytes + i) * nbytes
            chunk = line[start:start + nbytes]
            chunk = chunk + bytes(nbytes - len(chunk))
            flit = DatFlit(
                cfg.widths,
                qos=req.qos,
                trace_tag=req.trace_tag,
                tgt_id=tgt,
                src_id=cfg.node_id,
                txn_id=txn,
                home_nid=home,
                opcode=opcode,
                resp=WireResp.UC,
                dbid=dbid,
                data_id=data_id_for_offset(start),
                ccid=(req.addr >> 4) & 3,
                be=(1 << nbytes) - 1,
                data=int.from_bytes(chunk, "little"),
            ).apply_integrity()
            self.link.send("txdat", flit.pack())
            await self._delay(cfg.sn_dat_delay)
        self.logger.info("%s -> %d txn=%d (dmt=%s)",
                         DatOpcode(opcode).name, tgt, txn, tgt != req.src_id)

    def _atomic_data(self, ctx, flit):
        """Execute one little-endian Atomic at the memory endpoint, without DMT."""
        req, cfg = ctx.req, self.cfg
        n = cfg.bytes_per_dat_flit
        size = ctx.size // (2 if ctx.opcode == ReqOpcode.ATOMIC_COMPARE else 1)
        lane = req.addr % n
        data = flit.data.to_bytes(n, 'little')
        outbound_lo = (req.addr % n) // ctx.size * ctx.size
        expected_be = ((1 << ctx.size) - 1) << outbound_lo
        if flit.be != expected_be or flit.src_id != req.src_id or flit.tgt_id != cfg.node_id:
            raise RuntimeError('Invalid Atomic operand byte enables or routing')
        old_bytes = self.memory.read(req.addr, size, ns=req.ns)
        old = int.from_bytes(old_bytes, 'little')
        operand = int.from_bytes(data[lane:lane+size], 'little')
        mask = (1 << (8*size))-1
        code = int(ctx.opcode)
        if code == 0x39:
            swap_lane = lane ^ size
            new = int.from_bytes(data[swap_lane:swap_lane+size], 'little') if old == operand else old
        elif code == 0x38:
            new = operand
        else:
            sub = code & 7
            sign = lambda x: x - (mask+1) if x >> (8*size-1) else x
            if sub == 0: new = old + operand
            elif sub == 1: new = old & ~operand
            elif sub == 2: new = old ^ operand
            elif sub == 3: new = old | operand
            elif sub == 4: new = operand if sign(operand) > sign(old) else old
            elif sub == 5: new = operand if sign(operand) < sign(old) else old
            elif sub == 6: new = max(old, operand)
            else: new = min(old, operand)
        self.memory.write(req.addr, (new & mask).to_bytes(size, 'little'), ns=req.ns)
        if ctx.opcode in ATOMIC_RETURN_OPS:
            payload = bytearray(n)
            payload[lane:lane+size] = old_bytes
            self.link.send('txdat', DatFlit(cfg.widths, src_id=cfg.node_id,
                qos=req.qos, trace_tag=req.trace_tag,
                tgt_id=req.src_id, txn_id=req.txn_id, home_nid=cfg.node_id,
                opcode=DatOpcode.COMP_DATA, resp=0, data_id=((req.addr % cfg.line_size) // n * n) >> 4,
                ccid=(req.addr >> 4) & 3,
                be=((1 << size)-1) << lane, data=int.from_bytes(payload,'little')).apply_integrity().pack())
        else:
            self.link.send('txrsp', RspFlit(cfg.widths, src_id=cfg.node_id,
                tgt_id=req.src_id, txn_id=req.txn_id, opcode=RspOpcode.COMP,
                dbid=ctx.dbid).pack())

    # ------------------------------------------------------------------
    async def _rxrsp_thread(self):
        queue = self.link.recv("rxrsp")
        while True:
            await queue.get()   # SN 不接收 RSP（CompAck 走 HN）

    async def _rxdat_thread(self):
        queue = self.link.recv("rxdat")
        while True:
            raw = await queue.get()
            flit = DatFlit.unpack(self.cfg.widths, raw)
            op = DatOpcode(flit.opcode)
            if op in (DatOpcode.NON_COPY_BACK_WR_DATA,
                      DatOpcode.NCB_WR_DATA_COMP_ACK):
                # 写数据 flit 的 TxnID 携带 DBID
                ctx = self.dbid_ctxs.get(flit.txn_id)
                if ctx is None:
                    self.logger.error("write data unknown DBID/TxnID %d",
                                      flit.txn_id)
                    continue
                if ctx.opcode in ATOMIC_REQ_OPS:
                    self._atomic_data(ctx, flit)
                    self.dbid_ctxs.pop(flit.txn_id)
                    ctx.write_done.set()
                    continue
                nbytes = self.cfg.bytes_per_dat_flit
                offset = flit.data_id * 16
                chunk = flit.data.to_bytes(nbytes, "little")
                be = be_mask_to_bytes(flit.be, nbytes)
                self.memory.merge_line(ctx.line_addr, offset, chunk, be, ns=ctx.req.ns)
                ctx.received_data_flits += 1
                if ctx.received_data_flits >= ctx.expected_data_flits:
                    self.dbid_ctxs.pop(flit.txn_id, None)
                    ctx.write_done.set()
                    self.logger.info("write data complete addr=%#x", ctx.addr)
                continue
            self.logger.warning("unhandled DAT %s at SN", op.name)
