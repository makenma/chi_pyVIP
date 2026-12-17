"""
RN 协议层驱动（对应 svt_chi_rn_node_protocol_driver / svt_chi_rn_driver）.

关键协议规则（对应审核意见 #3/#4/#5）：

* **写数据 flit 的 TxnID = DBID**（DBIDResp/CompDBIDResp 分配的编号），
  TgtID = DBID 分配方（响应的 SrcID）；DBID 字段同填 DBID
* **CompAck 的 TxnID/TgtID**：响应携带 DBID 时用 DBID + 响应来源
  （DAT 响应优先 HomeNID），否则用原请求 TxnID + ReturnNID
* **DataID = 传输窗口字节偏移 [5:4]**（16B 单位，256b 载荷一行 0/2）
* **读数据忽略 BE**（IHI0050E.b 13.10.51），按 DataID 位置收数，
  Size 对齐数据窗口（CHI 2.10）逐字节覆盖完成判定
* **DCT**：CompData 发给请求 RN，DBID 使用 snoop TxnID；SnpRespFwded 或
  SnpRespDataFwded 发给 Home，分别报告本地状态和转发授予状态
* **分离读响应**：RespSepData 与 DataSepResp 分别跟踪，满足完成条件后释放事务
* 读响应 Resp=I 时**不 fill** cacheline（不得凭空获得权限）

线程结构：

* ``_item_thread``    - 从 sequencer 取 item，pipelined 交给 ``_process_item``
* ``_process_item``   - 发 REQ flit；写事务等 DBID 后发 TXDAT 数据
* ``_rxrsp_thread``   - 处理 RXRSP（Comp/CompDBIDResp/DBIDResp...）
* ``_rxdat_thread``   - 处理 RXDAT（CompData）+ cache fill
* ``_rxsnp_thread``   - 处理 RXSNP：查 cache 决策表，回单响应
"""

import cocotb
from cocotb.triggers import ClockCycles, Event, FallingEdge, RisingEdge
from pyuvm import uvm_driver

from .bus import ChiBus
from .cache import ChiCache, SnoopDecision, SnoopUnsupported
from .config import ChiConfig
from .flit import DatFlit, ReqFlit, RspFlit, SnpFlit, bytes_to_be_mask
from .item import ChiRnItem
from .link import NodeLink
from .types import (
    DatOpcode,
    ReqOpcode,
    RespErr,
    RespState,
    RspOpcode,
    SnpOpcode,
    WireResp,
    XactType,
    data_id_for_offset,
    state_to_wire,
    transfer_window,
    wire_to_state,
)


class RnXactContext:
    """一笔 outstanding 事务的上下文（含 DBID/ACK 路由信息）."""

    def __init__(self, item: ChiRnItem, cfg: ChiConfig):
        self.item = item
        self.comp_seen = False
        self.dbid_seen = False
        self.combined_compdbid = False   # CompDBIDResp（Comp+DBID 合并）
        self.weoe_data_required = None
        self.ack_waiting = False
        self.data_sent = not item.is_write() or item.xact_type.is_zero_write
        self.window_lo = transfer_window(item.addr, item.data_size,
                                         cfg.line_size)
        self.rx_data = bytearray(item.return_size if item.is_read() else 0)
        self.rx_covered = bytearray(len(self.rx_data))
        if item.xact_type.is_atomic:
            self.window_lo = transfer_window(item.addr, item.return_size, cfg.line_size)
        self.req = None
        self.retry_key = None
        self.operands = bytes(item.data)
        self.dbid_send_event = Event()
        self.comp_ack_sent = not item.exp_comp_ack
        self.dat_seen = False   # 已收到响应数据（分离流 Comp 先到时等数据）
        self.data_opcode = None
        self.stash_done_seen = False
        self.persist_seen = False
        # DBID / ACK 路由（响应到达后填充）
        self.dbid = None          # DBID 编号（写数据 TxnID / CompAck TxnID）
        self.dbid_source = None   # DBID 分配方（写数据 / CompAck 的 TgtID）

    # ------------------------------------------------------------------
    def set_routing(self, dbid: int, source: int):
        """记录响应携带的 DBID 与分配方（写数据与 CompAck 的身份）."""
        self.dbid = dbid
        self.dbid_source = source

    def write_complete(self) -> bool:
        if not self.item.is_write():
            return False
        if self.item.xact_type == XactType.WRITEEVICTOREVICT:
            if self.weoe_data_required is False:
                return self.comp_seen and self.comp_ack_sent
            return self.weoe_data_required is True and self.combined_compdbid and self.data_sent
        resp_ok = self.combined_compdbid or self.comp_seen
        return resp_ok and self.dbid_seen and self.data_sent and self.comp_ack_sent

    def read_complete(self) -> bool:
        if not self.item.is_read():
            return False
        data_ok = all(self.rx_covered) if self.rx_covered else True
        return self.comp_seen and data_ok and self.comp_ack_sent

    def maint_complete(self) -> bool:
        if self.item.xact_type in (XactType.STASHONCESEPSHARED,
                                    XactType.STASHONCESEPUNIQUE) and not self.stash_done_seen:
            return False
        if self.item.xact_type == XactType.CLEANSHAREDPERSISTSEP and not self.persist_seen:
            return False
        return (self.item.xact_type.is_maintenance
                and self.comp_seen and self.comp_ack_sent)

    def complete(self) -> bool:
        if self.item.xact_type.is_atomic:
            return self.write_complete() and (not self.item.is_read() or self.read_complete())
        return (self.write_complete() or self.read_complete()
                or self.maint_complete())


class ChiRnDriver(uvm_driver):
    """RN 协议层 driver."""

    def __init__(self, name, parent, cfg: ChiConfig, bus: ChiBus):
        super().__init__(name, parent)
        self.cfg = cfg
        self.bus = bus
        self.cache = ChiCache(cfg.line_size)
        self.link = None
        self.contexts = {}          # txn_id -> RnXactContext
        self._txn_alloc = 0
        self._txn_used = set()
        self._pcredits = {}
        self._credit_returns = {}   # id(item) -> response-free control item
        self.data_pull_completed = []
        self._background_tasks = []
        self.delayed_snoops = []
        self._snoop_serial = 0

    def _start_background(self, coroutine):
        self._background_tasks = [t for t in self._background_tasks if not t.done()]
        task = cocotb.start_soon(coroutine)
        self._background_tasks.append(task)
        return task

    # ------------------------------------------------------------------
    def build_phase(self):
        super().build_phase()
        self.link = NodeLink(self.bus, self.cfg, self.logger)

    async def run_phase(self):
        self.link.start()
        tasks = [
            cocotb.start_soon(self._item_thread()),
            cocotb.start_soon(self._rxrsp_thread()),
            cocotb.start_soon(self._rxdat_thread()),
            cocotb.start_soon(self._rxsnp_thread()),
            cocotb.start_soon(self._reset_watch()),
        ]
        for task in tasks:
            await task

    async def _reset_watch(self):
        while True:
            await FallingEdge(self.bus.areset_n)
            for item in self._credit_returns.values():
                item.resp_err = RespErr.NDERR
                item._fire('done')
            for task in self._background_tasks:
                task.cancel()
            self._background_tasks.clear()
            self._credit_returns.clear()
            for ctx in list(self.contexts.values()):
                ctx.item.resp_err = RespErr.NDERR  # 标记中途复位
                ctx.item._fire("done")
            self.contexts.clear()
            self._txn_used.clear()
            self._pcredits.clear()
            self.data_pull_completed.clear()
            self.delayed_snoops.clear()
            self.cache.lines.clear()
            await RisingEdge(self.bus.areset_n)

    # ------------------------------------------------------------------
    # item 处理
    # ------------------------------------------------------------------
    async def _item_thread(self):
        while True:
            item = await self.seq_item_port.get_next_item()
            self._start_background(self._process_item(item))
            self.seq_item_port.item_done()

    async def _process_item(self, item: ChiRnItem):
        cfg = self.cfg
        if not isinstance(item.trace_tag, int) or item.trace_tag not in (0, 1):
            raise ValueError('trace_tag must be a bit')
        if item.xact_type == XactType.PCRDRETURN:
            await self._send_pcrd_return(item)
            return
        if item.return_nid is not None:
            if not isinstance(item.return_nid, int) or not 0 <= item.return_nid < (1 << cfg.node_id_width):
                raise ValueError('return_nid must fit node_id_width or be None')
            if item.stash_nid is not None:
                raise ValueError('return_nid cannot override the StashNID slot')
        if item.xact_type == XactType.WRITEEVICTOREVICT and not item.exp_comp_ack:
            raise ValueError('WriteEvictOrEvict requires ExpCompAck=1')
        if item.xact_type == XactType.WRITEEVICTOREVICT:
            line = self.cache.lookup(item.addr, ns=item.ns)
            if line is None or line.state not in (RespState.UC, RespState.SC):
                # E.b Table 4-16: I is legal before DAT only after an intervening
                # snoop (Table 4-39), not for the initial request.
                raise ValueError('WriteEvictOrEvict initial cache state must be UC or SC')
        if item.xact_type.name.startswith('STASHONCE') and self.cache.lookup(item.addr, ns=item.ns) is not None:
            # CHI E.b Table 4-10: StashOnce requester must start in I.
            raise ValueError('StashOnce requester must not hold a cached copy')
        if item.xact_type.is_atomic:
            sizes = (2, 4, 8, 16, 32) if item.xact_type == XactType.ATOMICCOMPARE else (1, 2, 4, 8)
            if item.data_size not in sizes or item.addr % item.return_size or len(item.data) != item.data_size or item.exp_comp_ack or not 0 <= item.atomic_op < 8:
                raise ValueError("Invalid Atomic size/alignment/operand/ExpCompAck/suboperation")
        item.txn_id = await self._alloc_txn_id(item.txn_id)

        ctx = RnXactContext(item, cfg)
        self.contexts[item.txn_id] = ctx
        item.begin("req")

        # stash 字段复用 Return 槽位：StashNIDValid=1 时 [48:38]=StashNID、
        # [54:50]=StashLPID、[55]=StashLPIDValid（与 dsu_chie_defines 布局一致）
        if item.stash_nid is not None:
            ret_nid = item.stash_nid
            stash_nid_valid = 1
            ret_txn = ((1 << 5) | (item.stash_lpid & 0x1F)
                       if item.stash_lpid_valid else item.stash_lpid & 0x1F)
        else:
            ret_nid = cfg.node_id if item.return_nid is None else item.return_nid
            stash_nid_valid = 0
            ret_txn = 0
        req = ReqFlit(
            cfg.widths,
            qos=item.qos,
            trace_tag=item.trace_tag,
            tgt_id=cfg.peer_node_id,
            src_id=cfg.node_id,
            txn_id=item.txn_id,
            return_nid=ret_nid,
            stash_nid_valid=stash_nid_valid,
            return_txn_id=ret_txn,
            opcode=item.request_opcode,
            size=item.size_field,
            addr=item.addr,
            ns=item.ns,
            likely_shared=int(item.is_likely_shared),
            allow_retry=int(item.allow_retry or cfg.rn_allow_retry),
            order=item.order,
            mem_attr=item.resolved_mem_attr(),
            snp_attr=item.resolved_snp_attr(),
            excl=item.excl,
            exp_comp_ack=int(item.exp_comp_ack),
            **({'src_type': cfg.rn_src_type if item.src_type is None else item.src_type,
                'mpam': item.mpam, 'ldid': item.ldid}
               if cfg.flit_profile == 'dsu_e' else {}),
        )
        ctx.req = req
        self.logger.info("REQ  %s", item)
        if item.start_delay:
            await ClockCycles(self.bus.aclk, item.start_delay)
        if item.xact_type == XactType.EVICT:
            self.cache.invalidate(item.addr, ns=item.ns)
        self.link.send("txreq", req.pack())
        item.end("req")

        if item.xact_type == XactType.PREFETCHTGT:
            # PrefetchTgt：提示性请求，无响应
            ctx.comp_seen = True
            ctx.comp_ack_sent = True
            self._maybe_complete(item.txn_id)
            return
        if item.is_write():
            if item.xact_type.is_zero_write:
                return  # Write Zero has DBID/completion responses and no DAT payload.
            # 等待 DBIDResp/CompDBIDResp 后才能发写数据
            await ctx.dbid_send_event.wait()
            if ctx.weoe_data_required is False:
                return
            await item.write_data_gate.wait()
            for raw in self._build_write_flits(item, ctx):
                self.link.send("txdat", raw)
                if item.dat_flit_delay:
                    await ClockCycles(self.bus.aclk, 1)
            # 等待全部 flit 真正送上线缆（避免写后立即读的竞争）
            await self.link.tx["txdat"].wait_drained()
            ctx.data_sent = True
            item.end("write_data")
            self._maybe_complete(item.txn_id)

    def _build_write_flits(self, item: ChiRnItem, ctx: RnXactContext):
        """写数据 flit：TxnID=DBID、TgtID=DBID 分配方、DataID=[5:4]."""
        cfg = self.cfg
        if item.xact_type.is_zero_write:
            return []
        width = cfg.widths
        nbytes = cfg.bytes_per_dat_flit
        line = self.cache.lookup(item.addr, ns=item.ns) if item.xact_type.is_copyback else None
        data = ctx.operands if item.xact_type.is_atomic else (bytes(item.data) if item.data else
               bytes(line.data) if line is not None else bytes(item.data_size))
        if item.xact_type.is_atomic:
            return self._build_atomic_data(item, ctx, data)
        be = (bytes(item.write_byte_enable()) if item.xact_type.is_partial
              and item.byte_enable else b"\x01" * len(data))
        opcode = (DatOpcode.COPY_BACK_WR_DATA if item.xact_type.is_copyback
                  else DatOpcode.NON_COPY_BACK_WR_DATA)

        # 写数据 flit 字段合同（对照原厂 VIP 实测轨迹）：
        #   HomeNID=0；CopyBackWrData 的 Resp=回拷行状态（UD_PD 等），
        #   NCBWrData 的 Resp=0(I)（Resp 仅为回拷数据有意义）
        if item.xact_type.is_copyback:
            line = self.cache.lookup(item.addr, ns=item.ns)
            state = line.state if line is not None else (RespState.I if item.xact_type == XactType.WRITEEVICTOREVICT else RespState.UD)
        else:
            state = RespState.I
        from .types import state_to_wire
        resp_wire = state_to_wire(state)
        if item.xact_type == XactType.WRITEEVICTOREVICT and state == RespState.I:
            be = bytes(len(data))

        window_lo = ctx.window_lo
        flits = []
        for i in range((len(data) + nbytes - 1) // nbytes):
            chunk = data[i * nbytes:(i + 1) * nbytes]
            transported = (1 << len(chunk)) - 1
            chunk = chunk + bytes(nbytes - len(chunk))
            chunk_be = be[i * nbytes:(i + 1) * nbytes]
            chunk_be = chunk_be + bytes(nbytes - len(chunk_be))
            # CHI E.b 2.10.3: deasserted BE requires zero data, even for Ptl.
            chunk = bytes(value if enabled else 0 for value, enabled in zip(chunk, chunk_be))
            flit = DatFlit(
                width,
                tgt_id=ctx.dbid_source if ctx.dbid_source is not None
                else cfg.peer_node_id,
                src_id=cfg.node_id,
                txn_id=ctx.dbid if ctx.dbid is not None else item.txn_id,
                home_nid=0,
                opcode=opcode,
                resp=resp_wire,
                dbid=ctx.dbid or 0,
                data_id=data_id_for_offset(window_lo + i * nbytes),
                ccid=(item.addr >> 4) & 3,
                be=bytes_to_be_mask(chunk_be),
                data=int.from_bytes(chunk, "little"),
                rsvdc=(item.dat_rsvdc[i] if i < len(item.dat_rsvdc) else 0),
            ).apply_integrity(valid_byte_mask=transported)
            flits.append(flit.pack())
        return flits

    def _build_atomic_data(self, item, ctx, data):
        n = self.cfg.bytes_per_dat_flit
        lo = transfer_window(item.addr, item.data_size, self.cfg.line_size)
        if item.xact_type == XactType.ATOMICCOMPARE and item.addr % item.data_size:
            half = len(data) // 2
            data = data[half:] + data[:half]
        payload = bytearray(n)
        lane = lo % n
        payload[lane:lane + len(data)] = data
        return [DatFlit(self.cfg.widths, tgt_id=ctx.dbid_source,
                       src_id=self.cfg.node_id, txn_id=ctx.dbid,
                       opcode=DatOpcode.NON_COPY_BACK_WR_DATA,
                       data_id=(lo // n * n) >> 4,
                       ccid=(item.addr >> 4) & 3,
                       be=((1 << len(data)) - 1) << lane,
                       data=int.from_bytes(payload, 'little')).apply_integrity().pack()]

    async def _send_pcrd_return(self, item):
        """Return an unused grant; never touch the ordinary TxnID namespace.

        CHI E.b 2.6.6: TxnID=0, TgtID=grant issuer, no response. Reserve
        credit without awaiting, so Retry and concurrent returns cannot reuse it.
        Completion follows physical REQ drain, not mere enqueueing.
        """
        cfg = self.cfg
        issuer = cfg.peer_node_id if item.pcrd_issuer is None else item.pcrd_issuer
        if not isinstance(issuer, int) or not 0 <= issuer < (1 << cfg.node_id_width):
            raise ValueError('pcrd_issuer must fit node_id_width')
        if not isinstance(item.pcrd_type, int) or not 0 <= item.pcrd_type < 16:
            raise ValueError('pcrd_type must be in 0..15')
        if item.txn_id not in (None, 0) or item.exp_comp_ack:
            raise ValueError('PCrdReturn requires TxnID=0 and ExpCompAck=0')
        req = ReqFlit(cfg.widths, src_id=cfg.node_id, tgt_id=issuer,
                      opcode=item.request_opcode, pcrd_type=item.pcrd_type,
                      qos=item.qos, trace_tag=item.trace_tag)
        raw = req.pack()  # Validate encoding before any credit mutation.
        key = (issuer, item.pcrd_type)
        if self._pcredits.get(key, 0) <= 0:
            raise RuntimeError(f'PCrdReturn without unused credit from issuer/type {key}')
        self._pcredits[key] -= 1
        self._credit_returns[id(item)] = item
        item.txn_id = 0
        item.begin('req')
        try:
            if item.start_delay:
                await ClockCycles(self.bus.aclk, item.start_delay)
            self.link.send('txreq', raw)
            await self.link.tx['txreq'].wait_drained()
            item.end('req')
            item._fire('done')
        finally:
            self._credit_returns.pop(id(item), None)

    def _retry_ready(self):
        for ctx in self.contexts.values():
            key = ctx.retry_key
            if key is not None and self._pcredits.get(key, 0):
                self._pcredits[key] -= 1
                ctx.retry_key = None
                ctx.req.allow_retry = 0
                ctx.req.pcrd_type = key[1]
                ctx.req.tgt_id = key[0]
                ctx.item.retry_count += 1
                self.link.send('txreq', ctx.req.pack())
                self.logger.info('RETRY txn=%d source=%d PCrdType=%d', ctx.item.txn_id, *key)

    async def _alloc_txn_id(self, preferred=None):
        if preferred is not None:
            if preferred in self._txn_used:
                raise RuntimeError(f"txn_id {preferred} already outstanding")
            self._txn_used.add(preferred)
            return preferred
        while True:
            for tid in range(1 << self.cfg.txn_id_width):
                if tid not in self._txn_used:
                    self._txn_used.add(tid)
                    return tid
            self.logger.warning("txn_id exhausted, waiting")
            await ClockCycles(self.bus.aclk, 4)

    def _free_txn_id(self, tid):
        self._txn_used.discard(tid)

    # ------------------------------------------------------------------
    # RX RSP
    # ------------------------------------------------------------------
    async def _rxrsp_thread(self):
        queue = self.link.recv("rxrsp")
        while True:
            raw = await queue.get()
            flit = RspFlit.unpack(self.cfg.widths, raw)
            self._handle_rsp(flit)

    def _handle_rsp(self, flit: RspFlit):
        op = RspOpcode(flit.opcode)
        ctx = self.contexts.get(flit.txn_id)

        if op == RspOpcode.PCRD_GRANT:
            if flit.tgt_id != self.cfg.node_id:
                raise RuntimeError('PCrdGrant delivered to the wrong recipient')
            key = (flit.src_id, flit.pcrd_type)
            self._pcredits[key] = self._pcredits.get(key, 0) + 1
            self._retry_ready()
            return
        if op == RspOpcode.RETRY_ACK:
            if ctx is None or not ctx.req.allow_retry or ctx.dbid_seen or ctx.comp_seen or ctx.retry_key is not None:
                raise RuntimeError("Invalid RetryAck")
            ctx.retry_key = (flit.src_id, flit.pcrd_type)
            self._retry_ready()
            return

        if op in (RspOpcode.COMP, RspOpcode.COMPDBID_RESP,
                  RspOpcode.RESP_SEP_DATA):
            # RespSepData：Comp 语义 + 数据将由 DataSepResp 单独送达
            if ctx is None:
                self.logger.error("unexpected Comp for txn %d", flit.txn_id)
                return
            item = ctx.item
            if not ctx.comp_seen:
                item.begin("comp")
            ctx.comp_seen = True
            if flit.resp_err:
                item.resp_err = RespErr(flit.resp_err)
            ctx.set_routing(flit.dbid, flit.src_id)
            if item.xact_type == XactType.WRITEEVICTOREVICT:
                if op not in (RspOpcode.COMP, RspOpcode.COMPDBID_RESP) or ctx.weoe_data_required is not None:
                    raise RuntimeError('Invalid WriteEvictOrEvict completion branch')
                ctx.weoe_data_required = op == RspOpcode.COMPDBID_RESP
                if ctx.weoe_data_required:
                    ctx.comp_ack_sent = True  # CopyBackWrData is the implicit ACK.
                else:
                    ctx.dbid_send_event.set()  # Release the DAT worker without sending DAT.
            if op == RspOpcode.COMPDBID_RESP:
                item.dbid = flit.dbid
                ctx.dbid_seen = True
                item.dbid_seen = True
                ctx.combined_compdbid = True
            if (item.is_read() and not ctx.dat_seen) or item.xact_type in (
                    XactType.CLEANUNIQUE, XactType.MAKEUNIQUE):
                item.resp_wire = flit.resp
                item.resp_state = wire_to_state(flit.resp)
            self._send_comp_ack_if_needed(ctx, use_dbid=False)
            if op == RspOpcode.COMPDBID_RESP and item.is_write():
                ctx.dbid_send_event.set()
            self._maybe_complete(flit.txn_id)

        elif op in (RspOpcode.STASH_DONE, RspOpcode.COMP_STASH_DONE,
                    RspOpcode.PERSIST, RspOpcode.COMP_PERSIST):
            if ctx is None:
                raise RuntimeError(f"Unexpected {op.name} for TxnID {flit.txn_id}")
            ctx.stash_done_seen |= op in (RspOpcode.STASH_DONE, RspOpcode.COMP_STASH_DONE)
            ctx.persist_seen |= op in (RspOpcode.PERSIST, RspOpcode.COMP_PERSIST)
            ctx.comp_seen |= op in (RspOpcode.COMP_STASH_DONE, RspOpcode.COMP_PERSIST)
            self._maybe_complete(flit.txn_id)

        elif op in (RspOpcode.DBID_RESP, RspOpcode.DBID_RESP_ORD):
            # DBIDRespOrd（CMN-700 使用）：与 DBIDResp 同语义 + 顺序保证
            if ctx is None:
                self.logger.error("unexpected DBIDResp for txn %d", flit.txn_id)
                return
            if ctx.item.xact_type == XactType.WRITEEVICTOREVICT:
                raise RuntimeError('WriteEvictOrEvict requires Comp or CompDBIDResp')
            ctx.dbid_seen = True
            ctx.item.dbid = flit.dbid
            ctx.item.dbid_seen = True
            ctx.set_routing(flit.dbid, flit.src_id)
            self._send_comp_ack_if_needed(ctx, use_dbid=True)
            ctx.dbid_send_event.set()
            self._maybe_complete(flit.txn_id)

        elif op == RspOpcode.READ_RECEIPT:
            pass  # SN 收据（DMT），RN 无需动作


        else:
            self.logger.warning("unhandled RSP opcode %s txn %d",
                                op.name, flit.txn_id)

    def _send_comp_ack_if_needed(self, ctx: RnXactContext, use_dbid: bool):
        item = ctx.item
        if not item.exp_comp_ack or ctx.comp_ack_sent:
            return
        if not ctx.comp_seen or (item.is_read() and item.order and not ctx.dat_seen):
            return
        if not item.comp_ack_gate.is_open:
            if not ctx.ack_waiting:
                ctx.ack_waiting = True
                self._start_background(self._release_comp_ack(ctx))
            return
        if use_dbid and ctx.dbid is not None:
            ack_txn, ack_tgt = ctx.dbid, ctx.dbid_source
        elif ctx.dbid is not None and ctx.comp_seen:
            ack_txn, ack_tgt = ctx.dbid, ctx.dbid_source
        else:
            ack_txn, ack_tgt = item.txn_id, self.cfg.peer_node_id
        flit = RspFlit(
            self.cfg.widths,
            tgt_id=ack_tgt,
            src_id=self.cfg.node_id,
            txn_id=ack_txn,
            opcode=RspOpcode.COMP_ACK,
        )
        self.link.send("txrsp", flit.pack())
        ctx.comp_ack_sent = True

    async def _release_comp_ack(self, ctx):
        await ctx.item.comp_ack_gate.wait()
        ctx.ack_waiting = False
        if self.contexts.get(ctx.item.txn_id) is ctx:
            self._send_comp_ack_if_needed(ctx, use_dbid=True)
            self._maybe_complete(ctx.item.txn_id)

    # ------------------------------------------------------------------
    # RX DAT
    # ------------------------------------------------------------------
    async def _rxdat_thread(self):
        queue = self.link.recv("rxdat")
        while True:
            raw = await queue.get()
            flit = DatFlit.unpack(self.cfg.widths, raw)
            self._handle_dat(flit)

    def _handle_dat(self, flit: DatFlit):
        op = DatOpcode(flit.opcode)
        if op == DatOpcode.SNP_RESP_DATA_FWD:
            raise RuntimeError("SnpRespDataFwded is a response to Home, not RN read data")
        if op in (DatOpcode.COMP_DATA, DatOpcode.DATA_SEP_RESP):
            ctx = self.contexts.get(flit.txn_id)
            if ctx is None:
                self.logger.error("unexpected CompData txn %d", flit.txn_id)
                return
            item = ctx.item
            if ctx.data_opcode is not None and ctx.data_opcode != op:
                raise RuntimeError("Mixed CompData and DataSepResp in one read")
            ctx.data_opcode = op
            nbytes = self.cfg.bytes_per_dat_flit
            ctx.dat_seen = True
            # DataID 为 16B 单位；flit 覆盖行内字节 [data_id*16, +nbytes)
            line_off = (flit.data_id * 16 // nbytes) * nbytes
            rel = line_off - ctx.window_lo
            chunk = flit.data.to_bytes(nbytes, "little")
            if op == DatOpcode.COMP_DATA and not ctx.comp_seen:
                ctx.comp_seen = True
                item.begin("comp")
            if flit.resp_err:
                item.resp_err = RespErr(flit.resp_err)
            item.resp_wire = flit.resp
            item.resp_state = wire_to_state(flit.resp)
            # 读数据忽略 BE（IHI0050E.b 13.10.51），按 DataID 位置收数
            for i in range(nbytes):
                pos = rel + i
                if 0 <= pos < len(ctx.rx_data):
                    ctx.rx_data[pos] = chunk[i]
                    ctx.rx_covered[pos] = 1
            # Both read data formats preserve DBID/HomeNID, including zero.
            if not item.xact_type.is_atomic:
                ctx.set_routing(flit.dbid, flit.home_nid)
            self._send_comp_ack_if_needed(ctx, use_dbid=True)
            if all(ctx.rx_covered):
                item.data = ctx.rx_data
            self._maybe_complete(flit.txn_id)
        else:
            self.logger.warning("unhandled DAT opcode %s txn %d",
                                op.name, flit.txn_id)

    # ------------------------------------------------------------------
    # RX SNP
    # ------------------------------------------------------------------
    async def _rxsnp_thread(self):
        queue = self.link.recv("rxsnp")
        while True:
            raw = await queue.get()
            flit = SnpFlit.unpack(self.cfg.widths, raw)
            self._handle_snp(flit)

    def _handle_snp(self, flit: SnpFlit):
        snp = SnpOpcode(flit.opcode)
        cfg = self.cfg
        addr = flit.addr << cfg.snp_addr_drop_bits   # SNP 地址去掉低 3 位
        dngsd = bool(getattr(flit, "do_not_go_to_sd", 0))

        line = self.cache.lookup(addr, ns=flit.ns)
        if snp.is_fwd and line is not None:
            self._forward_snoop(flit, line)
            return
        try:
            decision = self.cache.decide_snoop(snp, addr, dngsd, ns=flit.ns, ret_to_src=bool(flit.ret_to_src))
        except SnoopUnsupported as exc:
            self.logger.error("SNP unsupported: %s", exc)
            raise

        line = self.cache.lines.get(self.cache.key(addr, flit.ns))
        self.logger.info(
            "SNP  %s addr=%#x state=%s -> resp=%s data=%d new=%s",
            snp.name, addr,
            line.state.name if line else "I",
            decision.resp.name, decision.with_data,
            decision.new_state.name)

        # 记录到同线 outstanding 事务（测试可见）
        for ctx in self.contexts.values():
            if (ctx.item.ns, ctx.item.line_addr) == self.cache.key(addr, flit.ns):
                ctx.item.snoop_hits.append(snp)

        pull_id = self._prepare_data_pull(flit, addr, line)
        packets = []
        cfg_w = cfg.widths
        nbytes = cfg.bytes_per_dat_flit
        if decision.with_data and line is not None:
            # 单响应：只发 SnpRespData（Resp 在 DAT flit 内，整行、全 BE）
            for i in range(cfg.line_size // nbytes):
                chunk = bytes(line.data[i * nbytes:(i + 1) * nbytes])
                dat = DatFlit(
                    cfg_w,
                    qos=flit.qos,
                    trace_tag=flit.trace_tag,
                    tgt_id=flit.src_id,
                    src_id=cfg.node_id,
                    txn_id=flit.txn_id,
                    home_nid=flit.src_id,
                    opcode=DatOpcode.SNP_RESP_DATA,
                    resp=decision.resp,
                    fwd_state=int(pull_id is not None), dbid=pull_id or 0,
                    data_id=data_id_for_offset(i * nbytes),
                    be=(1 << nbytes) - 1,
                    data=int.from_bytes(chunk, "little"),
                ).apply_integrity()
                packets.append(('txdat', dat.pack()))
        else:
            rsp = RspFlit(
                cfg_w,
                qos=flit.qos,
                trace_tag=flit.trace_tag,
                tgt_id=flit.src_id,
                src_id=cfg.node_id,
                txn_id=flit.txn_id,
                opcode=RspOpcode.SNP_RESP,
                resp=decision.resp,
                fwd_state=int(pull_id is not None), dbid=pull_id or 0,
            )
            packets.append(('txrsp', rsp.pack()))

        self.cache.apply_snoop(addr, decision, ns=flit.ns)
        self._queue_snoop_response(flit, packets)

    def _queue_snoop_response(self, flit, packets):
        cfg = self.cfg
        policy = cfg.rn_snoop_delay_policy
        value = policy(flit) if policy is not None else cfg.rn_snoop_response_delay
        delay = value.next(cfg.rng) if hasattr(value, 'next') else value
        gaps = [cfg.rn_snoop_data_delay.next(cfg.rng) if ch == 'txdat' else 0 for ch, _ in packets]
        if not isinstance(delay, int) or delay < 0 or any(g < 0 for g in gaps):
            raise ValueError('Invalid snoop response delay')
        if not delay and not any(gaps):
            for channel, raw in packets:
                self.link.send(channel, raw)
            return
        self._snoop_serial += 1
        record = dict(serial=self._snoop_serial, src_id=int(flit.src_id), txn_id=int(flit.txn_id),
                      ns=int(flit.ns), addr=int(flit.addr)<<3, opcode=int(flit.opcode),
                      delay=delay, data_delays=gaps, queued=False)
        self.delayed_snoops.append(record)
        self._start_background(self._delayed_snoop_packets(packets, record))

    async def _delayed_snoop_packets(self, packets, record):
        if record['delay']:
            await ClockCycles(self.bus.aclk, record['delay'])
        for (channel, raw), delay in zip(packets, record['data_delays']):
            if delay:
                await ClockCycles(self.bus.aclk, delay)
            self.link.send(channel, raw)
        record['queued'] = True  # Wire completion remains monitor's responsibility.

    def _prepare_data_pull(self, flit, addr, line):
        snp = SnpOpcode(flit.opcode)
        if not self.cfg.rn_data_pull or snp not in (
                SnpOpcode.SNP_STASH_SHARED, SnpOpcode.SNP_STASH_UNIQUE,
                SnpOpcode.SNP_UNIQUE_STASH, SnpOpcode.SNP_MAKE_INVALID_STASH):
            return None
        if any((ctx.item.ns, ctx.item.line_addr) == self.cache.key(addr, flit.ns) for ctx in self.contexts.values()):
            return None
        if line is not None and line.state.is_valid:
            if snp == SnpOpcode.SNP_STASH_SHARED or (snp == SnpOpcode.SNP_STASH_UNIQUE and not line.state.is_shared):
                return None
        tid = next((i for i in range(1 << self.cfg.txn_id_width) if i not in self._txn_used), None)
        if tid is None:
            return None
        self._txn_used.add(tid)
        item = ChiRnItem('implicit_data_pull', self.cfg)
        item.addr, item.txn_id, item.exp_comp_ack = addr, tid, True
        item.xact_type = XactType.READNOTDIRTY if snp == SnpOpcode.SNP_STASH_SHARED else XactType.READUNIQUE
        item.implicit_data_pull = True
        item.ns, item.mpam = flit.ns, getattr(flit, 'mpam', 0)
        self.contexts[tid] = RnXactContext(item, self.cfg)
        return tid

    def _forward_snoop(self, flit: SnpFlit, line):
        """CHI-E 4.8.3. CompData goes to RN, snoop responses go to Home."""
        cfg = self.cfg
        snp = SnpOpcode(flit.opcode)
        addr = flit.addr << cfg.snp_addr_drop_bits
        if snp == SnpOpcode.SNP_UNIQUE_FWD:
            granted = WireResp.UD_PD if line.state.is_dirty else WireResp.UC
            local_state = RespState.I
            return_data = False
            pass_dirty = False
        elif snp == SnpOpcode.SNP_ONCE_FWD:
            granted = WireResp.I
            local_state = line.state
            return_data = False
            pass_dirty = False
        else:
            # Choose the legal clean-forwarding alternative. Dirty data and
            # its writeback obligation go to Home, retaining an SC copy here.
            granted = WireResp.SC
            local_state = RespState.SC
            pass_dirty = line.state.is_dirty
            return_data = pass_dirty or bool(flit.ret_to_src)
        retained = state_to_wire(local_state, pass_dirty=pass_dirty)
        packets = []
        nbytes = cfg.bytes_per_dat_flit
        for offset in range(0, cfg.line_size, nbytes):
            data = int.from_bytes(line.data[offset:offset + nbytes], "little")
            direct = DatFlit(
                cfg.widths, tgt_id=flit.fwd_nid, src_id=cfg.node_id,
                qos=flit.qos, trace_tag=flit.trace_tag,
                txn_id=flit.fwd_txn_id, home_nid=flit.src_id,
                opcode=DatOpcode.COMP_DATA, resp=granted, dbid=flit.txn_id,
                ccid=(addr >> 4) & 3, data_id=data_id_for_offset(offset),
                be=(1 << nbytes) - 1, data=data).apply_integrity()
            packets.append(('txdat', direct.pack()))
            if return_data:
                home = DatFlit(
                    cfg.widths, tgt_id=flit.src_id, src_id=cfg.node_id,
                    qos=flit.qos, trace_tag=flit.trace_tag,
                    txn_id=flit.txn_id, home_nid=flit.src_id,
                    opcode=DatOpcode.SNP_RESP_DATA_FWD, resp=retained,
                    fwd_state=granted, data_id=data_id_for_offset(offset),
                    be=(1 << nbytes) - 1, data=data).apply_integrity()
                packets.append(('txdat', home.pack()))
        if not return_data:
            response = RspFlit(
                cfg.widths, tgt_id=flit.src_id, src_id=cfg.node_id,
                qos=flit.qos, trace_tag=flit.trace_tag,
                txn_id=flit.txn_id, opcode=RspOpcode.SNP_RESP_FWD,
                resp=retained, fwd_state=granted)
            packets.append(('txrsp', response.pack()))
        self.cache.apply_snoop(addr, SnoopDecision(local_state, retained, return_data), ns=flit.ns)
        self._queue_snoop_response(flit, packets)
        self.logger.info("DCT %s addr=%#x DBID=%d grant=%s HomeData=%s",
                         snp.name, addr, flit.txn_id, granted.name, return_data)

    # ------------------------------------------------------------------
    # cache 状态维护
    # ------------------------------------------------------------------
    def _cache_fill_on_read(self, item: ChiRnItem):
        if not self.cfg.rn_auto_cache_fill:
            return
        if not item.xact_type.is_coherent or not item.is_read():
            return
        if item.data_size < self.cfg.line_size:
            return  # v1 不做部分 fill
        if item.addr != item.line_addr:
            return
        # Resp=I（权限 0）不得 fill（不得凭空获得一致性权限）
        state = item.resp_state
        if not state.is_valid:
            return
        self.cache.update(item.addr, state, bytes(item.data), ns=item.ns)

    def _cache_update_on_complete(self, item: ChiRnItem):
        x = item.xact_type
        if x in (XactType.WRITEBACKFULL, XactType.WRITEBACKPTL,
                 XactType.WRITEEVICTFULL, XactType.WRITEEVICTOREVICT):
            self.cache.invalidate(item.addr, ns=item.ns)
        elif x == XactType.WRITECLEANFULL:
            data = bytes(item.data) if item.data else None
            self.cache.update(item.addr, RespState.UC, data, ns=item.ns)
        elif x in (XactType.WRITEUNIQUEFULL, XactType.WRITEUNIQUEPTL,
                   XactType.WRITENOSNPFULL, XactType.WRITENOSNPPTL):
            self.cache.invalidate(item.addr, ns=item.ns)
        elif x in (XactType.CLEANUNIQUE, XactType.MAKEUNIQUE):
            self.cache.update(item.addr, RespState.UC, ns=item.ns)
        elif x in (XactType.CLEANINVALID, XactType.MAKEINVALID):
            self.cache.invalidate(item.addr, ns=item.ns)
        # CLEANSHARED: 状态保留

    # ------------------------------------------------------------------
    def _maybe_complete(self, txn_id):
        ctx = self.contexts.get(txn_id)
        if ctx is None or ctx.item.is_done():
            return
        if not ctx.complete():
            return
        item = ctx.item
        if item.is_read() and not item.data:
            item.data = ctx.rx_data
        if item.is_read():
            self._cache_fill_on_read(item)
        self._cache_update_on_complete(item)
        if getattr(item, "implicit_data_pull", False):
            self.data_pull_completed.append(item)
        self.contexts.pop(txn_id, None)
        self._free_txn_id(txn_id)
        item._fire("done")
        self.logger.info("DONE %s", item.response_summary())
