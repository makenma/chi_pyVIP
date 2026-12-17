"""
CHI monitor（对应审核意见 #7 的重写）.

被动监听全部通道 flit（不驱动任何信号）。修复项：

* **TxnID 复用代次**：REQ 到达时若同 (SrcID, TxnID) 记录已完成则新建
  下一代；写请求收到完整响应后可复用 TxnID，旧代仍按 DBID 等待数据/ACK；非法提前复用计错
* **按事务类型的完成条件**：读 = Comp/CompData + 按 Size/DataID 收齐
  数据半区（重复 DataID 报错）；写 = CompDBIDResp/DBIDResp + 写数据
  flit 数（TxnID 携带 DBID）；维护 = Comp。不完整不报完成
* **方向无关**：rn 侧看 txreq + rxrsp/rxdat；hn/sn 侧看 rxreq +
  txrsp/txdat（HN 视角也能出完成记录）
* **FLITPEND 前置检查**：每个 FLITV 拍检查上一拍 PEND=1
  （对应 hnf chi_switch 的 CHECK_FLITPEND）
* credit 超发检查（累计 flit 数不得大于累计 LCRDV 脉冲数）
"""

from cocotb.triggers import Event, FallingEdge, ReadOnly, RisingEdge
from pyuvm import uvm_analysis_port, uvm_component

import cocotb

from .bus import ChiBus, read_bool, read_int_checked
from .link_checks import LinkRuleEngine
from .config import ChiConfig
from .flit import DatFlit, ReqFlit, RspFlit, SnpFlit
from .types import (
    ATOMIC_REQ_OPS, ATOMIC_RETURN_OPS, SnpOpcode, ChiChannel,
    DatOpcode,
    ReqOpcode,
    RspOpcode,
    size_to_bytes,
    transfer_window,
    READ_REQ_OPS, WRITE_REQ_OPS, WRITE_DATA_REQ_OPS, WRITE_TXN_REUSE_OPS, STASH_SEP_REQ_OPS,
)

# 通道 -> flit 类（RN/HN/SN 三种视角的通道名都支持）
_CHANNEL_FLIT = {
    "txreq": (ReqFlit, ChiChannel.REQ),
    "txrsp": (RspFlit, ChiChannel.RSP),
    "txdat": (DatFlit, ChiChannel.DAT),
    "rxreq": (ReqFlit, ChiChannel.REQ),
    "rxrsp": (RspFlit, ChiChannel.RSP),
    "rxdat": (DatFlit, ChiChannel.DAT),
    "rxsnp": (SnpFlit, ChiChannel.SNP),
    "txsnp": (SnpFlit, ChiChannel.SNP),
}

_READ_OPS = READ_REQ_OPS
_WRITE_OPS = WRITE_REQ_OPS


class XactRecord:
    """monitor 重组的事务记录（带代次）."""

    _next_uid = [0]

    def __init__(self, req: ReqFlit, generation: int,
                 bytes_per_flit: int = 32):
        XactRecord._next_uid[0] += 1
        self.uid = XactRecord._next_uid[0]
        self.req = req
        self.generation = generation
        self.bytes_per_flit = bytes_per_flit
        self.opcode = ReqOpcode(req.opcode)
        self.size = size_to_bytes(req.size)
        self.window_lo = transfer_window(req.addr, self.size, 64)
        self.rsp_events = []       # [(RspOpcode, resp)]
        self.data_halves = {}      # half -> bytes
        self.dbid = None
        self.dbid_source = None
        self.write_data_flits = 0
        self.comp_ack_seen = False
        self.done = Event()
        self.error = None
        self.retried = False

    # ------------------------------------------------------------------
    @property
    def need_data_halves(self):
        """读需要的数据半区（以 32B/flit 计）."""
        if self.opcode in _READ_OPS | ATOMIC_RETURN_OPS:
            # 按 Size 对齐窗口计算需要的 32B 半区（上半行读只需 half=1）
            size = self.size // (2 if self.opcode == ReqOpcode.ATOMIC_COMPARE else 1)
            lo = (self.req.addr % 64) // size * size
            first = lo // self.bytes_per_flit
            last = (lo + size - 1) // self.bytes_per_flit
            return set(range(first, last + 1))
        return set()

    @property
    def expected_write_flits(self):
        if self.opcode not in WRITE_DATA_REQ_OPS | ATOMIC_REQ_OPS:
            return 0
        return (self.size + self.bytes_per_flit - 1) // self.bytes_per_flit

    def request_id_reusable(self):
        ops = {op for op, _ in self.rsp_events}
        return self.opcode in WRITE_TXN_REUSE_OPS and (
            RspOpcode.COMPDBID_RESP in ops or
            (RspOpcode.COMP in ops and (self.opcode == ReqOpcode.WRITE_EVICT_OR_EVICT or
             bool(ops & {RspOpcode.DBID_RESP, RspOpcode.DBID_RESP_ORD}))))

    def check_complete(self) -> bool:
        if self.opcode == ReqOpcode.PCRD_RETURN:
            return True  # Completion is acceptance of the control REQ itself.
        if self.error:
            return True
        if self.retried:
            return True
        if self.opcode == ReqOpcode.WRITE_EVICT_OR_EVICT:
            ops = {event[0] for event in self.rsp_events}
            if RspOpcode.COMPDBID_RESP in ops:
                return self.write_data_flits == self.expected_write_flits and not self.comp_ack_seen
            return RspOpcode.COMP in ops and self.comp_ack_seen and not self.write_data_flits
        if self.req.exp_comp_ack and not self.comp_ack_seen:
            return False
        if self.opcode in ATOMIC_REQ_OPS:
            ops = {e[0] for e in self.rsp_events}
            return (bool(ops & {RspOpcode.COMP, RspOpcode.COMPDBID_RESP}) and
                    bool(ops & {RspOpcode.DBID_RESP, RspOpcode.DBID_RESP_ORD, RspOpcode.COMPDBID_RESP}) and
                    self.write_data_flits >= self.expected_write_flits and
                    self.data_halves.keys() >= self.need_data_halves)
        if self.opcode in _READ_OPS:
            ops = [e[0] for e in self.rsp_events]
            return (RspOpcode.COMP in ops) and \
                self.data_halves.keys() >= self.need_data_halves
        if self.opcode in _WRITE_OPS:
            ops = [e[0] for e in self.rsp_events]
            resp_ok = (RspOpcode.COMPDBID_RESP in ops or
                       (RspOpcode.COMP in ops and any(op in ops for op in (
                           RspOpcode.DBID_RESP, RspOpcode.DBID_RESP_ORD))))
            return resp_ok and self.write_data_flits >= self.expected_write_flits
        # 维护类
        ops = {event[0] for event in self.rsp_events}
        if self.opcode in STASH_SEP_REQ_OPS and not ops & {
                RspOpcode.STASH_DONE, RspOpcode.COMP_STASH_DONE}:
            return False
        if self.opcode == ReqOpcode.CLEAN_SHARED_PERSIST_SEP and not ops & {
                RspOpcode.PERSIST, RspOpcode.COMP_PERSIST}:
            return False
        return bool(ops & {RspOpcode.COMP, RspOpcode.COMP_STASH_DONE,
                           RspOpcode.COMP_PERSIST})

    def summary(self) -> str:
        return (f"{self.opcode.name} addr={self.req.addr:#x} "
                f"src={self.req.src_id} txn={self.req.txn_id} "
                f"gen={self.generation} "
                f"rsp={[e[0].name for e in self.rsp_events]} "
                f"halves={sorted(self.data_halves)} "
                f"wr_flits={self.write_data_flits}/{self.expected_write_flits}")

    def __repr__(self):
        return f"ChiXactRecord({self.summary()})"


class ChiMonitor(uvm_component):
    """被动 monitor（挂在任一侧总线信号上）."""

    def __init__(self, name, parent, cfg: ChiConfig = None, bus: ChiBus = None):
        super().__init__(name, parent)
        self.cfg = cfg
        self.bus = bus
        self.flit_port = uvm_analysis_port("flit_port", self)
        self.req_port = uvm_analysis_port("req_port", self)
        self.snp_port = uvm_analysis_port("snp_port", self)
        self.xact_port = uvm_analysis_port("xact_port", self)
        self._xacts = {}          # (src_id, txn_id) -> latest XactRecord
        self._retired_writes = {}  # uid -> old generation with live DBID obligation
        self._snoops = {}
        self._generations = {}    # (src_id, txn_id) -> last generation
        self._pcredits = {}       # (recipient, issuer, PCrdType) -> unused grants
        self._retry_requests = {} # (requester, TxnID) -> (issuer, PCrdType)
        self.pcrd_return_count = 0
        self.check_credits = True
        self.check_flitpend = True
        self.error_count = 0
        self.completed_count = 0
        self.force_closed_count = 0
        self.violations = []

    # ------------------------------------------------------------------
    def connect_phase(self):
        super().connect_phase()
        if self.bus is None or self.cfg is None:
            raise RuntimeError(f"{self.get_full_name()} needs cfg and bus")

    async def run_phase(self):
        tasks = [cocotb.start_soon(self._channel_loop(ch))
                 for ch in self.bus.channels()]
        reset_task = cocotb.start_soon(self._reset_watch())
        for task in tasks:
            await task
        await reset_task

    async def _reset_watch(self):
        while True:
            await FallingEdge(self.bus.areset_n)
            self._xacts.clear()
            self._retired_writes.clear()
            self._snoops.clear()
            self._generations.clear()
            self._pcredits.clear()
            self._retry_requests.clear()
            await RisingEdge(self.bus.areset_n)

    # ------------------------------------------------------------------
    @property
    def _req_channels(self):
        return ("txreq",) if self.bus.side == "rn" else ("rxreq",)

    # RSP/DAT 需要观察**双向**：请求方向的本端出数据（rn 的写数据在
    # txdat）与响应方向的入数据（rn 的 CompData 在 rxdat），hn/sn 相反。
    # snoop 响应（SNP_RESP*）属于 HN 的 snoop 命名空间，在 _record_rsp
    # 中显式忽略，不混入请求事务。
    @property
    def _rsp_channels(self):
        return ("rxrsp", "txrsp")

    @property
    def _dat_channels(self):
        return ("rxdat", "txdat")

    async def _channel_loop(self, channel: str):
        """单通道监听：flit 采样 + credit/PEND 检查."""
        flit_cls, _kind = _CHANNEL_FLIT[channel]
        is_tx = channel.startswith("tx")
        clk = self.bus.aclk
        link = LinkRuleEngine()
        direction = 'tx' if is_tx else 'rx'
        while True:
            await RisingEdge(clk)
            await ReadOnly()
            try:
                reset = not read_int_checked(self.bus.areset_n)
                req = read_int_checked(self.bus[direction+'linkactivereq'])
                ack = read_int_checked(self.bus[direction+'linkactiveack'])
                flitv = read_int_checked(self.bus[channel+'flitv'])
                lcrdv = read_int_checked(self.bus[channel+'lcrdv'])
                pending = read_int_checked(self.bus[channel+'flitpend'])
            except (ValueError, TypeError):
                self._link_error(channel, 'L5_UNKNOWN', 'Unknown CHI control signal')
                continue
            for rule, detail in link.sample(reset=reset, req=req, ack=ack,
                    valid=flitv, pending=pending, credit=lcrdv,
                    check_credits=self.check_credits, check_pending=self.check_flitpend):
                self._link_error(channel, rule, detail)
            if reset:
                continue
            if flitv:
                try:
                    raw = read_int_checked(self.bus[f"{channel}flit"])
                except (ValueError, TypeError):
                    self._link_error(channel, 'L5_UNKNOWN', 'Valid CHI payload contains X/Z')
                    continue
                flit = flit_cls.unpack(self.cfg.widths, raw)
                self._dispatch(channel, flit)

    def _link_error(self, channel, rule, detail):
        self.error_count += 1
        self.violations.append(dict(rule=rule, channel=channel, detail=detail))
        self.logger.error('LINK %s %s: %s', rule, channel, detail)

    # ------------------------------------------------------------------
    def _dispatch(self, channel: str, flit):
        self.flit_port.write((channel, flit))
        if channel in self._req_channels:
            self._record_req(flit)
        elif channel in ("rxsnp", "txsnp"):
            self._snoops[(flit.src_id, flit.txn_id)] = flit
            self.snp_port.write(flit)
        elif channel in self._rsp_channels:
            self._record_rsp(flit)
        elif channel in self._dat_channels:
            self._record_dat(channel, flit)

    def _record_req(self, flit: ReqFlit):
        self.req_port.write(flit)
        if flit.opcode == ReqOpcode.PCRD_RETURN:
            credit = (flit.src_id, flit.tgt_id, flit.pcrd_type)
            reserved = ('txn_id', 'allow_retry', 'exp_comp_ack', 'addr', 'size',
                        'ns', 'mem_attr', 'snp_attr', 'order', 'excl',
                        'likely_shared', 'return_nid', 'return_txn_id',
                        'stash_nid_valid', 'lpid', 'tag_op', 'mpam')
            if any(getattr(flit, name, 0) for name in reserved) or self._pcredits.get(credit, 0) <= 0:
                self._credit_error(f'Invalid PCrdReturn or no matching credit {credit}')
                return
            self._pcredits[credit] -= 1
            self.pcrd_return_count += 1
            # Publish a completed control record without replacing _xacts[RN,0].
            record = XactRecord(flit, self.pcrd_return_count-1, self.cfg.bytes_per_dat_flit)
            record.done.set()
            self.completed_count += 1
            self.xact_port.write(record)
            return
        key = (flit.src_id, flit.txn_id)
        retry = self._retry_requests.pop(key, None)
        if retry is not None:
            credit = (flit.src_id, *retry)
            if flit.allow_retry or (flit.tgt_id, flit.pcrd_type) != retry or self._pcredits.get(credit, 0) <= 0:
                self._credit_error(f'Retry without matching credit {credit}')
            else:
                self._pcredits[credit] -= 1
        existing = self._xacts.get(key)
        if existing is not None and not existing.done.is_set() and existing.request_id_reusable():
            self._retired_writes[existing.uid] = existing
        elif existing is not None and not existing.done.is_set():
            # TxnID 复用：跨通道同拍事件存在固有观察竞争（写数据 flit 与
            # 下一笔 REQ 同拍），按 generation 语义强制收尾上一代并计数
            existing.error = "txn_id reused before completion (force closed)"
            existing.done.set()
            self.force_closed_count += 1
            self.xact_port.write(existing)
            self.logger.warning(
                "TXN REUSE: TxnID %d from rn%d reused; previous generation "
                "force closed", flit.txn_id, flit.src_id)
        gen = self._generations.get(key, -1) + 1
        self._generations[key] = gen
        record = XactRecord(flit, gen, self.cfg.bytes_per_dat_flit)
        self._xacts[key] = record
        if record.opcode == ReqOpcode.PREFETCH_TGT:
            record.done.set()
            self.completed_count += 1
            self.xact_port.write(record)
        self.logger.info("XACT begin %s", record.summary())

    def _credit_error(self, detail):
        self.error_count += 1
        self.violations.append(dict(rule='R7', detail=detail))
        self.logger.error('PCREDIT %s', detail)

    def _record_rsp(self, flit: RspFlit):
        op = RspOpcode(flit.opcode)
        if op == RspOpcode.PCRD_GRANT:
            credit = (flit.tgt_id, flit.src_id, flit.pcrd_type)
            self._pcredits[credit] = self._pcredits.get(credit, 0)+1
            return
        if op in (RspOpcode.SNP_RESP, RspOpcode.SNP_RESP_FWD):
            if op == RspOpcode.SNP_RESP:
                self._implicit_read(flit)
            return   # snoop 响应是独立命名空间，不属于请求事务
        if op == RspOpcode.COMP_ACK:
            record = next((r for r in self.active_records()
                           if r.req.src_id == flit.src_id and r.dbid == flit.txn_id
                           and r.dbid_source == flit.tgt_id), None)
        else:
            record = self._xacts.get((flit.tgt_id, flit.txn_id))
        if record is None:
            return
        record.rsp_events.append((op, flit.resp))
        if op == RspOpcode.RETRY_ACK:
            record.retried = True
            self._retry_requests[(flit.tgt_id, flit.txn_id)] = (flit.src_id, flit.pcrd_type)
        if op in (RspOpcode.COMPDBID_RESP, RspOpcode.DBID_RESP,
                  RspOpcode.DBID_RESP_ORD, RspOpcode.RESP_SEP_DATA, RspOpcode.COMP):
            record.dbid = flit.dbid
            record.dbid_source = flit.src_id
        if op == RspOpcode.COMP_ACK:
            record.comp_ack_seen = True
            self._maybe_finish(record)
            return
        if op == RspOpcode.RESP_SEP_DATA:
            # RespSepData 是 Comp 的分离形式（读完成条件之一）
            record.rsp_events.append((RspOpcode.COMP, flit.resp))
        self._maybe_finish(record)

    def _record_dat(self, channel: str, flit: DatFlit):
        op = DatOpcode(flit.opcode)
        if op == DatOpcode.SNP_RESP_DATA:
            self._implicit_read(flit)
            return
        if op == DatOpcode.SNP_RESP_DATA_FWD:
            return  # Snoop responses to Home belong to a separate namespace.
        if (op in (DatOpcode.COMP_DATA, DatOpcode.DATA_SEP_RESP) and self.bus.side == "sn" and
                channel == "txdat" and flit.home_nid != flit.tgt_id and
                ((flit.tgt_id, flit.txn_id) not in self._xacts or
                 self._xacts[(flit.tgt_id, flit.txn_id)].opcode not in ATOMIC_REQ_OPS)):
            # DMT goes to the RN's ReturnTxnID. HomeNID and DBID carry
            # the identity of the HN request observed at this SN.
            record = self._xacts.get((flit.home_nid, flit.dbid))
            if (record is None or record.done.is_set() or record.opcode not in _READ_OPS or
                    record.req.return_nid != flit.tgt_id or
                    record.req.return_txn_id != flit.txn_id):
                return
        elif op in (DatOpcode.COMP_DATA, DatOpcode.DATA_SEP_RESP):
            record = self._xacts.get((flit.tgt_id, flit.txn_id))
        elif op in (DatOpcode.NON_COPY_BACK_WR_DATA, DatOpcode.COPY_BACK_WR_DATA,
                    DatOpcode.NCB_WR_DATA_COMP_ACK):
            record = next((r for r in self.active_records()
                           if r.dbid == flit.txn_id and r.req.src_id == flit.src_id
                           and r.dbid_source == flit.tgt_id), None)
        else:
            return
        if record is None:
            return
        half = flit.data_id * 16 // self.cfg.bytes_per_dat_flit
        if op in (DatOpcode.COMP_DATA, DatOpcode.DATA_SEP_RESP):
            nbytes = self.cfg.bytes_per_dat_flit
            if half in record.data_halves:
                self.error_count += 1
                self.logger.error(
                    "DATA BEAT DUPLICATE: txn %d half %d repeated",
                    flit.txn_id, half)
                return
            record.data_halves[half] = flit.data.to_bytes(nbytes, "little")
            if record.opcode not in ATOMIC_REQ_OPS:
                record.dbid = flit.dbid
                record.dbid_source = flit.home_nid
            if op == DatOpcode.COMP_DATA:
                record.rsp_events.append((RspOpcode.COMP, flit.resp))
            elif self.bus.side == "sn" and record.opcode == ReqOpcode.READ_NOSNP_SEP:
                record.rsp_events.append((RspOpcode.COMP, flit.resp))
        elif op in (DatOpcode.NON_COPY_BACK_WR_DATA,
                    DatOpcode.COPY_BACK_WR_DATA,
                    DatOpcode.NCB_WR_DATA_COMP_ACK):
            record.write_data_flits += 1
        self._maybe_finish(record)

    def _implicit_read(self, flit):
        if not flit.fwd_state & 1:
            return
        snp = self._snoops.pop((flit.tgt_id, flit.txn_id), None)
        if snp is None:
            return  # Later beats of SnpRespData use the same implicit read.
        req = ReqFlit(self.cfg.widths, src_id=flit.src_id, tgt_id=flit.tgt_id,
                      txn_id=flit.dbid, addr=snp.addr << 3, ns=snp.ns, size=6, exp_comp_ack=1,
                      opcode=ReqOpcode.READ_NOT_SHARED_DIRTY if snp.opcode == SnpOpcode.SNP_STASH_SHARED else ReqOpcode.READ_UNIQUE)
        key = (req.src_id, req.txn_id)
        if key in self._xacts and not self._xacts[key].done.is_set():
            self.error_count += 1
            self.logger.error('DataPull identifier reused %s', key)
            return
        gen = self._generations.get(key, -1) + 1
        self._generations[key] = gen
        self._xacts[key] = XactRecord(req, gen, self.cfg.bytes_per_dat_flit)

    def _maybe_finish(self, record: XactRecord):
        if record.done.is_set() or not record.check_complete():
            return
        record.done.set()
        self._retired_writes.pop(record.uid, None)
        self.completed_count += 1
        self.xact_port.write(record)
        self.logger.info("XACT done  %s", record.summary())

    # ------------------------------------------------------------------
    def active_records(self):
        """仍在途（未完成）的记录（最终排空检查用）."""
        return [r for r in (*self._xacts.values(), *self._retired_writes.values()) if not r.done.is_set()]
