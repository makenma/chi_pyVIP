"""Wire tests with a manually controlled CHI peer for review regressions."""
import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ClockCycles, RisingEdge, with_timeout
import pyuvm
from pyuvm import uvm_env, uvm_test

from pyvip_chi import ChiBus, ChiConfig, ChiRnAgent, ChiSnAgent, ChiRnItem, ChiRnItemSequence, RespState, XactType
from pyvip_chi.flit import DatFlit, ReqFlit, RspFlit, SnpFlit
from pyvip_chi.link import NodeLink
from pyvip_chi.types import DatOpcode, ReqOpcode, RspOpcode, SnpOpcode


class WireEnv(uvm_env):
    def build_phase(self):
        top = cocotb.top
        cfg = ChiConfig.dsu_e_rn(node_id=4, peer_node_id=2)
        self.rn = ChiRnAgent('rn', self, cfg=cfg,
                             bus=ChiBus.from_entity(top, 'chi_rn_', side='rn'))
        self.peer = NodeLink(ChiBus.from_entity(top, 'chi_hn_', side='hn'),
                             ChiConfig.dsu_e_hn(node_id=2, peer_node_id=4), self.logger)

    async def run_phase(self):
        self.peer.start()


class WireTest(uvm_test):
    def build_phase(self):
        self.env = WireEnv('env', self)

    async def activate(self):
        top = cocotb.top
        cocotb.start_soon(Clock(top.aclk, 10, unit='ns').start())
        top.reg_slice_en.value = 0
        top.areset_n.value = 0
        await ClockCycles(top.aclk, 8)
        top.areset_n.value = 1
        for _ in range(100):
            await RisingEdge(top.aclk)
            if self.env.rn.driver.link.is_active() and self.env.peer.is_active():
                return
        raise TimeoutError('wire test link activation')

    async def receive(self, channel, cls):
        raw = await with_timeout(self.env.peer.recv(channel).get(), 10, 'us')
        return cls.unpack(self.env.rn.cfg.widths, raw)

    async def start_item(self, op, tid, addr):
        item = ChiRnItem('wire_item', self.env.rn.cfg)
        item.xact_type, item.txn_id, item.addr = op, tid, addr
        item.exp_comp_ack = item.is_read()
        seq = ChiRnItemSequence(item=item)
        task = cocotb.start_soon(seq.start(self.env.rn.sequencer))
        req = await self.receive('rxreq', ReqFlit)
        assert (req.txn_id, req.opcode, req.addr) == (tid, op.opcode, addr)
        return item, task

    def check_drained(self):
        agent = self.env.rn
        assert agent.monitor.error_count == 0
        assert agent.monitor.force_closed_count == 0
        assert not agent.monitor.active_records()
        assert agent.checker.error_count == 0, agent.checker.violations
        assert not agent.checker.active_records()


class SnWireEnv(uvm_env):
    def build_phase(self):
        top = cocotb.top
        self.sn = ChiSnAgent('sn', self, cfg=ChiConfig.dsu_e_sn(sn_dmt_enable=True),
                             bus=ChiBus.from_entity(top, 'chi_hn_', side='sn'))
        self.rn = self.sn  # The shared helpers operate on the active endpoint.
        self.peer = NodeLink(ChiBus.from_entity(top, 'chi_rn_', side='rn'),
                             ChiConfig.dsu_e_rn(node_id=2, peer_node_id=0), self.logger)

    async def run_phase(self):
        self.peer.start()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiSnSplitWireTest(WireTest):
    def build_phase(self):
        self.env = SnWireEnv('env', self)

    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        w = self.env.sn.cfg.widths
        payload = bytes(range(64))
        self.env.sn.memory.write_line(0x8000, payload)
        for tid, opcode, expected_data_opcode in (
                (17, ReqOpcode.READ_NOSNP, 4), (23, ReqOpcode.READ_NOSNP_SEP, 11)):
            req = ReqFlit(w, src_id=2, tgt_id=0, txn_id=tid, return_nid=4,
                           return_txn_id=0, opcode=opcode, addr=0x8000, size=6,
                           order=1)  # Request a ReadReceipt on this downstream read.
            self.env.peer.send('txreq', req.pack())
            for offset in (0, 32):
                data = await self.receive('rxdat', DatFlit)
                assert (data.opcode, data.tgt_id, data.txn_id, data.home_nid,
                        data.dbid, data.data_id) == (expected_data_opcode, 4, 0, 2, tid, offset // 16)
                assert data.data.to_bytes(32, 'little') == payload[offset:offset + 32]
            receipt = await self.receive('rxrsp', RspFlit)
            assert (receipt.opcode, receipt.tgt_id, receipt.txn_id) == (8, 2, tid)
        await ClockCycles(cocotb.top.aclk, 16)
        self.check_drained()
        self.drop_objection()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiSplitWireTest(WireTest):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        w = self.env.rn.cfg.widths
        payload = bytes(range(64))
        for tid, response_first in ((3, False), (4, True)):
            addr = 0x4000 + tid * 64
            item, task = await self.start_item(XactType.READSHARED, tid, addr)
            response = RspFlit(w, src_id=2, tgt_id=4, txn_id=tid,
                               opcode=RspOpcode.RESP_SEP_DATA, dbid=tid + 17, resp=0)
            if response_first:
                self.env.peer.send('txrsp', response.pack())
                ack = await self.receive('rxrsp', RspFlit)
                assert (ack.opcode, ack.txn_id, ack.tgt_id) == (2, tid + 17, 2)
                assert not item.is_done()
            for offset in (0, 32):
                data = DatFlit(w, src_id=2, tgt_id=4, txn_id=tid, home_nid=2,
                               opcode=DatOpcode.DATA_SEP_RESP, dbid=tid + 17,
                               resp=1, data_id=offset // 16, be=0xffffffff,
                               data=int.from_bytes(payload[offset:offset + 32], 'little')).apply_integrity()
                self.env.peer.send('txdat', data.pack())
            if not response_first:
                await ClockCycles(cocotb.top.aclk, 32)
                assert not item.is_done(), 'DataSepResp completed without RespSepData'
                assert self.env.peer.recv('rxrsp').empty(), 'CompAck before RespSepData'
                self.env.peer.send('txrsp', response.pack())
                ack = await self.receive('rxrsp', RspFlit)
                assert (ack.opcode, ack.txn_id, ack.tgt_id) == (2, tid + 17, 2)
            await with_timeout(task, 10, 'us')
            assert bytes(item.data) == payload
            assert self.env.rn.cache.lookup(addr).state == RespState.SC
        await ClockCycles(cocotb.top.aclk, 16)
        self.check_drained()
        self.drop_objection()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiDctWireTest(WireTest):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        w = self.env.rn.cfg.widths
        payload = bytes(range(64))
        for tid, opcode, state, ret_to_src, qos, trace_tag in (
                (17, SnpOpcode.SNP_UNIQUE_FWD, RespState.UC, 0, 15, 1),
                (23, SnpOpcode.SNP_NOT_SHARED_DIRTY_FWD, RespState.UD, 1, 7, 1),
                (29, SnpOpcode.SNP_UNIQUE_FWD, RespState.UC, 0, 0, 0)):
            addr = 0x6000 + tid * 64
            self.env.rn.cache.update(addr, state, payload)
            snoop = SnpFlit(w, src_id=2, txn_id=tid, tgt_id=4, opcode=opcode,
                             fwd_nid=8, fwd_txn_id=tid + 7, addr=addr >> 3,
                             ret_to_src=ret_to_src, qos=qos, trace_tag=trace_tag)
            self.env.peer.send('txsnp', snoop.pack())
            direct_ids, home_ids = set(), set()
            for _ in range(4 if ret_to_src else 2):
                data = await self.receive('rxdat', DatFlit)
                assert (data.qos, data.trace_tag) == (qos, trace_tag)
                offset = data.data_id * 16
                assert data.data.to_bytes(32, 'little') == payload[offset:offset + 32]
                if data.tgt_id == 8:
                    assert (data.opcode, data.txn_id, data.home_nid, data.dbid) == (4, tid + 7, 2, tid)
                    direct_ids.add(data.data_id)
                else:
                    assert (data.opcode, data.tgt_id, data.txn_id, data.resp, data.fwd_state) == (6, 2, tid, 5, 1)
                    home_ids.add(data.data_id)
            assert direct_ids == {0, 2}
            if ret_to_src:
                assert home_ids == {0, 2}
            else:
                response = await self.receive('rxrsp', RspFlit)
                assert (response.qos, response.trace_tag) == (qos, trace_tag)
                assert (response.opcode, response.tgt_id, response.txn_id,
                        response.resp, response.fwd_state) == (9, 2, tid, 0, 2)
        await ClockCycles(cocotb.top.aclk, 16)
        self.check_drained()
        self.drop_objection()
