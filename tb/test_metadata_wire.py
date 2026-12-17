"""Metadata and optional ReturnNID acceptance against a raw CHI peer."""
import cocotb
from cocotb.triggers import ClockCycles, with_timeout
import pyuvm

from pyvip_chi import ChiRnXactSequence, XactType
from pyvip_chi.flit import ReqFlit, RspFlit, DatFlit, SnpFlit
from pyvip_chi.types import ReqOpcode, DatOpcode, SnpOpcode, RespState
from test_wire_protocol import WireTest, SnWireEnv


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiRnRequestMetadataWireTest(WireTest):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        w = self.env.rn.cfg.widths
        payload = bytes(range(64))
        # Default -> explicit zero -> nonzero -> width maximum -> default.
        for tid, (return_nid, qos, trace_tag) in enumerate(
                ((None, 0, 0), (0, 15, 1), (7, 7, 0), (2047, 1, 1), (None, 0, 0))):
            seq = ChiRnXactSequence(xact_type=XactType.READNOSNP, txn_id=tid,
                                   addr=0x8000 + tid*64, qos=qos,
                                   trace_tag=trace_tag, return_nid=return_nid)
            task = cocotb.start_soon(seq.start(self.env.rn.sequencer))
            raw = await with_timeout(self.env.peer.recv('rxreq').get(), 10, 'us')
            req = ReqFlit.unpack(w, raw)
            expected_nid = 4 if return_nid is None else return_nid
            # Fixed DSU-E wire offsets, independent of the packer field table.
            assert (raw & 15, (raw >> 146) & 1, (raw >> 38) & 2047) == (qos, trace_tag, expected_nid)
            assert (req.src_id, req.tgt_id, req.return_txn_id, req.stash_nid_valid) == (4, 2, 0, 0)
            for offset in (0, 32):
                self.env.peer.send('txdat', DatFlit(w, src_id=2, tgt_id=4,
                    txn_id=tid, home_nid=2, dbid=tid, opcode=DatOpcode.COMP_DATA,
                    qos=qos, trace_tag=trace_tag, data_id=offset//16,
                    be=0xffffffff, data=int.from_bytes(payload[offset:offset+32], 'little')).apply_integrity().pack())
            await with_timeout(task, 10, 'us')
            assert bytes(seq.item.data) == payload
        await ClockCycles(cocotb.top.aclk, 16)
        self.check_drained()
        self.drop_objection()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiSnMetadataWireTest(WireTest):
    def build_phase(self):
        self.env = SnWireEnv('env', self)

    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        w = self.env.sn.cfg.widths
        payload = bytes(range(64))
        self.env.sn.memory.write_line(0x8000, payload)
        tid = 0
        for dmt in (False, True):
            for opcode in (ReqOpcode.READ_NOSNP, ReqOpcode.READ_NOSNP_SEP):
                for qos, trace_tag in ((15, 1), (0, 0), (7, 1)):
                    req = ReqFlit(w, src_id=2, tgt_id=0, txn_id=tid,
                        return_nid=4 if dmt else 2, return_txn_id=31,
                        opcode=opcode, addr=0x8000, size=6, qos=qos, trace_tag=trace_tag)
                    self.env.peer.send('txreq', req.pack())
                    expected_op = 11 if opcode == ReqOpcode.READ_NOSNP_SEP else 4
                    for offset in (0, 32):
                        raw = await with_timeout(self.env.peer.recv('rxdat').get(), 10, 'us')
                        dat = DatFlit.unpack(w, raw)
                        assert (raw & 15, (raw >> 93) & 1) == (qos, trace_tag)
                        assert (dat.opcode, dat.tgt_id, dat.txn_id, dat.home_nid,
                                dat.dbid, dat.data_id) == (expected_op, 4 if dmt else 2,
                                                         31 if dmt else tid, 2, tid, offset//16)
                        assert dat.data.to_bytes(32, 'little') == payload[offset:offset+32]
                    if dmt:
                        receipt = await self.receive('rxrsp', RspFlit)
                        assert (receipt.opcode, receipt.tgt_id, receipt.txn_id) == (8, 2, tid)
                    tid += 1
        await ClockCycles(cocotb.top.aclk, 16)
        self.check_drained()
        self.drop_objection()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiOrdinarySnoopMetadataWireTest(WireTest):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        rn = self.env.rn
        w = rn.cfg.widths
        payload = bytes(range(64))
        # Literal response expectations; do not call the driver's decision table.
        vectors = (
            (RespState.UD, SnpOpcode.SNP_ONCE, 0, 9, 1, True, 2, RespState.UD),
            (RespState.UD, SnpOpcode.SNP_CLEAN_SHARED, 0, 15, 0, True, 5, RespState.SC),
            (RespState.SC, SnpOpcode.SNP_SHARED, 1, 7, 1, True, 1, RespState.SC),
            (RespState.UD, SnpOpcode.SNP_UNIQUE, 0, 0, 0, True, 4, RespState.I),
            (RespState.UC, SnpOpcode.SNP_SHARED, 0, 9, 1, False, 1, RespState.SC),
            (RespState.I, SnpOpcode.SNP_ONCE, 0, 15, 1, False, 0, RespState.I),
            (RespState.SC, SnpOpcode.SNP_CLEAN, 0, 0, 0, False, 1, RespState.SC),
        )
        for tid, (state, opcode, rts, qos, trace_tag, has_data, resp, final) in enumerate(vectors):
            addr = 0xc000 + tid*64
            if state != RespState.I:
                rn.cache.update(addr, state, payload)
            self.env.peer.send('txsnp', SnpFlit(w, src_id=2, txn_id=tid, opcode=opcode,
                addr=addr>>3, ret_to_src=rts, qos=qos, trace_tag=trace_tag).pack())
            if has_data:
                for offset in (0, 32):
                    raw = await with_timeout(self.env.peer.recv('rxdat').get(), 10, 'us')
                    dat = DatFlit.unpack(w, raw)
                    # DSU-E DAT QoS[3:0], TraceTag[93], read from physical flit.
                    assert (raw & 15, (raw >> 93) & 1) == (qos, trace_tag), (tid, offset, qos, trace_tag, dat.qos, dat.trace_tag)
                    assert (dat.opcode, dat.tgt_id, dat.src_id, dat.txn_id, dat.home_nid,
                            dat.resp, dat.dbid, dat.fwd_state, dat.data_id, dat.be,
                            dat.chunk_valid, dat.poison) == (1, 2, 4, tid, 2, resp, 0, 0, offset//16, 0xffffffff, 3, 0)
                    assert dat.data.to_bytes(32, 'little') == payload[offset:offset+32]
                    for lane, byte in enumerate(payload[offset:offset+32]):
                        assert (byte.bit_count() + ((dat.data_check >> lane) & 1)) % 2 == 1
            else:
                rsp = await self.receive('rxrsp', RspFlit)
                assert (rsp.qos, rsp.trace_tag) == (qos, trace_tag)
                assert (rsp.opcode, rsp.src_id, rsp.tgt_id, rsp.txn_id,
                        rsp.resp, rsp.dbid, rsp.fwd_state) == (1, 4, 2, tid, resp, 0, 0)
            await ClockCycles(cocotb.top.aclk, 8)
            line = rn.cache.lookup(addr)
            assert (line.state if line else RespState.I) == final
            assert self.env.peer.recv('rxdat').empty() and self.env.peer.recv('rxrsp').empty()
        self.check_drained()
        self.drop_objection()
