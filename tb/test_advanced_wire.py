"""Independent raw-peer tests for Retry ordering, atomics, and implicit reads."""
import cocotb
from cocotb.triggers import ClockCycles, with_timeout
import pyuvm
from test_wire_protocol import WireTest
from pyvip_chi import ChiRnItem, ChiRnItemSequence, XactType
from pyvip_chi.flit import ReqFlit, RspFlit, DatFlit, SnpFlit


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiRetryWireTest(WireTest):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        w=self.env.rn.cfg.widths
        for tid, grant_first in ((3,False),(4,True)):
            item=ChiRnItem('retry',self.env.rn.cfg)
            item.xact_type=XactType.READNOSNP
            item.txn_id, item.addr, item.allow_retry = tid,0x9000,True
            item.qos, item.trace_tag, item.return_nid = 11, 1, 0
            task=cocotb.start_soon(ChiRnItemSequence(item=item).start(self.env.rn.sequencer))
            original=await self.receive('rxreq',ReqFlit)
            assert (original.qos,original.trace_tag,original.return_nid)==(11,1,0)
            retry=RspFlit(w,src_id=2,tgt_id=4,txn_id=tid,opcode=3,pcrd_type=5)
            grant=RspFlit(w,src_id=2,tgt_id=4,txn_id=0,opcode=7,pcrd_type=5)
            self.env.peer.send('txrsp',(grant if grant_first else retry).pack())
            await ClockCycles(cocotb.top.aclk,16)
            assert self.env.peer.recv('rxreq').empty(), 'Reissued before both retry and credit'
            # Credit from a different Home must not release this request.
            wrong=RspFlit(w,src_id=6,tgt_id=4,opcode=7,pcrd_type=5)
            self.env.peer.send('txrsp',wrong.pack())
            await ClockCycles(cocotb.top.aclk,8)
            assert self.env.peer.recv('rxreq').empty()
            self.env.peer.send('txrsp',(retry if grant_first else grant).pack())
            req=await self.receive('rxreq',ReqFlit)
            assert (req.addr,req.txn_id,req.allow_retry,req.pcrd_type)==(original.addr,tid,0,5)
            assert (req.qos,req.trace_tag,req.return_nid)==(11,1,0)
            for offset in (0,32):
                self.env.peer.send('txdat',DatFlit(w,src_id=2,tgt_id=4,txn_id=tid,home_nid=2,
                    dbid=17,opcode=4,resp=0,data_id=offset//16,be=(1<<32)-1,
                    data=int.from_bytes(bytes(range(offset,offset+32)),'little')).apply_integrity().pack())
            await with_timeout(task,10,'us')
            assert bytes(item.data)==bytes(range(64)) and item.retry_count==1
        await ClockCycles(cocotb.top.aclk,16)
        self.check_drained()
        self.drop_objection()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiAtomicWireTest(WireTest):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        w=self.env.rn.cfg.widths
        item=ChiRnItem('compare',self.env.rn.cfg)
        item.xact_type=XactType.ATOMICCOMPARE
        item.txn_id,item.addr,item.data_size=9,0x8028,16
        compare=bytes(range(8)); swap=bytes(range(16,24))
        item.data=bytearray(compare+swap)
        task=cocotb.start_soon(ChiRnItemSequence(item=item).start(self.env.rn.sequencer))
        req=await self.receive('rxreq',ReqFlit)
        assert req.opcode==0x39 and req.size==4 and not req.exp_comp_ack
        self.env.peer.send('txrsp',RspFlit(w,src_id=2,tgt_id=4,txn_id=9,opcode=6,dbid=23).pack())
        dat=await self.receive('rxdat',DatFlit)
        assert (dat.opcode,dat.txn_id,dat.tgt_id,dat.be,dat.data_id)==(3,23,2,0xffff,2)
        assert dat.ccid == 2
        assert dat.data.to_bytes(32,'little')[:16]==swap+compare
        payload=bytearray(32);payload[8:16]=compare
        self.env.peer.send('txdat',DatFlit(w,src_id=2,tgt_id=4,txn_id=9,opcode=4,home_nid=2,
            resp=0,data_id=2,ccid=2,be=0xff00,data=int.from_bytes(payload,'little')).apply_integrity().pack())
        await with_timeout(task,10,'us')
        assert bytes(item.data)==compare
        assert self.env.rn.cache.lookup(item.addr) is None
        await ClockCycles(cocotb.top.aclk,16)
        self.check_drained()
        self.drop_objection()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiDataPullWireTest(WireTest):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        w=self.env.rn.cfg.widths
        self.env.rn.cfg.rn_data_pull=True
        self.env.peer.send('txsnp',SnpFlit(w,src_id=2,txn_id=19,opcode=12,addr=0xa000>>3).pack())
        rsp=await self.receive('rxrsp',RspFlit)
        assert (rsp.opcode,rsp.txn_id,rsp.fwd_state,rsp.resp)==(1,19,1,0)
        implicit=rsp.dbid
        for offset in (0,32):
            self.env.peer.send('txdat',DatFlit(w,src_id=2,tgt_id=4,txn_id=implicit,home_nid=2,
                dbid=27,opcode=4,resp=1,data_id=offset//16,be=(1<<32)-1,
                data=int.from_bytes(bytes(range(offset,offset+32)),'little')).apply_integrity().pack())
        ack=await self.receive('rxrsp',RspFlit)
        assert (ack.opcode,ack.tgt_id,ack.txn_id)==(2,2,27)
        await ClockCycles(cocotb.top.aclk,16)
        assert bytes(self.env.rn.cache.lookup(0xa000).data)==bytes(range(64))
        assert len(self.env.rn.driver.data_pull_completed)==1
        self.check_drained()
        self.drop_objection()

from test_wire_protocol import SnWireEnv

@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiAtomicSnWireTest(WireTest):
    def build_phase(self):
        self.env=SnWireEnv('env',self)
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        w=self.env.sn.cfg.widths
        for tid, opcode in enumerate((0x28,0x32,0x38,0x39)):
            initial=bytes(range(64))
            self.env.sn.memory.write_line(0x8000,initial)
            size=16 if opcode==0x39 else 8
            old=initial[40:48]
            operand=bytes([0x11])*8
            self.env.peer.send('txreq',ReqFlit(w,src_id=2,tgt_id=0,txn_id=tid,
                qos=tid*5,trace_tag=tid&1,
                opcode=opcode,addr=0x8028,size=4 if opcode==0x39 else 3).pack())
            rsp=await self.receive('rxrsp',RspFlit)
            assert (rsp.opcode,rsp.txn_id,rsp.tgt_id)==(6,tid,2)
            payload=bytearray(32)
            payload[8:16]=old if opcode==0x39 else operand
            if opcode==0x39: payload[:8]=operand
            self.env.peer.send('txdat',DatFlit(w,src_id=2,tgt_id=0,txn_id=rsp.dbid,
                opcode=3,data_id=2,ccid=2,be=0xffff if opcode==0x39 else 0xff00,
                data=int.from_bytes(payload,'little')).apply_integrity().pack())
            if opcode==0x28:
                rsp=await self.receive('rxrsp',RspFlit)
                assert rsp.opcode==4
                new=((int.from_bytes(old,'little')+int.from_bytes(operand,'little'))&((1<<64)-1)).to_bytes(8,'little')
            else:
                dat=await self.receive('rxdat',DatFlit)
                assert (dat.opcode,dat.txn_id,dat.tgt_id)==(4,tid,2)
                assert (dat.data_id,dat.ccid)==(2,2)
                assert (dat.qos,dat.trace_tag)==(tid*5,tid&1)
                assert dat.data.to_bytes(32,'little')[8:16]==old
                new=bytes(a^b for a,b in zip(old,operand)) if opcode==0x32 else operand
            expected=bytearray(initial);expected[40:48]=new
            assert self.env.sn.memory.read_line(0x8000)==expected
        await ClockCycles(cocotb.top.aclk,16)
        self.check_drained()
        self.drop_objection()

@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiDataPullStashFormsWireTest(WireTest):
    async def run_phase(self):
        from pyvip_chi.types import RespState
        self.raise_objection()
        await self.activate()
        agent=self.env.rn; w=agent.cfg.widths
        agent.cfg.rn_data_pull=True
        for snp_op, has_data in ((5,True),(6,False),(11,False)):
            addr=0xb000+snp_op*64
            original=bytes(range(64))
            if snp_op in (5,6): agent.cache.update(addr,RespState.UD,original)
            self.env.peer.send('txsnp',SnpFlit(w,src_id=2,txn_id=23,opcode=snp_op,addr=addr>>3,qos=9,trace_tag=1).pack())
            if has_data:
                first=await self.receive('rxdat',DatFlit)
                second=await self.receive('rxdat',DatFlit)
                assert (second.qos,second.trace_tag)==(9,1)
                assert first.opcode==second.opcode==1
                assert first.fwd_state==second.fwd_state==1
                assert first.dbid==second.dbid
                assert first.resp==second.resp==4
                assert first.data.to_bytes(32,'little')+second.data.to_bytes(32,'little')==original
            else:
                first=await self.receive('rxrsp',RspFlit)
                assert (first.opcode,first.resp,first.fwd_state)==(1,0,1)
            assert (first.qos,first.trace_tag)==(9,1)
            implicit=first.dbid
            updated=bytes(x^0x91 for x in original)
            for offset in (0,32):
                self.env.peer.send('txdat',DatFlit(w,src_id=2,tgt_id=4,txn_id=implicit,home_nid=2,
                    dbid=31,opcode=4,resp=2,data_id=offset//16,be=(1<<32)-1,
                    data=int.from_bytes(updated[offset:offset+32],'little')).apply_integrity().pack())
            ack=await self.receive('rxrsp',RspFlit)
            assert (ack.opcode,ack.tgt_id,ack.txn_id)==(2,2,31)
            await ClockCycles(cocotb.top.aclk,16)
            assert agent.cache.lookup(addr).state==RespState.UC
            assert bytes(agent.cache.lookup(addr).data)==updated
        # A real incoming hint on a valid line preserves state without DataPull.
        self.env.peer.send('txsnp',SnpFlit(w,src_id=2,txn_id=29,opcode=12,addr=addr>>3).pack())
        hit=await self.receive('rxrsp',RspFlit)
        assert (hit.opcode,hit.resp,hit.fwd_state)==(1,2,0)
        await ClockCycles(cocotb.top.aclk,16)
        assert bytes(agent.cache.lookup(addr).data)==updated
        assert len(agent.driver.data_pull_completed)==3
        self.check_drained()
        self.drop_objection()
