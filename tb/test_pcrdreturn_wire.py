"""Real-pin PCrdReturn acceptance, coexistence, negatives and reset."""
import cocotb
from cocotb.triggers import ClockCycles, with_timeout
import pyuvm

from pyvip_chi import ChiRnItem, ChiRnXactSequence, XactType
from pyvip_chi.flit import ReqFlit, RspFlit, DatFlit
from pyvip_chi.types import RespErr
from pyvip_chi.config import DelayConfig
from test_wire_protocol import WireTest


class PCrdWireBase(WireTest):
    async def grant(self, issuer, ptype, count=1):
        for _ in range(count):
            self.env.peer.send('txrsp', RspFlit(self.env.rn.cfg.widths,
                src_id=issuer, tgt_id=4, opcode=7, pcrd_type=ptype).pack())
        await ClockCycles(cocotb.top.aclk, 8)

    async def credit_return(self, issuer, ptype, qos=9, trace_tag=1):
        seq = ChiRnXactSequence(xact_type=XactType.PCRDRETURN,
                               pcrd_issuer=issuer, pcrd_type=ptype, qos=qos, trace_tag=trace_tag)
        task = cocotb.start_soon(seq.start(self.env.rn.sequencer))
        req = await self.receive('rxreq', ReqFlit)
        expected_issuer = self.env.rn.cfg.peer_node_id if issuer is None else issuer
        assert (req.opcode,req.src_id,req.tgt_id,req.txn_id,req.pcrd_type,
                req.allow_retry,req.qos,req.trace_tag) == (5,4,expected_issuer,0,ptype,0,qos,trace_tag)
        for name in ('addr','size','ns','mem_attr','snp_attr','order','excl','exp_comp_ack',
                     'return_nid','return_txn_id','stash_nid_valid','mpam','tag_op','lpid'):
            assert getattr(req,name)==0,(name,getattr(req,name))
        await with_timeout(task, 10, 'us')  # Peer never supplies a Comp/DBID/DAT.
        assert seq.item.is_done() and seq.item.resp_err==RespErr.OK
        assert not seq.item.comp_seen and not seq.item.dbid_seen
        return req

    def ledgers(self):
        rn=self.env.rn
        return (dict(rn.driver._pcredits),dict(rn.monitor._pcredits),dict(rn.checker.engine._credits))

    def check_credit_drained(self):
        self.check_drained()
        assert all(all(v==0 for v in ledger.values()) for ledger in self.ledgers())
        assert not self.env.rn.driver._credit_returns
        assert not self.env.rn.monitor._retry_requests


@pyuvm.test(timeout_time=100,timeout_unit='us')
class ChiPCrdReturnWireTest(PCrdWireBase):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        rn=self.env.rn;w=rn.cfg.widths
        empty=ChiRnItem(cfg=rn.cfg);empty.xact_type=XactType.PCRDRETURN
        try:
            await rn.driver._process_item(empty)
        except RuntimeError:pass
        else:raise AssertionError('PCrdReturn sent before any grant')
        assert not empty.is_done() and all(not ledger for ledger in self.ledgers())
        rn.cfg.rn_allow_retry=True  # Must not turn the control REQ into dynamic traffic.
        seq=ChiRnXactSequence(xact_type=XactType.READNOSNP,txn_id=0,addr=0x8000,
                             qos=9,trace_tag=1,return_nid=0)
        read_task=cocotb.start_soon(seq.start(rn.sequencer))
        first=await self.receive('rxreq',ReqFlit)
        assert first.txn_id==0 and first.allow_retry==1
        await self.grant(6,3,2)
        await self.grant(2,7)
        await self.grant(0,0)
        # Invalid API calls must not enqueue, reserve, or mutate the live read.
        for fields in ({'pcrd_issuer':8,'pcrd_type':3}, {'pcrd_issuer':6,'pcrd_type':4},
                       {'pcrd_type':16}, {'pcrd_issuer':2048}, {'txn_id':1}, {'exp_comp_ack':True}):
            before=self.ledgers()
            item=ChiRnItem(cfg=rn.cfg);item.xact_type=XactType.PCRDRETURN
            for name,value in fields.items():setattr(item,name,value)
            try:
                await rn.driver._process_item(item)
            except (RuntimeError,ValueError):pass
            else:raise AssertionError('Invalid PCrdReturn accepted by driver')
            assert self.ledgers()==before and not item.is_done()
            assert self.env.peer.recv('rxreq').empty()
        live=rn.driver.contexts[0];observed=rn.monitor._xacts[(4,0)]
        for _ in range(2):
            await self.credit_return(6,3)
            assert rn.driver.contexts[0] is live and rn.monitor._xacts[(4,0)] is observed
            assert rn.driver._txn_used=={0} and not seq.item.is_done()
        # The remaining returns also must not overwrite a waiting Retry at ID0.
        self.env.peer.send('txrsp',RspFlit(w,opcode=3,src_id=2,tgt_id=4,txn_id=0,pcrd_type=5).pack())
        await ClockCycles(cocotb.top.aclk,8)
        await self.credit_return(None,7)
        await self.credit_return(0,0,qos=0,trace_tag=0)
        assert live.retry_key==(2,5) and rn.checker.engine._tracks[(4,0)].retry_key==(2,5)
        await self.grant(2,5)
        retried=await self.receive('rxreq',ReqFlit)
        assert (retried.opcode,retried.txn_id,retried.allow_retry,retried.pcrd_type)==(4,0,0,5)
        assert (retried.qos,retried.trace_tag,retried.return_nid)==(9,1,0)
        for offset in (0,32):
            self.env.peer.send('txdat',DatFlit(w,src_id=2,tgt_id=4,txn_id=0,
                opcode=4,home_nid=2,dbid=7,data_id=offset//16,be=0xffffffff,
                data=int.from_bytes(bytes(range(offset,offset+32)),'little')).apply_integrity().pack())
        await with_timeout(read_task,10,'us')
        assert bytes(seq.item.data)==bytes(range(64)) and seq.item.retry_count==1
        assert rn.monitor.pcrd_return_count==4
        await ClockCycles(cocotb.top.aclk,16)
        self.check_credit_drained()
        self.drop_objection()


@pyuvm.test(timeout_time=100,timeout_unit='us')
class ChiPCrdReturnNegativeWireTest(PCrdWireBase):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        rn=self.env.rn;w=rn.cfg.widths
        await self.grant(2,3)
        mutations=({'tgt_id':6},{'pcrd_type':4},{'src_id':8},{'allow_retry':1},
                   {'txn_id':1},{'exp_comp_ack':1},{'addr':0x1000},{'size':6})
        errors=0
        for fields in mutations:
            values=dict(src_id=4,tgt_id=2,opcode=5,pcrd_type=3);values.update(fields)
            before=self.ledgers()
            rn.driver.link.send('txreq',ReqFlit(w,**values).pack())
            await self.receive('rxreq',ReqFlit)
            await ClockCycles(cocotb.top.aclk,4)
            errors+=1
            assert rn.checker.error_count==rn.monitor.error_count==errors
            assert rn.checker.violations[-1]['rule']==rn.monitor.violations[-1]['rule']=='R7'
            assert self.ledgers()==before
            assert not rn.checker.active_records() and not rn.monitor.active_records()
        await self.credit_return(2,3)
        # Duplicate: no credit remains; neither checker may create an active REQ.
        rn.driver.link.send('txreq',ReqFlit(w,src_id=4,tgt_id=2,opcode=5,pcrd_type=3).pack())
        await self.receive('rxreq',ReqFlit);await ClockCycles(cocotb.top.aclk,8)
        assert rn.checker.error_count==rn.monitor.error_count==errors+1
        assert all(v['rule']=='R7' for v in rn.checker.violations+rn.monitor.violations)
        assert not rn.monitor.active_records() and not rn.checker.active_records()
        assert rn.monitor.force_closed_count==0
        assert all(all(v==0 for v in ledger.values()) for ledger in self.ledgers())
        self.drop_objection()


@pyuvm.test(timeout_time=100,timeout_unit='us')
class ChiPCrdReturnResetWireTest(PCrdWireBase):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        rn=self.env.rn
        await self.grant(2,3)
        # Put a real long inter-flit gap before the control, keeping it queued.
        rn.driver.link.tx['txreq'].gap=DelayConfig(min_delay=1024,no_delay_weight=0,min_delay_weight=1)
        hint=ChiRnXactSequence(xact_type=XactType.PREFETCHTGT,addr=0x9000)
        await hint.start(rn.sequencer)
        assert (await self.receive('rxreq',ReqFlit)).opcode==0x3a
        ret=ChiRnXactSequence(xact_type=XactType.PCRDRETURN,pcrd_type=3)
        task=cocotb.start_soon(ret.start(rn.sequencer))
        await ClockCycles(cocotb.top.aclk,8)
        assert ret.item is not None and not ret.item.is_done()
        assert rn.driver._credit_returns and not self.env.peer.recv('rxreq').qsize()
        duplicate=ChiRnItem(cfg=rn.cfg);duplicate.xact_type=XactType.PCRDRETURN;duplicate.pcrd_type=3
        try:
            await rn.driver._process_item(duplicate)
        except RuntimeError:pass
        else:raise AssertionError('Two returns reserved the same credit')
        assert len(rn.driver._credit_returns)==1 and not duplicate.is_done()
        cocotb.top.areset_n.value=0
        await ClockCycles(cocotb.top.aclk,8)
        await with_timeout(task,1,'us')
        assert ret.item.resp_err==RespErr.NDERR
        assert all(not ledger for ledger in self.ledgers())
        cocotb.top.areset_n.value=1
        await ClockCycles(cocotb.top.aclk,40)
        assert self.env.peer.recv('rxreq').empty(),'Pre-reset PCrdReturn leaked into new epoch'
        self.check_credit_drained()
        await self.grant(2,3)
        await self.credit_return(2,3)
        await ClockCycles(cocotb.top.aclk,8)
        self.check_credit_drained()
        self.drop_objection()
