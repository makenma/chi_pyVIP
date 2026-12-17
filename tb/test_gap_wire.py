"""HNF migration gap acceptance: independent raw peer, actual flit handshakes.

No HNF model decides the expected values in these tests. These are VIP/link
tests, not evidence for HNF FIFO capacity, arbitration, or CMN conformance.
"""
import cocotb
from cocotb.triggers import ClockCycles, with_timeout
from cocotb.utils import get_sim_time
import pyuvm
from test_wire_protocol import WireTest, WireEnv, SnWireEnv
from pyvip_chi import ChiRnItem, ChiRnItemSequence, XactType, RespState
from pyvip_chi import ChiRnLoadSequence, ChiRnStoreSequence, ChiRnWriteBackSequence
from pyvip_chi.config import DelayConfig
from pyvip_chi.flit import ReqFlit, RspFlit, DatFlit, SnpFlit


class GapWireBase(WireTest):
    async def receive(self, channel, cls):
        raw=await with_timeout(self.env.peer.recv(channel).get(),30,'us')
        return cls.unpack(self.env.rn.cfg.widths,raw)

    def launch(self, op, tid, addr=0x8000, **fields):
        item = ChiRnItem('gap_item', self.env.rn.cfg)
        item.xact_type, item.txn_id, item.addr = op, tid, addr
        for name, value in fields.items():
            setattr(item, name, value)
        task = cocotb.start_soon(ChiRnItemSequence(item=item).start(self.env.rn.sequencer))
        return item, task

    def complete_read(self, tid, dbid=21, payload=bytes(range(64)), resp=0):
        for offset in (0, 32):
            self.env.peer.send('txdat', DatFlit(self.env.rn.cfg.widths,
                src_id=2, tgt_id=4, txn_id=tid, home_nid=2, dbid=dbid,
                opcode=4, resp=resp, data_id=offset//16, be=0xffffffff,
                data=int.from_bytes(payload[offset:offset+32], 'little')).apply_integrity().pack())

    async def finish(self):
        await ClockCycles(cocotb.top.aclk, 16)
        self.check_drained()
        self.drop_objection()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiGapMemAttrWeoeWireTest(GapWireBase):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        w = self.env.rn.cfg.widths
        self.env.rn.cfg.rn_src_type = 13
        for tid, attr in enumerate((0, 1, 2, 5, 13)):
            item, task = self.launch(XactType.READNOSNP, tid, mem_attr_override=attr,
                order=3 if attr==2 else 0, ldid=1)
            req = await self.receive('rxreq', ReqFlit)
            assert (req.mem_attr, req.order, req.src_type, req.ldid) == (attr, item.order, 13, 1)
            self.complete_read(tid)
            await with_timeout(task, 10, 'us')
            assert bytes(item.data) == bytes(range(64))
        for tid, response in ((8, 4), (9, 5)):
            self.env.rn.cache.update(0x9000, RespState.UC, bytes(range(64)))
            item, task = self.launch(XactType.WRITEEVICTOREVICT, tid, 0x9000, exp_comp_ack=True)
            req = await self.receive('rxreq', ReqFlit)
            assert (req.opcode, req.exp_comp_ack) == (0x42, 1)
            self.env.peer.send('txrsp', RspFlit(w, src_id=2, tgt_id=4, txn_id=tid,
                opcode=response, dbid=27).pack())
            if response==4:
                ack = await self.receive('rxrsp', RspFlit)
                assert (ack.opcode, ack.txn_id) == (2, 27)
                assert self.env.peer.recv('rxdat').empty()
            else:
                for offset in (0,32):
                    dat = await self.receive('rxdat', DatFlit)
                    assert (dat.opcode, dat.txn_id, dat.data_id) == (2,27,offset//16)
                    assert dat.data.to_bytes(32,'little') == bytes(range(offset,offset+32))
                assert self.env.peer.recv('rxrsp').empty()
            await with_timeout(task, 10, 'us')
            assert item.is_done() and self.env.rn.cache.lookup(0x9000) is None
        await self.finish()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiGapTransactionGatesWireTest(GapWireBase):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        w = self.env.rn.cfg.widths
        item, write_task = self.launch(XactType.WRITENOSNPPTL, 1, 0x8028,
            data_size=32, data=bytes(range(32)))
        item.write_data_gate.hold()
        await self.receive('rxreq', ReqFlit)
        self.env.peer.send('txrsp', RspFlit(w,src_id=2,tgt_id=4,txn_id=1,opcode=5,dbid=29).pack())
        read, read_task = self.launch(XactType.READNOSNP, 2, 0xa000)
        await self.receive('rxreq', ReqFlit)
        self.complete_read(2)
        await with_timeout(read_task, 10, 'us')
        assert read.is_done() and not item.is_done()
        assert self.env.peer.recv('rxdat').empty(), 'Held write sent DAT'
        item.write_data_gate.release()
        dat = await self.receive('rxdat', DatFlit)
        assert (dat.txn_id,dat.data_id,dat.ccid,dat.be)==(29,2,2,0xffffffff)
        await with_timeout(write_task, 10, 'us')

        ack_item, ack_task = self.launch(XactType.READUNIQUE, 3, 0xb000, exp_comp_ack=True)
        ack_item.comp_ack_gate.hold()
        await self.receive('rxreq', ReqFlit)
        self.complete_read(3,dbid=30,resp=2)
        other, other_task = self.launch(XactType.READNOSNP, 4, 0xc000)
        await self.receive('rxreq', ReqFlit)
        self.complete_read(4)
        await with_timeout(other_task, 10, 'us')
        assert not ack_item.is_done() and self.env.peer.recv('rxrsp').empty()
        # The RX worker also services a snoop while CompAck is held.
        self.env.peer.send('txsnp',SnpFlit(w,src_id=2,txn_id=17,opcode=4,addr=0xd000>>3).pack())
        rsp=await self.receive('rxrsp',RspFlit)
        assert (rsp.opcode,rsp.txn_id)==(1,17)
        ack_item.comp_ack_gate.release()
        ack=await self.receive('rxrsp',RspFlit)
        assert (ack.opcode,ack.txn_id)==(2,30)
        await with_timeout(ack_task,10,'us')
        pending=[]
        for tid in (5,6):
            item,task=self.launch(XactType.WRITENOSNPFULL,tid,0xf000+tid*64,data=bytes([tid])*64)
            item.write_data_gate.hold(); pending.append((item,task))
            await self.receive('rxreq',ReqFlit)
            self.env.peer.send('txrsp',RspFlit(w,src_id=2,tgt_id=4,txn_id=tid,opcode=5,dbid=tid+16).pack())
        await ClockCycles(cocotb.top.aclk,16)
        assert self.env.peer.recv('rxdat').empty()
        for item,task in pending[::-1]:
            item.write_data_gate.release()
            for _ in range(2):
                assert (await self.receive('rxdat',DatFlit)).txn_id==item.txn_id+16
            await with_timeout(task,10,'us')
        await self.finish()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiGapSnoopDelayNsWireTest(GapWireBase):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        rn=self.env.rn; w=rn.cfg.widths
        rn.cfg.rn_snoop_delay_policy=lambda snp: 1024 if snp.txn_id==7 else 0
        rn.cfg.rn_snoop_data_delay=DelayConfig(min_delay=16,no_delay_weight=0,min_delay_weight=1)
        addr=0x800000003000
        rn.cache.update(addr,RespState.UD,bytes([0x44])*64,ns=0)
        rn.cache.update(addr,RespState.SC,bytes([0x55])*64,ns=1)
        start=get_sim_time(unit='ns')
        self.env.peer.send('txsnp',SnpFlit(w,src_id=2,txn_id=7,opcode=3,addr=addr>>3,ns=0,qos=9,trace_tag=1).pack())
        self.env.peer.send('txsnp',SnpFlit(w,src_id=2,txn_id=8,opcode=7,addr=addr>>3,ns=1,mpam=1,qos=7,trace_tag=1).pack())
        rsp=await self.receive('rxrsp',RspFlit)
        assert (rsp.txn_id,rsp.resp)==(8,0)
        assert (rsp.qos,rsp.trace_tag)==(7,1)
        assert self.env.peer.recv('rxdat').empty()
        assert rn.cache.lookup(addr,ns=1) is None
        assert rn.cache.lookup(addr,ns=0).state==RespState.UD
        read,task=self.launch(XactType.READNOSNP,1,0xe000)
        await self.receive('rxreq',ReqFlit); self.complete_read(1)
        await with_timeout(task,10,'us')
        assert get_sim_time(unit='ns')-start < 10240, 'Snoop delay blocked unrelated read'
        times=[]
        for offset in (0,32):
            dat=await self.receive('rxdat',DatFlit); times.append(get_sim_time(unit='ns'))
            assert (dat.opcode,dat.txn_id,dat.resp,dat.data_id)==(1,7,2,offset//16)
            assert (dat.qos,dat.trace_tag)==(9,1)
            assert dat.data.to_bytes(32,'little')==bytes([0x44])*32
        assert times[0]-start>=10400 and times[1]-times[0]>=160
        delayed=rn.driver.delayed_snoops
        assert len(delayed)==1 and delayed[0]['txn_id']==7 and delayed[0]['queued']
        # SC RetToSrc=1 must actually return both data beats.
        rn.cache.update(addr,RespState.SC,bytes([0x55])*64,ns=1)
        self.env.peer.send('txsnp',SnpFlit(w,src_id=2,txn_id=9,opcode=4,addr=addr>>3,
            ns=1,mpam=1,ret_to_src=1).pack())
        for _ in range(2):
            dat=await self.receive('rxdat',DatFlit)
            assert dat.resp==1 and dat.data.to_bytes(32,'little')==bytes([0x55])*32
        rn.cfg.rn_snoop_delay_policy=lambda snp: 1024 if snp.txn_id==10 else 0
        start=get_sim_time(unit='ns')
        self.env.peer.send('txsnp',SnpFlit(w,src_id=2,txn_id=10,opcode=3,addr=addr>>3,ns=1,mpam=1).pack())
        self.env.peer.send('txsnp',SnpFlit(w,src_id=2,txn_id=11,opcode=3,addr=0xe000>>3).pack())
        assert (await self.receive('rxrsp',RspFlit)).txn_id==11
        assert get_sim_time(unit='ns')-start<10240
        rsp=await self.receive('rxrsp',RspFlit)
        assert (rsp.txn_id,rsp.resp)==(10,1) and get_sim_time(unit='ns')-start>=10240
        await self.finish()


class GapSnBase(GapWireBase):
    def build_phase(self):
        self.env=SnWireEnv('env',self)

    def request(self,tid,**fields):
        req=ReqFlit(self.env.sn.cfg.widths,src_id=2,tgt_id=0,txn_id=tid,
            opcode=4,addr=0x8000+64*tid,size=6,**fields)
        self.env.peer.send('txreq',req.pack())
        return req

    async def read_data(self,tid):
        data=[]
        for offset in (0,32):
            dat=await self.receive('rxdat',DatFlit)
            assert (dat.opcode,dat.txn_id,dat.tgt_id,dat.data_id)==(4,tid,2,offset//16)
            data.extend(dat.data.to_bytes(32,'little'))
        return bytes(data)


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiGapSnHoldNsWireTest(GapSnBase):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        control=self.env.sn.control; w=self.env.sn.cfg.widths
        control.hold_reads=True; control.hold_limit=4
        for tid in range(5): self.request(tid)
        await self.read_data(4)  # Overflow progresses; first four remain held.
        assert len(control.held)==control.held_count==4
        keys=list(control.held)
        assert all(key[1]==2 for key in keys)
        assert control.release_last().req.txn_id==3
        await self.read_data(3)
        control.release(keys[1]); await self.read_data(1)
        control.release_all()
        await self.read_data(0); await self.read_data(2)
        assert not control.held
        # Same high physical address, two security spaces, independent writes.
        addr=0x800000005000
        for ns in (1,0):
            self.env.sn.memory.write_line(addr,bytes([ns+0x11])*64,ns=ns)
            self.env.peer.send('txreq',ReqFlit(w,src_id=2,tgt_id=0,txn_id=10+ns,
                opcode=0x1d,addr=addr,size=6,ns=ns,mem_attr=1).pack())
            rsp=await self.receive('rxrsp',RspFlit)
            assert rsp.opcode==5
            for offset in (0,32):
                self.env.peer.send('txdat',DatFlit(w,src_id=2,tgt_id=0,txn_id=rsp.dbid,
                    opcode=3,data_id=offset//16,be=0xffffffff,
                    data=int.from_bytes(bytes([0xa0+ns])*32,'little')).apply_integrity().pack())
            await ClockCycles(cocotb.top.aclk,16)
        for ns in (0,1):
            self.env.peer.send('txreq',ReqFlit(w,src_id=2,tgt_id=0,txn_id=12+ns,
                opcode=4,addr=addr,size=6,ns=ns).pack())
            assert await self.read_data(12+ns)==bytes([0xa0+ns])*64
        await self.finish()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiGapSnRetryWireTest(GapSnBase):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        control=self.env.sn.control; w=self.env.sn.cfg.widths
        control.retry_reads_remaining=4; control.retry_writes_remaining=4
        control.pcrd_type=5; control.grant_delay=64
        for tid in range(8):
            is_write=tid>=4
            req=ReqFlit(w,src_id=2,tgt_id=0,txn_id=tid,opcode=0x1d if is_write else 4,
                addr=0x9000+64*tid,size=6,allow_retry=1,mem_attr=1)
            self.env.peer.send('txreq',req.pack())
            retry=await self.receive('rxrsp',RspFlit); when=get_sim_time(unit='ns')
            assert (retry.opcode,retry.txn_id,retry.pcrd_type)==(3,tid,5)
            grant=await self.receive('rxrsp',RspFlit)
            assert (grant.opcode,grant.src_id,grant.tgt_id,grant.pcrd_type)==(7,0,2,5)
            assert get_sim_time(unit='ns')-when>=640
            req.allow_retry=0; req.pcrd_type=5
            self.env.peer.send('txreq',req.pack())
            if is_write:
                rsp=await self.receive('rxrsp',RspFlit)
                assert rsp.opcode==5
                for offset in (0,32):
                    self.env.peer.send('txdat',DatFlit(w,src_id=2,tgt_id=0,txn_id=rsp.dbid,
                        opcode=3,data_id=offset//16,be=0xffffffff,
                        data=tid).apply_integrity().pack())
            else: await self.read_data(tid)
        await ClockCycles(cocotb.top.aclk,16)
        assert (control.retry_requested,control.grants_sent,control.credits_consumed)==(8,8,8)
        assert not control.retry_owed and not control.pending_grants and not any(control.credits.values())
        # Manual grants can be released out of arrival order; PCrdGrant has no TxnID identity.
        control.retry_reads_remaining=2; control.auto_grant=False; control.grant_delay=0
        reqs=[self.request(tid,allow_retry=1) for tid in (10,11)]
        for _ in reqs: assert (await self.receive('rxrsp',RspFlit)).opcode==3
        keys=list(control.pending_grants)
        control.release_grant(keys[-1]); assert (await self.receive('rxrsp',RspFlit)).opcode==7
        control.release_grant(keys[0]); assert (await self.receive('rxrsp',RspFlit)).opcode==7
        assert [row[1] for row in control.history if row[0]=='grant'][-2:]==keys[::-1]
        for req in reqs[::-1]:
            req.allow_retry=0; req.pcrd_type=5
            self.env.peer.send('txreq',req.pack()); await self.read_data(req.txn_id)
        control.retry_reads_remaining=1; control.auto_grant=True; control.grant_before_retry=True
        req=self.request(12,allow_retry=1)
        assert (await self.receive('rxrsp',RspFlit)).opcode==7
        assert (await self.receive('rxrsp',RspFlit)).opcode==3
        req.allow_retry=0; req.pcrd_type=5
        self.env.peer.send('txreq',req.pack()); await self.read_data(12)
        assert control.credits_consumed==11
        await self.finish()


def jitter(lo,hi):
    return DelayConfig(min_delay=lo,max_delay=hi,no_delay_weight=0,mid_delay_weight=1)


class CreditRnEnv(WireEnv):
    def build_phase(self):
        super().build_phase()
        cfg=self.rn.cfg
        cfg.rx_dat_buffer_depth=cfg.rx_rsp_buffer_depth=cfg.rx_snp_buffer_depth=4
        cfg.dat_credit_return_delay=1024
        cfg.rsp_credit_return_delay=jitter(16,32)
        cfg.snp_credit_return_delay=jitter(64,128)


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiGapRnCreditWireTest(GapWireBase):
    def build_phase(self): self.env=CreditRnEnv('env',self)

    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        w=self.env.rn.cfg.widths
        tasks=[]
        for tid in range(4):
            _,task=self.launch(XactType.READNOSNP,tid,0xc000+64*tid)
            tasks.append(task); await self.receive('rxreq',ReqFlit)
        for tid in range(4): self.complete_read(tid)
        await ClockCycles(cocotb.top.aclk,64)
        rx=self.env.rn.driver.link.rx['rxdat']; tx=self.env.peer.tx['txdat']
        assert rx.recv_count==4 and tx.credits==0 and tx._outstanding==4
        # SNP and RSP keep moving while DAT has zero credit.
        for tid in range(5):
            self.env.peer.send('txsnp',SnpFlit(w,src_id=2,txn_id=20+tid,opcode=4,addr=(0xe000+64*tid)>>3).pack())
            self.env.peer.send('txrsp',RspFlit(w,src_id=2,tgt_id=4,opcode=7,pcrd_type=tid).pack())
        for _ in range(5): assert (await self.receive('rxrsp',RspFlit)).opcode==1
        for task in tasks: await with_timeout(task,20,'us')
        await with_timeout(tx.wait_drained(),1,'us')
        assert rx.recv_count==8 and not tx._outstanding
        assert {d for _,d in rx.credit_return_samples}=={1024}
        for ch,lo,hi in (('rxrsp',16,32),('rxsnp',64,128)):
            samples=self.env.rn.driver.link.rx[ch].credit_return_samples
            assert len(samples)==5 and all(lo<=delay<=hi for _,delay in samples)
        await ClockCycles(cocotb.top.aclk,1028)  # Settle existing deadlines before the next profile.
        self.env.rn.cfg.dat_credit_return_delay=jitter(64,128)
        for tid in range(4,8):
            _,task=self.launch(XactType.READNOSNP,tid,0xc000+64*tid)
            await self.receive('rxreq',ReqFlit); self.complete_read(tid)
            await with_timeout(task,10,'us')
        assert len(rx.credit_return_samples)==16
        assert all(64<=d<=128 for _,d in rx.credit_return_samples[-8:])
        await self.finish()


class CreditSnEnv(SnWireEnv):
    def build_phase(self):
        super().build_phase()
        cfg=self.sn.cfg
        cfg.rx_req_buffer_depth=cfg.rx_dat_buffer_depth=4
        cfg.req_credit_return_delay=1024; cfg.dat_credit_return_delay=jitter(64,128)


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiGapSnCreditWireTest(GapSnBase):
    def build_phase(self): self.env=CreditSnEnv('env',self)

    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        self.env.sn.control.hold_reads=True
        for tid in range(8): self.request(tid)
        await ClockCycles(cocotb.top.aclk,64)
        rx=self.env.sn.driver.link.rx['rxreq']; tx=self.env.peer.tx['txreq']
        assert rx.recv_count==4 and tx.credits==0 and tx._outstanding==4
        await ClockCycles(cocotb.top.aclk,1100)
        assert rx.recv_count==8 and len(self.env.sn.control.held)==8
        self.env.sn.control.release_all()
        for tid in range(8): await self.read_data(tid)
        assert {d for _,d in rx.credit_return_samples}=={1024}
        # The downstream DAT channel uses its own random delay, not REQ's 1024.
        w=self.env.sn.cfg.widths
        for tid in (9,10,11):
            self.env.peer.send('txreq',ReqFlit(w,src_id=2,tgt_id=0,txn_id=tid,
                opcode=0x1d,addr=0xa000+64*tid,size=6,mem_attr=1).pack())
            rsp=await self.receive('rxrsp',RspFlit)
            for offset in (0,32):
                self.env.peer.send('txdat',DatFlit(w,src_id=2,tgt_id=0,txn_id=rsp.dbid,
                    opcode=3,data_id=offset//16,be=0xffffffff,data=tid).apply_integrity().pack())
        await with_timeout(self.env.peer.tx['txdat'].wait_drained(),10,'us')
        samples=self.env.sn.driver.link.rx['rxdat'].credit_return_samples
        assert len(samples)==6 and all(64<=delay<=128 for _,delay in samples)
        self.env.sn.cfg.req_credit_return_delay=jitter(64,128)
        self.request(12); await self.read_data(12)
        assert 64<=rx.credit_return_samples[-1][1]<=128
        await self.finish()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiGapCcidMatrixWireTest(GapWireBase):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        w=self.env.rn.cfg.widths
        tid=0
        for offset in (24,40,56):
            for size in (32,64):
                for mask in (bytes([1])*size, bytes(i%2 for i in range(size)), bytes(size)):
                    item,task=self.launch(XactType.WRITENOSNPPTL,tid,0x800000003000+offset,
                        data_size=size,data=bytes(range(size)),byte_enable=mask,ns=1)
                    req=await self.receive('rxreq',ReqFlit)
                    assert req.addr==0x800000003000+offset and req.ns==1
                    self.env.peer.send('txrsp',RspFlit(w,src_id=2,tgt_id=4,txn_id=tid,opcode=5,dbid=31).pack())
                    for beat in range(size//32):
                        dat=await self.receive('rxdat',DatFlit)
                        assert (dat.ccid,dat.data_id)==(offset//16,(offset//size*size+32*beat)//16)
                        assert dat.be==sum(v<<b for b,v in enumerate(mask[32*beat:32*beat+32]))
                        assert dat.data.to_bytes(32,'little')==bytes(b if mask[b] else 0 for b in range(32*beat,32*beat+32))
                        assert dat.chunk_valid==3
                    await with_timeout(task,10,'us');tid+=1
        await self.finish()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiGapNsSequencesPullWireTest(GapWireBase):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        rn=self.env.rn; w=rn.cfg.widths; addr=0x800000004000
        for ns in (0,1): rn.cache.update(addr,RespState.UC,bytes([0x10+ns])*64,ns=ns)
        store=ChiRnStoreSequence(addr=addr,data=bytes([0x88])*64,ns=1)
        await store.start(rn.sequencer)
        load=ChiRnLoadSequence(addr=addr,ns=1); await load.start(rn.sequencer)
        assert store.hit and load.hit and load.data==bytes([0x88])*64
        assert rn.cache.read(addr,64,ns=0)==bytes([0x10])*64
        assert self.env.peer.recv('rxreq').empty(), 'Local NS hit issued a request'
        wb=ChiRnWriteBackSequence(addr=addr,ns=1)
        task=cocotb.start_soon(wb.start(rn.sequencer))
        req=await self.receive('rxreq',ReqFlit)
        assert req.ns==1 and req.addr==addr and req.opcode==0x1b
        self.env.peer.send('txrsp',RspFlit(w,src_id=2,tgt_id=4,txn_id=req.txn_id,opcode=5,dbid=24).pack())
        for _ in range(2):
            dat=await self.receive('rxdat',DatFlit)
            assert dat.opcode==2 and dat.data.to_bytes(32,'little')==bytes([0x88])*32
        await with_timeout(task,10,'us')
        assert rn.cache.lookup(addr,ns=1) is None and rn.cache.lookup(addr,ns=0).state==RespState.UC
        rn.cfg.rn_data_pull=True
        self.env.peer.send('txsnp',SnpFlit(w,src_id=2,txn_id=19,opcode=12,addr=addr>>3,ns=1,mpam=0x244).pack())
        rsp=await self.receive('rxrsp',RspFlit)
        assert rsp.opcode==1 and rsp.fwd_state==1
        self.complete_read(rsp.dbid,dbid=23,payload=bytes([0x99])*64,resp=1)
        ack=await self.receive('rxrsp',RspFlit)
        assert (ack.opcode,ack.txn_id)==(2,23)
        assert rn.cache.read(addr,64,ns=1)==bytes([0x99])*64
        assert rn.cache.read(addr,64,ns=0)==bytes([0x10])*64
        assert rn.driver.data_pull_completed[-1].ns==1
        await self.finish()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiGapSnResetWireTest(GapSnBase):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        control=self.env.sn.control
        control.hold_reads=True
        self.request(1)
        await ClockCycles(cocotb.top.aclk,16)
        key=next(iter(control.held))
        control.retry_reads_remaining=1; control.auto_grant=False
        self.request(2,allow_retry=1)
        assert (await self.receive('rxrsp',RspFlit)).opcode==3
        top=cocotb.top
        await ClockCycles(top.aclk,2); top.areset_n.value=0
        await ClockCycles(top.aclk,8); top.areset_n.value=1
        await ClockCycles(top.aclk,32)
        assert control.epoch>key[0] and not control.held and not control.pending_grants and not control.retry_owed
        control.release_all(); control.release_all_grants()
        assert self.env.peer.recv('rxdat').empty() and self.env.peer.recv('rxrsp').empty()
        self.request(1); await self.read_data(1)
        await self.finish()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiGapRnResetWireTest(GapWireBase):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        rn=self.env.rn; w=rn.cfg.widths
        item,task=self.launch(XactType.WRITENOSNPFULL,1,data=bytes(64))
        item.write_data_gate.hold(); await self.receive('rxreq',ReqFlit)
        self.env.peer.send('txrsp',RspFlit(w,src_id=2,tgt_id=4,txn_id=1,opcode=5,dbid=21).pack())
        ackitem,acktask=self.launch(XactType.READUNIQUE,2,0xa000,exp_comp_ack=True)
        ackitem.comp_ack_gate.hold(); await self.receive('rxreq',ReqFlit)
        self.complete_read(2,dbid=22,resp=2)
        rn.cfg.rn_snoop_response_delay=64
        self.env.peer.send('txsnp',SnpFlit(w,src_id=2,txn_id=9,opcode=3,addr=0xb000>>3).pack())
        await ClockCycles(cocotb.top.aclk,16)
        assert len(rn.driver.delayed_snoops)==1
        top=cocotb.top;top.areset_n.value=0
        await ClockCycles(top.aclk,8);top.areset_n.value=1
        await ClockCycles(top.aclk,80)
        assert item.is_done() and ackitem.is_done() and not rn.driver.contexts
        assert not rn.driver.delayed_snoops
        item.write_data_gate.release();ackitem.comp_ack_gate.release()
        await ClockCycles(top.aclk,16)
        assert self.env.peer.recv('rxdat').empty() and self.env.peer.recv('rxrsp').empty()
        _,task=self.launch(XactType.READNOSNP,1,0xc000)
        await self.receive('rxreq',ReqFlit);self.complete_read(1)
        await with_timeout(task,10,'us')
        await self.finish()


@pyuvm.test(timeout_time=100, timeout_unit='us')
class ChiGapSnHoldCapacityWireTest(GapSnBase):
    async def run_phase(self):
        self.raise_objection()
        await self.activate()
        control=self.env.sn.control
        for capacity in (2,4,5,6,31):
            control.hold_reads=True; control.hold_limit=capacity
            for tid in range(capacity+1): self.request(tid)
            await self.read_data(capacity)
            assert len(control.held)==capacity
            # Release the most recent contender, then the next; wire IDs prove selection.
            for tid in reversed(range(capacity)):
                record=control.release_last()
                assert record.req.txn_id==tid
                await self.read_data(tid)
            assert not control.held
        assert control.held_count==48
        await self.finish()
