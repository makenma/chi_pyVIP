"""Independent CHI-E.b counterexamples from HNF migration review VIP-01..10."""
import asyncio
import json
import logging
import random
from pathlib import Path
from types import SimpleNamespace
import unittest

from pyvip_chi import ChiConfig, ChiRnItem, XactType, RespState, ChiMemory
from pyvip_chi.cache import decide
from pyvip_chi.checker import ProtocolRuleEngine
from pyvip_chi.flit import ReqFlit, RspFlit, DatFlit, SnpFlit
from pyvip_chi.monitor import ChiMonitor, XactRecord
from pyvip_chi.rn_driver import ChiRnDriver, RnXactContext
from pyvip_chi.sn_driver import ChiSnDriver
from pyvip_chi.types import SnpOpcode, ReqOpcode, RspOpcode
from pyvip_chi.config import DelayConfig


class GapRepairs(unittest.TestCase):
    def setUp(self):
        self.cfg = ChiConfig.dsu_e_rn(node_id=4,peer_node_id=2)
        self.w = self.cfg.widths
        self.rn = ChiRnDriver(f'gap_rn_{id(self.cfg)}',None,self.cfg,None)
        self.rn.logger = logging.Logger('gap',level=logging.CRITICAL)
        self.sent=[]
        self.rn.link=SimpleNamespace(send=lambda ch,raw:self.sent.append((ch,raw)))

    def engine(self):
        c=ProtocolRuleEngine();c._link_up=True;return c

    def test_memattr_override_and_device_order_validation(self):
        i=ChiRnItem(cfg=self.cfg)
        for value in (0,1,2,5,13):
            i.mem_attr_override=value;i.order=3 if value==2 else 0
            self.assertEqual(i.resolved_mem_attr(),value)
        i.order=0;i.mem_attr_override=2
        with self.assertRaisesRegex(ValueError,'Order=3'): i.resolved_mem_attr()
        for bad in (4,6,8,12,16):
            i.mem_attr_override=bad
            with self.assertRaises(ValueError): i.resolved_mem_attr()
        i.mem_attr_override=None;i.mem_attr_mem_type='non_cacheable';i.mem_attr_ewa=True
        self.assertEqual(i.resolved_mem_attr(),1)
        i.mem_attr_ewa=False;self.assertEqual(i.resolved_mem_attr(),0)

    def test_weoe_two_branches_and_illegal_dual_completion(self):
        for response in (RspOpcode.COMP,RspOpcode.COMPDBID_RESP):
            with self.subTest(response=response):
                self.setUp()
                i=ChiRnItem(cfg=self.cfg);i.xact_type=XactType.WRITEEVICTOREVICT
                i.txn_id=3;i.addr=0x8000;i.exp_comp_ack=True
                self.rn.cache.update(i.addr,RespState.UC,bytes(range(64)))
                ctx=RnXactContext(i,self.cfg);self.rn.contexts[3]=ctx
                req=ReqFlit(self.w,src_id=4,tgt_id=2,txn_id=3,opcode=0x42,addr=i.addr,size=6,exp_comp_ack=1)
                self.assertEqual(req.opcode,int(ReqOpcode.WRITE_EVICT_OR_EVICT))
                rsp=RspFlit(self.w,src_id=2,tgt_id=4,txn_id=3,opcode=response,dbid=9)
                c=self.engine();c.write(('txreq',req));c.write(('rxrsp',rsp))
                record=XactRecord(req,0);record.rsp_events.append((response,0))
                self.rn._handle_rsp(rsp)
                if response==RspOpcode.COMP:
                    self.assertTrue(i.is_done())
                    self.assertEqual(len(self.sent),1)
                    ack=RspFlit.unpack(self.w,self.sent[0][1]);self.assertEqual((ack.opcode,ack.txn_id),(2,9))
                    c.write(('txrsp',ack));record.comp_ack_seen=True
                    self.assertTrue(record.check_complete())
                    c.write(('txdat',DatFlit(self.w,opcode=2,src_id=4,tgt_id=2,txn_id=9)))
                    self.assertEqual({v['rule'] for v in c.violations},{'R2'})
                else:
                    self.assertFalse(self.sent);self.assertFalse(i.is_done())
                    for index,raw in enumerate(self.rn._build_write_flits(i,ctx)):
                        d=DatFlit.unpack(self.w,raw)
                        self.assertEqual((d.opcode,d.txn_id,d.tgt_id),(2,9,2))
                        self.assertEqual(d.data.to_bytes(32,'little'),bytes(range(index*32,index*32+32)))
                        c.write(('txdat',d));record.write_data_flits+=1
                        self.assertEqual(record.check_complete(),index==1)
                        self.assertEqual(bool(c.active_records()),index==0)
                    self.assertFalse(c.active_records());self.assertEqual(c.error_count,0,c.violations)
                    ctx.data_sent=True;self.rn._maybe_complete(3)
                    self.assertTrue(i.is_done());self.assertFalse(self.rn.contexts)
                    c.write(('txrsp',RspFlit(self.w,opcode=2,src_id=4,tgt_id=2,txn_id=9)))
                    self.assertIn('R5',{v['rule'] for v in c.violations})
                self.assertIsNone(self.rn.cache.lookup(i.addr))

    def test_weoe_rejects_illegal_initial_state(self):
        for state in (RespState.I,RespState.UD,RespState.SD):
            item=ChiRnItem(cfg=self.cfg);item.xact_type=XactType.WRITEEVICTOREVICT
            item.addr=0x8000;item.exp_comp_ack=True
            self.rn.cache.update(item.addr,state,bytes(64))
            with self.assertRaisesRegex(ValueError,'initial cache state'):
                asyncio.run(self.rn._process_item(item))
            self.assertFalse(self.sent)

    def test_ns_fill_snoop_and_high_address_isolation(self):
        for addr in (0x3000,0x800000003000):
            for order in ((0,1),(1,0)):
                for ns in order:
                    i=ChiRnItem(cfg=self.cfg);i.xact_type=XactType.READUNIQUE
                    i.addr=addr;i.ns=ns;i.resp_state=RespState.UC;i.data=bytes([0x31+ns])*64
                    self.rn._cache_fill_on_read(i)
                self.rn._handle_snp(SnpFlit(self.w,opcode=7,src_id=2,txn_id=9,addr=addr>>3,ns=1,mpam=1))
                self.assertIsNone(self.rn.cache.lookup(addr,ns=1))
                self.assertEqual(self.rn.cache.read(addr,64,ns=0),bytes([0x31])*64)
        self.assertEqual(len(self.rn.cache.lines),4)

    def test_ns_memory_preload_merge_and_sn_reads(self):
        sn=ChiSnDriver('gap_sn',None,ChiConfig.dsu_e_sn(),None)
        sn.logger=self.rn.logger;sn.link=self.rn.link
        for addr in (0x3000,0x800000003000):
            for ns in (0,1):
                sn.memory.write_line(addr,bytes([ns+10])*64,ns=ns)
                sn.memory.merge_line(addr,16,b'xyz',ns=ns)
            sn.memory.write(addr,b'NS1',ns=1)
            self.assertEqual(sn.memory.read(addr,3,ns=0),bytes([10])*3)
            for ns in (1,0):
                self.sent.clear()
                req=ReqFlit(self.w,opcode=4,src_id=2,addr=addr,size=6,ns=ns)
                asyncio.run(sn._serve(req))
                raw=b''.join(DatFlit.unpack(self.w,r).data.to_bytes(32,'little') for ch,r in self.sent)
                self.assertEqual(raw,sn.memory.read_line(addr,ns=ns))

    def test_write_ccid_and_lanes(self):
        for offset in (24,40,56):
            for size in (32,64):
                for mask in (bytes([1])*size,bytes(i%2 for i in range(size)),bytes([0])*size):
                    i=ChiRnItem(cfg=self.cfg);i.xact_type=XactType.WRITENOSNPPTL
                    i.addr=0x800000003000+offset;i.data_size=size;i.data=bytes(range(size));i.byte_enable=mask
                    ctx=RnXactContext(i,self.cfg);ctx.set_routing(9,2)
                    for beat,raw in enumerate(self.rn._build_write_flits(i,ctx)):
                        d=DatFlit.unpack(self.w,raw)
                        self.assertEqual(d.ccid,offset//16)
                        self.assertEqual(d.data_id,((offset//size*size)+32*beat)//16)
                        self.assertEqual(d.be,sum(v<<b for b,v in enumerate(mask[beat*32:beat*32+32])))
                        self.assertEqual(d.data.to_bytes(32,'little'),bytes(v if mask[b] else 0
                            for b,v in enumerate(i.data) if beat*32<=b<beat*32+32))
                        self.assertEqual(d.chunk_valid,3)

    def test_checker_rejects_nonzero_disabled_write_lanes(self):
        c=self.engine()
        c.write(('txreq',ReqFlit(self.w,opcode=0x1c,src_id=4,tgt_id=2,txn_id=3,addr=0x8000,size=5)))
        c.write(('rxrsp',RspFlit(self.w,opcode=5,src_id=2,tgt_id=4,txn_id=3,dbid=7)))
        c.write(('txdat',DatFlit(self.w,opcode=3,src_id=4,tgt_id=2,txn_id=7,be=0,data=1)))
        self.assertEqual([v['rule'] for v in c.violations],['R2'])

    def test_snoop_table_and_wire_response_not_compdata_encoding(self):
        rows=[(RespState.UC,SnpOpcode.SNP_NOT_SHARED_DIRTY,False,RespState.SC,1,False),
              (RespState.UD,SnpOpcode.SNP_ONCE,False,RespState.UD,2,True),
              (RespState.SD,SnpOpcode.SNP_ONCE,False,RespState.SD,3,True)]
        for state,resp in ((RespState.I,0),(RespState.UC,2),(RespState.UD,2),(RespState.SC,1),(RespState.SD,3)):
            rows.append((state,SnpOpcode.SNP_QUERY,False,state,resp,False))
        for op in (SnpOpcode.SNP_ONCE,SnpOpcode.SNP_SHARED,SnpOpcode.SNP_CLEAN,SnpOpcode.SNP_NOT_SHARED_DIRTY,SnpOpcode.SNP_UNIQUE):
            for ret in (False,True):
                rows.append((RespState.SC,op,ret,RespState.I if op==SnpOpcode.SNP_UNIQUE else RespState.SC,
                             0 if op==SnpOpcode.SNP_UNIQUE else 1,ret))
        for initial,op,ret,final,resp,data in rows:
            with self.subTest(initial=initial,op=op,ret=ret):
                decision=decide(initial,op,ret_to_src=ret)
                self.assertEqual((decision.new_state,int(decision.resp),decision.with_data),(final,resp,data))

    def test_checker_rejects_original_snoop_response_errors(self):
        for op,resp in ((SnpOpcode.SNP_NOT_SHARED_DIRTY,2),(SnpOpcode.SNP_ONCE,6)):
            c=self.engine();c.write(('rxsnp',SnpFlit(self.w,src_id=2,txn_id=9,opcode=op,addr=0x200)))
            c.write(('txdat',DatFlit(self.w,src_id=4,tgt_id=2,txn_id=9,opcode=1,resp=resp,be=0xffffffff)))
            self.assertIn('R4',{v['rule'] for v in c.violations})

    def test_original_f13_mpam_packets_and_single_field_corrections(self):
        evidence=Path(__file__).resolve().parent/'fixtures/f13_mpam_packets.json'
        packets=json.loads(evidence.read_text())['packets']
        self.assertEqual(len(packets),2)
        for row in packets:
            f=SnpFlit.unpack(self.w,int(row['payload'],16));c=self.engine();c.write(('rxsnp',f))
            self.assertEqual({v['rule'] for v in c.violations},{'R9'})
            f.mpam=f.ns;c=self.engine();c.write(('rxsnp',f));self.assertEqual(c.error_count,0)
        for ns in (0,1):
            for mpamns in (0,1):
                c=self.engine();c.write(('txreq',ReqFlit(self.w,opcode=4,ns=ns,mpam=mpamns)))
                self.assertEqual(c.error_count,0)
                c=self.engine();c.write(('rxsnp',SnpFlit(self.w,opcode=12,ns=ns,mpam=mpamns)))
                self.assertEqual(c.error_count,0)  # Stash propagation is checked across ports by environment.

    def test_sn_retry_scope_and_static_request_validation(self):
        sn=ChiSnDriver('gap_sn_scope',None,ChiConfig.dsu_e_sn(),None)
        sn.logger=self.rn.logger;sn.link=self.rn.link
        original=ReqFlit(self.w,opcode=4,src_id=2,txn_id=7,addr=0x8000,size=6,allow_retry=1)
        sn.control.retry_owed[(2,7)]=(original,5)
        sn.control.credits[(0,2,3)]=1
        resend=ReqFlit(self.w,opcode=4,src_id=2,txn_id=7,addr=0x8000,size=6,pcrd_type=3)
        with self.assertRaisesRegex(RuntimeError,'protocol credit'): asyncio.run(sn._serve(resend))
        resend.pcrd_type=5
        sn.control.credits[(0,4,5)]=1  # Right type, wrong recipient.
        with self.assertRaisesRegex(RuntimeError,'protocol credit'): asyncio.run(sn._serve(resend))
        sn.control.credits[(1,2,5)]=1  # Right recipient, wrong issuer.
        with self.assertRaisesRegex(RuntimeError,'protocol credit'): asyncio.run(sn._serve(resend))
        sn.control.credits[(0,2,5)]=1; resend.ns=1
        with self.assertRaisesRegex(RuntimeError,'mutated ns'): asyncio.run(sn._serve(resend))
        resend.ns=0; sn.control.retry_reads_remaining=3
        asyncio.run(sn._serve(resend))
        self.assertEqual(sn.control.credits_consumed,1)
        self.assertEqual(sn.control.retry_reads_remaining,3)

    def test_credit_config_fallback_and_seeded_per_channel_sampling(self):
        self.cfg.credit_return_delay=7
        self.assertEqual([self.cfg.credit_delay('rx'+ch) for ch in ('req','rsp','dat','snp')],[7]*4)
        self.cfg.dat_credit_return_delay=1024
        self.cfg.rsp_credit_return_delay=DelayConfig(min_delay=16,max_delay=32,no_delay_weight=0,mid_delay_weight=1)
        self.cfg.rng=random.Random(202)
        a=[self.cfg.credit_delay('rxrsp') for _ in range(16)]
        self.cfg.rng=random.Random(202)
        self.assertEqual(a,[self.cfg.credit_delay('rxrsp') for _ in range(16)])
        self.assertTrue(all(16<=x<=32 for x in a))
        self.assertEqual(self.cfg.credit_delay('rxdat'),1024)
        self.assertEqual(self.cfg.credit_delay('rxsnp'),7)
        self.cfg.dat_credit_return_delay=-1
        with self.assertRaises(ValueError):self.cfg.credit_delay('rxdat')


    def test_write_txnid_reuse_keeps_both_dbid_generations(self):
        # CHI E.b 2.6 Write flow: CompDBID releases TxnID, not payload DBID.
        for split in (False,True):
            c=self.engine()
            m=ChiMonitor('reuse_'+str(split),None,self.cfg,SimpleNamespace(side='rn'))
            m.logger=logging.Logger('reuse',level=logging.CRITICAL)
            for index,dbid in enumerate((9,10)):
                req=ReqFlit(self.w,opcode=ReqOpcode.WRITE_NOSNP_FULL,src_id=4,tgt_id=2,
                            txn_id=3,addr=0x8000+index*64,size=6)
                c.write(('txreq',req));m._record_req(req)
                ops=(RspOpcode.DBID_RESP,RspOpcode.COMP) if split else (RspOpcode.COMPDBID_RESP,)
                for op in ops:
                    rsp=RspFlit(self.w,opcode=op,src_id=2,tgt_id=4,txn_id=3,dbid=dbid)
                    c.write(('rxrsp',rsp));m._record_rsp(rsp)
            self.assertEqual(len(c.active_records()),2)
            self.assertEqual(len(m.active_records()),2)
            # Interleave old/new generations; a missing old beat must keep drain live.
            for dbid,dataid in ((9,0),(10,0),(10,2)):
                d=DatFlit(self.w,opcode=3,src_id=4,tgt_id=2,txn_id=dbid,data_id=dataid,be=0xffffffff)
                c.write(('txdat',d));m._record_dat('txdat',d)
            self.assertEqual(len(c.active_records()),1)
            self.assertEqual(len(m.active_records()),1)
            self.assertEqual(m.active_records()[0].req.addr,0x8000)
            d=DatFlit(self.w,opcode=3,src_id=4,tgt_id=2,txn_id=9,data_id=2,be=0xffffffff)
            c.write(('txdat',d));m._record_dat('txdat',d)
            self.assertFalse(c.active_records());self.assertFalse(m.active_records())
            self.assertEqual((c.error_count,m.force_closed_count,m.completed_count),(0,0,2))
            c.write(('txdat',d))  # Old DBID has been released; late data remains illegal.
            self.assertEqual(c.violations[-1]['rule'],'R2')

    def test_write_txnid_reuse_cannot_steal_live_dbid(self):
        c=self.engine()
        req=ReqFlit(self.w,opcode=ReqOpcode.WRITE_NOSNP_FULL,src_id=4,tgt_id=2,txn_id=3,addr=0x8000,size=6)
        rsp=RspFlit(self.w,opcode=RspOpcode.COMPDBID_RESP,src_id=2,tgt_id=4,txn_id=3,dbid=9)
        for _ in range(2):c.write(('txreq',req));c.write(('rxrsp',rsp))
        self.assertEqual({v['rule'] for v in c.violations},{'R5'})
        self.assertEqual(len(c.active_records()),2)

    def test_write_reuse_retains_old_compack_obligation(self):
        c=self.engine()
        for dbid in (9,10):
            req=ReqFlit(self.w,opcode=ReqOpcode.WRITE_NOSNP_FULL,src_id=4,tgt_id=2,txn_id=3,addr=0x8000,size=6,exp_comp_ack=1)
            c.write(('txreq',req))
            c.write(('rxrsp',RspFlit(self.w,opcode=5,src_id=2,tgt_id=4,txn_id=3,dbid=dbid)))
            for dataid in (0,2):c.write(('txdat',DatFlit(self.w,opcode=3,src_id=4,tgt_id=2,txn_id=dbid,data_id=dataid,be=0xffffffff)))
        self.assertEqual(len(c.active_records()),2)
        for dbid in (10,9):c.write(('txrsp',RspFlit(self.w,opcode=2,src_id=4,tgt_id=2,txn_id=dbid)))
        self.assertFalse(c.active_records());self.assertEqual(c.error_count,0,c.violations)


if __name__=='__main__': unittest.main()
