"""Negative and ordering tests for independent advanced protocol checks."""
import unittest
from pyvip_chi import ChiConfig
from pyvip_chi.checker import ProtocolRuleEngine
from pyvip_chi.flit import ReqFlit, RspFlit, DatFlit, SnpFlit

class AdvancedChecks(unittest.TestCase):
    def setUp(self):
        self.w=ChiConfig.dsu_e_rn().widths
        self.c=ProtocolRuleEngine();self.c._link_up=True
    def req(self, **kw):
        args=dict(src_id=4,tgt_id=2,txn_id=3,opcode=4,addr=0x1000,size=6,allow_retry=1)
        args.update(kw);return ReqFlit(self.w,**args)
    def rsp(self,op,**kw):
        args=dict(src_id=2,tgt_id=4,txn_id=3,opcode=op,pcrd_type=5)
        args.update(kw);return RspFlit(self.w,**args)
    def test_retry_needs_credit(self):
        self.c.write(('txreq',self.req()))
        self.c.write(('rxrsp',self.rsp(3)))
        self.c.write(('txreq',self.req(allow_retry=0,pcrd_type=5)))
        self.assertIn('R7',{v['rule'] for v in self.c.violations})
    def test_retry_early_credit(self):
        self.c.write(('txreq',self.req()))
        self.c.write(('rxrsp',self.rsp(7,txn_id=0)))
        self.c.write(('rxrsp',self.rsp(3)))
        self.c.write(('txreq',self.req(allow_retry=0,pcrd_type=5)))
        self.assertEqual(self.c.error_count,0,self.c.violations)
    def test_retry_wrong_home(self):
        self.c.write(('txreq',self.req()))
        self.c.write(('rxrsp',self.rsp(7,txn_id=0,src_id=6)))
        self.c.write(('rxrsp',self.rsp(3)))
        self.c.write(('txreq',self.req(allow_retry=0,pcrd_type=5)))
        self.assertIn('R7',{v['rule'] for v in self.c.violations})
    def test_retry_payload_mutation(self):
        self.c.write(('txreq',self.req()))
        self.c.write(('rxrsp',self.rsp(3)))
        self.c.write(('rxrsp',self.rsp(7,txn_id=0)))
        self.c.write(('txreq',self.req(allow_retry=0,pcrd_type=5,addr=0x2000)))
        self.assertIn('R7',{v['rule'] for v in self.c.violations})
    def test_atomic_comp_without_operands_is_live(self):
        self.c.write(('txreq',self.req(opcode=0x28,size=3)))
        self.c.write(('rxrsp',self.rsp(5,dbid=17)))
        self.assertEqual(len(self.c.active_records()),1)
        self.c.write(('txdat',DatFlit(self.w,src_id=4,tgt_id=2,txn_id=17,opcode=3,be=0xff)))
        self.assertFalse(self.c.active_records())
        self.assertEqual(self.c.error_count,0,self.c.violations)
    def test_small_transfer_uses_physical_packet_dataid(self):
        from pyvip_chi.checker import _data_ids
        self.assertEqual(_data_ids(0x1010,4,32),{0})
        self.assertEqual(_data_ids(0x1030,4,32),{2})
        self.assertEqual(_data_ids(0x1030,4,16),{3})
        self.assertEqual(_data_ids(0x1030,4,64),{0})
        self.c.write(('txreq',self.req(addr=0x1010,size=2)))
        self.c.write(('rxdat',DatFlit(self.w,src_id=2,tgt_id=4,txn_id=3,opcode=4,data_id=1)))
        self.assertIn('R3',{v['rule'] for v in self.c.violations})
    def test_datapull_id_collision(self):
        self.c.write(('txreq',self.req()))
        self.c.write(('rxsnp',SnpFlit(self.w,src_id=2,txn_id=17,opcode=12,addr=0x200)))
        self.c.write(('txrsp',RspFlit(self.w,src_id=4,tgt_id=2,txn_id=17,opcode=1,fwd_state=1,dbid=3)))
        self.assertIn('R8',{v['rule'] for v in self.c.violations})
    def test_datapull_wrong_snoop(self):
        self.c.write(('rxsnp',SnpFlit(self.w,src_id=2,txn_id=17,opcode=7,addr=0x200)))
        self.c.write(('txrsp',RspFlit(self.w,src_id=4,tgt_id=2,txn_id=17,opcode=1,fwd_state=1,dbid=3)))
        self.assertIn('R8',{v['rule'] for v in self.c.violations})

if __name__=='__main__': unittest.main()
