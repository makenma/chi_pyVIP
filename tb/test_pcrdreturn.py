"""PCrdReturn ledger/identity negatives independent of the active RN driver."""
import itertools
import logging
from types import SimpleNamespace
import unittest

from pyvip_chi import ChiConfig
from pyvip_chi.checker import ProtocolRuleEngine
from pyvip_chi.monitor import ChiMonitor
from pyvip_chi.flit import ReqFlit, RspFlit, DatFlit


class PCrdReturnRules(unittest.TestCase):
    serial = itertools.count()

    def setUp(self):
        self.cfg = ChiConfig.dsu_e_rn(node_id=4)
        self.w = self.cfg.widths
        self.c = ProtocolRuleEngine()
        self.c._link_up = True
        self.m = ChiMonitor(f'pcrd_unit_{next(self.serial)}', None,
                            self.cfg, SimpleNamespace(side='rn'))
        self.m.logger = logging.Logger('pcrd_unit', level=100)

    def event(self, ch, flit):
        self.c.write((ch, flit))
        self.m._dispatch(ch, flit)

    def grant(self, issuer=2, ptype=3):
        self.event('rxrsp', RspFlit(self.w, opcode=7, src_id=issuer, tgt_id=4, pcrd_type=ptype))

    def control(self, **overrides):
        fields = dict(src_id=4, tgt_id=2, pcrd_type=3)
        fields.update(overrides)
        return ReqFlit(self.w, opcode=5, **fields)

    def test_matching_return_and_duplicate(self):
        self.grant()
        self.event('txreq', self.control())
        self.assertEqual(self.c._credits[(4,2,3)], 0)
        self.assertEqual(self.m._pcredits[(4,2,3)], 0)
        self.assertEqual((self.c.error_count, self.m.error_count), (0,0))
        self.assertFalse(self.c.active_records() or self.m.active_records())
        self.event('txreq', self.control())
        self.assertEqual((self.c.error_count, self.m.error_count), (1,1))
        self.assertEqual(self.c.violations[-1]['rule'], 'R7')
        self.assertFalse(self.c.active_records() or self.m.active_records())

    def test_no_credit(self):
        self.event('txreq', self.control())
        self.assertEqual((self.c.error_count, self.m.error_count), (1,1))
        self.assertFalse(self.c._credits or self.m._pcredits)

    def test_completer_view_uses_same_credit_identity(self):
        c=ProtocolRuleEngine(is_rn_side=False);c._link_up=True
        m=ChiMonitor(f'pcrd_hn_{next(self.serial)}',None,self.cfg,SimpleNamespace(side='hn'))
        m.logger=logging.Logger('pcrd_hn',level=100)
        grant=RspFlit(self.w,opcode=7,src_id=2,tgt_id=4,pcrd_type=3)
        c.write(('txrsp',grant));m._dispatch('txrsp',grant)
        ret=self.control()
        c.write(('rxreq',ret));m._dispatch('rxreq',ret)
        self.assertEqual(c._credits,m._pcredits)
        self.assertEqual(c._credits,{(4,2,3):0})
        self.assertFalse(c.active_records() or m.active_records())
        self.assertEqual((c.error_count,m.error_count),(0,0))

    def test_wrong_issuer_type_recipient(self):
        self.grant()
        for fields in (dict(tgt_id=6), dict(pcrd_type=5), dict(src_id=8)):
            with self.subTest(fields=fields):
                self.event('txreq', self.control(**fields))
                self.assertEqual(self.c._credits, {(4,2,3):1})
                self.assertEqual(self.m._pcredits, {(4,2,3):1})
                self.assertEqual(self.c.violations[-1]['rule'], 'R7')
                self.assertFalse(self.c.active_records() or self.m.active_records())
        self.assertEqual((self.c.error_count, self.m.error_count), (3,3))

    def test_reserved_fields_do_not_consume_credit(self):
        self.grant()
        names = ('txn_id','allow_retry','exp_comp_ack','addr','size','ns','mem_attr',
                 'snp_attr','order','excl','likely_shared','return_nid','return_txn_id',
                 'stash_nid_valid','lpid','tag_op','mpam')
        for name in names:
            with self.subTest(field=name):
                self.event('txreq', self.control(**{name:1}))
                self.assertEqual(self.c._credits, {(4,2,3):1})
                self.assertEqual(self.m._pcredits, {(4,2,3):1})
                self.assertEqual(self.c.violations[-1]['rule'], 'R7')
        self.assertEqual((self.c.error_count, self.m.error_count), (len(names),len(names)))

    def test_control_does_not_replace_live_transaction_zero(self):
        self.event('txreq', ReqFlit(self.w, src_id=4, tgt_id=2, txn_id=0,
                                   opcode=4, size=6, addr=0x1000, allow_retry=1))
        c0, m0 = self.c._tracks[(4,0)], self.m._xacts[(4,0)]
        self.grant()
        self.assertFalse(m0.rsp_events)  # PCrdGrant TxnID=0 is not its response.
        self.event('txreq', self.control())
        self.assertIs(self.c._tracks[(4,0)], c0)
        self.assertIs(self.m._xacts[(4,0)], m0)
        self.assertEqual(self.m.force_closed_count, 0)
        self.assertFalse(c0.done or m0.done.is_set())
        self.assertEqual((self.c.error_count,self.m.error_count), (0,0))

    def test_return_does_not_consume_retry_identity_or_credit(self):
        req = dict(src_id=4,tgt_id=2,txn_id=0,opcode=4,size=6,addr=0x1000)
        self.event('txreq',ReqFlit(self.w,allow_retry=1,**req))
        self.event('rxrsp',RspFlit(self.w,opcode=3,src_id=2,tgt_id=4,txn_id=0,pcrd_type=3))
        old = self.c._tracks[(4,0)]
        self.grant(6,5)
        self.event('txreq',self.control(tgt_id=6,pcrd_type=5))
        self.assertIs(self.c._tracks[(4,0)],old)
        self.assertEqual(old.retry_key,(2,3))
        self.assertEqual(self.m._retry_requests[(4,0)],(2,3))
        self.grant()
        self.event('txreq',ReqFlit(self.w,allow_retry=0,pcrd_type=3,**req))
        for offset in (0,32):
            self.event('rxdat',DatFlit(self.w,opcode=4,src_id=2,tgt_id=4,
                txn_id=0,home_nid=2,dbid=7,data_id=offset//16,be=0xffffffff))
        self.assertFalse(self.c.active_records() or self.m.active_records())
        self.assertTrue(all(v==0 for v in self.c._credits.values()))
        self.assertEqual(self.c._credits,self.m._pcredits)
        self.assertEqual((self.c.error_count,self.m.error_count),(0,0))


if __name__ == '__main__':
    unittest.main()
