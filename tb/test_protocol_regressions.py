"""Regressions for the CHI-E issues found in the CMN VIP review.

These tests inject independently constructed wire messages. They do not use
ChiHnDriver as the oracle for RN response ordering or DCT packet identities.
"""
import asyncio
import logging
import unittest
from types import SimpleNamespace

from pyvip_chi import ChiConfig, ChiRnItem, XactType
from pyvip_chi.checker import ProtocolRuleEngine
from pyvip_chi.flit import DatFlit, ReqFlit, RspFlit, SnpFlit
from pyvip_chi.hn_driver import ChiHnDriver, HnXactContext
from pyvip_chi.monitor import ChiMonitor
from pyvip_chi.rn_driver import ChiRnDriver, RnXactContext
from pyvip_chi.sn_driver import ChiSnDriver
from pyvip_chi.types import DatOpcode, ReqOpcode, RespState, RspOpcode, SnpOpcode


class ProtocolRegressions(unittest.TestCase):
    def setUp(self):
        self.cfg = ChiConfig.dsu_e_rn(node_id=4, peer_node_id=2)
        self.rn, self.sent = self.endpoint(ChiRnDriver, self.cfg)
        self.widths = self.cfg.widths

    def endpoint(self, cls, cfg):
        driver = cls(f'review_{cls.__name__}_{id(cfg)}', None, cfg, None)
        driver.logger = logging.Logger('protocol_test', level=logging.CRITICAL)
        sent = []
        driver.link = SimpleNamespace(send=lambda channel, raw: sent.append((channel, raw)))
        return driver, sent

    def item(self, op=XactType.READSHARED, txn=3):
        item = ChiRnItem('review_item', self.cfg)
        item.xact_type = op
        item.txn_id = txn
        item.addr = 0x1000
        return item

    def start_read(self, ack=True):
        item = self.item()
        item.exp_comp_ack = ack
        self.rn.contexts[3] = RnXactContext(item, self.cfg)
        self.rn._txn_used.add(3)
        return item

    def request(self, op=ReqOpcode.READ_SHARED, src=4, txn=3, ack=0):
        return ReqFlit(self.widths, src_id=src, tgt_id=2, txn_id=txn,
                       opcode=op, addr=0x1000, size=6, exp_comp_ack=ack)

    def response(self, opcode=RspOpcode.RESP_SEP_DATA, dbid=9, txn=3, home=2):
        return RspFlit(self.widths, src_id=home, tgt_id=4, txn_id=txn,
                       opcode=opcode, dbid=dbid, resp=0)

    def data(self, dataid, opcode=DatOpcode.DATA_SEP_RESP, dbid=9, home=2):
        return DatFlit(self.widths, src_id=home, tgt_id=4, txn_id=3,
                       home_nid=home, dbid=dbid, opcode=opcode, resp=1,
                       data_id=dataid, be=0xffffffff,
                       data=int.from_bytes(bytes([dataid + 1]) * 32, 'little'))

    def engine(self, rn=True):
        checker = ProtocolRuleEngine(is_rn_side=rn)
        checker._link_up = True
        return checker

    def test_split_data_does_not_complete_without_response(self):
        item = self.start_read()
        for dataid in (0, 2):
            self.rn._handle_dat(self.data(dataid))
        self.assertFalse(item.is_done())
        self.assertIn(3, self.rn.contexts)
        self.assertFalse(self.sent)
        self.assertIsNone(self.rn.cache.lookup(item.addr))
        self.rn._handle_rsp(self.response())
        self.assertTrue(item.is_done())
        self.assertEqual(self.rn.cache.lookup(item.addr).state, RespState.SC)
        ack = RspFlit.unpack(self.widths, self.sent[0][1])
        self.assertEqual((ack.txn_id, ack.tgt_id), (9, 2))

    def test_split_response_first_uses_home_dbid(self):
        item = self.start_read()
        self.rn._handle_rsp(self.response(dbid=0, home=0))
        self.assertFalse(item.is_done())
        ack = RspFlit.unpack(self.widths, self.sent[0][1])
        self.assertEqual((ack.txn_id, ack.tgt_id), (0, 0))
        for dataid in (0, 2):
            self.rn._handle_dat(self.data(dataid, dbid=0, home=0))
        self.assertTrue(item.is_done())
        self.assertEqual(item.resp_state, RespState.SC)

    def test_ordered_split_ack_waits_for_response_and_data(self):
        item = self.start_read()
        item.order = 2
        self.rn._handle_rsp(self.response())
        self.assertFalse(self.sent)
        self.rn._handle_dat(self.data(0))
        self.assertEqual(len(self.sent), 1)
        self.assertFalse(item.is_done())
        self.rn._handle_dat(self.data(2))
        self.assertTrue(item.is_done())

    def test_monitor_and_checker_require_split_response(self):
        monitor = ChiMonitor('review_monitor', None, self.cfg, SimpleNamespace(side='rn'))
        monitor.logger = logging.Logger('protocol_monitor', level=logging.CRITICAL)
        monitor._record_req(self.request())
        checker = self.engine()
        checker.write(('txreq', self.request()))
        for dataid in (0, 2):
            flit = self.data(dataid)
            monitor._record_dat('rxdat', flit)
            checker.write(('rxdat', flit))
        self.assertEqual(len(monitor.active_records()), 1)
        self.assertEqual(len(checker.active_records()), 1)
        monitor._record_rsp(self.response())
        checker.write(('rxrsp', self.response()))
        self.assertFalse(monitor.active_records())
        self.assertFalse(checker.active_records())
        self.assertEqual(checker.error_count, 0, checker.violations)

    def test_dct_nonzero_snoop_identity_and_opcode(self):
        self.rn.cache.update(0x1000, RespState.UC, bytes(range(64)))
        snoop = SnpFlit(self.widths, opcode=SnpOpcode.SNP_UNIQUE_FWD,
                         src_id=2, txn_id=17, tgt_id=4, fwd_nid=8,
                         fwd_txn_id=33, addr=0x1000 >> 3)
        self.rn._handle_snp(snoop)
        checker = self.engine()
        checker.write(('rxsnp', snoop))
        direct = []
        for channel, raw in self.sent:
            cls = DatFlit if channel == 'txdat' else RspFlit
            flit = cls.unpack(self.widths, raw)
            checker.write((channel, flit))
            if channel == 'txdat':
                direct.append(flit)
                self.assertEqual((flit.opcode, flit.tgt_id, flit.txn_id,
                                  flit.home_nid, flit.dbid), (4, 8, 33, 2, 17))
        self.assertEqual(len(direct), 2)
        self.assertIsNone(self.rn.cache.lookup(0x1000))
        self.assertFalse(checker.active_records())
        self.assertEqual(checker.error_count, 0, checker.violations)
        receiver, replies = self.endpoint(ChiRnDriver, ChiConfig.dsu_e_rn(node_id=8))
        item = self.item(txn=33)
        item.exp_comp_ack = True
        receiver.contexts[33] = RnXactContext(item, receiver.cfg)
        for flit in direct:
            receiver._handle_dat(flit)
        ack = RspFlit.unpack(self.widths, replies[0][1])
        self.assertEqual((ack.txn_id, ack.tgt_id), (17, 2))
        self.assertTrue(item.is_done())

    def test_dct_return_to_home_preserves_both_data_paths(self):
        for state, ret_to_src in ((RespState.UD, 0), (RespState.SC, 1)):
            with self.subTest(state=state, ret_to_src=ret_to_src):
                self.sent.clear()
                self.rn.cache.update(0x1000, state, bytes(range(64)))
                snoop = SnpFlit(self.widths, opcode=SnpOpcode.SNP_NOT_SHARED_DIRTY_FWD,
                                 src_id=2, txn_id=19, tgt_id=4, fwd_nid=8,
                                 fwd_txn_id=33, addr=0x1000 >> 3, ret_to_src=ret_to_src)
                self.rn._handle_snp(snoop)
                checker = self.engine()
                checker.write(('rxsnp', snoop))
                flits = [DatFlit.unpack(self.widths, raw) for _, raw in self.sent]
                self.assertEqual(len(flits), 4)
                for flit in flits:
                    checker.write(('txdat', flit))
                    if flit.tgt_id == 8:
                        self.assertEqual((flit.opcode, flit.resp, flit.dbid), (4, 1, 19))
                    else:
                        self.assertEqual((flit.opcode, flit.tgt_id, flit.txn_id,
                                          flit.fwd_state), (6, 2, 19, 1))
                self.assertFalse(checker.active_records())
                self.assertEqual(checker.error_count, 0, checker.violations)

    def test_snp_once_fwd_grants_invalid_and_retains_dirty(self):
        self.rn.cache.update(0x1000, RespState.UD, bytes(range(64)))
        self.rn._handle_snp(SnpFlit(
            self.widths, opcode=SnpOpcode.SNP_ONCE_FWD, src_id=2, txn_id=17,
            fwd_nid=8, fwd_txn_id=33, addr=0x1000 >> 3))
        for channel, raw in self.sent:
            if channel == 'txdat':
                self.assertEqual(DatFlit.unpack(self.widths, raw).resp, 0)
        self.assertEqual(self.rn.cache.lookup(0x1000).state, RespState.UD)

    def test_rn_rejects_snoop_data_used_as_read_completion(self):
        self.start_read()
        with self.assertRaises(RuntimeError):
            self.rn._handle_dat(self.data(0, opcode=DatOpcode.SNP_RESP_DATA_FWD))

    def test_evict_invalidates_before_request_and_waits_for_comp(self):
        self.rn.cache.update(0x1000, RespState.UC, bytes(64))
        item = self.item(XactType.EVICT)
        asyncio.run(self.rn._process_item(item))
        self.assertIsNone(self.rn.cache.lookup(0x1000))
        self.assertFalse(item.is_done())
        self.assertEqual([channel for channel, _ in self.sent], ['txreq'])
        self.rn._handle_rsp(self.response(opcode=RspOpcode.COMP))
        self.assertTrue(item.is_done())

    def test_zero_write_has_no_payload(self):
        for op in (XactType.WRITENOSNPZERO, XactType.WRITEUNIQUEZERO):
            with self.subTest(op=op):
                self.sent.clear()
                item = self.item(op)
                asyncio.run(self.rn._process_item(item))
                self.assertFalse(item.is_done())
                self.rn._handle_rsp(self.response(opcode=RspOpcode.COMPDBID_RESP))
                self.assertTrue(item.is_done())
                self.assertEqual([channel for channel, _ in self.sent], ['txreq'])

    def test_stash_completion_orders(self):
        for op, responses in (
                (XactType.STASHONCEUNIQUE, [RspOpcode.COMP]),
                (XactType.STASHONCESEPUNIQUE, [RspOpcode.COMP, RspOpcode.STASH_DONE]),
                (XactType.STASHONCESEPSHARED, [RspOpcode.STASH_DONE, RspOpcode.COMP]),
                (XactType.STASHONCESEPUNIQUE, [RspOpcode.COMP_STASH_DONE])):
            with self.subTest(op=op, responses=responses):
                item = self.item(op)
                asyncio.run(self.rn._process_item(item))
                self.assertFalse(item.is_read())
                for index, response in enumerate(responses):
                    self.rn._handle_rsp(self.response(opcode=response))
                    self.assertEqual(item.is_done(), index == len(responses) - 1)
                self.assertFalse(item.data)

    def test_sn_split_and_zero_return_txnid(self):
        sn, sent = self.endpoint(ChiSnDriver, ChiConfig.dsu_e_sn(sn_dmt_enable=True))
        for op in (ReqOpcode.READ_NOSNP, ReqOpcode.READ_NOSNP_SEP):
            sent.clear()
            req = ReqFlit(self.widths, src_id=2, tgt_id=0, txn_id=17,
                           return_nid=4, return_txn_id=0, opcode=op,
                           addr=0x1000, size=6)
            asyncio.run(sn._serve(req))
            data = [DatFlit.unpack(self.widths, raw) for channel, raw in sent if channel == 'txdat']
            expected_opcode = 11 if op == ReqOpcode.READ_NOSNP_SEP else 4
            self.assertEqual([(flit.opcode, flit.txn_id, flit.dbid) for flit in data],
                             [(expected_opcode, 0, 17)] * 2)

    def test_hn_zero_and_stash_use_legal_wire_completion(self):
        cfg = ChiConfig.dsu_e_hn(hn_snoop_enable=False)
        hn, sent = self.endpoint(ChiHnDriver, cfg)
        for op in (ReqOpcode.WRITE_NOSNP_ZERO, ReqOpcode.STASH_ONCE_UNIQUE,
                   ReqOpcode.STASH_ONCE_SEP_UNIQUE, ReqOpcode.EVICT):
            sent.clear()
            hn.memory.write_line(0x1000, bytes([0xa5]) * 64)
            asyncio.run(hn._serve(HnXactContext(self.request(op=op), cfg)))
            self.assertTrue(sent)
            self.assertTrue(all(channel == 'txrsp' for channel, _ in sent))
            if op == ReqOpcode.WRITE_NOSNP_ZERO:
                self.assertEqual(hn.memory.read_line(0x1000), bytes(64))

    def test_checker_rejects_write_reuse_before_completion_response(self):
        checker = self.engine()
        req = self.request(ReqOpcode.WRITE_NOSNP_FULL)
        checker.write(('txreq', req))
        checker.write(('rxrsp', self.response(opcode=RspOpcode.DBID_RESP)))
        self.assertEqual(len(checker.active_records()), 1)
        checker.write(('txreq', req))
        self.assertIn('R1', {v['rule'] for v in checker.violations})

    def test_checker_rejects_wrong_ack_route_and_request_id(self):
        checker = self.engine()
        checker.write(('txreq', self.request(ack=1)))
        checker.write(('rxdat', self.data(0, opcode=DatOpcode.COMP_DATA)))
        checker.write(('txrsp', RspFlit(self.widths, opcode=RspOpcode.COMP_ACK,
                                       src_id=4, tgt_id=99, txn_id=3)))
        self.assertEqual({v['rule'] for v in checker.violations}, {'R5'})

    def test_checker_routes_include_requester_and_home_and_release_aliases(self):
        checker = self.engine()
        for src in (4, 8):
            checker.write(('txreq', self.request(src=src, ack=1)))
        for src in (4, 8):
            for dataid in (0, 2):
                flit = self.data(dataid, opcode=DatOpcode.COMP_DATA, dbid=0)
                flit.tgt_id = src
                checker.write(('rxdat', flit))
            checker.write(('txrsp', RspFlit(self.widths, opcode=RspOpcode.COMP_ACK,
                                           src_id=src, tgt_id=2, txn_id=0)))
        self.assertFalse(checker.active_records())
        self.assertFalse(checker._dbid_alias)
        self.assertEqual(checker.error_count, 0, checker.violations)

    def test_checker_reports_request_before_link_activation(self):
        checker = ProtocolRuleEngine()
        checker.write(('txreq', self.request()))
        self.assertEqual({v['rule'] for v in checker.violations}, {'R6'})
        checker.reset()
        self.assertFalse(checker.active_records())
        self.assertFalse(checker._dbid_alias)

    def test_monitor_matches_concurrent_writes_by_requester_and_dbid(self):
        monitor = ChiMonitor('review_writes', None, self.cfg, SimpleNamespace(side='hn'))
        monitor.logger = logging.Logger('protocol_monitor', level=logging.CRITICAL)
        for src in (4, 8):
            monitor._record_req(self.request(ReqOpcode.WRITE_NOSNP_FULL, src=src))
            response = self.response(opcode=RspOpcode.COMPDBID_RESP)
            response.tgt_id = src
            monitor._record_rsp(response)
        for src in (8, 4):
            for dataid in (0, 2):
                monitor._record_dat('rxdat', DatFlit(
                    self.widths, src_id=src, tgt_id=2, txn_id=9,
                    opcode=DatOpcode.NON_COPY_BACK_WR_DATA, data_id=dataid))
            self.assertTrue(monitor._xacts[(src, 3)].done.is_set())
        self.assertFalse(monitor.active_records())
        self.assertEqual(monitor.completed_count, 2)

    def test_zero_write_requires_dbid_response_as_well_as_comp(self):
        checker = self.engine()
        monitor = ChiMonitor('review_zero_grant', None, self.cfg, SimpleNamespace(side='rn'))
        monitor.logger = logging.Logger('protocol_monitor', level=logging.CRITICAL)
        req = self.request(ReqOpcode.WRITE_NOSNP_ZERO)
        checker.write(('txreq', req))
        monitor._record_req(req)
        comp = self.response(opcode=RspOpcode.COMP)
        checker.write(('rxrsp', comp))
        monitor._record_rsp(comp)
        self.assertEqual(len(checker.active_records()), 1)
        self.assertEqual(len(monitor.active_records()), 1)
        grant = self.response(opcode=RspOpcode.DBID_RESP)
        checker.write(('rxrsp', grant))
        monitor._record_rsp(grant)
        self.assertFalse(checker.active_records())
        self.assertFalse(monitor.active_records())


if __name__ == '__main__':
    unittest.main()
