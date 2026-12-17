"""Validate metadata overrides before any transaction ID or wire mutation."""
import asyncio
import itertools
import logging
from types import SimpleNamespace
import unittest

from pyvip_chi import ChiConfig, ChiRnItem, XactType
from pyvip_chi.flit import ReqFlit
from pyvip_chi.rn_driver import ChiRnDriver


class MetadataControls(unittest.TestCase):
    serial = itertools.count()

    def endpoint(self, cfg=None):
        cfg = cfg or ChiConfig.dsu_e_rn(node_id=4, peer_node_id=2)
        rn = ChiRnDriver(f'metadata_unit_{next(self.serial)}', None, cfg, None)
        rn.logger = logging.Logger('metadata_unit', level=logging.CRITICAL)
        sent = []
        rn.link = SimpleNamespace(send=lambda channel, raw: sent.append((channel, raw)))
        item = ChiRnItem(cfg=cfg)
        item.xact_type = XactType.PREFETCHTGT
        item.addr = 0x8000
        return rn, item, sent

    def test_defaults_and_overrides_in_both_profiles(self):
        for cfg in (ChiConfig.rn(node_id=4), ChiConfig.dsu_e_rn(node_id=8)):
            for nid in (None, 0, 7, (1 << cfg.node_id_width)-1):
                with self.subTest(profile=cfg.flit_profile, return_nid=nid):
                    rn, item, sent = self.endpoint(cfg)
                    item.return_nid, item.trace_tag = nid, 1
                    asyncio.run(rn._process_item(item))
                    self.assertEqual(len(sent), 1)
                    req = ReqFlit.unpack(cfg.widths, sent[0][1])
                    self.assertEqual((req.return_nid, req.trace_tag, req.stash_nid_valid),
                                     (cfg.node_id if nid is None else nid, 1, 0))
                    self.assertTrue(item.is_done())

    def test_invalid_override_has_no_side_effect(self):
        for name, values in (('trace_tag', (-1, 2, 0.5, '1')),
                             ('return_nid', (-1, 2048, 1.5, '0'))):
            for value in values:
                with self.subTest(field=name, value=value):
                    rn, item, sent = self.endpoint()
                    setattr(item, name, value)
                    with self.assertRaises(ValueError):
                        asyncio.run(rn._process_item(item))
                    self.assertFalse(sent)
                    self.assertFalse(rn.contexts)
                    self.assertFalse(rn._txn_used)

    def test_stash_slot_preserved_and_conflict_rejected(self):
        for conflict in (False, True):
            rn, item, sent = self.endpoint()
            item.xact_type = XactType.STASHONCESHARED
            item.stash_nid, item.stash_lpid, item.stash_lpid_valid = 0, 31, True
            item.trace_tag = 1
            if conflict:
                item.return_nid = 0
                with self.assertRaisesRegex(ValueError, 'StashNID'):
                    asyncio.run(rn._process_item(item))
                self.assertFalse(sent)
                self.assertFalse(rn._txn_used)
            else:
                asyncio.run(rn._process_item(item))
                req = ReqFlit.unpack(rn.cfg.widths, sent[0][1])
                self.assertEqual((req.return_nid, req.stash_nid_valid, req.return_txn_id,
                                  req.trace_tag), (0, 1, 63, 1))


if __name__ == '__main__':
    unittest.main()
