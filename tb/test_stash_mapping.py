"""Spec-based mapping sensitivity and legal StashOnce stimulus prerequisites."""
import asyncio
import unittest
from pathlib import Path
from pyvip_chi import ChiConfig, ChiRnItem, XactType
from pyvip_chi.types import MemAttr, RespState
from pyvip_chi.rn_driver import ChiRnDriver
from pyvip_chi.checker import ProtocolRuleEngine
from pyvip_chi.flit import ReqFlit


has_hnf_mapping = (Path(__file__).resolve().parents[1] / "cmn_hnf_diff" / "stash_mapping.py").is_file()
if has_hnf_mapping:
    from cmn_hnf_diff.stash_mapping import check_unique_mapping


@unittest.skipUnless(has_hnf_mapping, "Requires the local CMN HNF mapping checker")
class StashMappingTests(unittest.TestCase):
    def observation(self, opcode, state='I', after=None):
        data = None if state=='I' else '1234'
        return dict(opcode=opcode, before=state, after=after or state,
                    data_before=data, data_after=data)

    def test_expected_hint_preserves_each_state(self):
        for state in ('I','SC','UC','UD','SD'):
            check_unique_mapping(self.observation(0xb,state))

    def test_cold_invalidating_substitutions_have_identical_transition(self):
        for opcode in (5,6):
            check_unique_mapping(self.observation(opcode))

    def test_valid_line_substitution_not_unconditionally_accepted(self):
        for opcode in (5,6):
            for state in ('SC','UC','UD','SD'):
                with self.subTest(opcode=opcode,state=state), self.assertRaises(AssertionError):
                    check_unique_mapping(self.observation(opcode,state,'I'))

    def test_wrong_hint_and_unexpected_state_mutation_fail(self):
        for observation in (self.observation(12),self.observation(0xb,'UC','I'),self.observation(5,'I','UC')):
            with self.assertRaises(AssertionError): check_unique_mapping(observation)

    def test_data_mutation_fails_even_if_state_preserved(self):
        observation=self.observation(0xb,'UC');observation['data_after']='4321'
        with self.assertRaises(AssertionError): check_unique_mapping(observation)


class StashRequestTests(unittest.TestCase):
    def test_cacheable_memattr_requires_ewa(self):
        self.assertEqual(MemAttr.cacheable(False),5)
        self.assertEqual(MemAttr.cacheable(True),13)
        for op in (XactType.STASHONCESHARED,XactType.STASHONCEUNIQUE):
            item=ChiRnItem();item.xact_type=op
            self.assertEqual(item.resolved_mem_attr(),13)

    def test_wire_stash_attributes_checked_independently(self):
        for memattr in (4,12,5,13):
            c=ProtocolRuleEngine();c._link_up=True
            c.write(('txreq',ReqFlit(ChiConfig.dsu_e_rn().widths,opcode=0x23,src_id=4,tgt_id=2,
                                  mem_attr=memattr,snp_attr=1,size=6)))
            self.assertEqual(c.error_count, int(memattr in (4,12)),c.violations)

    def test_stash_requester_cached_copy_rejected_before_allocation(self):
        cfg=ChiConfig.dsu_e_rn()
        rn=ChiRnDriver('stash_precondition',None,cfg,None)
        item=ChiRnItem(cfg=cfg);item.xact_type=XactType.STASHONCEUNIQUE;item.addr=0x8000
        for state in (RespState.SC,RespState.UC,RespState.UD,RespState.SD):
            rn.cache.update(item.addr,state,bytes(64))
            with self.assertRaisesRegex(ValueError,'must not hold'):
                asyncio.run(rn._process_item(item))
        self.assertFalse(rn.contexts)


if __name__=='__main__': unittest.main()
