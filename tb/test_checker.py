#!/usr/bin/env python3
"""ChiProtocolChecker 规则敏感性单元测试（纯 Python，无需仿真）.

对每条规则喂合法序列（必须零违规）与注错序列（必须精确命中该规则），
保证检查器不是摆设。
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pyvip_chi import ChiConfig
from pyvip_chi.checker import ProtocolRuleEngine
from pyvip_chi.flit import DatFlit, ReqFlit, RspFlit, SnpFlit
from pyvip_chi.types import DatOpcode, ReqOpcode, RspOpcode, SnpOpcode

W = ChiConfig.dsu_e_rn().widths


def mk_checker():
    c = ProtocolRuleEngine(is_rn_side=True)
    c._link_up = True
    return c


def rules_hit(c):
    return {v["rule"] for v in c.violations}


def req(txn=1, op=ReqOpcode.READ_NOSNP, **kw):
    return ReqFlit(W, src_id=4, tgt_id=2, txn_id=txn, opcode=op, addr=0x1000,
                   size=6, **kw)


def rsp(txn=1, op=RspOpcode.COMPDBID_RESP, dbid=9, src=2, **kw):
    return RspFlit(W, src_id=src, tgt_id=4, txn_id=txn, opcode=op, dbid=dbid, **kw)


def dat(txn=9, op=DatOpcode.NON_COPY_BACK_WR_DATA, data_id=0, be=0xFFFFFFFF, **kw):
    return DatFlit(W, src_id=kw.pop("src_id", 4), tgt_id=kw.pop("tgt_id", 2),
                   txn_id=txn, opcode=op, data_id=data_id,
                   be=be, data=0, **kw)


def snp(txn=7, op=SnpOpcode.SNP_UNIQUE):
    return SnpFlit(W, src_id=2, txn_id=txn, opcode=op, addr=0x1000 >> 3, tgt_id=4)


def test_r1_expack():
    ok = mk_checker(); ok.write(("txreq", req(op=ReqOpcode.READ_SHARED, exp_comp_ack=1)))
    assert ok.error_count == 0
    bad = mk_checker(); bad.write(("txreq", req(op=ReqOpcode.EVICT, exp_comp_ack=1)))
    assert rules_hit(bad) == {"R1"}, bad.violations


def test_r1_stash_fields():
    ok = mk_checker(); ok.write(("txreq", req(op=ReqOpcode.STASH_ONCE_UNIQUE, stash_nid_valid=1, mem_attr=13, snp_attr=1)))
    assert ok.error_count == 0
    bad = mk_checker(); bad.write(("txreq", req(op=ReqOpcode.READ_SHARED, stash_nid_valid=1)))
    assert rules_hit(bad) == {"R1"}
    bad2 = mk_checker(); bad2.write(("txreq", req(op=ReqOpcode.STASH_ONCE_UNIQUE, mem_attr=13, snp_attr=1)))
    assert bad2.error_count == 0  # StashNID is optional for a stash hint.


def test_r1_live_txn_reuse():
    c = mk_checker()
    c.write(("txreq", req(txn=5)))
    c.write(("txreq", req(txn=5)))
    assert rules_hit(c) == {"R1"}


def test_r2_write_data_dbid_identity():
    ok = mk_checker()
    ok.write(("txreq", req(txn=3, op=ReqOpcode.WRITE_NOSNP_FULL)))
    ok.write(("rxrsp", rsp(txn=3, dbid=11)))
    ok.write(("txdat", dat(txn=11, data_id=0)))
    ok.write(("txdat", dat(txn=11, data_id=2)))
    assert ok.error_count == 0, ok.violations
    bad = mk_checker()   # 写数据 TxnID 用了原请求 TxnID 而不是 DBID
    bad.write(("txreq", req(txn=3, op=ReqOpcode.WRITE_NOSNP_FULL)))
    bad.write(("rxrsp", rsp(txn=3, dbid=11)))
    bad.write(("txdat", dat(txn=3)))
    assert rules_hit(bad) == {"R2"}, bad.violations
    early = mk_checker()  # 数据先于 DBID 授予
    early.write(("txreq", req(txn=3, op=ReqOpcode.WRITE_NOSNP_FULL)))
    early.write(("rxrsp", rsp(txn=3, dbid=11)))
    t = early._dbid_alias[(4, 2, 11)]
    early._tracks[t].has_dbid_grant = False
    early.write(("txdat", dat(txn=11)))
    assert rules_hit(early) == {"R2"}


def test_r3_read_dataid_legality():
    ok = mk_checker()
    ok.write(("txreq", req(txn=2, op=ReqOpcode.READ_NOSNP)))       # 64B @0x1000
    ok.write(("rxdat", dat(txn=2, op=DatOpcode.COMP_DATA, src_id=2, tgt_id=4, home_nid=2, data_id=0)))
    ok.write(("rxdat", dat(txn=2, op=DatOpcode.COMP_DATA, src_id=2, tgt_id=4, home_nid=2, data_id=2)))
    assert ok.error_count == 0, ok.violations
    bad = mk_checker()   # 64B 读却给了 DataID=1（非法集）
    bad.write(("txreq", req(txn=2, op=ReqOpcode.READ_NOSNP)))
    bad.write(("rxdat", dat(txn=2, op=DatOpcode.COMP_DATA, src_id=2, tgt_id=4, home_nid=2, data_id=1)))
    assert rules_hit(bad) == {"R3"}
    dup = mk_checker()   # 重复 DataID
    dup.write(("txreq", req(txn=2, op=ReqOpcode.READ_NOSNP)))
    dup.write(("rxdat", dat(txn=2, op=DatOpcode.COMP_DATA, src_id=2, tgt_id=4, home_nid=2, data_id=0)))
    dup.write(("rxdat", dat(txn=2, op=DatOpcode.COMP_DATA, src_id=2, tgt_id=4, home_nid=2, data_id=0)))
    assert rules_hit(dup) == {"R3"}


def test_r4_snoop_resp_contract():
    ok = mk_checker()
    ok.write(("rxsnp", snp(txn=7, op=SnpOpcode.SNP_UNIQUE)))
    ok.write(("txrsp", RspFlit(W, src_id=4, tgt_id=2, txn_id=7,
                               opcode=RspOpcode.SNP_RESP, resp=0)))   # I
    assert ok.error_count == 0, ok.violations
    bad = mk_checker()   # 失效 snoop 却报 Unique
    bad.write(("rxsnp", snp(txn=7, op=SnpOpcode.SNP_UNIQUE)))
    bad.write(("txrsp", RspFlit(W, src_id=4, tgt_id=2, txn_id=7,
                                opcode=RspOpcode.SNP_RESP, resp=0b010)))
    assert rules_hit(bad) == {"R4"}
    nsd = mk_checker()   # NotSharedDirty 保留 SharedDirty
    nsd.write(("rxsnp", snp(txn=8, op=SnpOpcode.SNP_NOT_SHARED_DIRTY)))
    nsd.write(("txrsp", RspFlit(W, src_id=4, tgt_id=2, txn_id=8,
                                opcode=RspOpcode.SNP_RESP, resp=0b011)))
    assert rules_hit(nsd) == {"R4"}


def test_r4_snp_resp_data_contract():
    ok = mk_checker()
    ok.write(("rxsnp", snp(txn=7, op=SnpOpcode.SNP_UNIQUE)))
    ok.write(("txdat", dat(txn=7, op=DatOpcode.SNP_RESP_DATA, data_id=0, be=0xFFFFFFFF)))
    ok.write(("txdat", dat(txn=7, op=DatOpcode.SNP_RESP_DATA, data_id=2, be=0xFFFFFFFF)))
    assert ok.error_count == 0, ok.violations
    bad = mk_checker()   # 失效 snoop + 带数据响应报非 I 族
    bad.write(("rxsnp", snp(txn=7, op=SnpOpcode.SNP_UNIQUE)))
    bad.write(("txdat", dat(txn=7, op=DatOpcode.SNP_RESP_DATA, data_id=0,
                            be=0xFFFFFFFF, resp=0b011)))
    assert rules_hit(bad) == {"R4"}, bad.violations
    be_bad = mk_checker()  # SnpRespData BE 非全 1
    be_bad.write(("rxsnp", snp(txn=7, op=SnpOpcode.SNP_UNIQUE)))
    be_bad.write(("txdat", dat(txn=7, op=DatOpcode.SNP_RESP_DATA, data_id=0,
                               be=0x0, resp=0b100)))
    assert rules_hit(be_bad) == {"R4"}


def test_r5_compack_routing():
    ok = mk_checker()
    ok.write(("txreq", req(txn=3, op=ReqOpcode.CLEAN_UNIQUE, exp_comp_ack=1)))
    ok.write(("rxrsp", rsp(txn=3, op=RspOpcode.COMP, dbid=0, src=2)))
    ok.write(("txrsp", RspFlit(W, src_id=4, tgt_id=2, txn_id=0,
                               opcode=RspOpcode.COMP_ACK)))
    assert ok.error_count == 0, ok.violations
    bad = mk_checker()   # CompAck TxnID 既非 DBID 也非在途请求
    bad.write(("txrsp", RspFlit(W, src_id=4, tgt_id=2, txn_id=99,
                                opcode=RspOpcode.COMP_ACK)))
    assert rules_hit(bad) == {"R5"}


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"{t.__name__}: PASS")
    print(f"\n{len(tests)} checker rule tests PASS")


if __name__ == "__main__":
    main()
