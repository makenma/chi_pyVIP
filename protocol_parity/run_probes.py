#!/usr/bin/env python3
"""Acceptance probes for passive rules; never call this AMBA runtime parity.

Each mutation is paired with an otherwise identical legal trace. Raw packed
flits and decoded fields are retained for later replay through licensed AMBA VIP.
"""
import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pyvip_chi import ChiConfig
from pyvip_chi.checker import ProtocolRuleEngine
from pyvip_chi.flit import ReqFlit, RspFlit, DatFlit, SnpFlit
from pyvip_chi.types import ReqOpcode as Q, RspOpcode as R, DatOpcode as D, SnpOpcode as S

W = ChiConfig.dsu_e_rn().widths
FULL = (1 << 32) - 1
CATALOG = Path('/nfs/home/majunhong/synopsys/vip6/vip/svt/amba_svt/T-2022.06/doc/chi_protocol_check_list.txt')
EXPECTED_RULES = {
    **{f'PL-{n:02d}':'P_DATACHECK' for n in (1,2,3,29)},
    **{f'PL-{n:02d}':'P_CCID' for n in (4,19)},
    **{f'PL-{n:02d}':'P_RESP' for n in (5,7)},
    **{f'PL-{n:02d}':'P_RESPERR' for n in (6,22,24,25)},
    'PL-08':'P_BE',
    **{f'PL-{n:02d}':'P_MESSAGE' for n in (9,10,11,20)},
    'PL-12':'P_REQ','PL-13':'P_REQ','PL-33':'P_REQ','PL-15':'P_DCT_DATA','PL-16':'R4',
    'PL-31':'P_DCT_DATA','CTRL-02':'R3','CTRL-03':'R2','CTRL-04':'R4','CTRL-05':'R5',
}


def request(op=Q.READ_NOSNP, **kw):
    values = dict(src_id=4, tgt_id=2, txn_id=1, addr=0x1000, size=6,
                  mem_attr=1, allow_retry=1)
    values.update(kw)
    return ReqFlit(W, opcode=op, **values)


def response(op=R.COMPDBID_RESP, **kw):
    values = dict(src_id=2, tgt_id=4, txn_id=1, dbid=9)
    values.update(kw)
    return RspFlit(W, opcode=op, **values)


def data(op=D.COMP_DATA, **kw):
    # Zero data has odd parity 1 in each enabled lane; no VIP parity helper used.
    values = dict(src_id=2, tgt_id=4, txn_id=1, home_nid=2, dbid=9,
                  be=FULL, data=0, data_check=FULL, chunk_valid=3)
    values.update(kw)
    return DatFlit(W, opcode=op, **values)


def read(op=Q.READ_NOSNP, **kw):
    coherent = op != Q.READ_NOSNP
    req = request(op, **(dict(mem_attr=13, snp_attr=1, exp_comp_ack=1) if coherent else {}), **kw)
    resp = 2 if coherent else 0
    trace = [('txreq', req)]
    for half in (0, 2):
        trace.append(('rxdat', data(data_id=half, resp=resp, ccid=(req.addr >> 4) & 3)))
    if req.exp_comp_ack:
        trace.append(('txrsp', RspFlit(W, opcode=R.COMP_ACK, src_id=4, tgt_id=2, txn_id=9)))
    return trace


def write(op=Q.WRITE_NOSNP_FULL, addr=0x1000, size=6, be=FULL):
    trace = [('txreq', request(op, addr=addr, size=size)), ('rxrsp', response())]
    ids = (0, 2) if size == 6 else ((addr >> 5) * 2 & 2,)
    for half in ids:
        trace.append(('txdat', data(D.NON_COPY_BACK_WR_DATA, src_id=4, tgt_id=2,
                     txn_id=9, home_nid=0, data_id=half, ccid=(addr >> 4) & 3,
                     be=be, data_check=FULL)))
    return trace


def snoop(data_return=True):
    trace = [('rxsnp', SnpFlit(W, opcode=S.SNP_UNIQUE, src_id=2, tgt_id=4,
                             txn_id=7, addr=0x1000 >> 3))]
    if data_return:
        trace += [('txdat', data(D.SNP_RESP_DATA, src_id=4, tgt_id=2, txn_id=7,
                                resp=0, dbid=0, data_id=i)) for i in (0, 2)]
    else:
        trace.append(('txrsp', RspFlit(W, opcode=R.SNP_RESP, src_id=4,
                                     tgt_id=2, txn_id=7, resp=0)))
    return trace


def dct():
    trace = [('rxsnp', SnpFlit(W, opcode=S.SNP_SHARED_FWD, src_id=2, tgt_id=4,
                             txn_id=7, addr=0x1000 >> 3, fwd_nid=8, fwd_txn_id=10,
                             ret_to_src=1, do_not_go_to_sd=1))]
    trace += [('txdat', data(D.SNP_RESP_DATA_FWD, src_id=4, tgt_id=2, txn_id=7,
                            resp=1, fwd_state=1, dbid=0, data_id=i)) for i in (0, 2)]
    trace += [('txdat', data(D.COMP_DATA, src_id=4, tgt_id=8, txn_id=10,
                            home_nid=2, dbid=7, resp=1, data_id=i)) for i in (0, 2)]
    return trace


def change(trace, indexes, **fields):
    trace = copy.deepcopy(trace)
    for index in indexes:
        for key, value in fields.items():
            setattr(trace[index][1], key, value)
    return trace


def catalog():
    rows = []
    def add(name, title, lines, baseline, variant, legal=False, kind='gap', scope='node_enabled'):
        rows.append(dict(id=name, title=title, vendor_catalog_lines=lines,
                         expected_legal=legal, kind=kind, applicability=scope,
                         baseline=baseline, variant=variant))
    wr, rd, sn = write(), read(), snoop()
    add('PL-01', '写数据奇校验翻转', [14], wr, change(wr, [2], data_check=FULL ^ 1), scope='requires_datacheck_ODD_PARITY')
    add('PL-02', '读数据奇校验翻转', [36], rd, change(rd, [1], data_check=FULL ^ 1), scope='requires_datacheck_ODD_PARITY')
    add('PL-03', 'snoop数据奇校验翻转', [80], sn, change(sn, [1], data_check=FULL ^ 1), scope='requires_datacheck_ODD_PARITY')
    cc = write(addr=0x1018)
    add('PL-04', '写数据CCID与请求Addr[5:4]不符', [37], cc, change(cc, [2, 3], ccid=0))
    add('PL-05', 'ReadUnique错误授予SharedClean', [157], read(Q.READ_UNIQUE), change(read(Q.READ_UNIQUE), [1, 2], resp=1))
    add('PL-06', '非Exclusive读收到EXOK', [33], rd, change(rd, [1, 2], resp_err=1))
    add('PL-07', '同一数据消息两拍Resp不一致', [39], read(Q.READ_UNIQUE), change(read(Q.READ_UNIQUE), [2], resp=6))
    partial = write(Q.WRITE_NOSNP_PTL, addr=0x1008, size=3, be=0xff00)
    add('PL-08', '写BE越出Size定义的有效窗口', [18], partial, change(partial, [2], be=0xff01))
    add('PL-09', 'WriteNoSnp错误使用CopyBackWrData', [12, 94], wr, change(wr, [2, 3], opcode=D.COPY_BACK_WR_DATA))
    extra_comp = copy.deepcopy(rd)
    extra_comp.insert(1, ('rxrsp', response(R.COMP)))
    add('PL-10', 'ReadNoSnp收到额外独立Comp后仍收CompData', [31, 30], rd, extra_comp)
    dbid = [('txreq', request(Q.WRITE_NOSNP_FULL)), ('rxrsp', response(R.DBID_RESP)), *copy.deepcopy(wr[2:]), ('rxrsp', response(R.COMP))]
    double = copy.deepcopy(dbid); double.insert(2, copy.deepcopy(double[1]))
    add('PL-11', '同一写请求重复DBIDResp', [30, 32], dbid, double)
    small_atomic = write(Q.ATOMIC_STORE, size=3, be=0xff)
    add('PL-12', 'AtomicStore非法64B操作数Size', [315], small_atomic, write(Q.ATOMIC_STORE))
    add('PL-13', 'Device与Cacheable同时置位', [326], rd, change(rd, [0], mem_attr=6))
    empty = write(Q.WRITE_NOSNP_PTL, be=0)
    add('PL-14', 'E.b允许无有效BE的数据块携带任意Poison', [81], empty, change(empty, [2], poison=1), legal=True, kind='revision_correction', scope='E.b 9.5 supersedes historical catalog wording')
    forward = dct(); mismatch = change(forward, [3, 4], data=3)  # byte parity unchanged (two set bits)
    add('PL-15', 'DCT发给HN与请求RN的数据不一致', [133], forward, mismatch)
    extra = copy.deepcopy(forward); extra.insert(3, ('txdat', data(D.COMP_DATA,
        src_id=4, tgt_id=8, txn_id=10, home_nid=2, dbid=7, resp=1, data_id=1)))
    add('PL-16', '256-bit DCT额外DataID=1', [9, 129], forward, extra)
    add('PL-17', '合法SnpRespData DERR被拒绝', [104], sn, change(sn, [1, 2], resp_err=2), legal=True, kind='false_positive')
    sn_rsp = snoop(False)
    add('PL-18', '合法SnpResp I+NDERR被拒绝', [104], sn_rsp, change(sn_rsp, [1], resp_err=3), legal=True, kind='false_positive')
    add('PL-19', '读数据CCID与请求Addr[5:4]不符', [37], rd, change(rd, [1, 2], ccid=1))
    add('PL-20', 'SnpResp与SnpRespData双重回复', [99, 95], sn, [*sn[:2], ('txrsp', RspFlit(W, opcode=R.SNP_RESP, src_id=4, tgt_id=2, txn_id=7, resp=0))])
    add('PL-21', '合法读数据OK/DERR混合', [39], read(Q.READ_UNIQUE), change(read(Q.READ_UNIQUE), [2], resp_err=2), legal=True, kind='boundary')
    add('PL-22', 'NDERR必须覆盖同一消息全部数据拍', [39], rd, change(rd,[2],resp_err=3))
    add('PL-23', '全NDERR读允许返回I状态并正常完成', [157], read(Q.READ_UNIQUE), change(read(Q.READ_UNIQUE),[1,2],resp_err=3,resp=0), legal=True, kind='boundary')
    add('PL-24', 'SnpResp不得返回EXOK', [104], sn_rsp, change(sn_rsp,[1],resp_err=1))
    add('PL-25', 'SnpRespData不得返回NDERR', [104], sn, change(sn,[1,2],resp_err=3))
    add('PL-26', 'Forwarding两路允许只有一路DERR', [125], forward, change(forward,[1,2],resp_err=2), legal=True, kind='boundary')
    add('PL-27', '合法8B写BE窗口及完整DAT奇校验', [18,14], partial, partial, legal=True, kind='boundary')
    add('PL-28', 'NOT_SUPPORTED配置忽略DataCheck', [14], wr, change(wr,[2],data_check=FULL^1), legal=True, kind='configuration', scope='datacheck_NOT_SUPPORTED')
    poisoned=change(wr,[2],poison=1)
    add('PL-29', 'Poison不能关闭已启用的DataCheck检查', [14], poisoned, change(poisoned,[2],data_check=FULL^1))
    add('PL-30', 'DCT直达先于HN回传且数据相同', [133], forward, [forward[0],*forward[3:],*forward[1:3]], legal=True, kind='boundary')
    reordered=[forward[0],*mismatch[3:],*forward[1:3]]
    add('PL-31', 'DCT直达先到仍须比较HN回传数据', [133], forward, reordered)
    atomic = [('txreq', request(Q.ATOMIC_COMPARE, addr=0x1028, size=4)),
              ('rxrsp', response(R.DBID_RESP)),
              ('txdat', data(D.NON_COPY_BACK_WR_DATA, src_id=4, tgt_id=2,
                            txn_id=9, home_nid=0, data_id=2, ccid=2, be=0xffff)),
              ('rxdat', data(data_id=2, ccid=2, be=0xff00))]
    add('PL-32', 'AtomicCompare按半Size对齐且CCID非零合法', [315,37], atomic, atomic, legal=True, kind='boundary')
    add('PL-33', 'AtomicCompare未按操作数对齐非法', [315], atomic, change(atomic,[0],addr=0x1024))
    add('CTRL-01', '合法读数据序列', [28], rd, rd, legal=True, kind='control')
    add('CTRL-02', '重复读DataID应被捕获', [7], rd, change(rd, [2], data_id=0), kind='control')
    add('CTRL-03', '写数据错误DBID应被捕获', [16, 19], wr, change(wr, [2], txn_id=88), kind='control')
    add('CTRL-04', '失效snoop保留Unique应被捕获', [111], sn, change(sn, [1, 2], resp=2), kind='control')
    add('CTRL-05', 'CompAck错误身份应被捕获', [72], read(Q.READ_UNIQUE), change(read(Q.READ_UNIQUE), [3], txn_id=88), kind='control')
    return rows


def serialize(trace):
    return [dict(index=i, channel=ch, packed_hex=f'{f.pack():x}',
                 fields={key:int(getattr(f,key)) for key in f._table})
            for i,(ch,f) in enumerate(trace)]


def replay(trace, check_datacheck=True):
    engine = ProtocolRuleEngine(check_datacheck=check_datacheck)
    engine._link_up = True  # PL-only test; physical link checks are separate.
    timeline = []
    for i,(channel,flit) in enumerate(trace):
        before = engine.error_count
        engine.write((channel,flit))
        timeline.append(dict(index=i, new_violations=engine.violations[before:]))
    return dict(errors=engine.error_count, violations=engine.violations,
                outstanding=len(engine.active_records()), timeline=timeline)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--out',type=Path,required=True)
    out=parser.parse_args().out.resolve();out.mkdir(parents=True,exist_ok=True)
    sources=list((ROOT/'pyvip_chi').glob('*.py'))+[Path(__file__).resolve(),CATALOG]
    fingerprint=lambda:{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    before=fingerprint(); results=[]; lines=CATALOG.read_text().splitlines()
    for case in catalog():
        parity=case['applicability']!='datacheck_NOT_SUPPORTED'
        baseline_trace=case.pop('baseline');baseline=replay(baseline_trace,parity);variant=case.pop('variant')
        assert baseline['errors']==0 and baseline['outstanding']==0,(case['id'],'invalid baseline',baseline)
        actual=replay(variant,parity); accepted=actual['errors']==0
        case['vendor_rules']=[lines[n-1].split()[0] for n in case['vendor_catalog_lines']]
        case.update(baseline_result=baseline,baseline_stimulus=serialize(baseline_trace),python_result=actual,stimulus=serialize(variant),
                    vendor_runtime='BLOCKED_LICENSE',comparison='NOT_RUN')
        if case['expected_legal']:
            case['observation']='ACCEPTED_LEGAL' if accepted else 'FALSE_POSITIVE'
        else:
            case['observation']='MISSED' if accepted else 'DETECTED'
        case['expected_rule']=EXPECTED_RULES.get(case['id'])
        rules={v['rule'] for v in actual['violations']}
        case['acceptance_pass']=(accepted and actual['outstanding']==0) if case['expected_legal'] else case['expected_rule'] in rules and 'checker-internal' not in rules
        results.append(case)
        print(case['id'],case['observation'],'errors='+str(actual['errors']),
              'outstanding='+str(actual['outstanding']),case['title'])
    assert fingerprint()==before,'source changed during probes'
    report=dict(scope='Python ProtocolRuleEngine repair acceptance vs documented rules; NOT live AMBA parity',
                vendor_runtime='BLOCKED_LICENSE',paired_vendor_passes=0,
                counts={k:sum(c['observation']==k for c in results) for k in ('MISSED','FALSE_POSITIVE','DETECTED','ACCEPTED_LEGAL')},
                acceptance_pass=all(c['acceptance_pass'] for c in results),
                sources=before,cases=results)
    (out/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps(report['counts']))
    if not report['acceptance_pass']:raise SystemExit(1)


if __name__=='__main__':main()
