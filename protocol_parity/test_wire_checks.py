"""Drive physical violations and legal boundaries into pyVIP on VCS."""
import json
import os
from pathlib import Path
import cocotb
from cocotb.clock import Clock
from cocotb.triggers import FallingEdge, RisingEdge, ReadOnly, Timer
from pyvip_chi import ChiBus, ChiConfig
from pyvip_chi.monitor import ChiMonitor
from pyvip_chi.checker import ChiProtocolChecker
from pyvip_chi.flit import ReqFlit
from pyvip_chi.types import ReqOpcode

CASES = [
    ('WL-00', 'legal', 'rn', 'txreq', True, [262, 269, 342]),
    ('WL-01', 'same_cycle_credit', 'rn', 'txreq', False, [263]),
    ('WL-02', 'rx_no_credit', 'hn', 'rxreq', False, [262]),
    ('WL-03', 'before_ack', 'rn', 'txreq', False, [342]),
    ('WL-04', 'during_reset', 'rn', 'txreq', False, [358]),
    ('WL-05', 'unknown_payload', 'rn', 'rxrsp', False, [363]),
    ('WL-06', 'credit_overflow', 'rn', 'txreq', False, [345]),
    ('WL-07', 'no_pend', 'rn', 'txreq', False, [269]),
    ('WL-08', 'tx_no_credit', 'rn', 'txreq', False, [262]),
    ('WL-09', 'activate_credit', 'rn', 'txreq', True, [263,342]),
    ('WL-10', 'deactivate_flit', 'rn', 'txreq', True, [342]),
    ('WL-11', 'credit_maximum', 'rn', 'txreq', True, [345]),
    ('WL-12', 'reset_credit', 'rn', 'txreq', True, [358]),
    ('WL-13', 'simultaneous_return', 'rn', 'txreq', True, [263]),
    ('WL-14', 'unknown_payload_z', 'rn', 'rxrsp', False, [363]),
]

EXPECTED_RULES = {'same_cycle_credit':'L1_CREDIT','rx_no_credit':'L1_CREDIT',
    'before_ack':'L3_STATE','during_reset':'L4_RESET','unknown_payload':'L5_UNKNOWN',
    'unknown_payload_z':'L5_UNKNOWN','credit_overflow':'L6_CREDIT_RANGE',
    'no_pend':'L2_PEND','tx_no_credit':'L1_CREDIT'}


@cocotb.test()
@cocotb.parametrize(case=CASES)
async def wire_checker_probe(dut, case):
    case_id, kind, side, channel, legal, lines = case
    dut.aclk.value=0; dut.areset_n.value=0; dut.reg_slice_en.value=0
    rn=ChiBus.from_entity(dut,'chi_rn_',side='rn')
    hn=ChiBus.from_entity(dut,'chi_hn_',side='hn')
    for bus in (rn,hn):
        bus.write('txsactive',1); bus.write('txlinkactivereq',0); bus.write('rxlinkactiveack',0)
        for ch in bus.channels():
            if ch.startswith('tx'):
                for field in ('flitv','flitpend','flit'):bus.write(ch+field,0)
            else:bus.write(ch+'lcrdv',0)
    cfg=ChiConfig.dsu_e_rn() if side=='rn' else ChiConfig.dsu_e_hn()
    bus=rn if side=='rn' else hn
    mon=ChiMonitor('monitor_'+case_id,None,cfg,bus)
    checker=ChiProtocolChecker('checker_'+case_id,None).attach(mon)
    task=cocotb.start_soon(mon._channel_loop(channel))
    clk=cocotb.start_soon(Clock(dut.aclk,4,unit='ns').start())
    rows=[]

    async def tick(**values):
        await FallingEdge(dut.aclk)
        for signal,value in values.items():getattr(dut,signal).value=value
        await RisingEdge(dut.aclk); await ReadOnly()
        row=dict(cycle=len(rows),reset=str(dut.areset_n.value),
                 flitv=str(bus[channel+'flitv'].value),pend=str(bus[channel+'flitpend'].value),
                 credit=str(bus[channel+'lcrdv'].value),payload=str(bus[channel+'flit'].value),
                 txreq=str(bus.txlinkactivereq.value),txack=str(bus.txlinkactiveack.value),
                 rxreq=str(bus.rxlinkactivereq.value),rxack=str(bus.rxlinkactiveack.value))
        rows.append(row);await Timer(1,unit='ps')

    try:
        await tick();await tick()
        await tick(areset_n=1,chi_rn_txlinkactivereq=1,chi_hn_txlinkactivereq=1)
        if kind=='activate_credit':
            await tick(chi_hn_rxreqlcrdv=1)
            await tick(chi_hn_rxreqlcrdv=0)
        await tick(chi_rn_rxlinkactiveack=1,
                   chi_hn_rxlinkactiveack=int(kind!='before_ack'))
        payload=ReqFlit(cfg.widths,opcode=ReqOpcode.PREFETCH_TGT,src_id=4,tgt_id=2,
                        txn_id=1,addr=0x1000,size=6,mem_attr=13,snp_attr=1,allow_retry=1).pack()
        tx='chi_rn_txreq'; credit='chi_hn_rxreqlcrdv'
        if kind in ('unknown_payload','unknown_payload_z'):
            await tick(chi_rn_rxrsplcrdv=1,chi_hn_txrspflitpend=1)
            unknown='X' if kind=='unknown_payload' else 'Z'
            await tick(chi_rn_rxrsplcrdv=0,chi_hn_txrspflitv=1,chi_hn_txrspflit=unknown*75)
            await tick(chi_hn_txrspflitv=0,chi_hn_txrspflitpend=0)
            assert any(r['flitv']=='1' and unknown.lower() in r['payload'].lower() for r in rows)
        elif kind in ('credit_overflow','credit_maximum'):
            count=16 if kind=='credit_overflow' else 15
            for _ in range(count):await tick(**{credit:1})
            await tick(**{credit:0})
            assert sum(r['credit']=='1' for r in rows)==count
        else:
            if kind=='reset_credit':
                await tick(**{credit:1})
                await tick(areset_n=0,chi_rn_txlinkactivereq=0,chi_hn_txlinkactivereq=0,
                           chi_rn_rxlinkactiveack=0,chi_hn_rxlinkactiveack=0,**{credit:0})
                await tick(areset_n=1,chi_rn_txlinkactivereq=1,chi_hn_txlinkactivereq=1)
                await tick(chi_rn_rxlinkactiveack=1,chi_hn_rxlinkactiveack=1)
            precredit=kind not in ('same_cycle_credit','rx_no_credit','tx_no_credit','activate_credit')
            values={credit:int(precredit),tx+'flitpend':int(kind!='no_pend')}
            if kind=='during_reset':values['areset_n']=0
            await tick(**values)
            values={credit:int(kind in ('same_cycle_credit','simultaneous_return')),tx+'flitv':1,tx+'flit':payload}
            if kind=='deactivate_flit':values['chi_rn_txlinkactivereq']=0
            await tick(**values)
            await tick(**{credit:0,tx+'flitv':0,tx+'flitpend':0})
            if kind=='deactivate_flit':await tick(chi_hn_rxlinkactiveack=0)
            sent=[r for r in rows if r['flitv']=='1'];assert len(sent)==1
            if kind=='same_cycle_credit':
                assert sent[0]['credit']=='1' and not any(r['credit']=='1' for r in rows[:sent[0]['cycle']])
            if kind=='before_ack':assert sent[0]['txreq']=='1' and sent[0]['txack']=='0'
            if kind=='during_reset':assert sent[0]['reset']=='0'
            if kind in ('rx_no_credit','tx_no_credit'):assert not any(r['credit']=='1' for r in rows)
            if kind=='no_pend':assert all(r['pend']=='0' for r in rows)
        total=mon.error_count+checker.error_count
        observation=('ACCEPTED_LEGAL' if total==0 else 'FALSE_POSITIVE') if legal else ('MISSED' if total==0 else 'DETECTED')
        result=dict(id=case_id,kind=kind,side=side,channel=channel,expected_legal=legal,
                    vendor_catalog_lines=lines,vendor_runtime='BLOCKED_LICENSE',comparison='NOT_RUN',
                    observation=observation,monitor_errors=mon.error_count,checker_errors=checker.error_count,
                    checker_violations=checker.violations,checker_outstanding=len(checker.active_records()),
                    monitor_outstanding=len(mon.active_records()),monitor_violations=mon.violations,samples=rows)
        observed_rules={v['rule'] for v in mon.violations+checker.violations}
        result['expected_rule']=EXPECTED_RULES.get(kind)
        result['acceptance_pass']=(total==0) if legal else EXPECTED_RULES[kind] in observed_rules
        out=Path(os.environ['PARITY_WIRE_OUT']);out.mkdir(parents=True,exist_ok=True)
        (out/(case_id+'.json')).write_text(json.dumps(result,indent=2)+'\n')
        assert result['acceptance_pass'],result
    finally:
        task.cancel();clk.cancel()
