"""Replay paired PL acceptance traces through physical VCS CHI pins."""
import json
import os
from pathlib import Path
import cocotb
from cocotb.clock import Clock
from cocotb.triggers import FallingEdge, RisingEdge, ReadOnly, Timer
from pyvip_chi import ChiBus, ChiConfig
from pyvip_chi.checker import ChiProtocolChecker
from pyvip_chi.monitor import ChiMonitor
from run_probes import catalog, EXPECTED_RULES


async def physical_replay(dut, trace, tag, parity=True):
    dut.aclk.value=0;dut.areset_n.value=0;dut.reg_slice_en.value=0
    rn=ChiBus.from_entity(dut,'chi_rn_',side='rn')
    hn=ChiBus.from_entity(dut,'chi_hn_',side='hn')
    for bus in (rn,hn):
        bus.write('txsactive',1);bus.write('txlinkactivereq',0);bus.write('rxlinkactiveack',0)
        for ch in bus.channels():
            if ch.startswith('tx'):
                for suffix in ('flit','flitv','flitpend'):bus.write(ch+suffix,0)
            else:bus.write(ch+'lcrdv',0)
    cfg=ChiConfig.dsu_e_rn(datacheck_type='ODD_PARITY' if parity else 'NOT_SUPPORTED')
    mon=ChiMonitor('pl_mon_'+tag,None,cfg,rn)
    checker=ChiProtocolChecker('pl_checker_'+tag,None).attach(mon)
    tasks=[cocotb.start_soon(mon._channel_loop(ch)) for ch in rn.channels()]
    clock=cocotb.start_soon(Clock(dut.aclk,4,unit='ns').start())
    samples=[]

    async def tick(values=None, observe=None):
        await FallingEdge(dut.aclk)
        for key,value in (values or {}).items():getattr(dut,key).value=value
        await RisingEdge(dut.aclk);await ReadOnly()
        if observe:
            channel,flit=observe
            assert int(rn[channel+'flitv'].value)==1
            raw=int(rn[channel+'flit'].value)
            assert raw==flit.pack(),(channel,raw,flit.pack())
            samples.append(dict(channel=channel,packed_hex=f'{raw:x}',
                                monitor_errors=mon.error_count,checker_errors=checker.error_count))
        await Timer(1,unit='ps')
    try:
        await tick();await tick()
        await tick(dict(areset_n=1,chi_rn_txlinkactivereq=1,chi_hn_txlinkactivereq=1))
        await tick(dict(chi_rn_rxlinkactiveack=1,chi_hn_rxlinkactiveack=1))
        for channel,flit in trace:
            if channel.startswith('tx'):
                sender='chi_rn_'+channel
                credit='chi_hn_rx'+channel[2:]+'lcrdv'
            else:
                sender='chi_hn_tx'+channel[2:]
                credit='chi_rn_'+channel+'lcrdv'
            await tick({sender+'flitpend':1,credit:1})
            await tick({sender+'flitv':1,sender+'flit':flit.pack(),credit:0},(channel,flit))
            await tick({sender+'flitv':0,sender+'flitpend':0})
        await tick()
        return dict(errors=checker.error_count,violations=checker.violations,
                    outstanding=len(checker.active_records()),monitor_errors=mon.error_count,
                    monitor_outstanding=len(mon.active_records()),link_violations=mon.violations,
                    physical_flits=len(samples),samples=samples)
    finally:
        for task in tasks:task.cancel()
        clock.cancel()


@cocotb.test()
@cocotb.parametrize(case_id=[c['id'] for c in catalog()])
async def pl_acceptance(dut,case_id):
    case=next(c for c in catalog() if c['id']==case_id)
    parity=case['applicability']!='datacheck_NOT_SUPPORTED'
    baseline=await physical_replay(dut,case['baseline'],case_id+'_baseline',parity)
    baseline_ok=not any(baseline[k] for k in ('errors','outstanding','monitor_errors','monitor_outstanding'))
    assert baseline_ok,(case_id,'legal baseline',baseline)
    actual=await physical_replay(dut,case['variant'],case_id+'_variant',parity)
    rules={v['rule'] for v in actual['violations']}
    if case['expected_legal']:
        accepted=not any(actual[k] for k in ('errors','outstanding','monitor_errors','monitor_outstanding'))
    else:
        accepted=EXPECTED_RULES[case_id] in rules and 'checker-internal' not in rules and not actual['link_violations']
    result=dict(id=case_id,title=case['title'],expected_legal=case['expected_legal'],
                expected_rule=EXPECTED_RULES.get(case_id),acceptance_pass=accepted,
                baseline=baseline,actual=actual,vendor_runtime='NOT_RUN',
                datacheck_type='ODD_PARITY' if parity else 'NOT_SUPPORTED')
    out=Path(os.environ['PARITY_PL_OUT']);out.mkdir(parents=True,exist_ok=True)
    (out/(case_id+'.json')).write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    assert accepted,result
