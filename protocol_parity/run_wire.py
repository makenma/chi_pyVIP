#!/usr/bin/env python3
"""Run physical audit probes; XML success does not mean protocol parity."""
import argparse,hashlib,json,os,sys
from pathlib import Path
import xml.etree.ElementTree as ET
from cocotb_tools.runner import get_runner
ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True)
out=p.parse_args().out.resolve();out.mkdir(parents=True,exist_ok=True)
os.environ['PYTHONPATH']=os.pathsep.join([str(ROOT),str(ROOT/'protocol_parity')])
sys.path[:0]=[str(ROOT),str(ROOT/'protocol_parity')]
sources=list((ROOT/'pyvip_chi').glob('*.py'))+[ROOT/'tb/chi_vip_top.sv',ROOT/'protocol_parity/test_wire_checks.py',Path(__file__).resolve()]
fingerprint=lambda:{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
before=fingerprint();(out/'source_manifest.json').write_text(json.dumps(before,indent=2)+'\n')
r=get_runner('vcs');r.build(sources=[ROOT/'tb/chi_vip_top.sv'],hdl_toplevel='chi_vip_top',
                          build_dir=out/'build',build_args=['-timescale=1ns/1ps'],always=True)
xml=r.test(test_module='test_wire_checks',hdl_toplevel='chi_vip_top',build_dir=out/'build',
           test_dir=out,seed=202,extra_env={'PARITY_WIRE_OUT':str(out)},log_file=out/'run.log')
from test_wire_checks import CASES
t=ET.parse(xml);valid=len(t.findall('.//testcase'))==len(CASES) and not any(t.findall('.//'+x) for x in ('failure','error','skipped'))
assert fingerprint()==before,'sources changed'
cases=[json.loads(f.read_text()) for f in sorted(out.glob('WL-*.json'))]
result=dict(probes_executed=valid,xml_cases=len(t.findall('.//testcase')),vendor_runtime='BLOCKED_LICENSE',
            paired_vendor_passes=0,counts={k:sum(c['observation']==k for c in cases) for k in ('MISSED','DETECTED','FALSE_POSITIVE','ACCEPTED_LEGAL')},cases=cases)
(out/'results.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps({k:v for k,v in result.items() if k!='cases'}))
if not valid:raise SystemExit(1)
