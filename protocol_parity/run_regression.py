#!/usr/bin/env python3
"""VCS acceptance for physical PL and link positive/negative pairs."""
import argparse,hashlib,json,os,sys
from pathlib import Path
import xml.etree.ElementTree as ET
from cocotb_tools.runner import get_runner
ROOT=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser();parser.add_argument('--out',type=Path,required=True)
out=parser.parse_args().out.resolve();out.mkdir(parents=True,exist_ok=True)
os.environ['PYTHONPATH']=os.pathsep.join([str(ROOT),str(ROOT/'protocol_parity')])
sys.path[:0]=[str(ROOT),str(ROOT/'protocol_parity')]
from run_probes import catalog
from test_wire_checks import CASES
sources=[*list((ROOT/'pyvip_chi').glob('*.py')),ROOT/'tb/chi_vip_top.sv',
         *[ROOT/'protocol_parity'/n for n in ('run_probes.py','test_wire_checks.py','test_pl_checks.py','run_regression.py')]]
fingerprint=lambda:{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
before=fingerprint();(out/'source_manifest.json').write_text(json.dumps(before,indent=2)+'\n')
r=get_runner('vcs');r.build(sources=[ROOT/'tb/chi_vip_top.sv'],hdl_toplevel='chi_vip_top',
                          build_dir=out/'build',build_args=['-timescale=1ns/1ps'],always=True)
xml=r.test(test_module=['test_wire_checks','test_pl_checks'],hdl_toplevel='chi_vip_top',
           build_dir=out/'build',test_dir=out,seed=202,
           extra_env={'PARITY_WIRE_OUT':str(out/'link'),'PARITY_PL_OUT':str(out/'pl')},log_file=out/'run.log')
tree=ET.parse(xml);expected=len(CASES)+len(catalog())
valid=len(tree.findall('.//testcase'))==expected and not any(tree.findall('.//'+s) for s in ('error','failure','skipped'))
assert fingerprint()==before,'source changed during VCS run'
results=[json.loads(p.read_text()) for d in ('link','pl') for p in sorted((out/d).glob('*.json'))]
valid=valid and len(results)==expected and all(r['acceptance_pass'] for r in results)
(out/'results.json').write_text(json.dumps(dict(status='PASS' if valid else 'FAIL',
    tests=len(tree.findall('.//testcase')),expected=expected,acceptance_pass=valid,
    vendor_runtime='NOT_RUN',cases=results),ensure_ascii=False,indent=2)+'\n')
print('PASS' if valid else 'FAIL',len(tree.findall('.//testcase')),'/',expected)
if not valid:raise SystemExit(1)
