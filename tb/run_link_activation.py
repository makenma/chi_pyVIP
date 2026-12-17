#!/usr/bin/env python3
"""Run just the activation-credit boundary matrix on VCS."""
import argparse, hashlib, json, os, sys
from pathlib import Path
import xml.etree.ElementTree as ET
from cocotb_tools.runner import get_runner
ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);p.add_argument('--filter')
a=p.parse_args();out=a.out.resolve();out.mkdir(parents=True,exist_ok=True)
sys.path[:0]=[str(ROOT),str(ROOT/'tb')]
os.environ['PYTHONPATH']=os.pathsep.join([str(ROOT),str(ROOT/'tb')])
sources=[ROOT/'pyvip_chi/link.py',ROOT/'tb/test_link_activation.py',ROOT/'tb/chi_vip_top.sv']
manifest={str(f):hashlib.sha256(f.read_bytes()).hexdigest() for f in sources}
(out/'source_manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
r=get_runner('vcs');r.build(sources=[ROOT/'tb/chi_vip_top.sv'],hdl_toplevel='chi_vip_top',
 build_dir=ROOT/'build/vcs',build_args=['-timescale=1ns/1ps'],always=False)
xml=r.test(test_module='test_link_activation',hdl_toplevel='chi_vip_top',build_dir=ROOT/'build/vcs',
 test_dir=out,seed=202,test_filter=a.filter,extra_env={'ACTIVATION_CREDIT_OUT':str(out)},log_file=out/'run.log')
t=ET.parse(xml);passed=bool(t.findall('.//testcase')) and not any(t.findall('.//'+x) for x in ('failure','error','skipped'))
assert manifest=={str(f):hashlib.sha256(f.read_bytes()).hexdigest() for f in sources}
(out/'result.json').write_text(json.dumps(dict(status='PASS' if passed else 'FAIL',tests=len(t.findall('.//testcase'))),indent=2)+'\n')
if not passed:raise SystemExit(1)
