#!/usr/bin/env python3
"""Build an evidence-indexed audit, never infer parity from rule-name matches."""
import ast
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
WORK=HERE/'work/20261105'
VENDOR=Path('/nfs/home/majunhong/synopsys/vip6/vip/svt/amba_svt/T-2022.06')
CATALOG=VENDOR/'doc/chi_protocol_check_list.txt'
SPEC=Path('/nfs/home/majunhong/project/hnf_ut/plan/hnf_2rnf_1snf/sources/chi_reference/IHI0050E_b_amba_chi_architecture_spec.pdf')
CFG=Path('/nfs/home/majunhong/project/hnf_ut/cfg/hnf_min/hnf_min_cfg.sv')
read=lambda p:json.loads(p.read_text())
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
host=read(WORK/'host/results.json');wire=read(WORK/'wire/results.json')
probes=host['cases']+wire['cases']
assert wire['probes_executed'] and len(host['cases'])==25 and len(wire['cases'])==9
assert 'Invalid (inconsistent) license key' in (WORK/'license_probe/run.log').read_text()

# Only specifically inspected implementation fragments get a code mapping.
# A mapping is not a claim of complete rule coverage.
mapped={}
def assign(lines,method):
    for line in lines:mapped[line]=method
assign([11,21,22], '_on_req')
assign([16,17,19,26,27,28,57,61,62], '_on_dat')
assign([29,30,32,35,63,64,65], '_on_rsp')
assign([72,73], '_compack_rules')
assign([7,9,37], '_on_dat')
assign([95,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,
        116,117,119,120,121,122,123,124,125,126,127,128], '_check_snoop_state')
assign([129], '_direct_snoop_data')
assign([130,131,132], '_finish_snoop')
assign([161,162,342], 'write')
assign([262,263,269], '_channel_loop')
method_lines={}
for path in (ROOT/'pyvip_chi/checker.py',ROOT/'pyvip_chi/monitor.py'):
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
            method_lines.setdefault(node.name,[]).append(f'{path}:{node.lineno}')

rows=[]
for line,text in enumerate(CATALOG.read_text().splitlines(),1):
    if not text.startswith('SVT_AMBA_CHI_VIP_'):continue
    name=text.split()[0]; short=name.removeprefix('SVT_AMBA_CHI_VIP_')
    related=[p for p in probes if line in p['vendor_catalog_lines']]
    code=method_lines.get(mapped.get(line,''),[])
    status='NOT_PROVEN';scope='node: requires per-rule revision/config applicability review'
    note='没有逐条证据；不得解释为等价，也不直接判定整个规则缺失。'
    if 168<=line<=179:
        scope='optional_performance';status='OUTSIDE_CURRENT_CONFIGURATION';note='性能阈值属于可选配置，非当前协议一致性签核范围。'
    elif 181<=line<=260:
        scope='system_monitor_disabled';status='SYSTEM_SCOPE_NOT_COMPARED';note='当前原厂system monitor关闭；CMN定向scoreboard不能替代通用系统级检查。'
    elif line in (3,4,5,6,270):
        scope='optional_SYSCO';status='OPTIONAL_INTERFACE_NOT_COMPARED';note='当前pyVIP总线没有SYSCO接口；不能与基础CHI通道混为等价。'
    elif code:
        status='PARTIAL_IMPLEMENTATION';note='存在相关代码，但未证明完整条件、边界、合法例外和报错时机与原厂一致。'
    if related:
        observed={p['observation'] for p in related}
        if observed & {'MISSED','FALSE_POSITIVE'}:
            status='COUNTEREXAMPLE';note='已有Python/VCS反例；原厂动态裁决仍未运行。'
        else:
            status='SELECTED_PROBE_OK';note='选定对照探针行为正确；不代表整个原厂规则等价。'
    if line in (14,36,79,80):
        scope='requires_ODD_PARITY; current vendor NOT_SUPPORTED'
    rows.append(dict(line=line,id=name,category=('link_and_field' if line>=262 else 'system' if 181<=line<=260 else 'transaction'),
                     scope=scope,status=status,note=note,source=f'{CATALOG}:{line}',
                     python_code=code,probes=[p['id'] for p in related],vendor_runtime='BLOCKED_LICENSE',
                     comparison='NOT_RUN'))

counts=Counter(r['status'] for r in rows)
inventory=dict(vendor_release='T-2022.06',catalog=str(CATALOG),catalog_sha256=sha(CATALOG),
    catalog_entries=len(rows),unique_rule_ids=len({r['id'] for r in rows}),
    duplicate_ids=[k for k,n in Counter(r['id'] for r in rows).items() if n>1],
    qualification='Published catalog includes historical A/B descriptions; not proven exhaustive for Issue E. No percentage of full parity is claimed.',
    status_counts=dict(counts),rules=rows,
    python_only_extensions=['R8 Stash/DataPull tracking','R9 ordinary snoop MPAMNS','WriteEvictOrEvict completion branch checks; not independently certified by this legacy vendor catalog'])
(HERE/'rule_matrix.json').write_text(json.dumps(inventory,ensure_ascii=False,indent=2)+'\n')
lines=['# 原厂协议规则逐条矩阵','',f'公开目录 {len(rows)} 条记录、{inventory["unique_rule_ids"]} 个唯一ID；重复ID保留原行号。',
       '这是公开规则清单的盘点。原厂实现部分受保护，目录包含旧版规则，不能宣称覆盖全部Issue-E检查。双端实测一致项为0；没有用名称匹配计算等价覆盖率。','',
       '|原厂目录行|规则ID（省略SVT_AMBA_CHI_VIP_）|状态|适用配置|探针|Python相关实现|',
       '|---:|---|---|---|---|---|']
for r in rows:
    code=', '.join(f'[{Path(p.split(":")[0]).name}]({p})' for p in r['python_code']) or '未定位/未逐条审核'
    lines.append(f'|[{r["line"]}]({r["source"]})|{r["id"].removeprefix("SVT_AMBA_CHI_VIP_")}|{r["status"]}|{r["scope"]}|{", ".join(r["probes"]) or "—"}|{code}|')
(HERE/'rule_matrix.md').write_text('\n'.join(lines)+'\n')

labels={'MISSED':'漏报','FALSE_POSITIVE':'误报','DETECTED':'已检出选定违规','ACCEPTED_LEGAL':'合法对照接受'}
lines=['# 协议检查对照探针 case list','',
       '25组PL探针（各有合法对照）+9组实际VCS线级探针。原厂运行均被许可阻塞，以下是Python侧与公开规则/CHI E.b的对照，不是双端PASS。','',
       '|Case|目标|期望|Python实测|证据|','|---|---|---|---|---|']
for p in probes:
    title=p.get('title',p.get('kind'))
    path=WORK/('host/results.json' if p['id'].startswith(('PL','CTRL')) else 'wire/'+p['id']+'.json')
    lines.append(f'|{p["id"]}|{title}|{"合法" if p["expected_legal"] else "应报协议违规"}|{labels[p["observation"]]}|[实际字段/结果]({path})|')
lines+=['','PL-01/02/03为ODD_PARITY能力探针；当前原厂NOT_SUPPORTED配置不应期待这三项报错。',
        'VCS XML的9项测试通过仅表示9个探针成功执行，不表示9项协议检查通过。',
        '修复后验收应要求：所有合法对照零错误；每个非法序列命中预期规则，而不是任意报错；配对AMBA实际结果；全量CMN正向回归不得倒退。']
(HERE/'case_list.md').write_text('\n'.join(lines)+'\n')
(HERE/'case_list.json').write_text(json.dumps(dict(scope='checker_audit',vendor_runtime='BLOCKED_LICENSE',paired_vendor_passes=0,
    host_counts=host['counts'],wire_counts=wire['counts'],cases=[{k:v for k,v in p.items() if k not in ('samples','stimulus','baseline_stimulus','baseline_result')} for p in probes]),ensure_ascii=False,indent=2)+'\n')

baseline=read(ROOT/'cmn_hnf_diff/work/credit_fix_full_20261105/baseline01/build_manifest.json')
changed=[p for p,h in baseline['frozen'].items() if sha(Path(p))!=h]
assert not changed,changed
sources={str(p):sha(p) for p in [*list((ROOT/'pyvip_chi').glob('*.py')),CATALOG,SPEC,CFG,
    VENDOR/'sverilog/src/vcs/svt_chi_node_configuration.svp',ROOT/'cmn_hnf_diff/cmn_diff_pkg.sv',
    *list(HERE.glob('*.py')),HERE/'checking_methodology.md']}
manifest=dict(created_at=datetime.now(timezone.utc).isoformat(),scope='protocol checker audit',
    simulator='VCS Q-2020.03-SP2_Full64',seed=202,chi_revision='E.b',data_width=256,
    vendor_release='T-2022.06',vendor_runtime='BLOCKED_LICENSE',paired_vendor_passes=0,
    current_vendor_configuration=dict(ll_checks=True,pl_checks=True,system_monitor=False,
        datacheck_type='NOT_SUPPORTED',poison=True,cmn_entry_hn_dct_enable=False),
    sources=sources,previous_cmn_baseline=str(ROOT/'cmn_hnf_diff/work/credit_fix_full_20261105/baseline01/build_manifest.json'),
    previous_cmn_frozen_file_count=len(baseline['frozen']),changed_runtime_sources=changed,
    host_results=str(WORK/'host/results.json'),wire_results=str(WORK/'wire/results.json'),
    license_log=str(WORK/'license_probe/run.log'),checking_methodology=str(HERE/'checking_methodology.md'),
    command_host='python3 protocol_parity/run_probes.py --out <new-output-dir>',
    command_wire='python3 protocol_parity/run_wire.py --out <new-output-dir>',
    configuration_blockers=['DataCheck parity requires an explicitly matched ODD_PARITY profile',
        'CMN vendor entry make_vip(0,1) declares HN DCT disabled; match intended DUT and Python profile before DCT comparison'])
(WORK/'env_manifest.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+'\n')
print(json.dumps(dict(catalog_entries=len(rows),unique_rule_ids=inventory['unique_rule_ids'],status_counts=dict(counts),
                     host=host['counts'],wire=wire['counts'],changed_runtime_sources=changed),ensure_ascii=False))
