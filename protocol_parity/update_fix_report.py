#!/usr/bin/env python3
"""Publish verified repair evidence, retaining the original audit separately."""
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
WORK = HERE / 'work/fix_20261105'
CMN = ROOT / 'cmn_hnf_diff/work/protocol_fix_20261105'
read = lambda p: json.loads(p.read_text())
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')

host = read(WORK / 'pl_final/results.json')
vcs = read(WORK / 'reverse_final/results.json')
assert host['acceptance_pass'] and vcs['acceptance_pass']
assert len(host['cases']) == 38 and vcs['tests'] == 53
for path, digest in host['sources'].items():
    assert sha(Path(path)) == digest, path
for path, digest in read(WORK / 'reverse_final/source_manifest.json').items():
    assert sha(Path(path)) == digest, path
independent = ET.parse(WORK / 'independent_final.xml')
assert len(independent.findall('.//testcase')) == 37
assert not any(independent.findall('.//' + tag) for tag in ('error', 'failure', 'skipped'))
old_cases = {p['id']: p for p in read(WORK / 'before/protocol_parity/case_list.json')['cases']}
host_cases = {p['id']: p for p in host['cases']}
cases = []
for actual in vcs['cases']:
    pid = actual['id']
    source = host_cases.get(pid, actual)
    old = old_cases.get(pid, {})
    legal = actual['expected_legal']
    closure = ('AUDIT_REVISION_CORRECTION' if pid == 'PL-14' else
               'FALSE_POSITIVE_FIXED' if old.get('observation') == 'FALSE_POSITIVE' else
               'MISS_FIXED' if old.get('observation') == 'MISSED' else 'BOUNDARY_OR_CONTROL_PASS')
    path = WORK / 'reverse_final' / ('pl' if pid.startswith(('PL', 'CTRL')) else 'link') / (pid + '.json')
    cases.append(dict(id=pid, title=source.get('title', source.get('kind')),
                      vendor_catalog_lines=source['vendor_catalog_lines'],
                      expected_legal=legal, expected_rule=actual.get('expected_rule'),
                      historical_observation=old.get('observation', 'NOT_RUN'),
                      closure=closure, status='PASS', evidence=str(path),
                      vendor_runtime='NOT_RUN', comparison='NOT_RUN'))
closures = dict(Counter(c['closure'] for c in cases))
assert closures['MISS_FIXED'] == 23 and closures['FALSE_POSITIVE_FIXED'] == 2
save(HERE / 'case_list.json', dict(scope='E.b selected repair acceptance',
     original_reported_misses=24, corrected_real_misses=23, audit_correction='PL-14 / E.b 9.5',
     closure_counts=closures, vcs_tests=53, independent_tests=37, host_counts=host['counts'],
     vendor_runtime='NOT_RUN', paired_vendor_passes=0, cases=cases))
lines = ['# 协议检查修复验收 case list', '',
         'VCS 实际引脚 53/53：15 个链路案 + 38 组 PL 合法/变体对照；独立回归 37/37。非法变体须命中指定规则，合法对照须零违规且排空。',
         '原报告 24 个漏报中，23 个已修复；PL-14 按 E.b 9.5 更正为合法行为。2 个误报已修复。原厂动态比较未运行，不记为双端一致。', '',
         '|Case|目标|预期规则/合法|历史结果→本轮关闭方式|VCS证据|',
         '|---|---|---|---|---|']
for c in cases:
    lines.append(f'|{c["id"]}|{c["title"]}|{c["expected_rule"] or "合法，零违规"}|{c["historical_observation"]} → {c["closure"]}|[PASS]({c["evidence"]})|')
lines += ['', '原始审计及失败证据保留在 `work/20261105/`；修复过程失败记录见 `work/fix_20261105/independent_failure/`。',
          'DataCheck 能力用 ODD_PARITY 配置验证；PL-28 专门验证 NOT_SUPPORTED。当前原厂历史探测配置是 NOT_SUPPORTED。',
          '[检查机制](checking_methodology.md) · [修复报告](FIX_REPORT.md) · [真实 CMN 34 案](../cmn_hnf_diff/coverage/GAP_CASE_LIST.md)']
(HERE / 'case_list.md').write_text('\n'.join(lines) + '\n')

inventory = read(WORK / 'before/protocol_parity/rule_matrix.json')
locations = {}
for p in (ROOT / 'pyvip_chi').glob('*.py'):
    for node in ast.walk(ast.parse(p.read_text())):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            locations.setdefault(node.name, []).append(f'{p}:{node.lineno}')
mapped = {}
def assign(numbers, *methods):
    for n in numbers:
        mapped[n] = [loc for m in methods for loc in locations[m]]
assign([14, 36, 80], '_datacheck')
assign([37], '_ccid')
assign([157, 33, 39], '_read_response_fields', '_message_resp')
assign([18, 12, 94], '_write_response_fields')
assign([30, 31, 32], '_on_rsp')
assign([315, 326], '_request_fields')
assign([133], '_finish_snoop')
assign([9, 129], '_direct_snoop_data')
assign([104], '_check_snoop_state')
assign([95, 99], '_home_snoop_response', '_home_snoop_data')
assign([262, 263, 269, 342, 345, 358], 'sample')
assign([363], '_channel_loop')
for row in inventory['rules']:
    related = [c for c in cases if row['line'] in c['vendor_catalog_lines']]
    row['historical_status'] = row['status']
    row['historical_python_code'] = row['python_code']
    relocated = []
    for old_location in row['python_code']:
        name, number = old_location.rsplit(':', 1)
        snapshot = WORK / 'before/pyvip_chi' / Path(name).name
        methods = [n for n in ast.walk(ast.parse(snapshot.read_text()))
                   if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and n.lineno <= int(number) <= n.end_lineno]
        for method in methods:
            relocated += [p for p in locations.get(method.name, []) if p.startswith(name + ':')]
    row['python_code'] = sorted(set(relocated))
    if row['line'] in mapped:
        row['python_code'] = mapped[row['line']]
    row['probes'] = [c['id'] for c in related]
    row['probe_evidence'] = [c['evidence'] for c in related]
    if related:
        row['status'] = 'SELECTED_REPAIR_PROBES_PASS'
        row['note'] = '选定正反例在VCS通过；不代表完整原厂规则或运行时等价。'
    if row['line'] == 81:
        row['status'] = 'REVISION_CORRECTION_EB'
        row['note'] = 'E.b 9.5允许BE全无效的8字节块Poison任意；旧目录描述不能作本版本违规依据。PL-14合法对照通过。'
        row['python_code'] = []
    row['vendor_runtime'] = 'NOT_RUN'
inventory['status_counts'] = dict(Counter(r['status'] for r in inventory['rules']))
inventory['repair_summary'] = closures
inventory['historical_inventory'] = str(WORK / 'before/protocol_parity/rule_matrix.json')
save(HERE / 'rule_matrix.json', inventory)
lines = ['# 原厂规则矩阵：修复验收后', '',
         '公开目录 368 条、367 个唯一 ID。SELECTED_REPAIR_PROBES_PASS 只表示列出的反例和合法边界通过，不等于完整规则一致；其他未测项保留未证实。原厂动态比较为 NOT_RUN。',
         'PL-14 对应旧目录第81行按 E.b 9.5 更正，不算漏报修复。', '',
         '|目录行|规则 ID（省略 SVT_AMBA_CHI_VIP_）|当前状态|适用范围|验收案|实现|',
         '|---:|---|---|---|---|---|']
for r in inventory['rules']:
    code = ', '.join(f'[{Path(p.split(":")[0]).name}]({p})' for p in r['python_code']) or '未逐条定位'
    lines.append(f'|[{r["line"]}]({r["source"]})|{r["id"].removeprefix("SVT_AMBA_CHI_VIP_")}|{r["status"]}|{r["scope"]}|{", ".join(r["probes"]) or "—"}|{code}|')
(HERE / 'rule_matrix.md').write_text('\n'.join(lines) + '\n')
save(WORK / 'acceptance_summary.json', dict(status='PASS', closures=closures,
     host_cases=38, vcs_reverse_cases=53, vcs_independent_cases=37,
     source_manifest=str(WORK / 'reverse_final/source_manifest.json'),
     vendor_runtime='NOT_RUN', paired_vendor_passes=0,
     cmn_status='PASS' if (CMN / 'integrity_summary.json').exists() and read(CMN / 'integrity_summary.json')['status']=='PASS' else 'PENDING_AUDIT',
     cmn_integrity=str(CMN / 'integrity_summary.json')))
print(json.dumps(closures))
