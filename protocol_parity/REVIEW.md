# pyVIP / Synopsys AMBA VIP 协议检查对照报告

> 下文保留初始审计历史。后续修复、验收与 PL-14 的 E.b 版本更正见 [FIX_REPORT.md](FIX_REPORT.md)：23 个真实漏报及2个误报已修复，原“24漏报”中1项是审计版本误判。当前矩阵/case list已更新，原版本保存在 `work/fix_20261105/before/protocol_parity/`。

2026-11-05。**当前不能认定协议检查一致；pyVIP存在已复现的漏报和误报。** 结论来自本机原厂公开规则、CHI E.b规范、未修改Python检查器的反例，以及VCS真实信号注入。原厂许可证在仿真时间0失败，双端实测尚未完成，不能将本报告描述为AMBA运行结果比较通过。

## 实际完成的对照

| 证据 | 结果 | 范围 |
|---|---|---|
| 原厂公开目录 | 368条记录、367个唯一规则ID，1个重复ID | [逐条矩阵](rule_matrix.md)、[JSON](rule_matrix.json)；保留目录行号 |
| PL引擎探针 | 25组：18漏报、2误报、4违规对照检出、1合法对照接受 | 每组另有合法基线；所有18个漏报序列最终checker在途为0 |
| VCS线级探针 | 9组：6漏报、2违规对照检出、1合法对照接受 | 实际FLITV/LCRDV/ACK/reset/X信号送入原monitor/checker；6个漏报最终两者均零错误、零在途 |
| 旧checker敏感性单测 | 8/8仍通过 | 说明原有少量正反例不能证明完整协议检查能力 |
| 原厂动态对照 | **BLOCKED_LICENSE，双端一致PASS数为0** | `Invalid (inconsistent) license key`，没有进入协议流量阶段 |

总计24个漏报反例、2个误报反例，按探针计数，不按独立根因或完整原厂规则计数。其中3个DataCheck漏报是启用ODD_PARITY后的能力要求，当前原厂配置关闭了该项，不能误记为“当前原厂运行必报但Python未报”。
VCS XML里的9项测试通过表示探针成功执行、注入条件确实发生，不表示9项协议检查正确。

完整输入、原厂规则ID及实际结果见 [case list](case_list.md)、[PL结果](work/20261105/host/results.json)、[VCS结果](work/20261105/wire/results.json)。

## 优先修复项及验收

| 优先级 | 缺口与源码 | 反例 | 应实现的行为 / 验收条件 |
|---|---|---|---|
| P0 | [monitor.py:241](../pyvip_chi/monitor.py:241) credit只检查TX，且把本拍返还先计入余额 | WL-01、02 | 每个物理方向独立账本；发包必须消耗上一拍已存在的credit。同拍才收到credit、RX方向超发均命中正确规则；合法激活期收credit不误报 |
| P0 | [checker.py:486](../pyvip_chi/checker.py:486) 只用SACTIVE替代链路RUN状态；[monitor.py:226](../pyvip_chi/monitor.py:226) reset直接跳过 | WL-03、04、06 | 检查LINKACTIVEREQ/ACK状态转移、允许的credit时序、reset信号约束、credit上限15。保留激活credit修复；不能把ACTIVATE期合法接收credit误判为提前发送 |
| P0 | [bus.py:50](../pyvip_chi/bus.py:50) 将X/Z解码为0 | WL-05 | 在有效FLITV下先检查payload已知性，再解码；不能将全X响应误当opcode0并静默丢弃 |
| P1 | [checker.py:354](../pyvip_chi/checker.py:354) 对snoop所有非零RespErr一律报错 | PL-17、18 | 按opcode及RSP/DAT分类实现合法错误响应表。Table9-14允许SnpRespData DERR及SnpResp I+NDERR；两者必须零协议错误，同时非法EXOK等仍须报错 |
| P1 | [checker.py:265](../pyvip_chi/checker.py:265) 缺少完整Resp/RespErr合法性及跨拍一致性检查 | PL-05、06、07 | 拒绝ReadUnique授予SC、非Exclusive读EXOK、同一数据消息Resp变化；按错误类别保留规范允许的例外 |
| P1 | [checker.py:265](../pyvip_chi/checker.py:265) 缺少CCID、BE窗口和Poison有效性检查 | PL-04、08、14、19 | 所有相应DAT逐拍校验CCID=原Addr[5:4]、BE在Size窗口内、Poison只覆盖有有效BE的块；不能只靠CMN定向case断言 |
| P1 | [checker.py:209](../pyvip_chi/checker.py:209) 响应类型/次数及[写数据分支](../pyvip_chi/checker.py:306)不完整 | PL-09、10、11、20 | 拒绝WriteNoSnp使用CopyBackWrData、额外Comp、重复DBIDResp和SnpRespData未完又发SnpResp；不能在错误流程上排空成功 |
| P1 | [checker.py:125](../pyvip_chi/checker.py:125) 仅少数REQ属性检查 | PL-12、13 | 覆盖每个支持opcode的Size、属性、保留位和组合限制；AtomicStore 64B及Device+Cacheable须在REQ处准确报错 |
| P1 | [checker.py:428](../pyvip_chi/checker.py:428) DCT仅校验部分身份/权限，未比较双路数据及完整DataID集合 | PL-15、16 | 同一snoop对应的HN回传与请求RN直达数据逐字节一致；拒绝256-bit DAT上的额外DataID=1，即使随后补齐0/2也不能通过 |
| P1（配置扩展） | [checker.py](../pyvip_chi/checker.py) / [monitor.py](../pyvip_chi/monitor.py) 无通用DataCheck验证 | PL-01～03 | 明确支持配置、byte/BE计算范围；在双方ODD_PARITY配置下检查读、写、snoop parity，合法Poison/错误响应场景分别验收 |

位置以本轮源码指纹为准，准确函数及原厂ID另见矩阵。上表是已证实问题，并非剩余功能全集。
系统级地址冲突排序、跨节点一致性/数据模型、Exclusive/DVM、事务超时、可选性能等规则需要单独建立适用性和验证范围；不能把未测项标记一致。

## 原厂配置也必须对齐

当前 [hnf_min_cfg.sv](/nfs/home/majunhong/project/hnf_ut/cfg/hnf_min/hnf_min_cfg.sv) 将节点 `ll_protocol_checks_enable`、`pl_protocol_checks_enable` 设为1，system monitor设为0，Poison打开。
原厂配置声明中DataCheck默认NOT_SUPPORTED；此次许可证探针的配置打印也确认RN/SN均为NOT_SUPPORTED，interconnect同样不支持DataCheck。
因此“启用了协议检查”不等于“启用了全部检查”。

[cmn_diff_pkg.sv:27](../cmn_hnf_diff/cmn_diff_pkg.sv:27) 调用 `make_vip(0,1)`，将原厂HN DCT能力声明为0，而Python的既有CMN验证包含DCT。
重新进行双端DCT测试前，必须与DUT实际配置一致地设置双方能力；不能关闭某侧检查来消除差异。

公开目录中大量规范引用仍是CHI A/B，且未列出全部Issue-E扩展。原厂实现包含受保护段。
本报告只完整盘点该公开目录，没有声称逐条恢复或证明原厂全部实现。矩阵的PARTIAL_IMPLEMENTATION只表示存在相关代码；NOT_PROVEN和未运行项不能折算为一致覆盖率。

## 如何关闭差异

1. 先修P0链路检查及P1合法错误响应，保持当前激活credit正确发送行为。让合法对照继续零错误、每个注错命中目标规则；不能仅要求“出现任意错误”。
2. 补齐字段、消息组合、DCT及REQ属性矩阵。扩展同类边界、不同方向、Size和ID复用，防止只针对已给反例修补。
3. 许可证恢复后，用明确匹配的版本、角色、数据宽度、DCT/MPAM/Poison/DataCheck配置，把同一事件/波形输入两侧被动检查器；比较规则归属、首报事件、合法例外和事务终止状态。PL原始输入已保存；原厂重放适配器尚未实现/未编译，不能将该步骤标成就绪或已通过。
4. 当前34个真实CMN正向case、37个独立VCS自测与新增反向测试都必须通过，之后再扩展系统级检查范围。正常事务回归不能替代注错敏感性验收。

## 运行和完整性

本轮没有修改VIP、monitor、checker、CMN RTL或原case。核对了此前完整CMN基线的1838个冻结文件，全部未变。
所以既有34/34正向结果继续属于其原有效基线，但不再被解释成商业VIP协议检查等价证据。

```bash
python3 protocol_parity/run_probes.py --out <新的PL输出目录>
python3 protocol_parity/run_wire.py --out <新的VCS输出目录>
```

检查机制见 [checking_methodology.md](checking_methodology.md)，源码/工具/配置指纹见 [env_manifest.json](work/20261105/env_manifest.json)。
原始证据：[PL日志](work/20261105/host_run.log)、[VCS日志](work/20261105/wire/run.log)、[旧单测](work/20261105/existing_checker.log)、[许可失败日志](work/20261105/license_probe/run.log)、[许可归因](work/20261105/license_probe/error_analysis.log)。
探针构造阶段曾引用不存在的AtomicStore枚举，日志保留在 `host_setup_error.log`；更正为实际枚举并将未使用的snoop DBID归零后重新运行，最终25组结果不变。没有修改被审计检查器以迎合探针。
