# P0/P1 协议检查修复与验收

2026-11-05。原审计中 **23 个真实漏报、2 个误报已修复**，VCS 正反向验收 **53/53 PASS**，独立回归 **37/37 PASS**。真实 CMN HNF 原 34 案已在全新固定源码基线 **34/34 PASS、209 笔检查事务**；本轮 CMN 仿真失败0。

原报告“24 个漏报”中的 PL-14 是规范版本误判：CHI E.b §9.5 明确允许一个 8 字节块全部 BE 无效时 Poison 取任意值。它已改为合法对照，不新增错误限制。原审计数据完整保留，当前矩阵显示更正，不把它冒充漏报修复。

|顺序|修复|验收证据|
|---|---|---|
|P0|TX/RX 每通道独立 credit 账本；当拍返回只能供后续拍使用|WL-01/02；WL-09/13 合法激活与同拍返还边界|
|P0|LINKACTIVE 状态、reset、credit 上限15；有效 payload/control 的 X/Z 显式报错|WL-03～06、WL-14；WL-10～12 合法 DEACT、上限、reset 清账|
|P1|按配置校验读/写/snoop 全 DAT 字节奇校验|PL-01～03/27～29；校验算法独立于 producer helper|
|P1|DAT CCID、BE 窗口、读 Resp 合法值、Resp/RespErr 跨拍一致性|PL-04～08/19/21～23|
|P1|请求与数据消息匹配；拒绝多余 Comp、重复 DBID、双重 snoop 响应|PL-09～11/20|
|P1|Atomic Size/操作数对齐、MemAttr 组合|PL-12/13/32/33|
|P1|DCT 两路数据比较、DataID 集合；直达先到仍检查|PL-15/16/26/30/31|
|P1|接受合法 SnpRespData DERR 与 SnpResp I+NDERR，拒绝非法错误编码|PL-17/18/24/25|

实现见 [link_checks.py](../pyvip_chi/link_checks.py)、[monitor.py](../pyvip_chi/monitor.py)、[checker.py](../pyvip_chi/checker.py)。TxSender 激活 credit 修复保持原哈希；没有改动 DUT 或 CMN 的原激励/检查门槛。

## 实际回归及失败归因

|回归|结果|证据|
|---|---|---|
|P0 首轮 VCS|15/15 PASS|[结果](work/fix_20261105/p0_vcs/results.json)|
|最终 VCS 正反例|53/53 PASS：15 个链路案、38 组 PL 合法/变体对照|[结果](work/fix_20261105/reverse_final/results.json)、[run.log](work/fix_20261105/reverse_final/run.log)|
|Python PL 引擎|38/38 PASS，0 漏报、0 误报|[结果](work/fix_20261105/pl_final/results.json)|
|独立 VCS|最终37/37 PASS；初次35/37，两案修复后先单独2/2再全量|[最终日志](work/fix_20261105/independent_final.log)、[XML](work/fix_20261105/independent_final.xml)|
|真实 CMN HNF|34/34 PASS，209笔，seed202，新构建、单一最终基线|[运行目录](../cmn_hnf_diff/work/protocol_fix_20261105/campaign_final/)|

非法变体必须命中指定规则；合法基线及合法变体要求零错误且排空。PL 反例额外要求零链路违规；不能通过制造不相关错误满足验收。53 个 VCS PASS 表示达到上述验收条件，与初始审计仅“探针执行成功”的 PASS 定义不同。

独立回归的两处失败均为 VIP/TB 问题：

1. 检查器曾将 AtomicCompare 地址按整个出站 Size 对齐，误拒绝 `Addr=0x8028/0x8008, Size=16B`。E.b §2.10.5 要求按入站操作数（8B）对齐，出站载荷仍按16B打包。修复该规则，并用 PL-32/33 分别检验合法半 Size 地址与真正错位地址。
2. RN 原子操作数和 SN 原子返回遗漏 CCID；独立 raw peer 也遗漏 CCID。补 `Addr[5:4]`，SN 测试移至非零 CCID 地址，并新增精确 CCID/DataID 断言。保留数据、完成和排空检查。

见 [原失败日志](work/fix_20261105/independent01.log)、[归因](work/fix_20261105/independent_failure/error_analysis.log)、[原失败两案重跑](work/fix_20261105/atomic_retry.log)。独立旧 harness 没有结构化 UID 事务日志，提取器标记 incomplete，未伪造事务关联；原始日志/XML保留。

探针夹具随严格检查同步修正：链路 reset 时 REQ/ACK 清零；旧零数据的部分/零 BE 刺激为全部 DAT 字节填正确奇校验，再仅改变目标字段。原版刺激保留在 `work/20261105/` 和 `work/fix_20261105/before/`，没有删除原发现。

## 规则矩阵与边界

[规则矩阵](rule_matrix.md) 覆盖原公开目录368条、367个唯一ID，保留历史状态和逐案证据。`SELECTED_REPAIR_PROBES_PASS` 只说明所列反例及边界通过；没有给未测项补 PASS，没有计算原厂完整等价率。

AMBA 原厂动态比较仍为 **NOT_RUN**。最近许可探测停在0时刻，公开目录包含旧A/B描述且不是完整E版实现；DataCheck、DCT与system monitor等配置还需对齐后做真实双端重放。本轮不能签核“与 AMBA VIP 全部协议检查一致”。

复现：`python3 protocol_parity/run_regression.py --out <新目录>`；`PYTHONPATH="$PWD:$PWD/tb" PYVIP_CHI_SEED=202 python3 tb/run_tests.py vcs`。

[反向 case list](case_list.md) · [机器可读验收摘要](work/fix_20261105/acceptance_summary.json) · [检查机制说明](checking_methodology.md) · [CMN case list](../cmn_hnf_diff/coverage/GAP_CASE_LIST.md)
