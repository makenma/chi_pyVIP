# PYVIP-ACTIVATION-CREDIT-001 修复与验收

2026-11-05。修复 `TxSender.run()` 等待链路 ACK 后才采样 LCRDV，漏计激活边沿首个 credit 的问题。
[原缺陷报告](/nfs/home/majunhong/project/hnf_ut/pyuvm_env/audit/VIP_ACTIVATION_CREDIT_001.md)。

## 实现

[link.py](/nfs/home/majunhong/project/chi_pyVIP/pyvip_chi/link.py:64) 不再等待 `link_active` 才进入采样循环。
每个时钟的 ReadOnly 阶段，在 TXLINKACTIVEREQ 已置位时累计一次有效 LCRDV；STOP 不累计。
发送和 FLITPEND 调度仍受 `link_active` 限制；本拍收到的 credit 只能在后续拍消费，保留 PEND 提前一拍及发送完成屏障。
reset 后仍由既有 NodeLink 生命周期取消旧任务、清零发送账本。没有补 credit、增加接收深度或降低 F21 门槛。

依据本地 CHI E.b §14.5、Table 14-2/14-3：发送端在 ACTIVATE 就必须接受 credit，RUN 才能使用；ACK 与首个 credit 同周期合法，ACK/credit 路径竞争可能让 credit 先到达发送端。
规范文件：[IHI0050E.b](/nfs/home/majunhong/project/hnf_ut/plan/hnf_2rnf_1snf/sources/chi_reference/IHI0050E_b_amba_chi_architecture_spec.pdf)。

## VCS 定向及独立回归

新增 [test_link_activation.py](/nfs/home/majunhong/project/chi_pyVIP/tb/test_link_activation.py)，手工驱动对端 ACK/LCRDV，不依赖另一个 NodeLink 的自动广告时序。

| 检查 | 有效覆盖 |
|---|---|
| 首个 credit 时机 | RN 的 REQ/RSP/DAT、SN 的 RSP/DAT；ACK到达前1拍、同拍、后1拍、后4拍 |
| 容量/禁止重复计数 | 只广告4个credit，排队6个flit；必须恰好发4个，第5个保持等待 |
| 归还/禁止提前消费 | 每归还1个credit只能再发1个；发送前必须已有credit，PEND必须在前一拍成立 |
| 空闲和复位 | 无事务的所有通道恰好记4；携带4个未用credit复位，旧credit清零，新epoch仍恰好记4 |

修复前用相同测试和RTL复现 **4 credits → 3 flits**：[before_repro/run.log](../work/activation_credit_001/before_repro/run.log)。
修复后 **10/10 PASS**：[after/run.log](../work/activation_credit_001/after/run.log)。每个组合另有逐边沿 JSON，记录广告数、发送数、独立余额和 VIP 余额。
新增矩阵已加入标准 `tb/run_tests.py`，完整 VCS 回归 **37/37 PASS**（原27+新增10）：[full_vcs.log](../work/activation_credit_001/full_vcs.log)。

## 原始 HNF F21 验收

按原入口运行 `python3 -B pyuvm_env/sim/run.py run --case F21 --seed 1`，不重编译RTL。
[attempt_3/case_result.json](/nfs/home/majunhong/project/hnf_ut/pyuvm_env/sim/campaign/runs/CASE-F21/seed_1/attempt_3/case_result.json)：**PASS**。

- 8/8笔读，512字节独立比较；monitor/checker均零错误、零在途，DUT与transport排空。
- SN DAT `full_cycles_p3_c3=3061`，`empty_after_full_p3_c3=1`，原深度4门槛确实命中。
- 从 trace 逐周期累加 SN DAT ingress、扣除 RN0 DAT egress，独立重建历史 attempt_2 峰值3、当前 attempt_3 峰值4；两次都16进/16出、最终占用0。
- SN DAT 实际20次广告、16拍发送，余额4；所有 RN/SN TX 通道的 VIP 余额也都是4，与独立边沿账本一致。

历史 attempt_2 至本次 attempt_3 之间，hnf_ut 其他文件已有独立的迁移改动，因此不将这两次完整环境视为仅一个文件变化的A/B。
已逐一核验 `tc/f21.py`、`seq/f21.py`、`tc/advanced.py`、`uvc/credit_monitor.py`、`bus_wrapper/chi_switch.sv` 的指纹未变；其中原队满断言和容量检查均保留。
本次任务没有修改 hnf_ut 源码；仅通过其原入口新增运行记录，F13失败未关闭。VIP修改的直接A/B证据来自上述固定夹具的定向复现。

## CMN 与复现

另用新运行基线复用已核验 CMN RTL 二进制，只更新 Python VIP 指纹，执行 smoke、CREDIT-128、CREDIT-1024 三案，**3/3 PASS、49笔检查事务**。
原2026-11-04的34案报告保留为历史结果；这次三案定向运行的实际状态见
[cmn_focused_console.log](../work/activation_credit_001/cmn_focused_console.log) 与 [summary.json](../work/activation_credit_001/summary.json)。

随后按用户要求完成新的全量运行：**34/34 PASS、209笔检查事务、仿真失败0**，seed=202，每案全新VCS进程。与旧全量基线相比仅 `link.py` 变化，1838个冻结文件及所有34案结果经完整性审计；原激励和检查没有改动。见 [本轮完整报告](../cmn_hnf_diff/work/credit_fix_full_20261105/STATUS.md) 与 [case list](../cmn_hnf_diff/coverage/GAP_CASE_LIST.md)。

专项计划 [cmn_plan.json](../work/activation_credit_001/cmn_plan.json) 是已授权原CMN计划中上述三案的回归选集，保持原刺激、seed和全部断言，从smoke重新执行。
第一次使用全量计划直接选择credit案被顺序门禁拒绝，原日志保留在 `cmn_console.log`；该调用未运行后续credit案，未绕过失败或改检查。

定向复跑（项目根目录）：

```bash
python3 tb/run_link_activation.py --out work/activation_credit_001/retest
PYTHONPATH="$PWD:$PWD/tb" PYVIP_CHI_SEED=202 python3 tb/run_tests.py vcs
```

[summary.json](../work/activation_credit_001/summary.json) 保存源码哈希、未变的F21检查文件、精确运行目录及关键验收值。
