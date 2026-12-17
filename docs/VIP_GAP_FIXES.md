# HNF 迁移审查：6 项修复与 4 项控制能力交付

日期：2026-11-04。依据：`hnf_ut/pyuvm_env/VIP_GAP_REVIEW.md` 和 `checking_methodology.md`。

**10 项 VIP 接口/行为缺口已修复并通过独立验收。最终 VCS 回归 27/27 PASS（原有 15 项 + 新增 12 项），Python 单测 45/45、checker 反例测试 8/8 PASS。** VCS seed=202。原始日志、JUnit、运行清单和源码 SHA-256 位于 `work/vip_gap_fixes/`。

本次没有运行 HNF/CMN DUT 仿真，没有修改 DUT 或 `hnf_ut` 环境。下面的 F-case 是迁移映射，**不是 F01–F29 已通过的声明**。此前 CMN SC/no-DataPull 的 Stash 失败及审计结论保持有效，不用这次独立 VIP PASS 覆盖。

## 交付与 case 映射

| 审查项 | 修复/接口 | 独立验收 | 对应 HNF case |
|---|---|---|---|
| VIP-01 | `mem_attr_ewa`、`mem_attr_override`；Device nRnE 要求 Order=3 | 线上 REQ 的 0/1/2/5/13，SrcType=13、LDID=1；非法组合拒绝 | F01–03/F13–15/F17–19/F21–26/F28、旧 smoke |
| VIP-02 | WEOE 按 Comp/CompDBIDResp 分支完成，分别 ACK/CopyBackWrData，最终 I；driver/monitor/checker 同步 | 两分支线上路由、数据与排空；缺拍仍 pending，额外 ACK/DAT 检出 | F09 |
| VIP-03 | cache/memory 的键为 `(NS, physical_line)`；fill、snoop、DataPull、load/store/writeback/preload 传 NS | bit47 保留、两域填充顺序、仅失效目标域；本地写、真实写回、SN 回读、隐式读 | F13 |
| VIP-04 | 每拍普通写 DAT 的 CCID=原 Addr[5:4] | 线上 +24/+40/+56 × Size32/64 × 全/交替/零 BE，18 组合 | F13 |
| VIP-05 | UC+SnpNotSharedDirty 降 SC；UD+SnpOnce 保留 UD 且 Resp=2；SC/RetToSrc 按表回数据 | 状态表、线上 dirty/SC 响应；原错误 Resp 独立负例 | F05/F11 |
| VIP-06 | 普通 non-Stash SNP 默认 MPAM：PartID/PMG=0、MPAMNS=NS | 原 F13 两条错包均触发 R9；只修正 MPAM 后不触发；REQ 的四种 NS/MPAMNS 组合均合法 | F13 |
| VIP-07 | 每 item 独立 `write_data_gate`、`comp_ack_gate` | 等待条件后释放；其他读/snoop 继续；两笔写逆序释放；复位取消旧工作 | F14/F19 |
| VIP-08 | `sn.control` 持有/逐条释放/Retry/PCrdGrant | 容量 2/4/5/6/31；最后一项释放的线上身份；4 读+4 写 Retry、64 拍 grant、手动逆序 grant、grant 先到、静态重发与 credit 归零；复位取消 | F14/F22–F25 |
| VIP-09 | snoop 专用响应/逐 DAT 拍延迟、选择 callback、身份记录 | clean RSP 与 dirty DAT 均有 1024 拍窗口，其他请求/snoop 前进；DAT 间隔 16 拍 | F15/F18 |
| VIP-10 | 接收 REQ/RSP/DAT/SNP 独立 credit 延迟，支持整数或带种子的 `DelayConfig` | depth=4 的 RN DAT/SN REQ credit 归零→恢复；F20/F21 各通道范围、全局回退、可复现随机采样 | F20/F21 |

机器可读列表：`tb/vip_gap_cases.json`。新增测试实现：`tb/test_gap_repairs.py`、`tb/test_gap_wire.py`；原 F13 报文 fixture：`tb/fixtures/f13_mpam_packets.json`。Fixture 的 `checker_errors=0` 是**修复前**审查结果，修复后两包均要求 R9。

## API 与默认值

### MemAttr、DSU 元数据

```python
item.mem_attr_mem_type = 'non_cacheable'
item.mem_attr_ewa = True              # MemAttr=1；False 为 0
item.mem_attr_override = 0x2          # 若非 None，优先于所有 helper 字段
item.order = 3                       # Device nRnE
rn.cfg.rn_src_type = 13               # DSU/HNF 接线选择，通用默认仍为 0
item.src_type = 13                   # 非 None 时覆盖 cfg
item.ldid = 1
```

`mem_attr_override=None`、`mem_attr_ewa=None` 保留既有 helper 默认：normal 的 Allocate=0/1 为 5/13，non_cacheable 为 0，device 为 2。普通非缓存 smoke 需要显式 `mem_attr_ewa=True` 或 override=1。合法 ACDE 组合为 0/1/2/3/5/13；Cacheable 且 EWA=0 等非法组合直接拒绝。`ChiRnXactSequence` 也接受新增字段、`txn_id`、MPAM/LDID/SrcType。

### NS 存储接口

```python
rn.cache.update(addr, RespState.UC, payload, ns=1)
sn.memory.write_line(addr, payload, ns=1)
store = ChiRnStoreSequence(addr=addr, data=payload, ns=1)
load = ChiRnLoadSequence(addr=addr, ns=1)
wb = ChiRnWriteBackSequence(addr=addr, ns=1)
```

所有 NS 参数默认 0。cache/memory 查询、读取、写入、失效都接受 `ns=`。内部 `lines` 键已由整数地址改为 `(NS, line_addr)`；原直接访问该字典的环境需同步迁移，推荐使用公开方法。不能把 NS 塞入地址 bit47；线上地址始终保持物理地址。传给写 item 的 data/BE 是 transfer-window 格式；原环境的 64B 行格式仍需由环境转换。

### 按事务暂停

```python
item = ChiRnItem(cfg=rn.cfg)
item.xact_type = XactType.WRITENOSNPFULL
item.write_data_gate.hold()           # 必须在 start 之前设置
task = cocotb.start_soon(ChiRnItemSequence(item=item).start(rn.sequencer))
# 等被动 monitor / DUT probe 观察到所需条件……
item.write_data_gate.release()
await task
```

`item.comp_ack_gate.hold()/release()` 控制 ACK，两个 gate 默认打开。暂停不会阻塞 RX 接收线程。WEOE 的 CompDBIDResp 分支由 CopyBackWrData 隐式确认，故使用 write_data_gate；Comp 分支使用 comp_ack_gate。gate 释放表示允许入队，**不等于实际已上线**。最终完成必须结合被动 monitor、checker 与 transport drain，不能只依赖 item.done。

### SN 控制

```python
ctl = sn.control                    # 同 sn.driver.control
ctl.hold_reads = True
ctl.hold_limit = 5                   # 0 为无限；限制当前 held 数量
keys = list(ctl.held)                # 由实际接收请求产生
ctl.release(keys[0])                 # 精确释放；不存在的 key 报错
ctl.release_last()                  # 释放当前最后到达的 held
ctl.release_all()                   # 同时关闭后续 hold_reads/hold_writes

ctl.retry_reads_remaining = 4
ctl.retry_writes_remaining = 4
ctl.pcrd_type = 5
ctl.grant_delay = 64
ctl.auto_grant = True
ctl.grant_before_retry = False
```

`hold_writes` 可在写 DBID 响应前持有写事务。`held` 为有序集合，键是 `(reset_epoch, SrcID, TxnID, arrival_serial)`，值包含 req；`held_count` 是累计命中次数，当前数量使用 `len(held)`。超出 hold_limit 的请求正常服务，**不会自动 Retry**。

Retry 策略针对接下来 N 个 `AllowRetry=1` 的 ReadNoSnp/ReadNoSnpSep/ReadOnce 与 WriteNoSnpFull/Ptl；静态重发不再次消耗 N。重发必须匹配原 RetryAck 的 PCrdType 和 `(issuer, recipient, type)` credit，并保持请求语义。`auto_grant=False` 时用 `pending_grants` 的精确键调用 `release_grant(key)`/`release_all_grants()`。grant_delay 从释放后开始；自动且 Retry 先到时，从 Retry 发送排空后开始。PCrdGrant 本身不携带请求 TxnID，`history` 保存本地注入来源。

观察字段：`retry_requested`、`grants_sent`、`credits_consumed`、`credits`、`retry_owed`、`pending_grants`、`history`。这些是控制器状态/入队计数，线上顺序需由 monitor 确认。复位取消等待任务、清空 held/grant/credit/统计并递增 epoch；配置及尚未消耗的 Retry 配额保留，测试需要新配额时重新赋值。

### Snoop 与 credit 延迟

```python
rn.cfg.rn_snoop_response_delay = 1024  # 也可 DelayConfig
rn.cfg.rn_snoop_data_delay = DelayConfig(min_delay=16,
    no_delay_weight=0, min_delay_weight=1)
rn.cfg.rn_snoop_delay_policy = lambda snp: 1024 if snp.txn_id == target_id else 0

rn.cfg.rx_dat_buffer_depth = 4         # buffer depth 在 build 前设置
rn.cfg.dat_credit_return_delay = 1024
rn.cfg.rsp_credit_return_delay = DelayConfig(min_delay=16, max_delay=32,
    no_delay_weight=0, mid_delay_weight=1)
```

snoop callback 优先于全局 snoop 响应 delay；逐 DAT 拍 delay 额外叠加。`driver.delayed_snoops` 记录命中的 SrcID/TxnID/NS/地址/opcode/serial 与采样延迟；`queued=True` 表示该响应全部入 TX 队列。cache 决策在接收 snoop 时执行，数据报文在此时快照，等待不会让另一域/地址写入污染待发数据。

通道设置为 `req/rsp/dat/snp_credit_return_delay`；None 回退 `credit_return_delay`，0 表示立即返还，整数表示固定拍数，DelayConfig 按每个收到的 flit 用 cfg.rng 采样。默认维持原全局值 0。延迟 deadline 使用最小堆，避免随机延迟中后到的短 deadline 被长 deadline 阻塞。每接收通道的 `credit_return_samples` 保存 `(接收周期, 采样延迟)`；在线 credit 仍按真实收发观测检查。

## 规范与检查边界

依据本地 CHI E.b：WEOE §2.8.3；snoop Tables 4-28/30/41/42/43/45；MPAM §11.3、Table 11-5。SnpOnce 保留 UD 的 SnpRespData 编码为 2，不能直接套用 CompData 的 UD_PD=6。SnpQuery 同时按 Table 4-45 保持状态且不回数据。

旧 checker 将所有 SnpNotSharedDirty 的 SD 响应判错过严。Table 4-42 允许 DNGSD=0 时以 SnpRespData_SD(3) 保留脏责任；DNGSD=1 仍禁止 SD，无数据的该响应也仍禁止。此修正基于规范，不是为接受 DUT 输出而放宽。UC 保留错误、非法 PassDirty、原 F13 MPAM 错误都有独立负例。Stash MPAM 的跨端口传播关系仍由集成环境检查；REQ.NS 与 REQ.MPAMNS 不强制相等。

## 运行与移交

从仓库根目录运行：

```bash
PYTHONPATH="$PWD:$PWD/tb" PYVIP_CHI_SEED=202 python3 tb/run_tests.py vcs
python3 -m unittest discover -s tb -p test_gap_repairs.py
python3 tb/test_checker.py
```

仅新增线缆组可加 `COCOTB_TEST_FILTER=test_gap_wire`。失败、skip 或无 testcase 均使 runner 非零退出。完整通过记录见 `work/vip_gap_fixes/final_results.json`；保留的 `results.xml` 不依赖下次被覆盖的 build 目录。

集成 agent 仍需保持原29 case/31 case-seed 门槛和 1056 笔事务检查，特别是：F14 RR/RW/WR/WW 双方向真实重叠；F15/F18 真实 seq_hit；F19 DUT outstanding=1→0；F22 容量5/16请求/11 Retry；F24 容量2/4/6/31；F25 四类与混合 WRR 竞争；F20/F21 实际通道 stall/recover。SN 持有容量测试证明控制接口可以构造窗口，不证明这些 HNF 内部行为正确。

F13 旧 MPAMNS 错包必须继续判失败。当前工程已有的 CMN Stash 失败也保留为 FAIL；下一次真实 DUT 验收需重新生成构建指纹，不能将旧基线当作本次源码结果。
