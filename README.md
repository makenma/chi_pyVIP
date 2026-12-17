# pyvip_chi — 基于 pyuvm + cocotb 的 AMBA 5 CHI VIP（CHI Issue E）

> 本仓库包含 CHI VIP 和独立测试。两套 HNF 差分环境及其运行记录仅保存在本地。缺少本地 CMN 环境时，单元测试会跳过 5 个依赖该环境的 Stash 映射用例。

**2026-11-06 PCrdReturn补齐：** RN item/sequence新增`XactType.PCRDRETURN`，支持`pcrd_issuer`和`pcrd_type`；driver、monitor、checker按信用身份扣账，REQ实际发送后完成，不覆盖普通事务0或Retry事务。另修复复位后旧发送队列残留。VCS独立回归 **43/43**、协议正反向验收 **53/53**、新增单元 **7/7 PASS**。见 [接口、case与证据](docs/VIP_PCRDRETURN_003_FIX.md)。本轮未跑真实CMN/HNF或原厂动态比较，外部环境的PCrdReturn接入仍需单独完成。

**2026-11-05 普通snoop元数据修复：** `SnpRespData`每个beat及`SnpResp`继承触发SNP的QoS/TraceTag；修复前VCS复现9/1→0/0，修复后完整 **40/40 PASS**，含1024拍延迟和DataPull。见 [修复、case与证据](docs/VIP_SNPRESP_METADATA_002_FIX.md)。外部HNF F05/F18/F20待集成复跑。

**2026-11-05 元数据补齐：** SN数据响应和RN DCT继承QoS/TraceTag；RN item/sequence支持`trace_tag`及可选`return_nid`（显式0可对齐SV）。VCS独立回归 **39/39**、协议正反向验收 **53/53 PASS**。见 [接口、case与结果](docs/VIP_METADATA_FIX.md)。本次未重跑真实CMN34案，下方34/34属于此前源码基线。

**2026-11-05 协议检查修复：23个真实漏报、2个误报已修复；VCS正反向验收53/53、独立回归37/37 PASS。** 原报告另外1个“漏报”（PL-14）按CHI E.b §9.5更正为合法Poison行为。新源码的真实CMN HNF回归 **34/34 PASS、209笔检查事务**。见 [修复报告](protocol_parity/FIX_REPORT.md)、[逐条规则矩阵](protocol_parity/rule_matrix.md)、[反向case list](protocol_parity/case_list.md)。原厂动态比较未运行，仍不能认定完整协议检查等价。

**2026-11-05 激活 credit 修复：** `TxSender` 现从 ACTIVATE 阶段采样 credit，修复4个只记3个；原HNF F21已PASS（真实SN DAT队列峰值4），完整VIP VCS 37/37通过。
见 [修复说明与验收证据](docs/VIP_ACTIVATION_CREDIT_001_FIX.md)。修复后真实CMN HNF完整回归 **34/34 PASS、209笔检查事务、仿真失败0**；单一源码基线，原检查保持不变。下方2026-11-04的34案是历史回归。


**2026-11-04 真实 CMN 验收：** 六项迁移修复与四项控制能力已有34个真实 CMN HNF VCS 场景；最终同一源码基线 **34/34 PASS、209笔检查事务**。
历史用例、运行结果和逐案分析保存在本地。
独立验证为 VCS 27/27、Python单元50/50、checker敏感性8/8。
[原接口交付与需求快照](docs/VIP_GAP_FIXES.md)保持不变；它的“DUT未运行”是先前交付状态，当前结果以上述CMN报告为准。

> **v0.4**（2026-11-04）增加 RN Retry/PCrdGrant、Atomic Store/Load/Swap/Compare、
> Stash/DataPull 隐式读，以及 SN Atomic 内存端点。driver、monitor、checker 同步跟踪
> 信用、数据与事务完成。本地 CMN 环境另含 37 个新增 VCS 用例。

最近一次 Stash 映射审计发现 SC/no-DataPull 的状态保持失败，并修正 EWA 与旧 DIRTY 激励的前提问题；历史 56/56 不再代表当前符合性验收。

`pyvip_chi` 参照 **Synopsys AMBA CHI VIP**（`svt_chi_*`，T-2022.06）的架构与激励模型，
用 **pyuvm 5.x + cocotb 2.x** 实现的 CHI VIP，供 Python 验证环境直接调用。
整体风格与 [axi_pyVIP](../axi_pyVIP)（tvip-axi 的 pyuvm 移植）一致。

**v0.2 按外部审核意见对齐 `~/project/hnf_ut` 的目标 DUT**（RN4+RN8+HNF2+SN0、
CHI Issue E、256-bit 数据载荷、flit 总宽 172/75/133/426）：flit 布局逐字段
复刻 `dsu_chie_defines.sv` 并以金样本位测试独立校验；线上 Resp 编码
（Resp[1:0]=权限 + Resp[2]=PassDirty）与本地 cache 状态分离；写数据/CompAck
按 DBID 与分配方路由；DataID 按总线数据拍宽度计算（256-bit 为 0/2）；SNP 地址去低 3 位；snoop 单响应
框架（SnpRespData 不再与 SnpResp 双发）；TxSender 修复 credit 用尽重复发送并
使 FLITPEND 提前一拍；monitor 支持 TxnID 复用代次、按事务类型完成条件与
PEND 前置检查；新增独立 SN-F agent（普通/DMT 读、DBID 写流）。

## 与 Synopsys CHI VIP 的对应关系

| Synopsys VIP | pyvip_chi | 说明 |
| --- | --- | --- |
| `svt_chi_rn_transaction` | `ChiRnItem` | 字段命名对齐（xact_type/addr/data_size/exp_comp_ack/is_likely_shared/snp_attr_*/mem_attr_* /dat_rsvdc...） |
| `svt_chi_rn_transaction_base_sequence` 派生 | `ChiRnXactSequence` / `ChiRnItemSequence` | 定向/随机事务序列 |
| `svt_chi_rn_agent`（含 cache 模型） | `ChiRnAgent` + `ChiCache` | RN 激励 + cacheline 状态模型 |
| `svt_chi_sn_agent` / interconnect 角色 | `ChiHnAgent`（简化 HN-F） | 响应 Comp/CompData/CompDBIDResp、发起 snoop、内存模型 |
| `svt_chi_rn_if`（信号集） | `ChiBus` | 扁平化信号名，RN/HN 两种视角 |
| link driver（L-credit） | `NodeLink`/`TxSender`/`RxReceiver` | LCRDV credit 流控 + link 激活握手 |
| link/node protocol monitor | `ChiMonitor` | flit 解码、事务重组、credit 检查 |
| `svt_chi_if` + hdl_interconnect | `tb/chi_vip_top.sv` | RN↔HN/SN 交叉连线 + 可选寄存切片 |
| `svt_chi_sn_agent`（SN-F） | `ChiSnAgent`（v0.2） | 内存端点 + ReadReceipt/DMT/DBID 写流 |

## 特性

* **RN agent（激励侧）**
  * 事务级 API：`XactType` 覆盖读（ReadNoSnp/ReadOnce/ReadClean/ReadShared/ReadUnique）、
    写（WriteNoSnp Ptl/Full、WriteUnique Ptl/Full、WriteBack Ptl/Full、WriteCleanFull）、
    维护（CleanShared/CleanInvalid/MakeInvalid/CleanUnique）
  * **cacheline 模型**：I/UC/UD/SC/SD 状态目录；一致性读自动 fill；
    写回/维护操作自动更新状态
  * **snoop 响应决策表**：SnpOnce/Shared/Clean/NotSharedDirty/Unique/
    CleanShared/CleanInvalid/MakeInvalid（含 Fwd 变体），脏行自动回
    SnpRespData + 数据
  * CompAck（ExpCompAck）流程
  * PCrdReturn：`XactType.PCRDRETURN`，指定`pcrd_issuer`/`pcrd_type`归还未使用的protocol credit，发送后完成；不自动取消原Retry事务
* **HN agent（响应侧，简化 HN-F）**
  * 一致性读自动 snoop → 内存/脏数据合并 → CompData（ReadShared→SC，其余 UC）
  * 写：CompDBIDResp + DBID 分配 → NCBWrData/CopyBackWrData 按 BE 合入内存；
    同线在途写数据做读屏障
  * 维护操作：snoop → Comp
  * `request_snoop()` **定向 snoop 测试接口**（返回响应状态 + 脏行数据）
  * 字节级后备存储（写后回读一致）
* **链路层**：L-credit 流控（发送方逐 flit 扣减 credit）、credit 返还延迟/深度可配、
  link 激活握手（TXSACTIVE/TXLINKACTIVEREQ/ACK）、复位自动重建链路
* **monitor**：全通道 flit 被动解码（flit/req/snp/xact 四类 analysis 端口）、
  credit 超发检查
* flit 打包/解包由 **profile 驱动的 LSB 字段表**实现：
  - `dsu_e`（默认推荐）：逐字段复刻目标 DUT `dsu_chie_defines.sv`
    （REQ/RSP/SNP/DAT = 172/75/133/426bit，TxnID/DBID 12bit、NodeID 11bit、
    Addr 48bit、SNP Addr 45bit（去低 3 位）、DAT opcode 4bit、DataID 2bit、
    MemAttr 4 独立位、SnpAttr 1bit、MPAM 11bit、SNP TgtID/REMOTE 路由扩展、
    SrcType/LDID/DevEvent/ChunkValid 扩展；`ChiConfig.dsu_e_rn/hn/sn()` 预设）
  - `generic`：参数化通用布局
* **协议编码独立校验**：`tb/test_chi.py` 的金样本位测试按 dsu_chie_defines
  的位区间（如 REQ Opcode[68:62]、DAT DataID[80:79]、SNP Addr[99:55]）逐字段
  断言，不依赖 pack/unpack 互逆
* 关键协议规则（v0.2）：写数据 flit 的 TxnID=DBID、TgtID=DBID 分配方；
  CompAck 的 TxnID/TgtID 取响应携带的 DBID/HomeNID（无 DBID 时用原请求身份）；
  读数据忽略 BE（IHI0050E.b 13.10.51）、按 DataID 收数；数据窗口按 Size 对齐
  （CHI 2.10）；snoop 响应单框架（带数据只发 SnpRespData）
* 延迟注入（DelayConfig 权重模型，与 axi_pyVIP 一致）：flit 间隔、HN 响应延迟、
  snoop 延迟、credit 返还延迟

## 目录

```
pyvip_chi/            VIP 包本体
  types.py            枚举与编码（opcode 数值、Resp 状态、MemAttr/SnpAttr、Size）
  flit.py             四类 flit 的字段表驱动 pack/unpack + BE 掩码转换
  bus.py              ChiBus 信号映射（RN/HN 视角，对应 svt_chi_rn_if 信号集）
  config.py           ChiConfig / DelayConfig
  item.py             ChiRnItem（字段对齐 svt_chi_rn_transaction）
  cache.py            ChiCache：cacheline 状态机 + snoop 响应决策表
  memory.py           ChiMemory：HN 侧字节级后备存储
  link.py             链路层：L-credit TxSender/RxReceiver + link 激活
  rn_driver.py        RN 协议层 driver（REQ/DAT 发送、RSP/DAT/SNP 处理、cache 维护）
  hn_driver.py        HN 协议层 driver（响应生成、snoop 发起、内存合并）
  sn_driver.py        SN-F driver（普通/DMT 读、ReadReceipt、DBID 写流）
  monitor.py          被动 monitor（flit 解码 / 事务重组 / credit 检查）
  sequencer.py        RN sequencer
  sequences.py        原始事务序列 + cache-aware 序列（load/store/writeback）
  agent.py            ChiRnAgent / ChiHnAgent
tb/                   自测环境
  chi_vip_top.sv      顶层：RN 侧 <-> [寄存切片] <-> HN 侧
  test_chi.py         3 个 pyuvm 测试
  run_tests.py        cocotb_tools runner 入口
```

## 依赖

* Python >= 3.10，pyuvm >= 5.0，cocotb >= 2.0
* 仿真器：Verilator（已验证 5.052）等 cocotb 支持的仿真器

## 快速开始

```bash
python3 tb/run_tests.py vcs              # 独立测试及原始线缆测试
PYVIP_CHI_SEED=123 python3 tb/run_tests.py verilator
```

## 在自己的环境里使用

### 1. 顶层连线

VIP 通过扁平化信号名访问总线。在 tb 顶层中把 RN 侧与 HN（或你的 DUT 互连）
交叉连接（参考 `tb/chi_vip_top.sv`）：RN 的 `txreq/txrsp/txdat` 对应 HN 的
`rxreq/rxrsp/rxdat`，RN 的 `rxrsp/rxdat/rxsnp` 对应 HN 的 `txrsp/txdat/txsnp`；
每个通道的反向 LCRDV 信号直通；link 激活信号两两交叉。

```python
from pyvip_chi import ChiBus

rn_bus = ChiBus.from_entity(dut, "chi_rn_", side="rn")
hn_bus = ChiBus.from_entity(dut, "chi_hn_", side="hn")
```

要求存在 `aclk` / `areset_n`。

### 2. 搭 uvm 环境

```python
import cocotb
import pyuvm
from pyuvm import uvm_test, uvm_env, ConfigDB
from pyvip_chi import (
    ChiConfig, ChiBus, ChiRnAgent, ChiHnAgent,
    ChiRnXactSequence, ChiRnLoadSequence, ChiRnStoreSequence,
    XactType, RespErr, SnpOpcode,
)

class MyEnv(uvm_env):
    def build_phase(self):
        ConfigDB().set(None, "*", "rn_cfg", ChiConfig.rn(node_id=0, peer_node_id=6))
        ConfigDB().set(None, "*", "hn_cfg", ChiConfig.hn(node_id=6, peer_node_id=0))
        self.rn = ChiRnAgent("rn", self,
                             bus=ChiBus.from_entity(cocotb.top, "chi_rn_", side="rn"))
        self.hn = ChiHnAgent("hn", self,
                             bus=ChiBus.from_entity(cocotb.top, "chi_hn_", side="hn"))

@pyuvm.test(timeout_time=300, timeout_unit="us")
class MyTest(uvm_test):
    def build_phase(self):
        self.env = MyEnv("env", self)

    async def run_phase(self):
        self.raise_objection()
        dut = cocotb.top
        cocotb.start_soon(Clock(dut.aclk, 10, unit="ns").start())
        dut.areset_n.value = 0
        await ClockCycles(dut.aclk, 8)
        dut.areset_n.value = 1

        seqr = self.env.rn.sequencer
        # 原始事务（对应 SVT chi_rn_directed_sequence 的用法）
        w = ChiRnXactSequence("w0", xact_type=XactType.WRITENOSNPFULL,
                              addr=0x100000, data_size=64,
                              data=bytes(range(64)))
        await w.start(seqr)
        assert w.item.resp_err == RespErr.OK

        # cache-aware 事务（自动 miss 处理 / 命中判断 / 写回）
        ld = ChiRnLoadSequence("ld", addr=0x100000)       # miss -> ReadShared
        await ld.start(seqr)
        st = ChiRnStoreSequence("st", addr=0x100000,
                                data=bytes(range(64)))    # ReadUnique + 本地写
        await st.start(seqr)

        # 定向 snoop（脏行回数据 + 失效）
        resp, data = await self.env.hn.request_snoop(SnpOpcode.SNP_UNIQUE, 0x100000)
        self.drop_objection()
```

（RN agent 的 cfg/bus 也可以直接以构造参数传入，无需 ConfigDB。）

### 3. 常用 API

**序列**（`await seq.start(rn_agent.sequencer)`，结果在 `seq.item`）：

| 序列 | 用途 |
| --- | --- |
| `ChiRnXactSequence(xact_type=..., addr=..., data=..., ...)` | 一次原始 CHI 事务，显式字段直用，其余按 cfg 随机 |
| `ChiRnItemSequence(item=...)` | 发送手工构造的 item |
| `ChiRnLoadSequence(addr=..., intent="shared"/"unique")` | cache-aware 读：命中直接返回，miss 发 ReadShared/ReadUnique |
| `ChiRnStoreSequence(addr=..., data=..., allocate=True)` | cache-aware 写：Unique 命中本地写（无流量），否则 ReadUnique 分配 |
| `ChiRnWriteBackSequence(addr=..., mode="back"/"clean")` | 脏行写回（WriteBackFull/WriteCleanFull），净行 no-op |

item 级字段（对齐 SVT）：`xact_type, addr, data_size, txn_id, qos, trace_tag, return_nid, ns, excl,
exp_comp_ack, is_likely_shared, snp_attr_is_snoopable, snp_attr_snp_domain_type,
mem_attr_mem_type, data, byte_enable, dat_rsvdc, start_delay, dat_flit_delay`；
响应结果：`resp_err, resp_state, data, dbid, snoop_hits`；
事件：`await item.wait_for_done()`。

`trace_tag`默认0；普通REQ的`return_nid=None`默认本RN NodeID，显式`0`会写入0。Stash仍使用`stash_nid`，与`return_nid`不能同时设置。两个字段均可直接传给`ChiRnXactSequence`。

**HN 侧**：`hn_agent.request_snoop(snp_opcode, addr) -> (RespState, bytes|None)`、
`hn_agent.memory`（后备存储）、`hn_agent.driver.cfg.hn_snoop_enable` 关闭一致性
snoop（纯非一致流量）。

**配置**（`ChiConfig`，RN/HN 各一份，字段宽度与缓冲深度两侧必须一致）：

| 字段 | 说明 |
| --- | --- |
| `node_id` / `peer_node_id` | 节点 id 与对端 id（TgtID/SrcID/ReturnNID） |
| `node_id_width` / `txn_id_width` / `dbid_width` / `address_width` | 字段宽度（默认 7/5/5/44） |
| `dat_data_width` | DAT flit 数据载荷（默认 128bit = 16B/flit） |
| `rx_*_buffer_depth` | 各接收通道 L-credit 数量（默认 8） |
| `credit_return_delay` | 收到 flit 后延迟返还 credit 的周期数 |
| `req/rsp/dat/snp_flit_delay` | flit 发送间隔（DelayConfig 权重模型） |
| `rn_default_exp_comp_ack` / `rn_auto_cache_fill` | RN 行为开关 |
| `hn_snoop_enable` / `hn_comp_delay` / `hn_dat_delay` / `hn_snp_delay` | HN 行为与延迟 |

**monitor 端口**：`flit_port`（每 flit）、`req_port`（REQ）、`snp_port`（SNP）、
`xact_port`（重组完成的 RN 事务）、`error_count`（credit 超发计数）。

## 自测覆盖

`tb/test_chi.py`（Verilator，多随机种子通过；flit 布局 = dsu_e）：

1. `ChiFlitGoldenTest` — 金样本位测试：字段位置逐位等于 dsu_chie_defines
2. `ChiNonCoherentTest` — SVT 示例式定向：WriteNoSnpFull/Ptl（随机 BE）+
   ReadNoSnp 回读比对、偏移小尺寸读（DataID 偏移路径）、dat_rsvdc、CompAck
3. `ChiCoherentCacheTest` — cache-aware load/store、cacheline 状态断言
   （SC/UC/UD）、命中无流量、HN 定向 SnpUnique（脏行单响应 SnpRespData/I_PD +
   失效 + 内存合并）、WriteBackFull 写回、CleanInvalid 维护、
   SnpShared 对 SC/UC 的降级检查、monitor 排空断言
4. `ChiSnTest` — RN↔SN 直连：ReadNoSnp/WriteNoSnpFull（CompDBIDResp + DBID
   数据流）
5. `ChiSnDmtTest` — SN DMT：ReadReceipt + CompData 直达 ReturnNID
   （TxnID=ReturnTxnID、HomeNID=请求方、DBID=下游 TxnID）
6. `ChiRandomTest` — 120 次随机 load/store + 周期性 CleanInvalid 失效
   （保证真实总线流量 ≥40 笔）、全链路随机延迟、浅 credit（depth 2-3 +
   credit 返还延迟）、寄存切片真实启用、参考模型比对 + 最终写回后内存一致
   + monitor 完整性（error_count==0、无未完成记录、credit/PEND 检查）

## 当前验证范围

* 本地 DUT 验证入口为 `cmn_hnf_diff/`，使用 CMN-700 HN-F、两个 RN 和一个 SN。
  当前实现包括 DCT、分离读响应、DBIDRespOrd、独立 Stash 请求的完成跟踪。
* `(NS, line)` 隔离与普通 SNP MPAM 默认值检查已有独立端点验收。后续 DUT 覆盖包括
  Retry/Atomic/DataPull 的复杂交错、Atomic 大端配置、跨端口 MPAM 策略及 MTE/Poison 注错。
  请求枚举、独立端点验收和 DUT 验收分别记录。
* flit 字段表集中在 `flit.py` 的 `_dsu_e_tables`，与 dsu_chie_defines 逐位
  对应（金样本位测试守护）；如 DUT 定义更新只需改这一张表
* 部分读（< line_size）不自动 fill cacheline；事务地址需自然对齐
* 中途复位：链路自动重建，在途事务按 NDERR 标记完成；跨通道同拍的
  TxnID 复用由 monitor 按 generation 强制收尾（`force_closed_count`）

## License

Apache-2.0
