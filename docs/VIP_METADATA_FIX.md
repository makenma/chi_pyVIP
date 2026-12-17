# QoS、TraceTag 与 ReturnNID 补齐

后续补齐普通`SnpRespData`/`SnpResp`的每拍QoS/TraceTag继承，VCS完整40/40通过；见 [PYVIP-SNPRESP-METADATA-002](VIP_SNPRESP_METADATA_002_FIX.md)。下文保留前次修复范围和39项回归证据。

2026-11-05，按本次用户要求修改4个库文件：`item.py`、`sequences.py`、`rn_driver.py`、`sn_driver.py`。checker、monitor、link、DUT和真实CMN夹具均未修改。

|接口/路径|实现|
|---|---|
|SN CompData|每拍QoS/TraceTag继承对应REQ；覆盖普通返回、DMT及Atomic返回。共用生成路径的DataSepResp同样继承|
|RN DCT|直达CompData继承收到的forwarding SNP的QoS/TraceTag；该DCT事务发给Home的SnpRespFwded/SnpRespDataFwded也继承|
|RN REQ TraceTag|`ChiRnItem.trace_tag`，默认0，仅接受0/1；`ChiRnXactSequence(trace_tag=...)`透传；Retry重发保留|
|RN REQ ReturnNID|`ChiRnItem.return_nid`，默认None表示本RN NodeID；显式0/非零值直接编码。`ChiRnXactSequence(return_nid=...)`透传|

普通请求与原SV的ReturnNID=0逐位对齐可这样设置：

```python
seq = ChiRnXactSequence(
    "sv_aligned_read", xact_type=XactType.READNOSNP,
    addr=0x8000, data_size=64,
    qos=7, trace_tag=1, return_nid=0,
)
await seq.start(rn_agent.sequencer)
```

手动构造`ChiRnItem`时使用相同字段名。未设置ReturnNID时保持此前行为，不把NodeID全局改为0；ReturnTxnID、SrcID/TgtID均不受该override影响。Stash使用`stash_nid/stash_lpid/stash_lpid_valid`原编码，不能同时设置`return_nid`；冲突或越界会在分配TxnID、建立上下文和发送REQ之前报错。

## 验证

定向VCS **5/5 PASS**，包括新REQ控制、SN两种返回路径/数据格式、DCT两种回Home形式、Atomic和Retry。Python配置边界 **3/3 PASS（18个子场景）**；完整独立VCS回归 **39/39 PASS**，原有协议正反向验收 **53/53 PASS**。见 [结果摘要](../tb/work/metadata_20261105/results.json)、[完整回归日志](../tb/work/metadata_20261105/full.log)、[协议验收结果](../tb/work/metadata_20261105/protocol_reverse/results.json)。运行前后源码指纹一致。

[检查机制与case list](../tb/work/metadata_20261105/checking_methodology.md) 描述每项刺激、实际引脚、固定bit位置、数据参考与完成门槛。所有VCS案保留原monitor/checker零错误、无force-close、事务排空及数据断言；新增metadata断言覆盖每拍，不只检查首拍。

单元夹具初次因重复使用pyuvm组件名失败；改为每个实例唯一命名，原配置断言不变。保留 [初次夹具日志](../tb/work/metadata_20261105/unit_setup_failure.log) 和 [修复后结果](../tb/work/metadata_20261105/unit.log)。

本轮未重跑真实CMN 34案，前轮34/34属于之前的固定源码基线。保留旧manifest及全部结果；新源码需新建或按运行入口更新Python基线后再仿真，不能把旧PASS记到本次改动。此前协议规则矩阵也保留其历史证据，最新同一检查器的53项回归产物单独放在本次目录。

复跑：

```bash
PYTHONPATH="$PWD" python3 tb/test_metadata_controls.py
PYTHONPATH="$PWD:$PWD/tb" PYVIP_CHI_SEED=202 python3 tb/run_tests.py vcs
python3 protocol_parity/run_regression.py --out <新输出目录>
```
