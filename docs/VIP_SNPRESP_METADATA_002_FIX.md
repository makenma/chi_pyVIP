# PYVIP-SNPRESP-METADATA-002 修复

普通snoop路径的`SnpRespData`和`SnpResp`现在都继承触发`SnpFlit`的QoS/TraceTag。库改动仅在`rn_driver.py::_handle_snp()`两处构造器，各增加两个字段；数据响应循环的每个beat都在pack前赋值。

DataID、BE、Resp、DBID/DataPull、cache状态转换、延迟调度和`apply_integrity()`保持原实现。checker、monitor、link、DUT和外部HNF环境未修改。无数据SnpResp的QoS相等属于此VIP的生成策略验收，不增加通用协议规则。

## 实测与验收

未修改VIP时，独立VCS夹具已复现用户报告的 **9/1→0/0**：`ChiOrdinarySnoopMetadataWireTest`在120ns首拍失败，断言记录`(txn=0, offset=0, expected=9/1, actual=0/0)`。修复后使用原case、seed202重跑，7组普通snoop均通过。

新增7组包含4组双拍数据和3组无数据响应，逐拍检查字段、数据、身份、BE、Resp、DataID、完整性及最终状态；原延迟和DataPull测试另外加入非零元数据。原checker零错误、无强制关闭、无在途事务的要求不变。

最终完整独立VCS回归 **40/40 PASS**，包含新增普通snoop案及保留严格门槛的1024拍延迟、DataPull案。源码指纹验证一致，库文件仅`rn_driver.py`变化。见 [results.json](../tb/work/snp_metadata_002_20261105/results.json)和[四行字段补齐diff](../tb/work/snp_metadata_002_20261105/vip_change.diff)。[检查机制及case list](../tb/work/snp_metadata_002_20261105/checking_methodology.md)给出每案刺激和原断言保留情况。

证据：

- [修复前FAIL](../tb/work/snp_metadata_002_20261105/before_fix.log)、[XML](../tb/work/snp_metadata_002_20261105/before_fix.xml)
- [原失败用例修复后PASS](../tb/work/snp_metadata_002_20261105/fixed_directed.log)
- [完整VCS回归](../tb/work/snp_metadata_002_20261105/full.log)
- [归因及变更范围](../tb/work/snp_metadata_002_20261105/triage.json)

旧独立夹具没有结构化UID事务日志，提取器如实标记incomplete；保留原始VCS断言和日志，不伪造相关事务。

本轮未运行外部`hnf_ut`的F05/F18/F20，也未重跑CMN34案。外部原FAIL及本次用户提供的修复清单保持不变，需在集成环境更新VIP后按原入口复跑；不能把独立夹具PASS记为这些DUT用例PASS。

复跑独立VCS：

```bash
PYTHONPATH="$PWD:$PWD/tb" PYVIP_CHI_SEED=202 python3 tb/run_tests.py vcs
```

仅运行相关三案时设置`COCOTB_TEST_FILTER='ChiOrdinarySnoopMetadataWireTest|ChiGapSnoopDelayNsWireTest|ChiDataPullStashFormsWireTest'`。
