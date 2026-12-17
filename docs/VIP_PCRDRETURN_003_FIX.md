# PYVIP-PCRDRETURN-003：发送、记账与完成

2026-11-06，已补RN侧PCrdReturn控制请求，依据CHI E.b §2.6.6、§2.11和附录A。VCS完整独立回归 **43/43 PASS**、原有协议正反向验收 **53/53 PASS**；新增账本单元验证 **7/7 PASS**。

## 公开接口

```python
seq = ChiRnXactSequence(
    "return_unused_credit",
    xact_type=XactType.PCRDRETURN,
    pcrd_issuer=2,
    pcrd_type=3,
    qos=9,
    trace_tag=1,
)
await seq.start(rn_agent.sequencer)
```

`ChiRnItem`提供相同的`pcrd_issuer`、`pcrd_type`字段；issuer默认None表示`cfg.peer_node_id`，显式0合法；PCrdType范围0～15。发送前须已拥有该issuer/type的未使用credit。缺credit、issuer/type错误或越界会报错，不等待未来grant，也不发送REQ。

输出REQ为opcode5、AllowRetry=0、TxnID=0，TgtID为credit发放节点，SrcID为本RN；QoS/TraceTag保留。地址、Size、内存属性、ReturnNID等不适用字段归零，忽略普通请求的这些默认配置。`cfg.rn_allow_retry`不会把该控制请求变为可Retry。显式非零TxnID或ExpCompAck=1会拒绝。

## 账本与完成

- driver原子预留一个`(issuer, PCrdType)`信用，避免与Retry重发或并发归还重复消费。接收者由本RN身份确定；错误recipient的PCrdGrant会拒绝。
- checker、monitor独立按线上`(recipient, issuer, PCrdType)`记录grant，并在合法重发或PCrdReturn时扣除。无credit、错误身份/类型、重复归还、非法控制字段均命中R7，不扣掉其他合法余额。
- PCrdReturn使用独立控制项，不占用普通TxnID分配器，也不覆盖活动事务0或等待Retry的事务0。monitor发布已完成control记录，checker不建立普通活动记录。
- `item.done`在REQ真实发送drain后触发，不等待Comp/DBID/DAT，不伪造普通completion。它可能等待同一REQ发送队列的其他流量排空。driver预留到实际上线之间，driver可用余额与被动账本暂时不同；归还完成后三方对应余额一致。
- 返回未使用credit不会自动取消原Retry事务；若grant已被自动重发消费，就不能再次归还。未用到的其他issuer/type信用可独立归还，原Retry仍可继续。

## 复位失败与修复

首轮定向VCS为2/3 PASS，复位案暴露旧NodeLink只取消发送线程、未清理队列的问题：复位前排队的PCrdReturn在新epoch重新发出，credit已清零，R7正确报错。

修复为复位清除TX/RX队列、TX outstanding/L-credit及链路激活事件；待发送control以NDERR结束，RN/checker/monitor的protocol-credit与retry账本清空。没有修改TxSender激活边沿credit采样。原失败case/seed先重跑通过，再运行完整回归，未放宽检查。

[原失败日志](../tb/work/pcrdreturn_003_20261106/directed_initial.log) · [归因](../tb/work/pcrdreturn_003_20261106/reset_failure/error_analysis.log) · [原失败重跑](../tb/work/pcrdreturn_003_20261106/reset_retry.log)

独立夹具没有结构化UID事务日志，提取器标记incomplete；原始日志/XML保留，不伪造事务关联。

## 验收与接入边界

新增线上正例覆盖多issuer/type、issuer0、type0、默认issuer、事务0与Retry共存、元数据保持和不依赖响应的完成。负例逐条匹配 **9个预期R7（checker和monitor各9个）**，不以任意错误充当通过。复位案还确认排队时item未完成，同一credit不能被两个归还预留。

[结果摘要](../tb/work/pcrdreturn_003_20261106/results.json) · [完整VCS日志](../tb/work/pcrdreturn_003_20261106/full.log) · [检查机制与case list](../tb/work/pcrdreturn_003_20261106/checking_methodology.md) · [规则映射](../tb/work/pcrdreturn_003_20261106/rule_matrix.json)

本轮补的是RN高层接口及被动checker/monitor。没有修改外部hnf_ut的`env/retry.py`、QoS资源/退休或reset/epoch逻辑；那些环境分支仍需单独接入。没有运行F01–F29、真实CMN34案或原厂双端比较，也不声称SN/HN主动模型已处理PCrdReturn。

复跑：

```bash
PYTHONPATH="$PWD" python3 tb/test_pcrdreturn.py
PYTHONPATH="$PWD:$PWD/tb" PYVIP_CHI_SEED=202 python3 tb/run_tests.py vcs
python3 protocol_parity/run_regression.py --out <新输出目录>
```
