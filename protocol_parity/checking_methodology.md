# pyVIP 与 AMBA VIP 协议检查对照方法

初始阶段是检查器审计；2026-11-05 后续按用户要求修复 VIP/monitor/checker，保留初始审计产物，不修改 DUT 或原有 CMN 测试，不把正常流量回归全绿视为检查器等价。
参照本地 Synopsys AMBA SVT T-2022.06 的 `doc/chi_protocol_check_list.txt`、公开配置接口及 CHI E.b 规范。
目录中的旧 A/B 规则描述必须核对 E.b，不能直接把历史描述当作当前版全部规则。

## 配置与证据等级

当前环境为 CHI-E、RN-F/SN-F、256-bit DAT，节点 LL/PL 检查打开，system monitor 关闭；
DataCheck 默认为 NOT_SUPPORTED，Poison 打开。Parity 探针标记为需要 ODD_PARITY 的能力检查，不能算作当前原厂配置必报项。
协议检查器内部实现包含受保护代码，公开目录不保证覆盖所有 Issue-E 扩展检查。

区分：公开规则对照、Python反例、实际VCS线级反例、双端实测。AMBA许可证在0时刻checkout失败，
本轮不产生任何双端一致PASS。已有旧simv仅作许可证探测，不计为当前源码的功能运行。

## PL探针

`run_probes.py` 构建合法对照序列，每个对照必须在当前 `ProtocolRuleEngine` 下零违规且排空；
再改变目标字段或增加特定非法事件。相同 SrcID/TxnID、DBID/HomeNID 的上下文保持可定位。
输入直接送入被动引擎，不调用driver、不使用driver完成状态。输出包括逐事件新增违规、最终在途数、
原厂规则ID/原文行号、实际字段和完整packed flit，便于以后两端重放。

规则依据包括：数据消息Resp一致、非exclusive不得EXOK、CCID来自Addr[5:4]、写BE不得越窗、
写消息类型与请求类型匹配、响应唯一性、Atomic Size、MemAttr组合、Poison与BE、
DCT双路数据一致、DataID有效集合及snoop单一响应。合法错误路径按CHI E.b §9.4.7 Table9-14：
SnpResp可返回I+NDERR；SnpRespData可返回DERR。具体探针与原厂ID逐条保存在结果JSON。

误报：合法变体产生违规。漏报：非法变体零违规；另记录是否排空，避免把终止时仍有pending的情况误写为完整接受。
审计脚本返回0仅表示证据收集完成，不表示检查器合格。结果中的MISSED/FALSE_POSITIVE未清零、原厂仍未配对运行时，不得签核一致。
对照组包括合法读、重复DataID、错误DBID、失效snoop保留Unique及错误CompAck，用于确认检查器实际执行。
这些是PL引擎级证据；独立CMN scoreboard的定向断言不冒充库的通用协议检查。

## VCS线级探针

复用 `tb/chi_vip_top.sv` 直通夹具，手工驱动两侧实际信号；仅实例化原 `ChiMonitor` 和
`ChiProtocolChecker`，不启动NodeLink或事务driver。第一案是合法credit在先、PEND提前、RUN状态发一笔PrefetchTgt。
各案复位、独立实例和结果文件；每个上升沿记录reset、link请求/应答、SACTIVE、PEND、FLITV、LCRDV、payload。
因此输入确实到达monitor，不用修改monitor算法来模拟检测。

目标反例为同拍消费credit、RX方向超发、ACK前发flit、reset期间FLITV、有效payload含X、
credit超过协议上限。合法对照与缺PEND/无TXcredit的已知违规构成敏感性对照。
采样后读取两个组件的真实错误计数和checker违规；结果区分probe运行完成与协议检查符合性。
VCS XML通过只表示探针成功执行和实际波形条件命中，不能标成“VIP一致通过”。

## 完整性与边界

保存被审计Python源码、规范、原厂目录/配置、探针源码及运行产物指纹；原始许可失败日志和探针构造错误保留。
未编译/未运行的原厂注错结果保持BLOCKED_LICENSE。所有公开规则进入逐条矩阵，未逐条验证的项目保持未证实；
不把名字匹配或一个反例通过当作完整规则等价。系统级一致性/顺序与可选性能检查单列，避免与当前关闭配置混算。

## 修复验收（2026-11-05）

先 P0 链路层，再 P1 协议层。`link_checks.py` 独立按各通道上升沿检查前一拍 credit/PEND、握手状态、复位、credit 上限；有效信号采用严格 X/Z 读取。ACT 收到的 credit 保留，DEACT 允许协议表规定的有效传输，复位清账；不拿同拍新 credit 支付当拍发送。

`run_regression.py` 在 VCS 实际引脚运行 15 个链路用例及 38 组 PL 对照。每组先完整运行合法基线，要求 monitor/checker 零错误且排空，再运行单项变体；非法变体必须命中指定规则，不接受“有任意报错就算通过”。PL 负例不得带链路层错误。保存实际采样 flit 与字段、指定规则及完整违规记录。

P1 覆盖 DataCheck（完整 DAT 的逐字节奇校验，含 BE=0 字节；NOT_SUPPORTED 显式关闭）、CCID、请求 Size/MemAttr/Atomic、读写 Resp/RespErr、多拍一致性、写 BE 窗口/数据消息类型、重复响应、DCT 两路数据与 DataID。错误和 Poison 数据不用于有效数据值一致性判断，但不关闭已启用的奇校验。SnpResp 的 I+NDERR、SnpRespData 的 DERR 按 E.b 9.4.7 合法编码接受，非法编码仍拒绝。

原 PL-14 是审计版本误判：E.b 9.5 允许全 8 字节 BE 无效时 Poison 任意值，因此列为合法对照；不新增错误限制。原记录“24 个漏报”中实际有 23 个需修复，此项必须单列修正，不能报告为已修复漏报。AtomicCompare 按 E.b 2.10.5 的半 Size 操作数地址对齐，PL-32/33 检验合法及非法边界；CCID 保持原 Addr[5:4] 检查。

独立 37 案维持原完成、数据和排空断言；Atomic 夹具补正确 CCID，并把 SN Atomic 地址移至非零 CCID 的同拍内位置。真实 CMN 仍使用原批准的 34 案及原独立 scoreboard/coverage 门槛。源码冻结后从 smoke 开始执行，失败保留日志逐案定位，再优先重跑原失败项。38 组 PL 还独立做 Python 引擎验收；这些与 VCS 共用刺激定义，不声称为两个独立参考模型。

最终结果以 `work/fix_20261105/` 及新 CMN campaign 的实际 JSON/XML 为准。所有这些验收均不等于原厂 AMBA 运行时对比；未实测的规则仍未证实。
