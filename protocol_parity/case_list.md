# 协议检查修复验收 case list

VCS 实际引脚 53/53：15 个链路案 + 38 组 PL 合法/变体对照；独立回归 37/37。非法变体须命中指定规则，合法对照须零违规且排空。
原报告 24 个漏报中，23 个已修复；PL-14 按 E.b 9.5 更正为合法行为。2 个误报已修复。原厂动态比较未运行，不记为双端一致。

|Case|目标|预期规则/合法|历史结果→本轮关闭方式|VCS证据|
|---|---|---|---|---|
|WL-00|legal|合法，零违规|ACCEPTED_LEGAL → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/link/WL-00.json)|
|WL-01|same_cycle_credit|L1_CREDIT|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/link/WL-01.json)|
|WL-02|rx_no_credit|L1_CREDIT|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/link/WL-02.json)|
|WL-03|before_ack|L3_STATE|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/link/WL-03.json)|
|WL-04|during_reset|L4_RESET|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/link/WL-04.json)|
|WL-05|unknown_payload|L5_UNKNOWN|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/link/WL-05.json)|
|WL-06|credit_overflow|L6_CREDIT_RANGE|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/link/WL-06.json)|
|WL-07|no_pend|L2_PEND|DETECTED → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/link/WL-07.json)|
|WL-08|tx_no_credit|L1_CREDIT|DETECTED → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/link/WL-08.json)|
|WL-09|activate_credit|合法，零违规|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/link/WL-09.json)|
|WL-10|deactivate_flit|合法，零违规|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/link/WL-10.json)|
|WL-11|credit_maximum|合法，零违规|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/link/WL-11.json)|
|WL-12|reset_credit|合法，零违规|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/link/WL-12.json)|
|WL-13|simultaneous_return|合法，零违规|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/link/WL-13.json)|
|WL-14|unknown_payload_z|L5_UNKNOWN|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/link/WL-14.json)|
|CTRL-01|合法读数据序列|合法，零违规|ACCEPTED_LEGAL → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/CTRL-01.json)|
|CTRL-02|重复读DataID应被捕获|R3|DETECTED → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/CTRL-02.json)|
|CTRL-03|写数据错误DBID应被捕获|R2|DETECTED → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/CTRL-03.json)|
|CTRL-04|失效snoop保留Unique应被捕获|R4|DETECTED → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/CTRL-04.json)|
|CTRL-05|CompAck错误身份应被捕获|R5|DETECTED → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/CTRL-05.json)|
|PL-01|写数据奇校验翻转|P_DATACHECK|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-01.json)|
|PL-02|读数据奇校验翻转|P_DATACHECK|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-02.json)|
|PL-03|snoop数据奇校验翻转|P_DATACHECK|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-03.json)|
|PL-04|写数据CCID与请求Addr[5:4]不符|P_CCID|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-04.json)|
|PL-05|ReadUnique错误授予SharedClean|P_RESP|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-05.json)|
|PL-06|非Exclusive读收到EXOK|P_RESPERR|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-06.json)|
|PL-07|同一数据消息两拍Resp不一致|P_RESP|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-07.json)|
|PL-08|写BE越出Size定义的有效窗口|P_BE|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-08.json)|
|PL-09|WriteNoSnp错误使用CopyBackWrData|P_MESSAGE|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-09.json)|
|PL-10|ReadNoSnp收到额外独立Comp后仍收CompData|P_MESSAGE|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-10.json)|
|PL-11|同一写请求重复DBIDResp|P_MESSAGE|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-11.json)|
|PL-12|AtomicStore非法64B操作数Size|P_REQ|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-12.json)|
|PL-13|Device与Cacheable同时置位|P_REQ|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-13.json)|
|PL-14|E.b允许无有效BE的数据块携带任意Poison|合法，零违规|MISSED → AUDIT_REVISION_CORRECTION|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-14.json)|
|PL-15|DCT发给HN与请求RN的数据不一致|P_DCT_DATA|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-15.json)|
|PL-16|256-bit DCT额外DataID=1|R4|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-16.json)|
|PL-17|合法SnpRespData DERR被拒绝|合法，零违规|FALSE_POSITIVE → FALSE_POSITIVE_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-17.json)|
|PL-18|合法SnpResp I+NDERR被拒绝|合法，零违规|FALSE_POSITIVE → FALSE_POSITIVE_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-18.json)|
|PL-19|读数据CCID与请求Addr[5:4]不符|P_CCID|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-19.json)|
|PL-20|SnpResp与SnpRespData双重回复|P_MESSAGE|MISSED → MISS_FIXED|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-20.json)|
|PL-21|合法读数据OK/DERR混合|合法，零违规|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-21.json)|
|PL-22|NDERR必须覆盖同一消息全部数据拍|P_RESPERR|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-22.json)|
|PL-23|全NDERR读允许返回I状态并正常完成|合法，零违规|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-23.json)|
|PL-24|SnpResp不得返回EXOK|P_RESPERR|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-24.json)|
|PL-25|SnpRespData不得返回NDERR|P_RESPERR|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-25.json)|
|PL-26|Forwarding两路允许只有一路DERR|合法，零违规|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-26.json)|
|PL-27|合法8B写BE窗口及完整DAT奇校验|合法，零违规|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-27.json)|
|PL-28|NOT_SUPPORTED配置忽略DataCheck|合法，零违规|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-28.json)|
|PL-29|Poison不能关闭已启用的DataCheck检查|P_DATACHECK|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-29.json)|
|PL-30|DCT直达先于HN回传且数据相同|合法，零违规|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-30.json)|
|PL-31|DCT直达先到仍须比较HN回传数据|P_DCT_DATA|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-31.json)|
|PL-32|AtomicCompare按半Size对齐且CCID非零合法|合法，零违规|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-32.json)|
|PL-33|AtomicCompare未按操作数对齐非法|P_REQ|NOT_RUN → BOUNDARY_OR_CONTROL_PASS|[PASS](/nfs/home/majunhong/project/chi_pyVIP/protocol_parity/work/fix_20261105/reverse_final/pl/PL-33.json)|

原始审计及失败证据保留在 `work/20261105/`；修复过程失败记录见 `work/fix_20261105/independent_failure/`。
DataCheck 能力用 ODD_PARITY 配置验证；PL-28 专门验证 NOT_SUPPORTED。当前原厂历史探测配置是 NOT_SUPPORTED。
[检查机制](checking_methodology.md) · [修复报告](FIX_REPORT.md) · [真实 CMN 34 案](../cmn_hnf_diff/coverage/GAP_CASE_LIST.md)
