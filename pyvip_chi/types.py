"""
CHI 类型定义：通道、事务类型、opcode、缓存状态、线上 Resp 编码、属性编码.

关键区分（对应审核意见 #2）：

* :class:`RespState` — RN 本地 cacheline 状态（I/UC/UD/SC/SD）
* :class:`WireResp` — **线上** Resp 字段编码（CHI-E：Resp[1:0] = 权限
  状态（0=I/1=Shared/2=Unique/3=SharedDirty），Resp[2] = PassDirty）。
  两套编码通过 :func:`state_to_wire` / :func:`wire_permission` 转换，
  禁止直接把本地状态值送上总线。

opcode 数值以目标 DUT 的 `dsu_chie_defines.sv`（CHI Issue E）为权威
锚点，并与 AMBA 5 CHI 规范交叉验证。
"""

from enum import Enum, IntEnum, unique


# ----------------------------------------------------------------------
# 通道
# ----------------------------------------------------------------------
@unique
class ChiChannel(Enum):
    """CHI 虚拟通道."""

    REQ = "req"
    RSP = "rsp"
    DAT = "dat"
    SNP = "snp"


# ----------------------------------------------------------------------
# REQ 通道 opcode（数值 = flit Opcode 字段编码，锚定 dsu_chie_defines）
# ----------------------------------------------------------------------
@unique
class ReqOpcode(IntEnum):
    LCRD_RETURN = 0x00
    READ_SHARED = 0x01
    READ_CLEAN = 0x02
    READ_ONCE = 0x03
    READ_NOSNP = 0x04
    PCRD_RETURN = 0x05
    READ_UNIQUE = 0x07
    CLEAN_SHARED = 0x08
    CLEAN_INVALID = 0x09
    MAKE_INVALID = 0x0A
    CLEAN_UNIQUE = 0x0B
    MAKE_UNIQUE = 0x0C
    EVICT = 0x0D
    READ_NOSNP_SEP = 0x11
    DVM_OP = 0x14
    WRITE_EVICT_FULL = 0x15
    WRITE_CLEAN_FULL = 0x17
    WRITE_UNIQUE_PTL = 0x18
    WRITE_UNIQUE_FULL = 0x19
    WRITE_BACK_PTL = 0x1A
    WRITE_BACK_FULL = 0x1B
    WRITE_NOSNP_PTL = 0x1C
    WRITE_NOSNP_FULL = 0x1D
    CLEAN_SHARED_PERSIST_SEP = 0x13
    WRITE_UNIQUE_FULL_STASH = 0x20
    WRITE_UNIQUE_PTL_STASH = 0x21
    STASH_ONCE_SHARED = 0x22
    STASH_ONCE_UNIQUE = 0x23
    READ_ONCE_CLEAN_INVALID = 0x24
    READ_ONCE_MAKE_INVALID = 0x25
    READ_NOT_SHARED_DIRTY = 0x26
    CLEAN_SHARED_PERSIST = 0x27
    ATOMIC_STORE = 0x28
    ATOMIC_STORE_CLR = 0x29
    ATOMIC_STORE_EOR = 0x2a
    ATOMIC_STORE_SET = 0x2b
    ATOMIC_STORE_SMAX = 0x2c
    ATOMIC_STORE_SMIN = 0x2d
    ATOMIC_STORE_UMAX = 0x2e
    ATOMIC_STORE_UMIN = 0x2f
    ATOMIC_LOAD = 0x30
    ATOMIC_LOAD_CLR = 0x31
    ATOMIC_LOAD_EOR = 0x32
    ATOMIC_LOAD_SET = 0x33
    ATOMIC_LOAD_SMAX = 0x34
    ATOMIC_LOAD_SMIN = 0x35
    ATOMIC_LOAD_UMAX = 0x36
    ATOMIC_LOAD_UMIN = 0x37
    ATOMIC_SWAP = 0x38
    ATOMIC_COMPARE = 0x39
    PREFETCH_TGT = 0x3A
    STASH_ONCE_SEP_SHARED = 0x47
    STASH_ONCE_SEP_UNIQUE = 0x48
    MAKE_READ_UNIQUE = 0x41
    WRITE_EVICT_OR_EVICT = 0x42
    WRITE_UNIQUE_ZERO = 0x43
    WRITE_NOSNP_ZERO = 0x44
    READ_PREFER_UNIQUE = 0x4C
    # 写 + CMO 合并（NoSnp/Unique/CopyBack 全/部分 × CleanShared/CleanInvalid/
    # CleanSharedPersistSep），opcode 区间 0x50..0x66
    WNSF_CLEAN_SHARED = 0x50
    WNSF_CLEAN_INVALID = 0x51
    WNSF_CLEAN_SHARED_PERSIST_SEP = 0x52
    WNUF_CLEAN_SHARED = 0x54
    WNUF_CLEAN_SHARED_PERSIST_SEP = 0x56
    WBF_CLEAN_SHARED = 0x58
    WBF_CLEAN_INVALID = 0x59
    WBF_CLEAN_SHARED_PERSIST_SEP = 0x5A
    WCF_CLEAN_SHARED = 0x5C
    WCF_CLEAN_SHARED_PERSIST_SEP = 0x5E
    WNSP_CLEAN_SHARED = 0x60
    WNSP_CLEAN_INVALID = 0x61
    WNSP_CLEAN_SHARED_PERSIST_SEP = 0x62
    WNUP_CLEAN_SHARED = 0x64
    WNUP_CLEAN_SHARED_PERSIST_SEP = 0x66


# ----------------------------------------------------------------------
# RSP 通道 opcode
# ----------------------------------------------------------------------
@unique
class RspOpcode(IntEnum):
    LCRD_RETURN = 0x00
    SNP_RESP = 0x01
    COMP_ACK = 0x02
    RETRY_ACK = 0x03
    COMP = 0x04
    COMPDBID_RESP = 0x05
    DBID_RESP = 0x06
    PCRD_GRANT = 0x07
    READ_RECEIPT = 0x08
    SNP_RESP_FWD = 0x09
    TAG_MATCH = 0x0A
    RESP_SEP_DATA = 0x0B
    PERSIST = 0x0C
    COMP_PERSIST = 0x0D
    DBID_RESP_ORD = 0x0E
    STASH_DONE = 0x10
    COMP_STASH_DONE = 0x11


# ----------------------------------------------------------------------
# DAT 通道 opcode（目标 DUT 该字段 4bit）
# ----------------------------------------------------------------------
@unique
class DatOpcode(IntEnum):
    LCRD_RETURN = 0x0
    SNP_RESP_DATA = 0x1
    COPY_BACK_WR_DATA = 0x2
    NON_COPY_BACK_WR_DATA = 0x3
    COMP_DATA = 0x4
    SNP_RESP_DATA_PTL = 0x5
    SNP_RESP_DATA_FWD = 0x6
    WRITE_DATA_CANCEL = 0x7
    DATA_SEP_RESP = 0xB
    NCB_WR_DATA_COMP_ACK = 0xC


# ----------------------------------------------------------------------
# SNP 通道 opcode
# ----------------------------------------------------------------------
@unique
class SnpOpcode(IntEnum):
    LCRD_RETURN = 0x00
    SNP_SHARED = 0x01
    SNP_CLEAN = 0x02
    SNP_ONCE = 0x03
    SNP_NOT_SHARED_DIRTY = 0x04
    SNP_UNIQUE_STASH = 0x05
    SNP_MAKE_INVALID_STASH = 0x06
    SNP_UNIQUE = 0x07
    SNP_CLEAN_SHARED = 0x08
    SNP_CLEAN_INVALID = 0x09
    SNP_MAKE_INVALID = 0x0A
    SNP_STASH_UNIQUE = 0x0B
    SNP_STASH_SHARED = 0x0C
    SNP_DVM_OP = 0x0D
    SNP_QUERY = 0x10
    SNP_SHARED_FWD = 0x11
    SNP_CLEAN_FWD = 0x12
    SNP_ONCE_FWD = 0x13
    SNP_NOT_SHARED_DIRTY_FWD = 0x14
    SNP_PREFER_UNIQUE = 0x15
    SNP_PREFER_UNIQUE_FWD = 0x16
    SNP_UNIQUE_FWD = 0x17

    @property
    def is_fwd(self) -> bool:
        return self in _FWD_SNPS

    @property
    def must_invalidate(self) -> bool:
        """失效类 snoop（响应 Resp[1:0] 必须为 I）."""
        return self in _INVALIDATE_SNPS


_FWD_SNPS = frozenset({
    SnpOpcode.SNP_SHARED_FWD, SnpOpcode.SNP_CLEAN_FWD, SnpOpcode.SNP_ONCE_FWD,
    SnpOpcode.SNP_NOT_SHARED_DIRTY_FWD, SnpOpcode.SNP_UNIQUE_FWD,
    SnpOpcode.SNP_PREFER_UNIQUE_FWD,
})

_INVALIDATE_SNPS = frozenset({
    SnpOpcode.SNP_UNIQUE_STASH, SnpOpcode.SNP_UNIQUE,
    SnpOpcode.SNP_CLEAN_INVALID, SnpOpcode.SNP_MAKE_INVALID,
    SnpOpcode.SNP_MAKE_INVALID_STASH, SnpOpcode.SNP_UNIQUE_FWD,
})


# ----------------------------------------------------------------------
# RN 事务类型（对应 svt_chi_rn_transaction::xact_type_enum）
# ----------------------------------------------------------------------
# 注意：不加 @unique —— READNOTSHAREDDIRTY 是 READNOTDIRTY 的规范名别名
class XactType(Enum):
    """RN 发起的事务类型（激励级命名，与 SVT VIP 一致）."""

    READNOSNP = "ReadNoSnp"
    READONCE = "ReadOnce"
    READCLEAN = "ReadClean"
    READNOTDIRTY = "ReadNotDirty"
    # Issue E 规范名（stimulus/原厂用此名）；SVT 名作别名
    READNOTSHAREDDIRTY = "ReadNotDirty"
    READSHARED = "ReadShared"
    READUNIQUE = "ReadUnique"
    CLEANSHARED = "CleanShared"
    CLEANINVALID = "CleanInvalid"
    MAKEINVALID = "MakeInvalid"
    CLEANUNIQUE = "CleanUnique"
    WRITENOSNPPTL = "WriteNoSnpPtl"
    WRITENOSNPFULL = "WriteNoSnpFull"
    WRITEUNIQUEPTL = "WriteUniquePtl"
    WRITEUNIQUEFULL = "WriteUniqueFull"
    WRITEBACKPTL = "WriteBackPtl"
    WRITEBACKFULL = "WriteBackFull"
    WRITECLEANFULL = "WriteCleanFull"
    # ---- v0.3 新增（CMN 验收清单缺口） ----
    READONCECLEANINVALID = "ReadOnceCleanInvalid"
    READONCEMAKEINVALID = "ReadOnceMakeInvalid"
    READPREFERUNIQUE = "ReadPreferUnique"
    MAKEUNIQUE = "MakeUnique"
    MAKEREADUNIQUE = "MakeReadUnique"
    CLEANSHAREDPERSIST = "CleanSharedPersist"
    CLEANSHAREDPERSISTSEP = "CleanSharedPersistSep"
    EVICT = "Evict"
    PREFETCHTGT = "PrefetchTgt"
    PCRDRETURN = "PCrdReturn"
    WRITEEVICTFULL = "WriteEvictFull"
    WRITEEVICTOREVICT = "WriteEvictOrEvict"
    WRITENOSNPZERO = "WriteNoSnpZero"
    WRITEUNIQUEZERO = "WriteUniqueZero"
    STASHONCESHARED = "StashOnceShared"
    STASHONCEUNIQUE = "StashOnceUnique"
    STASHONCESEPSHARED = "StashOnceSepShared"
    STASHONCESEPUNIQUE = "StashOnceSepUnique"
    WRITEUNIQUEFULLSTASH = "WriteUniqueFullStash"
    WRITEUNIQUEPTLSTASH = "WriteUniquePtlStash"
    WNSFCLEANSHARED = "WriteNoSnpFullCleanShared"
    WNSFCLEANINVALID = "WriteNoSnpFullCleanInvalid"
    WNSFCLEANSHAREDPERSISTSEP = "WriteNoSnpFullCleanSharedPersistSep"
    WNUFCLEANSHARED = "WriteUniqueFullCleanShared"
    WNUFCLEANSHAREDPERSISTSEP = "WriteUniqueFullCleanSharedPersistSep"
    WBFCLEANSHARED = "WriteBackFullCleanShared"
    WBFCLEANINVALID = "WriteBackFullCleanInvalid"
    WBFCLEANSHAREDPERSISTSEP = "WriteBackFullCleanSharedPersistSep"
    WCFCLEANSHARED = "WriteCleanFullCleanShared"
    WCFCLEANSHAREDPERSISTSEP = "WriteCleanFullCleanSharedPersistSep"
    WNSPCLEANSHARED = "WriteNoSnpPtlCleanShared"
    WNSPCLEANINVALID = "WriteNoSnpPtlCleanInvalid"
    WNSPCLEANSHAREDPERSISTSEP = "WriteNoSnpPtlCleanSharedPersistSep"
    WNUPCLEANSHARED = "WriteUniquePtlCleanShared"
    WNUPCLEANSHAREDPERSISTSEP = "WriteUniquePtlCleanSharedPersistSep"

    ATOMICSTORE = "AtomicStore"
    ATOMICLOAD = "AtomicLoad"
    ATOMICSWAP = "AtomicSwap"
    ATOMICCOMPARE = "AtomicCompare"

    @property
    def is_atomic(self):
        return self.name.startswith("ATOMIC")

    @property
    def opcode(self) -> ReqOpcode:
        return _XACT_TO_REQ_OPCODE[self]

    @property
    def is_read(self) -> bool:
        return self in _READ_TYPES

    @property
    def is_write(self) -> bool:
        return self in _WRITE_TYPES

    @property
    def is_maintenance(self) -> bool:
        return self in _MAINT_TYPES

    @property
    def is_copyback(self) -> bool:
        """写数据使用 CopyBackWrData（WriteBack/WriteClean/WriteEvict）."""
        return self in _COPYBACK_TYPES

    @property
    def is_partial(self) -> bool:
        return self in (XactType.WRITENOSNPPTL, XactType.WRITEUNIQUEPTL,
                        XactType.WRITEBACKPTL, XactType.WRITEUNIQUEPTLSTASH)

    @property
    def is_zero_write(self) -> bool:
        return self in (XactType.WRITENOSNPZERO, XactType.WRITEUNIQUEZERO)

    @property
    def is_stash(self) -> bool:
        return self.name.startswith("STASHONCE") or self in (
            XactType.WRITEUNIQUEFULLSTASH, XactType.WRITEUNIQUEPTLSTASH)

    @property
    def is_write_cmo(self) -> bool:
        """写 + CMO 合并族（0x50..0x66）."""
        return (not self.is_read and not self.is_maintenance
                and self not in _WRITE_TYPES and self.opcode >= 0x50)

    @property
    def is_evict(self) -> bool:
        return self in (XactType.EVICT, XactType.WRITEEVICTOREVICT)

    @property
    def is_coherent(self) -> bool:
        """是否为 snoopable（一致性域内）事务类型."""
        return self not in (XactType.PCRDRETURN, XactType.READNOSNP, XactType.WRITENOSNPPTL,
                            XactType.WRITENOSNPFULL, XactType.WRITENOSNPZERO,
                            XactType.WNSFCLEANSHARED, XactType.WNSFCLEANINVALID,
                            XactType.WNSFCLEANSHAREDPERSISTSEP,
                            XactType.WNSPCLEANSHARED, XactType.WNSPCLEANINVALID,
                            XactType.WNSPCLEANSHAREDPERSISTSEP)


_READ_TYPES = frozenset({
    XactType.READNOSNP, XactType.READONCE, XactType.READCLEAN,
    XactType.READNOTDIRTY, XactType.READSHARED, XactType.READUNIQUE,
    XactType.READONCECLEANINVALID, XactType.READONCEMAKEINVALID,
    XactType.READPREFERUNIQUE,
})
_WRITE_TYPES = frozenset({
    XactType.WRITENOSNPPTL, XactType.WRITENOSNPFULL, XactType.WRITEUNIQUEPTL,
    XactType.WRITEUNIQUEFULL, XactType.WRITEBACKPTL, XactType.WRITEBACKFULL,
    XactType.WRITECLEANFULL, XactType.WRITEEVICTFULL,
    XactType.WRITEEVICTOREVICT, XactType.WRITENOSNPZERO,
    XactType.WRITEUNIQUEZERO, XactType.WRITEUNIQUEFULLSTASH,
    XactType.WRITEUNIQUEPTLSTASH, XactType.WNSFCLEANSHARED,
    XactType.WNSFCLEANINVALID, XactType.WNSFCLEANSHAREDPERSISTSEP,
    XactType.WNUFCLEANSHARED, XactType.WNUFCLEANSHAREDPERSISTSEP,
    XactType.WBFCLEANSHARED, XactType.WBFCLEANINVALID,
    XactType.WBFCLEANSHAREDPERSISTSEP, XactType.WCFCLEANSHARED,
    XactType.WCFCLEANSHAREDPERSISTSEP, XactType.WNSPCLEANSHARED,
    XactType.WNSPCLEANINVALID, XactType.WNSPCLEANSHAREDPERSISTSEP,
    XactType.WNUPCLEANSHARED, XactType.WNUPCLEANSHAREDPERSISTSEP,
})
_MAINT_TYPES = frozenset({
    XactType.CLEANSHARED, XactType.CLEANINVALID, XactType.MAKEINVALID,
    XactType.CLEANUNIQUE, XactType.MAKEUNIQUE, XactType.MAKEREADUNIQUE,
    XactType.CLEANSHAREDPERSIST, XactType.CLEANSHAREDPERSISTSEP,
    XactType.EVICT, XactType.PREFETCHTGT,
    XactType.STASHONCESHARED, XactType.STASHONCEUNIQUE,
    XactType.STASHONCESEPSHARED, XactType.STASHONCESEPUNIQUE,
})
_COPYBACK_TYPES = frozenset({
    XactType.WRITEBACKPTL, XactType.WRITEBACKFULL, XactType.WRITECLEANFULL,
    XactType.WRITEEVICTFULL, XactType.WRITEEVICTOREVICT,
    XactType.WBFCLEANSHARED, XactType.WBFCLEANINVALID,
    XactType.WBFCLEANSHAREDPERSISTSEP, XactType.WCFCLEANSHARED,
    XactType.WCFCLEANSHAREDPERSISTSEP,
})

_XACT_TO_REQ_OPCODE = {
    XactType.ATOMICSTORE: ReqOpcode.ATOMIC_STORE,
    XactType.ATOMICLOAD: ReqOpcode.ATOMIC_LOAD,
    XactType.ATOMICSWAP: ReqOpcode.ATOMIC_SWAP,
    XactType.ATOMICCOMPARE: ReqOpcode.ATOMIC_COMPARE,
    XactType.READNOSNP: ReqOpcode.READ_NOSNP,
    XactType.READONCE: ReqOpcode.READ_ONCE,
    XactType.READCLEAN: ReqOpcode.READ_CLEAN,
    # SVT 命名 ReadNotDirty 对应 Issue E 的 ReadNotSharedDirty（0x26）
    XactType.READNOTDIRTY: ReqOpcode.READ_NOT_SHARED_DIRTY,
    XactType.READSHARED: ReqOpcode.READ_SHARED,
    XactType.READUNIQUE: ReqOpcode.READ_UNIQUE,
    XactType.CLEANSHARED: ReqOpcode.CLEAN_SHARED,
    XactType.CLEANINVALID: ReqOpcode.CLEAN_INVALID,
    XactType.MAKEINVALID: ReqOpcode.MAKE_INVALID,
    XactType.CLEANUNIQUE: ReqOpcode.CLEAN_UNIQUE,
    XactType.WRITENOSNPPTL: ReqOpcode.WRITE_NOSNP_PTL,
    XactType.WRITENOSNPFULL: ReqOpcode.WRITE_NOSNP_FULL,
    XactType.WRITEUNIQUEPTL: ReqOpcode.WRITE_UNIQUE_PTL,
    XactType.WRITEUNIQUEFULL: ReqOpcode.WRITE_UNIQUE_FULL,
    XactType.WRITEBACKPTL: ReqOpcode.WRITE_BACK_PTL,
    XactType.WRITEBACKFULL: ReqOpcode.WRITE_BACK_FULL,
    XactType.WRITECLEANFULL: ReqOpcode.WRITE_CLEAN_FULL,
    # v0.3
    XactType.READONCECLEANINVALID: ReqOpcode.READ_ONCE_CLEAN_INVALID,
    XactType.READONCEMAKEINVALID: ReqOpcode.READ_ONCE_MAKE_INVALID,
    XactType.READPREFERUNIQUE: ReqOpcode.READ_PREFER_UNIQUE,
    XactType.MAKEUNIQUE: ReqOpcode.MAKE_UNIQUE,
    XactType.MAKEREADUNIQUE: ReqOpcode.MAKE_READ_UNIQUE,
    XactType.CLEANSHAREDPERSIST: ReqOpcode.CLEAN_SHARED_PERSIST,
    XactType.CLEANSHAREDPERSISTSEP: ReqOpcode.CLEAN_SHARED_PERSIST_SEP,
    XactType.EVICT: ReqOpcode.EVICT,
    XactType.PREFETCHTGT: ReqOpcode.PREFETCH_TGT,
    XactType.PCRDRETURN: ReqOpcode.PCRD_RETURN,
    XactType.WRITEEVICTFULL: ReqOpcode.WRITE_EVICT_FULL,
    XactType.WRITEEVICTOREVICT: ReqOpcode.WRITE_EVICT_OR_EVICT,
    XactType.WRITENOSNPZERO: ReqOpcode.WRITE_NOSNP_ZERO,
    XactType.WRITEUNIQUEZERO: ReqOpcode.WRITE_UNIQUE_ZERO,
    XactType.STASHONCESHARED: ReqOpcode.STASH_ONCE_SHARED,
    XactType.STASHONCEUNIQUE: ReqOpcode.STASH_ONCE_UNIQUE,
    XactType.STASHONCESEPSHARED: ReqOpcode.STASH_ONCE_SEP_SHARED,
    XactType.STASHONCESEPUNIQUE: ReqOpcode.STASH_ONCE_SEP_UNIQUE,
    XactType.WRITEUNIQUEFULLSTASH: ReqOpcode.WRITE_UNIQUE_FULL_STASH,
    XactType.WRITEUNIQUEPTLSTASH: ReqOpcode.WRITE_UNIQUE_PTL_STASH,
    XactType.WNSFCLEANSHARED: ReqOpcode.WNSF_CLEAN_SHARED,
    XactType.WNSFCLEANINVALID: ReqOpcode.WNSF_CLEAN_INVALID,
    XactType.WNSFCLEANSHAREDPERSISTSEP: ReqOpcode.WNSF_CLEAN_SHARED_PERSIST_SEP,
    XactType.WNUFCLEANSHARED: ReqOpcode.WNUF_CLEAN_SHARED,
    XactType.WNUFCLEANSHAREDPERSISTSEP: ReqOpcode.WNUF_CLEAN_SHARED_PERSIST_SEP,
    XactType.WBFCLEANSHARED: ReqOpcode.WBF_CLEAN_SHARED,
    XactType.WBFCLEANINVALID: ReqOpcode.WBF_CLEAN_INVALID,
    XactType.WBFCLEANSHAREDPERSISTSEP: ReqOpcode.WBF_CLEAN_SHARED_PERSIST_SEP,
    XactType.WCFCLEANSHARED: ReqOpcode.WCF_CLEAN_SHARED,
    XactType.WCFCLEANSHAREDPERSISTSEP: ReqOpcode.WCF_CLEAN_SHARED_PERSIST_SEP,
    XactType.WNSPCLEANSHARED: ReqOpcode.WNSP_CLEAN_SHARED,
    XactType.WNSPCLEANINVALID: ReqOpcode.WNSP_CLEAN_INVALID,
    XactType.WNSPCLEANSHAREDPERSISTSEP: ReqOpcode.WNSP_CLEAN_SHARED_PERSIST_SEP,
    XactType.WNUPCLEANSHARED: ReqOpcode.WNUP_CLEAN_SHARED,
    XactType.WNUPCLEANSHAREDPERSISTSEP: ReqOpcode.WNUP_CLEAN_SHARED_PERSIST_SEP,
}


# ----------------------------------------------------------------------
# Wire-level request families, shared by passive monitor and checker.
ATOMIC_REQ_OPS = frozenset(ReqOpcode(i) for i in range(0x28, 0x3a))
ATOMIC_RETURN_OPS = frozenset(ReqOpcode(i) for i in range(0x30, 0x3a))

READ_REQ_OPS = frozenset(x.opcode for x in _READ_TYPES) | {ReqOpcode.READ_NOSNP_SEP}
ZERO_WRITE_REQ_OPS = frozenset({ReqOpcode.WRITE_NOSNP_ZERO, ReqOpcode.WRITE_UNIQUE_ZERO})
WRITE_REQ_OPS = frozenset(x.opcode for x in _WRITE_TYPES)
WRITE_DATA_REQ_OPS = WRITE_REQ_OPS - ZERO_WRITE_REQ_OPS
COPYBACK_REQ_OPS = frozenset(x.opcode for x in _COPYBACK_TYPES)
# CHI E.b 2.5.2 and 2.6 Write flows: after all request responses, TxnID
# can be reused while outgoing data/CompAck still use the granted DBID.
# Combined persistence operations have additional responses and are excluded.
WRITE_TXN_REUSE_OPS = frozenset({
    ReqOpcode.WRITE_NOSNP_FULL, ReqOpcode.WRITE_NOSNP_PTL,
    ReqOpcode.WRITE_UNIQUE_FULL, ReqOpcode.WRITE_UNIQUE_PTL,
    ReqOpcode.WRITE_BACK_FULL, ReqOpcode.WRITE_BACK_PTL,
    ReqOpcode.WRITE_CLEAN_FULL, ReqOpcode.WRITE_EVICT_FULL,
    ReqOpcode.WRITE_EVICT_OR_EVICT,
})
STASH_ONCE_REQ_OPS = frozenset({
    ReqOpcode.STASH_ONCE_SHARED, ReqOpcode.STASH_ONCE_UNIQUE,
    ReqOpcode.STASH_ONCE_SEP_SHARED, ReqOpcode.STASH_ONCE_SEP_UNIQUE,
})
STASH_SEP_REQ_OPS = frozenset({ReqOpcode.STASH_ONCE_SEP_SHARED, ReqOpcode.STASH_ONCE_SEP_UNIQUE})

# 本地 cacheline 状态（RN 内部目录）
# ----------------------------------------------------------------------
@unique
class RespState(IntEnum):
    """RN 本地缓存状态（内部模型，**不是**线上编码）."""

    I = 0
    UC = 1
    UD = 2
    SC = 3
    SD = 4

    @property
    def is_valid(self) -> bool:
        return self != RespState.I

    @property
    def is_dirty(self) -> bool:
        return self in (RespState.UD, RespState.SD)

    @property
    def is_shared(self) -> bool:
        return self in (RespState.SC, RespState.SD)

    def __str__(self):
        return self.name


# ----------------------------------------------------------------------
# 线上 Resp 字段编码（RSP[47:45] / DAT[57:55]，3bit）
#   Resp[1:0] = 权限状态：00=I，01=Shared(Clean)，10=Unique，11=SharedDirty
#   Resp[2]   = PassDirty（脏数据随响应交回）
# ----------------------------------------------------------------------
class WireResp(IntEnum):
    I = 0b000
    SC = 0b001
    UC = 0b010
    SD = 0b011        # SharedDirty 不带 PD（瞬态/DCT 场景）
    I_PD = 0b100      # 失效 + 脏数据交回
    SC_PD = 0b101     # 保留 Shared + 脏数据交回
    UD_PD = 0b110     # 保留 Unique + 脏数据（责任随行）
    SD_PD = 0b111     # 保留 SharedDirty + 脏数据交回

    @property
    def permission(self) -> int:
        """Resp[1:0] 权限位（0=I/1=Shared/2=Unique/3=SharedDirty）."""
        return self & 0b11

    @property
    def pass_dirty(self) -> int:
        return (int(self) >> 2) & 1

    def __str__(self):
        return self.name


def wire_resp(permission: int, pass_dirty: int) -> WireResp:
    return WireResp(((pass_dirty & 1) << 2) | (permission & 0b11))


def state_to_wire(state: RespState, pass_dirty: bool = None) -> WireResp:
    """本地状态 -> 线上编码（RN 模型中脏行始终带 PassDirty）."""
    table = {
        RespState.I: WireResp.I,
        RespState.SC: WireResp.SC,
        RespState.UC: WireResp.UC,
        RespState.UD: WireResp.UD_PD,
        RespState.SD: WireResp.SD_PD,
    }
    value = table[state]
    if pass_dirty is not None:
        value = wire_resp(value.permission, int(pass_dirty))
    return value


def wire_to_state(wire: int) -> RespState:
    """线上编码 -> 本地状态（PD 位并入脏标记）."""
    wire = WireResp(wire)
    if wire.permission == 0b00:
        return RespState.I
    if wire.permission == 0b01:
        return RespState.SD if wire.pass_dirty else RespState.SC
    if wire.permission == 0b10:
        return RespState.UD if wire.pass_dirty else RespState.UC
    return RespState.SD   # 0b11 SharedDirty 族


@unique
class RespErr(IntEnum):
    """RespErr 字段编码."""

    OK = 0b00
    EXOK = 0b01
    DERR = 0b10
    NDERR = 0b11

    def __str__(self):
        return self.name


# ----------------------------------------------------------------------
# 属性编码
# ----------------------------------------------------------------------
class MemAttr:
    """REQ flit MemAttr 字段（CHI-E / dsu_chie_defines 的 4 个独立位）.

    bit0 = EarlyWrAck（允许提前写响应）
    bit1 = Device memory
    bit2 = Cacheable
    bit3 = Allocation hint（读/写分配提示 AllHint）
    """

    EWACK = 0b0001
    DEVICE = 0b0010
    CACHEABLE = 0b0100
    ALLOCATE = 0b1000

    @classmethod
    def cacheable(cls, allocate: bool = False) -> int:
        # CHI E.b 2.9.3: Cacheable requires EWA (ACDE = 0101/1101).
        return cls.EWACK | cls.CACHEABLE | (cls.ALLOCATE if allocate else 0)

    @classmethod
    def non_cacheable(cls) -> int:
        return 0b0000

    @classmethod
    def is_cacheable(cls, value: int) -> bool:
        return bool(value & cls.CACHEABLE)

    @classmethod
    def is_device(cls, value: int) -> bool:
        return bool(value & cls.DEVICE)


class SnpAttr(IntEnum):
    """REQ flit SnpAttr 字段（目标 DUT 为 1bit：snoopable 标志）."""

    NON_SNOOPABLE = 0
    SNOOPABLE = 1


class OrderType(IntEnum):
    """REQ flit Order 字段（2bit）."""

    NO_ORDER = 0b00
    ORDERED = 0b01
    RESERVED = 0b10
    RESPONSE = 0b11


# ----------------------------------------------------------------------
# Size 字段与传输窗口
# ----------------------------------------------------------------------
def bytes_to_size(nbytes: int) -> int:
    """字节数 -> Size 字段编码（log2）."""
    if nbytes < 1 or (nbytes & (nbytes - 1)) or nbytes > 128:
        raise ValueError(f"invalid transaction size: {nbytes}")
    return nbytes.bit_length() - 1


def size_to_bytes(size: int) -> int:
    return 1 << size


def line_address(addr: int, line_size: int = 64) -> int:
    return addr & ~(line_size - 1)


def transfer_window(addr: int, nbytes: int, line_size: int = 64) -> int:
    """CHI 2.10：数据窗口按 Size 对齐（返回窗口起始字节在行内的偏移）."""
    return (addr % line_size) // nbytes * nbytes


def data_id_for_offset(offset_in_line: int) -> int:
    """DataID = 传输窗口字节偏移 [5:4]（16B 单位）.

    128-bit 载荷一行 0/1/2/3；256-bit 载荷一行 0/2（与 hnf_ut
    transfer_shape checker 的 valid_data_id 一致）。
    """
    return (offset_in_line >> 4) & 0b11


# ----------------------------------------------------------------------
# 便捷构造
# ----------------------------------------------------------------------
def build_snp_attr(is_snoopable: bool, domain=None) -> SnpAttr:
    del domain  # 目标 DUT 的 SnpAttr 为 1bit，无域信息
    return SnpAttr.SNOOPABLE if is_snoopable else SnpAttr.NON_SNOOPABLE
