"""
CHI flit 打包/解包（profile 驱动，字段表从 LSB 开始）.

两种 profile（对应审核意见 #1：不再硬编码通道宽度）：

* ``"generic"``  — 参数化通用布局（教学/简单互连用）
* ``"dsu_e"``    — **逐字段复刻目标 DUT 的 `dsu_chie_defines.sv`**
  （CHI Issue E，REQ/RSP/SNP/DAT = 172/75/133/426 bit，TxnID/DBID 12bit、
  NodeID 11bit、Addr 48bit、SNP Addr 45bit（去掉低 3 位）、DAT opcode 4bit、
  DataID 2bit、MemAttr 4 独立位、SnpAttr 1bit、MPAM 11bit，含
  SrcType/LDID/DevEvent/ChunkValid/SNP TgtID+REMOTE 扩展）

两侧（RN/HN/SN）共用同一套表，pack/unpack 互逆；对接 DUT 时以
``tb/test_chi.py`` 的金样本位测试（按 dsu_chie_defines 的位区间）为
独立编码校验。
"""

from .types import ChiChannel


def be_mask_to_bytes(mask: int, nbytes: int) -> bytes:
    """BE 位掩码 -> 每字节 0/1 数组."""
    return bytes((mask >> i) & 1 for i in range(nbytes))


def bytes_to_be_mask(be_bytes) -> int:
    """每字节 0/1 数组 -> BE 位掩码."""
    return sum((1 << i) for i, b in enumerate(be_bytes) if b)


def odd_parity_datacheck(data: bytes) -> int:
    """DAT flit DataCheck 字段：每字节奇校验位（bit b = byte_b odd parity）.

    与原厂 VIP 实测轨迹一致（hnf_ut F03/F08 trace 逐字节验证）。
    """
    return sum((1 - (bin(b).count("1") & 1)) << i for i, b in enumerate(data))


def chunk_valid_of(be_mask: int, nbytes: int) -> int:
    """ChunkValid 字段：每 16B chunk 内存在有效字节则该 chunk 置位."""
    bits_set = 0
    for half in range(nbytes // 16):
        if (be_mask >> (half * 16)) & ((1 << 16) - 1):
            bits_set |= 1 << half
    return bits_set


def _generic_tables(w):
    """通用参数化布局."""
    req = [
        ("qos", "qos_width"), ("tgt_id", "node_id_width"),
        ("src_id", "node_id_width"), ("txn_id", "txn_id_width"),
        ("return_nid", "node_id_width"), ("stash_nid_valid", 1),
        ("return_txn_id", "txn_id_width"), ("opcode", "opcode_width"),
        ("size", 3), ("addr", "address_width"), ("ns", 1),
        ("likely_shared", 1), ("allow_retry", 1), ("order", 2),
        ("pcrd_type", 4), ("mem_attr", 4), ("snp_attr", 1),
        ("lpid", "lpid_width"), ("excl", 1), ("exp_comp_ack", 1),
        ("trace_tag", 1),
    ]
    rsp = [
        ("qos", "qos_width"), ("tgt_id", "node_id_width"),
        ("src_id", "node_id_width"), ("txn_id", "txn_id_width"),
        ("opcode", "rsp_opcode_width"), ("resp_err", 2), ("resp", 3),
        ("fwd_state", 3), ("cbusy", 3), ("dbid", "dbid_width"),
        ("pcrd_type", 4), ("trace_tag", 1),
    ]
    dat = [
        ("qos", "qos_width"), ("tgt_id", "node_id_width"),
        ("src_id", "node_id_width"), ("txn_id", "txn_id_width"),
        ("home_nid", "node_id_width"), ("opcode", "dat_opcode_width"),
        ("resp_err", 2), ("resp", 3), ("fwd_state", 3), ("cbusy", 3),
        ("dbid", "dbid_width"), ("ccid", 2), ("data_id", "data_id_width"),
        ("trace_tag", 1), ("rsvdc", "dat_rsvdc_width"),
        ("be", "be_width"), ("data", "dat_data_width"),
    ]
    snp = [
        ("qos", "qos_width"), ("src_id", "node_id_width"),
        ("txn_id", "txn_id_width"), ("fwd_nid", "node_id_width"),
        ("fwd_txn_id", "txn_id_width"), ("opcode", "rsp_opcode_width"),
        ("addr", "snp_addr_width"), ("ns", 1), ("do_not_go_to_sd", 1),
        ("ret_to_src", 1), ("trace_tag", 1),
    ]
    return {"req": req, "rsp": rsp, "dat": dat, "snp": snp}


def _dsu_e_tables(w):
    """dsu_chie_defines.sv 的精确布局（CHI Issue E + HNF 扩展）."""
    req = [
        ("qos", "qos_width"), ("tgt_id", "node_id_width"),
        ("src_id", "node_id_width"), ("txn_id", "txn_id_width"),
        ("return_nid", "node_id_width"), ("stash_nid_valid", 1),
        ("return_txn_id", "txn_id_width"), ("opcode", "opcode_width"),
        ("size", 3), ("addr", "address_width"), ("ns", 1),
        ("likely_shared", 1), ("allow_retry", 1), ("order", 2),
        ("pcrd_type", 4), ("mem_attr", 4), ("snp_attr", 1),
        ("lpid", "lpid_width"), ("excl", 1), ("exp_comp_ack", 1),
        ("tag_op", 2), ("trace_tag", 1), ("mpam", "mpam_width"),
        ("rsvdc", "dat_rsvdc_width"), ("src_type", 4), ("ldid", "ldid_width"),
    ]
    rsp = [
        ("qos", "qos_width"), ("tgt_id", "node_id_width"),
        ("src_id", "node_id_width"), ("txn_id", "txn_id_width"),
        ("opcode", "rsp_opcode_width"), ("resp_err", 2), ("resp", 3),
        ("fwd_state", 3), ("cbusy", 3), ("dbid", "dbid_width"),
        ("pcrd_type", 4), ("tag_op", 2), ("trace_tag", 1),
        ("dev_event", 2),
    ]
    dat = [
        ("qos", "qos_width"), ("tgt_id", "node_id_width"),
        ("src_id", "node_id_width"), ("txn_id", "txn_id_width"),
        ("home_nid", "node_id_width"), ("opcode", "dat_opcode_width"),
        ("resp_err", 2), ("resp", 3), ("fwd_state", 4), ("cbusy", 3),
        ("dbid", "dbid_width"), ("ccid", 2), ("data_id", "data_id_width"),
        ("tag_op", 2), ("tag", 8), ("tag_update", 2), ("trace_tag", 1),
        ("rsvdc", "dat_rsvdc_width"), ("be", "be_width"),
        ("data", "dat_data_width"), ("data_check", "data_check_width"),
        ("poison", "poison_width"), ("chunk_valid", 2), ("dev_event", 2),
    ]
    snp = [
        ("qos", "qos_width"), ("src_id", "node_id_width"),
        ("txn_id", "txn_id_width"), ("fwd_nid", "node_id_width"),
        ("fwd_txn_id", "txn_id_width"), ("opcode", "rsp_opcode_width"),
        ("addr", "snp_addr_width"), ("ns", 1), ("do_not_go_to_sd", 1),
        ("ret_to_src", 1), ("trace_tag", 1), ("mpam", "mpam_width"),
        ("ldid", "ldid_width"), ("tgt_id", "node_id_width"), ("remote", 1),
    ]
    return {"req": req, "rsp": rsp, "dat": dat, "snp": snp}


def _cmn_e_tables(w):
    """CMN-700 r3p0 por_chix_defines.v CHIX 布局（RN-I TB：NID=11、TxnID=12、
    MPAM=11、MTE=1、256b 数据、DataCheck=0；REQ/RSP/DAT = 162/73/390 bit）.

    由 rni_verify/rni_feature/vip_rni/extract_fields.py 从安装交付的
    por_chix_defines.v 逐字段求值生成——请用生成器更新，勿手改。
    """
    req = [
        ("qos", 4), ("tgt_id", 11), ("src_id", 11), ("txn_id", 12),
        ("return_nid", 11), ("stash_nid_valid", 1), ("return_txn_id", 12),
        ("opcode", 7), ("size", 3), ("addr", 48), ("ns", 1),
        ("likely_shared", 1), ("allow_retry", 1), ("order", 2),
        ("pcrd_type", 4), ("mem_attr", 4), ("snp_attr", 1), ("lpid", 5),
        ("group_id_ext", 3), ("excl", 1), ("exp_comp_ack", 1), ("tag_op", 2),
        ("trace_tag", 1), ("mpam", 11), ("rsvdc", 4),
    ]
    rsp = [
        ("qos", 4), ("tgt_id", 11), ("src_id", 11), ("txn_id", 12),
        ("opcode", 5), ("resp_err", 2), ("resp", 3), ("fwd_state", 3),
        ("cbusy", 3), ("dbid", 12), ("pcrd_type", 4), ("tag_op", 2),
        ("trace_tag", 1),
    ]
    dat = [
        ("qos", 4), ("tgt_id", 11), ("src_id", 11), ("txn_id", 12),
        ("home_nid", 11), ("opcode", 4), ("resp_err", 2), ("resp", 3),
        ("data_source", 4), ("cbusy", 3), ("dbid", 12), ("ccid", 2),
        ("data_id", 2), ("tag_op", 2), ("tag", 8), ("tu", 2),
        ("trace_tag", 1), ("rsvdc", 4), ("be", 32), ("data", 256),
        ("data_check", "data_check_width"), ("poison", 4),
    ]
    # RN-I 不收 snoop；表仅为 API 完整性保留。
    snp = [
        ("qos", 4), ("src_id", 11), ("txn_id", 12), ("fwd_nid", 11),
        ("fwd_txn_id", 12), ("opcode", 5), ("addr", 45), ("ns", 1),
        ("do_not_go_to_sd", 1), ("ret_to_src", 1), ("trace_tag", 1),
    ]
    return {"req": req, "rsp": rsp, "dat": dat, "snp": snp}


_PROFILES = {"generic": _generic_tables, "dsu_e": _dsu_e_tables,
             "cmn_e": _cmn_e_tables}


class FlitWidths:
    """flit 字段宽度集合 + profile 字段表（由 ChiConfig 提供）."""

    def __init__(
        self,
        node_id_width: int = 7,
        txn_id_width: int = 5,
        dbid_width: int = None,
        address_width: int = 44,
        qos_width: int = 4,
        dat_rsvdc_width: int = 4,
        lpid_width: int = 8,
        opcode_width: int = 7,
        rsp_opcode_width: int = 5,
        dat_opcode_width: int = 5,
        dat_data_width: int = 128,
        data_check_width: int = None,   # None -> dat_data_width//8（旧行为）
        data_id_width: int = None,
        mpam_width: int = 11,
        ldid_width: int = 6,
        snp_addr_drop_bits: int = 3,
        profile: str = "generic",
    ):
        if profile not in _PROFILES:
            raise ValueError(f"unknown flit profile: {profile}")
        self.profile = profile
        self.node_id_width = node_id_width
        self.txn_id_width = txn_id_width
        self.dbid_width = txn_id_width if dbid_width is None else dbid_width
        self.address_width = address_width
        self.qos_width = qos_width
        self.dat_rsvdc_width = dat_rsvdc_width
        self.lpid_width = lpid_width
        self.opcode_width = opcode_width
        self.rsp_opcode_width = rsp_opcode_width
        self.dat_opcode_width = dat_opcode_width
        self.dat_data_width = dat_data_width
        self._dc_width_override = data_check_width
        self.mpam_width = mpam_width
        self.ldid_width = ldid_width
        self.snp_addr_drop_bits = snp_addr_drop_bits
        # data_id 按 16B 单元索引 64B 行（0/1/2/3）-> 2bit
        if data_id_width is None:
            data_id_width = (64 // 16 - 1).bit_length()
        self.data_id_width = data_id_width
        self._tables = _PROFILES[profile](self)

    # ------------------------------------------------------------------
    @property
    def snp_addr_width(self) -> int:
        """SNP flit 地址字段宽度（协议去掉低 3 位）."""
        return self.address_width - self.snp_addr_drop_bits

    @property
    def be_width(self) -> int:
        return self.dat_data_width // 8

    @property
    def data_check_width(self) -> int:
        if getattr(self, "_dc_width_override", None) is not None:
            return self._dc_width_override
        return self.dat_data_width // 8

    @property
    def poison_width(self) -> int:
        return max(1, self.dat_data_width // 64)

    def fields(self, channel: str):
        """通道字段表 [(name, width), ...]（LSB -> MSB）."""
        return self._tables[channel if isinstance(channel, str)
                            else channel.value]

    def flit_width(self, channel: str) -> int:
        total = 0
        for _name, width in self.fields(channel):
            total += self.resolve(width)
        return total

    def resolve(self, width) -> int:
        if isinstance(width, int):
            return width
        return int(getattr(self, width))

    def offsets(self, channel: str):
        table = {}
        pos = 0
        for name, width in self.fields(channel):
            table[name] = (pos, self.resolve(width))
            pos += self.resolve(width)
        return table

    def __repr__(self):
        return (f"FlitWidths(profile={self.profile!r}, nid={self.node_id_width}, "
                f"txn={self.txn_id_width}, addr={self.address_width}, "
                f"data={self.dat_data_width}, "
                f"w(req/rsp/dat/snp)={self.flit_width('req')}/"
                f"{self.flit_width('rsp')}/{self.flit_width('dat')}/"
                f"{self.flit_width('snp')})")


class _FlitBase:
    """字段表驱动的 pack/unpack 基类（表来自 widths profile）."""

    CHANNEL: ChiChannel = None

    def __init__(self, widths: FlitWidths, **fields):
        self.widths = widths
        self._table = widths.offsets(self._channel_key())
        for name, _w in self._table.items():
            setattr(self, name, 0)
        for name, value in fields.items():
            if name not in self._table:
                raise TypeError(
                    f"{type(self).__name__} profile {widths.profile!r} "
                    f"has no field {name}")
            setattr(self, name, value)

    @classmethod
    def _channel_key(cls) -> str:
        return cls.CHANNEL.value

    @property
    def flit_width(self) -> int:
        total = 0
        for _n, w in self.widths.fields(self._channel_key()):
            total += self.widths.resolve(w)
        return total

    # ------------------------------------------------------------------
    def pack(self) -> int:
        """打包成整数（高位补零到 flit 总宽）."""
        value = 0
        for name, (pos, width) in self._table.items():
            field = int(getattr(self, name))
            if field < 0 or field >> width:
                raise ValueError(
                    f"{type(self).__name__}.{name} = {field:#x} "
                    f"doesn't fit in {width} bits")
            value |= field << pos
        return value

    @classmethod
    def unpack(cls, widths: FlitWidths, raw: int):
        """从整数解包."""
        flit = cls(widths)
        for name, (pos, width) in flit._table.items():
            setattr(flit, name, (raw >> pos) & ((1 << width) - 1))
        return flit

    def apply_integrity(self, valid_byte_mask=None):
        """按 data/be 填充 DataCheck 与 ChunkValid（存在这些字段时）.

        目标 DUT 会消费写路径上的 DataCheck/ChunkV；缺失会导致 flit
        被接收但数据被静默丢弃（differential DIFF-004 实测）。
        """
        table = getattr(self, "_table", None)
        if table is None or "data" not in table:
            return self
        nbytes = self.widths.be_width
        data = int(getattr(self, "data", 0)).to_bytes(nbytes, "little")
        if "data_check" in table and self.widths.data_check_width > 0:
            setattr(self, "data_check", odd_parity_datacheck(data))
        if "chunk_valid" in table:
            # Device ChunkV describes transported 16B chunks, not which bytes
            # update memory. A zero-BE write still transports its data beat.
            mask = int(getattr(self, "be", (1 << nbytes) - 1)) if valid_byte_mask is None else valid_byte_mask
            setattr(self, "chunk_valid", chunk_valid_of(mask, nbytes))
        return self

    def __repr__(self):
        fields = [f"{n}={getattr(self, n, 0)}" for n, _w in self._table]
        return f"{type(self).__name__}({', '.join(fields)})"


class ReqFlit(_FlitBase):
    """REQ 通道 flit（profile 决定总宽；dsu_e = 172bit）."""

    CHANNEL = ChiChannel.REQ


class RspFlit(_FlitBase):
    """RSP 通道 flit（dsu_e = 75bit）."""

    CHANNEL = ChiChannel.RSP


class DatFlit(_FlitBase):
    """DAT 通道 flit（dsu_e = 426bit，数据载荷 256bit = 32B）."""

    CHANNEL = ChiChannel.DAT


class SnpFlit(_FlitBase):
    """SNP 通道 flit（dsu_e = 133bit，Addr 为去掉低 3 位的地址）.

    dsu_e profile 含 HNF 路由扩展（尾部 tgt_id/remote 字段）。
    """

    CHANNEL = ChiChannel.SNP
