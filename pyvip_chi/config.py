"""
配置对象（对应 svt_chi_node_configuration / svt_chi_system_configuration）.

节点 id、各类字段宽度、RX 缓冲深度（决定 L-credit 数量）、延迟注入等。
"""

import random

from .flit import FlitWidths
from .types import SnpAttr


class DelayConfig:
    """延迟/间隔的随机配置（与 axi_pyVIP 一致的权重抽取模型）.

    * ``no_delay_weight``  -> 0
    * ``min_delay_weight`` -> min_delay
    * ``mid_delay_weight`` -> [min_delay, max_delay] 均匀分布
    * ``max_delay_weight`` -> max_delay
    """

    def __init__(
        self,
        min_delay: int = 0,
        max_delay: int = 0,
        no_delay_weight: int = 1,
        min_delay_weight: int = 0,
        mid_delay_weight: int = 0,
        max_delay_weight: int = 0,
    ):
        self.min_delay = int(min_delay)
        self.max_delay = int(max_delay)
        self.no_delay_weight = int(no_delay_weight)
        self.min_delay_weight = int(min_delay_weight)
        self.mid_delay_weight = int(mid_delay_weight)
        self.max_delay_weight = int(max_delay_weight)

    def next(self, rng: random.Random = None) -> int:
        rng = rng or random
        choices = []
        weights = []
        if self.no_delay_weight > 0:
            choices.append(0)
            weights.append(self.no_delay_weight)
        if self.min_delay > 0 and self.min_delay_weight > 0:
            choices.append(self.min_delay)
            weights.append(self.min_delay_weight)
        if self.max_delay > self.min_delay and self.mid_delay_weight > 0:
            choices.append(rng.randint(self.min_delay, self.max_delay))
            weights.append(self.mid_delay_weight)
        if (
            self.max_delay > 0
            and self.max_delay_weight > 0
            and self.max_delay > self.min_delay
        ):
            choices.append(self.max_delay)
            weights.append(self.max_delay_weight)
        if not choices:
            return 0
        return rng.choices(choices, weights=weights, k=1)[0]

    def __repr__(self):
        return (f"DelayConfig(min={self.min_delay}, max={self.max_delay}, "
                f"no_w={self.no_delay_weight}, min_w={self.min_delay_weight}, "
                f"mid_w={self.mid_delay_weight}, max_w={self.max_delay_weight})")


class ChiConfig:
    """CHI 节点配置（RN/HN agent 共用一类，按字段区分）."""

    def __init__(self, **overrides):
        # 节点标识
        self.node_id: int = 0            # 本节点 NODEID
        self.peer_node_id: int = 6       # 对端节点（RN 的 HN / HN 的 RN）
        self.node_type: str = "rn"       # "rn" | "hn" | "sn"

        # 字段宽度（两侧必须一致；与 tb 顶层参数对应）
        self.node_id_width: int = 7
        self.txn_id_width: int = 5
        self.dbid_width: int = None      # None -> 与 txn_id_width 一致
        self.address_width: int = 44
        self.dat_data_width: int = 128   # DAT flit 数据载荷（16B）

        # flit 布局 profile："generic" | "dsu_e"（目标 DUT dsu_chie_defines）
        self.flit_profile: str = "generic"
        self.mpam_width: int = 11
        self.ldid_width: int = 6
        self.snp_addr_drop_bits: int = 3
        self.dat_opcode_width: int = 5
        self.dat_rsvdc_width: int = 4
        # A physical DAT DataCheck field is checked by default. Generic layouts
        # without that field are unaffected. Explicitly match NOT_SUPPORTED when
        # connecting to an interface that does not implement Data_Check.
        self.datacheck_type: str = 'ODD_PARITY'

        # cacheline
        self.line_size: int = 64

        # link 层：接收侧缓冲深度 = 可发放的 L-credit 数
        self.rx_req_buffer_depth: int = 8
        self.rx_rsp_buffer_depth: int = 8
        self.rx_dat_buffer_depth: int = 8
        self.rx_snp_buffer_depth: int = 8
        # 收到 flit 后延迟返还 credit 的周期数（0=立即）
        self.credit_return_delay: int = 0
        self.req_credit_return_delay = None
        self.rsp_credit_return_delay = None
        self.dat_credit_return_delay = None
        self.snp_credit_return_delay = None

        # flit 发送间隔（周期数）随机注入
        self.req_flit_delay = DelayConfig()
        self.rsp_flit_delay = DelayConfig()
        self.dat_flit_delay = DelayConfig()
        self.snp_flit_delay = DelayConfig()

        # link 激活前等待周期（复位释放后驱动 TXLINKACTIVEREQ 前的延时）
        self.link_activate_delay: int = 0

        # ---- RN 行为 ----
        # 读类事务响应默认带 ExpCompAck（对应 SVT 示例：read exp_comp_ack=1）
        self.rn_default_exp_comp_ack: bool = False
        self.rn_allow_retry: bool = False
        self.rn_data_pull: bool = False
        self.rn_likely_shared: bool = True   # ReadShared 的 LikelyShared
        self.rn_use_mem_attr_cacheable: bool = True
        # cache 行为：一致性读完成时是否自动 fill cacheline
        self.rn_auto_cache_fill: bool = True
        self.rn_src_type: int = 0  # DSU profile only; environment may select 13
        self.rn_snoop_response_delay = DelayConfig()
        self.rn_snoop_data_delay = DelayConfig()
        self.rn_snoop_delay_policy = None  # callable(SnpFlit) -> cycles or DelayConfig

        # ---- SN 行为（ChiSnAgent）----
        self.sn_dmt_enable: bool = False  # DMT：读数据直达 ReturnNID
        self.sn_dmt_mode: str = "auto"    # "auto"（按 ReturnNID 判断）| "force
        self.sn_comp_delay = DelayConfig()
        self.sn_dat_delay = DelayConfig()

        # ---- HN 行为 ----
        self.hn_snoop_enable: bool = True    # 一致性请求是否发 snoop
        self.hn_comp_delay = DelayConfig()   # Comp/CompDBIDResp 响应延迟
        self.hn_dat_delay = DelayConfig()    # CompData 发送延迟
        self.hn_snp_delay = DelayConfig()    # Snoop 发出延迟
        self.hn_read_resp_shared: bool = True  # ReadShared 回 SC（否则 UC）

        # 随机源（从全局 random 取种子，随 cocotb 的 COCOTB_RANDOM_SEED 复现）
        self.rng: random.Random = random.Random(random.randrange(1 << 30))

        for key, value in overrides.items():
            if not hasattr(self, key):
                raise TypeError(f"unknown config field: {key}")
            setattr(self, key, value)
        self.finalize()

    # ------------------------------------------------------------------
    @property
    def widths(self) -> FlitWidths:
        w = FlitWidths(
            node_id_width=self.node_id_width,
            txn_id_width=self.txn_id_width,
            dbid_width=self.dbid_width if self.dbid_width is not None
            else self.txn_id_width,
            address_width=self.address_width,
            dat_data_width=self.dat_data_width,
            dat_rsvdc_width=self.dat_rsvdc_width,
            dat_opcode_width=self.dat_opcode_width,
            mpam_width=self.mpam_width,
            ldid_width=self.ldid_width,
            snp_addr_drop_bits=self.snp_addr_drop_bits,
            profile=self.flit_profile,
            data_check_width=getattr(self, "widths_data_check", None),
        )
        return w

    @property
    def line_offset_bits(self) -> int:
        return (self.line_size - 1).bit_length()

    @property
    def bytes_per_dat_flit(self) -> int:
        return self.dat_data_width // 8

    @property
    def dat_flits_per_line(self) -> int:
        return self.line_size // self.bytes_per_dat_flit

    def finalize(self):
        if self.datacheck_type not in ('ODD_PARITY', 'NOT_SUPPORTED'):
            raise ValueError('datacheck_type must be ODD_PARITY or NOT_SUPPORTED')
        if self.line_size not in (32, 64, 128):
            raise ValueError("line_size must be 32/64/128")
        if self.line_size < self.bytes_per_dat_flit:
            raise ValueError("line_size smaller than DAT flit payload")

    # ------------------------------------------------------------------
    def buffer_depth(self, channel_prefix: str) -> int:
        """按通道前缀（txreq/rxrsp/...）取接收缓冲深度（= L-credit 数量）."""
        name = channel_prefix[2:]  # 去掉 tx/rx 前缀 -> req/rsp/dat/snp
        return getattr(self, f"rx_{name}_buffer_depth")

    def credit_delay(self, channel_prefix):
        channel = channel_prefix[2:]
        value = getattr(self, f'{channel}_credit_return_delay')
        value = self.credit_return_delay if value is None else value
        cycles = value.next(self.rng) if isinstance(value, DelayConfig) else value
        if not isinstance(cycles, int) or cycles < 0:
            raise ValueError('Credit return delay must be nonnegative cycles')
        return cycles

    def snp_attr_default(self) -> SnpAttr:
        if self.node_type == "rn" and not self.rn_use_mem_attr_cacheable:
            return SnpAttr.NON_SNOOPABLE
        return SnpAttr.INNER

    # ------------------------------------------------------------------
    @classmethod
    def rn(cls, node_id: int = 0, peer_node_id: int = 6, **overrides) -> "ChiConfig":
        cfg = cls(node_type="rn", node_id=node_id, peer_node_id=peer_node_id,
                  **overrides)
        return cfg

    @classmethod
    def hn(cls, node_id: int = 6, peer_node_id: int = 0, **overrides) -> "ChiConfig":
        cfg = cls(node_type="hn", node_id=node_id, peer_node_id=peer_node_id,
                  **overrides)
        return cfg

    @classmethod
    def sn(cls, node_id: int = 0, peer_node_id: int = 2, **overrides) -> "ChiConfig":
        cfg = cls(node_type="sn", node_id=node_id, peer_node_id=peer_node_id,
                  **overrides)
        return cfg

    # ------------------------------------------------------------------
    @classmethod
    def _dsu_e_common(cls, cfg: "ChiConfig"):
        """目标 DUT（hnf_ut）的 CHI-E 参数：dsu_chie_defines.sv."""
        cfg.node_id_width = 11
        cfg.txn_id_width = 12
        cfg.dbid_width = 12
        cfg.address_width = 48
        cfg.dat_data_width = 256       # 32B/flit，64B 行 = 2 拍
        cfg.flit_profile = "dsu_e"
        cfg.dat_opcode_width = 4
        cfg.dat_rsvdc_width = 4
        return cfg

    @classmethod
    def dsu_e_rn(cls, node_id: int = 4, peer_node_id: int = 2, **overrides) -> "ChiConfig":
        return cls._dsu_e_common(
            cls(node_type="rn", node_id=node_id, peer_node_id=peer_node_id,
                **overrides))

    @classmethod
    def dsu_e_hn(cls, node_id: int = 2, peer_node_id: int = 4, **overrides) -> "ChiConfig":
        return cls._dsu_e_common(
            cls(node_type="hn", node_id=node_id, peer_node_id=peer_node_id,
                **overrides))

    @classmethod
    def dsu_e_sn(cls, node_id: int = 0, peer_node_id: int = 2, **overrides) -> "ChiConfig":
        return cls._dsu_e_common(
            cls(node_type="sn", node_id=node_id, peer_node_id=peer_node_id,
                **overrides))

    @classmethod
    def cmn_e_hn(cls, node_id: int = 0, peer_node_id: int = 76, **overrides) -> "ChiConfig":
        """CMN-700 por_rni TB 的 HN 端（cmn_e profile；RN-I 不收 snoop）.

        默认对应 rni_feature/vip_rni：NID=11、TxnID=12、Addr=48、256b 数据、
        RNI NODEID=76、RNSAM_DEFAULT_TGTID=0。
        """
        import os
        cfg = cls(node_type="hn", node_id=node_id, peer_node_id=peer_node_id)
        cls._dsu_e_common(cfg)
        cfg.flit_profile = "cmn_e"
        cfg.hn_snoop_enable = False
        # DATACHECK 字段宽度与 DUT build 对齐（主 build 390bit / DC build 422bit）
        cfg.widths_data_check = 32 if os.environ.get("RNI_DATACHECK", "0") == "1" \
            else 0
        cfg.apply(**overrides) if hasattr(cfg, "apply") else None
        for k, v in overrides.items():
            setattr(cfg, k, v)
        return cfg

    # ------------------------------------------------------------------
    def summary(self) -> str:
        return (
            f"type={self.node_type} node_id={self.node_id} "
            f"peer={self.peer_node_id} nid_w={self.node_id_width} "
            f"txn_w={self.txn_id_width} addr_w={self.address_width} "
            f"line={self.line_size} "
            f"credits(req/rsp/dat/snp)={self.rx_req_buffer_depth}/"
            f"{self.rx_rsp_buffer_depth}/{self.rx_dat_buffer_depth}/"
            f"{self.rx_snp_buffer_depth}"
        )

    def __repr__(self):
        return f"ChiConfig({self.summary()})"
