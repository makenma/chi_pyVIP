// pyvip_chi 验证环境顶层
//
//   RN VIP <-> chi_rn_* <-> [直通/寄存切片] <-> chi_hn_* <-> HN VIP
//
//   RN 视角: TXREQ/TXRSP/TXDAT (RN->HN), RXRSP/RXDAT/RXSNP (HN->RN)
//   HN 视角: RXREQ/RXRSP/RXDAT (RN->HN), TXRSP/TXDAT/TXSNP (HN->RN)
//
// reg_slice_en = 0 : flit 直通
// reg_slice_en = 1 : 每通道 valid/payload 寄存一拍
//                    （CHI flit 无 ready 握手，FLITV 无条件传输；
//                      LCRDV 为反向独立信号，直通）
module chi_chan_slice #(
  parameter int WIDTH = 1
) (
  input  logic             aclk,
  input  logic             areset_n,
  input  logic             bypass,
  input  logic             s_valid,
  input  logic [WIDTH-1:0] s_payload,
  output logic             m_valid,
  output logic [WIDTH-1:0] m_payload
);
  logic             valid_r;
  logic [WIDTH-1:0] payload_r;

  always_ff @(posedge aclk or negedge areset_n) begin
    if (!areset_n) begin
      valid_r   <= 1'b0;
      payload_r <= '0;
    end
    else begin
      valid_r   <= s_valid;
      payload_r <= s_payload;
    end
  end

  assign m_valid   = bypass ? s_valid   : valid_r;
  assign m_payload = bypass ? s_payload : payload_r;
endmodule

module chi_vip_top #(
  // 宽度对应 dsu_chie_defines.sv（CHI Issue E + HNF 扩展）
  parameter int NW    = 11,   // node id 宽度
  parameter int AW    = 48,   // 地址宽度
  parameter int REQW  = 172,  // REQ flit 宽度
  parameter int RSPW  = 75,   // RSP flit 宽度
  parameter int SNPW  = 133,  // SNP flit 宽度
  parameter int DATW  = 426   // DAT flit 宽度
) (
  input logic aclk,
  input logic areset_n,
  input logic reg_slice_en,

  // ---------------- RN 侧（RN agent 连接侧）----------------
  input  logic             chi_rn_txsactive,
  output logic             chi_rn_rxsactive,
  input  logic             chi_rn_txlinkactivereq,
  output logic             chi_rn_txlinkactiveack,
  output logic             chi_rn_rxlinkactivereq,
  input  logic             chi_rn_rxlinkactiveack,

  input  logic             chi_rn_txreqflitpend,
  input  logic             chi_rn_txreqflitv,
  input  logic [REQW-1:0]  chi_rn_txreqflit,
  output logic             chi_rn_txreqlcrdv,

  input  logic             chi_rn_txrspflitpend,
  input  logic             chi_rn_txrspflitv,
  input  logic [RSPW-1:0]  chi_rn_txrspflit,
  output logic             chi_rn_txrsplcrdv,

  input  logic             chi_rn_txdatflitpend,
  input  logic             chi_rn_txdatflitv,
  input  logic [DATW-1:0]  chi_rn_txdatflit,
  output logic             chi_rn_txdatlcrdv,

  output logic             chi_rn_rxrspflitpend,
  output logic             chi_rn_rxrspflitv,
  output logic [RSPW-1:0]  chi_rn_rxrspflit,
  input  logic             chi_rn_rxrsplcrdv,

  output logic             chi_rn_rxdatflitpend,
  output logic             chi_rn_rxdatflitv,
  output logic [DATW-1:0]  chi_rn_rxdatflit,
  input  logic             chi_rn_rxdatlcrdv,

  output logic             chi_rn_rxsnpflitpend,
  output logic             chi_rn_rxsnpflitv,
  output logic [SNPW-1:0]  chi_rn_rxsnpflit,
  input  logic             chi_rn_rxsnplcrdv,

  // ---------------- HN 侧（HN agent 连接侧）----------------
  input  logic             chi_hn_txsactive,
  output logic             chi_hn_rxsactive,
  input  logic             chi_hn_txlinkactivereq,
  output logic             chi_hn_txlinkactiveack,
  output logic             chi_hn_rxlinkactivereq,
  input  logic             chi_hn_rxlinkactiveack,

  output logic             chi_hn_rxreqflitpend,
  output logic             chi_hn_rxreqflitv,
  output logic [REQW-1:0]  chi_hn_rxreqflit,
  input  logic             chi_hn_rxreqlcrdv,

  output logic             chi_hn_rxrspflitpend,
  output logic             chi_hn_rxrspflitv,
  output logic [RSPW-1:0]  chi_hn_rxrspflit,
  input  logic             chi_hn_rxrsplcrdv,

  output logic             chi_hn_rxdatflitpend,
  output logic             chi_hn_rxdatflitv,
  output logic [DATW-1:0]  chi_hn_rxdatflit,
  input  logic             chi_hn_rxdatlcrdv,

  input  logic             chi_hn_txrspflitpend,
  input  logic             chi_hn_txrspflitv,
  input  logic [RSPW-1:0]  chi_hn_txrspflit,
  output logic             chi_hn_txrsplcrdv,

  input  logic             chi_hn_txdatflitpend,
  input  logic             chi_hn_txdatflitv,
  input  logic [DATW-1:0]  chi_hn_txdatflit,
  output logic             chi_hn_txdatlcrdv,

  input  logic             chi_hn_txsnpflitpend,
  input  logic             chi_hn_txsnpflitv,
  input  logic [SNPW-1:0]  chi_hn_txsnpflit,
  output logic             chi_hn_txsnplcrdv
);

  // ------------------------------------------------------------------
  // link 激活信号交叉直连
  // ------------------------------------------------------------------
  assign chi_rn_rxsactive        = chi_hn_txsactive;
  assign chi_hn_rxsactive        = chi_rn_txsactive;
  assign chi_hn_rxlinkactivereq  = chi_rn_txlinkactivereq;
  assign chi_rn_txlinkactiveack  = chi_hn_rxlinkactiveack;
  assign chi_rn_rxlinkactivereq  = chi_hn_txlinkactivereq;
  assign chi_hn_txlinkactiveack  = chi_rn_rxlinkactiveack;

  // ------------------------------------------------------------------
  // flit 通道（前向 valid/payload 走寄存切片，反向 LCRDV 直通）
  // ------------------------------------------------------------------
  chi_chan_slice #(.WIDTH(REQW)) u_req_slice (
    .aclk, .areset_n, .bypass(!reg_slice_en),
    .s_valid(chi_rn_txreqflitv), .s_payload(chi_rn_txreqflit),
    .m_valid(chi_hn_rxreqflitv), .m_payload(chi_hn_rxreqflit)
  );
  assign chi_hn_rxreqflitpend = chi_rn_txreqflitpend;
  assign chi_rn_txreqlcrdv    = chi_hn_rxreqlcrdv;

  chi_chan_slice #(.WIDTH(RSPW)) u_rsp_rn2hn_slice (
    .aclk, .areset_n, .bypass(!reg_slice_en),
    .s_valid(chi_rn_txrspflitv), .s_payload(chi_rn_txrspflit),
    .m_valid(chi_hn_rxrspflitv), .m_payload(chi_hn_rxrspflit)
  );
  assign chi_hn_rxrspflitpend = chi_rn_txrspflitpend;
  assign chi_rn_txrsplcrdv    = chi_hn_rxrsplcrdv;

  chi_chan_slice #(.WIDTH(DATW)) u_dat_rn2hn_slice (
    .aclk, .areset_n, .bypass(!reg_slice_en),
    .s_valid(chi_rn_txdatflitv), .s_payload(chi_rn_txdatflit),
    .m_valid(chi_hn_rxdatflitv), .m_payload(chi_hn_rxdatflit)
  );
  assign chi_hn_rxdatflitpend = chi_rn_txdatflitpend;
  assign chi_rn_txdatlcrdv    = chi_hn_rxdatlcrdv;

  chi_chan_slice #(.WIDTH(RSPW)) u_rsp_hn2rn_slice (
    .aclk, .areset_n, .bypass(!reg_slice_en),
    .s_valid(chi_hn_txrspflitv), .s_payload(chi_hn_txrspflit),
    .m_valid(chi_rn_rxrspflitv), .m_payload(chi_rn_rxrspflit)
  );
  assign chi_rn_rxrspflitpend = chi_hn_txrspflitpend;
  assign chi_hn_txrsplcrdv    = chi_rn_rxrsplcrdv;

  chi_chan_slice #(.WIDTH(DATW)) u_dat_hn2rn_slice (
    .aclk, .areset_n, .bypass(!reg_slice_en),
    .s_valid(chi_hn_txdatflitv), .s_payload(chi_hn_txdatflit),
    .m_valid(chi_rn_rxdatflitv), .m_payload(chi_rn_rxdatflit)
  );
  assign chi_rn_rxdatflitpend = chi_hn_txdatflitpend;
  assign chi_hn_txdatlcrdv    = chi_rn_rxdatlcrdv;

  chi_chan_slice #(.WIDTH(SNPW)) u_snp_hn2rn_slice (
    .aclk, .areset_n, .bypass(!reg_slice_en),
    .s_valid(chi_hn_txsnpflitv), .s_payload(chi_hn_txsnpflit),
    .m_valid(chi_rn_rxsnpflitv), .m_payload(chi_rn_rxsnpflit)
  );
  assign chi_rn_rxsnpflitpend = chi_hn_txsnpflitpend;
  assign chi_hn_txsnplcrdv    = chi_rn_rxsnplcrdv;

endmodule
