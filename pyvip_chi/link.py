"""
CHI 链路层（对应 svt_chi_link_driver 的核心子集）.

职责：

* link 激活握手：TXSACTIVE / TXLINKACTIVEREQ→TXLINKACTIVEACK，
  RXLINKACTIVEREQ→RXLINKACTIVEACK
* L-credit 流控：发送侧只有持有 credit 才能发 flit；接收侧按缓冲深度返还 credit。
  FLITV 表示传输，不要求同拍 LCRDV（LCRDV 用于归还 credit）。
* flit 的发送队列 / 接收分发队列

时序约定与 axi_pyVIP 相同：RisingEdge 之后驱动，ReadOnly 区采样；
本拍 FLITV=1 时，flit 在下一个时钟沿完成传输。

RN/HN 驱动各持有一个 :class:`NodeLink`，通道按节点视角自动区分
（RN: txreq/txrsp/txdat + rxrsp/rxdat/rxsnp；HN: rxreq/rxrsp/rxdat +
txrsp/txdat/txsnp）。
"""

import heapq

import cocotb
from cocotb.queue import Queue
from cocotb.triggers import ClockCycles, Event, FallingEdge, ReadOnly, RisingEdge

from .bus import ChiBus, read_bool, read_int, write_val
from .config import ChiConfig


class TxSender:
    """单个 TX 通道：credit 管理的 flit 发送器."""

    def __init__(self, bus: ChiBus, cfg: ChiConfig, prefix: str, log):
        self.bus = bus
        self.cfg = cfg
        self.prefix = prefix
        self.log = log
        self.queue: Queue = Queue()
        self.credits = 0
        self.sent_count = 0
        self._outstanding = 0    # 已入队未上线的 flit 数（drain 屏障用）
        channel = prefix[2:]  # txreq -> req
        self.gap = getattr(cfg, f"{channel}_flit_delay")

    # ------------------------------------------------------------------
    def _drive(self, valid: bool, payload: int = 0, pend: bool = None):
        write_val(self.bus[f"{self.prefix}flitv"], int(valid))
        # FLITPEND 至少提前一拍声明（hnf chi_switch 检查前一拍 PEND）
        if pend is None:
            pend = valid
        write_val(self.bus[f"{self.prefix}flitpend"], int(pend))
        if valid:
            write_val(self.bus[f"{self.prefix}flit"], payload)

    async def run(self, link_active: Event):
        """发送循环.

        CHI 流控语义：FLITV=1 的 flit 在本周期结束沿**无条件传输**
        （无 ready 握手），发送方只有持有 credit 才能置 FLITV，每发
        一个 flit 消耗一个 credit；每个对端 LCRDV=1 的周期返还 1 个。
        完成确认（outstanding 递减）延迟一拍，保证对端在本拍 ReadOnly
        的采样先于本侧的 drain 屏障释放。
        """
        clk = self.bus.aclk
        self._drive(False)
        self.credits = 0
        self._outstanding = 0
        # Sample credits during ACTIVATE as well as RUN (CHI E.b Table 14-2).
        # link_active is set in ReadOnly after observing ACK; waiting for it
        # here would skip the ACK edge, and any credit arriving before ACK.
        current = None      # 待发送的 flit（int）
        gap = 0             # 发送间隔倒计时
        sent_prev = False   # 上一拍发出了 flit
        pend_prev = False   # 上一拍 FLITPEND 是否为 1
        while True:
            await RisingEdge(clk)
            if sent_prev:
                self.sent_count += 1
                self._outstanding = max(0, self._outstanding - 1)
                sent_prev = False
            active = link_active.is_set()
            if active and current is None and gap == 0 and not self.queue.empty():
                current = self.queue.get_nowait()
            # FLITPEND 提前声明：有待发 flit 即置起（含 credit 未到时）
            pending = active and (current is not None or not self.queue.empty())
            # FLITV 只在持有 credit 且上一拍已声明 PEND 时置起
            offer = (active and current is not None and gap == 0
                     and self.credits > 0 and pend_prev)
            if offer:
                self.credits -= 1
                self._drive(True, current, pending)
            else:
                # 不发送的拍必须清 FLITV（避免 credit 用尽后重复发送旧 flit）
                self._drive(False, 0, pending)
            pend_prev = pending

            await ReadOnly()
            # STOP ignores credits. Each ACTIVATE/RUN edge is sampled once;
            # a credit observed here can only be consumed on a later edge.
            if (read_bool(self.bus.txlinkactivereq) and
                    read_bool(self.bus[f"{self.prefix}lcrdv"])):
                self.credits += 1
            if offer:
                # FLITV=1 本拍无条件完成（credit 已在决策时消耗）
                current = None
                sent_prev = True
                gap = self.gap.next(self.cfg.rng)
            if gap > 0:
                gap -= 1

    def put(self, raw: int):
        """入队一个已打包的 flit."""
        self._outstanding += 1
        self.queue.put_nowait(raw)

    async def wait_drained(self):
        """等待所有已入队 flit 完成线上发送（写数据屏障用）."""
        while self._outstanding > 0:
            await RisingEdge(self.bus.aclk)


class RxReceiver:
    """单个 RX 通道：flit 接收 + credit 返还.

    ``drive_credit=False`` 时为被动监听（monitor 用），不驱动 LCRDV。
    """

    def __init__(self, bus: ChiBus, cfg: ChiConfig, prefix: str, log,
                 drive_credit: bool = True):
        self.bus = bus
        self.cfg = cfg
        self.prefix = prefix
        self.log = log
        self.drive_credit = drive_credit
        self.queue: Queue = Queue()
        self.recv_count = 0
        self.depth = cfg.buffer_depth(prefix)
        self.credit_return_samples = []  # (receive cycle, sampled delay)

    async def run(self, link_active: Event):
        clk = self.bus.aclk
        if self.drive_credit:
            write_val(self.bus[f"{self.prefix}lcrdv"], 0)
        await link_active.wait()
        granted = 0     # 已返还的 credit
        received = 0    # 已入账的 flit（延迟入账实现 credit 返还延迟）
        pending = []
        cycle = 0
        while True:
            await RisingEdge(clk)
            if self.drive_credit:
                if granted - received < self.depth:
                    write_val(self.bus[f"{self.prefix}lcrdv"], 1)
                    granted += 1
                else:
                    write_val(self.bus[f"{self.prefix}lcrdv"], 0)
            await ReadOnly()
            cycle += 1
            while pending and pending[0] <= cycle:
                heapq.heappop(pending)
                received += 1
            if read_bool(self.bus[f"{self.prefix}flitv"]):
                raw = read_int(self.bus[f"{self.prefix}flit"])
                delay = self.cfg.credit_delay(self.prefix)
                self.credit_return_samples.append((cycle, delay))
                if delay > 0:
                    heapq.heappush(pending, cycle + delay)
                else:
                    received += 1
                self.recv_count += 1
                self.queue.put_nowait(raw)


class NodeLink:
    """一个 CHI 端口的链路层：link 激活 + 各通道 Tx/Rx."""

    def __init__(self, bus: ChiBus, cfg: ChiConfig, log):
        self.bus = bus
        self.cfg = cfg
        self.log = log
        self.link_active = Event()
        self.tx = {}
        self.rx = {}
        for channel in bus.channels():
            if channel.startswith("tx"):
                self.tx[channel] = TxSender(bus, cfg, channel, log)
            else:
                self.rx[channel] = RxReceiver(bus, cfg, channel, log)

    # ------------------------------------------------------------------
    def start(self):
        """启动链路层（在 driver 的 run_phase 中调用）."""
        return cocotb.start_soon(self._run())

    async def _run(self):
        while True:
            # 等复位释放
            if not read_bool(self.bus.areset_n):
                self._drive_all_idle()
                await RisingEdge(self.bus.areset_n)
            self.link_active = Event()
            tasks = [cocotb.start_soon(self._link_activate())]
            for sender in self.tx.values():
                tasks.append(cocotb.start_soon(sender.run(self.link_active)))
            for receiver in self.rx.values():
                tasks.append(cocotb.start_soon(receiver.run(self.link_active)))
            self.log.debug("link threads started, waiting for reset...")
            await FallingEdge(self.bus.areset_n)
            for task in tasks:
                task.cancel()
            # Queues belong to the reset epoch, just like the driver's credit
            # and transaction state. A queued PCrdReturn must not survive after
            # its grant was cleared, nor may a stale RX grant recreate credit.
            self.link_active.clear()
            for sender in self.tx.values():
                while not sender.queue.empty():
                    sender.queue.get_nowait()
                sender._outstanding = 0
                sender.credits = 0
            for receiver in self.rx.values():
                while not receiver.queue.empty():
                    receiver.queue.get_nowait()
            self._drive_all_idle()
            self.log.info("reset detected, link torn down")

    def _drive_all_idle(self):
        for channel in self.bus.channels():
            write_val(self.bus[f"{channel}flitv"], 0)
            write_val(self.bus[f"{channel}flitpend"], 0)
            if channel.startswith("rx"):
                write_val(self.bus[f"{channel}lcrdv"], 0)
        write_val(self.bus.txsactive, 0)
        write_val(self.bus.txlinkactivereq, 0)
        write_val(self.bus.rxlinkactiveack, 0)

    # ------------------------------------------------------------------
    async def _link_activate(self):
        """link 激活：请求本端 TX 激活并 ack 对端 RX 激活."""
        clk = self.bus.aclk
        if self.cfg.link_activate_delay:
            await ClockCycles(clk, self.cfg.link_activate_delay)
        write_val(self.bus.txsactive, 1)
        write_val(self.bus.txlinkactivereq, 1)
        # ack 对端
        ack_task = cocotb.start_soon(self._rx_ack_thread())
        # 等待本端 TX 的 ack
        while True:
            await ReadOnly()
            if read_bool(self.bus.txlinkactiveack):
                break
            await RisingEdge(clk)
        self.link_active.set()
        self.log.info("link active")

    async def _rx_ack_thread(self):
        clk = self.bus.aclk
        while True:
            await ReadOnly()
            if read_bool(self.bus.rxlinkactivereq):
                break
            await RisingEdge(clk)
        await RisingEdge(clk)  # 回到可写区再驱动
        write_val(self.bus.rxlinkactiveack, 1)

    # ------------------------------------------------------------------
    def send(self, channel: str, raw: int):
        """向 TX 通道入队 flit（channel 如 'txreq'）."""
        self.tx[channel].put(raw)

    def recv(self, channel: str) -> Queue:
        """RX 通道的 flit 队列（channel 如 'rxrsp'）."""
        return self.rx[channel].queue

    def is_active(self) -> bool:
        return self.link_active.is_set()
