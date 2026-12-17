"""Independent physical-edge L-credit checks, with a manually driven peer.

Unlike NodeLink-to-NodeLink tests, the peer can advertise its first credit on
exactly the ACK edge, or earlier in ACTIVATE due to ACK/credit path skew.
"""
import json
import logging
import os
from pathlib import Path

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import FallingEdge, RisingEdge, ReadOnly, Timer
from pyvip_chi import ChiBus, ChiConfig
from pyvip_chi.link import NodeLink


class LinkProbe:
    def __init__(self, dut, side):
        self.dut, self.side = dut, side
        self.bus = ChiBus.from_entity(dut, 'chi_rn_' if side == 'rn' else 'chi_hn_', side=side)
        self.peer = ChiBus.from_entity(dut, 'chi_hn_' if side == 'rn' else 'chi_rn_',
                                      side='hn' if side == 'rn' else 'rn')
        cfg = ChiConfig.dsu_e_rn() if side == 'rn' else ChiConfig.dsu_e_sn()
        self.link = NodeLink(self.bus, cfg, logging.getLogger('activation_credit'))
        self.channels = tuple(self.link.tx)
        self.rows = []
        self.restart_ledger()

    def restart_ledger(self):
        self.granted = {c: 0 for c in self.channels}
        self.sent = {c: [] for c in self.channels}
        self.prev_pending = {c: False for c in self.channels}

    def peer_idle(self):
        self.peer.write('txsactive', 1)
        self.peer.write('txlinkactivereq', 1)
        self.peer.write('rxlinkactiveack', 0)
        for ch in self.peer.channels():
            if ch.startswith('tx'):
                for suffix in ('flitv', 'flitpend', 'flit'):
                    self.peer.write(ch+suffix, 0)
            else:
                self.peer.write(ch+'lcrdv', 0)

    async def start(self):
        self.dut.aclk.value = 0
        self.dut.areset_n.value = 0
        self.dut.reg_slice_en.value = 0
        self.peer_idle()
        cocotb.start_soon(Clock(self.dut.aclk, 4, unit='ns').start())
        self.link.start()
        await self.reset()

    async def reset(self):
        await FallingEdge(self.dut.aclk)
        self.dut.areset_n.value = 0
        self.peer_idle()
        for _ in range(3):
            await RisingEdge(self.dut.aclk)
        await FallingEdge(self.dut.aclk)
        self.dut.areset_n.value = 1
        # All NodeLink child tasks must exist before queuing payloads.
        for _ in range(2):
            await self.tick(ack=0, credit=0)
        self.restart_ledger()
        assert self.bus.read_bool('txlinkactivereq')
        assert not self.link.is_active()
        assert all(tx.credits == 0 for tx in self.link.tx.values())

    async def tick(self, ack, credit):
        await FallingEdge(self.dut.aclk)
        self.peer.write('rxlinkactiveack', ack)
        for ch in self.channels:
            self.peer.write('rx'+ch[2:]+'lcrdv', credit)
        await RisingEdge(self.dut.aclk)
        await ReadOnly()
        values = {}
        for ch in self.channels:
            v, g = self.bus.read_bool(ch+'flitv'), self.bus.read_bool(ch+'lcrdv')
            previous_balance = self.granted[ch] - len(self.sent[ch])
            if v:
                assert ack and self.bus.read_bool('txlinkactivereq'), 'flit before RUN'
                assert previous_balance > 0, 'credit consumed before its receive edge'
                assert self.prev_pending[ch], 'FLITPEND was not asserted on the previous edge'
                self.sent[ch].append(self.bus.read(ch+'flit'))
            self.granted[ch] += int(g)
            self.prev_pending[ch] = self.bus.read_bool(ch+'flitpend')
            values[ch] = dict(flitv=int(v), lcrdv=int(g), granted=self.granted[ch],
                              sent=len(self.sent[ch]), balance=self.granted[ch]-len(self.sent[ch]))
        # Let all ReadOnly consumers finish before inspecting the sender ledger.
        await Timer(1, unit='ps')
        for ch in self.channels:
            values[ch]['sender_credits'] = self.link.tx[ch].credits
        self.rows.append(dict(ack=ack, reset=int(self.dut.areset_n.value), channels=values))

    def ledger_matches(self):
        for ch, tx in self.link.tx.items():
            assert tx.credits == self.granted[ch]-len(self.sent[ch]), (ch, self.rows[-1])

    def save(self, name):
        out = Path(os.environ.get('ACTIVATION_CREDIT_OUT', '.'))
        out.mkdir(parents=True, exist_ok=True)
        (out/(name+'.json')).write_text(json.dumps(self.rows, indent=2)+'\n')


@cocotb.test()
@cocotb.parametrize(side=['rn', 'sn'], credit_offset=[0, -1, 1, 4])
async def activation_credits(dut, side, credit_offset):
    probe = LinkProbe(dut, side)
    try:
        await probe.start()
        expected = {}
        for index, ch in enumerate(probe.channels):
            expected[ch] = [0x1000*(index+1)+n for n in range(6)]
            for payload in expected[ch]:
                probe.link.send(ch, payload)
        # Advertise exactly four slots, and do not dequeue/return any credit.
        ack_edge = 3
        first = ack_edge+credit_offset
        for cycle in range(24):
            await probe.tick(ack=int(cycle >= ack_edge), credit=int(first <= cycle < first+4))
        for ch, tx in probe.link.tx.items():
            assert probe.granted[ch] == 4
            assert probe.sent[ch] == expected[ch][:4], (ch, 'four slots must admit exactly four flits', probe.rows[-1])
            assert tx.credits == 0 and tx._outstanding == 2
        probe.ledger_matches()
        # One returned credit permits exactly one further flit, not two.
        await probe.tick(ack=1, credit=1)
        for _ in range(8):
            await probe.tick(ack=1, credit=0)
        for ch in probe.channels:
            assert probe.sent[ch] == expected[ch][:5]
        probe.ledger_matches()
        await probe.tick(ack=1, credit=1)
        for _ in range(8):
            await probe.tick(ack=1, credit=0)
        for ch, tx in probe.link.tx.items():
            assert probe.sent[ch] == expected[ch]
            assert tx._outstanding == 0 and tx.credits == 0
        probe.ledger_matches()
    finally:
        probe.save(f'{side}_offset_{credit_offset}')


@cocotb.test()
@cocotb.parametrize(side=['rn', 'sn'])
async def idle_credit_reset(dut, side):
    probe = LinkProbe(dut, side)
    try:
        await probe.start()
        for epoch in range(2):
            for cycle in range(8):
                await probe.tick(ack=1, credit=int(cycle < 4))
            assert all(tx.credits == 4 for tx in probe.link.tx.values()), probe.rows[-1]
            assert all(not values for values in probe.sent.values())
            probe.ledger_matches()
            if epoch == 0:
                await probe.reset()  # Unspent old-epoch credits must not survive.
    finally:
        probe.save(f'{side}_idle_reset')
