"""SN response holds and deterministic protocol-credit injection controls."""
from collections import OrderedDict
from dataclasses import dataclass, field
from cocotb.triggers import Event
from .types import ReqOpcode

READS = {ReqOpcode.READ_NOSNP, ReqOpcode.READ_NOSNP_SEP, ReqOpcode.READ_ONCE}
WRITES = {ReqOpcode.WRITE_NOSNP_FULL, ReqOpcode.WRITE_NOSNP_PTL}


@dataclass
class HeldResponse:
    key: tuple                 # reset epoch, requester, TxnID, arrival serial
    req: object
    ready: Event = field(default_factory=Event)


class SnResponseControl:
    """Access as sn.driver.control. Release methods are synchronous and exact."""
    def __init__(self):
        self.hold_reads = False
        self.hold_writes = False
        self.hold_limit = 0  # 0: unlimited; limit applies to current held count
        self.retry_reads_remaining = 0
        self.retry_writes_remaining = 0
        self.pcrd_type = 0
        self.grant_delay = 64
        self.auto_grant = True
        self.grant_before_retry = False
        self.epoch = -1
        self.reset()

    def reset(self):
        self.epoch += 1
        self.serial = 0
        self.held = OrderedDict()
        self.pending_grants = OrderedDict()
        self.held_count = 0
        self.retry_requested = 0
        self.grants_sent = 0
        self.credits_consumed = 0
        self.credits = {}  # (issuer SN, recipient requester, PCrdType)
        self.retry_owed = {}  # (requester, TxnID) -> (original request, PCrdType)
        self.history = []

    def arrival(self, req):
        self.serial += 1
        return (self.epoch, int(req.src_id), int(req.txn_id), self.serial)

    def should_retry(self, req):
        # A static resend must consume its grant, never be injected again.
        if not req.allow_retry:
            return False
        field_name = 'retry_reads_remaining' if req.opcode in READS else (
            'retry_writes_remaining' if req.opcode in WRITES else None)
        if field_name and getattr(self, field_name) > 0:
            setattr(self, field_name, getattr(self, field_name)-1)
            self.retry_requested += 1
            return True
        return False

    async def hold(self, req, key):
        if not isinstance(self.hold_limit, int) or self.hold_limit < 0:
            raise ValueError('SN hold_limit must be a nonnegative integer')
        selected = (self.hold_reads and req.opcode in READS) or (self.hold_writes and req.opcode in WRITES)
        if selected and (self.hold_limit == 0 or len(self.held) < self.hold_limit):
            record = HeldResponse(key, req)
            self.held[key] = record
            self.held_count += 1
            self.history.append(('held', key))
            await record.ready.wait()

    def release(self, key):
        record = self.held.pop(key)
        record.ready.set()
        self.history.append(('released', key))
        return record

    def release_last(self):
        if not self.held:
            raise RuntimeError('No held SN response')
        return self.release(next(reversed(self.held)))

    def release_all(self):
        self.hold_reads = self.hold_writes = False
        return [self.release(key) for key in list(self.held)]

    def release_grant(self, key):
        self.pending_grants[key].ready.set()

    def release_all_grants(self):
        for key in self.pending_grants:
            self.release_grant(key)
