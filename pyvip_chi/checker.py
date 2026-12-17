"""Passive CHI-E transaction, snoop, identifier and completion checks."""
from cocotb.triggers import FallingEdge
from pyuvm import uvm_subscriber

from .bus import read_bool
from .flit import DatFlit, ReqFlit, RspFlit, SnpFlit
from .types import (
    ATOMIC_REQ_OPS, ATOMIC_RETURN_OPS, DatOpcode, ReqOpcode, RspOpcode, SnpOpcode, READ_REQ_OPS,
    WRITE_REQ_OPS, WRITE_DATA_REQ_OPS, ZERO_WRITE_REQ_OPS, WRITE_TXN_REUSE_OPS, COPYBACK_REQ_OPS,
    STASH_ONCE_REQ_OPS, STASH_SEP_REQ_OPS, size_to_bytes, transfer_window,
)

_EXP_ACK_OPS = READ_REQ_OPS | {
    ReqOpcode.CLEAN_UNIQUE, ReqOpcode.MAKE_UNIQUE, ReqOpcode.MAKE_READ_UNIQUE,
    ReqOpcode.WRITE_NOSNP_PTL, ReqOpcode.WRITE_NOSNP_FULL,
    ReqOpcode.WRITE_UNIQUE_PTL, ReqOpcode.WRITE_UNIQUE_FULL,
    ReqOpcode.WRITE_EVICT_OR_EVICT,
}
_INVALIDATE_SNPS = frozenset({
    SnpOpcode.SNP_UNIQUE, SnpOpcode.SNP_UNIQUE_STASH,
    SnpOpcode.SNP_CLEAN_INVALID, SnpOpcode.SNP_MAKE_INVALID,
    SnpOpcode.SNP_MAKE_INVALID_STASH, SnpOpcode.SNP_UNIQUE_FWD,
})
_WRITE_DATA_OPS = frozenset({
    DatOpcode.NON_COPY_BACK_WR_DATA, DatOpcode.COPY_BACK_WR_DATA,
    DatOpcode.NCB_WR_DATA_COMP_ACK,
})
_STASH_REQ_OPS = STASH_ONCE_REQ_OPS | {
    ReqOpcode.WRITE_UNIQUE_FULL_STASH, ReqOpcode.WRITE_UNIQUE_PTL_STASH,
}


def _data_ids(addr, size, nbytes):
    lo = transfer_window(addr, size, 64)
    first = lo // nbytes * nbytes
    return {offset // 16 for offset in range(first, lo + size, nbytes)}


class _Track:
    def __init__(self, req, nbytes):
        self.req = req
        self.opcode = ReqOpcode(req.opcode)
        self.expected_ids = _data_ids(req.addr, size_to_bytes(req.size), nbytes)
        self.read_ids = _data_ids(req.addr, size_to_bytes(req.size) // (2 if self.opcode == ReqOpcode.ATOMIC_COMPARE else 1), nbytes)
        self.retry_key = None
        self.dbid = None
        self.home = None
        self.has_dbid_grant = False
        self.comp_seen = False
        self.sep_seen = False
        self.data_opcode = None
        self.data_ids = set()
        self.write_ids = set()
        self.ack_seen = False
        self.ack_via_data = False
        self.stash_done = False
        self.persist_seen = False
        self.done = self.opcode == ReqOpcode.PREFETCH_TGT
        self.weoe_response = None
        self.read_resp = None
        self.read_errors = set()
        self.write_resp = None
        self.write_errors = set()


class _SnoopTrack:
    def __init__(self, flit):
        self.req = flit
        self.opcode = SnpOpcode(flit.opcode)
        self.home_ids = set()
        self.direct_ids = set()
        self.forwarded = False
        self.home_done = False
        self.fwd_state = None
        self.direct_state = None
        self.home_opcode = None
        self.home_resp = None
        self.home_data = {}
        self.direct_data = {}


class ProtocolRuleEngine:
    """Consume raw decoded events without depending on driver state.

    Request keys include SrcID. DBID aliases additionally include the Home,
    so concurrent requesters and different completers can reuse identifiers.
    """
    def __init__(self, is_rn_side=True, bytes_per_flit=32, check_datacheck=False):
        self.violations = []
        self.error_count = 0
        self._tracks = {}
        self._retired_serial = 0
        self._dbid_alias = {}
        self._snp_ctx = {}
        self._credits = {}
        self._link_up = False
        self._is_rn_side = is_rn_side
        self.side = 'rn' if is_rn_side else 'hn'
        self.bytes_per_flit = bytes_per_flit
        self.check_datacheck = check_datacheck

    def reset(self):
        self._tracks.clear()
        self._retired_serial = 0
        self._credits.clear()
        self._dbid_alias.clear()
        self._snp_ctx.clear()
        self._link_up = False

    def write(self, item):
        channel, flit = item
        try:
            if flit.opcode == 0:
                return  # Link credit return has no transaction identity.
            if not self._link_up:
                self._fail('R6', f'{channel} flit before SACTIVE')
            if channel.endswith('req'):
                self._on_req(channel, flit)
            elif channel.endswith('rsp'):
                self._on_rsp(channel, flit)
            elif channel.endswith('dat'):
                self._on_dat(channel, flit)
            elif channel.endswith('snp'):
                self._on_snp(channel, flit)
        except (ValueError, KeyError, AttributeError) as exc:
            self._fail('checker-internal', f'{channel}: {exc!r}')

    def _fail(self, rule, detail):
        self.error_count += 1
        self.violations.append(dict(rule=rule, detail=detail))

    def _response_direction(self, channel):
        return channel.startswith('rx') if self._is_rn_side else channel.startswith('tx')

    def _on_req(self, channel, flit: ReqFlit):
        if self._response_direction(channel):
            return
        opcode = ReqOpcode(flit.opcode)
        if opcode == ReqOpcode.PCRD_RETURN:
            # Control TxnID=0 must not overwrite a live request/retry at ID 0.
            reserved = ('txn_id', 'allow_retry', 'exp_comp_ack', 'addr', 'size',
                        'ns', 'mem_attr', 'snp_attr', 'order', 'excl',
                        'likely_shared', 'return_nid', 'return_txn_id',
                        'stash_nid_valid', 'lpid', 'tag_op', 'mpam')
            invalid = [name for name in reserved if getattr(flit, name, 0)]
            if invalid:
                self._fail('R7', 'PCrdReturn nonzero reserved fields: '+', '.join(invalid))
                return
            credit = (flit.src_id, flit.tgt_id, flit.pcrd_type)
            if self._credits.get(credit, 0) <= 0:
                self._fail('R7', f'PCrdReturn without matching unused credit {credit}')
            else:
                self._credits[credit] -= 1
            return
        self._request_fields(flit, opcode)
        if flit.exp_comp_ack and opcode not in _EXP_ACK_OPS:
            self._fail('R1', f'ExpCompAck on {opcode.name}')
        if opcode == ReqOpcode.WRITE_EVICT_OR_EVICT and not flit.exp_comp_ack:
            self._fail('R1', 'WriteEvictOrEvict requires ExpCompAck')
        if flit.stash_nid_valid and opcode not in _STASH_REQ_OPS:
            self._fail('R1', f'StashNIDValid on {opcode.name}')
        if opcode in STASH_ONCE_REQ_OPS:
            # CHI E.b Table 4-7; check the wire, independently of item encoding.
            if flit.mem_attr not in (0b0101, 0b1101) or flit.snp_attr != 1 or flit.size != 6 or flit.order or flit.excl:
                self._fail('R1', f'Illegal StashOnce request attributes on {opcode.name}')
        key = (flit.src_id, flit.txn_id)
        old = self._tracks.get(key)
        if old is not None and old.retry_key is not None:
            credit = (flit.src_id, *old.retry_key)
            if flit.allow_retry or flit.pcrd_type != old.retry_key[1] or flit.tgt_id != old.retry_key[0] or not self._credits.get(credit, 0):
                self._fail('R7', f'Retry without matching credit {key}')
            else:
                self._credits[credit] -= 1
            original = old.req
            for field in ('opcode', 'addr', 'size', 'ns', 'mem_attr', 'snp_attr', 'order', 'exp_comp_ack', 'return_nid', 'return_txn_id'):
                if getattr(original, field) != getattr(flit, field):
                    self._fail('R7', f'Retry changed {field} for {key}')
        elif old is not None and not old.done:
            reusable = old.opcode in WRITE_TXN_REUSE_OPS and old.comp_seen and (
                old.has_dbid_grant or (old.opcode == ReqOpcode.WRITE_EVICT_OR_EVICT and
                                       old.weoe_response == RspOpcode.COMP))
            if not reusable:
                self._fail('R1', f'REQ {key} reused while live')
                return
            # Preserve the entire old payload/ACK obligation under a generation
            # key. A new request must never steal its DBID alias or drain credit.
            self._retired_serial += 1
            retired = (*key, 'retired', self._retired_serial)
            self._tracks[retired] = old
            for alias, owner in list(self._dbid_alias.items()):
                if owner == key:self._dbid_alias[alias] = retired
        self._tracks[key] = _Track(flit, self.bytes_per_flit)

    def _request_fields(self, req, opcode):
        # CHI E.b 2.9/2.10 and 4.2: universal attribute combinations and
        # transaction-family size constraints, independent of the RN driver.
        if req.size > 6:
            self._fail('P_REQ', 'Request Size exceeds one cache line')
        if req.mem_attr & 2 and req.mem_attr & 12:
            self._fail('P_REQ', 'Device cannot be Cacheable or Allocate')
        if req.mem_attr & 8 and not req.mem_attr & 4:
            self._fail('P_REQ', 'Allocate requires Cacheable')
        if opcode in ATOMIC_REQ_OPS:
            sizes = {1, 2, 3, 4, 5} if opcode == ReqOpcode.ATOMIC_COMPARE else {0, 1, 2, 3}
            # E.b 2.10.5: Compare addresses the inbound operand (half of
            # Size); the combined outbound payload is aligned to full Size.
            alignment = 1 << max(0, req.size - int(opcode == ReqOpcode.ATOMIC_COMPARE))
            if req.size not in sizes or req.addr % alignment:
                self._fail('P_REQ', 'Invalid Atomic Size or operand alignment')
            if req.exp_comp_ack:
                self._fail('P_REQ', 'Atomic request must not request CompAck')
        full_line = COPYBACK_REQ_OPS | STASH_ONCE_REQ_OPS | {
            ReqOpcode.READ_SHARED, ReqOpcode.READ_CLEAN, ReqOpcode.READ_UNIQUE,
            ReqOpcode.READ_NOT_SHARED_DIRTY, ReqOpcode.READ_PREFER_UNIQUE,
        }
        if opcode in full_line and req.size != 6:
            self._fail('P_REQ', f'{opcode.name} requires a full cache line')

    def _ccid(self, flit, addr):
        if flit.ccid != (addr >> 4) & 3:
            self._fail('P_CCID', 'DAT CCID does not equal original request Addr[5:4]')

    def _message_resp(self, track, flit, prefix):
        previous = getattr(track, prefix+'_resp')
        if previous is not None and previous != flit.resp:
            self._fail('P_RESP', 'Resp changed within a DAT message')
        setattr(track, prefix+'_resp', flit.resp)
        errors = getattr(track, prefix+'_errors')
        errors.add(flit.resp_err)
        if {0, 1} <= errors or (3 in errors and len(errors) > 1):
            self._fail('P_RESPERR', 'Illegal mixing of OK/EXOK or NDERR within DAT message')

    def _read_response_fields(self, track, flit):
        self._ccid(flit, track.req.addr)
        self._message_resp(track, flit, 'read')
        if flit.resp_err == 1 and (not track.req.excl or track.opcode in ATOMIC_REQ_OPS):
            self._fail('P_RESPERR', 'EXOK on a non-exclusive read/Atomic')
        # An NDERR can accompany an otherwise illegal state (9.3). It must be
        # present on every DAT beat, checked independently above.
        if flit.resp_err == 3:
            return
        allowed = {
            ReqOpcode.READ_NOSNP: {0, 2}, ReqOpcode.READ_NOSNP_SEP: {0, 2},
            ReqOpcode.READ_ONCE: {0, 2}, ReqOpcode.READ_ONCE_CLEAN_INVALID: {0, 2},
            ReqOpcode.READ_ONCE_MAKE_INVALID: {0, 2},
            ReqOpcode.READ_SHARED: {1, 2, 6, 7}, ReqOpcode.READ_CLEAN: {1, 2},
            ReqOpcode.READ_NOT_SHARED_DIRTY: {1, 2, 6}, ReqOpcode.READ_UNIQUE: {2, 6},
            ReqOpcode.READ_PREFER_UNIQUE: {1, 2, 6},
        }.get(track.opcode, {0, 2} if track.opcode in ATOMIC_RETURN_OPS else None)
        if allowed is not None and flit.resp not in allowed:
            self._fail('P_RESP', f'Illegal {track.opcode.name} DAT Resp={flit.resp}')

    def _write_response_fields(self, track, flit):
        self._ccid(flit, track.req.addr)
        self._message_resp(track, flit, 'write')
        copyback = track.opcode in COPYBACK_REQ_OPS
        allowed_ops = {DatOpcode.COPY_BACK_WR_DATA} if copyback else {
            DatOpcode.NON_COPY_BACK_WR_DATA, DatOpcode.NCB_WR_DATA_COMP_ACK}
        if flit.opcode not in allowed_ops:
            self._fail('P_MESSAGE', 'Write DAT type does not match request family')
        if not copyback and flit.resp != 0:
            self._fail('P_RESP', 'Non-CopyBack write DAT must have Resp=I')
        if flit.resp_err not in (0, 2):
            self._fail('P_RESPERR', 'Write DAT permits OK or DERR only')
        size = size_to_bytes(track.req.size)
        lo = transfer_window(track.req.addr, size, 64)
        mask = sum(1 << lane for lane in range(self.bytes_per_flit)
                   if lo <= flit.data_id * 16 + lane < lo + size)
        if flit.be & ~mask:
            self._fail('P_BE', 'Write byte enable extends outside the request window')
        # E.b 9.5 explicitly permits arbitrary Poison on an invalid 8B chunk.
        # Do not apply the older A/B catalog's invalid-byte Poison restriction.
        if flit.opcode == DatOpcode.NCB_WR_DATA_COMP_ACK:
            if not track.req.exp_comp_ack or not track.comp_seen or (track.ack_seen and not track.ack_via_data):
                self._fail('P_MESSAGE', 'Invalid combined NCBWrDataCompAck')
            track.ack_seen = True
            track.ack_via_data = True

    def _datacheck(self, flit):
        if not self.check_datacheck or 'data_check' not in flit._table:
            return
        # Do not use the producer's parity helper as the checking oracle.
        for lane in range(self.bytes_per_flit):
            byte = (flit.data >> (lane*8)) & 255
            if (byte.bit_count() + ((flit.data_check >> lane) & 1)) % 2 != 1:
                self._fail('P_DATACHECK', f'DAT odd parity mismatch at byte {lane}')
                break

    def _grant(self, key, track, dbid, home, payload=False):
        if track.dbid is not None and (track.dbid, track.home) != (dbid, home):
            self._fail('R5', f'Inconsistent DBID/Home for {key}')
            return
        track.dbid, track.home = dbid, home
        track.has_dbid_grant |= payload
        if not track.req.exp_comp_ack and not payload:
            return
        alias = (track.req.src_id, home, dbid)
        previous = self._dbid_alias.get(alias)
        if previous is not None and previous != key:
            self._fail('R5', f'DBID alias {alias} already live for {previous}')
            return
        self._dbid_alias[alias] = key

    def _complete(self, key, track):
        if track.opcode in ATOMIC_REQ_OPS:
            complete = track.comp_seen and track.has_dbid_grant and track.expected_ids <= track.write_ids
            if track.opcode in ATOMIC_RETURN_OPS:
                complete &= track.read_ids <= track.data_ids
        elif track.opcode in READ_REQ_OPS:
            complete = track.comp_seen and track.expected_ids <= track.data_ids
        elif track.opcode == ReqOpcode.WRITE_EVICT_OR_EVICT:
            complete = track.comp_seen and (track.ack_seen if track.weoe_response == RspOpcode.COMP else
                       track.has_dbid_grant and track.expected_ids <= track.write_ids)
        elif track.opcode in WRITE_REQ_OPS:
            complete = track.comp_seen and track.has_dbid_grant
            if track.opcode in WRITE_DATA_REQ_OPS:
                complete &= track.expected_ids <= track.write_ids
        else:
            complete = track.comp_seen
            if track.opcode in STASH_SEP_REQ_OPS:
                complete &= track.stash_done
            if track.opcode == ReqOpcode.CLEAN_SHARED_PERSIST_SEP:
                complete &= track.persist_seen
        if track.req.exp_comp_ack and not (track.opcode == ReqOpcode.WRITE_EVICT_OR_EVICT and track.weoe_response == RspOpcode.COMPDBID_RESP):
            complete &= track.ack_seen
        track.done = bool(complete)
        if track.done:
            for alias in [alias for alias, owner in self._dbid_alias.items() if owner == key]:
                del self._dbid_alias[alias]

    def _on_rsp(self, channel, flit: RspFlit):
        op = RspOpcode(flit.opcode)
        if not self._response_direction(channel):
            if op in (RspOpcode.SNP_RESP, RspOpcode.SNP_RESP_FWD):
                self._home_snoop_response(flit)
            elif op == RspOpcode.COMP_ACK:
                self._compack_rules(flit)
            return
        if op == RspOpcode.PCRD_GRANT:
            credit = (flit.tgt_id, flit.src_id, flit.pcrd_type)
            self._credits[credit] = self._credits.get(credit, 0) + 1
            return
        key = (flit.tgt_id, flit.txn_id)
        track = self._tracks.get(key)
        if track is None:
            self._fail('R3', f'{op.name} for unknown request {key}')
            return
        if op == RspOpcode.RETRY_ACK:
            if not track.req.allow_retry or track.has_dbid_grant or track.comp_seen or track.retry_key is not None:
                self._fail('R7', f'Invalid RetryAck {key}')
            track.retry_key = (flit.src_id, flit.pcrd_type)
            return
        if op == RspOpcode.READ_RECEIPT:
            return
        if track.done:
            self._fail('R3', f'{op.name} after completion of {key}')
            return
        if track.opcode == ReqOpcode.WRITE_EVICT_OR_EVICT:
            if op not in (RspOpcode.COMP, RspOpcode.COMPDBID_RESP) or track.weoe_response is not None:
                self._fail('R2', 'Invalid WriteEvictOrEvict response branch')
            track.weoe_response = op
        if op in (RspOpcode.DBID_RESP, RspOpcode.DBID_RESP_ORD, RspOpcode.COMPDBID_RESP):
            if track.has_dbid_grant:
                self._fail('P_MESSAGE', f'Duplicate DBID grant for {key}')
                return
            if track.opcode not in WRITE_REQ_OPS | ATOMIC_REQ_OPS:
                self._fail('R2', f'DBID response to {track.opcode.name}')
            self._grant(key, track, flit.dbid, flit.src_id, payload=True)
            track.comp_seen |= op == RspOpcode.COMPDBID_RESP
        elif op in (RspOpcode.COMP, RspOpcode.RESP_SEP_DATA):
            if op == RspOpcode.COMP and track.opcode in READ_REQ_OPS:
                self._fail('P_MESSAGE', 'Read request received an unexpected standalone Comp')
                return
            if track.comp_seen:
                self._fail('R3', f'Duplicate completion for {key}')
            if op == RspOpcode.RESP_SEP_DATA:
                if track.opcode not in READ_REQ_OPS or track.data_opcode == DatOpcode.COMP_DATA:
                    self._fail('R3', f'RespSepData conflicts with transaction {key}')
                track.sep_seen = True
            track.comp_seen = True
            if track.req.exp_comp_ack or track.opcode in WRITE_REQ_OPS:
                self._grant(key, track, flit.dbid, flit.src_id)
        elif op in (RspOpcode.STASH_DONE, RspOpcode.COMP_STASH_DONE):
            if track.opcode not in STASH_SEP_REQ_OPS:
                self._fail('R3', f'StashDone on {track.opcode.name}')
            track.stash_done = True
            track.comp_seen |= op == RspOpcode.COMP_STASH_DONE
        elif op in (RspOpcode.PERSIST, RspOpcode.COMP_PERSIST):
            track.persist_seen = True
            track.comp_seen |= op == RspOpcode.COMP_PERSIST
        self._complete(key, track)

    def _on_dat(self, channel, flit: DatFlit):
        op = DatOpcode(flit.opcode)
        self._datacheck(flit)
        if self._response_direction(channel):
            if op not in (DatOpcode.COMP_DATA, DatOpcode.DATA_SEP_RESP):
                self._fail('R3', f'{op.name} used as RN read data')
                return
            key = (flit.tgt_id, flit.txn_id)
            if (self.side == 'sn' and flit.home_nid != flit.tgt_id and
                    (key not in self._tracks or self._tracks[key].opcode not in ATOMIC_REQ_OPS)):
                key = (flit.home_nid, flit.dbid)
            track = self._tracks.get(key)
            if track is None or track.opcode not in READ_REQ_OPS | ATOMIC_RETURN_OPS:
                self._fail('R3', f'{op.name} for unknown read {key}')
                return
            self._read_response_fields(track, flit)
            if self.side == 'sn' and (flit.tgt_id, flit.txn_id) != (
                    track.req.src_id, track.req.txn_id):
                if (flit.tgt_id, flit.txn_id) != (track.req.return_nid, track.req.return_txn_id):
                    self._fail('R3', f'Wrong DMT return identity for {key}')
            expected = DatOpcode.DATA_SEP_RESP if track.opcode == ReqOpcode.READ_NOSNP_SEP else None
            if expected is not None and op != expected:
                self._fail('R3', f'ReadNoSnpSep received {op.name}')
            if track.done or (track.data_opcode is not None and track.data_opcode != op):
                self._fail('R3', f'Mixed or late data for {key}')
            if op == DatOpcode.COMP_DATA:
                if track.sep_seen:
                    self._fail('R3', f'CompData after RespSepData for {key}')
                track.comp_seen = True
            elif self.side == 'sn' and track.opcode == ReqOpcode.READ_NOSNP_SEP:
                track.comp_seen = True  # Home's separate response is outside the SN port.
            track.data_opcode = op
            if track.opcode not in ATOMIC_REQ_OPS:
                self._grant(key, track, flit.dbid, flit.home_nid)
            if flit.data_id not in track.read_ids or flit.data_id in track.data_ids:
                self._fail('R3', f'Duplicate/out-of-window read DataID={flit.data_id} for {key}')
            track.data_ids.add(flit.data_id)
            self._complete(key, track)
            return
        if op == DatOpcode.COMP_DATA:
            self._direct_snoop_data(flit)
        elif op in (DatOpcode.SNP_RESP_DATA, DatOpcode.SNP_RESP_DATA_FWD):
            self._home_snoop_data(flit)
        elif op in _WRITE_DATA_OPS:
            alias = (flit.src_id, flit.tgt_id, flit.txn_id)
            key = self._dbid_alias.get(alias)
            track = self._tracks.get(key)
            if track is None or not track.has_dbid_grant or track.opcode in ZERO_WRITE_REQ_OPS:
                self._fail('R2', f'Write DAT has no matching payload grant {alias}')
                return
            self._write_response_fields(track, flit)
            if flit.data_id not in track.expected_ids or flit.data_id in track.write_ids:
                self._fail('R2', f'Duplicate/out-of-window write DataID={flit.data_id} for {key}')
            if track.opcode == ReqOpcode.WRITE_EVICT_OR_EVICT and op != DatOpcode.COPY_BACK_WR_DATA:
                self._fail('R2', 'WriteEvictOrEvict requires CopyBackWrData')
            if any(((flit.data >> (8*b)) & 255) and not ((flit.be >> b) & 1)
                   for b in range(self.bytes_per_flit)):
                self._fail('R2', 'Write DAT has nonzero data in a disabled byte lane')
            track.write_ids.add(flit.data_id)
            self._complete(key, track)

    def _compack_rules(self, flit: RspFlit):
        alias = (flit.src_id, flit.tgt_id, flit.txn_id)
        key = self._dbid_alias.get(alias)
        track = self._tracks.get(key)
        if track is None or not track.req.exp_comp_ack:
            self._fail('R5', f'CompAck has no live DBID/Home grant {alias}')
            return
        if track.opcode == ReqOpcode.WRITE_EVICT_OR_EVICT and track.weoe_response != RspOpcode.COMP:
            self._fail('R5', 'CompAck on WriteEvictOrEvict data branch')
        if not track.comp_seen or track.ack_seen:
            self._fail('R5', f'CompAck before completion or duplicated for {key}')
        if track.req.order and track.opcode in READ_REQ_OPS and not track.data_ids:
            self._fail('R5', f'Ordered read CompAck before data for {key}')
        track.ack_seen = True
        self._complete(key, track)

    def _on_snp(self, channel, flit: SnpFlit):
        if not self._response_direction(channel):
            return
        opcode = SnpOpcode(flit.opcode)
        stash = {SnpOpcode.SNP_UNIQUE_STASH, SnpOpcode.SNP_MAKE_INVALID_STASH,
                 SnpOpcode.SNP_STASH_UNIQUE, SnpOpcode.SNP_STASH_SHARED}
        if 'mpam' in flit._table and flit.widths.mpam_width and opcode not in stash and flit.mpam != flit.ns:
            self._fail('R9', 'Non-stash SNP MPAM must have PartID/PMG=0 and MPAMNS=NS')
        key = (flit.src_id, flit.txn_id)
        if key in self._snp_ctx:
            self._fail('R4', f'Snoop ID reused while live {key}')
        if opcode in (SnpOpcode.SNP_ONCE_FWD, SnpOpcode.SNP_UNIQUE_FWD) and flit.ret_to_src:
            self._fail('R4', f'RetToSrc must be zero for {opcode.name}')
        self._snp_ctx[key] = _SnoopTrack(flit)

    def _check_snoop_state(self, context, flit):
        resp = flit.resp & 7
        if context.opcode in _INVALIDATE_SNPS and resp & 3:
            self._fail('R4', f'{context.opcode.name} must invalidate the snoopee')
        if context.opcode in (SnpOpcode.SNP_CLEAN, SnpOpcode.SNP_SHARED, SnpOpcode.SNP_NOT_SHARED_DIRTY,
                              SnpOpcode.SNP_CLEAN_FWD, SnpOpcode.SNP_SHARED_FWD, SnpOpcode.SNP_NOT_SHARED_DIRTY_FWD):
            if resp & 3 == 2:
                self._fail('R4', 'Shared snoop retained Unique')
            if context.req.do_not_go_to_sd and resp & 3 == 3:
                self._fail('R4', 'DoNotGoToSD retained SD')
        if isinstance(flit, DatFlit) and flit.opcode == DatOpcode.SNP_RESP_DATA and resp == 7:
            self._fail('R4', 'SnpRespData cannot retain SD while passing dirty responsibility')
        if context.opcode == SnpOpcode.SNP_ONCE and resp == 6:
            self._fail('R4', 'SnpOnce cannot return UC_PD; retaining UD uses Resp=2')
        # E.b Tables 9-14/15/16: data (and SnpRespFwded) allow DERR;
        # ordinary SnpResp allows NDERR and must invalidate in that case.
        is_data = isinstance(flit, DatFlit)
        allowed_errors = {0, 2} if is_data or flit.opcode == RspOpcode.SNP_RESP_FWD else {0, 3}
        if flit.resp_err not in allowed_errors:
            self._fail('P_RESPERR', 'Illegal snoop RespErr for message type')
        if flit.resp_err == 3 and flit.resp != 0:
            self._fail('P_RESPERR', 'SnpResp NDERR must report Invalid')

    def _home_snoop_response(self, flit):
        key = (flit.tgt_id, flit.txn_id)
        context = self._snp_ctx.get(key)
        if context is None:
            self._fail('R4', f'Snoop response has no request {key}')
            return
        if context.home_opcode is not None:
            self._fail('P_MESSAGE', 'Snoop response duplicated or mixed RSP/DAT frames')
            return
        context.home_opcode = ('rsp', flit.opcode)
        self._check_snoop_state(context, flit)
        self._data_pull(context, flit)
        if flit.resp & 4:
            self._fail('R4', 'PassDirty in a snoop response without data')
        if flit.resp == 3 and context.opcode in (SnpOpcode.SNP_ONCE, SnpOpcode.SNP_CLEAN,
                SnpOpcode.SNP_SHARED, SnpOpcode.SNP_NOT_SHARED_DIRTY, SnpOpcode.SNP_PREFER_UNIQUE):
            self._fail('R4', 'Retained SD on this snoop requires data')
        context.home_done = True
        context.forwarded = flit.opcode == RspOpcode.SNP_RESP_FWD
        context.fwd_state = flit.fwd_state if context.forwarded else None
        self._finish_snoop(key, context)

    def _home_snoop_data(self, flit):
        key = (flit.tgt_id, flit.txn_id)
        context = self._snp_ctx.get(key)
        if context is None:
            self._fail('R4', f'Snoop data has no Home/request identity {key}')
            return
        message = ('dat', flit.opcode)
        if context.home_opcode is not None and context.home_opcode != message:
            self._fail('P_MESSAGE', 'Snoop response changed message type')
        context.home_opcode = message
        if context.home_resp is not None and context.home_resp != flit.resp:
            self._fail('P_RESP', 'Snoop DAT Resp changed within the message')
        context.home_resp = flit.resp
        self._check_snoop_state(context, flit)
        full_line = set(range(0, 4, self.bytes_per_flit // 16))
        if flit.be != (1 << self.bytes_per_flit) - 1 or flit.data_id not in full_line or flit.data_id in context.home_ids:
            self._fail('R4', 'Invalid or duplicate full-line snoop data')
        if not context.home_ids:
            self._data_pull(context, flit)
        context.home_ids.add(flit.data_id)
        context.home_data[flit.data_id] = flit
        context.home_done = full_line <= context.home_ids
        context.forwarded = flit.opcode == DatOpcode.SNP_RESP_DATA_FWD
        context.fwd_state = flit.fwd_state if context.forwarded else None
        self._finish_snoop(key, context)

    def _data_pull(self, context, flit):
        if flit.opcode in (RspOpcode.SNP_RESP_FWD,) and isinstance(flit, RspFlit):
            return
        if isinstance(flit, DatFlit) and flit.opcode == DatOpcode.SNP_RESP_DATA_FWD:
            return
        if not flit.fwd_state & 1:
            return
        allowed = {SnpOpcode.SNP_STASH_SHARED, SnpOpcode.SNP_STASH_UNIQUE,
                   SnpOpcode.SNP_UNIQUE_STASH, SnpOpcode.SNP_MAKE_INVALID_STASH}
        if context.opcode not in allowed:
            self._fail('R8', 'DataPull on non-stash snoop')
            return
        key = (flit.src_id, flit.dbid)
        if key in self._tracks and not self._tracks[key].done:
            self._fail('R8', f'DataPull identifier reused {key}')
            return
        req = ReqFlit(flit.widths, src_id=flit.src_id, tgt_id=flit.tgt_id, txn_id=flit.dbid,
                      addr=context.req.addr << 3, ns=context.req.ns, size=6, exp_comp_ack=1,
                      opcode=ReqOpcode.READ_NOT_SHARED_DIRTY if context.opcode == SnpOpcode.SNP_STASH_SHARED else ReqOpcode.READ_UNIQUE)
        self._tracks[key] = _Track(req, self.bytes_per_flit)

    def _direct_snoop_data(self, flit):
        matching = [(key, context) for key, context in self._snp_ctx.items()
                    if context.req.fwd_nid == flit.tgt_id and context.req.fwd_txn_id == flit.txn_id
                    and context.opcode.is_fwd]
        if len(matching) != 1:
            self._fail('R4', 'Forwarded CompData has no unique forwarding snoop')
            return
        key, context = matching[0]
        self._ccid(flit, context.req.addr << 3)
        if flit.home_nid != context.req.src_id or flit.dbid != context.req.txn_id:
            self._fail('R4', 'DCT HomeNID/DBID does not match snoop SrcID/TxnID')
        allowed = {1, 2, 6}
        if context.opcode == SnpOpcode.SNP_ONCE_FWD:
            allowed = {0}
        elif context.opcode == SnpOpcode.SNP_UNIQUE_FWD:
            allowed = {2, 6}
        elif context.opcode == SnpOpcode.SNP_SHARED_FWD:
            allowed = {1, 7}
        elif context.opcode in (SnpOpcode.SNP_CLEAN_FWD, SnpOpcode.SNP_NOT_SHARED_DIRTY_FWD):
            allowed = {1}
        full_line = set(range(0, 4, self.bytes_per_flit // 16))
        if flit.resp not in allowed or flit.data_id in context.direct_ids or flit.data_id not in full_line:
            self._fail('R4', 'Invalid DCT grant or duplicate data')
        if context.direct_state is not None and context.direct_state != flit.resp:
            self._fail('P_RESP', 'DCT CompData Resp changed within the message')
        if flit.resp_err not in (0, 2):
            self._fail('P_RESPERR', 'DCT CompData permits OK or DERR only')
        context.direct_state = flit.resp
        context.direct_ids.add(flit.data_id)
        context.direct_data[flit.data_id] = flit
        self._finish_snoop(key, context)

    def _finish_snoop(self, key, context):
        for data_id in context.home_data.keys() & context.direct_data.keys():
            home, direct = context.home_data[data_id], context.direct_data[data_id]
            # On an error response data is not required to be valid (9.3).
            if home.resp_err or direct.resp_err:
                continue
            for lane in range(self.bytes_per_flit):
                if (home.poison | direct.poison) & (1 << (lane // 8)):
                    continue
                if ((home.data ^ direct.data) >> (8*lane)) & 255:
                    self._fail('P_DCT_DATA', f'Forwarded/HN data mismatch at DataID={data_id} byte={lane}')
                    break
        if context.forwarded and context.direct_state is not None and context.fwd_state != context.direct_state:
            self._fail('R4', 'FwdState differs from forwarded CompData Resp')
        full_line = set(range(0, 4, self.bytes_per_flit // 16))
        if context.home_done and (not context.forwarded or full_line <= context.direct_ids):
            self._snp_ctx.pop(key, None)

    def active_records(self):
        return [track for track in self._tracks.values() if not track.done] + list(self._snp_ctx.values())


class ChiProtocolChecker(uvm_subscriber):
    def __init__(self, name, parent):
        super().__init__(name, parent)
        self.engine = ProtocolRuleEngine()
        self.bus = None

    @property
    def violations(self):
        return self.engine.violations

    @property
    def error_count(self):
        return self.engine.error_count

    def attach(self, monitor):
        monitor.flit_port.connect(self.analysis_export)
        self.bus = monitor.bus
        self.engine._is_rn_side = self.bus.side == 'rn'
        self.engine.side = self.bus.side
        self.engine.bytes_per_flit = monitor.cfg.bytes_per_dat_flit
        self.engine.check_datacheck = monitor.cfg.datacheck_type == 'ODD_PARITY'
        return self

    def write(self, item):
        channel, _ = item
        signal = self.bus.txsactive if channel.startswith('tx') else self.bus.rxsactive
        self.engine._link_up = read_bool(signal)
        before = self.error_count
        self.engine.write(item)
        for violation in self.violations[before:]:
            self.logger.error('PROTOCOL %s: %s', violation['rule'], violation['detail'])

    async def run_phase(self):
        while True:
            await FallingEdge(self.bus.areset_n)
            self.engine.reset()

    def active_records(self):
        return self.engine.active_records()

    def note_link_active(self):
        self.engine._link_up = True

    def summary(self):
        return f'ChiProtocolChecker: {self.error_count} violations'
