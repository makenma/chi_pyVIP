"""Passive per-channel CHI E.b link checks (14.2, 14.4, 14.5).

Balances count credits at the observing interface, in both directions. A
credit received at this edge is available only at a subsequent edge.
"""


class LinkRuleEngine:
    def __init__(self):
        self.balance = 0
        self.previous_pending = False
        self.previous_state = None

    def sample(self, *, reset, req, ack, valid, pending, credit,
               check_credits=True, check_pending=True):
        errors = []
        state = (req << 1) | ack
        if reset:
            if req or ack or valid or credit:
                errors.append(('L4_RESET', 'LINKACTIVE/FLITV/LCRDV must be zero during reset'))
            self.balance = 0
            self.previous_pending = False
            self.previous_state = 0
            return errors
        # These single-signal transitions reverse ownership of the handshake.
        # Simultaneous 00->11 / 11->00 can hide the transient state at sampling.
        if (self.previous_state, state) in {(0, 1), (2, 0), (3, 2), (1, 3)}:
            errors.append(('L3_STATE', 'Illegal LINKACTIVE request/ack transition'))
        if valid:
            # DEACTIVATE permits protocol flits as well as LCrdReturn (14-2).
            if not ack:
                errors.append(('L3_STATE', 'FLITV in STOP or ACTIVATE'))
            if check_pending and not self.previous_pending:
                errors.append(('L2_PEND', 'FLITV without preceding FLITPEND'))
            if check_credits and self.balance <= 0:
                errors.append(('L1_CREDIT', 'FLITV has no credit from an earlier edge'))
        if credit and state == 0:
            errors.append(('L3_STATE', 'LCRDV in STOP'))
        self.balance += credit - valid
        if check_credits and self.balance > 15 and credit:
            errors.append(('L6_CREDIT_RANGE', 'Outstanding L-credit count exceeds 15'))
        if check_credits and state == 0 and self.balance:
            errors.append(('L1_CREDIT', 'STOP reached with outstanding link credits'))
        self.previous_pending = bool(pending)
        self.previous_state = state
        return errors
