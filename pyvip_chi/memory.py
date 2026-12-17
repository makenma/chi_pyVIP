"""
HN 侧后备存储（字节级稀疏存储，按 cacheline 组织，对应 svt_chi memory model /
axi_pyVIP 的 AxiMemory）.

写操作带 byte enable 合并，保证写后回读一致。
"""

from .types import line_address


class ChiMemory:
    """稀疏 line 存储."""

    def __init__(self, line_size: int = 64):
        self.line_size = line_size
        self.lines = {}   # (NS, line_addr) -> bytearray(line_size)

    # ------------------------------------------------------------------
    def key(self, addr, ns=0):
        if ns not in (0, 1):
            raise ValueError("NS must be 0 or 1")
        return (int(ns), line_address(addr, self.line_size))

    def _line(self, addr: int, ns=0) -> bytearray:
        la = line_address(addr, self.line_size)
        key = self.key(addr, ns)
        line = self.lines.get(key)
        if line is None:
            line = bytearray(self.line_size)
            self.lines[key] = line
        return line

    def read(self, addr: int, nbytes: int, *, ns=0) -> bytes:
        offset = addr - line_address(addr, self.line_size)
        return bytes(self._line(addr, ns)[offset:offset + nbytes])

    def read_line(self, addr: int, *, ns=0) -> bytes:
        return bytes(self._line(addr, ns))

    def write(self, addr: int, data, byte_enable=None, *, ns=0):
        line = self._line(addr, ns)
        offset = addr - line_address(addr, self.line_size)
        for i, b in enumerate(data):
            if byte_enable is None or (byte_enable[i] if i < len(byte_enable) else 0):
                line[offset + i] = b & 0xFF

    def write_line(self, addr: int, line_data: bytes, byte_enable=None, *, ns=0):
        """整行（或按 BE）写入；addr 会对齐到行边界."""
        la = line_address(addr, self.line_size)
        line = self._line(la, ns)
        for i in range(self.line_size):
            if byte_enable is None or (
                i < len(byte_enable) and byte_enable[i]
            ):
                line[i] = line_data[i] & 0xFF

    def merge_line(self, addr: int, offset: int, data: bytes, be=None, *, ns=0):
        """按 BE 合并一段数据到行内 offset 处（DAT flit 数据合入）."""
        line = self._line(addr, ns)
        for i, b in enumerate(data):
            enabled = be is None or (i < len(be) and be[i])
            if enabled:
                line[offset + i] = b & 0xFF

    def contains(self, addr: int, *, ns=0) -> bool:
        return self.key(addr, ns) in self.lines
