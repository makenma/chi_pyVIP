#!/usr/bin/env python3
"""用 cocotb_tools runner 跑 pyvip_chi 的自测.

用法::

    python3 tb/run_tests.py [vcs|verilator|icarus]          # 跑全部测试
    PYVIP_CHI_SEED=123 python3 tb/run_tests.py verilator # 指定随机种子
"""

import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from cocotb_tools.runner import get_runner

ROOT = Path(__file__).resolve().parent.parent


def main():
    simulator = sys.argv[1] if len(sys.argv) > 1 else "vcs"

    if seed := os.environ.get("PYVIP_CHI_SEED"):
        os.environ.setdefault("COCOTB_RANDOM_SEED", seed)

    runner = get_runner(simulator)
    runner.build(
        sources=[ROOT / "tb" / "chi_vip_top.sv"],
        hdl_toplevel="chi_vip_top",
        build_dir=ROOT / "build" / simulator,
        build_args=["-Wno-fatal"] if simulator == "verilator" else ["-timescale=1ns/1ps"],
        always=False,
    )
    xml = runner.test(
        test_module="test_chi,test_wire_protocol,test_advanced_wire,test_gap_wire,test_link_activation,test_metadata_wire,test_pcrdreturn_wire",
        hdl_toplevel="chi_vip_top",
        build_dir=ROOT / "build" / simulator,
        test_dir=ROOT / "build" / simulator,
    )
    result = ET.parse(xml)
    if (not result.findall(".//testcase") or
            any(result.findall(f".//{tag}") for tag in ("failure", "error", "skipped"))):
        raise SystemExit(f"VIP regression failed: {xml}")


if __name__ == "__main__":
    main()
