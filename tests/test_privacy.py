"""Unit tests for the independent server-side DNT/GPC parser."""
from __future__ import annotations

from app.services.privacy import privacy_opt_out


def test_dnt_and_sec_gpc_are_truthy_regardless_of_case_and_spacing():
    assert privacy_opt_out({"DNT": " TRUE "}) is True
    assert privacy_opt_out({"Sec-GPC": "1"}) is True
    assert privacy_opt_out({"dnt": "1", "sec-gpc": "0"}) is True
    assert privacy_opt_out({"DNT": "0", "Sec-GPC": "false"}) is False
    assert privacy_opt_out({}) is False