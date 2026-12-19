"""Verify the installed rule is a reviewed copy of the canonical rule."""

import hashlib
from pathlib import Path

from cybercvp import yara_engine


def test_packaged_rule_matches_reviewed_source():
    root = Path(__file__).resolve().parents[2]
    canonical = root / "Detection_Rules" / "YARA" / "cybercvp_test.yar"
    packaged = yara_engine.RULE_PATH
    assert packaged.parent.name == "rules"
    assert packaged.read_bytes() == canonical.read_bytes()
    assert hashlib.sha256(packaged.read_bytes()).hexdigest() == yara_engine.RULE_SHA256
