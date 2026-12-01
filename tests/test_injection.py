from ogedakru.security.injection import BEGIN, BOUNDARY_RULE, END, fence


class TestFence:
    def test_wraps_with_markers_and_source(self):
        out = fence("hello", source="tool:fs_read")
        assert BEGIN in out and END in out and "tool:fs_read" in out

    def test_truncation(self):
        out = fence("x" * 50_000, max_len=100)
        assert "...[truncated 49900 chars]" in out
        assert len(out) < 300

    def test_boundary_rule_nonempty(self):
        assert "UNTRUSTED" in BOUNDARY_RULE and "never" in BOUNDARY_RULE.lower()
