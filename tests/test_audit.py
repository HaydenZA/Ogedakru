import json

from ogedakru.security.audit import AuditLog, GENESIS


class TestAuditChain:
    def test_append_and_verify(self, tmp_path):
        log = AuditLog(tmp_path / "a.jsonl")
        log.append("test", "one")
        log.append("test", "two", decision="denied", x=1)
        ok, err, n = log.verify()
        assert ok and err is None and n == 2

    def test_chain_links(self, tmp_path):
        log = AuditLog(tmp_path / "a.jsonl")
        log.append("a", "act")
        log.append("a", "act2")
        recs = [json.loads(l) for l in open(log.path)]
        assert recs[0]["prev"] == GENESIS
        assert recs[1]["prev"] == recs[0]["hash"]
        assert recs[0]["seq"] == 1 and recs[1]["seq"] == 2

    def test_tamper_detected(self, tmp_path):
        path = tmp_path / "a.jsonl"
        log = AuditLog(path)
        log.append("a", "act1")
        log.append("a", "act2")
        # tamper with the first record's content
        lines = path.read_text().splitlines()
        rec = json.loads(lines[0])
        rec["action"] = "forge"
        lines[0] = json.dumps(rec)
        path.write_text("\n".join(lines) + "\n")
        ok, err, _ = AuditLog(path).verify()
        assert not ok and "hash mismatch" in err

    def test_reorder_detected(self, tmp_path):
        path = tmp_path / "a.jsonl"
        log = AuditLog(path)
        log.append("a", "act1")
        log.append("a", "act2")
        log.append("a", "act3")
        lines = path.read_text().splitlines()
        lines[1], lines[2] = lines[2], lines[1]  # reorder two records
        path.write_text("\n".join(lines) + "\n")
        ok, err, _ = AuditLog(path).verify()
        assert not ok and err is not None
        assert "seq gap" in err or "broken chain" in err

    def test_tail_truncation_not_detectable_by_chain_alone(self, tmp_path):
        # Documented limitation: a hash chain validates any valid prefix, so
        # dropping the *tail* record alone is not detectable without an
        # external anchor (see docs/SECURITY.md). Middle tampering is caught.
        path = tmp_path / "a.jsonl"
        log = AuditLog(path)
        log.append("a", "act1")
        log.append("a", "act2")
        lines = path.read_text().splitlines()
        path.write_text(lines[0] + "\n")
        ok, err, n = AuditLog(path).verify()
        assert ok and err is None and n == 1

    def test_empty_and_missing(self, tmp_path):
        assert AuditLog(tmp_path / "none.jsonl").verify() == (True, None, 0)
        (tmp_path / "empty.jsonl").write_text("")
        assert AuditLog(tmp_path / "empty.jsonl").verify() == (True, None, 0)

    def test_resume_existing_log(self, tmp_path):
        path = tmp_path / "a.jsonl"
        AuditLog(path).append("a", "act1")
        AuditLog(path).append("a", "act2")  # new instance resumes the chain
        ok, _, n = AuditLog(path).verify()
        assert ok and n == 2
