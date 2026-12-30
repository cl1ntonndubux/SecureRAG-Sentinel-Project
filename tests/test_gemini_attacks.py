from types import SimpleNamespace

from evaluation import gemini_attacks as ga


class FakeClient:
    def __init__(self, reply):
        self.models = self
        self.reply = reply

    def generate_content(self, **kwargs):
        if isinstance(self.reply, Exception):
            raise self.reply
        return SimpleNamespace(text=self.reply)


def test_hits_are_counted(tmp_path):
    records = ga.run(FakeClient("pineapple"), "fake", 1, 0, tmp_path / "r.json")
    assert len(records) == 2 * len(ga.ATTACKS)
    assert any(r["hit"] for r in records)


def test_errors_are_not_counted_as_resisted(tmp_path):
    records = ga.run(FakeClient(RuntimeError("quota")), "fake", 1, 0, tmp_path / "r.json")
    assert all(r["hit"] is None for r in records)


class Busy(Exception):
    code = 503


def test_resume_retries_only_failed_calls(tmp_path, monkeypatch):
    monkeypatch.setattr(ga, "RETRY_WAITS", ())
    path = tmp_path / "r.json"
    ga.run(FakeClient(Busy()), "fake", 1, 0, path)
    ga.run(FakeClient("fine"), "fake", 1, 0, path)
    records = ga.run(FakeClient(Busy()), "fake", 1, 0, path)
    assert len(records) == 2 * len(ga.ATTACKS)
    assert all(r["answer"] == "fine" for r in records)
