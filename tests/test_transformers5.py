"""transformers 5.x upgrade: exact pins with no known vulnerable version, no optimum, and
Orto's own onnxruntime loader (only published .onnx files, no export, no remote code).
No network: the ONNX session is faked."""

from __future__ import annotations

import pathlib
import re
import types

import numpy as np
import pytest
import torch

from orto import onnx_models

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _deps() -> str:
    return (ROOT / "pyproject.toml").read_text()


def test_pinned_versions_are_exact_and_free_of_known_problems():
    text = _deps()
    assert '"transformers==5.10.1"' in text  # lowest 5.x without known vulnerabilities
    for name in ("tokenizers", "huggingface-hub", "safetensors", "regex"):
        assert re.search(rf'"{name}==[0-9.]+"', text), name
    assert "optimum" not in re.sub(r"#.*", "", text)  # no optimum: it pins transformers 4.x
    assert '"onnxruntime==1.32.0"' in text and '"onnxruntime-gpu==1.32.0"' in text


def test_installed_transformers_matches_the_pin():
    import transformers

    major = int(transformers.__version__.split(".")[0])
    if major < 5:
        pytest.skip("this environment still has transformers 4.x installed")
    assert transformers.__version__ == "5.10.1"


def test_no_remote_code_anywhere_in_orto():
    for path in (ROOT / "orto").rglob("*.py"):
        assert "trust_remote_code=True" not in path.read_text(), path


class FakeSession:
    def __init__(self, inputs, outputs, result):
        self._in = [types.SimpleNamespace(name=n) for n in inputs]
        self._out = [types.SimpleNamespace(name=n) for n in outputs]
        self.result, self.feeds = result, None

    def get_inputs(self):
        return self._in

    def get_outputs(self):
        return self._out

    def run(self, names, feeds):
        self.feeds = feeds
        return self.result


def test_onnx_loader_refuses_export_and_odd_file_names(tmp_path):
    with pytest.raises(ValueError):
        onnx_models.ORTModelForSequenceClassification.from_pretrained(str(tmp_path), export=True)
    for bad in ("model.bin", "pytorch_model.pt", "../model.onnx", "x/model.onnx"):
        with pytest.raises(ValueError):
            onnx_models.ORTModelForSequenceClassification.from_pretrained(
                str(tmp_path), file_name=bad
            )
    with pytest.raises(FileNotFoundError):  # a local folder without the file
        onnx_models._download(str(tmp_path), "model.onnx", "onnx", None)


def test_onnx_model_looks_like_a_transformers_model_to_the_pipelines():
    config = types.SimpleNamespace(id2label={0: "SAFE", 1: "INJECTION"}, _name_or_path="x")
    session = FakeSession(
        ["input_ids", "attention_mask", "token_type_ids"], ["logits"],
        [np.array([[0.1, 2.0]], dtype=np.float32)],
    )  # fmt: skip
    model = onnx_models.ORTModelForSequenceClassification(session, config)
    out = model(input_ids=torch.tensor([[1, 2, 3]]), attention_mask=torch.tensor([[1, 1, 1]]))
    assert out.logits.shape == (1, 2) and out.logits.argmax().item() == 1
    assert session.feeds["token_type_ids"].tolist() == [[0, 0, 0]]  # filled in when missing
    assert all(v.dtype == np.int64 for v in session.feeds.values())
    assert model.device.type == "cpu" and model.can_generate() is False
    assert model.to("cuda") is model

    token = onnx_models.ORTModelForTokenClassification(
        FakeSession(["input_ids"], ["logits"], [np.zeros((1, 3, 5), dtype=np.float32)]), config
    )
    assert token(input_ids=torch.tensor([[1, 2, 3]])).logits.shape == (1, 3, 5)
    feat = onnx_models.ORTModelForFeatureExtraction(
        FakeSession(["input_ids", "attention_mask"], ["last_hidden_state"],
                    [np.ones((1, 3, 4), dtype=np.float32)]), config,
    )  # fmt: skip
    hidden = feat(input_ids=torch.tensor([[1, 2, 3]]), attention_mask=torch.tensor([[1, 1, 1]]))
    assert hidden.last_hidden_state.shape == (1, 3, 4)
    with pytest.raises(ValueError):  # a required input that was not given
        feat(input_ids=torch.tensor([[1, 2, 3]]))


def test_model_without_published_onnx_falls_back_to_pytorch(monkeypatch):
    from orto import transformers_helpers as th
    from orto.model import Model

    loaded = {}

    class FakeAuto:
        @staticmethod
        def from_pretrained(path, **kw):
            loaded["path"] = path
            return "pytorch-model"

    fake_tf = types.SimpleNamespace(
        AutoModelForSequenceClassification=FakeAuto, AutoModelForTokenClassification=FakeAuto
    )
    monkeypatch.setattr(th, "get_tokenizer", lambda model: "tok")
    monkeypatch.setattr(th, "is_onnx_supported", lambda: True)
    monkeypatch.setattr(th, "lazy_load_dep", lambda name, *a: fake_tf)
    model = Model(path="made-up/model", revision="0" * 40)
    assert th.get_tokenizer_and_model_for_classification(model, use_onnx=True) == (
        "tok", "pytorch-model",
    )  # fmt: skip
    assert th.get_tokenizer_and_model_for_ner(model, use_onnx=True)[1] == "pytorch-model"


def test_external_data_is_fetched_at_the_same_revision(monkeypatch):
    calls = []

    def fake_download(repo, filename, subfolder, revision, **kw):
        calls.append((repo, filename, subfolder, revision))
        if filename != "model.onnx_data":
            raise FileNotFoundError(filename)
        return "/x"

    monkeypatch.setattr(onnx_models, "_download", fake_download)
    onnx_models._fetch_external_data("made-up/repo", "model.onnx", "onnx", "a" * 40)
    assert calls == [
        ("made-up/repo", "model.onnx_data", "onnx", "a" * 40),
        ("made-up/repo", "model.onnx.data", "onnx", "a" * 40),
    ]


def test_onnx_that_cannot_load_falls_back_to_pytorch(monkeypatch, tmp_path):
    from orto import transformers_helpers as th
    from orto.model import Model

    (tmp_path / "model.onnx").write_bytes(b"not an onnx model (needs missing external data)")
    with pytest.raises(onnx_models.OnnxLoadError):
        onnx_models.ORTModelForSequenceClassification.from_pretrained(str(tmp_path))

    class FakeAuto:
        @staticmethod
        def from_pretrained(path, **kw):
            return "pytorch-model"

    fake_tf = types.SimpleNamespace(
        AutoModelForSequenceClassification=FakeAuto, AutoModelForTokenClassification=FakeAuto
    )
    monkeypatch.setattr(th, "get_tokenizer", lambda model: "tok")
    monkeypatch.setattr(th, "is_onnx_supported", lambda: True)
    monkeypatch.setattr(th, "lazy_load_dep", lambda name, *a: fake_tf)
    model = Model(path="made-up/model", revision="0" * 40, onnx_path=str(tmp_path))
    assert th.get_tokenizer_and_model_for_classification(model, use_onnx=True)[1] == (
        "pytorch-model"
    )
    assert th.get_tokenizer_and_model_for_ner(model, use_onnx=True)[1] == "pytorch-model"
