"""CPU-only synthetic reload recipe tests; no pretrained weights or GPU."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest
from train_chronos import reload_adapter, reload_comparison


def test_reload_preserves_base_cast_order_and_unmerged_adapter(tmp_path: Path) -> None:
    events: list[str] = []

    class Model:
        def to(self, *, dtype: Any) -> Model:
            assert dtype == "training-float32"
            events.append("cast-base")
            return self

        def eval(self) -> Model:
            events.append("eval")
            return self

    class Pipeline:
        @staticmethod
        def from_pretrained(path: str, **kwargs: Any) -> Any:
            assert path == str(tmp_path / "base")  # Never auto-load/merge adapter path.
            assert kwargs == {"device_map": "cuda", "torch_dtype": "bf16", "local_files_only": True}
            events.append("base-bf16")
            return SimpleNamespace(model=Model())

    class Peft:
        @staticmethod
        def from_pretrained(model: Model, path: str, **kwargs: Any) -> Model:
            assert path == str(tmp_path / "adapter")
            assert kwargs == {"is_trainable": False, "local_files_only": True}
            events.append("load-adapter")
            return model

    result = reload_adapter(Pipeline, Peft, tmp_path / "base", tmp_path / "adapter",
                             SimpleNamespace(bfloat16="bf16"), "training-float32")
    assert isinstance(result.model, Model)
    assert events == ["base-bf16", "cast-base", "load-adapter", "eval"]


def test_reload_error_is_not_replaced_with_success(tmp_path: Path) -> None:
    class Broken:
        @staticmethod
        def from_pretrained(*args: Any, **kwargs: Any) -> Any:
            raise ValueError("SYNTHETIC_LOAD_FAILURE")

    with pytest.raises(ValueError, match="SYNTHETIC_LOAD_FAILURE"):
        reload_adapter(Broken, None, tmp_path, tmp_path, SimpleNamespace(bfloat16="bf16"), "fp32")


def test_original_tolerance_preserved_and_difference_reported() -> None:
    reference = np.ones((128, 7, 1), dtype=np.float32)
    assert reload_comparison(reference, reference.copy())["match"]
    replay = reference.copy()
    replay[0, 0, 0] += 0.01
    report = reload_comparison(reference, replay)
    assert report["rtol"] == 1e-4 and report["atol"] == 1e-5
    assert report["match"] is False and report["outside_tolerance"] == 1
    assert report["max_abs_difference"] > 0.009


def test_shape_broadcast_and_nonfinite_cannot_pass() -> None:
    reference = np.ones((128, 7, 1), dtype=np.float32)
    assert not reload_comparison(reference, reference[:1])["match"]
    assert not reload_comparison(reference, np.full_like(reference, np.nan))["match"]


def test_no_success_artifacts_before_reload_gate() -> None:
    source = (Path(__file__).parents[1] / "train_chronos.py").read_text(encoding="utf-8")
    failure = source.index('raise ValueError("ADAPTED_RELOAD_MISMATCH")')
    assert source.index('write_json(output / "reload-check.json"') < failure
    assert failure < source.index('write_arrays(output / "adapted-forecasts.npz"')
    assert failure < source.index('labels = json.loads')
