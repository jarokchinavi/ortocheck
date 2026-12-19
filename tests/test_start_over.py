"""Start over deletes all Orto data in the data folder, only after a real data folder check."""

import ast
import os
import shutil
import sys
from pathlib import Path

import pytest

LAUNCHER = Path(__file__).resolve().parent.parent / "desktop" / "launcher.py"


def load_ns():
    tree = ast.parse(LAUNCHER.read_text(encoding="utf-8"))
    names = {"StartOverError", "_remove_entry", "_try_remove", "start_over", "private_write",
             "request_start_over", "START_OVER"}  # fmt: skip

    def named(n) -> bool:
        if isinstance(n, ast.Assign):
            return any(getattr(t, "id", None) in names for t in n.targets)
        return getattr(n, "name", None) in names

    body = [n for n in tree.body if named(n)]
    ns: dict = {"os": os, "shutil": shutil, "Path": Path, "sys": sys}
    exec(compile(ast.Module(body, []), str(LAUNCHER), "exec"), ns)  # noqa: S102
    return ns


def load():
    ns = load_ns()
    return ns["start_over"], ns["StartOverError"]


def make(tmp_path):
    d = tmp_path / "data"
    (d / "sub" / "deep").mkdir(parents=True)
    for f in ("orto.env", "orto_audit.db", "a.key", "sub/deep/x.txt"):
        (d / f).write_text("x")
    return d


def test_empties_folder_keeps_it(tmp_path):
    start_over, _ = load()
    d = make(tmp_path)
    start_over(d)
    assert d.is_dir() and list(d.iterdir()) == []


def test_refuses_without_env(tmp_path):
    start_over, err = load()
    d = make(tmp_path)
    (d / "orto.env").unlink()
    with pytest.raises(err) as e:
        start_over(d)
    assert e.value.nothing_deleted and (d / "a.key").exists()


def test_refuses_home_and_root(tmp_path, monkeypatch):
    start_over, err = load()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    (tmp_path / "orto.env").write_text("x")
    (tmp_path / "keep.txt").write_text("x")
    with pytest.raises(err):
        start_over(tmp_path)
    assert (tmp_path / "keep.txt").exists()
    with pytest.raises(err):
        start_over(Path(tmp_path.anchor))


def test_refuses_symlinked_data(tmp_path):
    start_over, err = load()
    d = make(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(d, target_is_directory=True)
    with pytest.raises(err):
        start_over(link)
    assert (d / "a.key").exists()


def test_inner_link_removed_target_kept(tmp_path):
    start_over, _ = load()
    d = make(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "precious.txt").write_text("x")
    (d / "lnk").symlink_to(outside, target_is_directory=True)
    (d / "sub" / "lnk2").symlink_to(outside / "precious.txt")
    start_over(d)
    assert list(d.iterdir()) == [] and (outside / "precious.txt").exists()


def test_both_warnings_needed():
    src = LAUNCHER.read_text(encoding="utf-8")
    fn = next(
        n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef) and n.name == "over"
    )
    asks = [
        n for n in ast.walk(fn) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "ask"
    ]
    assert len(asks) == 2
    # each ask sits in "if not ask(...): return" before start_over runs
    ifs = [n for n in fn.body if isinstance(n, ast.If)]
    assert len(ifs) == 2 and all(isinstance(i.body[0], ast.Return) for i in ifs)


def test_the_window_only_leaves_a_note_and_the_next_start_deletes(tmp_path):
    """Windows does not delete files that are still open, so the Orto window only leaves a
    note; the next start deletes everything before any store opens a file."""
    ns = load_ns()
    d = make(tmp_path)
    (d / "orto.lock").write_text("")
    ns["request_start_over"](d)
    ns["request_start_over"](d)  # asked twice before Orto was opened again: still fine
    assert (d / ns["START_OVER"]).is_file() and (d / "orto_audit.db").exists()
    ns["start_over"](d, keep=frozenset({"orto.lock"}))
    assert sorted(p.name for p in d.iterdir()) == ["orto.lock"]


def test_a_delete_that_stops_half_way_is_tried_again(tmp_path):
    ns = load_ns()
    d = make(tmp_path)
    ns["request_start_over"](d)
    real = ns["_try_remove"]
    ns["_try_remove"] = lambda p: False if p.name == "a.key" else real(p)
    with pytest.raises(ns["StartOverError"]) as e:
        ns["start_over"](d)
    assert not e.value.nothing_deleted and (d / ns["START_OVER"]).is_file()
    ns["_try_remove"] = real
    ns["start_over"](d)
    assert list(d.iterdir()) == []


def test_start_runs_start_over_before_any_file_is_opened():
    src = LAUNCHER.read_text(encoding="utf-8")
    main = next(
        n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef) and n.name == "main"
    )
    code = ast.get_source_segment(src, main)
    at = code.index("if (data / START_OVER).is_file()")
    assert (
        code.index("lock = first_copy(data)")
        < at
        < code.index("load_env(")
        < code.index("start_server(")
    )
    over = next(
        n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef) and n.name == "over"
    )
    body = ast.get_source_segment(src, over)
    assert body.count("ask(") == 2 and "start_over(" not in body.replace("request_start_over(", "")
