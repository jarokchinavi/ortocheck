"""The Orto window's questions (backup reminder, new version, restore) close with the
window's X and with Esc, and then mean "no". Windows greys out the X of a plain Yes/No
message box, so the backup reminder could not be closed with it (Owner, Dec 18).

Needs tkinter and a screen: skipped elsewhere, and on a Mac (it keeps the system's own
question there). The Windows installer build runs it as a script
(python tests/test_launcher_ask.py), where the X is a real WM_CLOSE message."""

import ast
import sys
from pathlib import Path

LAUNCHER = Path(__file__).resolve().parent.parent / "desktop" / "launcher.py"


def load_ask():
    """launcher.ask alone (the launcher itself starts Orto when imported in a build)."""
    tree = ast.parse(LAUNCHER.read_text(encoding="utf-8"))
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "ask")
    ns: dict = {"sys": sys}  # the launcher module's own imports the function uses
    exec(compile(ast.Module([fn], []), str(LAUNCHER), "exec"), ns)  # noqa: S102
    return ns["ask"]


def press_x(box) -> None:
    """What a click on the window's X does: WM_CLOSE on Windows, else the same protocol."""
    if sys.platform == "win32":
        import ctypes

        hwnd = int(box.wm_frame(), 16)
        assert ctypes.windll.user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
    else:
        box.tk.call(box.protocol("WM_DELETE_WINDOW"))


def run() -> list[tuple[str, bool]]:
    import tkinter as tk

    ask = load_ask()
    root = tk.Tk()
    results = []

    def dialog():
        return [w for w in root.winfo_children() if isinstance(w, tk.Toplevel)][0]

    def esc() -> None:
        box = dialog()
        box.focus_force()
        box.event_generate("<Escape>", when="tail")

    def yes() -> None:
        # by its text: Windows and Mac list native buttons in another order than Linux
        box = dialog()
        buttons = [w for f in box.winfo_children() for w in f.winfo_children()]
        print("buttons:", [b.cget("text") for b in buttons])
        next(b for b in buttons if b.cget("text") == "Back up now").invoke()  # pyright: ignore

    try:
        for name, action in (("X", lambda: press_x(dialog())), ("Esc", esc), ("button", yes)):
            root.after(500, action)
            results.append(
                (name, ask(root, "Time to back up", "Back up now?", "Back up now", "Not now"))
            )
        assert not [w for w in root.winfo_children() if isinstance(w, tk.Toplevel)]
    finally:
        root.destroy()
    return results


def leftover_timer() -> int:
    """How often a question answers itself when it opens right after another one (its timer
    once pressed a button of the next question). Should be 0."""
    import tkinter as tk

    ask = load_ask()
    root = tk.Tk()
    wrong = 0

    def press(text: str) -> None:
        box = [w for w in root.winfo_children() if isinstance(w, tk.Toplevel)][-1]
        buttons = [w for f in box.winfo_children() for w in f.winfo_children()]
        next(b for b in buttons if b.cget("text") == text).invoke()  # pyright: ignore

    try:
        for _ in range(8):
            root.after(100, lambda: press("No"))
            ask(root, "One", "One?", "Yes", "No")
            mine = []
            timer = root.after(1000, lambda: (mine.append(1), press("Yes")))
            if not ask(root, "Two", "Two?", "Yes", "No") or not mine:
                wrong += 1
                root.after_cancel(timer)
    finally:
        root.destroy()
    return wrong


def test_a_question_never_answers_itself():
    import pytest

    if sys.platform == "darwin":
        pytest.skip("a Mac keeps the system's own question")
    tk = pytest.importorskip("tkinter")
    try:
        tk.Tk().destroy()
    except tk.TclError:
        pytest.skip("no screen")
    assert leftover_timer() == 0


def test_the_x_and_esc_close_the_question_and_mean_no():
    import pytest  # here: the installer build runs this file without pytest

    if sys.platform == "darwin":
        pytest.skip("a Mac keeps the system's own question (no X)")

    tk = pytest.importorskip("tkinter")
    try:
        tk.Tk().destroy()
    except tk.TclError:
        pytest.skip("no screen")
    assert run() == [("X", False), ("Esc", False), ("button", True)]


if __name__ == "__main__":
    if sys.platform == "darwin":
        print("Mac: the Orto window uses the system's own question (it has no X).")
        sys.exit(0)
    found = run()
    print("Orto window questions:", found)
    wrong = leftover_timer()
    print("Questions that answered themselves:", wrong)
    good = found == [("X", False), ("Esc", False), ("button", True)] and wrong == 0
    sys.exit(0 if good else 1)
