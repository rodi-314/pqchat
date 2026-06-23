"""UI behaviour tests (no real terminal / node needed)."""

from __future__ import annotations

import asyncio

from pqchat.config import NodeConfig
from pqchat.events import ChatEvent, EventKind
from pqchat.ui import SimpleUI, TuiUI, build_ui


class _DummyNode:
    """Minimal stand-in; /clear never touches the node."""

    fingerprint = "AAAA-BBBB"


def test_clear_command_simpleui(capsys):
    ui = SimpleUI(NodeConfig(simple_ui=True), _DummyNode())
    # buffer some output first
    ui.on_event(ChatEvent(EventKind.MESSAGE, text="old", sender_nick="bob"))
    keep = asyncio.run(ui.handle_line("/clear"))
    assert keep is True
    out = capsys.readouterr().out
    assert "\x1b[2J" in out and "\x1b[H" in out          # screen actually cleared
    assert "watching for new messages" in out


def test_clear_command_tui_empties_history():
    ui = TuiUI(NodeConfig(simple_ui=False), _DummyNode())
    ui._history.extend(["<bob> one", "<bob> two", "<alice> three"])
    keep = asyncio.run(ui.handle_line("/clear"))
    assert keep is True
    # prior lines gone; only the cleared-notice remains
    assert not any("one" in ln or "two" in ln or "three" in ln for ln in ui._history)
    assert any("cleared" in ln for ln in ui._history)
    # new messages still render after clearing
    ui.on_event(ChatEvent(EventKind.MESSAGE, text="fresh", sender_nick="carol"))
    assert any("fresh" in ln for ln in ui._history)


def test_clear_alias_and_help_lists_it():
    from pqchat.ui import HELP_TEXT
    assert "/clear" in HELP_TEXT
    ui = TuiUI(NodeConfig(simple_ui=False), _DummyNode())
    ui._history.append("x")
    assert asyncio.run(ui.handle_line("/cls")) is True   # alias works
    assert not any(ln == "x" for ln in ui._history)
