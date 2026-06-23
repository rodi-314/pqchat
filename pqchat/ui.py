"""
pqchat.ui — terminal user interfaces.

Two interchangeable front-ends drive the same `Node`:

  * `TuiUI`     a split-screen prompt_toolkit app: scrolling history pane, a
                roster/title bar, and a fixed input line at the bottom.
  * `SimpleUI`  a line-based fallback (prints events as they arrive, reads lines)
                that works cleanly over SSH and minimal terminals.

Both consume `node.next_event()` to render and call `node.send_text` /
`node.send_file` for input. Lines beginning with ``/`` are slash commands:

    /help                 show commands
    /clear                clear the chat view
    /peers                list connected peers + verification status
    /id                   show your own fingerprint
    /verify <fpr|nick>    mark a peer fingerprint as verified
    /send <path>          send a file to the room
    /nick <name>          change nickname
    /quit                 leave and exit

`build_ui(config, node)` returns the right implementation for `config.simple_ui`.
"""

from __future__ import annotations

import asyncio
import sys
from typing import TYPE_CHECKING, Optional

from .config import NodeConfig
from .events import ChatEvent, EventKind

if TYPE_CHECKING:  # avoid an import cycle; Node is only needed for typing
    from .node import Node


HELP_TEXT = (
    "commands:\n"
    "  /help                 show this help\n"
    "  /clear                clear the chat view\n"
    "  /peers                list connected peers + verification status\n"
    "  /id                   show your own fingerprint\n"
    "  /verify <fpr|nick>    mark a peer fingerprint as verified\n"
    "  /send <path>          send a file to the room\n"
    "  /nick <name>          change nickname\n"
    "  /quit                 leave and exit\n"
    "  (any other line is sent as a chat message)"
)


def _short_fpr(fpr: str) -> str:
    """A compact form of a fingerprint for inline display."""
    if not fpr:
        return ""
    return fpr if len(fpr) <= 24 else f"{fpr[:12]}…{fpr[-8:]}"


def render_event(event: ChatEvent) -> str:
    """Render a `ChatEvent` to a single display line (shared by both UIs)."""
    nick = event.sender_nick or "?"
    fpr = _short_fpr(event.sender_fpr)
    if event.kind == EventKind.MESSAGE:
        return f"<{nick}> {event.text}"
    if event.kind == EventKind.JOIN:
        suffix = f" [{fpr}]" if fpr else ""
        return f"* {nick} joined{suffix}"
    if event.kind == EventKind.LEAVE:
        return f"* {nick} left"
    if event.kind == EventKind.HANDSHAKE:
        mark = "verified" if event.verified else "UNVERIFIED — verify out-of-band"
        return f"[security] first contact with {nick}: {fpr} ({mark})"
    if event.kind == EventKind.WARNING:
        detail = event.text or "security warning"
        suffix = f" [{fpr}]" if fpr else ""
        return f"[WARNING] {detail}{suffix}"
    if event.kind == EventKind.ERROR:
        return f"[error] {event.text}"
    if event.kind == EventKind.FILE_OFFER:
        return f"* {nick} offers file: {event.text}"
    if event.kind == EventKind.FILE_PROGRESS:
        return f"* file {event.text}"
    if event.kind == EventKind.FILE_DONE:
        return f"* file done: {event.text}"
    # SYSTEM and anything else.
    return f"* {event.text}" if event.text else "*"


class ChatUI:
    """Abstract front-end interface."""

    def __init__(self, config: NodeConfig, node: "Node"):
        self.config = config
        self.node = node

    async def run(self) -> None:
        """Run the UI event loop until the user quits. Drives node start/stop."""
        raise NotImplementedError

    def on_event(self, event: ChatEvent) -> None:
        """Render a single event (called from the event-pump task)."""
        raise NotImplementedError

    def clear_screen(self) -> None:
        """Clear the visible chat history. Overridden by each front-end."""

    # --- shared helpers -----------------------------------------------------

    def banner(self) -> str:
        """A startup banner naming the room, nick, fingerprint, suite and port."""
        try:
            port = self.node.listen_port
        except Exception:
            port = self.config.listen_port
        try:
            suite_id = self.node.suite.id
        except Exception:
            suite_id = f"{self.config.kem}/{self.config.sig}/{self.config.aead}"
        try:
            fpr = self.node.fingerprint
        except Exception:
            fpr = "?"
        return (
            "── PQChat ──────────────────────────────────────────────\n"
            f"  room:        {self.config.room}\n"
            f"  nickname:    {self.config.nickname}\n"
            f"  fingerprint: {fpr}\n"
            f"  suite:       {suite_id}\n"
            f"  listening:   port {port}\n"
            "  type /help for commands, /quit to leave\n"
            "────────────────────────────────────────────────────────"
        )

    async def handle_line(self, line: str) -> bool:
        """Process one input line. Returns False if the UI should quit.

        Slash commands are dispatched here; any other line is sent as text.
        Output is delivered through `self.on_event` so both UIs render uniformly.
        """
        line = line.rstrip("\n")
        if not line.strip():
            return True

        if not line.startswith("/"):
            try:
                await self.node.send_text(line)
            except Exception as exc:  # never let a send error kill the UI
                self.on_event(ChatEvent(EventKind.ERROR, text=f"send failed: {exc}"))
            return True

        parts = line[1:].split(None, 1)
        cmd = parts[0].lower() if parts else ""
        arg = parts[1].strip() if len(parts) > 1 else ""

        if cmd in ("quit", "exit", "q"):
            return False

        if cmd == "help":
            self.on_event(ChatEvent(EventKind.SYSTEM, text=HELP_TEXT))
            return True

        if cmd in ("clear", "cls"):
            self.clear_screen()
            return True

        if cmd == "id":
            self.on_event(ChatEvent(EventKind.SYSTEM,
                                    text=f"your fingerprint: {self.node.fingerprint}"))
            return True

        if cmd == "peers":
            self._show_peers()
            return True

        if cmd == "nick":
            if not arg:
                self.on_event(ChatEvent(EventKind.ERROR, text="usage: /nick <name>"))
            else:
                self.config.nickname = arg
                self.on_event(ChatEvent(EventKind.SYSTEM, text=f"nickname set to {arg}"))
            return True

        if cmd == "verify":
            if not arg:
                self.on_event(ChatEvent(EventKind.ERROR,
                                        text="usage: /verify <fpr|nick>"))
            else:
                self._verify(arg)
            return True

        if cmd == "send":
            if not arg:
                self.on_event(ChatEvent(EventKind.ERROR, text="usage: /send <path>"))
            else:
                try:
                    await self.node.send_file(arg)
                    self.on_event(ChatEvent(EventKind.SYSTEM, text=f"sending {arg}"))
                except Exception as exc:
                    self.on_event(ChatEvent(EventKind.ERROR,
                                            text=f"send file failed: {exc}"))
            return True

        self.on_event(ChatEvent(EventKind.ERROR,
                                text=f"unknown command: /{cmd} (try /help)"))
        return True

    def _show_peers(self) -> None:
        try:
            peers = self.node.roster()
        except Exception as exc:
            self.on_event(ChatEvent(EventKind.ERROR, text=f"roster failed: {exc}"))
            return
        if not peers:
            self.on_event(ChatEvent(EventKind.SYSTEM, text="no peers"))
            return
        lines = ["peers:"]
        for p in peers:
            tag = "(you)" if getattr(p, "is_self", False) else (
                "verified" if getattr(p, "verified", False) else "unverified")
            conn = "" if getattr(p, "connected", True) else " [offline]"
            addr = f" {p.address}" if getattr(p, "address", "") else ""
            lines.append(
                f"  {p.nickname} {_short_fpr(p.fingerprint)} {tag}{addr}{conn}")
        self.on_event(ChatEvent(EventKind.SYSTEM, text="\n".join(lines)))

    def _verify(self, target: str) -> None:
        """Mark a peer's pinned fingerprint as out-of-band verified."""
        try:
            peers = self.node.roster()
        except Exception:
            peers = []
        match = None
        for p in peers:
            if getattr(p, "is_self", False):
                continue
            if (p.fingerprint == target or p.fingerprint.startswith(target)
                    or p.nickname == target):
                match = p
                break
        if match is None:
            self.on_event(ChatEvent(EventKind.ERROR,
                                    text=f"no peer matching '{target}'"))
            return
        kp = getattr(self.node, "known_peers", None)
        if kp is not None and kp.mark_verified(match.fingerprint):
            self.on_event(ChatEvent(EventKind.SYSTEM,
                                    text=f"verified {match.nickname} "
                                         f"({_short_fpr(match.fingerprint)})"))
        else:
            self.on_event(ChatEvent(
                EventKind.ERROR,
                text=f"could not verify '{target}' (peer not pinned yet)"))

    async def _event_pump(self) -> None:
        """Forever: await events from the node and render them."""
        try:
            while True:
                ev = await self.node.next_event()
                try:
                    self.on_event(ev)
                except Exception:
                    pass
        except asyncio.CancelledError:
            raise
        except Exception:
            # The node shut down its event source; let the input loop drive exit.
            return


class SimpleUI(ChatUI):
    """Line-based UI: prints events, reads lines from stdin."""

    async def run(self) -> None:
        await self.node.start()
        print(self.banner(), flush=True)

        loop = asyncio.get_event_loop()
        pump = asyncio.ensure_future(self._event_pump())
        try:
            while True:
                try:
                    line = await loop.run_in_executor(None, self._read_line)
                except (EOFError, asyncio.CancelledError):
                    break
                if line is None:  # EOF
                    break
                keep_going = await self.handle_line(line)
                if not keep_going:
                    break
        finally:
            pump.cancel()
            try:
                await pump
            except (asyncio.CancelledError, Exception):
                pass
            await self.node.stop()

    @staticmethod
    def _read_line() -> Optional[str]:
        try:
            return input("> ")
        except EOFError:
            return None

    def on_event(self, event: ChatEvent) -> None:
        print(render_event(event), flush=True)

    def clear_screen(self) -> None:
        # ANSI: clear scrollback (3J) + screen (2J), then home the cursor (H).
        sys.stdout.write("\x1b[3J\x1b[2J\x1b[H")
        sys.stdout.flush()
        print("— chat cleared; watching for new messages —", flush=True)


class TuiUI(ChatUI):
    """prompt_toolkit split-screen UI with a headless fallback to SimpleUI."""

    def __init__(self, config: NodeConfig, node: "Node"):
        super().__init__(config, node)
        self._history: list[str] = []
        self._app = None  # type: ignore[assignment]

    async def run(self) -> None:
        # Headless / non-TTY: behave exactly like the line-based UI.
        if not sys.stdout.isatty():
            await SimpleUI(self.config, self.node).run()
            return
        try:
            await self._run_tui()
        except Exception:
            # Any prompt_toolkit failure must not crash the app — fall back.
            await SimpleUI(self.config, self.node).run()

    async def _run_tui(self) -> None:
        from prompt_toolkit.application import Application
        from prompt_toolkit.buffer import Buffer
        from prompt_toolkit.key_binding import KeyBindings
        from prompt_toolkit.layout.containers import HSplit, Window
        from prompt_toolkit.layout.controls import (
            BufferControl,
            FormattedTextControl,
        )
        from prompt_toolkit.layout.dimension import Dimension
        from prompt_toolkit.layout.layout import Layout

        await self.node.start()
        for ln in self.banner().splitlines():
            self._history.append(ln)

        input_buffer = Buffer(multiline=False)

        def history_text():
            return "\n".join(self._history)

        def title_text():
            try:
                peers = self.node.roster()
                names = ", ".join(
                    p.nickname for p in peers if not getattr(p, "is_self", False))
            except Exception:
                names = ""
            roster = names or "(no peers)"
            return (f" room:{self.config.room}  you:{self.config.nickname}  "
                    f"peers: {roster} ")

        history_control = FormattedTextControl(text=history_text, focusable=False)
        history_window = Window(content=history_control, wrap_lines=True)
        title_window = Window(
            content=FormattedTextControl(text=title_text),
            height=1, style="reverse")
        input_window = Window(
            content=BufferControl(buffer=input_buffer),
            height=Dimension.exact(1))

        root = HSplit([history_window, title_window, input_window])
        layout = Layout(root, focused_element=input_window)

        kb = KeyBindings()

        @kb.add("enter")
        def _(event):
            text = input_buffer.text
            input_buffer.reset()

            async def _submit():
                keep = await self.handle_line(text)
                if not keep:
                    event.app.exit()

            event.app.create_background_task(_submit())

        @kb.add("c-c")
        @kb.add("c-d")
        def _(event):
            event.app.exit()

        app = Application(
            layout=layout,
            key_bindings=kb,
            full_screen=True,
            mouse_support=False,
        )
        self._app = app

        pump = asyncio.ensure_future(self._event_pump())
        try:
            await app.run_async()
        finally:
            pump.cancel()
            try:
                await pump
            except (asyncio.CancelledError, Exception):
                pass
            self._app = None
            await self.node.stop()

    def on_event(self, event: ChatEvent) -> None:
        line = render_event(event)
        self._history.append(line)
        # Bound history growth.
        if len(self._history) > 2000:
            del self._history[:1000]
        app = self._app
        if app is not None:
            try:
                app.invalidate()
            except Exception:
                pass

    def clear_screen(self) -> None:
        # Empty the scrollback pane; new messages render against a clean view.
        self._history.clear()
        self._history.append("— chat cleared; watching for new messages —")
        app = self._app
        if app is not None:
            try:
                app.invalidate()
            except Exception:
                pass


def build_ui(config: NodeConfig, node: "Node") -> ChatUI:
    """Return SimpleUI or TuiUI according to `config.simple_ui`."""
    if config.simple_ui:
        return SimpleUI(config, node)
    return TuiUI(config, node)
