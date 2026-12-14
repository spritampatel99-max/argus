#!/usr/bin/env python3
"""
Argus desktop HUD: always-on-top control widget for the pentest agent.

tkinter-based, zero extra dependencies:
- gradient header with a rounded status pill
- target input + RUN / STOP
- live agent output stream with color-coded lines
- findings / flag panel
- memory viewer
"""
from __future__ import annotations

import queue
import subprocess
import sys
import threading
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parent.parent

# Palette
BG = "#0b1020"
BG_PANEL = "#111a2e"
BG_INPUT = "#0e1626"
BORDER = "#1f2b45"
FG = "#e6edf3"
FG_DIM = "#7d8aa5"
CYAN = "#22d3ee"
PURPLE = "#a78bfa"
GREEN = "#34d399"
RED = "#f87171"
AMBER = "#fbbf24"
HEADER_FROM = "#0e1a33"
HEADER_TO = "#1b1040"


class HoverButton:
    """Flat label button with hover feedback."""

    def __init__(self, parent, tk, text: str, command, color: str = FG, bg: str = BG_PANEL, hover: str = "#1b2a47"):
        self.tk = tk
        self.color = color
        self.bg = bg
        self.hover = hover
        self.command = command
        self._enabled = True
        self.frame = tk.Frame(parent, bg=bg, cursor="hand2")
        self.label = tk.Label(
            self.frame, text=text, font=("TkFixedFont", 10, "bold"), fg=color, bg=bg,
            padx=12, pady=6, cursor="hand2",
        )
        self.label.pack()
        for w in (self.frame, self.label):
            w.bind("<Button-1>", lambda _e: self.command() if self._enabled else None)
            w.bind("<Enter>", lambda _e: self._paint(self.hover))
            w.bind("<Leave>", lambda _e: self._paint(self.bg))

    def _paint(self, color: str) -> None:
        self.frame.configure(bg=color)
        self.label.configure(bg=color)

    def pack(self, **kw):
        self.frame.pack(**kw)
        return self

    def set_enabled(self, enabled: bool) -> None:
        # Toggle only sensitivity: overwriting self.command with a no-op
        # permanently killed STOP (and RUN after the first run).
        fg = self.color if enabled else FG_DIM
        self._enabled = enabled
        self.label.configure(fg=fg, cursor="hand2" if enabled else "arrow")

    def configure_text(self, text: str) -> None:
        self.label.configure(text=text)


class ArgusHUD:
    def __init__(self) -> None:
        import tkinter as tk
        from tkinter import font

        self.tk = tk
        self.root = tk.Tk()
        self.root.title("Argus HUD")
        self.root.configure(bg=BG)
        self.root.attributes("-topmost", True)
        w, h = 600, 720
        sw = self.root.winfo_screenwidth()
        self.root.geometry(f"{w}x{h}+{sw - w - 36}+60")
        self.root.minsize(480, 480)

        mono = font.nametofont("TkFixedFont").actual("family")
        self.mono = mono

        self._build_header()
        self._build_target_row()
        self._build_buttons()
        self._build_log()
        self._build_findings()
        self._build_footer()

        self.proc: Optional[subprocess.Popen] = None
        self.queue: "queue.Queue[str]" = queue.Queue()
        self.flag_seen = False
        self.root.after(100, self._poll)
        self._append("Argus ready. Enter a target and press RUN.\n", "info")

    # ---------------------------------------------------------------- layout
    def _build_header(self) -> None:
        tk = self.tk
        height = 76
        canvas = tk.Canvas(self.root, height=height, bg=BG, highlightthickness=0)
        canvas.pack(fill="x")
        steps = 120
        for i in range(steps):
            t = i / (steps - 1)
            r = int(int(HEADER_FROM[1:3], 16) * (1 - t) + int(HEADER_TO[1:3], 16) * t)
            g = int(int(HEADER_FROM[3:5], 16) * (1 - t) + int(HEADER_TO[3:5], 16) * t)
            b = int(int(HEADER_FROM[5:7], 16) * (1 - t) + int(HEADER_TO[5:7], 16) * t)
            color = f"#{r:02x}{g:02x}{b:02x}"
            canvas.create_rectangle(i * 10, 0, (i + 1) * 10 + 1, height, fill=color, outline=color)
        canvas.create_text(20, 24, text="◈ ARGUS", anchor="w", fill=CYAN, font=(self.mono, 20, "bold"))
        canvas.create_text(150, 27, text="AUTONOMOUS PENTEST AGENT", anchor="w", fill=FG_DIM, font=(self.mono, 8))
        canvas.create_text(20, 52, text="v2 · planner · validator · evidence", anchor="w", fill=FG_DIM, font=(self.mono, 8))

        # rounded status pill
        self._pill = canvas
        self._pill_shape = None
        self._pill_text = canvas.create_text(540, 24, text="● IDLE", anchor="center", fill=FG_DIM, font=(self.mono, 10, "bold"))
        self._draw_pill(BG_PANEL, FG_DIM)

    def _draw_pill(self, color: str, text_color: str) -> None:
        c = self._pill
        if self._pill_shape:
            c.delete(self._pill_shape[0], self._pill_shape[1])
        c.create_polygon(
            500, 10, 580, 10, 586, 16, 586, 32, 580, 38, 500, 38, 494, 32, 494, 16,
            fill=color, outline="", smooth=True,
        )
        self._pill_shape = (c.find_all()[-1], c.find_all()[-1])
        c.itemconfigure(self._pill_text, fill=text_color)

    def _build_target_row(self) -> None:
        tk = self.tk
        row = tk.Frame(self.root, bg=BG)
        row.pack(fill="x", padx=16, pady=(10, 6))
        tk.Label(row, text="TARGET", font=(self.mono, 8, "bold"), fg=FG_DIM, bg=BG).pack(side="left")
        wrap = tk.Frame(row, bg=BORDER, padx=1, pady=1)
        wrap.pack(side="left", fill="x", expand=True, padx=8)
        self.target = tk.Entry(
            wrap, font=(self.mono, 12), bg=BG_INPUT, fg=FG, insertbackground=CYAN, relief="flat", bd=6,
        )
        self.target.insert(0, "127.0.0.1")
        self.target.pack(fill="x")
        self.target.bind("<Return>", lambda _e: self.run_agent())

    def _build_buttons(self) -> None:
        row = self.tk.Frame(self.root, bg=BG)
        row.pack(fill="x", padx=16, pady=(2, 8))
        self.run_btn = HoverButton(row, self.tk, "▶ RUN", self.run_agent, GREEN).pack(side="left", padx=(0, 6))
        self.stop_btn = HoverButton(row, self.tk, "■ STOP", self.stop_agent, RED).pack(side="left", padx=(0, 6))
        HoverButton(row, self.tk, "◍ MEMORY", self.show_memory, CYAN).pack(side="left", padx=(0, 6))
        HoverButton(row, self.tk, "⌫ CLEAR", self.clear_log, FG_DIM).pack(side="left", padx=(0, 6))
        HoverButton(row, self.tk, "✕ QUIT", self.root.destroy, FG_DIM).pack(side="right")
        self.stop_btn.set_enabled(False)

    def _section(self, title: str) -> None:
        self.tk.Label(
            self.root, text=title.upper(), font=(self.mono, 8, "bold"), fg=FG_DIM, bg=BG, anchor="w",
        ).pack(fill="x", padx=16, pady=(4, 2))

    def _build_log(self) -> None:
        tk = self.tk
        self._section("activity")
        frame = tk.Frame(self.root, bg=BORDER, padx=1, pady=1)
        frame.pack(fill="both", expand=True, padx=16)
        self.log = tk.Text(
            frame, height=18, font=(self.mono, 9), bg=BG_PANEL, fg=FG, insertbackground=FG,
            relief="flat", wrap="word", state="disabled", padx=8, pady=6,
        )
        scroll = tk.Scrollbar(frame, command=self.log.yview, bg=BG_PANEL, troughcolor=BG_PANEL, relief="flat", bd=0)
        self.log.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.log.pack(fill="both", expand=True)
        for tag, color in (("ok", GREEN), ("err", RED), ("warn", AMBER), ("info", CYAN), ("dim", FG_DIM)):
            self.log.tag_configure(tag, foreground=color)
        self.log.tag_configure("flag", foreground=GREEN, font=(self.mono, 10, "bold"))

    def _build_findings(self) -> None:
        tk = self.tk
        self._section("findings")
        frame = tk.Frame(self.root, bg=BORDER, padx=1, pady=1)
        frame.pack(fill="x", padx=16, pady=(0, 8))
        inner = tk.Frame(frame, bg=BG_PANEL)
        inner.pack(fill="x")
        tk.Frame(inner, bg=GREEN, width=3).pack(side="left", fill="y")
        self.findings = tk.Text(
            inner, height=5, font=(self.mono, 9), bg=BG_PANEL, fg=GREEN, relief="flat",
            wrap="word", state="disabled", padx=8, pady=6,
        )
        self.findings.pack(side="left", fill="x", expand=True)

    def _build_footer(self) -> None:
        bar = self.tk.Frame(self.root, bg=BG_PANEL, height=24)
        bar.pack(fill="x", side="bottom")
        self.footer = self.tk.Label(
            bar, text="scope-gated · approval-gated · evidence-first", font=(self.mono, 8),
            fg=FG_DIM, bg=BG_PANEL, anchor="w", padx=10,
        )
        self.footer.pack(fill="x")

    # ---------------------------------------------------------------- widgets
    def _append(self, text: str, tag: str = "") -> None:
        self.log.configure(state="normal")
        self.log.insert("end", text, tag)
        self.log.see("end")
        self.log.configure(state="disabled")

    def _set_findings(self, text: str) -> None:
        self.findings.configure(state="normal")
        self.findings.delete("1.0", "end")
        self.findings.insert("end", text)
        self.findings.configure(state="disabled")

    def _set_status(self, text: str, color: str) -> None:
        self._pill.itemconfigure(self._pill_text, text=text, fill=color)

    # ----------------------------------------------------------------- agent
    def run_agent(self) -> None:
        if self.proc is not None:
            return
        target = self.target.get().strip()
        if not target:
            self._append("No target given.\n", "err")
            return
        self.clear_log()
        self.flag_seen = False
        self._set_status("● RUNNING", AMBER)
        self.run_btn.set_enabled(False)
        self.stop_btn.set_enabled(True)
        self.footer.configure(text=f"running against {target}")
        # No blanket --yes: pressing RUN must not silently approve every
        # destructive action. Operators opt in with ARGUS_HUD_AUTO_APPROVE=1.
        import os as _os
        auto_approve = _os.environ.get("ARGUS_HUD_AUTO_APPROVE") == "1"
        cmd = [sys.executable, str(ROOT / "main.py"), "agent", target, "--max-steps", "60"]
        if auto_approve:
            cmd.append("--yes")
        self._append(f"$ {' '.join(cmd)}\n\n", "dim")
        self.proc = subprocess.Popen(
            cmd, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
        )
        threading.Thread(target=self._reader, args=(self.proc,), daemon=True).start()

    def _reader(self, proc: subprocess.Popen) -> None:
        if proc.stdout is None:
            proc.wait()
            self.queue.put(f"__EXIT__{proc.returncode}")
            return
        for line in proc.stdout:
            self.queue.put(line)
        proc.wait()
        self.queue.put(f"__EXIT__{proc.returncode}")

    def stop_agent(self) -> None:
        if self.proc is not None:
            self.proc.terminate()
            self._append("\nStopped by user.\n", "warn")

    def _poll(self) -> None:
        try:
            while True:
                line = self.queue.get_nowait()
                if line.startswith("__EXIT__"):
                    code = line.replace("__EXIT__", "")
                    self.proc = None
                    self.run_btn.set_enabled(True)
                    self.stop_btn.set_enabled(False)
                    self.footer.configure(text="scope-gated · approval-gated · evidence-first")
                    if self.flag_seen:
                        self._set_status("● FLAG FOUND", GREEN)
                    elif code == "0":
                        self._set_status("● IDLE", FG_DIM)
                    else:
                        self._set_status(f"● EXIT {code}", RED)
                    self._append(f"\n[run finished: exit {code}]\n", "dim")
                    continue
                tag = ""
                if line.startswith("[*] FLAG") or "Validated findings" in line:
                    tag = "flag"
                    self.flag_seen = True
                    self.findings_line(line)
                elif "FAILED" in line or "failed" in line.lower():
                    tag = "err"
                elif "needs_approval" in line.lower() or "APPROVE" in line:
                    tag = "warn"
                elif line.strip().startswith("["):
                    tag = "info"
                self._append(line, tag)
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def findings_line(self, line: str) -> None:
        current = self.findings.get("1.0", "end").strip()
        prefix = "" if not current else current + "\n"
        self._set_findings(prefix + line.strip())

    def show_memory(self) -> None:
        self._append("\n$ argus memory\n", "dim")
        try:
            out = subprocess.run(
                [sys.executable, str(ROOT / "main.py"), "memory"],
                capture_output=True, text=True, timeout=30, cwd=str(ROOT),
            ).stdout
        except Exception as e:
            out = f"memory failed: {e}"
        self._append(out + "\n")

    def clear_log(self) -> None:
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

    def run(self) -> None:
        self.root.mainloop()


def run_hud() -> int:
    import os

    if not os.environ.get("DISPLAY"):
        print("No DISPLAY set - the HUD needs a desktop session.", file=sys.stderr)
        return 1
    try:
        ArgusHUD().run()
    except Exception as e:  # pragma: no cover - desktop dependent
        print(f"HUD failed: {e}", file=sys.stderr)
        return 1
    return 0
