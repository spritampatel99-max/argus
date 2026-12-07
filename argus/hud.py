#!/usr/bin/env python3
"""
Argus desktop HUD: always-on-top control widget for the pentest agent.

tkinter-based, zero extra dependencies:
- target input + RUN / STOP
- live agent output stream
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

BG = "#0d1117"
BG_PANEL = "#161b22"
FG = "#e6edf3"
FG_DIM = "#8b949e"
ACCENT = "#58a6ff"
GREEN = "#3fb950"
RED = "#f85149"
YELLOW = "#d29922"


class ArgusHUD:
    def __init__(self) -> None:
        import tkinter as tk
        from tkinter import font, scrolledtext

        self.tk = tk
        self.root = tk.Tk()
        self.root.title("Argus HUD")
        self.root.configure(bg=BG)
        self.root.attributes("-topmost", True)
        w, h = 560, 660
        sw = self.root.winfo_screenwidth()
        self.root.geometry(f"{w}x{h}+{sw - w - 40}+60")
        self.root.minsize(420, 420)

        mono = font.nametofont("TkFixedFont").actual("family")

        # ---- header
        header = tk.Frame(self.root, bg=BG)
        header.pack(fill="x", padx=10, pady=(10, 4))
        tk.Label(header, text="ARGUS", font=(mono, 18, "bold"), fg=ACCENT, bg=BG).pack(side="left")
        tk.Label(header, text=" HUD", font=(mono, 12), fg=FG_DIM, bg=BG).pack(side="left")
        self.status = tk.Label(header, text="● IDLE", font=(mono, 11, "bold"), fg=FG_DIM, bg=BG)
        self.status.pack(side="right")

        # ---- target row
        row = tk.Frame(self.root, bg=BG)
        row.pack(fill="x", padx=10, pady=4)
        tk.Label(row, text="target", font=(mono, 10), fg=FG_DIM, bg=BG).pack(side="left")
        self.target = tk.Entry(row, font=(mono, 11), bg=BG_PANEL, fg=FG, insertbackground=FG, relief="flat")
        self.target.insert(0, "127.0.0.1")
        self.target.pack(side="left", fill="x", expand=True, padx=6, ipady=3)

        # ---- buttons
        btns = tk.Frame(self.root, bg=BG)
        btns.pack(fill="x", padx=10, pady=4)
        self.run_btn = self._button(btns, "▶ RUN", self.run_agent, GREEN)
        self.stop_btn = self._button(btns, "■ STOP", self.stop_agent, RED)
        self._button(btns, "MEMORY", self.show_memory, ACCENT)
        self._button(btns, "CLEAR", self.clear_log, FG_DIM)
        self._button(btns, "QUIT", self.root.destroy, FG_DIM)
        self.stop_btn.configure(state="disabled")

        # ---- log
        tk.Label(self.root, text="activity", font=(mono, 10), fg=FG_DIM, bg=BG, anchor="w").pack(fill="x", padx=10)
        self.log = scrolledtext.ScrolledText(
            self.root, height=20, font=(mono, 9), bg=BG_PANEL, fg=FG, insertbackground=FG,
            relief="flat", wrap="word", state="disabled",
        )
        self.log.pack(fill="both", expand=True, padx=10, pady=(2, 6))
        for tag, color in (("ok", GREEN), ("err", RED), ("warn", YELLOW), ("info", ACCENT), ("dim", FG_DIM)):
            self.log.tag_configure(tag, foreground=color)

        # ---- findings
        tk.Label(self.root, text="findings", font=(mono, 10), fg=FG_DIM, bg=BG, anchor="w").pack(fill="x", padx=10)
        self.findings = tk.Text(
            self.root, height=7, font=(mono, 9), bg=BG_PANEL, fg=GREEN, relief="flat", wrap="word", state="disabled",
        )
        self.findings.pack(fill="x", padx=10, pady=(2, 10))

        self.proc: Optional[subprocess.Popen] = None
        self.queue: "queue.Queue[str]" = queue.Queue()
        self.flag_seen = False
        self.root.after(100, self._poll)
        self._append("Argus HUD ready. Enter a target and press RUN.\n", "info")

    # ---------------------------------------------------------------- widgets
    def _button(self, parent, label: str, cmd, color: str):
        b = self.tk.Button(
            parent, text=label, command=cmd, font=("TkFixedFont", 10, "bold"),
            bg=BG_PANEL, fg=color, activebackground=BG, activeforeground=color,
            relief="flat", padx=10, pady=4,
        )
        b.pack(side="left", padx=(0, 6))
        return b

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
        self.status.configure(text=text, fg=color)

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
        self._set_status("● RUNNING", YELLOW)
        self.run_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self._append(f"$ argus agent {target} --yes\n\n", "dim")

        cmd = [sys.executable, str(ROOT / "main.py"), "agent", target, "--yes", "--max-steps", "60"]
        self.proc = subprocess.Popen(
            cmd, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
        )
        threading.Thread(target=self._reader, args=(self.proc,), daemon=True).start()

    def _reader(self, proc: subprocess.Popen) -> None:
        assert proc.stdout is not None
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
                    self.run_btn.configure(state="normal")
                    self.stop_btn.configure(state="disabled")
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
                    tag = "ok"
                    self.flag_seen = True
                    self.findings_line(line)
                elif "FAILED" in line or "failed" in line.lower():
                    tag = "err"
                elif "needs_approval" in line.lower() or "APPROVE" in line:
                    tag = "warn"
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
