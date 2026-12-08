"""Terminal UI built with `rich`: a fixed 3-part layout (header, progress
panel with one bar per phase, and a live scrolling event log)."""
from collections import deque

from rich.console import Console
from rich.layout import Layout
from rich.panel import Panel
from rich.progress import Progress, BarColumn, TextColumn, TimeElapsedColumn
from rich.live import Live
from rich.markup import escape


class UI:
    def __init__(self, target: str, threads: int, modules: list):
        self.console = Console()
        self.target = target
        self.threads = threads
        self.modules = modules
        self.log_lines = deque(maxlen=14)

        self.progress = Progress(
            TextColumn("{task.fields[icon]} {task.description}"),
            BarColumn(bar_width=28),
            TextColumn("{task.percentage:>3.0f}%"),
            TextColumn("{task.fields[extra]}"),
            TimeElapsedColumn(),
        )

        self.tasks = {
            "crawl": self.progress.add_task("Crawling", total=1, icon="[cyan]\U0001F577\uFE0F", extra=""),
            "baseline": self.progress.add_task("Baseline Profiling", total=1, icon="[yellow]\u23F1\uFE0F", extra=""),
            "static": self.progress.add_task("Static Fuzzing", total=1, icon="[magenta]\U0001F3AF", extra=""),
            "dynamic": self.progress.add_task("Dynamic Fuzzing", total=1, icon="[red]\U0001F525", extra=""),
        }

        self.layout = Layout()
        self.layout.split_column(
            Layout(name="header", size=3),
            Layout(name="progress", size=7),
            Layout(name="log", ratio=1),
        )
        self._live = None

    def header_panel(self):
        text = f"Target: {self.target}   Threads: {self.threads}   Modules: {','.join(self.modules)}"
        return Panel(text, title="AWF - Async Web Fuzzer v3.6", border_style="green")

    def render(self):
        self.layout["header"].update(self.header_panel())
        self.layout["progress"].update(Panel(self.progress, title="Pipeline"))
        log_text = "\n".join(self.log_lines) if self.log_lines else "..."
        self.layout["log"].update(Panel(log_text, title="Live Event Log"))
        return self.layout

    def log(self, msg: str, level: str = "INFO"):
        # v3.5: msg routinely embeds URLs, payloads, and list reprs like
        # "['id']" (literal square brackets) - Rich interprets "[...]" as
        # markup, so an un-escaped payload could be misrendered or, in rich
        # versions that raise on unresolvable tags, actually crash the
        # live display. escape() keeps the deliberate color/level tags
        # below working while neutralizing anything inside `msg` itself.
        color = {"INFO": "white", "WARN": "yellow", "VULN": "bold red", "OK": "green"}.get(level, "white")
        self.log_lines.append(f"[{color}][{level}][/{color}] {escape(msg)}")
        if self._live:
            self._live.update(self.render())

    def update_task(self, name: str, completed=None, total=None, extra: str = None):
        kwargs = {}
        if completed is not None:
            kwargs["completed"] = completed
        if total is not None:
            kwargs["total"] = total
        if extra is not None:
            kwargs["extra"] = extra
        self.progress.update(self.tasks[name], **kwargs)
        if self._live:
            self._live.update(self.render())

    def __enter__(self):
        self._live = Live(self.render(), console=self.console, refresh_per_second=8)
        self._live.__enter__()
        return self

    def __exit__(self, *exc):
        self._live.__exit__(*exc)
