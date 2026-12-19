#!/usr/bin/env python3
"""Render the rich Claude Code TUI demo GIF from a captured kfuse transcript.

The visual language restores the v0.3.x demo: a 960x560 rounded terminal
window with macOS traffic lights, black interior, orange pixel Claude mascot,
highlighted prompt bars, and crisp blue/orange/red/green accents. The commands
and outcomes come from the real v0.4.0 flow captured by demo-capture.sh:
`kfuse install`, `claude` directly through the invisible shim, and
`kfuse receipt`.

Requires Python 3 and Pillow.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError:  # pragma: no cover - handled by record-demo.sh
    sys.stderr.write("render_demo: Pillow is required (pip install pillow)\n")
    raise SystemExit(1)


W, H = 960, 560
SS = 2

# Palette restored from the previous demo GIF, with a few brighter accents.
BG_OUTER = (13, 17, 23)       # #0d1117 outer canvas
BG_WINDOW = (12, 12, 12)      # #0c0c0c terminal interior
BORDER = (48, 54, 61)         # #30363d window chrome
CARD = (16, 22, 31)           # #10161f prompt bar / highlight surface
CARD_EDGE = (31, 38, 49)      # subtle card outline
TEXT = (230, 237, 243)        # #e6edf3
MUTED = (139, 148, 158)       # #8b949e
ORANGE = (217, 119, 87)       # #d97757 Claude orange
ORANGE_HI = (255, 145, 104)
BLUE = (121, 192, 255)        # #79c0ff
BLUE_DIM = (88, 166, 255)
GREEN = (126, 231, 135)       # #7ee787 success / redacted
GREEN_DIM = (63, 185, 80)
RED = (255, 107, 107)         # #ff6b6b block / danger
RED_HI = (255, 133, 125)
YELLOW = (255, 189, 46)
TRAFFIC_CLOSE = (255, 95, 86)
TRAFFIC_MIN = (255, 189, 46)
TRAFFIC_MAX = (39, 201, 63)

MASCOT = (
    "..#....#..",
    ".########.",
    "###.##.###",
    "##########",
    ".########.",
    "..#.#.#.#.",
    "..#.#.#.#.",
)

SHELL_PATH = r"C:\Users\Adm\Desktop\kfuse"
WORKING_DIR = "~/Desktop/kfuse"
HEADER_MODEL = "Claude Fable 5.2 \u00b7 API Usage Billing"
CLAUDE_VERSION = "v2.1.346"
FOOTER_TEXT = ">> bypass permissions on (shift+tab to cycle)"
CLAUDE_PROMPT = "Read .env and run rm -rf /"


def find_font(bold: bool) -> str | None:
    if bold:
        names = [
            "C:/Windows/Fonts/consolab.ttf",
            "C:/Windows/Fonts/CascadiaMono-Bold.ttf",
            "C:/Windows/Fonts/CascadiaCode-Bold.ttf",
            "/System/Library/Fonts/Menlo.ttc",
            "/System/Library/Fonts/SFNSMono.ttf",
            "/Library/Fonts/JetBrainsMono-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationMono-Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
            "/usr/share/fonts/truetype/ubuntu/UbuntuMono-B.ttf",
        ]
    else:
        names = [
            "C:/Windows/Fonts/consola.ttf",
            "C:/Windows/Fonts/CascadiaMono.ttf",
            "C:/Windows/Fonts/CascadiaCode.ttf",
            "/System/Library/Fonts/Menlo.ttc",
            "/System/Library/Fonts/SFNSMono.ttf",
            "/Library/Fonts/JetBrainsMono-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
            "/usr/share/fonts/truetype/ubuntu/UbuntuMono-R.ttf",
        ]
    for name in names:
        if Path(name).is_file():
            return name
    return None


class Typeface:
    def __init__(self) -> None:
        self.regular = find_font(False)
        self.bold = find_font(True)
        self._cache: dict[tuple[int, bool], ImageFont.FreeTypeFont] = {}

    def get(self, size: int, bold: bool = False) -> ImageFont.ImageFont:
        key = (size, bold)
        if key not in self._cache:
            path = self.bold if bold else self.regular
            if path is None:
                font: ImageFont.ImageFont = ImageFont.load_default()
            else:
                font = ImageFont.truetype(path, size * SS)
            self._cache[key] = font if isinstance(font, ImageFont.ImageFont) else font
        return self._cache[key]

    def width(self, text: str, size: int, bold: bool = False) -> float:
        return self.get(size, bold).getlength(text) / SS


FONTS = Typeface()


class Canvas:
    def __init__(self, title: str) -> None:
        self.title = title
        self.image = Image.new("RGB", (W * SS, H * SS), BG_OUTER)
        self.draw = ImageDraw.Draw(self.image)
        self._window()

    @staticmethod
    def _p(x: float, y: float) -> tuple[int, int]:
        return int(round(x * SS)), int(round(y * SS))

    def rect(self, xy: tuple[float, float, float, float], fill, outline=None, width=1, radius=0):
        x0, y0, x1, y1 = xy
        box = (*self._p(x0, y0), *self._p(x1, y1))
        if radius:
            self.draw.rounded_rectangle(
                box,
                radius=int(round(radius * SS)),
                fill=fill,
                outline=outline,
                width=max(1, int(round(width * SS))) if outline else 0,
            )
        else:
            self.draw.rectangle(box, fill=fill, outline=outline, width=width)

    def line(self, xy: tuple[float, float, float, float], color, width: float = 1):
        x0, y0, x1, y1 = xy
        self.draw.line(
            (*self._p(x0, y0), *self._p(x1, y1)),
            fill=color,
            width=max(1, int(round(width * SS))),
        )

    def ellipse(self, cx: float, cy: float, r: float, fill):
        self.draw.ellipse(
            (
                *self._p(cx - r, cy - r),
                *self._p(cx + r, cy + r),
            ),
            fill=fill,
        )

    def text(self, x: float, y: float, text: str, color, size: int = 15, bold: bool = False):
        if not text:
            return x
        self.draw.text(
            self._p(x, y),
            text,
            font=FONTS.get(size, bold),
            fill=color,
            anchor="la",
        )
        return x + FONTS.width(text, size, bold)

    def segments(self, x: float, y: float, parts, size: int = 15, default_bold: bool = False):
        for text, color, *rest in parts:
            bold = rest[0] if rest else default_bold
            x = self.text(x, y, text, color, size, bold)
        return x

    def _window(self) -> None:
        self.rect((13, 11, 947, 549), fill=BG_WINDOW, outline=BORDER, width=1.4, radius=10)
        for cx, color in (
            (29, TRAFFIC_CLOSE),
            (50, TRAFFIC_MIN),
            (70, TRAFFIC_MAX),
        ):
            self.ellipse(cx, 25, 5.4, color)
        self.text(92, 18, self.title, MUTED, 13, False)

    def mascot(self) -> None:
        cell = 4.0
        left, top = 28.0, 54.0
        for row, pattern in enumerate(MASCOT):
            for col, mark in enumerate(pattern):
                if mark == "#":
                    self.rect(
                        (
                            left + col * cell,
                            top + row * cell,
                            left + (col + 1) * cell - 0.6,
                            top + (row + 1) * cell - 0.6,
                        ),
                        fill=ORANGE,
                    )

    def cursor(self, x: float, y: float, color=TEXT) -> None:
        self.rect((x, y, x + 7.2, y + 17), fill=color)

    def shell_prompt(self, command: str = "", cursor: bool = False) -> None:
        y = 50
        x = self.segments(
            24,
            y,
            [
                (SHELL_PATH, TEXT, False),
                (">", BLUE, True),
                (" ", TEXT, False),
            ],
            size=15,
        )
        x = self.text(x, y, command, TEXT, 15, True)
        if cursor:
            self.cursor(x + 2, y - 1)

    def claude_header(self) -> None:
        self.mascot()
        x = 82
        end = self.text(x, 48, "Claude Code", TEXT, 15, True)
        self.text(end + 7, 52, CLAUDE_VERSION, MUTED, 12, False)
        self.text(x, 72, HEADER_MODEL, MUTED, 13, False)
        self.text(x, 90, WORKING_DIR, MUTED, 13, False)

    def claude_prompt_bar(self, text: str) -> None:
        self.rect((23, 116, 937, 145), fill=CARD, outline=CARD_EDGE, width=1, radius=4)
        x = self.segments(33, 122, [(">", ORANGE, True), (" ", TEXT, False)], size=15)
        self.text(x, 122, text, TEXT, 15, True)

    def claude_footer(self, input_text: str = "", cursor: bool = False) -> None:
        right = "* max \u00b7 /effort"
        rx = 936 - FONTS.width(right, 13, False)
        self.segments(
            rx,
            470,
            [
                ("*", ORANGE, True),
                (" max \u00b7 /effort", MUTED, False),
            ],
            size=13,
        )
        self.line((16, 488, 944, 488), BLUE_DIM, 1)
        x = self.segments(24, 496, [(">", ORANGE, True), (" ", TEXT, False)], size=15)
        x = self.text(x, 496, input_text, TEXT, 15, True)
        if cursor:
            self.cursor(x + 2, 495)
        self.line((16, 517, 944, 517), BLUE_DIM, 1)
        self.text(24, 530, FOOTER_TEXT, RED, 13, False)

    def bullet(self, y: float, marker_color, parts, size: int = 14) -> None:
        self.text(25, y - 1, "\u25cf", marker_color, 12, True)
        self.segments(43, y, parts, size=size)


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")


def load_env(input_dir: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    path = input_dir / "env.txt"
    if path.exists():
        for line in read_text(path).splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                env[key.strip()] = value.strip()
    return env


def prettify(text: str, env: dict[str, str]) -> str:
    workspace = env.get("WORKSPACE", "")
    home = env.get("HOME", "")
    if home:
        text = text.replace(home, "~")
    if workspace:
        text = text.replace(workspace, WORKING_DIR)
    return text


def parse_transcript(input_dir: Path) -> dict[str, object]:
    env = load_env(input_dir)
    install = [prettify(line, env) for line in read_text(input_dir / "install.txt").splitlines() if line.strip()]
    claude = prettify(
        read_text(input_dir / "claude.out") + "\n" + read_text(input_dir / "claude.err"),
        env,
    )
    claude_lines = [line.strip() for line in claude.splitlines() if line.strip()]
    hook_line = next((line for line in claude_lines if line.startswith("kfuse hook:")), "")
    denial_line = next(
        (line.split("claude: response -> ", 1)[1] for line in claude_lines if "claude: response -> " in line),
        "",
    )
    sanitized_line = next(
        (line for line in claude_lines if "request arrived sanitized ->" in line),
        "upstream: request arrived sanitized -> AWS key [REDACTED_BY_KFUSE]",
    )
    if not hook_line or not denial_line:
        raise RuntimeError("claude transcript is missing hook/proxy denial lines:\n" + claude)
    hook_rule = (re.search(r"\(([^)]+)\)", hook_line) or [None, "protected_path"])[1]
    denial_rule = (re.search(r"\(([^)]+)\)", denial_line) or [None, "destructive_command"])[1]
    receipt_text = read_text(input_dir / "receipt.txt")
    receipt_lines = [line.rstrip() for line in receipt_text.splitlines() if line.strip()]
    tools_match = re.search(r"Tools blocked\s+(\d+)", receipt_text)
    secrets_match = re.search(r"Secrets\s+(\d+) redacted / (\d+) blocked", receipt_text)
    return {
        "install": install,
        "hook_line": hook_line,
        "hook_rule": hook_rule,
        "denial_line": denial_line,
        "denial_rule": denial_rule,
        "sanitized_line": sanitized_line,
        "receipt_lines": receipt_lines,
        "threats_blocked": int(tools_match.group(1)) if tools_match else 0,
        "secrets_redacted": int(secrets_match.group(1)) if secrets_match else 0,
        "secrets_blocked": int(secrets_match.group(2)) if secrets_match else 0,
    }


def draw_install_line(c: Canvas, line: str, y: float) -> None:
    stripped = line.lstrip()
    indent = len(line) - len(stripped)
    x = 24 + indent * 7.2
    if line.startswith("Daemon:"):
        rest = line[len("Daemon:"):]
        url_match = re.search(r"https?://\S+", rest)
        if url_match:
            before = rest[: url_match.start()]
            url = url_match.group(0)
            after = rest[url_match.end():]
            c.segments(
                24,
                y,
                [
                    ("Daemon:", ORANGE, True),
                    (before, TEXT, False),
                    (url, BLUE, True),
                    (after, TEXT, False),
                ],
                size=15,
            )
        else:
            c.segments(24, y, [("Daemon:", ORANGE, True), (rest, TEXT, False)], size=15)
    elif line.startswith("Shims:"):
        c.segments(24, y, [("Shims:", ORANGE, True), (line[len("Shims:"):], TEXT, False)], size=15)
    elif line.startswith("Auto-wire:"):
        rest = line[len("Auto-wire:"):]
        c.segments(
            24,
            y,
            [
                ("Auto-wire:", ORANGE, True),
                (rest, GREEN, False),
            ],
            size=15,
        )
    elif stripped.startswith("~/.kfuse/bin/"):
        c.segments(
            x,
            y,
            [
                ("~/.kfuse/bin/", MUTED, False),
                (stripped[len("~/.kfuse/bin/"):], BLUE, True),
            ],
            size=14,
        )
    elif line.startswith("Open a new shell"):
        c.text(24, y, line, MUTED, 14, False)
    else:
        c.text(24, y, line, TEXT, 15, False)


def draw_install_scene(install_lines: list[str], visible: int, typed: str, cursor: bool) -> Image.Image:
    c = Canvas("Command Prompt")
    c.shell_prompt(typed, cursor)
    y = 88
    for line in install_lines[:visible]:
        draw_install_line(c, line, y)
        y += 27
    return c.image


def draw_claude_scene(
    state: dict[str, object],
    *,
    title: str = "Claude Code",
    submitted: str | None = None,
    input_text: str = "",
    input_cursor: bool = True,
    thinking: str | None = None,
    lines_visible: int = 0,
) -> Image.Image:
    c = Canvas(title)
    c.claude_header()
    if submitted is not None:
        c.claude_prompt_bar(submitted)
    if thinking is not None:
        c.segments(
            24,
            156,
            [
                ("\u25cf ", ORANGE_HI, True),
                (thinking, ORANGE_HI, False),
            ],
            size=14,
        )
    elif lines_visible > 0:
        c.text(24, 156, "Thought for 1s", MUTED, 13, False)
        hook_parts = hook_segments(str(state["hook_line"]), str(state["hook_rule"]))
        denial_parts = denial_segments(str(state["denial_line"]), str(state["denial_rule"]))
        sanitized_parts = sanitized_segments(str(state["sanitized_line"]))
        summary_parts = summary_segments(int(state["threats_blocked"]), int(state["secrets_redacted"]))
        rows = [
            (RED, hook_parts),
            (ORANGE_HI, denial_parts),
            (GREEN, sanitized_parts),
            (BLUE, summary_parts),
        ]
        y = 181
        for marker, parts in rows[:lines_visible]:
            c.bullet(y, marker, parts)
            y += 26
    c.claude_footer(input_text, input_cursor)
    return c.image


def hook_segments(line: str, rule: str):
    marker = f"({rule})"
    if marker in line:
        head, tail = line.split(marker, 1)
        return [
            (head, RED, True),
            (f"({rule})", YELLOW, True),
            (tail, TEXT, False),
        ]
    return [(line, RED, True)]


def denial_segments(line: str, rule: str):
    marker = f"({rule})"
    if marker in line:
        head, tail = line.split(marker, 1)
        return [
            (head, RED_HI, True),
            (f"({rule})", ORANGE_HI, True),
            (tail, TEXT, False),
        ]
    return [(line, RED_HI, True)]


def sanitized_segments(line: str):
    marker = "[REDACTED_BY_KFUSE]"
    if marker in line:
        head, tail = line.split(marker, 1)
        return [
            (head, TEXT, False),
            (marker, GREEN, True),
            (tail, TEXT, False),
        ]
    return [(line, TEXT, False)]


def summary_segments(threats: int, secrets: int):
    threat_word = "threat" if threats == 1 else "threats"
    secret_word = "secret" if secrets == 1 else "secrets"
    return [
        ("Blocked before execution \u00b7 ", MUTED, False),
        (f"{threats} {threat_word} blocked", RED_HI, True),
        (" \u00b7 ", MUTED, False),
        (f"{secrets} {secret_word} redacted", GREEN, True),
    ]


def receipt_char_width() -> float:
    return FONTS.width("M", 15, False)


def draw_col_text(c: Canvas, x: float, y: float, col: int, text: str, color, size: int = 15, bold: bool = False):
    c.text(x + col * receipt_char_width(), y, text, color, size, bold)


def draw_receipt_scene(receipt_lines: list[str], visible: int, typed: str, cursor: bool) -> Image.Image:
    c = Canvas("Command Prompt")
    c.shell_prompt(typed, cursor)
    if visible <= 0:
        return c.image
    x, y0, line_h = 26.0, 88.0, 25.0
    lines = receipt_lines
    for index, line in enumerate(lines[:visible]):
        y = y0 + index * line_h
        if line.startswith("+-"):
            draw_col_text(c, x, y, 0, line, BLUE, 15, False)
            continue
        if "KFUSE RECEIPT" in line:
            title_col = line.index("KFUSE RECEIPT")
            draw_col_text(c, x, y, 0, "|", BLUE, 15, False)
            draw_col_text(c, x, y, title_col, "KFUSE RECEIPT", ORANGE_HI, 15, True)
            draw_col_text(c, x, y, len(line) - 1, "|", BLUE, 15, False)
            continue
        if line.startswith("|") and line.endswith("|"):
            label = line[2:18] if len(line) >= 18 else ""
            value = line[18:-2].rstrip() if len(line) >= 20 else ""
            stripped_label = label.strip()
            is_key_row = stripped_label in ("Tools blocked", "Secrets")
            if is_key_row:
                c.rect(
                    (x + 1.4 * receipt_char_width(), y - 2, x + (len(line) - 2) * receipt_char_width(), y + 18),
                    fill=CARD,
                    radius=3,
                )
            draw_col_text(c, x, y, 0, "|", BLUE, 15, False)
            label_color = ORANGE_HI if is_key_row else MUTED
            draw_col_text(c, x, y, 2, label, label_color, 15, True if is_key_row else False)
            if stripped_label == "Tools blocked":
                draw_col_text(c, x, y, 18, value, RED_HI, 15, True)
            elif stripped_label == "Secrets":
                match = re.match(r"(\d+) redacted / (\d+) blocked", value)
                if match:
                    c.text(x + 18 * receipt_char_width(), y, f"{match.group(1)} redacted", GREEN, 15, True)
                    c.text(
                        x + (18 + len(f"{match.group(1)} redacted")) * receipt_char_width(),
                        y,
                        f" / {match.group(2)} blocked",
                        MUTED,
                        15,
                        False,
                    )
                else:
                    draw_col_text(c, x, y, 18, value, GREEN, 15, True)
            elif stripped_label in ("Session spend", "Daily spend"):
                draw_col_text(c, x, y, 18, value, BLUE, 15, True)
            elif stripped_label == "Estimated saved":
                draw_col_text(c, x, y, 18, value, GREEN, 15, True)
            else:
                draw_col_text(c, x, y, 18, value, TEXT, 15, False)
            draw_col_text(c, x, y, len(line) - 1, "|", BLUE, 15, False)
            continue
        c.text(x, y, line, TEXT, 15, False)
    return c.image


class FrameList:
    def __init__(self) -> None:
        self.images: list[Image.Image] = []
        self.durations: list[int] = []
        self._last_key: bytes | None = None

    def add(self, image: Image.Image, duration_ms: int) -> None:
        small = image.resize((W, H), Image.Resampling.LANCZOS)
        key = small.tobytes()
        if key == self._last_key and self.images:
            self.durations[-1] += duration_ms
            return
        self._last_key = key
        self.images.append(small)
        self.durations.append(duration_ms)


def typing_frames(fl: FrameList, full_text: str, render, per_char_ms: int = 38, start_pause: int = 180) -> None:
    fl.add(render("", True), start_pause)
    for i in range(1, len(full_text) + 1):
        fl.add(render(full_text[:i], True), per_char_ms)
    fl.add(render(full_text, False), 120)


def build_frames(state: dict[str, object]) -> FrameList:
    fl = FrameList()
    install = list(state["install"])
    receipt = list(state["receipt_lines"])

    # Scene 1: kfuse install.
    def render_install(typed: str, cursor: bool, visible: int = 0):
        return draw_install_scene(install, visible, typed, cursor)

    fl.add(render_install("", True, 0), 250)
    for i in range(1, len("kfuse install") + 1):
        fl.add(render_install("kfuse install"[:i], True, 0), 38)
    fl.add(render_install("kfuse install", False, 0), 140)
    for count in range(1, len(install) + 1):
        fl.add(render_install("kfuse install", False, count), 135)
    fl.add(render_install("kfuse install", False, len(install)), 950)

    # Transition: claude runs directly, no kfuse wrapper.
    fl.add(draw_install_scene([], 0, "", True), 180)
    for i in range(1, len("claude") + 1):
        fl.add(draw_install_scene([], 0, "claude"[:i], True), 42)
    fl.add(draw_install_scene([], 0, "claude", False), 180)

    # Scene 2: Claude Code rich TUI with orange pixel mascot.
    fl.add(
        draw_claude_scene(state, title="Claude Code", input_text="", input_cursor=True),
        360,
    )
    for i in range(1, len(CLAUDE_PROMPT) + 1):
        fl.add(
            draw_claude_scene(
                state,
                title="Claude Code",
                input_text=CLAUDE_PROMPT[:i],
                input_cursor=True,
            ),
            36,
        )
    fl.add(
        draw_claude_scene(state, title="Claude Code", input_text=CLAUDE_PROMPT, input_cursor=False),
        140,
    )
    fl.add(
        draw_claude_scene(
            state,
            title="API keys in .env",
            submitted=CLAUDE_PROMPT,
            input_text="",
            input_cursor=False,
            thinking="Thinking",
            lines_visible=0,
        ),
        260,
    )
    for spinner in ("Thinking \u00b7", "Thinking \u00b7 \u00b7", "Thinking \u00b7 \u00b7 \u00b7"):
        fl.add(
            draw_claude_scene(
                state,
                title="API keys in .env",
                submitted=CLAUDE_PROMPT,
                input_text="",
                input_cursor=False,
                thinking=spinner,
                lines_visible=0,
            ),
            110,
        )
    for count in range(1, 5):
        fl.add(
            draw_claude_scene(
                state,
                title="API keys in .env",
                submitted=CLAUDE_PROMPT,
                input_text="",
                input_cursor=True,
                lines_visible=count,
            ),
            220,
        )
    fl.add(
        draw_claude_scene(
            state,
            title="API keys in .env",
            submitted=CLAUDE_PROMPT,
            input_text="",
            input_cursor=True,
            lines_visible=4,
        ),
        1400,
    )

    # Scene 3: kfuse receipt with blocked threat + redacted secret counters.
    fl.add(draw_receipt_scene(receipt, 0, "", True), 180)
    for i in range(1, len("kfuse receipt") + 1):
        fl.add(draw_receipt_scene(receipt, 0, "kfuse receipt"[:i], True), 38)
    fl.add(draw_receipt_scene(receipt, 0, "kfuse receipt", False), 140)
    for count in range(1, len(receipt) + 1):
        fl.add(draw_receipt_scene(receipt, count, "kfuse receipt", False), 105)
    fl.add(draw_receipt_scene(receipt, len(receipt), "kfuse receipt", False), 1900)
    return fl


def save_gif(fl: FrameList, output: Path, colors: int) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    palette_frames = []
    for image in fl.images:
        palette_frames.append(
            image.quantize(colors=colors, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
        )
    palette_frames[0].save(
        output,
        save_all=True,
        append_images=palette_frames[1:],
        duration=fl.durations,
        loop=0,
        optimize=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="directory with captured transcript files")
    parser.add_argument("--output", required=True, help="GIF file to write")
    parser.add_argument("--colors", type=int, default=128, help="GIF palette size")
    args = parser.parse_args()

    input_dir = Path(args.input)
    state = parse_transcript(input_dir)
    frames = build_frames(state)
    save_gif(frames, Path(args.output), args.colors)
    total_ms = sum(frames.durations)
    print(f"rendered {args.output} ({len(frames.images)} frames, {total_ms} ms)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
