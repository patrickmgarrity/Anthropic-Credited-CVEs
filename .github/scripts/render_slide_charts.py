#!/usr/bin/env python3
"""Render a slide-ready PNG chart (1920x1080, 16:9) for presentations.

Separate from the README charts (render_readme.py writes small SVGs for the
page); this is a bigger, dark, slide-styled export of the same data:

  assets/slides/monthly-cvss-slide.png    stacked bars: entries per month by severity

Style follows the VulnCheck slide charts (colors from the README charts): black background, bold centered
title, legend row under it, white axes, thin black separators between stacked
segments, logo bottom right (assets/slides/vulncheck-logo.png).

Fonts: drop Montserrat-Bold.ttf and SourceSans3-*.ttf (or SourceSansPro-*)
into assets/fonts/ to match the slide deck exactly; without them it falls back
to Avenir Next / Helvetica.

Run from the repo root (needs matplotlib, pyyaml):
    python3 .github/scripts/render_slide_charts.py
"""
from __future__ import annotations

import calendar
import datetime as dt
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib import font_manager as fm  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from render_readme import (  # noqa: E402
    SEVERITY_BANDS,
    UNSCORED_COLOR,
    UNSCORED_LABEL,
    dedupe_entries,
    load_entries,
    monthly_counts,
)

REPO = Path(__file__).resolve().parents[2]
OUT_DIR = REPO / "assets" / "slides"
FONT_DIR = REPO / "assets" / "fonts"
LOGO = OUT_DIR / "vulncheck-logo.png"

W, H, DPI = 1920, 1080, 100
BG, FG = "#000000", "#ffffff"

# Same severity colors as the README charts (render_readme.py), so the slides
# and the GitHub page match.
COLORS = {name: color for name, _, color in SEVERITY_BANDS}
COLORS[UNSCORED_LABEL] = UNSCORED_COLOR
ORDER = [name for name, _, _ in SEVERITY_BANDS] + [UNSCORED_LABEL]


# ---------- fonts ----------

def _font(candidates_files: list[str], fallback_families: list[str], weight: str) -> fm.FontProperties:
    for name in candidates_files:
        p = FONT_DIR / name
        if p.exists():
            return fm.FontProperties(fname=str(p))
    installed = {f.name for f in fm.fontManager.ttflist}
    for fam in fallback_families:
        if fam in installed:
            return fm.FontProperties(family=fam, weight=weight)
    return fm.FontProperties(family="sans-serif", weight=weight)


TITLE_FONT = _font(["Montserrat-Bold.ttf"], ["Montserrat", "Avenir Next", "Helvetica Neue"], "bold")
BOLD_FONT = _font(["SourceSans3-Bold.ttf", "SourceSansPro-Bold.ttf"],
                  ["Source Sans 3", "Source Sans Pro", "Avenir Next", "Helvetica Neue"], "bold")
# matplotlib only reads the first face of a .ttc, which for macOS's Avenir
# Next is Bold, so regular text falls back to Helvetica Neue instead.
TEXT_FONT = _font(["SourceSans3-Regular.ttf", "SourceSansPro-Regular.ttf"],
                  ["Source Sans 3", "Source Sans Pro", "Helvetica Neue"], "normal")


def _fp(base: fm.FontProperties, size: float) -> fm.FontProperties:
    f = base.copy()
    f.set_size(size)
    return f


# ---------- layout helpers ----------

def _slide(title: str, xlabel: str, ylabel: str):
    """Figure + axes laid out like the reference slide (pixel positions)."""
    fig = plt.figure(figsize=(W / DPI, H / DPI), dpi=DPI, facecolor=BG)
    # Plot area: left 142px, right 1893px, top 190px, bottom 950px.
    ax = fig.add_axes([142 / W, 1 - 950 / H, (1893 - 142) / W, (950 - 190) / H], facecolor=BG)
    fig.text(0.5, 1 - 50 / H, title, ha="center", va="center", color=FG,
             fontproperties=_fp(TITLE_FONT, 40))
    fig.text(0.5, 1 - 1040 / H, xlabel, ha="center", va="center", color=FG,
             fontproperties=_fp(TITLE_FONT, 30))
    fig.text(40 / W, 1 - 515 / H, ylabel, ha="center", va="center", color=FG,
             rotation=90, fontproperties=_fp(TITLE_FONT, 30))

    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(FG)
        ax.spines[side].set_linewidth(2)
    ax.tick_params(colors=FG, width=2, length=8, labelsize=17)
    for lab in ax.get_xticklabels() + ax.get_yticklabels():
        lab.set_fontproperties(_fp(TEXT_FONT, 17))
    return fig, ax


def _legend(fig, label: str, items: list[tuple[str, str]]) -> None:
    """One legend row under the title: bold label, then swatch + name pairs.
    Measured in pixels so it lays out like the reference regardless of font."""
    renderer = fig.canvas.get_renderer()
    y = 1 - 133 / H
    x = 82
    t = fig.text(x / W, y, label, ha="left", va="center", color=FG,
                 fontproperties=_fp(BOLD_FONT, 19))
    x += t.get_window_extent(renderer).width + 12
    for name, color in items:
        sw = 20
        fig.patches.append(FancyBboxPatch(
            (x / W, y - (sw / 2) / H), sw / W, sw / H,
            boxstyle="round,pad=0,rounding_size=0.002", transform=fig.transFigure,
            facecolor=color, edgecolor="none"))
        x += sw + 6
        t = fig.text(x / W, y, name, ha="left", va="center", color=FG,
                     fontproperties=_fp(TEXT_FONT, 19))
        x += t.get_window_extent(renderer).width + 14


def _logo(fig) -> None:
    if not LOGO.exists():
        return
    img = plt.imread(str(LOGO))
    w = img.shape[1]
    # Bottom-right corner, where the reference slide puts it.
    fig.figimage(img, xo=1858 - w, yo=12, origin="upper", zorder=10)


def _yaxis(ax, peak: int) -> None:
    from matplotlib.ticker import MaxNLocator
    ax.yaxis.set_major_locator(MaxNLocator(nbins=8, integer=True, steps=[1, 2, 2.5, 5, 10]))
    ax.set_ylim(0, max(1, peak) * 1.05)
    ticks = [t for t in ax.get_yticks() if t <= ax.get_ylim()[1]]
    if ticks and ticks[-1] < peak * 1.04:
        # Like the reference, end the axis on a round tick above the tallest bar.
        step = ticks[1] - ticks[0] if len(ticks) > 1 else peak
        ax.set_ylim(0, ticks[-1] + step)
    for lab in ax.get_yticklabels():
        lab.set_fontproperties(_fp(TEXT_FONT, 17))


# ---------- charts ----------

def monthly_cvss_slide(entries: list[dict], path: Path) -> None:
    months = monthly_counts(entries)
    # Year only under January and the first month, to keep labels horizontal.
    labels = [dt.date(y, m, 1).strftime("%b\n%Y" if (i == 0 or m == 1) else "%b")
              for i, (y, m, _) in enumerate(months)]
    stacks = [n for n in ORDER if any(c.get(n) for _, _, c in months)]
    today = dt.date.today()

    fig, ax = _slide("Anthropic-Credited Vulnerabilities by Month",
                     "Month Disclosed", "# of Vulnerabilities")
    _legend(fig, "CVSS Severity", [(n, COLORS[n]) for n in stacks])
    xs = list(range(len(months)))
    bottoms = [0] * len(months)
    for name in stacks:
        vals = [c.get(name, 0) for _, _, c in months]
        ax.bar(xs, vals, bottom=bottoms, width=0.8, color=COLORS[name],
               edgecolor=BG, linewidth=0.75)
        bottoms = [b + v for b, v in zip(bottoms, vals)]
    _yaxis(ax, max(bottoms, default=1))
    ax.set_xlim(-0.6, len(months) - 0.4)
    ax.set_xticks(xs, labels)
    for lab in ax.get_xticklabels():
        lab.set_fontproperties(_fp(TEXT_FONT, 17))
    # Total above each bar. The current month is still filling: star its
    # total and footnote how many days are left.
    pad = ax.get_ylim()[1] * 0.012
    partial = bool(months) and (months[-1][0], months[-1][1]) == (today.year, today.month)
    for i, (x, total) in enumerate(zip(xs, bottoms)):
        star = "*" if partial and i == len(xs) - 1 else ""
        ax.text(x, total + pad, f"{total:,}{star}", ha="center", va="bottom",
                color=FG, fontproperties=_fp(BOLD_FONT, 20))
    if partial:
        last_day = calendar.monthrange(today.year, today.month)[1]
        left = last_day - today.day
        fig.text(30 / W, 1 - 1062 / H,
                 f"* {today:%B %Y} in progress: {left} day{'s' if left != 1 else ''} remaining "
                 f"(as of {today:%b} {today.day}, {today.year})",
                 ha="left", va="center", color="#bbbbbb", fontproperties=_fp(TEXT_FONT, 16))
    # Grand total, right-aligned on the legend row.
    fig.text(1893 / W, 1 - 133 / H, f"Total: {sum(bottoms):,}", ha="right", va="center",
             color=FG, fontproperties=_fp(BOLD_FONT, 22))
    _logo(fig)
    fig.savefig(path, dpi=DPI, facecolor=BG)
    plt.close(fig)


def main() -> int:
    entries = dedupe_entries(load_entries(REPO))
    if not entries:
        print("no entries found", file=sys.stderr)
        return 1
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    monthly_cvss_slide(entries, OUT_DIR / "monthly-cvss-slide.png")
    print(f"Wrote slide chart for {len(entries)} entries to {OUT_DIR.relative_to(REPO)}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
