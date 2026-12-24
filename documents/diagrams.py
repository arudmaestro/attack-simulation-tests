"""Drawing helpers for the diagrams in the PDF guides.

Positions are in points from the top left. check() fails the build when text does not fit its box, a line runs through a
box, or a label covers something, so a diagram cannot become unreadable without anyone noticing.
"""

from __future__ import annotations

import math

from reportlab.graphics.shapes import Drawing, Line, Polygon, PolyLine, Rect, String
from reportlab.lib import colors
from reportlab.lib.utils import simpleSplit
from reportlab.pdfbase.pdfmetrics import stringWidth

C = colors.HexColor
INK, MUTED, EDGE = C("#1D2330"), C("#5B6475"), C("#5B6475")
FILL = {"plain": C("#FFFFFF"), "core": C("#DCE8F7"), "run": C("#FBE3D6"), "store": C("#EEF0F3"), "person": C("#1F3A5F"),
        "outside": C("#FFF1CC"), "ok": C("#DDF1E1"), "bad": C("#FADBD8"), "skip": C("#EEF0F3")}
BORDER = {"plain": C("#8A94A6"), "core": C("#2B6CB0"), "run": C("#C05A21"), "store": C("#8A94A6"), "person": C("#1F3A5F"),
          "outside": C("#B7860B"), "ok": C("#2E7D32"), "bad": C("#C62828"), "skip": C("#8A94A6")}
WIDTH = 476


class Box:
    def __init__(self, x, y, w, h):
        self.x, self.y, self.w, self.h = x, y, w, h

    def left(self, at=0.5): return self.x, self.y + self.h * at
    def right(self, at=0.5): return self.x + self.w, self.y + self.h * at
    def top(self, at=0.5): return self.x + self.w * at, self.y
    def bottom(self, at=0.5): return self.x + self.w * at, self.y + self.h


class Diagram:
    def __init__(self, height, width=WIDTH):
        self.d = Drawing(width, height)
        self.w, self.h = width, height
        self.boxes: list[tuple[str, Box]] = []
        self.lines: list[tuple[tuple, tuple]] = []
        self.labels: list[tuple[str, Box]] = []

    # -------------------------------------------------------------- pieces
    def _text(self, x, y, text, size, bold=False, colour=INK, anchor="start"):
        self.d.add(String(x, self.h - y, text, fontName="Helvetica-Bold" if bold else "Helvetica", fontSize=size,
                          fillColor=colour, textAnchor=anchor))

    def _rect(self, x, y, w, h, **style):
        self.d.add(Rect(x, self.h - y - h, w, h, **style))

    def zone(self, x, y, w, h, label, fill="#F7F9FB", stroke="#8A94A6"):
        """A trust boundary or a group: a dashed frame with its name at the top left."""
        self._rect(x, y, w, h, rx=5, ry=5, fillColor=C(fill), strokeColor=C(stroke), strokeWidth=0.8, strokeDashArray=[4, 2.5])
        self._text(x + 7, y + 11, label, 7.6, True, MUTED)

    def box(self, x, y, w, h, title, text="", kind="plain", size=8.2, small=7):
        ink = colors.white if kind == "person" else INK
        if kind == "store":   # open sides, the usual sign for stored data
            self._rect(x, y, w, h, fillColor=FILL[kind], strokeColor=None)
            for yy in (y, y + h):
                self.d.add(Line(x, self.h - yy, x + w, self.h - yy, strokeColor=BORDER[kind], strokeWidth=1.3))
        else:
            self._rect(x, y, w, h, rx=4, ry=4, fillColor=FILL[kind], strokeColor=BORDER[kind], strokeWidth=1)
        rows = [(r, size, True) for r in simpleSplit(title, "Helvetica-Bold", size, w - 8)]
        rows += [(r, small, False) for part in text.split("\n") if part for r in simpleSplit(part, "Helvetica", small, w - 8)]
        tall = sum(s * 1.22 for _, s, _ in rows)
        wide = max(stringWidth(r, "Helvetica-Bold" if b else "Helvetica", s) for r, s, b in rows)
        if tall > h - 5 or wide > w - 5:
            raise ValueError(f"'{title}' needs {wide + 5:.0f} x {tall + 5:.0f} points but its box is {w} x {h}")
        yy = y + (h - tall) / 2
        for r, s, b in rows:
            yy += s * 1.22
            self._text(x + w / 2, yy - s * 0.3, r, s, b, ink if b or kind == "person" else MUTED, "middle")
        made = Box(x, y, w, h)
        self.boxes.append((title, made))
        return made

    def arrow(self, *points, both=False, dash=False, colour=EDGE, head=True):
        flat = [v for px, py in points for v in (px, self.h - py)]
        self.d.add(PolyLine(flat, strokeColor=colour, strokeWidth=1.1, strokeDashArray=[3, 2] if dash else None))
        self.lines += list(zip(points, points[1:]))
        if head:
            self._head(points[-2], points[-1], colour)
        if both:
            self._head(points[1], points[0], colour)

    def _head(self, a, b, colour):
        turn = math.atan2(b[1] - a[1], b[0] - a[0])
        ends = [(b[0] - 6 * math.cos(turn + s), b[1] - 6 * math.sin(turn + s)) for s in (0.42, -0.42)]
        self.d.add(Polygon([v for px, py in (b, *ends) for v in (px, self.h - py)], fillColor=colour, strokeColor=colour,
                           strokeWidth=0.4))

    def label(self, x, y, text, size=7, width=None, bold=False, colour=INK, back="#FFFFFF"):
        """Text centred on (x, y), with a background so that a line can pass behind it."""
        rows = [r for part in text.split("\n") for r in (simpleSplit(part, "Helvetica", size, width) if width else [part])]
        w = max(stringWidth(r, "Helvetica-Bold" if bold else "Helvetica", size) for r in rows) + 4
        h = len(rows) * size * 1.18 + 2
        self._rect(x - w / 2, y - h / 2, w, h, fillColor=C(back) if back else None, strokeColor=None)
        for i, r in enumerate(rows):
            self._text(x, y - h / 2 + 1 + size * (1.18 * i + 0.92), r, size, bold, colour, "middle")
        self.labels.append((text, Box(x - w / 2, y - h / 2, w, h)))

    def number(self, x, y, n):
        """A numbered marker that a table explains."""
        self._rect(x - 7, y - 7, 14, 14, rx=7, ry=7, fillColor=INK, strokeColor=colors.white, strokeWidth=1)
        self._text(x, y + 2.8, str(n), 8, True, colors.white, "middle")
        self.labels.append((f"marker {n}", Box(x - 7, y - 7, 14, 14)))

    # -------------------------------------------------------------- finished
    def check(self):
        wrong = []
        for name, b in [*self.boxes, *self.labels]:
            if b.x < -0.5 or b.y < -0.5 or b.x + b.w > self.w + 0.5 or b.y + b.h > self.h + 0.5:
                wrong.append(f"'{name}' is outside the picture")
        for i, (name, a) in enumerate(self.boxes):
            wrong += [f"'{name}' overlaps '{other}'" for other, b in self.boxes[i + 1:] if _meet(a, b)]
            wrong += [f"label '{text}' covers '{name}'" for text, b in self.labels if _meet(a, b)]
            wrong += [f"a line {p} to {q} runs through '{name}'" for p, q in self.lines if _crosses(p, q, a)]
        for i, (text, a) in enumerate(self.labels):
            wrong += [f"labels '{text}' and '{other}' overlap" for other, b in self.labels[i + 1:] if _meet(a, b)]
        if wrong:
            raise ValueError("diagram problems:\n  " + "\n  ".join(wrong))
        return self.d


def _meet(a, b, slack=0.6):
    return (a.x + slack < b.x + b.w and b.x + slack < a.x + a.w and a.y + slack < b.y + b.h and b.y + slack < a.y + a.h)


def _crosses(p, q, b, slack=1.5):
    steps = max(2, int(math.dist(p, q) / 2))
    return any(b.x + slack < p[0] + (q[0] - p[0]) * i / steps < b.x + b.w - slack
               and b.y + slack < p[1] + (q[1] - p[1]) * i / steps < b.y + b.h - slack for i in range(steps + 1))


def sequence(people, messages, width=WIDTH):
    """A sequence diagram. people: (name, kind). messages: (from, to, text), a note (n, None, text), or a dashed answer
    (from, to, text, "answer"). from == to draws work a participant does by itself."""
    gap = width / len(people)
    xs = [gap * (i + 0.5) for i in range(len(people))]
    top, size = 34, 7.2
    rows, y = [], top + 12
    for m in messages:
        a, b, text = m[:3]
        room = gap * 1.7 if b is None else gap - 26 if a == b else abs(xs[b] - xs[a]) - 12
        lines = simpleSplit(text, "Helvetica", size, room)
        tall = len(lines) * size * 1.18
        rows.append((m, lines, y, tall))
        y += tall + (16 if b is None else 13)
    g = Diagram(y + 4, width)
    for (name, kind), x in zip(people, xs):
        g.d.add(Line(x, g.h - top, x, 2, strokeColor=C("#B8C0CC"), strokeWidth=0.8, strokeDashArray=[2, 2]))
        g.box(x - gap / 2 + 4, 2, gap - 8, top - 4, name, kind=kind, size=8)
    for m, lines, yy, tall in rows:
        a, b = m[:2]
        answer = len(m) > 3
        if b is None:
            w = max(stringWidth(r, "Helvetica", size) for r in lines) + 12
            x = min(max(xs[a], w / 2 + 2), width - w / 2 - 2)
            g._rect(x - w / 2, yy - 2, w, tall + 6, rx=3, ry=3, fillColor=C("#FFF1CC"), strokeColor=C("#B7860B"), strokeWidth=0.6)
            for i, r in enumerate(lines):
                g._text(x, yy + size * (1.18 * i + 1.0), r, size, colour=INK, anchor="middle")
        elif a == b:
            x, side = xs[a], -1 if a == len(people) - 1 else 1   # the last one has room only on its left
            for i, r in enumerate(lines):
                w = stringWidth(r, "Helvetica", size) + 2
                g.d.add(Rect(x + 15 if side > 0 else x - 15 - w, g.h - yy - size * (1.18 * i + 1.15), w, size * 1.18,
                             fillColor=colors.white, strokeColor=None))
                g._text(x + 16 * side, yy + size * (1.18 * i + 0.9), r, size, anchor="start" if side > 0 else "end")
            low = yy + max(tall, 9)
            g.arrow((x, yy + 1), (x + 12 * side, yy + 1), (x + 12 * side, low), (x + side, low))
        else:
            low, mid = yy + tall + 3, (xs[a] + xs[b]) / 2
            for i, r in enumerate(lines):
                w = stringWidth(r, "Helvetica", size) + 2
                g.d.add(Rect(mid - w / 2, g.h - yy - size * (1.18 * i + 1.15), w, size * 1.18, fillColor=colors.white, strokeColor=None))
                g._text(mid, yy + size * (1.18 * i + 0.9), r, size, anchor="middle")
            g.arrow((xs[a], low), (xs[b], low), dash=answer)
    return g.check()
