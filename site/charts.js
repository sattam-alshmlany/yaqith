// The charts, drawn as SVG without a library.
import { el, shape } from "./dom.js";

const path = (line) => line.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`).join("") + (line.length === 1 ? "h.1" : "");

function scale(peak) {
  const unit = [1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 2500, 5000, 10000].find((n) => peak / n <= 4.5) ?? 20000;
  return { unit, top: Math.max(unit, Math.ceil(peak / unit) * unit) };
}

// The line, split where checks are missing, and the outages behind it.
function pieces(points, step, x, y) {
  const gap = Math.max(step * 3, 3 * 3600), lines = [], bands = [];
  let line = null, last = null;
  for (const [t, answer, failed] of points) {
    if (failed) {
      const band = bands.at(-1);
      if (band && t - band.to <= step) band.to = t + step; else bands.push({ from: t, to: t + step });
    }
    if (answer === null) { line = null; continue; }
    if (!line || t - last > gap) lines.push(line = []);
    line.push([x(t), y(answer)]);
    last = t;
  }
  return { lines, bands };
}

function frame(box, height) {
  const style = getComputedStyle(box);
  const width = Math.max(240, box.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight));
  return { width, svg: shape("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", height }) };
}
function grid(svg, { unit, top }, y, left, right, suffix) {
  for (let n = 0; n <= top; n += unit) {
    svg.append(shape("line", { class: "grid", x1: left, x2: right, y1: y(n), y2: y(n) }), shape("text", { x: left - 8, y: y(n) + 4, "text-anchor": "end" }, n ? n : `0 ${suffix}`));
  }
}

/* series: [{name, color, points, slow}]. `read` gets [time, [[name, point or null]]] for the pointer, or null. */
export function lines(box, { series, start, span, step, since, ticks, label, read, height = 280 }) {
  const { width, svg } = frame(box, height), alone = series.length === 1;
  const left = 52, right = width - 8, top = 12, floor = height - 30;
  // One very slow answer is cut off at the top, so it cannot flatten the rest.
  const peak = Math.max(40, ...series.map((s) => Math.min(Math.max(0, ...s.points.map((p) => p[1] ?? 0)), (s.slow ?? 0) * 2.2) * 1.12));
  const ruler = scale(peak);
  const x = (t) => left + (Math.max(0, t - start) / span) * (right - left), y = (n) => floor - Math.min(1, n / ruler.top) * (floor - top);
  svg.setAttribute("aria-label", label);
  if (since > start) svg.append(shape("rect", { class: "quiet", x: left, y: top, width: Math.max(0, x(since) - left), height: floor - top }));

  const drawn = series.map((s) => ({ ...s, ...pieces(s.points, step, x, y) }));
  for (const s of drawn) for (const b of s.bands) {
    const from = x(b.from), wide = Math.max(3, Math.min(right, x(b.to)) - from);
    svg.append(shape("rect", { class: "out", x: from, y: top, width: wide, height: floor - top }), shape("rect", { class: "out-edge", x: from, y: floor - 3, width: wide, height: 3 }));
  }
  if (alone) for (const line of drawn[0].lines) if (line.length > 1) svg.append(shape("path", { class: `wash ${series[0].color}`, d: `${path(line)}L${line.at(-1)[0]} ${floor}L${line[0][0]} ${floor}Z` }));
  grid(svg, ruler, y, left, right, "ms");
  const skip = Math.ceil(64 / ((right - left) / Math.max(1, ticks.length)));
  ticks.forEach(([t, text], i) => { if (i % skip === 0 && x(t) > left + 16 && x(t) < right - 18) svg.append(shape("text", { x: x(t), y: height - 8, "text-anchor": "middle" }, text)); });
  for (const s of drawn) for (const line of s.lines) svg.append(shape("path", { class: `pen ${s.color}`, d: path(line) }));

  const cursor = shape("line", { class: "cursor", y1: top, y2: floor, visibility: "hidden" });
  const spots = drawn.map((s) => shape("circle", { class: `spot ${s.color}`, r: 4.5, visibility: "hidden" }));
  svg.append(cursor, ...spots);
  const away = () => { read(null); [cursor, ...spots].forEach((n) => n.setAttribute("visibility", "hidden")); };
  const point = (event) => {
    const area = svg.getBoundingClientRect(), px = Math.min(right, Math.max(left, event.clientX - area.left));
    const moment = start + ((px - left) / (right - left)) * span;
    const near = series.map((s) => {
      let best = null;
      for (const p of s.points) if (!best || Math.abs(p[0] - moment) < Math.abs(best[0] - moment)) best = p;
      return best && Math.abs(best[0] - moment) <= Math.max(step, 3600) ? best : null;
    });
    const anchor = near.find(Boolean), place = anchor ? x(anchor[0]) : px;
    for (const end of ["x1", "x2"]) cursor.setAttribute(end, place);
    cursor.setAttribute("visibility", "visible");
    near.forEach((p, i) => {
      const shown = p && p[1] !== null;
      spots[i].setAttribute("visibility", shown ? "visible" : "hidden");
      if (shown) { spots[i].setAttribute("cx", x(p[0])); spots[i].setAttribute("cy", y(p[1])); }
    });
    read([anchor ? anchor[0] : moment, near]);
  };
  svg.addEventListener("pointermove", point);
  svg.addEventListener("pointerdown", point);
  svg.addEventListener("pointerleave", away);
  box.replaceChildren(svg);
}

/* items: [{label, value, title}] */
export function columns(box, { items, suffix, label, tone = "c0", height = 230, every = 1 }) {
  const { width, svg } = frame(box, height), left = 46, right = width - 22, top = 20, floor = height - 28;
  const ruler = scale(Math.max(1, ...items.map((i) => i.value)) * 1.05), y = (n) => floor - (n / ruler.top) * (floor - top);
  svg.setAttribute("aria-label", label);
  grid(svg, ruler, y, left, right, suffix);
  const room = (right - left) / items.length, wide = Math.min(38, room * .68), skip = Math.max(every, Math.ceil(Math.max(38, 8 * Math.max(...items.map((i) => String(i.label).length))) / room));
  items.forEach((item, i) => {
    const middle = left + room * (i + .5);
    if (item.value) {
      const bar = shape("rect", { class: `bar ${tone}`, x: middle - wide / 2, y: Math.min(floor - 2, y(item.value)), width: wide, height: Math.max(2, floor - y(item.value)), rx: 2 });
      bar.append(shape("title", {}, item.title));
      svg.append(bar);
    }
    if ((items.length - 1 - i) % skip === 0) svg.append(shape("text", { x: middle, y: height - 8, "text-anchor": "middle" }, item.label));
  });
  box.replaceChildren(svg);
}

/* items: [{name, value, text, tone, href}], drawn as HTML so names wrap and mirror in Arabic. */
export function bars(items, most = Math.max(1, ...items.map((i) => i.value ?? 0))) {
  return el("ul", { className: "bars" }, items.map((i) => {
    const fill = el("i", { className: i.tone });
    fill.style.width = `${Math.max(i.value ? 1.5 : 0, Math.min(100, (100 * (i.value ?? 0)) / most))}%`;
    return el("li", {}, el("span", {}, i.href ? el("a", { href: i.href, textContent: i.name }) : i.name), el("b", { textContent: i.text }), el("span", { className: "track", ariaHidden: "true" }, fill));
  }));
}

export function ring(share, tone = "good") {
  const round = 2 * Math.PI * 21, svg = shape("svg", { class: "ring", viewBox: "0 0 52 52", "aria-hidden": "true" });
  svg.append(shape("circle", { class: "ring-back", cx: 26, cy: 26, r: 21 }),
    shape("circle", { class: `ring-fill ${tone}`, cx: 26, cy: 26, r: 21, "stroke-dasharray": `${round * share} ${round}`, transform: "rotate(-90 26 26)" }));
  return svg;
}

export function spark(points, { start, span, step, slow, color = "c0" }) {
  const top = Math.max(40, (slow ?? 0) * 1.6), svg = shape("svg", { class: "spark", viewBox: "0 0 300 36", preserveAspectRatio: "none", "aria-hidden": "true" });
  const x = (t) => (Math.max(0, t - start) / span) * 300;
  const { lines: all, bands } = pieces(points, step, x, (n) => 34 - Math.min(1, n / top) * 32);
  for (const b of bands) svg.append(shape("rect", { class: "out-edge", x: x(b.from), y: 0, width: Math.max(2, x(b.to) - x(b.from)), height: 36 }));
  for (const line of all) svg.append(shape("path", { class: `pen ${color}`, d: path(line) }));
  return svg;
}
