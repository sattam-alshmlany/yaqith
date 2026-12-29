import { bars, columns, lines, ring, spark } from "./charts.js";
import { el, shape } from "./dom.js";
import { words } from "./words.js";

const $ = (id) => document.getElementById(id);
const memory = {
  get(key) { try { return localStorage.getItem(key); } catch { return null; } },
  set(key, value) { try { localStorage.setItem(key, value); } catch { /* private browsing */ } },
};
let lang = new URLSearchParams(location.search).get("lang") === "ar" || memory.get("lang") === "ar" ? "ar" : "en";
let theme = memory.get("theme") ?? (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
let w = words[lang], data = null, view = "day", failed = false;
let drawings = []; // Charts need their final width, so they are drawn after the page is in place.

/* Formats */

const formats = {
  clock: { hour: "2-digit", minute: "2-digit", hourCycle: "h23" }, day: { day: "numeric", month: "short" },
  full: { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" },
  long: { day: "numeric", month: "short", year: "numeric" }, riyadh: { day: "numeric", month: "short", timeZone: "Asia/Riyadh" },
};
const when = (name, seconds) => new Date(seconds * 1000).toLocaleString(lang === "ar" ? "ar-SA-u-ca-gregory-nu-latn" : "en-GB", formats[name]);
function length(seconds) {
  const minutes = Math.max(1, Math.round(seconds / 60));
  if (minutes < 60) return w.minutes(minutes);
  if (minutes >= 2880) return w.days(Math.floor(minutes / 1440));
  return w.hours(Math.floor(minutes / 60)) + (minutes % 60 ? w.and + w.minutes(minutes % 60) : "");
}
function short(seconds) { // for the large figures
  const minutes = Math.max(1, Math.round(seconds / 60));
  return minutes >= 2880 ? length(seconds) : w.short(Math.floor(minutes / 60), minutes % 60);
}
const ms = (n) => (n ? `\u2066${n} ms\u2069` : ""); // kept left to right, also inside Arabic
const of = (part, all) => `\u2066${part} / ${all}\u2069`;
// Rounded down, so a real outage never shows as 100%.
const percent = (n) => (n == null ? "" : n === 100 ? "100%" : `${(Math.floor(n * 100) / 100).toFixed(2)}%`);
function why(reason) {
  for (const [from, to] of Object.entries(w.reasons)) if (reason.startsWith(from)) return reason.replace(from, to);
  return reason;
}

/* Facts read from the data */

const LEVELS = ["critical", "high", "medium", "low", "unscored"];
const real = () => data.services.filter((s) => !s.drill);
const colorOf = (s) => `c${data.services.indexOf(s) % 6}`;
const daysLeft = (c) => Math.floor((c.expires - data.generated) / 86400);
const about = (s) => (s.drill ? w.drill : (lang === "ar" && s.about_ar) || s.about);
const surprises = (ports) => ports.filter((p) => p.state === "open" && !p.expected);
const linkTo = (s) => `#/services/${encodeURIComponent(s.id)}`;
const software = () => data.scans.flatMap((s) => s.software ?? []);
const sum = (list, value) => list.reduce((n, item) => n + value(item), 0);
const certificateTone = (c) => (!c.valid ? "bad" : daysLeft(c) <= data.certificate_warning ? "care" : "good");
function overall() {
  const checks = sum(real(), (s) => s.views[view].checks);
  return { checks, uptime: checks ? sum(real(), (s) => (s.views[view].uptime ?? 0) * s.views[view].checks) / checks : null };
}
function ticks(start, span) {
  const every = { day: 3 * 3600, week: 86400, month: 5 * 86400 }[view], offset = new Date().getTimezoneOffset() * 60, list = [];
  for (let t = Math.ceil((start - offset) / every) * every + offset; t < start + span; t += every) list.push([t, when(view === "day" ? "clock" : "day", t)]);
  return list;
}

/* Building blocks */

function panel(title, { note, side, className = "" } = {}, ...content) {
  return el("section", { className: `panel ${className}` },
    title ? el("header", {}, el("div", {}, el("h2", { textContent: title }), note ? el("p", { textContent: note }) : null), side) : null, content);
}
// figures: [name, value, note, tone, picture]
const figures = (...list) => el("dl", { className: "figures" }, list.map(([name, value, note, tone, picture]) => el("div", { className: "panel" },
  el("dt", { textContent: name }), el("dd", { textContent: value, className: tone ? `t-${tone}` : null }), el("dd", { textContent: note ?? "" }), picture)));
const more = (href, text = w.seeAll) => el("a", { className: "more", href, textContent: text });
function chart(draw) {
  const box = el("div", { className: "chart" });
  drawings.push(() => draw(box));
  return box;
}
const key = (items) => el("ul", { className: "key" }, items.map(([tone, text]) => el("li", {}, el("i", { className: tone }), text)));
const levelCounts = () => Object.fromEntries(LEVELS.map((l) => [l, sum(software(), (s) => s.counts[l])]));

function speed(services, height) {
  const { span, step } = data.views[view], start = data.generated - span, alone = services.length === 1;
  const readout = el("p", { className: "readout" });
  const read = (at) => {
    if (!at) { readout.replaceChildren(); return; }
    const [moment, points] = at;
    readout.replaceChildren(el("b", { textContent: when("full", moment) }), ...services.map((s, i) => {
      const p = points[i], text = !p ? w.noCheck : p[2] ? w.failedOf(p[2], p[3]) : ms(p[1]);
      return el("span", {}, alone ? null : el("i", { className: colorOf(s) }), alone ? text : `${s.name}: ${text}`);
    }));
  };
  const box = chart((node) => lines(node, {
    series: services.map((s) => ({ name: s.name, color: colorOf(s), points: s.views[view].points, slow: s.views[view].slow })),
    start, span, step, since: data.since, ticks: ticks(start, span), read, height,
    label: services.map((s) => `${s.name}: ${ms(s.views[view].typical) || w.none}`).join(". "),
  }));
  return [box, alone ? null : key(services.map((s) => [colorOf(s), s.name])), readout];
}
function calendar(s) {
  return el("div", { className: "cells" }, s.days.map(([start, bad, all]) => el("i", {
    className: !all ? "" : !bad ? "d0" : bad / all <= .05 ? "d1" : "d2",
    title: `${when("riyadh", start)}: ${all ? w.passed(all - bad, all) : w.keyNone}`,
  })));
}
const calendarKey = () => key([["d0", w.keyGood], ["d1", w.keySome], ["d2", w.keyBad], ["", w.keyNone]]);
function log(list, empty) {
  if (!list.length) return el("p", { className: "fine", textContent: empty });
  return el("ol", { className: "log" }, list.map((i) => el("li", {},
    el("time", { dateTime: new Date(i.start * 1000).toISOString(), textContent: when("full", i.start) }),
    el("div", {}, el("h3", {}, el("a", { href: `#/services/${encodeURIComponent(i.service)}`, textContent: i.name })), el("p", { textContent: `${w.cause}: ${why(i.reason)}` }),
      el("p", { textContent: `${w.row(i.failed)} ${i.end ? w.back(when("full", i.end)) : ""}` })),
    el("b", { className: i.end ? null : "t-bad", textContent: i.end ? w.downFor(length(i.end - i.start)) : w.still(length(data.generated - i.start)) }))));
}
function certificateBars() {
  const list = data.services.filter((s) => s.certificate && !s.drill).sort((a, b) => a.certificate.expires - b.certificate.expires);
  return bars(list.map((s) => ({ name: s.name, value: Math.max(0, daysLeft(s.certificate)), tone: certificateTone(s.certificate), text: s.certificate.valid ? w.days(daysLeft(s.certificate)) : why(s.certificate.problem), href: linkTo(s) })), 90);
}
function attention() {
  const items = [];
  for (const s of real()) if (s.up === false) items.push(["bad", w.isDown(s.name), why(s.reason)]);
  for (const scan of data.scans) for (const p of surprises(scan.ports)) items.push(["bad", w.portOpen(p.port, scan.name), w.portNote]);
  for (const scan of data.scans) for (const s of (scan.mine && scan.software) || []) if (s.serious.length) items.push(["bad", w.risky(s.name, s.serious.length), w.riskyNote]);
  for (const s of real()) {
    if (s.certificate?.valid && daysLeft(s.certificate) <= data.certificate_warning) items.push(["care", w.expires(s.name, daysLeft(s.certificate)), s.mine ? w.renew : w.theirs]);
    const missing = s.mine && s.headers ? Object.entries(s.headers).filter(([, on]) => !on).map(([name]) => name) : [];
    if (missing.length) items.push(["care", w.missing(s.name, missing.length), missing.join(", ")]);
  }
  if (!items.length) items.push(["good", w.calm, w.calmNote]);
  return el("ul", { className: "attention" }, items.map(([tone, title, note]) => el("li", { className: tone }, el("h3", { textContent: title }), el("p", { textContent: note }))));
}

/* Pages. Each returns { title, lead, ranged, content } */

const pages = {
  overview() {
    const down = real().filter((s) => s.up === false), { checks, uptime } = overall(), { span, step } = data.views[view];
    const slow = real().filter((s) => s.views[view].typical).sort((a, b) => b.views[view].typical - a.views[view].typical)[0];
    const next = real().filter((s) => s.certificate?.valid).sort((a, b) => a.certificate.expires - b.certificate.expires)[0];
    const open = data.incidents.filter((i) => !i.end).length, levels = levelCounts();
    return {
      title: !data.checked ? w.waiting : !down.length ? w.allUp(real().length) : down.length === 1 ? w.oneDown(down[0].name) : w.someDown(down.length, real().length),
      alarm: down.length > 0, ranged: true, lead: data.checked ? w.summary(length(Date.now() / 1000 - data.checked)) : "",
      content: [
        figures(
          [w.uptime, percent(uptime) || w.none, `${w.span[view]}${w.comma}${w.checks(checks)}`, null, uptime == null ? null : ring(uptime / 100)],
          [w.slowest, slow ? ms(slow.views[view].typical) : w.none, slow?.name, null, slow ? spark(slow.views[view].points, { start: data.generated - span, span, step, slow: slow.views[view].slow, color: colorOf(slow) }) : null],
          [w.openNow, open, w.inMonth(data.incidents.length), open ? "bad" : null],
          [w.nextCertificate, next ? w.days(daysLeft(next.certificate)) : w.none, next?.name, next && certificateTone(next.certificate) === "care" ? "care" : null, next ? ring(Math.min(1, daysLeft(next.certificate) / 90), certificateTone(next.certificate)) : null]),
        el("div", { className: "wide-left" },
          panel(w.allSpeeds, { side: more("#/services") }, speed(real(), 300)),
          panel(w.attention, {}, attention())),
        el("div", { className: "thirds" },
          panel(w.status, { side: more("#/services") }, el("ul", { className: "states" }, real().map((s) => el("li", {},
            el("a", { href: linkTo(s), className: `name ${s.up === false ? "bad" : s.up === null ? "none" : "good"}` }, el("b", { textContent: s.name })), el("span", { textContent: percent(s.views[view].uptime) }))))),
          panel(w.severity, { side: more("#/vulnerabilities") }, software().length ? bars(LEVELS.map((l) => ({ name: w.levels[l], value: levels[l], text: String(levels[l]), tone: l }))) : el("p", { className: "fine", textContent: w.noSoftware })),
          panel(w.certificatesLeft, { side: more("#/security") }, certificateBars())),
      ],
    };
  },

  services(id) {
    if (id) return service(id);
    const { span, step } = data.views[view], list = real().filter((s) => s.views[view].typical).sort((a, b) => b.views[view].typical - a.views[view].typical), { checks, uptime } = overall();
    const titles = [w.service, w.trend, w.typical, w.slow, w.lastDays, w.uptime];
    return {
      title: w.pages.services, lead: w.leads.services, ranged: true,
      content: [
        figures([w.services, of(real().filter((s) => s.up).length, real().length), w.status, null, ring(real().filter((s) => s.up).length / real().length)],
          [w.uptime, percent(uptime) || w.none, w.span[view]], [w.checksDone, checks.toLocaleString("en"), w.span[view]],
          [w.typical, list.length ? ms(list[Math.floor(list.length / 2)].views[view].typical) : w.none, w.acrossAll]),
        panel(w.pages.services, { side: calendarKey() },
          el("div", { className: "row titles", ariaHidden: "true" }, titles.map((t, i) => el("span", { textContent: t, className: [2, 3, 5].includes(i) ? "num" : null }))),
          data.services.map((s) => {
            const v = s.views[view];
            return el("a", { className: "row", href: linkTo(s) },
              el("span", { className: `name ${s.drill ? "drill" : s.up === false ? "bad" : s.up === null ? "none" : "good"}` }, el("b", { textContent: s.name }), el("small", { textContent: about(s) })),
              s.drill ? el("span") : spark(v.points, { start: data.generated - span, span, step, slow: v.slow, color: colorOf(s) }),
              el("span", { className: "num", textContent: ms(v.typical) }), el("span", { className: "num", textContent: ms(v.slow) }),
              s.drill ? el("small", { textContent: s.reason ? why(s.reason) : "" }) : calendar(s),
              s.drill ? el("b", { className: `num t-${s.up === false ? "good" : "bad"}`, textContent: s.up === false ? w.works : w.missed }) : el("span", { className: "num", textContent: percent(s.views.month.uptime) }));
          })),
        panel(w.compare, { note: w.span[view] }, bars(list.map((s) => ({ name: s.name, value: s.views[view].typical, text: ms(s.views[view].typical), tone: colorOf(s), href: linkTo(s) })))),
      ],
    };
  },

  security() {
    const list = data.services.filter((s) => s.certificate), judged = real().filter((s) => s.certificate), withHeaders = data.services.filter((s) => s.headers);
    const names = withHeaders.length ? Object.keys(withHeaders[0].headers) : [], present = sum(withHeaders, (s) => Object.values(s.headers).filter(Boolean).length), all = names.length * withHeaders.length;
    const valid = judged.filter((s) => s.certificate.valid).length, ports = data.scans.filter((s) => s.answered).flatMap((s) => s.ports), surprise = surprises(ports).length;
    const next = judged.filter((s) => s.certificate.valid).sort((a, b) => a.certificate.expires - b.certificate.expires)[0];
    return {
      title: w.pages.security, lead: w.securityHint,
      content: [
        figures([w.validCertificates, judged.length ? of(valid, judged.length) : w.none, w.acrossAll, valid < judged.length ? "bad" : null, judged.length ? ring(valid / judged.length, valid < judged.length ? "bad" : "good") : null],
          [w.nextCertificate, next ? w.days(daysLeft(next.certificate)) : w.none, next?.name, next && certificateTone(next.certificate) === "care" ? "care" : null],
          [w.headersInPlace, all ? of(present, all) : w.none, w.acrossAll, null, all ? ring(present / all, present / all < .5 ? "care" : "good") : null],
          [w.unexpected, ports.length ? surprise : w.none, w.portsNote(ports.length), surprise ? "bad" : null]),
        panel(w.certificates, { note: w.certificatesNote }, el("ul", { className: "certificates" }, list.map((s) => {
          const c = s.certificate, fill = el("i", { className: certificateTone(c) });
          fill.style.width = `${c.valid ? Math.min(100, (100 * daysLeft(c)) / 90) : 0}%`;
          return el("li", {},
            el("div", {}, el("b", { textContent: s.name }), el("small", { textContent: s.host })),
            el("span", { className: "track", ariaHidden: "true" }, fill),
            el("div", {}, el("span", { className: `t-${certificateTone(c)}`, textContent: c.valid ? w.valid(daysLeft(c)) : why(c.problem) }), el("small", { textContent: (c.valid ? w.until : w.since)(when("long", c.expires), c.issuer) })),
            el("span", { textContent: c.protocol?.replace("TLSv", "TLS ") ?? "" }));
        }))),
        panel(w.headerMap, {}, withHeaders.length ? el("div", { className: "scroll", tabIndex: 0, role: "region", ariaLabel: w.headerMap }, el("table", { className: "matrix" },
          el("thead", {}, el("tr", {}, el("td"), names.map((n) => el("th", { scope: "col" }, el("bdi", { textContent: n }))))),
          el("tbody", {}, withHeaders.map((s) => el("tr", {}, el("th", { scope: "row", textContent: s.name }), names.map((n) => el("td", { className: s.headers[n] ? "has" : "lacks", textContent: s.headers[n] ? w.yes : w.no }))))))) : el("p", { className: "fine", textContent: w.notRead })),
        data.scans.map((scan) => {
          const bad = surprises(scan.ports).map((p) => p.port).join(", ");
          const result = scan.answered ? `${bad ? w.portsBad(bad) : w.portsFine} ${w.scanned(when("full", scan.at))}`
            : `${w.silentHost(when("full", scan.at))}${scan.seen ? ` ${w.lastSeen(when("full", scan.seen))}` : ""}`;
          return panel(w.portsOn(scan.name), { note: `${about(scan)} ${result}` },
            scan.ports.some((p) => p.state) ? el("ul", { className: "ports" }, scan.ports.map((p) => el("li", { className: p.state === "open" ? (p.expected ? "open" : "surprise") : null },
              el("b", { textContent: p.port }), el("bdi", { textContent: p.label }), `: ${w.portStates[p.state]}`))) : null);
        }),
      ],
    };
  },

  vulnerabilities() {
    const list = software(), levels = levelCounts(), total = sum(LEVELS, (l) => levels[l]), attacks = sum(list, (s) => s.exploited), years = {};
    for (const s of list) for (const [year, n] of Object.entries(s.years ?? {})) years[year] = (years[year] ?? 0) + n;
    const known = Object.keys(years).map(Number), span = known.length ? Array.from({ length: Math.max(...known) - Math.min(...known) + 1 }, (_, i) => Math.min(...known) + i) : [];
    const page = { title: w.pages.vulnerabilities, lead: w.vulnerabilitiesHint };
    const notice = el("p", { className: "small-print" }, el("span", { textContent: w.possible }), " ", el("bdi", { lang: "en", textContent: "This product uses the NVD API but is not endorsed or certified by the NVD." }));
    if (!list.length) return { ...page, content: [panel("", {}, el("p", { className: "fine", textContent: w.noSoftware })), notice] };
    return {
      ...page,
      content: [
        figures([w.totalPossible, total, w.acrossPrograms ?? `${w.compared}: ${list.length}`], [w.criticalOnes, levels.critical, w.scoreNote, levels.critical ? "bad" : null],
          [w.attacks, attacks, w.attacksNote, attacks ? "bad" : null], [w.compared, list.filter((s) => s.cpe && s.listed).length, list.filter((s) => s.cpe && s.listed).map((s) => s.name).join(w.comma)]),
        el("div", { className: "halves" },
          panel(w.severity, {}, bars(LEVELS.map((l) => ({ name: w.levels[l], value: levels[l], text: String(levels[l]), tone: l })))),
          panel(w.byYear, {}, chart((box) => columns(box, { items: span.map((y) => ({ label: y, value: years[y] ?? 0, title: `${y}: ${years[y] ?? 0}` })), suffix: "", label: w.byYear })))),
        data.scans.filter((s) => s.software?.length).map((scan) => panel(scan.name, { note: about(scan), side: el("p", { textContent: w.looked(when("full", scan.software_at)) }) },
          el("div", { className: "pair" }, scan.software.map(program)))),
        notice,
      ],
    };
  },

  incidents() {
    const list = data.incidents, now = data.generated, took = (i) => (i.end ?? now) - i.start, longest = Math.max(0, ...list.map(took));
    const days = data.services[0].days.map(([start]) => ({
      label: when("riyadh", start), start,
      value: Math.round(sum(list, (i) => Math.max(0, Math.min(i.end ?? now, start + 86400) - Math.max(i.start, start))) / 60),
    }));
    return {
      title: w.pages.incidents, lead: w.leads.incidents,
      content: [
        figures([w.outages, list.length, w.span.month], [w.openNow, list.filter((i) => !i.end).length, "", list.some((i) => !i.end) ? "bad" : null],
          [w.recovery, data.recovery ? short(data.recovery) : w.none, w.recoveryNote], [w.longest, longest ? short(longest) : w.none, list.find((i) => took(i) === longest)?.name],
          [w.downTotal, list.length ? short(sum(list, took)) : w.none, w.span.month]),
        panel(w.downByDay, { note: w.span.month }, chart((box) => columns(box, { items: days.map((d) => ({ ...d, title: `${d.label}: ${d.value} ${w.minutesShort}` })), suffix: w.minutesShort, tone: "alarm", label: w.downByDay, every: 4 }))),
        panel(w.log, {}, log(list, w.noIncidents)),
      ],
    };
  },

  about: () => ({
    title: w.pages.about, lead: w.leads.about,
    content: [
      panel("", {}, el("ol", { className: "steps" }, w.steps.map(([title, text]) => el("li", {}, el("h2", { textContent: title }), el("p", { textContent: text }))))),
      el("div", { className: "halves" }, w.points.map(([title, text]) => panel(title, {}, el("p", { className: "text", textContent: text })))),
    ],
  }),
};

function service(id) {
  const s = data.services.find((x) => x.id === id);
  if (!s) return null;
  const v = s.views[view], c = s.certificate, mine = data.incidents.filter((i) => i.service === s.id);
  return {
    title: s.name, lead: about(s), ranged: true, trail: true, alarm: s.up === false && !s.drill,
    content: [
      figures([w.uptime, percent(v.uptime) || w.none, w.span[view], null, v.uptime == null ? null : ring(v.uptime / 100, v.uptime < 95 ? "bad" : v.uptime < 99 ? "care" : "good")],
        [w.typical, ms(v.typical) || w.none, w.span[view]], [w.slow, ms(v.slow) || w.none, w.span[view]],
        [w.certificateLeft, !c ? w.none : c.valid ? w.days(daysLeft(c)) : why(c.problem), c ? (c.valid ? w.until : w.since)(when("long", c.expires), c.issuer) : "", c && certificateTone(c) !== "good" ? certificateTone(c) : null]),
      panel(w.trend, { side: s.url ? el("a", { className: "more", href: s.url, rel: "noopener nofollow", textContent: w.visit }) : null }, speed([s], 320)),
      s.drill ? null : panel(w.lastThirty, { side: calendarKey() }, el("div", { className: "big-cells" }, calendar(s))),
      el("div", { className: "halves" },
        panel(w.headers, {}, s.headers ? el("ul", { className: "plain" }, Object.entries(s.headers).map(([name, on]) => el("li", {}, el("bdi", { textContent: name }), el("span", { className: on ? "t-good" : "t-care", textContent: on ? w.yes : w.no })))) : el("p", { className: "fine", textContent: w.notRead })),
        s.drill ? null : panel(w.serviceIncidents, {}, log(mine, w.noneHere))),
    ],
  };
}

function program(s) {
  const total = sum(LEVELS, (l) => s.counts[l]), present = LEVELS.filter((l) => s.counts[l]);
  const stack = el("div", { className: "levels", ariaHidden: "true" }, present.map((l) => {
    const part = el("i", { className: l });
    part.style.flexGrow = s.counts[l];
    return part;
  }));
  return el("article", { className: "software" }, el("h3", { textContent: s.name }), el("p", { textContent: w.behind(s.port, s.version) }),
    !s.cpe ? el("p", { textContent: w.noVersion }) : !s.listed ? el("p", { textContent: w.notListed }) : !total ? el("p", { className: "t-good", textContent: w.clean }) : [
      stack, key(present.map((l) => [l, `${s.counts[l]} ${w.levels[l]}`])),
      el("ol", { className: "worst" }, s.worst.map((c) => el("li", {},
        el("span", { className: `points ${c.severity}`, textContent: c.score?.toFixed(1) ?? "?" }),
        el("div", {}, el("a", { href: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}`, rel: "noopener", textContent: c.id }), c.exploited ? el("b", { textContent: w.exploited }) : null),
        el("p", { lang: "en", dir: "ltr", textContent: c.text })))),
    ]);
}

/* The frame around the pages */

const icons = {
  overview: "M3 3h7v9H3zM14 3h7v5h-7zM14 12h7v9h-7zM3 16h7v5H3z", services: "M2 12h4l3-8 5 16 3-8h5",
  security: "M12 3l8 3v6c0 4.500-3.300 7.800-8 9-4.700-1.200-8-4.500-8-9V6zM9 12l2 2 4-4", vulnerabilities: "M8 8a4 4 0 0 1 8 0M7 9h10v5a5 5 0 0 1-10 0zM12 9v10M3 13h4M17 13h4M4 7l3 3M20 7l-3 3M4 20l3.500-3M20 20l-3.500-3",
  incidents: "M12 4l9 16H3zM12 10v4M12 17v.1", about: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 11v5M12 8v.1",
};
function icon(name) {
  const svg = shape("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" });
  svg.append(shape("path", { d: icons[name] }));
  return svg;
}
function route() {
  const [name = "", id] = location.hash.replace(/^#\/?/, "").split("/");
  return { name: name || "overview", id: id && decodeURIComponent(id) };
}

function show() {
  const { name, id } = route();
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  document.documentElement.dataset.theme = theme;
  $("nav").replaceChildren(...Object.keys(pages).map((p) => el("a", { href: p === "overview" ? "#/" : `#/${p}`, "aria-current": p === name ? "page" : null }, icon(p), w.pages[p])));
  const here = $("nav").querySelector("[aria-current]"); // on a phone the menu scrolls sideways
  if (here) $("nav").scrollLeft += here.getBoundingClientRect().left + here.offsetWidth / 2 - innerWidth / 2;
  $("lang").textContent = w.other;
  $("lang").lang = lang === "ar" ? "en" : "ar";
  $("theme").textContent = theme === "dark" ? w.light : w.dark;
  $("code").textContent = w.code;
  $("views").querySelectorAll("button").forEach((b) => { b.textContent = w[b.dataset.view]; b.setAttribute("aria-pressed", b.dataset.view === view); });
  $("foot").replaceChildren(el("p", {}, `${w.builtBy} `, el("a", { href: "https://www.linkedin.com/in/sattam-al-shmlany", textContent: w.author }), `${w.builtWith} ${data?.since ? w.watching(when("day", data.since)) : ""}`));
  if (failed && !data) { $("title").textContent = w.failed; $("lead").textContent = w.reload; $("views").hidden = true; return; }
  if (!data) return;

  drawings = [];
  const page = (Object.hasOwn(pages, name) ? pages[name](id) : null) ?? { title: w.unknown, content: [more("#/", w.home)] };
  $("title").textContent = page.title;
  $("title").classList.toggle("down", Boolean(page.alarm));
  $("lead").textContent = page.lead ?? "";
  $("trail").replaceChildren(...(page.trail ? [more("#/services", w.all)] : []));
  $("views").hidden = !page.ranged;
  document.title = name === "overview" ? "Yaqith: uptime and security monitor" : `${page.title}, Yaqith`;
  $("stale").hidden = !(Date.now() / 1000 - data.checked > 5400);
  $("stale").textContent = data.checked ? w.stale(when("full", data.checked)) : "";
  $("page").replaceChildren(...page.content.flat().filter(Boolean));
  drawings.forEach((draw) => draw());
}

async function load() {
  const reply = await fetch("status.json", { cache: "no-cache" });
  if (!reply.ok) throw new Error(reply.status);
  data = await reply.json();
  show();
}

$("lang").addEventListener("click", () => { lang = lang === "ar" ? "en" : "ar"; w = words[lang]; memory.set("lang", lang); show(); });
$("theme").addEventListener("click", () => { theme = theme === "dark" ? "light" : "dark"; memory.set("theme", theme); show(); });
$("views").addEventListener("click", (event) => {
  const button = event.target.closest("button");
  if (button) { view = button.dataset.view; show(); }
});
addEventListener("hashchange", () => { show(); scrollTo(0, 0); $("title").focus({ preventScroll: true }); });
let resizing, wide = innerWidth;
addEventListener("resize", () => {
  if (innerWidth === wide) return; // a phone's address bar only changes the height
  wide = innerWidth;
  clearTimeout(resizing);
  resizing = setTimeout(() => drawings.forEach((draw) => draw()), 150);
});

show();
load().catch(() => { failed = true; show(); });
setInterval(() => document.hidden || load().catch(() => {}), 300000);
