/**
 * Page wiring. Everything numeric on this page comes from the modules in
 * ../src on the visitor's machine, apart from the vector file, which is a
 * verbatim slice of the NIST ACVP set.
 */

import {
  PARAMS,
  checkDecapsulationKey,
  checkEncapsulationKey,
  decaps,
  decapsInternal,
  encaps,
  encapsInternal,
  keyGen,
  keyGenInternal,
} from '../src/mlkem.js';
import { randomBytes } from '../src/random.js';
import { attackLwe, attackSweep, lweInstance, makeRng } from '../src/lattice.js';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
const short = (bytes, chars = 20) => {
  const h = hex(bytes);
  return `${h.slice(0, chars)}…${h.slice(-6)}`;
};
const fromHex = (s) => Uint8Array.from(s.match(/.{2}/g).map((b) => parseInt(b, 16)));
const ms = (n) => (n < 1 ? n.toFixed(2) : n.toFixed(1));

/* ---------------- reveal on scroll ---------------- */

/*
 * Content is visible by default. Only sections that start below the fold are
 * hidden and then revealed, so a browser without IntersectionObserver, or one
 * that never scrolls, still shows the whole page.
 */
function initReveal() {
  const sections = $$('#handshake, #vectors, #lattice, #build, #notes');
  const fold = window.innerHeight * 0.92;
  const hidden = sections.filter((el) => el.getBoundingClientRect().top > fold);
  hidden.forEach((el) => el.classList.add('reveal'));

  const show = (el) => el.classList.add('in');
  const check = () => {
    for (const el of sections) {
      if (el.classList.contains('reveal') && !el.classList.contains('in') && el.getBoundingClientRect().top < fold) show(el);
    }
  };

  if ('IntersectionObserver' in window) {
    const io = new IntersectionObserver((entries) => {
      for (const entry of entries) if (entry.isIntersecting) show(entry.target);
    }, { rootMargin: '0px 0px -8% 0px' });
    hidden.forEach((el) => io.observe(el));
  }
  window.addEventListener('scroll', check, { passive: true });
  window.addEventListener('resize', check);
  check();
}

/* ---------------- hero figure ---------------- */

function drawHero() {
  const canvas = $('#hero-canvas');
  if (!canvas) return;
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const cssWidth = canvas.clientWidth || 640;
  const cssHeight = Math.round(cssWidth * 0.875);
  canvas.width = cssWidth * dpr;
  canvas.height = cssHeight * dpr;
  canvas.style.height = `${cssHeight}px`;
  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);

  const ink = 'rgba(22,21,15,';
  const accent = '#a6391b';
  const origin = { x: cssWidth * 0.42, y: cssHeight * 0.58 };
  const scale = cssWidth / 640;

  // A deliberately skewed basis: long, nearly parallel vectors. Everything the
  // figure shows is drawn from these two vectors.
  const bad = [{ x: 104 * scale, y: 28 * scale }, { x: 36 * scale, y: 88 * scale }];
  const start = performance.now();

  const latticePoints = (b1, b2) => {
    const pts = [];
    for (let i = -6; i <= 6; i++) {
      for (let j = -6; j <= 6; j++) {
        pts.push({
          x: origin.x + i * b1.x + j * b2.x,
          y: origin.y + i * b1.y + j * b2.y,
        });
      }
    }
    return pts;
  };

  const target = { i: 2, j: -2, noise: { x: 15 * scale, y: -11 * scale } };

  function frame(now) {
    const elapsed = (now - start) / 1000;
    ctx.clearRect(0, 0, cssWidth, cssHeight);

    // graph paper
    ctx.strokeStyle = `${ink}0.06)`;
    ctx.lineWidth = 1;
    const step = 34 * scale;
    for (let x = origin.x % step; x < cssWidth; x += step) {
      ctx.beginPath();
      ctx.moveTo(Math.round(x) + 0.5, 0);
      ctx.lineTo(Math.round(x) + 0.5, cssHeight);
      ctx.stroke();
    }
    for (let y = origin.y % step; y < cssHeight; y += step) {
      ctx.beginPath();
      ctx.moveTo(0, Math.round(y) + 0.5);
      ctx.lineTo(cssWidth, Math.round(y) + 0.5);
      ctx.stroke();
    }

    const b1 = bad[0];
    const b2 = bad[1];
    const points = latticePoints(b1, b2);

    // fundamental cell
    ctx.beginPath();
    ctx.moveTo(origin.x, origin.y);
    ctx.lineTo(origin.x + b1.x, origin.y + b1.y);
    ctx.lineTo(origin.x + b1.x + b2.x, origin.y + b1.y + b2.y);
    ctx.lineTo(origin.x + b2.x, origin.y + b2.y);
    ctx.closePath();
    ctx.fillStyle = `${ink}0.04)`;
    ctx.fill();
    ctx.strokeStyle = `${ink}0.16)`;
    ctx.stroke();

    // lattice points
    for (const p of points) {
      const fade = 1 - Math.min(1, Math.hypot(p.x - origin.x, p.y - origin.y) / (cssWidth * 0.75));
      ctx.beginPath();
      ctx.arc(p.x, p.y, 2.1, 0, Math.PI * 2);
      ctx.fillStyle = `${ink}${(0.3 + fade * 0.5).toFixed(2)})`;
      ctx.fill();
    }

    // target with error
    const tp = {
      x: origin.x + target.i * b1.x + target.j * b2.x + target.noise.x,
      y: origin.y + target.i * b1.y + target.j * b2.y + target.noise.y,
    };
    const pulse = 1 + Math.sin(now / 900) * 0.08;
    ctx.beginPath();
    ctx.arc(tp.x, tp.y, 16 * scale * pulse, 0, Math.PI * 2);
    ctx.fillStyle = 'rgba(166,57,27,0.08)';
    ctx.fill();
    ctx.beginPath();
    ctx.arc(tp.x, tp.y, 3.2, 0, Math.PI * 2);
    ctx.fillStyle = accent;
    ctx.fill();
    ctx.strokeStyle = 'rgba(166,57,27,0.5)';
    ctx.beginPath();
    ctx.moveTo(tp.x - target.noise.x, tp.y - target.noise.y);
    ctx.lineTo(tp.x, tp.y);
    ctx.stroke();

    // basis vectors, drawn in on load
    const drawIn = Math.min(1, elapsed / 1.1);
    const arrow = (vx, vy, colour, alpha, label) => {
      const x2 = origin.x + vx * drawIn;
      const y2 = origin.y + vy * drawIn;
      ctx.beginPath();
      ctx.moveTo(origin.x, origin.y);
      ctx.lineTo(x2, y2);
      ctx.strokeStyle = colour;
      ctx.globalAlpha = alpha;
      ctx.lineWidth = 1.4;
      ctx.stroke();
      const angle = Math.atan2(vy, vx);
      ctx.beginPath();
      ctx.moveTo(x2, y2);
      ctx.lineTo(x2 - 7 * Math.cos(angle - 0.4), y2 - 7 * Math.sin(angle - 0.4));
      ctx.lineTo(x2 - 7 * Math.cos(angle + 0.4), y2 - 7 * Math.sin(angle + 0.4));
      ctx.closePath();
      ctx.fillStyle = colour;
      ctx.fill();
      ctx.globalAlpha = 1;
      if (label && drawIn > 0.95) {
        ctx.font = `${11 * Math.max(scale, 0.8)}px ui-monospace, monospace`;
        ctx.fillStyle = colour;
        ctx.fillText(label, x2 + 6, y2 + 4);
      }
    };

    arrow(b1.x, b1.y, ink + '0.85)', 1, 'b₁');
    arrow(b2.x, b2.y, ink + '0.85)', 1, 'b₂');
    arrow(tp.x - origin.x, tp.y - origin.y, accent, 0.75, 't');

    requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);
}

/* ---------------- handshake ---------------- */

function initHandshake() {
  const button = $('#run-handshake');
  const verdict = $('#handshake-verdict');
  const tamper = $('#tamper');
  const out = (name) => $(`[data-out="${name}"]`);
  let current = null;

  const setStep = (name) => {
    $$('#handshake-steps li').forEach((li) => li.classList.toggle('active', li.dataset.step === name));
  };

  function run() {
    button.disabled = true;
    verdict.textContent = '';
    verdict.className = 'verdict';
    const name = 'ML-KEM-1024';

    setTimeout(() => {
      const t0 = performance.now();
      const { ek, dk } = keyGen(name, randomBytes);
      const keygenMs = performance.now() - t0;
      out('ek').textContent = `${ek.length} B · ${short(ek)}`;
      out('dk').textContent = `${dk.length} B · ${short(dk)}`;
      out('ek').title = hex(ek);
      out('dk').title = hex(dk);
      setStep('keygen');

      setTimeout(() => {
        const t1 = performance.now();
        const { K, c } = encaps(name, ek, randomBytes);
        const encapsMs = performance.now() - t1;
        out('ct').textContent = `${c.length} B · ${short(c)}`;
        out('ct').title = hex(c);
        out('k-bob').textContent = short(K, 32);
        setStep('encaps');
        current = { ek, dk, K, c, keygenMs, encapsMs };

        setTimeout(() => {
          const delivered = Uint8Array.from(c);
          if (tamper.checked) delivered[Math.floor(delivered.length / 2)] ^= 0x01;
          const t2 = performance.now();
          const KAlice = decaps(name, dk, delivered);
          const decapsMs = performance.now() - t2;
          out('k-alice').textContent = short(KAlice, 32);
          setStep('decaps');

          const same = hex(KAlice) === hex(K);
          verdict.textContent = same
            ? `match · keygen ${ms(keygenMs)} ms · encaps ${ms(encapsMs)} ms · decaps ${ms(decapsMs)} ms`
            : `different secret · decaps ${ms(decapsMs)} ms · implicit rejection`;
          verdict.className = `verdict ${same ? 'ok' : 'bad'}`;
          button.disabled = false;
        }, 420);
      }, 420);
    }, 120);
  }

  button.addEventListener('click', run);
  tamper.addEventListener('change', () => {
    if (current) run();
  });
  run();
}

/* ---------------- vectors ---------------- */

function initVectors() {
  const button = $('#run-vectors');
  const clock = $('#vector-clock');
  const progress = $('#vector-progress');
  const verdict = $('#vector-verdict');
  let loaded = null;

  const cells = {};
  $$('#vector-table tbody tr').forEach((row) => {
    cells[row.dataset.group] = Array.from(row.querySelectorAll('td'));
  });

  async function load() {
    if (!loaded) {
      const response = await fetch('./assets/vectors-subset.json');
      loaded = await response.json();
    }
    return loaded;
  }

  function resetTable() {
    for (const group of Object.keys(cells)) {
      cells[group].forEach((cell) => {
        cell.textContent = '—';
        cell.className = '';
      });
    }
  }

  async function run() {
    button.disabled = true;
    verdict.textContent = '';
    verdict.className = 'verdict';
    clock.textContent = 'loading vectors';
    resetTable();

    const data = await load();
    const tally = {};
    const bump = (group, parameterSet, ok) => {
      const key = `${group}|${parameterSet}`;
      tally[key] = tally[key] || { pass: 0, total: 0 };
      tally[key].total++;
      if (ok) tally[key].pass++;
    };
    const cases = [];
    for (const c of data.keyGen) cases.push({ group: 'keyGen', kind: 'keyGen', ...c });
    for (const c of data.encapsulation) cases.push({ group: 'encapsulation', kind: 'encapsulation', ...c });
    for (const c of data.decapsulation) cases.push({ group: 'decapsulation', kind: 'decapsulation', ...c });
    for (const c of data.encapsulationKeyCheck) cases.push({ group: 'encapsulationKeyCheck', kind: 'ekCheck', ...c });
    for (const c of data.decapsulationKeyCheck) cases.push({ group: 'decapsulationKeyCheck', kind: 'dkCheck', ...c });

    clock.textContent = `${cases.length} cases`;
    const started = performance.now();

    for (let i = 0; i < cases.length; i++) {
      const c = cases[i];
      let ok = false;
      if (c.kind === 'keyGen') {
        const { ek, dk } = keyGenInternal(c.parameterSet, fromHex(c.d), fromHex(c.z));
        ok = hex(ek) === c.ek.toLowerCase() && hex(dk) === c.dk.toLowerCase();
      } else if (c.kind === 'encapsulation') {
        const { K, c: ct } = encapsInternal(c.parameterSet, fromHex(c.ek), fromHex(c.m));
        ok = hex(ct) === c.c.toLowerCase() && hex(K) === c.k.toLowerCase();
      } else if (c.kind === 'decapsulation') {
        const K = decapsInternal(c.parameterSet, fromHex(c.dk), fromHex(c.c));
        ok = hex(K) === c.k.toLowerCase();
      } else if (c.kind === 'ekCheck') {
        ok = checkEncapsulationKey(fromHex(c.ek), c.parameterSet) === c.expected;
      } else if (c.kind === 'dkCheck') {
        ok = checkDecapsulationKey(fromHex(c.dk), c.parameterSet) === c.expected;
      }
      bump(c.group, c.parameterSet, ok);
      progress.style.width = `${((i + 1) / cases.length) * 100}%`;

      if (i % 12 === 0) {
        clock.textContent = `${i + 1} / ${cases.length}`;
        await new Promise((resolve) => setTimeout(resolve, 0));
      }
    }

    const elapsed = performance.now() - started;
    const sets = ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024'];
    for (const [group, row] of Object.entries(cells)) {
      sets.forEach((set, index) => {
        const entry = tally[`${group}|${set}`];
        if (!entry) return;
        const cell = row[index];
        cell.textContent = `${entry.pass}/${entry.total}`;
        cell.className = entry.pass === entry.total ? 'ok' : 'bad';
      });
    }

    const all = Object.values(tally);
    const passed = all.reduce((n, t) => n + t.pass, 0);
    const total = all.reduce((n, t) => n + t.total, 0);
    verdict.textContent = `${passed}/${total} passed · ${elapsed.toFixed(0)} ms in this tab`;
    verdict.className = `verdict ${passed === total ? 'ok' : 'bad'}`;
    clock.textContent = `${total} cases`;
    button.disabled = false;
  }

  button.addEventListener('click', run);
}

/* ---------------- attack + sweep ---------------- */

function initLattice() {
  const slider = $('#attack-n');
  const readout = $('#attack-n-value');
  const button = $('#run-attack');
  const result = $('#attack-result');
  const status = $('#attack-status');
  const canvas = $('#sweep-canvas');

  const DIMS = [8, 12, 16, 20, 24, 28, 32];
  let sweep = null;
  let sweepStarted = false;

  slider.addEventListener('input', () => {
    readout.textContent = slider.value;
  });

  function runOne() {
    const n = Number(slider.value);
    button.disabled = true;
    status.textContent = 'reducing';
    const instance = lweInstance({ n, m: n + 8, q: 97, sigma: 1, seed: 900 + n });
    setTimeout(() => {
      const outcome = attackLwe(instance);
      const dimension = 2 * n + 9;
      const rows = [
        ['lattice dimension', String(dimension)],
        ['modulus', '97'],
        ['swaps', outcome.swaps ?? '—'],
        ['time', `${outcome.ms} ms`],
      ];
      result.innerHTML = `
        <p class="headline ${outcome.ok ? 'ok' : 'bad'}">${outcome.ok ? 'secret recovered' : 'secret not found'}</p>
        ${rows.map(([k, v]) => `<div class="row"><span>${k}</span><span>${v}</span></div>`).join('')}
      `;
      status.textContent = outcome.ok ? 'broke it' : 'held';
      button.disabled = false;
    }, 30);
  }

  button.addEventListener('click', runOne);

  function drawSweep() {
    if (!canvas || !sweep) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const cssWidth = canvas.clientWidth || 720;
    const cssHeight = 240;
    canvas.width = cssWidth * dpr;
    canvas.height = cssHeight * dpr;
    canvas.style.height = `${cssHeight}px`;
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssWidth, cssHeight);

    const pad = { left: 44, right: 18, top: 22, bottom: 34 };
    const w = cssWidth - pad.left - pad.right;
    const h = cssHeight - pad.top - pad.bottom;
    const maxMs = Math.max(...sweep.map((r) => r.ms), 10);
    const x = (n) => pad.left + ((n - 6) / (34 - 6)) * w;
    const y = (t) => pad.top + h - (Math.log10(Math.max(t, 1)) / Math.log10(maxMs * 1.4)) * h;

    ctx.strokeStyle = 'rgba(22,21,15,0.12)';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 3; i++) {
      const value = y(Math.pow(maxMs, i / 3));
      ctx.beginPath();
      ctx.moveTo(pad.left, value);
      ctx.lineTo(pad.left + w, value);
      ctx.stroke();
    }

    // the line where LLL stops finding the vector
    const cliff = sweep.find((r) => !r.ok);
    if (cliff) {
      ctx.strokeStyle = 'rgba(166,57,27,0.35)';
      ctx.setLineDash([3, 4]);
      ctx.beginPath();
      ctx.moveTo(x(cliff.n), pad.top);
      ctx.lineTo(x(cliff.n), pad.top + h);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = '#a6391b';
      ctx.font = '10px ui-monospace, monospace';
      ctx.fillText('LLL gives up', x(cliff.n) + 6, pad.top + 10);
    }

    ctx.beginPath();
    sweep.forEach((r, i) => {
      const px = x(r.n);
      const py = y(r.ms);
      if (i === 0) ctx.moveTo(px, py);
      else ctx.lineTo(px, py);
    });
    ctx.strokeStyle = 'rgba(22,21,15,0.35)';
    ctx.stroke();

    for (const r of sweep) {
      ctx.beginPath();
      ctx.arc(x(r.n), y(r.ms), 3.4, 0, Math.PI * 2);
      ctx.fillStyle = r.ok ? '#1d4d46' : '#faf8f1';
      ctx.fill();
      ctx.strokeStyle = r.ok ? '#1d4d46' : '#a6391b';
      ctx.lineWidth = 1.4;
      ctx.stroke();
    }

    ctx.fillStyle = 'rgba(22,21,15,0.5)';
    ctx.font = '10px ui-monospace, monospace';
    ctx.fillText('unknowns', pad.left + w - 44, cssHeight - 8);
    ctx.fillText('time (log)', 6, pad.top - 8);
    for (const r of sweep) ctx.fillText(String(r.n), x(r.n) - 5, cssHeight - 18);
  }

  const startSweep = () => {
    if (sweepStarted) return;
    sweepStarted = true;
    status.textContent = 'measuring';
    setTimeout(() => {
      sweep = attackSweep({ dims: DIMS });
      drawSweep();
      status.textContent = 'idle';
    }, 60);
  };

  if (canvas) {
    const io = new IntersectionObserver((entries) => {
      if (entries.some((e) => e.isIntersecting)) {
        startSweep();
        io.disconnect();
      }
    }, { rootMargin: '200px' });
    io.observe(canvas);
  }

  window.addEventListener('resize', () => {
    if (sweep) drawSweep();
  });
}

/* ---------------- stats and manifest ---------------- */

function initStats() {
  const heroDecaps = $('#hero-decaps');
  if (heroDecaps) {
    try {
      const { ek, dk } = keyGen('ML-KEM-1024', randomBytes);
      const { c } = encaps('ML-KEM-1024', ek, randomBytes);
      const runs = [];
      for (let i = 0; i < 12; i++) {
        const t = performance.now();
        decaps('ML-KEM-1024', dk, c);
        runs.push(performance.now() - t);
      }
      runs.sort((a, b) => a - b);
      heroDecaps.textContent = runs[Math.floor(runs.length / 2)].toFixed(2);
    } catch (err) {
      heroDecaps.textContent = '—';
    }
  }

  fetch('./assets/manifest.json')
    .then((r) => (r.ok ? r.json() : null))
    .then((data) => {
      if (!data) return;
      const rows = $$('#file-table tr');
      rows.forEach((row) => {
        const name = row.querySelector('td')?.textContent.trim();
        const entry = data.files?.[name];
        if (entry) row.querySelectorAll('td')[1].textContent = entry.lines;
      });
    })
    .catch(() => {});
}

/* ---------------- boot ---------------- */

try {
  initReveal();
  drawHero();
  initHandshake();
  initVectors();
  initLattice();
  initStats();
} catch (err) {
  console.error(err);
}
