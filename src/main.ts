import '@fontsource-variable/bricolage-grotesque';
import '@fontsource/jetbrains-mono/400.css';
import './style.css';
import { $, copy, download, fmtBytes, fmtDate, fmtDuration, h } from './dom';
import { OpenError, TooEarlyError, inspect, open, seal, type Payload } from './crypto';
import { MAX_BLOB, QUICKNET, roundAt, roundTime, sha256Hex, type Header } from './format';
import { drandTimelock, verifiedBeacon, type VerifiedBeacon } from './timelock';

const main = $('main');
const reduceMotion = matchMedia('(prefers-reduced-motion: reduce)');
let teardown: Array<() => void> = [];

// ---------- header ticker (local clock, no network) ----------
function tickRound() {
  $('live-round').textContent = roundAt(Date.now()).toLocaleString('en-US');
}
tickRound();
setInterval(tickRound, 1000);

// ---------- router ----------
function route() {
  for (const t of teardown) t();
  teardown = [];
  main.replaceChildren();
  const path = location.pathname.replace(/\/+$/, '') || '/';
  const m = /^\/c\/([A-Za-z0-9_-]{22})$/.exec(path);
  document.querySelectorAll('.top nav a').forEach((a) => a.removeAttribute('aria-current'));
  const cur = document.querySelector(`.top nav a[href="${m ? '/' : path}"]`);
  cur?.setAttribute('aria-current', 'page');
  if (m) capsuleView(m[1]!);
  else if (path === '/open') openView();
  else if (path === '/how') howView();
  else sealView();
  main.focus({ preventScroll: true });
}

document.addEventListener('click', (e) => {
  const a = (e.target as Element).closest('a');
  if (!a || a.target || a.hasAttribute('download') || e.metaKey || e.ctrlKey || e.shiftKey) return;
  const url = new URL(a.href, location.href);
  if (url.origin !== location.origin || url.pathname.startsWith('/api/')) return;
  e.preventDefault();
  history.pushState(null, '', url.pathname + url.hash);
  route();
  scrollTo(0, 0);
});
addEventListener('popstate', route);

// ---------- shared pieces ----------
function errorText(e: unknown): string {
  if (e instanceof OpenError) {
    return {
      need_link_key: 'This capsule needs the key from the full share link (the part after #).',
      need_passphrase: 'This capsule also needs a passphrase.',
      wrong_key: 'The key or passphrase is wrong, or the file was changed.',
      corrupt: 'This is not a valid Roundlock file, or it was damaged.',
    }[e.code];
  }
  if (e instanceof Error) {
    const codes: Record<string, string> = {
      rate_limited: 'Too many uploads from your network this hour. Try later, or seal to a file instead.',
      too_big: `Too big. The limit is ${fmtBytes(MAX_BLOB)}.`,
      round_in_past: 'That time has already passed.',
      lock_too_long: 'Stored capsules can lock for up to 400 days. For longer, seal to a file.',
      passphrase_too_short: 'Use at least 8 characters for the passphrase.',
    };
    return codes[e.message] ?? 'Something went wrong. Check your connection and try again.';
  }
  return 'Something went wrong.';
}

function dial(unlockMs: number, startMs: number): { el: HTMLElement; update(): number } {
  const R = 52;
  const C = 2 * Math.PI * R;
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 120 120');
  svg.setAttribute('aria-hidden', 'true');
  const ticks = document.createElementNS(ns, 'g');
  ticks.setAttribute('class', 'dial-ticks');
  for (let i = 0; i < 60; i++) {
    const l = document.createElementNS(ns, 'line');
    const a = (i / 60) * 2 * Math.PI;
    const r1 = i % 5 === 0 ? 58 : 59.5;
    l.setAttribute('x1', String(60 + Math.sin(a) * r1));
    l.setAttribute('y1', String(60 - Math.cos(a) * r1));
    l.setAttribute('x2', String(60 + Math.sin(a) * 61.5));
    l.setAttribute('y2', String(60 - Math.cos(a) * 61.5));
    ticks.append(l);
  }
  const track = document.createElementNS(ns, 'circle');
  track.setAttribute('class', 'dial-track');
  const arc = document.createElementNS(ns, 'circle');
  arc.setAttribute('class', 'dial-arc');
  for (const c of [track, arc]) {
    c.setAttribute('cx', '60');
    c.setAttribute('cy', '60');
    c.setAttribute('r', String(R));
  }
  arc.setAttribute('stroke-dasharray', String(C));
  arc.setAttribute('transform', 'rotate(-90 60 60)');
  svg.append(ticks, track, arc);
  const time = h('span', { class: 'dial-time mono' });
  const sub = h('span', { class: 'dial-sub' });
  const el = h('div', { class: 'dial', role: 'timer', 'aria-live': 'off' }, svg, h('div', { class: 'dial-face' }, time, sub));
  const update = () => {
    const left = unlockMs - Date.now();
    const total = Math.max(1, unlockMs - startMs);
    const done = Math.min(1, Math.max(0, 1 - left / total));
    arc.setAttribute('stroke-dashoffset', String(C * (1 - done)));
    time.textContent = left > 0 ? fmtDuration(left) : 'open';
    sub.textContent = left > 0 ? 'until unlock' : 'round reached';
    el.classList.toggle('is-open', left <= 0);
    return left;
  };
  update();
  return { el, update };
}

function factRow(label: string, value: Node | string, mono = false): HTMLElement {
  return h('div', { class: 'fact' }, h('dt', {}, label), h('dd', { class: mono ? 'mono wrap' : '' }, value));
}

function beaconCard(b: VerifiedBeacon): HTMLElement {
  return h(
    'details',
    { class: 'proof' },
    h('summary', {}, h('span', { class: 'ok-mark', 'aria-hidden': 'true' }, '✓'), ` Beacon for round ${b.round.toLocaleString('en-US')} verified in this browser`),
    h(
      'dl',
      { class: 'facts' },
      factRow('Chain', `quicknet ${QUICKNET.hash}`, true),
      factRow('BLS signature', b.signature, true),
      factRow('Randomness', b.randomness, true),
      factRow('Fetched from', b.relay, true),
    ),
    h('p', { class: 'hint' }, 'The signature was checked against the pinned League of Entropy public key with BLS12-381. A relay that lied would fail this check, so the relay itself does not need to be trusted.'),
  );
}

function showPayload(p: Payload, into: HTMLElement): void {
  if (p.kind === 'text') {
    const text = new TextDecoder().decode(p.data);
    const btn = h('button', { class: 'btn ghost', type: 'button' }, 'Copy text');
    btn.addEventListener('click', () => copy(text, btn));
    into.append(h('div', { class: 'reveal' }, h('pre', { class: 'reveal-text' }, text), h('div', { class: 'row' }, btn)));
    return;
  }
  const dl = h('button', { class: 'btn', type: 'button' }, `Download ${p.name}`);
  dl.addEventListener('click', () => download(p.data, p.name, p.type));
  const box = h('div', { class: 'reveal' }, h('p', {}, h('b', {}, p.name), ` · ${fmtBytes(p.data.length)} · ${p.type}`), h('div', { class: 'row' }, dl));
  if (/^image\/(png|jpeg|webp|gif)$/.test(p.type)) {
    const url = URL.createObjectURL(new Blob([p.data as BlobPart], { type: p.type }));
    teardown.push(() => URL.revokeObjectURL(url));
    box.prepend(h('img', { class: 'reveal-img', src: url, alt: p.name }));
  }
  into.append(box);
}

/** Wait for the round, then open. Re-tries every 3 s while drand says "too early". */
function opener(blob: Uint8Array, header: Header, out: HTMLElement, linkKey?: string): void {
  const status = h('p', { class: 'status', role: 'status' });
  out.append(status);
  let passphrase: string | undefined;
  let stopped = false;
  let timer = 0;
  teardown.push(() => {
    stopped = true;
    clearTimeout(timer);
  });

  const attempt = async () => {
    if (stopped) return;
    const left = roundTime(header.round) - Date.now();
    if (left > 0) {
      status.textContent = 'Locked. It will open here on its own when the round lands. You can close this tab and come back.';
      timer = window.setTimeout(attempt, Math.min(left + 1200, 60_000));
      return;
    }
    status.textContent = 'Fetching the drand beacon and verifying it…';
    try {
      const p = await open(blob, drandTimelock, { ...(linkKey ? { linkKey } : {}), ...(passphrase ? { passphrase } : {}) });
      if (stopped) return;
      status.textContent = 'Opened.';
      showPayload(p, out);
      verifiedBeacon(header.round)
        .then((b) => !stopped && out.append(beaconCard(b)))
        .catch(() => undefined);
    } catch (e) {
      if (stopped) return;
      if (e instanceof TooEarlyError) {
        status.textContent = 'The round is due but drand has not published it yet. Retrying…';
        timer = window.setTimeout(attempt, 3000);
      } else if (e instanceof OpenError && (e.code === 'need_passphrase' || (e.code === 'wrong_key' && header.pass && passphrase))) {
        status.textContent = e.code === 'wrong_key' ? 'Wrong passphrase (or the file was changed). Try again.' : 'The time lock is open. This capsule also needs its passphrase.';
        askPassphrase((pw) => {
          passphrase = pw;
          void attempt();
        });
      } else if (e instanceof OpenError) {
        status.textContent = errorText(e);
      } else {
        status.textContent = 'Could not reach drand. Retrying in 10 s…';
        timer = window.setTimeout(attempt, 10_000);
      }
    }
  };

  const askPassphrase = (cb: (pw: string) => void) => {
    out.querySelector('.pass-form')?.remove();
    const input = h('input', { type: 'password', id: 'pw', autocomplete: 'off', required: true, minlength: 8 });
    const form = h(
      'form',
      { class: 'pass-form row' },
      h('label', { for: 'pw', class: 'sr' }, 'Passphrase'),
      input,
      h('button', { class: 'btn', type: 'submit' }, 'Unlock'),
    );
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      form.remove();
      status.textContent = 'Deriving the key (this takes a second)…';
      cb(input.value);
    });
    out.append(form);
    input.focus();
  };

  void attempt();
}

function lockedHeader(header: Header, sha: string, extra: HTMLElement[] = [], startMs?: number): HTMLElement {
  const unlock = roundTime(header.round);
  const d = dial(unlock, startMs ?? Math.min(Date.now(), unlock) - 1);
  const iv = setInterval(() => d.update() <= 0 && clearInterval(iv), reduceMotion.matches ? 1000 : 250);
  teardown.push(() => clearInterval(iv));
  const locks = ['time'];
  if (header.link) locks.push('link key');
  if (header.pass) locks.push('passphrase');
  return h(
    'section',
    { class: 'capsule' },
    d.el,
    h(
      'dl',
      { class: 'facts' },
      ...extra,
      factRow('Opens', `${fmtDate(unlock)}`),
      factRow('drand round', header.round.toLocaleString('en-US'), true),
      factRow('Locks', locks.join(' + ')),
      factRow('SHA-256', sha, true),
    ),
  );
}

// ---------- seal ----------
function sealView(): void {
  document.title = 'Roundlock · seal it until a time';
  let kind: 'text' | 'file' = 'text';
  let file: File | null = null;

  const intro = h(
    'section',
    { class: 'intro' },
    h('h1', {}, 'Seal it until a time.', h('br'), h('span', { class: 'dim' }, 'Not even you can open it early.')),
    h(
      'p',
      { class: 'lede' },
      'Roundlock encrypts a message or file to a future round of drand, the public randomness beacon run by the League of Entropy. The key does not exist anywhere until that round is published. Then it opens on its own.',
    ),
  );

  // what
  const tabText = h('button', { type: 'button', role: 'tab', 'aria-selected': 'true', class: 'seg' }, 'Message');
  const tabFile = h('button', { type: 'button', role: 'tab', 'aria-selected': 'false', class: 'seg' }, 'File');
  const textarea = h('textarea', { id: 'msg', rows: 6, maxlength: 200000, placeholder: 'What should stay locked?', 'aria-label': 'Message' });
  const fileInput = h('input', { type: 'file', id: 'file', class: 'sr' });
  const fileName = h('span', { class: 'drop-name' }, 'Drop a file here or choose one');
  const drop = h(
    'label',
    { class: 'drop', for: 'file', hidden: true },
    fileInput,
    h('span', { class: 'drop-icon', 'aria-hidden': 'true' }, '⇣'),
    fileName,
    h('span', { class: 'hint' }, `Up to ${fmtBytes(MAX_BLOB - 64 * 1024)}. Encrypted here before upload.`),
  );
  const setKind = (k: 'text' | 'file') => {
    kind = k;
    tabText.setAttribute('aria-selected', String(k === 'text'));
    tabFile.setAttribute('aria-selected', String(k === 'file'));
    textarea.hidden = k !== 'text';
    drop.hidden = k !== 'file';
  };
  tabText.addEventListener('click', () => setKind('text'));
  tabFile.addEventListener('click', () => setKind('file'));
  const pickFile = (f: File | undefined) => {
    if (!f) return;
    file = f;
    fileName.textContent = `${f.name} · ${fmtBytes(f.size)}`;
  };
  fileInput.addEventListener('change', () => pickFile(fileInput.files?.[0]));
  drop.addEventListener('dragover', (e) => {
    e.preventDefault();
    drop.classList.add('over');
  });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => {
    e.preventDefault();
    drop.classList.remove('over');
    pickFile(e.dataTransfer?.files[0]);
  });

  // when
  const when = h('input', { type: 'datetime-local', id: 'when', required: true });
  const whenInfo = h('p', { class: 'hint mono', id: 'when-info', 'aria-live': 'polite' });
  const toLocal = (ms: number) => {
    const d = new Date(ms);
    d.setSeconds(0, 0);
    return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  };
  const presets: Array<[string, number]> = [
    ['2 min', 2 * 60e3],
    ['1 hour', 3600e3],
    ['1 day', 86400e3],
    ['1 week', 7 * 86400e3],
    ['30 days', 30 * 86400e3],
  ];
  const targetMs = () => new Date(when.value).getTime();
  const refreshWhen = () => {
    const t = targetMs();
    if (!when.value || Number.isNaN(t)) {
      whenInfo.textContent = '';
      return;
    }
    const left = t - Date.now();
    whenInfo.textContent = left <= 0 ? 'That time has passed.' : `round ${roundAt(t).toLocaleString('en-US')} · in ${fmtDuration(left)}`;
  };
  when.addEventListener('input', refreshWhen);
  const presetRow = h(
    'div',
    { class: 'chips' },
    ...presets.map(([label, ms]) => {
      const b = h('button', { type: 'button', class: 'chip' }, label);
      b.addEventListener('click', () => {
        when.value = toLocal(Date.now() + ms + (ms < 3600e3 ? 60e3 : 0));
        refreshWhen();
      });
      return b;
    }),
  );
  when.value = toLocal(Date.now() + 3600e3);
  refreshWhen();
  const whenIv = setInterval(refreshWhen, 1000);
  teardown.push(() => clearInterval(whenIv));

  // who
  const mode = (v: string, title: string, desc: string, checked = false) =>
    h(
      'label',
      { class: 'opt' },
      h('input', { type: 'radio', name: 'mode', value: v, checked }),
      h('span', { class: 'opt-body' }, h('b', {}, title), h('span', { class: 'hint' }, desc)),
    );
  const modes = h(
    'fieldset',
    { class: 'opts' },
    h('legend', {}, 'Who can open it'),
    mode('link', 'Anyone with the link', 'A second key lives only in the link, after the #. The server never sees it.', true),
    mode('public', 'Public commitment', 'Anyone can see the hash and the countdown now, and read it at the time. Cannot be deleted. Good for coordinated disclosure, predictions and sealed bids.'),
    mode('file', 'Only as a file', 'Nothing is uploaded. You get a .rlk file that opens at the time in any copy of Roundlock. The code is open, so you can host your own.'),
  );
  const title = h('input', { type: 'text', id: 'title', maxlength: 120, placeholder: 'e.g. Patch details for issue #212' });
  const titleRow = h('div', { class: 'field', hidden: true }, h('label', { for: 'title' }, 'Public label ', h('span', { class: 'dim' }, '(optional, visible now)')), title);
  const pass = h('input', { type: 'password', id: 'pass', autocomplete: 'new-password', minlength: 8, placeholder: 'Leave empty for none' });
  const passRow = h(
    'div',
    { class: 'field' },
    h('label', { for: 'pass' }, 'Passphrase ', h('span', { class: 'dim' }, '(optional second lock)')),
    pass,
    h('p', { class: 'hint' }, 'Even after the time comes, the reader also needs this. Share it another way. There is no reset.'),
  );
  modes.addEventListener('change', () => {
    const m = selectedMode();
    titleRow.hidden = m !== 'public';
    passRow.hidden = m === 'public';
  });
  const selectedMode = () => (modes.querySelector('input:checked') as HTMLInputElement).value as 'link' | 'public' | 'file';

  const err = h('p', { class: 'error', role: 'alert' });
  const go = h('button', { class: 'btn big', type: 'submit' }, 'Seal');
  const result = h('div', { class: 'result', 'aria-live': 'polite' });

  const form = h(
    'form',
    { class: 'card seal', novalidate: true },
    h('div', { class: 'step' }, h('span', { class: 'step-n mono' }, '01'), h('div', { class: 'seg-row', role: 'tablist', 'aria-label': 'What to seal' }, tabText, tabFile)),
    textarea,
    drop,
    h(
      'div',
      { class: 'step' },
      h('span', { class: 'step-n mono' }, '02'),
      h('div', { class: 'field grow' }, h('label', { for: 'when' }, 'Opens at ', h('span', { class: 'dim' }, `(your time, ${Intl.DateTimeFormat().resolvedOptions().timeZone})`)), when, presetRow, whenInfo),
    ),
    h('div', { class: 'step' }, h('span', { class: 'step-n mono' }, '03'), h('div', { class: 'grow' }, modes, titleRow, passRow)),
    err,
    go,
  );

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    err.textContent = '';
    result.replaceChildren();
    const m = selectedMode();
    let payload: Payload;
    if (kind === 'text') {
      if (!textarea.value.trim()) return void (err.textContent = 'Write something to seal.');
      payload = { kind: 'text', name: 'message.txt', type: 'text/plain', data: new TextEncoder().encode(textarea.value) };
    } else {
      if (!file) return void (err.textContent = 'Choose a file.');
      if (file.size > MAX_BLOB - 64 * 1024) return void (err.textContent = errorText(new Error('too_big')));
      payload = { kind: 'file', name: file.name, type: file.type || 'application/octet-stream', data: new Uint8Array(await file.arrayBuffer()) };
    }
    const t = targetMs();
    if (Number.isNaN(t) || t <= Date.now() + 5000) return void (err.textContent = 'Pick a time in the future.');
    if (m !== 'file' && t - Date.now() > 400 * 86400e3) return void (err.textContent = errorText(new Error('lock_too_long')));
    const pw = m !== 'public' && pass.value ? pass.value : undefined;
    if (pw !== undefined && pw.length < 8) return void (err.textContent = errorText(new Error('passphrase_too_short')));

    go.disabled = true;
    go.textContent = 'Sealing…';
    try {
      const round = roundAt(t);
      const sealed = await seal(payload, { round, link: m === 'link', ...(pw ? { passphrase: pw } : {}) }, drandTimelock);
      const sha = await sha256Hex(sealed.blob);
      if (m === 'file') {
        download(sealed.blob, `roundlock-r${round}.rlk`, 'application/octet-stream');
        result.append(fileResult(sealed.header, sha));
      } else {
        const res = await fetch('/api/capsules', {
          method: 'POST',
          body: sealed.blob as BodyInit,
          headers: {
            'Content-Type': 'application/octet-stream',
            ...(m === 'public' ? { 'X-Roundlock-Public': '1' } : {}),
            ...(m === 'public' && title.value.trim() ? { 'X-Roundlock-Title': encodeURIComponent(title.value.trim()) } : {}),
          },
        });
        const body = (await res.json()) as { id?: string; deleteToken?: string; sha256?: string; error?: string };
        if (!res.ok || !body.id) throw new Error(body.error ?? 'upload_failed');
        if (body.sha256 !== sha) throw new Error('hash_mismatch');
        result.append(linkResult(body.id, sealed, sha, m === 'public', body.deleteToken));
      }
      form.reset();
      file = null;
      fileName.textContent = 'Drop a file here or choose one';
      when.value = toLocal(Date.now() + 3600e3);
      refreshWhen();
      result.scrollIntoView({ behavior: reduceMotion.matches ? 'auto' : 'smooth', block: 'start' });
    } catch (e2) {
      err.textContent = errorText(e2);
    } finally {
      go.disabled = false;
      go.textContent = 'Seal';
    }
  });

  main.append(intro, form, result, howShort());
}

function linkResult(id: string, sealed: { header: Header; linkKey?: string }, sha: string, isPublic: boolean, deleteToken?: string): HTMLElement {
  const url = `${location.origin}/c/${id}${sealed.linkKey ? `#k=${sealed.linkKey}` : ''}`;
  const copyBtn = h('button', { class: 'btn', type: 'button' }, 'Copy link');
  copyBtn.addEventListener('click', () => copy(url, copyBtn));
  const box = h(
    'section',
    { class: 'card done' },
    h('h2', {}, isPublic ? 'Commitment published' : 'Sealed'),
    h('p', {}, `Opens ${fmtDate(roundTime(sealed.header.round))} (round ${sealed.header.round.toLocaleString('en-US')}).`),
    h('div', { class: 'linkbox' }, h('input', { type: 'text', readonly: true, value: url, 'aria-label': 'Share link', class: 'mono' }), copyBtn),
    h(
      'p',
      { class: 'hint' },
      isPublic
        ? 'Post this link wherever you want proof that you committed to this content now. The hash below is fixed; anyone can check it.'
        : 'Keep the whole link, including everything after #. Without it the capsule cannot be opened, even after the time. Roundlock cannot recover it.',
    ),
    h('dl', { class: 'facts' }, factRow('SHA-256', sha, true)),
  );
  if (deleteToken) {
    const delBtn = h('button', { class: 'btn ghost danger', type: 'button' }, 'Delete it now');
    delBtn.addEventListener('click', async () => {
      if (!confirm('Delete this capsule from the server? The link will stop working.')) return;
      const r = await fetch(`/api/capsules/${id}`, { method: 'DELETE', headers: { 'X-Roundlock-Delete': deleteToken } });
      delBtn.textContent = r.ok ? 'Deleted' : 'Could not delete';
      delBtn.disabled = true;
    });
    box.append(h('p', { class: 'hint' }, 'This tab is the only place you can delete it from. Copying the link does not give that power.'), delBtn);
  }
  return box;
}

function fileResult(header: Header, sha: string): HTMLElement {
  return h(
    'section',
    { class: 'card done' },
    h('h2', {}, 'Sealed to a file'),
    h('p', {}, `Your browser downloaded roundlock-r${header.round}.rlk. It opens ${fmtDate(roundTime(header.round))}. Nothing was uploaded.`),
    h('p', { class: 'hint' }, 'Open it at roundlock.pages.dev/open, or in your own copy of Roundlock. The time key inside is a standard tlock (age) capsule and the format is documented, so it does not depend on this server.'),
    h('dl', { class: 'facts' }, factRow('SHA-256', sha, true)),
  );
}

// ---------- capsule page ----------
async function capsuleView(id: string): Promise<void> {
  document.title = 'Roundlock · capsule';
  const linkKey = new URLSearchParams(location.hash.slice(1)).get('k') ?? undefined;
  const wrap = h('div', { class: 'card' }, h('p', { class: 'status' }, 'Loading…'));
  main.append(wrap);
  try {
    const metaRes = await fetch(`/api/capsules/${id}`);
    if (metaRes.status === 404) {
      wrap.replaceChildren(h('h1', {}, 'Not found'), h('p', {}, 'This capsule does not exist, was deleted, or expired (capsules are kept 30 days after they open).'));
      return;
    }
    const meta = (await metaRes.json()) as { round: number; sha256: string; size: number; createdAt: number; public: boolean; title: string | null; expiresAt: number };
    const blobRes = await fetch(`/api/capsules/${id}/blob`);
    const blob = new Uint8Array(await blobRes.arrayBuffer());
    const sha = await sha256Hex(blob);
    const header = inspect(blob);
    if (sha !== meta.sha256 || header.round !== meta.round) throw new Error('hash_mismatch');
    const out = h('div', { class: 'out' });
    const dlBtn = h('button', { class: 'btn ghost', type: 'button' }, 'Download .rlk');
    dlBtn.addEventListener('click', () => download(blob, `roundlock-${id}.rlk`, 'application/octet-stream'));
    wrap.replaceChildren(
      h('p', { class: 'kicker mono' }, meta.public ? 'public commitment' : 'sealed capsule'),
      h('h1', { class: 'cap-title' }, meta.title ?? (meta.public ? 'Untitled commitment' : 'Something is sealed here')),
      lockedHeader(header, sha, [factRow('Created', fmtDate(meta.createdAt * 1000)), factRow('Size', fmtBytes(meta.size))], meta.createdAt * 1000),
      h('p', { class: 'hint' }, 'The SHA-256 above was computed in this browser from the downloaded ciphertext and matches what the server recorded at creation. ', dlBtn),
      out,
    );
    if (header.link && !linkKey) {
      out.append(h('p', { class: 'status' }, 'This link is missing its key (the part after #). Ask the sender for the full link.'));
      return;
    }
    opener(blob, header, out, linkKey);
  } catch (e) {
    wrap.replaceChildren(h('h1', {}, 'Could not load'), h('p', {}, e instanceof Error && e.message === 'hash_mismatch' ? 'The server returned data that does not match its own record. Do not trust it.' : errorText(e)));
  }
}

// ---------- open a local file ----------
function openView(): void {
  document.title = 'Roundlock · open a file';
  const input = h('input', { type: 'file', id: 'rlk', accept: '.rlk,application/octet-stream', class: 'sr' });
  const label = h('label', { class: 'drop', for: 'rlk' }, input, h('span', { class: 'drop-icon', 'aria-hidden': 'true' }, '⇡'), h('span', { class: 'drop-name' }, 'Drop a .rlk file or choose one'), h('span', { class: 'hint' }, 'It stays on your device.'));
  const out = h('div');
  const load = async (f: File | undefined) => {
    if (!f) return;
    for (const t of teardown) t();
    teardown = [];
    out.replaceChildren();
    if (f.size > MAX_BLOB + 1024) return void out.append(h('p', { class: 'error' }, errorText(new Error('too_big'))));
    const blob = new Uint8Array(await f.arrayBuffer());
    let header: Header;
    try {
      header = inspect(blob);
    } catch {
      return void out.append(h('p', { class: 'error' }, errorText(new OpenError('corrupt'))));
    }
    const sha = await sha256Hex(blob);
    const res = h('div', { class: 'out' });
    out.append(lockedHeader(header, sha), res);
    if (header.link) {
      const k = h('input', { type: 'text', id: 'lk', class: 'mono', placeholder: 'Paste the link or just the key', autocomplete: 'off' });
      const form = h('form', { class: 'row pass-form' }, h('label', { for: 'lk', class: 'sr' }, 'Link key'), k, h('button', { class: 'btn', type: 'submit' }, 'Use key'));
      form.addEventListener('submit', (ev) => {
        ev.preventDefault();
        const v = k.value.trim();
        const key = v.includes('#') ? (new URLSearchParams(v.split('#')[1]).get('k') ?? '') : v;
        form.remove();
        opener(blob, header, res, key);
      });
      res.append(h('p', { class: 'status' }, 'This file was sealed with a link key. Paste the share link (or the key after #k=).'), form);
    } else {
      opener(blob, header, res);
    }
  };
  input.addEventListener('change', () => load(input.files?.[0]));
  label.addEventListener('dragover', (e) => {
    e.preventDefault();
    label.classList.add('over');
  });
  label.addEventListener('dragleave', () => label.classList.remove('over'));
  label.addEventListener('drop', (e) => {
    e.preventDefault();
    label.classList.remove('over');
    void load(e.dataTransfer?.files[0]);
  });
  main.append(h('section', { class: 'intro' }, h('h1', {}, 'Open a sealed file'), h('p', { class: 'lede' }, 'Pick a .rlk file. If its time has come, it opens here. If not, you get a countdown and it opens on its own.')), h('div', { class: 'card' }, label, out));
}

// ---------- how ----------
function howShort(): HTMLElement {
  return h(
    'section',
    { class: 'how-short' },
    h('div', {}, h('h3', {}, 'Nobody holds the key'), h('p', {}, 'Your data is encrypted with a key that is itself locked to a future drand round. The key to that lock is the round\u2019s signature, which a threshold of League of Entropy members only produce at that time.')),
    h('div', {}, h('h3', {}, 'The server is blind'), h('p', {}, 'Encryption happens in this tab. Roundlock stores ciphertext and its hash, never keys. Even a fully compromised server cannot open anything early.')),
    h('div', {}, h('h3', {}, 'You can check it'), h('p', {}, 'When a capsule opens, the drand beacon is verified in your browser against the pinned public key, and the ciphertext hash is recomputed. ', h('a', { href: '/how' }, 'Read the threat model'))),
  );
}

function howView(): void {
  document.title = 'Roundlock · how it works';
  const sec = (t: string, ...ps: Array<Node | string>) => h('section', { class: 'prose-sec' }, h('h2', {}, t), ...ps.map((p) => (typeof p === 'string' ? h('p', {}, p) : p)));
  const li = (...items: string[]) => h('ul', {}, ...items.map((i) => h('li', {}, i)));
  main.append(
    h(
      'article',
      { class: 'prose' },
      h('h1', {}, 'How Roundlock works'),
      h('p', { class: 'lede' }, 'And what it does not protect you from.'),
      sec(
        'The idea',
        'drand quicknet publishes a new BLS signature every 3 seconds, one per numbered round. The signature for round N is made jointly by League of Entropy members using threshold cryptography, and nobody can compute it before enough of them sign at that time. Identity-based encryption (tlock) lets anyone encrypt to "the signature of round N" today, using only the chain\u2019s public key. Decryption needs that signature, so it is impossible until the round is published.',
      ),
      sec(
        'What happens when you seal',
        h(
          'ol',
          {},
          h('li', {}, 'Your browser makes a random 256-bit time key and tlock-encrypts it to the round for your chosen time (the "capsule", a standard age file).'),
          h('li', {}, 'Optional: a second random 256-bit key for the share link, and a passphrase run through PBKDF2-SHA256 with 600,000 iterations.'),
          h('li', {}, 'All keys go through HKDF-SHA256, bound to the version, chain and round, to make one AES-256-GCM key.'),
          h('li', {}, 'Your content is padded to a size bucket and encrypted once. The header (round, flags, salt, capsule) is authenticated as additional data, so editing it breaks decryption.'),
          h('li', {}, 'Only the result is uploaded. The link key stays after the # in the URL, which browsers never send to servers.'),
        ),
      ),
      sec(
        'Threat model',
        h('h3', {}, 'You must trust'),
        li(
          'The League of Entropy threshold. If enough drand members colluded, they could compute a future signature early and open capsules before time. That is the core assumption of all drand timelock.',
          'drand keeps running. If the network stopped for good, capsules for rounds that were never published could never be opened.',
          'The code your browser loads from this site. A malicious version could leak your plaintext while sealing. The source is public, but a web app cannot fully remove this trust. For high-stakes use, run it yourself.',
          'Your device. Malware on it sees what you type.',
        ),
        h('h3', {}, 'You do not need to trust'),
        li(
          'The Roundlock server. It never has keys. Taking over the server, the database or the Cloudflare account does not let anyone open a capsule early. The worst it can do is delete or withhold your ciphertext.',
          'drand relays. Every beacon is BLS-verified in the browser against the pinned quicknet public key, so a relay cannot fake a round.',
        ),
        h('h3', {}, 'Limits'),
        li(
          'Quantum computers. tlock uses BLS12-381 pairings, which a large quantum computer could break. Anything that must stay secret for decades against that threat should not rely on this.',
          'Metadata. The server sees the unlock round, the padded size, upload time, and (for a moment) your IP, which is hashed with a secret for rate limiting and never stored raw. Public commitments show their label and hash to everyone.',
          'Time is not secrecy after the round. Once a round is published, anyone with the ciphertext and the other keys can open it. A public commitment is readable by everyone at that time, by design.',
          'Deletion. Private capsules can be deleted by their creator (from the tab that made them) and expire 30 days after unlock. Public commitments cannot be deleted early, but they also expire 30 days after opening. Keep the .rlk file if you need it longer.',
          'Lost keys. If you lose the link key or passphrase, nobody can help.',
        ),
      ),
      sec(
        'Public commitments',
        'For coordinated vulnerability disclosure, sealed predictions or bids: the SHA-256 of the sealed file and its unlock round are visible from the moment you publish. When the round lands, anyone can open it and check that the hash matches. You cannot swap the content afterwards, and you cannot delete it before it opens.',
      ),
      sec(
        'Prior art',
        'Roundlock is not the first tool for this. drand\u2019s own Timevault and timelock.dev do drand timelock encryption in the browser, and the tlock libraries are by the drand team. Roundlock builds on tlock-js and adds files, public commitments, an optional second lock, and in-browser beacon verification.',
      ),
    ),
  );
}

route();
