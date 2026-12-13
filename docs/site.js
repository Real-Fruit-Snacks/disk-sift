(() => {
'use strict';

const $ = selector => document.querySelector(selector);
const root = document.documentElement;
const themeButton = $('#theme');
const reduced = matchMedia('(prefers-reduced-motion: reduce)');

function setTheme(name) {
  root.dataset.theme = name;
  $('[name=color-scheme]').content = name;
  $('[name=theme-color]').content = name === 'light' ? '#F5F7F9' : '#050507';
  themeButton.ariaLabel = themeButton.title = name === 'light' ? 'Use dark theme' : 'Use light theme';
}
themeButton.addEventListener('click', async () => {
  const next = root.dataset.theme === 'dark' ? 'light' : 'dark';
  try {
    localStorage.setItem('rfs-theme', next);
    localStorage.setItem('color-scheme', next);
  } catch {}
  if (reduced.matches || !document.startViewTransition) return setTheme(next);
  const rect = themeButton.getBoundingClientRect();
  const x = rect.left + rect.width / 2, y = rect.top + rect.height / 2;
  const radius = Math.ceil(Math.hypot(Math.max(x, innerWidth-x), Math.max(y, innerHeight-y)));
  const transition = document.startViewTransition(() => setTheme(next));
  try {
    await transition.ready;
    root.animate({clipPath: [0,radius].map(r => `circle(${r}px at ${x}px ${y}px)`)},
      {duration: 440, easing: 'ease-out', pseudoElement: '::view-transition-new(root)'});
  } catch { /* A second click can supersede the transition. */ }
});
window.addEventListener('storage', e => {
  if (['rfs-theme','color-scheme'].includes(e.key) && ['light','dark'].includes(e.newValue)
      && root.dataset.theme !== e.newValue) setTheme(e.newValue);
});
setTheme(root.dataset.theme);

function group(attribute, select) {
  const buttons = Array.from(document.querySelectorAll(`[data-${attribute}]`));
  function activate(current) {
    for (const b of buttons) b.setAttribute('aria-pressed', String(b === current));
    select(current.dataset[attribute]);
  }
  for (const [index, b] of buttons.entries()) {
    b.addEventListener('click', () => activate(b));
    b.addEventListener('keydown', event => {
      const target = {
        ArrowRight: (index + 1) % buttons.length,
        ArrowDown: (index + 1) % buttons.length,
        ArrowLeft: (index + buttons.length - 1) % buttons.length,
        ArrowUp: (index + buttons.length - 1) % buttons.length,
        Home: 0, End: buttons.length - 1,
      }[event.key];
      if (target === undefined) return;
      event.preventDefault();
      buttons[target].focus();
      activate(buttons[target]);
    });
  }
}

const examples = {
  Users: {
    files: {Videos: 92, Photos: 40, Downloads: 28},
    note: 'Start with large videos. Check for duplicate copies before recycling one.',
  },
  Applications: {
    files: {Games: 76, Editors: 26, 'Other apps': 18},
    note: 'Open Apps and sort by last use. Uninstall an app through its own uninstaller.',
  },
  Projects: {
    files: {'Build output': 32, Dependencies: 18, Source: 10},
    note: 'Review build output separately from source files. Keep anything you can’t rebuild.',
  },
  System: {
    files: {Windows: 28, Updates: 6, Logs: 2},
    note: 'Leave system files in place. Check Windows storage settings for cleanup options.',
  },
  Other: {
    files: {Backups: 15, Archives: 6, 'Disk images': 3},
    note: 'Compare older backups before recycling an archive. Keep a working recovery copy.',
  },
};
group('tile', name => {
  const {files, note} = examples[name];
  const size = Object.values(files).reduce((sum, value) => sum + value, 0);
  $('#tile-name').textContent = name;
  $('#tile-size').textContent = `${size} GB · ${size / 4}% of used space`;
  $('#tile-list').replaceChildren(...Object.entries(files).map(([key, value]) => {
    const pair = document.createElement('div');
    const dt = document.createElement('dt');
    const dd = document.createElement('dd');
    dt.textContent = key;
    dd.textContent = `${value} GB`;
    pair.append(dt, dd);
    return pair;
  }));
  $('#tile-note').textContent = note;
});
const fields = ['#method', '#mode-scan', '#mode-links', '#mode-scope'].map($);
const modes = {
  standard: fields.map(item => item.textContent),
  admin: [
    'Administrator access',
    'On a supported NTFS drive, Disk Sift can read the master file table directly. Other locations use a directory scan.',
    'The NTFS table identifies files with multiple names. Disk Sift can count the space those files use only once.',
    'You can also review Windows temp and update caches. Protected paths stay off limits and changes still need confirmation.',
  ],
};
group('mode', mode => fields.forEach((el, i) => { el.textContent = modes[mode][i]; }));
const rows = Array.from(document.querySelectorAll('#rules-body tr'));
group('risk', filter => {
  for (const row of rows) row.hidden = !(filter === 'all' || row.dataset.kind === filter);
  $('#rule-count').textContent = rows.filter(row => !row.hidden).length + ' examples';
});

const commands = {
  scan: [$('#sample-code').textContent, $('#command-note').textContent],
  compare: [
    '.\\disk-sift-cli.exe history "C:\\Projects"\n.\\disk-sift-cli.exe diff "C:\\Projects"',
    'Use a folder with two saved scans. To keep a scan for comparison, add --save to the scan command.',
  ],
  dupes: [
    '.\\disk-sift-cli.exe dupes "C:\\Projects" --min-mb 25',
    'Replace C:\\Projects with your folder. This checks for matching files of at least 25 MB without removing anything.',
  ],
  build: [
    'git clone https://github.com/Real-Fruit-Snacks/disk-sift.git\ncd disk-sift\ncargo build --locked --release\n.\\target\\release\\disk-sift.exe',
    'Build on Windows with stable Rust and the MSVC build tools. Both programs appear in target\\release.',
  ],
};
let example = 'scan';
let feedback;
const copyButton = $('#copy-code');
const copyLabel = copyButton.querySelector('span');
group('command', name => {
  example = name;
  clearTimeout(feedback);
  copyLabel.textContent = 'Copy';
  $('#copy-result').textContent = '';
  const [source, note] = commands[name];
  const parts = source.split(/("[^"]+"|--[\w-]+|\b\d+\b|(?:^|\n)(?:\S+))/g);
  $('#sample-code').replaceChildren(...parts.map((token, i) => {
    if (i % 2 === 0) return document.createTextNode(token);
    const span = document.createElement('span');
    const kind = token.startsWith('"') ? 'str' : token.startsWith('--') ? 'kw' : /^\d+$/.test(token) ? 'num' : 'fn';
    span.className = 'rfs-tok-' + kind;
    span.textContent = token;
    return span;
  }));
  $('#command-note').textContent = note;
});
copyButton.addEventListener('click', async () => {
  const name = example;
  clearTimeout(feedback);
  try {
    await navigator.clipboard.writeText(commands[name][0]);
    if (name !== example) return;
    copyLabel.textContent = 'Copied';
    $('#copy-result').textContent = '[ok] Copied the PowerShell example.';
  } catch {
    if (name !== example) return;
    const range = document.createRange();
    range.selectNodeContents($('#sample-code'));
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    copyLabel.textContent = 'Copy manually';
    $('#copy-result').textContent = '[!] Clipboard unavailable. Copy the selected text.';
  }
  feedback = setTimeout(() => { copyLabel.textContent = 'Copy'; }, 2600);
});
})();
