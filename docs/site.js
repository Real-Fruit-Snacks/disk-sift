(() => {
'use strict';

const $ = selector => document.querySelector(selector);
const themeButton = $('#theme');
appearance(themeButton, name => {
  themeButton.ariaLabel = themeButton.title = name === 'light' ? 'Use dark theme' : 'Use light theme';
});
// The light sky waits until someone reaches for the button here or in another tab, so most visits never download it.
const loadLightSky = () => { $('.sky .only-light').loading = 'eager'; };
themeButton.addEventListener('pointerenter', loadLightSky, { once: true });
themeButton.addEventListener('focus', loadLightSky, { once: true });
window.addEventListener('storage', e => {
  if (['rfs-theme', 'color-scheme'].includes(e.key) && e.newValue === 'light') loadLightSky();
});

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

// Stack the alternatives in one grid cell. The tallest at this width sets
// the height, even after a font change. Only the visible option is exposed.
function alternatives(container, entries, render) {
  container.classList.add('alternatives');
  const options = Object.entries(entries).map(([name, value]) => [name, render(value)]);
  container.replaceChildren(...options.map(([, element]) => element));
  return name => {
    for (const [key, element] of options) {
      element.inert = key !== name;
      element.classList.toggle('standby', key !== name);
    }
  };
}

function textOptions(selector, strings) {
  return alternatives($(selector), strings, value => {
    const label = document.createElement('span');
    label.textContent = value;
    return label;
  });
}

// Firefox can leave just the bottom edge of a focused tile visible. Keep
// its name and size in view without moving a map that is already readable.
$('.tiles').addEventListener('focusin', event => {
  const tile = event.target;
  if (!tile.matches('button:focus-visible')) return;
  const port = $('#page-scroll').getBoundingClientRect();
  const name = tile.querySelector('span').getBoundingClientRect();
  const size = tile.querySelector('small').getBoundingClientRect();
  if (name.top >= port.top && size.bottom <= port.bottom) return;
  const block = tile.offsetHeight > port.height ? 'start' : 'center';
  tile.scrollIntoView({block, inline: 'nearest', behavior: 'instant'});
});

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
// Reserve each field independently. A shorter size or folder name must
// not move the rows below it when lines wrap at larger text sizes.
function tileField(selector, value) {
  return textOptions(selector, Object.fromEntries(
    Object.entries(examples).map(([name, sample]) => [name, value(sample, name)])
  ));
}
const tileFields = [
  tileField('#tile-name', (_, name) => name),
  tileField('#tile-size', ({files}) => {
    const size = Object.values(files).reduce((sum, bytes) => sum + bytes, 0);
    return `${size} GB · ${size / 4}% of used space`;
  }),
  tileField('#tile-note', sample => sample.note),
];
for (const [i] of Array.from($('#tile-list').children).entries()) {
  const pair = `#tile-list > div:nth-child(${i + 1})`;
  tileFields.push(
    tileField(pair + ' dt', ({files}) => Object.keys(files)[i]),
    tileField(pair + ' dd', ({files}) => Object.values(files)[i] + ' GB'),
  );
}
const displayTile = name => tileFields.forEach(show => show(name));
displayTile('Users');
group('tile', displayTile);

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
const modeFields = fields.map((el, i) => textOptions('#' + el.id, {
  standard: modes.standard[i], admin: modes.admin[i],
}));
const displayMode = mode => modeFields.forEach(show => show(mode));
displayMode('standard');
group('mode', displayMode);

// The complete table is available without JavaScript. In the interactive
// preview, keep the pager and the next section anchored across all levels.
const sourceTable = $('#rules-list table');
const rows = Array.from(sourceTable.tBodies[0].rows);
const levels = {};
const previous = $('#rules-prev');
const next = $('#rules-next');
const pageSize = () => getComputedStyle(sourceTable).display === 'block' ? 2 : 3;
let filter = 'all';
let offset = 0;
let showPage;
function selectPage(index) {
  const {total, limit, count} = levels[filter];
  if (index < 0 || index >= count) return;
  offset = index;
  const start = index * limit;
  showPage(filter + index);
  $('#rule-count').textContent = `${start + 1}–${Math.min(start + limit, total)} of ${total}`;
  // Preserve keyboard focus when the user reaches either end.
  previous.setAttribute('aria-disabled', String(index === 0));
  next.setAttribute('aria-disabled', String(index + 1 === count));
}
function buildPages() {
  const first = offset * (levels[filter]?.limit || 0);
  const pages = {};
  const limit = pageSize();
  for (const button of document.querySelectorAll('[data-risk]')) {
    const level = button.dataset.risk;
    const subset = rows.filter(row => level === 'all' || row.dataset.kind === level);
    const count = Math.ceil(subset.length / limit);
    levels[level] = {total: subset.length, limit, count};
    for (let i = 0; i < count; i++) {
      const start = i * limit;
      pages[level + i] = subset.slice(start, start + limit);
    }
  }
  // Keep a single accessible table. Within each slot the tallest possible
  // cell sets its size, so even the dividers stay put as the page changes.
  const slots = rows.slice(0, limit).map((template, index) => {
    const row = template.cloneNode(true);
    const variants = {};
    for (const page of Object.values(pages)) {
      const item = page[index];
      if (item) variants[rows.indexOf(item)] = item;
    }
    const fields = Array.from(row.cells, (cell, column) => {
      const stack = document.createElement('div');
      cell.replaceChildren(stack);
      return alternatives(stack, variants, item => {
        const value = document.createElement('div');
        value.append(...Array.from(item.cells[column].childNodes, node => node.cloneNode(true)));
        return value;
      });
    });
    return {row, fields};
  });
  sourceTable.tBodies[0].replaceChildren(...slots.map(slot => slot.row));
  showPage = key => slots.forEach(({row, fields}, index) => {
    const item = pages[key][index];
    row.inert = !item;
    row.dataset.kind = item?.dataset.kind || '';
    for (const show of fields) show(String(rows.indexOf(item)));
  });
  selectPage(Math.floor(first / limit));
}
buildPages();
// Rebuilding changes the table height. Defer that write to the next frame
// so the observer can finish delivering the active resize notification.
new ResizeObserver(() => {
  if (pageSize() === levels[filter].limit) return;
  requestAnimationFrame(() => {
    if (pageSize() !== levels[filter].limit) buildPages();
  });
}).observe(sourceTable);
$('.rule-pager').hidden = $('.filter-row .options').hidden = false;
previous.addEventListener('click', () => selectPage(offset - 1));
next.addEventListener('click', () => selectPage(offset + 1));
group('risk', level => {
  filter = level;
  selectPage(0);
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
const showCommand = alternatives($('#sample-code'), commands, ([source]) => {
  const line = document.createElement('span');
  const parts = source.split(/("[^"]+"|--[\w-]+|\b\d+\b|(?:^|\n)(?:\S+))/g);
  line.append(...parts.map((token, i) => {
    if (i % 2 === 0) return document.createTextNode(token);
    const span = document.createElement('span');
    const kind = token.startsWith('"') ? 'str' : token.startsWith('--') ? 'kw' : /^\d+$/.test(token) ? 'num' : 'fn';
    span.className = 'rfs-tok-' + kind;
    span.textContent = token;
    return span;
  }));
  return line;
});
const showGuide = textOptions('#command-note', Object.fromEntries(
  Object.entries(commands).map(([key, [, note]]) => [key, note])
));
function selectExample(name) {
  example = name;
  clearTimeout(feedback);
  copyLabel.textContent = 'Copy';
  $('#copy-result').textContent = '';
  showCommand(name);
  showGuide(name);
}
selectExample('scan');
group('command', selectExample);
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
    range.selectNodeContents($('#sample-code > :not(.standby)'));
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    copyLabel.textContent = 'Selected';
    $('#copy-result').textContent = '[!] Clipboard unavailable. Copy the selected text.';
  }
  feedback = setTimeout(() => { copyLabel.textContent = 'Copy'; }, 2600);
});
})();
