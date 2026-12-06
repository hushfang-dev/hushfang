// Keep controls outside the pre so copying preserves the original whitespace.
const clipboardIcons = {
  copy: 'M7 7h10v12H7z M11 4h9v11',
  copied: 'm4 12 5 5L20 6',
  selected: 'M9 4h6m-3 0v16m-3 0h6',
};
for (const pre of document.querySelectorAll('pre')) {
  const frame = document.createElement('div');
  frame.className = 'snippet';
  const copy = document.createElement('button');
  copy.type = 'button';
  copy.className = 'copy-snippet';
  copy.title = 'Copy to clipboard';
  copy.setAttribute('aria-label', 'Copy snippet');

  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(svg.namespaceURI, 'path');
  path.setAttribute('d', clipboardIcons.copy);
  svg.append(path);
  copy.append(svg);

  const status = document.createElement('span');
  status.className = 'copy-status';
  status.setAttribute('role', 'status');
  pre.before(frame);
  frame.append(pre, copy, status);

  let reset;
  copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(pre.textContent);
      path.setAttribute('d', clipboardIcons.copied);
      copy.dataset.state = 'copied';
      status.textContent = 'Copied to clipboard.';
    } catch {
      const range = document.createRange();
      range.selectNodeContents(pre);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      path.setAttribute('d', clipboardIcons.selected);
      copy.dataset.state = 'selected';
      status.textContent = 'Text selected. Use your copy shortcut.';
    }
    clearTimeout(reset);
    reset = setTimeout(() => {
      path.setAttribute('d', clipboardIcons.copy);
      delete copy.dataset.state;
      status.textContent = '';
    }, 2400);
  });
}
