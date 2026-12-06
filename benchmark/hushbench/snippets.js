// Keep the clipboard affordance outside the pre so copied code is unmodified.
for (const pre of document.querySelectorAll('pre')) {
  const frame = document.createElement('div');
  frame.className = 'snippet';
  pre.before(frame);
  frame.append(pre);
  const copy = document.createElement('button');
  copy.type = 'button';
  copy.className = 'copy-snippet';
  copy.textContent = 'Copy';
  copy.setAttribute('aria-label', 'Copy snippet');
  const feedback = document.createElement('span');
  feedback.className = 'copy-status';
  feedback.setAttribute('role', 'status');
  frame.prepend(copy, feedback);
  let reset;
  copy.addEventListener('click', async () => {
    const code = pre.textContent;
    try {
      await navigator.clipboard.writeText(code);
      copy.textContent = 'Copied';
      feedback.textContent = 'Copied to clipboard.';
    } catch {
      const range = document.createRange();
      range.selectNodeContents(pre);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      copy.textContent = 'Selected';
      feedback.textContent = 'Text selected. Use your copy shortcut.';
    }
    clearTimeout(reset);
    reset = setTimeout(() => { copy.textContent = 'Copy'; feedback.textContent = ''; }, 2400);
  });
}
