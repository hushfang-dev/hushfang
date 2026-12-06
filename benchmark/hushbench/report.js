const query = document.querySelector('#query');
if (query) {
  const category = document.querySelector('#category');
  const mismatch = document.querySelector('#mismatch');
  const exposed = document.querySelector('#exposed');
  const rows = [...document.querySelectorAll('details[data-category]')];
  const pickers = [category, exposed].map(makePicker);
  function filterCases() {
    for (const sync of pickers) sync();
    const term = query.value.trim().toLowerCase();
    let visible = 0;
    for (const row of rows) {
      row.hidden = !row.dataset.search.includes(term)
        || (category.value !== '' && category.value !== row.dataset.category)
        || (exposed.value !== '' && !row.dataset.exposed.split(' ').includes(exposed.value))
        || (mismatch.checked && row.dataset.mismatch !== '1');
      if (!row.hidden) visible += 1;
    }
    document.querySelector('#count').textContent = visible + (visible === 1 ? ' case' : ' cases');
    document.querySelector('#empty').hidden = visible !== 0;
  }
  query.addEventListener('input', filterCases);
  category.addEventListener('change', filterCases);
  mismatch.addEventListener('change', filterCases);
  exposed.addEventListener('change', filterCases);
  for (const link of document.querySelectorAll('.ledger a[data-exposed]')) {
    link.addEventListener('click', () => {
      query.value = '';
      category.value = '';
      mismatch.checked = false;
      exposed.value = link.dataset.exposed;
      filterCases();
    });
  }
}

function openLinkedCase() {
  const item = document.getElementById(location.hash.slice(1));
  if (!(item instanceof HTMLDetailsElement)) return;
  if (item.hidden) {
    query.value = '';
    document.querySelector('#category').value = '';
    document.querySelector('#mismatch').checked = false;
    document.querySelector('#exposed').value = '';
    query.dispatchEvent(new Event('input'));
  }
  item.open = true;
  item.scrollIntoView({block: 'start'});
}
window.addEventListener('hashchange', openLinkedCase);
window.addEventListener('DOMContentLoaded', openLinkedCase);
document.querySelectorAll('.comparison a').forEach(link => link.addEventListener('click', () => {
  if (link.hash === location.hash) openLinkedCase();
}));

// The select remains the source of truth for filters, cross-links and resets.
function makePicker(select) {
  const label = select.parentElement;
  const field = document.createElement('div');
  field.className = 'filter-picker';
  label.before(field);
  field.append(label);
  select.hidden = true;
  const caption = label.firstChild.textContent.trim();
  const trigger = document.createElement('button');
  trigger.type = 'button';
  trigger.className = 'filter-trigger';
  trigger.id = select.id + '-trigger';
  label.htmlFor = trigger.id;
  field.append(trigger);
  const menu = document.createElement('div');
  menu.className = 'filter-menu';
  menu.id = select.id + '-menu';
  menu.setAttribute('role', 'menu');
  menu.setAttribute('aria-label', caption);
  menu.hidden = true;
  field.append(menu);
  trigger.setAttribute('aria-haspopup', 'menu');
  trigger.setAttribute('aria-controls', menu.id);
  trigger.setAttribute('aria-expanded', 'false');

  const items = Array.from(select.options, (option, index) => {
    const item = document.createElement('button');
    item.type = 'button';
    item.tabIndex = -1;
    item.textContent = option.text;
    item.setAttribute('role', 'menuitemradio');
    item.setAttribute('aria-label', option.text);
    item.addEventListener('click', () => {
      select.selectedIndex = index;
      select.dispatchEvent(new Event('change', {bubbles:true}));
      close(true);
    });
    menu.append(item);
    return item;
  });
  function sync() {
    const current = select.selectedIndex;
    trigger.textContent = select.options[current].text;
    trigger.setAttribute('aria-label', caption + ', ' + trigger.textContent);
    items.forEach((item, i) => item.setAttribute('aria-checked', String(i === current)));
  }
  function close(restoreFocus) {
    menu.hidden = true;
    trigger.setAttribute('aria-expanded', 'false');
    if (restoreFocus) trigger.focus();
  }
  function open() {
    menu.hidden = false;
    menu.classList.remove('above');
    const rect = menu.getBoundingClientRect();
    menu.classList.toggle('above', rect.bottom > innerHeight && field.getBoundingClientRect().top > rect.height);
    trigger.setAttribute('aria-expanded', 'true');
    items[select.selectedIndex].focus({preventScroll:true});
  }
  trigger.addEventListener('click', () => menu.hidden ? open() : close(false));
  trigger.addEventListener('keydown', event => {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault(); open();
    }
  });
  menu.addEventListener('keydown', event => {
    const i = items.indexOf(document.activeElement);
    let next;
    switch (event.key) {
      case 'Escape': event.preventDefault(); close(true); return;
      case 'Home': next = 0; break;
      case 'End': next = items.length - 1; break;
      case 'ArrowDown': next = (i + 1) % items.length; break;
      case 'ArrowUp': next = (i + items.length - 1) % items.length; break;
      default:
        if (event.key.length !== 1 || event.key === ' ' || event.ctrlKey || event.metaKey || event.altKey) return;
        next = items.findIndex((item, step) => items[(i + step + 1) % items.length].textContent.toLowerCase().startsWith(event.key.toLowerCase()));
        if (next < 0) return;
        next = (i + next + 1) % items.length;
    }
    event.preventDefault(); items[next].focus();
  });
  field.addEventListener('focusout', event => {
    if (!field.contains(event.relatedTarget)) close(false);
  });
  document.addEventListener('pointerdown', event => {
    if (!menu.hidden && !field.contains(event.target)) close(false);
  });
  sync();
  return sync;
}
