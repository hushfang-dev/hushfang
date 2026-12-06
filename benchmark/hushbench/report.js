const query = document.querySelector('#query');
if (query) {
  const category = document.querySelector('#category');
  const mismatch = document.querySelector('#mismatch');
  const rows = [...document.querySelectorAll('details[data-category]')];
  function filterCases() {
    const term = query.value.trim().toLowerCase();
    let visible = 0;
    for (const row of rows) {
      row.hidden = !row.dataset.search.includes(term)
        || (category.value !== '' && category.value !== row.dataset.category)
        || (mismatch.checked && row.dataset.mismatch !== '1');
      if (!row.hidden) visible += 1;
    }
    document.querySelector('#count').textContent = visible + (visible === 1 ? ' case' : ' cases');
    document.querySelector('#empty').hidden = visible !== 0;
  }
  query.addEventListener('input', filterCases);
  category.addEventListener('change', filterCases);
  mismatch.addEventListener('change', filterCases);
}

function openLinkedCase() {
  const item = document.getElementById(location.hash.slice(1));
  if (!(item instanceof HTMLDetailsElement)) return;
  if (item.hidden) {
    query.value = '';
    document.querySelector('#category').value = '';
    document.querySelector('#mismatch').checked = false;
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
