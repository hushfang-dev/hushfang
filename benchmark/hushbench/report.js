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
