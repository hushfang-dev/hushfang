for (const group of document.querySelectorAll('.install-tabs')) {
  const list = document.createElement('div');
  list.className = 'tab-list';
  list.setAttribute('role', 'tablist');
  list.setAttribute('aria-label', 'Installation method');
  const panels = [...group.querySelectorAll('[data-method]')];
  const buttons = panels.map((panel, i) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.id = panel.id + '-tab';
    button.setAttribute('role', 'tab');
    button.setAttribute('aria-controls', panel.id);
    button.textContent = panel.dataset.method;
    panel.setAttribute('role', 'tabpanel');
    panel.setAttribute('aria-labelledby', button.id);
    panel.querySelector('h3').hidden = true;
    button.addEventListener('click', () => select(i));
    button.addEventListener('keydown', event => {
      const targets = {ArrowLeft:(i + panels.length - 1) % panels.length, ArrowRight:(i + 1) % panels.length, Home:0, End:panels.length - 1};
      if (!Object.hasOwn(targets, event.key)) return;
      event.preventDefault();
      select(targets[event.key]);
      buttons[targets[event.key]].focus();
    });
    list.append(button);
    return button;
  });
  function select(index) {
    panels.forEach((p, i) => {
      p.hidden = i !== index;
      buttons[i].tabIndex = i === index ? 0 : -1;
      buttons[i].setAttribute('aria-selected', String(i === index));
    });
  }
  group.prepend(list);
  select(0);
}

const guideMenu = document.querySelector('.guide-menu');
if (guideMenu) {
  const narrow = window.matchMedia('(max-width: 780px)');
  const fitGuideMenu = () => { guideMenu.open = !narrow.matches; };
  fitGuideMenu();
  narrow.addEventListener('change', fitGuideMenu);
}
