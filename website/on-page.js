// Marks the "On this page" link of the section the reader is in.
const rail = document.querySelector('.on-page');
if (rail) {
  const links = [...rail.querySelectorAll('a[href^="#"]')];
  const targets = links.map(link => document.getElementById(decodeURIComponent(link.hash.slice(1))));
  let frame = 0;
  const update = () => {
    frame = 0;
    const line = innerHeight * 0.25;
    let current = -1;
    targets.forEach((target, i) => {
      if (target && target.getBoundingClientRect().top <= line) current = i;
    });
    // At the end of the page the last sections cannot reach the line.
    if (innerHeight + scrollY >= document.documentElement.scrollHeight - 2) current = targets.length - 1;
    links.forEach((link, i) => {
      if (i === current) link.setAttribute('aria-current', 'location');
      else link.removeAttribute('aria-current');
    });
  };
  addEventListener('scroll', () => { frame ||= requestAnimationFrame(update); }, { passive: true });
  addEventListener('resize', update);
  update();
}
