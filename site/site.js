import { createScene } from './scene.js';

const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
const narrow = matchMedia('(max-width: 900px)');
const hero = document.getElementById('hero'), toggle = document.querySelector('.theme'), root = document.documentElement;

let fort = null;
try {
  fort = createScene(document.createElement('canvas'), { reducedMotion: calm });
  const place = () => fort.host(hero, narrow.matches ? 0 : .42, narrow.matches ? .24 : 0);
  narrow.addEventListener('change', place);
  place();
  setInterval(() => fort.emit(Math.random() < .6 ? 'pass' : 'stop'), 600);
} catch { /* no WebGL: the page works without it */ }

function setTheme(name) {
  root.dataset.theme = name;
  toggle.setAttribute('aria-checked', name === 'night');
  fort?.setTheme(name);
  document.querySelectorAll('[data-shot]').forEach(img => { img.src = `img/${img.dataset.shot}-${name}.webp`; });
}
toggle.onclick = () => {
  const next = root.dataset.theme === 'night' ? 'day' : 'night';
  try { localStorage.setItem('gatekeep-theme', next); } catch { /* not remembered */ }
  setTheme(next);
};
setTheme(root.dataset.theme);

const steps = [...document.querySelectorAll('#journey li')], outcome = document.getElementById('outcome');
let timer;
document.querySelectorAll('[data-follow]').forEach(button => button.onclick = () => {
  clearInterval(timer);
  const end = Number(button.dataset.follow);
  steps.forEach(s => { s.className = ''; });
  outcome.textContent = 'Checking\u2026';
  let i = 0;
  const step = () => {
    const stopped = end < 6 && i === end - 1;
    steps[i].className = stopped ? 'stopped' : 'passed';
    if (++i < end) return;
    clearInterval(timer);
    outcome.textContent = stopped ? 'Refused at step 5. Your API never saw it.' : 'Passed every check and reached your API.';
  };
  if (calm) { while (i < end) step(); } else { step(); timer = setInterval(step, 420); }
});
