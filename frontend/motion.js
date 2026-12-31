/*
 * SecureAI — small usability helpers (not decorative animation).
 * - Keeps the mobile navigation button state in sync (aria-expanded).
 * - Closes the mobile menu after a link is chosen.
 * Content is never hidden pending animation, so the pages work
 * with JavaScript disabled and with reduced-motion preferences.
 */
(() => {
  const toggle = document.querySelector('.mobile-menu-toggle');
  const body = document.body;
  if (!toggle || !body) return;

  const sync = () => {
    const open = body.classList.contains('nav-open');
    toggle.setAttribute('aria-expanded', String(open));
    toggle.setAttribute('aria-label', open ? 'Close navigation' : 'Open navigation');
  };

  toggle.addEventListener('click', () => {
    // The inline onclick toggles the class; sync on the next frame.
    requestAnimationFrame(sync);
  });

  document.querySelectorAll('.site-links a').forEach((link) => {
    link.addEventListener('click', () => {
      body.classList.remove('nav-open');
      sync();
    });
  });

  sync();
})();

/* Dismiss floating row menus on scroll, resize, or Escape. */
(() => {
  const closeMenus = () => {
    document.querySelectorAll('.sa-rowmenu.open').forEach((m) => m.classList.remove('open'));
  };
  window.addEventListener('scroll', closeMenus, true);
  window.addEventListener('resize', closeMenus);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeMenus(); });
})();
