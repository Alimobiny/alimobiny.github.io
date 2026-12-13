// تنها رفتار پویای سایت: منوی تنگ صفحه‌های کوچک. بدون این اسکریپت هم همهٔ پیوندها دیده می‌شوند.
// هیچ چیزی نمی‌فرستد، نمی‌خواند و ذخیره نمی‌کند.
(function () {
  'use strict';
  var root = document.documentElement;
  root.classList.add('js');
  var button = document.querySelector('.menu-btn');
  var nav = document.getElementById('site-nav');
  if (!button || !nav) return;
  button.hidden = false;

  var setOpen = function (open) {
    nav.classList.toggle('open', open);
    button.setAttribute('aria-expanded', open ? 'true' : 'false');
  };
  button.addEventListener('click', function () { setOpen(!nav.classList.contains('open')); });
  document.addEventListener('click', function (event) {
    if (nav.classList.contains('open') && !nav.contains(event.target) && !button.contains(event.target)) setOpen(false);
  });
  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape' && nav.classList.contains('open')) { setOpen(false); button.focus(); }
  });
  window.addEventListener('resize', function () { if (window.innerWidth > 920) setOpen(false); });
})();
