'use strict';
// Téma betöltése renderelés előtt (villogás nélkül). Alap: sötét.
(function () {
  var theme = 'dark';
  try {
    if (localStorage.getItem('szaby-admin-theme') === 'light') theme = 'light';
  } catch (e) { /* privát mód */ }
  document.documentElement.dataset.theme = theme;
})();
