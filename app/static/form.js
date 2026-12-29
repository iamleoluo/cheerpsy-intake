(function () {
  'use strict';
  var form = document.getElementById('intake-form');
  if (!form) { return; }
  var $ = function (id) { return document.getElementById(id); };
  var city = $('f-city'), district = $('f-district'), postal = $('f-postal');
  var regions = null;

  function setOptions(sel, items, placeholder, selected) {
    while (sel.firstChild) { sel.removeChild(sel.firstChild); }
    var first = document.createElement('option');
    first.value = ''; first.textContent = placeholder; sel.appendChild(first);
    items.forEach(function (name) {
      var o = document.createElement('option');
      o.value = name; o.textContent = name;
      if (name === selected) { o.selected = true; }
      sel.appendChild(o);
    });
  }
  function normCity(s) { return (s || '').replace(/台/g, '臺'); }

  function fillDistricts(keepSelected) {
    var c = normCity(city.value);
    var list = regions && regions[c] ? Object.keys(regions[c]) : [];
    setOptions(district, list, c ? '請選擇鄉鎮市區' : '請先選縣市', keepSelected ? district.dataset.selected : '');
    if (!keepSelected) { postal.value = ''; }
  }
  function fillPostal() {
    var c = normCity(city.value);
    var z = (regions && regions[c] && regions[c][district.value]) || '';
    postal.value = z; postal.setAttribute('value', z);
  }

  postal.readOnly = true; // 由鄉鎮市區自動帶入（伺服器端仍會驗證組合）
  fetch(form.dataset.regions, { credentials: 'same-origin' })
    .then(function (r) { return r.json(); })
    .then(function (data) {
      regions = data;
      if (city.value) { fillDistricts(true); fillPostal(); }
    })
    .catch(function () { postal.readOnly = false; });
  city.addEventListener('change', function () { district.dataset.selected = ''; fillDistricts(false); });
  district.addEventListener('change', fillPostal);

  // 出生日期：日數隨月份與閏年調整（民國年 + 1911）
  var by = $('f-birth_y'), bm = $('f-birth_m'), bd = $('f-birth_d');
  function fixDays() {
    var y = parseInt(by.value, 10) + 1911, m = parseInt(bm.value, 10);
    var max = 31;
    if (m) { max = new Date(isNaN(y) ? 2000 : y, m, 0).getDate(); }
    var cur = parseInt(bd.value, 10);
    while (bd.options.length - 1 > max) { bd.remove(bd.options.length - 1); }
    for (var d = bd.options.length; d <= max; d++) {
      var o = document.createElement('option'); o.value = d; o.textContent = d; bd.appendChild(o);
    }
    if (cur > max) { bd.value = ''; }
  }
  by.addEventListener('change', fixDays); bm.addEventListener('change', fixDays); fixDays();

  // 「其他」才顯示說明欄
  Array.prototype.forEach.call(form.querySelectorAll('[data-show-for]'), function (inp) {
    var sel = $(inp.dataset.showFor);
    function sync() { inp.hidden = sel.value !== inp.dataset.showValue; }
    sel.addEventListener('change', sync); sync();
  });

  // 國籍：外國 → 居留證／護照號碼
  var nat = $('f-nationality'), idl = form.querySelector('label[for=f-id_number]'), hint = $('id-hint');
  function syncNat() {
    var foreign = nat.value === '外國';
    idl.textContent = foreign ? hint.dataset.foreignLabel : '身分證號';
    hint.hidden = foreign;
  }
  nat.addEventListener('change', syncNat); syncNat();

  // 送出：防連點；有錯誤時捲到第一個錯誤
  form.addEventListener('submit', function () {
    var b = $('submit-btn'); b.disabled = true; b.textContent = '送出中…';
  });
  window.addEventListener('pageshow', function () {
    var b = $('submit-btn'); if (b) { b.disabled = false; b.textContent = '送出'; }
  });
  var firstErr = document.querySelector('.err');
  if (firstErr) { firstErr.scrollIntoView({ block: 'center' }); }
})();
