document.addEventListener('click', function (e) {
  if (e.target.closest('[data-print]')) { window.print(); }
});
document.addEventListener('click', function (e) {
  var b = e.target.closest('[data-edit],[data-cancel]');
  if (!b) { return; }
  var id = b.getAttribute('data-edit') || b.getAttribute('data-cancel');
  var edit = document.querySelector('[data-pedit="' + id + '"]');
  var view = document.querySelector('[data-prow="' + id + '"]');
  if (!edit || !view) { return; }
  var opening = b.hasAttribute('data-edit');
  edit.hidden = !opening;
  view.hidden = opening;
  if (opening) { var i = edit.querySelector('input[type=text]'); if (i) { i.focus(); } }
});
