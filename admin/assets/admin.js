document.addEventListener('DOMContentLoaded', function () {
  'use strict';

  const search = document.getElementById('ca-country-search');
  const rows = Array.from(document.querySelectorAll('.ca-country'));
  if (search) {
    search.addEventListener('input', function () {
      const q = search.value.trim().toLowerCase();
      rows.forEach(function (row) {
        row.style.display = row.dataset.name.includes(q) ? '' : 'none';
      });
    });
  }

  const all = document.getElementById('ca-select-all');
  const clear = document.getElementById('ca-clear');
  if (all) {
    all.addEventListener('click', function () {
      rows.filter(function (row) { return row.style.display !== 'none'; })
        .forEach(function (row) { row.querySelector('input').checked = true; });
    });
  }
  if (clear) {
    clear.addEventListener('click', function () {
      rows.filter(function (row) { return row.style.display !== 'none'; })
        .forEach(function (row) { row.querySelector('input').checked = false; });
    });
  }

  document.addEventListener('click', function (event) {
    const confirmLink = event.target.closest ? event.target.closest('[data-deercoac-confirm]') : null;
    if (!confirmLink) return;
    const message = confirmLink.getAttribute('data-deercoac-confirm');
    if (message && !window.confirm(message)) {
      event.preventDefault();
      event.stopPropagation();
    }
  }, true);

  const form = document.getElementById('country-access-settings-form');
  const bar = document.getElementById('ca-unsaved-bar');
  const saveButton = document.getElementById('ca-unsaved-save');
  if (!form || !bar || !saveButton) return;

  let dirty = false;
  let submitting = false;

  function comparableState() {
    const data = new FormData(form);
    const pairs = [];
    data.forEach(function (value, key) {
      if (key === '_wp_http_referer' || key === '_wpnonce') return;
      pairs.push(key + '=' + String(value));
    });
    return pairs.sort().join('&');
  }

  const baseline = comparableState();
  const aiMaster = form.querySelector('[name="deercoac_ai_enabled"]');
  const aiBots = Array.from(form.querySelectorAll('[name="deercoac_ai_bots[]"]'));
  function aiAppearance() {
    const summary = document.getElementById('ca-ai-summary');
    if (summary && aiMaster) summary.textContent = (aiMaster.checked ? summary.dataset.on : summary.dataset.off) + ' · ' + aiBots.filter(b => b.checked).length + ' / ' + aiBots.length + ' ' + summary.dataset.count;
    aiBots.forEach(function(bot) {
      const off = aiMaster && !aiMaster.checked;
      bot.setAttribute('aria-disabled', off ? 'true' : 'false');
      bot.closest('label').style.opacity = off ? '0.5' : '';
    });
  }
  aiBots.forEach(function(bot) {
    bot.addEventListener('click', function(e) { if (aiMaster && !aiMaster.checked) e.preventDefault(); });
  });
  if (aiMaster) aiMaster.addEventListener('change', aiAppearance);
  aiBots.forEach(bot => bot.addEventListener('change', aiAppearance));
  aiAppearance();

  function setDirty(value) {
    dirty = value;
    bar.style.display = dirty ? 'flex' : 'none';
  }

  function checkDirty() {
    setDirty(comparableState() !== baseline);
  }

  form.addEventListener('input', checkDirty);
  form.addEventListener('change', checkDirty);
  form.addEventListener('submit', function () {
    submitting = true;
    setDirty(false);
  });

  saveButton.addEventListener('click', function () {
    submitting = true;
    setDirty(false);
    if (typeof form.requestSubmit === 'function') form.requestSubmit();
    else form.submit();
  });

  window.addEventListener('beforeunload', function (event) {
    if (!dirty || submitting) return;
    event.preventDefault();
    event.returnValue = '';
  });

  document.addEventListener('click', function (event) {
    if (!dirty || submitting) return;
    const link = event.target.closest ? event.target.closest('a[href]') : null;
    if (!link || link.hasAttribute('data-deercoac-confirm')) return;
    if (link.target === '_blank' || link.hasAttribute('download')) return;
    if (!link.href || link.getAttribute('href').indexOf('#') === 0) return;

    const fallback = 'You have unsaved Country Access changes. Click OK to leave without saving, or Cancel to stay and save your changes.';
    const message = window.deercoacAdmin && deercoacAdmin.unsavedWarning ? deercoacAdmin.unsavedWarning : fallback;
    if (!window.confirm(message)) {
      event.preventDefault();
      event.stopPropagation();
      bar.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    } else {
      submitting = true;
    }
  }, true);
});
