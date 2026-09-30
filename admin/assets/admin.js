document.addEventListener('DOMContentLoaded', function () {
  const search = document.getElementById('ca-country-search');
  const rows = Array.from(document.querySelectorAll('.ca-country'));
  if (search) {
    search.addEventListener('input', function () {
      const q = search.value.trim().toLowerCase();
      rows.forEach(row => row.style.display = row.dataset.name.includes(q) ? '' : 'none');
    });
  }
  const all = document.getElementById('ca-select-all');
  const clear = document.getElementById('ca-clear');
  if (all) all.addEventListener('click', () => rows.filter(r => r.style.display !== 'none').forEach(r => r.querySelector('input').checked = true));
  if (clear) clear.addEventListener('click', () => rows.filter(r => r.style.display !== 'none').forEach(r => r.querySelector('input').checked = false));
});
