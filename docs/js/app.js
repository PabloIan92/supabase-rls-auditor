import { auditSql, formatMarkdownReport, SAMPLES } from './rls-engine.js';

const sqlInput = document.getElementById('sql-input');
const lineNumbers = document.getElementById('line-numbers');
const lineCountLabel = document.getElementById('line-count-label');
const activeFilenameEl = document.getElementById('active-filename');
const inputModeBadge = document.getElementById('input-mode-badge');
const statusMsg = document.getElementById('status-msg');
const scoreDial = document.getElementById('score-dial');
const scoreValue = document.getElementById('score-value');
const scoreGrade = document.getElementById('score-grade');
const statCritical = document.getElementById('stat-critical');
const statHigh = document.getElementById('stat-high');
const statMedium = document.getElementById('stat-medium');
const statRls = document.getElementById('stat-rls');
const findingList = document.getElementById('finding-list');
const limitationsList = document.getElementById('limitations-list');
const dropzone = document.getElementById('sql-dropzone');
const fileInput = document.getElementById('sql-file-input');

let currentFilename = SAMPLES.saasMultiTenant.filename;
let currentFilter = 'ALL';
let lastResult = null;

function escapeHtml(text) {
  return String(text ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function updateLineNumbers() {
  const count = Math.max(1, sqlInput.value.split('\n').length);
  const nums = [];
  for (let i = 1; i <= count; i += 1) nums.push(i);
  lineNumbers.textContent = nums.join('\n');
  lineCountLabel.textContent = `${count} line${count === 1 ? '' : 's'}`;
}

function flashStatus(msg) {
  statusMsg.textContent = msg;
  window.setTimeout(() => {
    if (statusMsg.textContent === msg) statusMsg.textContent = '';
  }, 2600);
}

function copyText(text, successMsg) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => flashStatus(successMsg)).catch(() => flashStatus('Copy failed'));
  } else {
    flashStatus('Clipboard unavailable');
  }
}

function downloadFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function renderFindings(result) {
  const visible = currentFilter === 'ALL'
    ? result.findings
    : result.findings.filter((f) => f.severity === currentFilter);

  if (result.findings.length === 0) {
    findingList.innerHTML = `
      <div class="empty-pass">
        <strong>All static RLS, RPC, and secret checks passed (${result.score}/100 · ${escapeHtml(result.grade)}).</strong>
        <p class="empty-pass-note">Zero critical, high, or medium static findings in <code>${escapeHtml(result.filename)}</code>.</p>
      </div>`;
    return;
  }

  if (visible.length === 0) {
    findingList.innerHTML = `<p class="line-badge">No ${escapeHtml(currentFilter)} findings in this scan.</p>`;
    return;
  }

  findingList.innerHTML = visible.map((f) => `
    <article class="finding-card sev-${escapeHtml(f.severity)}">
      <div class="finding-top">
        <span class="sev-badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
        <span class="rule-badge">${escapeHtml(f.ruleId)}</span>
        <span class="line-badge">Line ${Number(f.line)}</span>
      </div>
      <h3 class="finding-title">${escapeHtml(f.title)}</h3>
      <p class="finding-desc">${escapeHtml(f.explanation)}</p>
      ${f.excerpt ? `<div class="finding-excerpt">${escapeHtml(f.excerpt)}</div>` : ''}
      <details class="fix-details">
        <summary>View suggested SQL fix</summary>
        <div class="fix-code-wrap">
          <pre class="code-block">${escapeHtml(f.fixSql)}</pre>
        </div>
      </details>
    </article>
  `).join('');
}

function runAudit() {
  const sql = sqlInput.value;
  lastResult = auditSql(sql, currentFilename);

  scoreValue.textContent = String(lastResult.score);
  scoreGrade.textContent = `Grade ${lastResult.grade}`;
  scoreDial.className = 'score-dial ' + (
    lastResult.score >= 85 ? 'tone-pass' : lastResult.score >= 60 ? 'tone-high' : 'tone-critical'
  );

  statCritical.textContent = String(lastResult.stats.critical);
  statHigh.textContent = String(lastResult.stats.high);
  statMedium.textContent = String(lastResult.stats.medium);
  statRls.textContent = `${lastResult.stats.rlsEnabledTables}/${lastResult.stats.tablesFound}`;

  limitationsList.innerHTML = lastResult.limitations.map((item) => `<li>${escapeHtml(item)}</li>`).join('');
  renderFindings(lastResult);
}

function loadSample(key) {
  const sample = SAMPLES[key];
  if (!sample) return;
  currentFilename = sample.filename;
  activeFilenameEl.textContent = currentFilename;
  inputModeBadge.textContent = `Sample: ${sample.label}`;
  sqlInput.value = sample.sql;
  updateLineNumbers();
  runAudit();
}

document.querySelectorAll('.sample-btn').forEach((btn) => {
  btn.addEventListener('click', () => loadSample(btn.dataset.sample));
});

document.querySelectorAll('.filter-button').forEach((btn) => {
  btn.addEventListener('click', () => {
    currentFilter = btn.dataset.filter || 'ALL';
    document.querySelectorAll('.filter-button').forEach((b) => b.classList.toggle('is-active', b === btn));
    if (lastResult) renderFindings(lastResult);
  });
});

sqlInput.addEventListener('input', () => {
  inputModeBadge.textContent = 'Custom SQL (Local)';
  updateLineNumbers();
});

document.getElementById('run-audit-btn').addEventListener('click', () => {
  runAudit();
  flashStatus('Audit completed locally.');
});

document.getElementById('clear-sql-btn').addEventListener('click', () => {
  currentFilename = 'custom.sql';
  activeFilenameEl.textContent = currentFilename;
  inputModeBadge.textContent = 'Custom SQL (Local)';
  sqlInput.value = '';
  updateLineNumbers();
  runAudit();
});

document.getElementById('copy-fixes-btn').addEventListener('click', () => {
  if (lastResult) copyText(lastResult.combinedFixSql, 'Fix SQL copied to clipboard.');
});

document.getElementById('export-md-btn').addEventListener('click', () => {
  if (lastResult) downloadFile('supabase-rls-audit-report.md', formatMarkdownReport(lastResult), 'text/markdown;charset=utf-8');
});

document.getElementById('export-json-btn').addEventListener('click', () => {
  if (lastResult) downloadFile('supabase-rls-audit-report.json', JSON.stringify(lastResult, null, 2), 'application/json;charset=utf-8');
});

document.getElementById('copy-ci-btn').addEventListener('click', () => {
  copyText(document.getElementById('ci-yaml-block').textContent || '', 'GitHub Action YAML copied.');
});

function loadLocalFile(file) {
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    currentFilename = file.name || 'uploaded.sql';
    activeFilenameEl.textContent = currentFilename;
    inputModeBadge.textContent = 'Local File';
    sqlInput.value = String(reader.result || '');
    updateLineNumbers();
    runAudit();
    flashStatus(`Loaded ${currentFilename} locally.`);
  };
  reader.readAsText(file);
}

fileInput.addEventListener('change', (e) => loadLocalFile(e.target.files?.[0]));
dropzone.addEventListener('dragover', (e) => { e.preventDefault(); dropzone.classList.add('is-dragover'); });
dropzone.addEventListener('dragleave', () => dropzone.classList.remove('is-dragover'));
dropzone.addEventListener('drop', (e) => {
  e.preventDefault();
  dropzone.classList.remove('is-dragover');
  loadLocalFile(e.dataTransfer?.files?.[0]);
});

// Initialize with clearly-labeled sample fixture for instant 3-second aha moment
loadSample('saasMultiTenant');
