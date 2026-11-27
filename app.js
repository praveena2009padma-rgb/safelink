/**
 * SafeLink UI Controller
 * Connects URL scanner, animated gauge, anatomy breakdown, Threat Lab, and SQLite scan history
 * via the Flask REST API while preserving analyzer.js reuse and offline fallback.
 */
(function () {
  'use strict';

  const STORAGE_KEY = 'safelink_scan_history_v1';
  const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 64; // r = 64 -> ~402.12
  const API_BASE = window.location.protocol === 'file:' ? 'http://127.0.0.1:5000' : '';

  const QUIZ_QUESTIONS = [
    {
      prompt: 'Which link is a real PayPal domain and NOT a phishing spoof?',
      options: [
        'https://paypal.com.account-verify.tk/signin',
        'https://www.paypal.com/signin',
        'https://paypa1-security-center.com/login',
        'https://paypal.com@192.168.10.44/auth'
      ],
      correctIndex: 1,
      explanation: 'In "paypal.com.account-verify.tk", the true registered domain is "account-verify.tk". Only "www.paypal.com" ends with PayPal’s official registered domain.'
    },
    {
      prompt: 'An email asks you to confirm an urgent wire transfer. Which URL uses an "@" credential trap?',
      options: [
        'https://portal.chase.com/verify/account',
        'https://chase.com/support/security-notice',
        'https://chase.com@45.83.122.9/login',
        'https://secure.chase.com/en/auth'
      ],
      correctIndex: 2,
      explanation: 'Everything before "@" ("chase.com") is treated as an optional username; the browser actually connects to the IP address 45.83.122.9.'
    },
    {
      prompt: 'Why should you be suspicious of "https://xn--pple-43d.com/icloud"?',
      options: [
        'It uses HTTPS encryption on port 443',
        'It contains an "xn--" Punycode label used in Unicode homograph spoofing',
        'It has a /icloud path instead of /login',
        'Short domain names are always malicious'
      ],
      correctIndex: 1,
      explanation: 'Punycode ("xn--") encodes non-ASCII Unicode characters—often Cyrillic or Greek lookalikes—to impersonate well-known brands like Apple.'
    }
  ];

  // DOM References
  const menuToggle = document.getElementById('menuToggle');
  const mobileDrawer = document.getElementById('mobileDrawer');
  const scanForm = document.getElementById('scanForm');
  const urlInput = document.getElementById('urlInput');
  const clearInputBtn = document.getElementById('clearInputBtn');
  const presetChips = document.querySelectorAll('.preset-chip');
  const vectorButtons = document.querySelectorAll('.load-vector-btn');
  const statusPill = document.querySelector('.status-pill');

  const resultsSection = document.getElementById('resultsSection');
  const scanLoader = document.getElementById('scanLoader');
  const verdictBadge = document.getElementById('verdictBadge');
  const verdictTitle = document.getElementById('verdictTitle');
  const verdictSummary = document.getElementById('verdictSummary');
  const gaugeProgress = document.getElementById('gaugeProgress');
  const riskScoreValue = document.getElementById('riskScoreValue');
  const scannedUrlDisplay = document.getElementById('scannedUrlDisplay');
  const anatomyGrid = document.getElementById('anatomyGrid');
  const recommendationBox = document.getElementById('recommendationBox');
  const checksCounter = document.getElementById('checksCounter');
  const checksGrid = document.getElementById('checksGrid');
  const copyReportBtn = document.getElementById('copyReportBtn');
  const exportJsonBtn = document.getElementById('exportJsonBtn');

  const labTabs = document.querySelectorAll('.lab-tab');
  const batchTabPanel = document.getElementById('batchTabPanel');
  const quizTabPanel = document.getElementById('quizTabPanel');
  const batchInput = document.getElementById('batchInput');
  const runBatchBtn = document.getElementById('runBatchBtn');
  const fillBatchSampleBtn = document.getElementById('fillBatchSampleBtn');
  const batchSummaryBadge = document.getElementById('batchSummaryBadge');
  const batchResultsList = document.getElementById('batchResultsList');
  const quizContainer = document.getElementById('quizContainer');

  const historyList = document.getElementById('historyList');
  const clearHistoryBtn = document.getElementById('clearHistoryBtn');
  const toastEl = document.getElementById('toast');

  let currentReport = null;
  let toastTimer = null;
  let activeScanId = 0;
  let quizIndex = 0;
  let quizScore = 0;
  let quizAnswered = false;

  function showToast(message) {
    toastEl.textContent = message;
    toastEl.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      toastEl.hidden = true;
    }, 3000);
  }

  function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    return el;
  }

  function getLevelColors(level) {
    if (level === 'danger') return { stroke: '#ef4444', badge: 'verdict-badge--danger' };
    if (level === 'warn') return { stroke: '#f59e0b', badge: 'verdict-badge--warn' };
    return { stroke: '#10b981', badge: 'verdict-badge--safe' };
  }

  function animateGauge(targetScore, level) {
    const { stroke } = getLevelColors(level);
    gaugeProgress.style.stroke = stroke;
    const offset = GAUGE_CIRCUMFERENCE * (1 - targetScore / 100);
    gaugeProgress.style.strokeDashoffset = String(GAUGE_CIRCUMFERENCE);
    requestAnimationFrame(() => {
      gaugeProgress.style.strokeDashoffset = String(offset);
    });

    const duration = 550;
    const start = performance.now();
    function tick(now) {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      riskScoreValue.textContent = String(Math.round(targetScore * eased));
      if (progress < 1) {
        requestAnimationFrame(tick);
      }
    }
    requestAnimationFrame(tick);
  }

  function getAnalysisBadgeText(report) {
    return report && report.verifiedIntelligence
      ? 'Verified Threat Intel'
      : 'Heuristic Only (Unverified)';
  }

  function renderReport(report) {
    currentReport = report;
    const { badge } = getLevelColors(report.verdictLevel);

    verdictBadge.className = `verdict-badge ${badge}`;
    verdictBadge.textContent = report.verdict;
    verdictTitle.textContent =
      report.verdictLevel === 'danger'
        ? 'Threat Detected: Avoid This Link'
        : report.verdictLevel === 'warn'
        ? 'Caution Advised: Verify Before Visiting'
        : 'Link Structure Appears Clean';
    verdictSummary.textContent = report.summary;

    scannedUrlDisplay.textContent = report.url;

    // Render URL Anatomy tokens safely via textContent
    anatomyGrid.replaceChildren();
    const tokens = [
      { label: 'Scheme', value: report.anatomy.scheme },
      { label: 'Subdomain', value: report.anatomy.subdomain },
      { label: 'Registered Domain', value: report.anatomy.registeredDomain, highlight: true },
      { label: 'TLD', value: report.anatomy.tld },
      { label: 'Userinfo (@)', value: report.anatomy.userinfo },
      { label: 'Port', value: report.anatomy.port },
      { label: 'Path', value: report.anatomy.path },
      { label: 'Query', value: report.anatomy.query }
    ];

    tokens.forEach((t) => {
      const card = createEl(
        'div',
        `anatomy-token${t.highlight ? ' anatomy-token--highlight' : ''}`
      );
      card.appendChild(createEl('span', 'anatomy-token__label', t.label));
      card.appendChild(createEl('span', 'anatomy-token__value', t.value));
      anatomyGrid.appendChild(card);
    });

    recommendationBox.className = 'recommendation-box';
    if (report.verdictLevel === 'warn') {
      recommendationBox.classList.add('recommendation-box--warn');
    } else if (report.verdictLevel === 'danger') {
      recommendationBox.classList.add('recommendation-box--danger');
    }
    const intelNote =
      report.analysisMetadata && report.analysisMetadata.disclaimer
        ? report.analysisMetadata.disclaimer
        : 'Heuristic-based risk analysis only — not verified against live phishing blocklists or external threat intelligence feeds.';
    recommendationBox.textContent = `Recommendation: ${report.recommendation} (${intelNote})`;

    // Render heuristic check cards
    checksGrid.replaceChildren();
    let flagCount = 0;
    report.checks.forEach((chk) => {
      if (chk.status !== 'pass') flagCount += 1;
      const card = createEl('article', `check-card check-card--${chk.status}`);
      const top = createEl('div', 'check-card__top');
      top.appendChild(createEl('span', 'check-card__name', chk.name));

      const pillLabel = chk.status === 'pass' ? 'Clean' : chk.status === 'warn' ? 'Warning' : 'Flagged';
      top.appendChild(createEl('span', `check-pill check-pill--${chk.status}`, pillLabel));
      card.appendChild(top);
      card.appendChild(createEl('p', 'check-card__detail', chk.detail));
      checksGrid.appendChild(card);
    });

    const flagSummary =
      flagCount === 0
        ? '0 risk flags detected'
        : `${flagCount} risk signal${flagCount === 1 ? '' : 's'} flagged`;
    checksCounter.textContent = `${flagSummary} • ${getAnalysisBadgeText(report)}`;

    animateGauge(report.score, report.verdictLevel);
  }

  function loadLocalHistory() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      return raw ? JSON.parse(raw) : [];
    } catch (_) {
      return [];
    }
  }

  function saveLocalHistory(items) {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(items.slice(0, 12)));
    } catch (_) {
      // Ignore storage quota errors in restricted browsing modes
    }
  }

  function addToLocalHistory(report) {
    const items = loadLocalHistory().filter((item) => item.url !== report.url);
    items.unshift({
      url: report.url,
      score: report.score,
      verdict: report.verdict,
      verdictLevel: report.verdictLevel,
      analyzedAt: report.analyzedAt,
      analysisType: report.analysisType || 'heuristic',
      verifiedIntelligence: Boolean(report.verifiedIntelligence)
    });
    saveLocalHistory(items);
    renderHistoryItems(items);
  }

  function renderHistoryItems(items) {
    historyList.replaceChildren();

    if (!items || items.length === 0) {
      historyList.appendChild(
        createEl(
          'p',
          'empty-hint',
          'No URLs scanned yet. Scan a link above to build your audit trail.'
        )
      );
      return;
    }

    items.forEach((item) => {
      const row = createEl('div', 'history-item');
      const info = createEl('div', 'history-item__info');
      info.appendChild(createEl('span', 'history-item__url', item.url));

      const parsedTime = new Date(item.analyzedAt);
      const timeStr = Number.isNaN(parsedTime.getTime())
        ? 'Recent'
        : parsedTime.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      const modeTag = item.verifiedIntelligence ? 'Verified Intel' : 'Heuristic';
      info.appendChild(
        createEl('span', 'history-item__meta', `Scanned at ${timeStr} • ${item.verdict} • ${modeTag}`)
      );

      const actions = createEl('div', 'history-item__actions');
      const pillClass =
        item.verdictLevel === 'danger'
          ? 'check-pill--fail'
          : item.verdictLevel === 'warn'
          ? 'check-pill--warn'
          : 'check-pill--pass';
      actions.appendChild(
        createEl('span', `check-pill ${pillClass}`, `Score ${item.score}/100`)
      );

      const rescanBtn = createEl('button', 'btn-ghost', 'Inspect');
      rescanBtn.type = 'button';
      rescanBtn.addEventListener('click', () => {
        urlInput.value = item.url;
        updateClearButton();
        triggerScan(item.url, true);
      });
      actions.appendChild(rescanBtn);

      row.appendChild(info);
      row.appendChild(actions);
      historyList.appendChild(row);
    });
  }

  async function fetchAndRenderHistory() {
    try {
      const response = await fetch(`${API_BASE}/api/history?limit=12`, {
        method: 'GET',
        headers: { Accept: 'application/json' }
      });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      const data = await response.json();
      if (data && data.ok && Array.isArray(data.history)) {
        renderHistoryItems(data.history);
        return;
      }
      throw new Error('Invalid history response');
    } catch (_) {
      renderHistoryItems(loadLocalHistory());
    }
  }

  async function checkBackendHealth() {
    try {
      const response = await fetch(`${API_BASE}/api/health`, {
        method: 'GET',
        headers: { Accept: 'application/json' }
      });
      if (!response.ok) return;
      const data = await response.json();
      if (data && data.ok && statusPill) {
        statusPill.title = `Flask Backend Connected (${data.database.storedScans} stored scans) • Heuristic Zero-Click Guard`;
      }
    } catch (_) {
      if (statusPill) {
        statusPill.title = 'Client-Side Heuristic Fallback Active (Flask Backend Offline)';
      }
    }
  }

  async function triggerScan(rawUrl, shouldScroll) {
    // Reuse analyzer.js for immediate client-side validation & offline fallback
    const clientResult = window.SafeLinkAnalyzer.analyzeUrl(rawUrl);
    if (!clientResult.ok) {
      showToast(clientResult.error);
      urlInput.focus();
      return;
    }

    const scanId = ++activeScanId;
    resultsSection.hidden = false;
    scanLoader.hidden = false;
    if (shouldScroll) {
      resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    try {
      const response = await fetch(`${API_BASE}/api/scan`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json'
        },
        body: JSON.stringify({ url: rawUrl })
      });

      const data = await response.json().catch(() => null);
      if (scanId !== activeScanId) return;

      if (!response.ok || !data || !data.ok) {
        scanLoader.hidden = true;
        showToast((data && data.error) || 'Failed to analyze URL on backend.');
        urlInput.focus();
        return;
      }

      scanLoader.hidden = true;
      renderReport(data);
      await fetchAndRenderHistory();
    } catch (_) {
      if (scanId !== activeScanId) return;
      scanLoader.hidden = true;
      renderReport(clientResult);
      addToLocalHistory(clientResult);
      showToast('Backend unreachable — displayed local analyzer.js heuristic result.');
    }
  }

  function updateClearButton() {
    clearInputBtn.hidden = urlInput.value.trim().length === 0;
  }

  // Mobile Menu
  menuToggle.addEventListener('click', () => {
    const expanded = menuToggle.getAttribute('aria-expanded') === 'true';
    menuToggle.setAttribute('aria-expanded', String(!expanded));
    mobileDrawer.hidden = expanded;
  });

  mobileDrawer.querySelectorAll('a').forEach((link) => {
    link.addEventListener('click', () => {
      menuToggle.setAttribute('aria-expanded', 'false');
      mobileDrawer.hidden = true;
    });
  });

  // Main Scanner Form
  scanForm.addEventListener('submit', (e) => {
    e.preventDefault();
    triggerScan(urlInput.value, true);
  });

  urlInput.addEventListener('input', updateClearButton);

  clearInputBtn.addEventListener('click', () => {
    urlInput.value = '';
    updateClearButton();
    urlInput.focus();
  });

  // Keyboard shortcut "/" to focus URL box
  document.addEventListener('keydown', (e) => {
    const tag = document.activeElement ? document.activeElement.tagName : '';
    if (e.key === '/' && tag !== 'INPUT' && tag !== 'TEXTAREA') {
      e.preventDefault();
      urlInput.focus();
      urlInput.select();
    }
  });

  // Sample Preset Chips & Threat Vector Buttons
  presetChips.forEach((chip) => {
    chip.addEventListener('click', () => {
      const sample = chip.dataset.sample || '';
      urlInput.value = sample;
      updateClearButton();
      triggerScan(sample, true);
    });
  });

  vectorButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetUrl = btn.dataset.url || '';
      urlInput.value = targetUrl;
      updateClearButton();
      triggerScan(targetUrl, true);
    });
  });

  // Copy & Export Report
  copyReportBtn.addEventListener('click', async () => {
    if (!currentReport) return;
    const flagged = currentReport.checks
      .filter((c) => c.status !== 'pass')
      .map((c) => `- [${c.status.toUpperCase()}] ${c.name}: ${c.detail}`)
      .join('\n');

    const text = [
      `SafeLink Threat Report`,
      `URL: ${currentReport.url}`,
      `Verdict: ${currentReport.verdict} (Risk Score: ${currentReport.score}/100)`,
      `Analysis Mode: ${getAnalysisBadgeText(currentReport)}`,
      `Registered Domain: ${currentReport.anatomy.registeredDomain}`,
      `Summary: ${currentReport.summary}`,
      flagged ? `Flagged Signals:\n${flagged}` : 'Flagged Signals: None'
    ].join('\n');

    try {
      await navigator.clipboard.writeText(text);
      showToast('Threat report copied to clipboard.');
    } catch (_) {
      showToast('Clipboard permission unavailable in this context.');
    }
  });

  exportJsonBtn.addEventListener('click', () => {
    if (!currentReport) return;
    const blob = new Blob([JSON.stringify(currentReport, null, 2)], {
      type: 'application/json'
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `safelink-report-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast('Exported JSON threat report.');
  });

  // Clear History
  clearHistoryBtn.addEventListener('click', async () => {
    localStorage.removeItem(STORAGE_KEY);
    try {
      const response = await fetch(`${API_BASE}/api/history`, {
        method: 'DELETE',
        headers: { Accept: 'application/json' }
      });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      renderHistoryItems([]);
      showToast('Scan history cleared.');
    } catch (_) {
      renderHistoryItems([]);
      showToast('Local scan history cleared (backend unavailable).');
    }
  });

  // Threat Lab Tabs
  labTabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      const mode = tab.dataset.tab;
      labTabs.forEach((t) => {
        const active = t === tab;
        t.classList.toggle('is-active', active);
        t.setAttribute('aria-selected', String(active));
      });
      batchTabPanel.hidden = mode !== 'batch';
      quizTabPanel.hidden = mode !== 'quiz';
    });
  });

  // Batch URL Inspector (reuses SafeLinkAnalyzer for instant client-side triage)
  fillBatchSampleBtn.addEventListener('click', () => {
    batchInput.value = [
      'https://developer.mozilla.org/en-US/docs/Web/Security',
      'https://bit.ly/3xVerifyAccount?next=portal',
      'http://paypal.com.account-verify-urgent.tk/login?session=9a8f2c',
      'https://accounts.google.com@45.83.122.9/verify',
      'https://github.com/security/advisories'
    ].join('\n');
  });

  runBatchBtn.addEventListener('click', () => {
    const lines = batchInput.value
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .slice(0, 25);

    if (lines.length === 0) {
      showToast('Paste at least one URL to run batch triage.');
      return;
    }

    batchResultsList.replaceChildren();
    let highRiskCount = 0;

    lines.forEach((line) => {
      const analysis = window.SafeLinkAnalyzer.analyzeUrl(line);
      const row = createEl('button', 'batch-row');
      row.type = 'button';

      if (!analysis.ok) {
        row.appendChild(createEl('span', 'batch-row__url', line));
        row.appendChild(createEl('span', 'batch-row__score check-pill--warn', 'Invalid'));
        batchResultsList.appendChild(row);
        return;
      }

      if (analysis.verdictLevel === 'danger') highRiskCount += 1;

      row.appendChild(createEl('span', 'batch-row__url', analysis.url));
      const badgeClass =
        analysis.verdictLevel === 'danger'
          ? 'check-pill--fail'
          : analysis.verdictLevel === 'warn'
          ? 'check-pill--warn'
          : 'check-pill--pass';
      row.appendChild(
        createEl('span', `batch-row__score ${badgeClass}`, `${analysis.score}/100`)
      );

      row.addEventListener('click', () => {
        urlInput.value = analysis.url;
        updateClearButton();
        triggerScan(analysis.url, true);
      });

      batchResultsList.appendChild(row);
    });

    batchSummaryBadge.textContent = `${lines.length} scanned • ${highRiskCount} high risk`;
  });

  // Spot the Phish Challenge
  function renderQuiz() {
    quizContainer.replaceChildren();

    if (quizIndex >= QUIZ_QUESTIONS.length) {
      const doneTitle = createEl(
        'h3',
        'quiz-prompt',
        `Challenge Complete: ${quizScore} / ${QUIZ_QUESTIONS.length} Correct`
      );
      const doneMsg = createEl(
        'p',
        'section-desc',
        quizScore === QUIZ_QUESTIONS.length
          ? 'Sharp eye! You spotted every phishing deception vector.'
          : 'Review the URL anatomy patterns above and try again to sharpen your detection instincts.'
      );
      const restartBtn = createEl('button', 'btn-primary', 'Restart Challenge');
      restartBtn.type = 'button';
      restartBtn.addEventListener('click', () => {
        quizIndex = 0;
        quizScore = 0;
        quizAnswered = false;
        renderQuiz();
      });

      quizContainer.appendChild(doneTitle);
      quizContainer.appendChild(doneMsg);
      quizContainer.appendChild(restartBtn);
      return;
    }

    const q = QUIZ_QUESTIONS[quizIndex];
    quizAnswered = false;

    quizContainer.appendChild(
      createEl(
        'span',
        'quiz-progress',
        `QUESTION ${quizIndex + 1} OF ${QUIZ_QUESTIONS.length} • SCORE: ${quizScore}`
      )
    );
    quizContainer.appendChild(createEl('h3', 'quiz-prompt', q.prompt));

    const optionsWrap = createEl('div', 'quiz-options');
    const feedbackEl = createEl('div', 'quiz-feedback');
    feedbackEl.hidden = true;

    const footer = createEl('div', 'quiz-footer');
    const nextBtn = createEl(
      'button',
      'btn-primary',
      quizIndex === QUIZ_QUESTIONS.length - 1 ? 'Finish Challenge' : 'Next Question'
    );
    nextBtn.type = 'button';
    nextBtn.hidden = true;
    nextBtn.addEventListener('click', () => {
      quizIndex += 1;
      renderQuiz();
    });

    q.options.forEach((optText, idx) => {
      const optBtn = createEl('button', 'quiz-option', optText);
      optBtn.type = 'button';
      optBtn.addEventListener('click', () => {
        if (quizAnswered) return;
        quizAnswered = true;
        const buttons = optionsWrap.querySelectorAll('button');
        buttons.forEach((b, bIdx) => {
          b.disabled = true;
          if (bIdx === q.correctIndex) b.classList.add('quiz-option--correct');
        });
        if (idx === q.correctIndex) {
          quizScore += 1;
          feedbackEl.textContent = `Correct! ${q.explanation}`;
        } else {
          optBtn.classList.add('quiz-option--wrong');
          feedbackEl.textContent = `Not quite. ${q.explanation}`;
        }
        feedbackEl.hidden = false;
        nextBtn.hidden = false;
      });
      optionsWrap.appendChild(optBtn);
    });

    footer.appendChild(createEl('span', 'empty-hint', 'Select one URL above to verify.'));
    footer.appendChild(nextBtn);

    quizContainer.appendChild(optionsWrap);
    quizContainer.appendChild(feedbackEl);
    quizContainer.appendChild(footer);
  }

  // Initialize
  checkBackendHealth();
  fetchAndRenderHistory();
  renderQuiz();
  updateClearButton();
})();
