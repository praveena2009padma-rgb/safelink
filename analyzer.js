/**
 * SafeLinkAnalyzer - Client-side heuristic phishing & URL anatomy engine.
 * Exposes window.SafeLinkAnalyzer.analyzeUrl(rawInput).
 */
(function (global) {
  'use strict';

  const MULTI_PART_SUFFIXES = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
    'co.in', 'net.in', 'org.in', 'ac.in', 'gov.in',
    'com.au', 'net.au', 'org.au', 'edu.au',
    'co.jp', 'ne.jp', 'or.jp',
    'com.br', 'com.mx', 'co.za', 'com.sg', 'co.nz'
  ]);

  const HIGH_RISK_TLDS = new Set([
    'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'click', 'link',
    'work', 'zip', 'mov', 'country', 'kim', 'cricket', 'science',
    'party', 'review', 'bid', 'stream', 'download', 'racing', 'loan',
    'win', 'vip', 'icu', 'buzz', 'rest', 'cam'
  ]);

  const URL_SHORTENERS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
    'buff.ly', 'rb.gy', 'cutt.ly', 'shorturl.at', 'tiny.cc', 'rebrand.ly',
    's.id', 't.ly', 'v.gd', 'clck.ru'
  ]);

  const PROTECTED_BRANDS = [
    { name: 'PayPal', domains: ['paypal.com', 'paypal.me'], tokens: ['paypal'] },
    { name: 'Google', domains: ['google.com', 'accounts.google.com', 'googleapis.com'], tokens: ['google', 'gmail', 'youtube'] },
    { name: 'Microsoft', domains: ['microsoft.com', 'live.com', 'outlook.com', 'microsoftonline.com', 'office.com'], tokens: ['microsoft', 'microsoftonline', 'office365', 'outlook', 'onedrive'] },
    { name: 'Apple', domains: ['apple.com', 'icloud.com'], tokens: ['apple', 'icloud', 'appleid'] },
    { name: 'Amazon', domains: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'aws.amazon.com'], tokens: ['amazon', 'aws'] },
    { name: 'Netflix', domains: ['netflix.com'], tokens: ['netflix'] },
    { name: 'Meta', domains: ['facebook.com', 'instagram.com', 'whatsapp.com', 'meta.com'], tokens: ['facebook', 'instagram', 'whatsapp'] },
    { name: 'GitHub', domains: ['github.com', 'githubusercontent.com'], tokens: ['github'] },
    { name: 'Binance', domains: ['binance.com'], tokens: ['binance'] },
    { name: 'Coinbase', domains: ['coinbase.com'], tokens: ['coinbase'] },
    { name: 'Chase', domains: ['chase.com'], tokens: ['chase'] },
    { name: 'State Bank of India', domains: ['onlinesbi.sbi', 'sbi.co.in'], tokens: ['onlinesbi', 'sbi'] },
    { name: 'HDFC Bank', domains: ['hdfcbank.com'], tokens: ['hdfcbank', 'hdfc'] },
    { name: 'Dropbox', domains: ['dropbox.com'], tokens: ['dropbox'] },
    { name: 'LinkedIn', domains: ['linkedin.com'], tokens: ['linkedin'] },
    { name: 'Cloudflare', domains: ['cloudflare.com'], tokens: ['cloudflare'] }
  ];

  const PHISHING_KEYWORDS = [
    'login', 'signin', 'sign-in', 'verify', 'verification', 'account',
    'update', 'billing', 'payment', 'confirm', 'suspend', 'suspended',
    'urgent', 'security', 'alert', 'wallet', 'kyc', 'otp', 'password',
    'unlock', 'recover', 'webscr', 'auth', 'credential', 'invoice'
  ];

  function levenshtein(a, b) {
    const m = a.length;
    const n = b.length;
    if (m === 0) return n;
    if (n === 0) return m;
    const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) dp[i][0] = i;
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        dp[i][j] = Math.min(
          dp[i - 1][j] + 1,
          dp[i][j - 1] + 1,
          dp[i - 1][j - 1] + cost
        );
      }
    }
    return dp[m][n];
  }

  function normalizeLookalike(str) {
    return str
      .toLowerCase()
      .replace(/0/g, 'o')
      .replace(/1/g, 'l')
      .replace(/3/g, 'e')
      .replace(/4/g, 'a')
      .replace(/5/g, 's')
      .replace(/7/g, 't')
      .replace(/rn/g, 'm')
      .replace(/vv/g, 'w');
  }

  function shannonEntropy(str) {
    if (!str) return 0;
    const freq = {};
    for (const ch of str) {
      freq[ch] = (freq[ch] || 0) + 1;
    }
    let entropy = 0;
    const len = str.length;
    for (const count of Object.values(freq)) {
      const p = count / len;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  function isIpv4(host) {
    const parts = host.split('.');
    if (parts.length !== 4) return false;
    return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
  }

  function isIpLikeHost(host) {
    if (!host) return false;
    const clean = host.replace(/^\[|\]$/g, '');
    if (isIpv4(clean)) return true;
    if (/^0x[0-9a-f]+$/i.test(clean) || /^\d{8,12}$/.test(clean)) return true; // hex or integer IP
    if (clean.includes(':')) return true; // IPv6 literal
    return false;
  }

  function splitDomainParts(hostname) {
    if (!hostname || isIpLikeHost(hostname)) {
      return { subdomain: '', registeredDomain: hostname || '', tld: '' };
    }
    const labels = hostname.toLowerCase().split('.').filter(Boolean);
    if (labels.length <= 1) {
      return { subdomain: '', registeredDomain: hostname, tld: labels[0] || '' };
    }
    const lastTwo = labels.slice(-2).join('.');
    if (labels.length >= 3 && MULTI_PART_SUFFIXES.has(lastTwo)) {
      return {
        subdomain: labels.slice(0, -3).join('.'),
        registeredDomain: labels.slice(-3).join('.'),
        tld: lastTwo
      };
    }
    return {
      subdomain: labels.slice(0, -2).join('.'),
      registeredDomain: lastTwo,
      tld: labels[labels.length - 1]
    };
  }

  function hasNonAsciiOrConfusables(str) {
    for (let i = 0; i < str.length; i++) {
      if (str.charCodeAt(i) > 127) return true;
    }
    return false;
  }

  function parseInputUrl(rawInput) {
    const trimmed = String(rawInput || '').trim();
    if (!trimmed) {
      return { error: 'Please enter a URL to scan.' };
    }
    if (/\s/.test(trimmed)) {
      return { error: 'URLs cannot contain spaces. Remove whitespace and try again.' };
    }

    const lower = trimmed.toLowerCase();
    if (lower.startsWith('javascript:') || lower.startsWith('data:') || lower.startsWith('vbscript:')) {
      return {
        dangerousScheme: lower.split(':')[0],
        raw: trimmed
      };
    }

    const hasExplicitScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed);
    const candidate = hasExplicitScheme ? trimmed : 'https://' + trimmed;

    try {
      const parsed = new URL(candidate);
      if (!parsed.hostname || (!parsed.hostname.includes('.') && !isIpLikeHost(parsed.hostname) && parsed.hostname !== 'localhost')) {
        return { error: 'Please enter a valid domain or full URL (e.g., https://example.com).' };
      }
      return {
        raw: trimmed,
        normalized: parsed.href,
        hasExplicitScheme,
        parsed
      };
    } catch (_) {
      return { error: 'Invalid URL format. Check syntax and try again.' };
    }
  }

  function detectBrandSpoofing(hostname, registeredDomain, subdomain, fullPathAndQuery, username) {
    const hostLower = hostname.toLowerCase();
    const regLower = registeredDomain.toLowerCase();
    const regRoot = regLower.split('.')[0] || '';
    const regNormalized = normalizeLookalike(regRoot);
    const decoyText = `${subdomain} ${username || ''}`.toLowerCase();

    for (const brand of PROTECTED_BRANDS) {
      const isOfficial = brand.domains.some(
        (d) => hostLower === d || hostLower.endsWith('.' + d) || regLower === d
      );
      if (isOfficial) {
        return { matched: false, officialBrand: brand.name };
      }

      for (const token of brand.tokens) {
        // 1. Decoy brand inside subdomain or '@' userinfo prefix
        if (decoyText.includes(token)) {
          return {
            matched: true,
            brand: brand.name,
            reason: `Uses "${token}" as a decoy prefix while actual registered domain is "${registeredDomain}".`,
            severity: 'fail',
            points: 30
          };
        }

        // 2. Brand token embedded in combo domain like paypal-verify-secure.com
        if (regRoot.includes(token) || regNormalized.includes(token)) {
          return {
            matched: true,
            brand: brand.name,
            reason: `Domain "${registeredDomain}" embeds "${brand.name}" keyword outside official domains.`,
            severity: 'fail',
            points: 28
          };
        }

        // 3. Typosquatting via Levenshtein on short root or dash-separated segments
        const segments = regRoot.split('-').filter((s) => s.length >= 3);
        for (const seg of [regRoot, regNormalized, ...segments]) {
          if (token.length >= 5 && seg.length >= 4) {
            const dist = levenshtein(seg, token);
            if (dist > 0 && dist <= 2) {
              return {
                matched: true,
                brand: brand.name,
                reason: `Lookalike typosquatting detected: "${seg}" closely resembles "${token}".`,
                severity: 'fail',
                points: 28
              };
            }
          }
        }
      }

      // 4. Brand keyword in path/query on unrelated suspicious host
      for (const token of brand.tokens) {
        if (token.length >= 5 && fullPathAndQuery.toLowerCase().includes(token)) {
          return {
            matched: true,
            brand: brand.name,
            reason: `Mentions "${brand.name}" in URL path/query while hosted on unrelated domain "${registeredDomain}".`,
            severity: 'warn',
            points: 14
          };
        }
      }
    }

    return { matched: false };
  }

  const ANALYSIS_METADATA = {
    engine: 'SafeLink Heuristic Engine v1.0',
    analysisType: 'heuristic',
    verifiedIntelligence: false,
    threatFeedChecked: false,
    activeUrlFetch: false,
    classificationLabel: 'Heuristic Risk Estimate (Unverified)',
    disclaimer:
      'Heuristic-based risk analysis only (lexical, structural, and brand-similarity rules). This result is NOT verified against external phishing blocklists or live threat intelligence feeds.'
  };

  function analyzeUrl(rawInput) {
    const parsedResult = parseInputUrl(rawInput);
    if (parsedResult.error) {
      return { ok: false, error: parsedResult.error };
    }

    // Immediate critical verdict for executable URI schemes
    if (parsedResult.dangerousScheme) {
      return {
        ok: true,
        url: parsedResult.raw,
        normalizedUrl: parsedResult.raw,
        score: 98,
        verdict: 'Phishing / Malicious',
        verdictLevel: 'danger',
        summary: `Executable "${parsedResult.dangerousScheme}:" URI detected. Never open links that execute inline scripts or payloads.`,
        recommendation: 'Block immediately. Executable URI schemes are commonly used for XSS, payload injection, and credential theft.',
        analyzedAt: new Date().toISOString(),
        analysisType: 'heuristic',
        verifiedIntelligence: false,
        analysisMetadata: { ...ANALYSIS_METADATA },
        anatomy: {
          scheme: parsedResult.dangerousScheme + ':',
          userinfo: 'None',
          subdomain: 'N/A',
          registeredDomain: 'Inline Payload',
          tld: 'N/A',
          port: 'N/A',
          path: parsedResult.raw.slice(0, 80),
          query: 'None'
        },
        checks: [
          {
            name: 'Executable URI Scheme',
            status: 'fail',
            detail: `Uses dangerous "${parsedResult.dangerousScheme}:" scheme instead of HTTP/HTTPS.`
          }
        ]
      };
    }

    const { parsed, raw, normalized, hasExplicitScheme } = parsedResult;
    const scheme = parsed.protocol.replace(':', '').toLowerCase();
    const hostname = parsed.hostname.toLowerCase();
    const { subdomain, registeredDomain, tld } = splitDomainParts(hostname);
    const fullPathAndQuery = `${parsed.pathname}${parsed.search}${parsed.hash}`;

    const checks = [];
    let score = 0;

    // 1. Transport Security (HTTPS vs HTTP)
    if (!hasExplicitScheme) {
      score += 4;
      checks.push({
        name: 'Transport Protocol',
        status: 'warn',
        detail: 'No protocol specified; defaulted to HTTPS for inspection. Verify the original link uses HTTPS.'
      });
    } else if (scheme !== 'https') {
      score += 18;
      checks.push({
        name: 'Transport Protocol',
        status: 'fail',
        detail: `Insecure "${scheme.toUpperCase()}" protocol detected. Traffic is unencrypted and prone to interception.`
      });
    } else {
      checks.push({
        name: 'Transport Protocol',
        status: 'pass',
        detail: 'Uses HTTPS encryption (note: attackers can still obtain SSL certs, so check other signals).'
      });
    }

    // 2. IP Address Hostname Check
    if (isIpLikeHost(hostname)) {
      score += 32;
      checks.push({
        name: 'IP Address Host',
        status: 'fail',
        detail: `Uses raw or obfuscated IP address (${hostname}) instead of a registered domain name.`
      });
    } else {
      checks.push({
        name: 'IP Address Host',
        status: 'pass',
        detail: 'Uses a standard domain name rather than a raw IP literal.'
      });
    }

    // 3. Homograph / Punycode & Unicode Confusables
    const hasPunycode =
      hostname.split('.').some((lbl) => lbl.startsWith('xn--')) ||
      (parsed.username && parsed.username.toLowerCase().split('.').some((lbl) => lbl.startsWith('xn--')));
    const hasRawUnicode = hasNonAsciiOrConfusables(raw);
    if (hasPunycode || hasRawUnicode) {
      score += 34;
      checks.push({
        name: 'IDN / Homograph Guard',
        status: 'fail',
        detail: hasPunycode
          ? `Punycode label ("xn--") detected — frequent vector for lookalike homograph spoofing.`
          : 'Non-ASCII / confusable Unicode characters detected in URL.'
      });
    } else {
      checks.push({
        name: 'IDN / Homograph Guard',
        status: 'pass',
        detail: 'Pure ASCII hostname with no Punycode or mixed-script homoglyph anomalies.'
      });
    }

    // 4. Userinfo '@' Credential Masking
    if (parsed.username || parsed.password || raw.includes('@')) {
      score += 30;
      checks.push({
        name: '"@" Credential Trap',
        status: 'fail',
        detail: `Contains "@" userinfo (${parsed.username || 'prefix'}) which masks the true destination host "${hostname}".`
      });
    } else {
      checks.push({
        name: '"@" Credential Trap',
        status: 'pass',
        detail: 'No "@" authority obfuscation present.'
      });
    }

    // 5. Brand Impersonation & Typosquatting
    const brandResult = detectBrandSpoofing(hostname, registeredDomain, subdomain, fullPathAndQuery, parsed.username);
    if (brandResult.matched) {
      score += brandResult.points;
      checks.push({
        name: 'Brand Impersonation',
        status: brandResult.severity,
        detail: brandResult.reason
      });
    } else {
      checks.push({
        name: 'Brand Impersonation',
        status: 'pass',
        detail: brandResult.officialBrand
          ? `Matches official ${brandResult.officialBrand} domain.`
          : 'No impersonation or typosquatting of monitored brands detected.'
      });
    }

    // 6. High-Risk TLD Intelligence
    if (tld && HIGH_RISK_TLDS.has(tld)) {
      score += 20;
      checks.push({
        name: 'TLD Reputation',
        status: 'fail',
        detail: `Top-level domain ".${tld}" is heavily abused in disposable phishing campaigns.`
      });
    } else {
      checks.push({
        name: 'TLD Reputation',
        status: 'pass',
        detail: tld ? `Standard TLD ".${tld}" without elevated abuse classification.` : 'IP-based host (no TLD).'
      });
    }

    // 7. URL Shortener / Obfuscated Redirector
    if (URL_SHORTENERS.has(registeredDomain)) {
      score += 24;
      checks.push({
        name: 'URL Shortener',
        status: 'warn',
        detail: `Uses link shortener "${registeredDomain}", hiding the final destination from pre-click inspection.`
      });
    } else {
      checks.push({
        name: 'URL Shortener',
        status: 'pass',
        detail: 'Direct destination URL (not masked behind a public link shortener).'
      });
    }

    // 8. Subdomain Nesting & Hyphen Anomaly
    const subLabels = subdomain ? subdomain.split('.').filter(Boolean) : [];
    const hyphenCount = (hostname.match(/-/g) || []).length;
    if (subLabels.length >= 3 || hyphenCount >= 3) {
      score += 16;
      checks.push({
        name: 'Subdomain & Hyphen Depth',
        status: 'warn',
        detail: `Unusual host complexity (${subLabels.length} subdomain levels, ${hyphenCount} hyphens) often used to mimic legit URLs.`
      });
    } else {
      checks.push({
        name: 'Subdomain & Hyphen Depth',
        status: 'pass',
        detail: `Clean hostname structure (${subLabels.length} subdomain level${subLabels.length === 1 ? '' : 's'}).`
      });
    }

    // 9. Phishing Urgency & Credential Keywords
    const lowerUrlBody = `${hostname}${fullPathAndQuery}`.toLowerCase();
    const matchedKeywords = PHISHING_KEYWORDS.filter((kw) => lowerUrlBody.includes(kw));
    if (matchedKeywords.length >= 2 && !brandResult.officialBrand) {
      score += 16;
      checks.push({
        name: 'Phishing Lure Keywords',
        status: 'warn',
        detail: `Multiple sensitive lure tokens found: ${matchedKeywords.slice(0, 4).join(', ')}.`
      });
    } else if (matchedKeywords.length === 1 && !brandResult.officialBrand && score >= 15) {
      score += 8;
      checks.push({
        name: 'Phishing Lure Keywords',
        status: 'warn',
        detail: `Contains credential/action keyword "${matchedKeywords[0]}" alongside other risk signals.`
      });
    } else {
      checks.push({
        name: 'Phishing Lure Keywords',
        status: 'pass',
        detail: 'No suspicious combination of credential-harvesting urgency keywords.'
      });
    }

    // 10. Non-Standard Port Check
    if (parsed.port && parsed.port !== '443' && parsed.port !== '80') {
      score += 18;
      checks.push({
        name: 'Network Port Check',
        status: 'fail',
        detail: `Specifies non-standard port ":${parsed.port}" — unusual for legitimate consumer web portals.`
      });
    } else {
      checks.push({
        name: 'Network Port Check',
        status: 'pass',
        detail: 'Uses standard default web port.'
      });
    }

    // 11. Shannon Entropy (Random / DGA Host Detection)
    const domainRoot = registeredDomain.split('.')[0] || hostname;
    const entropy = shannonEntropy(domainRoot);
    if (domainRoot.length >= 12 && entropy >= 3.7) {
      score += 14;
      checks.push({
        name: 'Domain Entropy Analysis',
        status: 'warn',
        detail: `High character randomness (entropy ${entropy.toFixed(2)}) consistent with auto-generated domains.`
      });
    } else {
      checks.push({
        name: 'Domain Entropy Analysis',
        status: 'pass',
        detail: `Normal lexical entropy (${entropy.toFixed(2)}) for domain root "${domainRoot}".`
      });
    }

    // 12. Length & Percent-Encoding Obfuscation
    const encodedMatches = (fullPathAndQuery.match(/%[0-9a-f]{2}/gi) || []).length;
    if (normalized.length > 115 || encodedMatches >= 5) {
      score += 12;
      checks.push({
        name: 'Length & Encoding Check',
        status: 'warn',
        detail: `Long or heavily encoded URL (${normalized.length} chars, ${encodedMatches} %xx tokens) may conceal redirect payloads.`
      });
    } else {
      checks.push({
        name: 'Length & Encoding Check',
        status: 'pass',
        detail: `Concise URL length (${normalized.length} chars) with minimal percent encoding.`
      });
    }

    const clampedScore = Math.max(0, Math.min(100, Math.round(score)));
    let verdict = 'Likely Safe';
    let verdictLevel = 'safe';
    let summary = 'No major phishing indicators were detected in this link’s structure or domain.';
    let recommendation = 'Still verify the sender context before entering passwords or sensitive personal information.';

    if (clampedScore >= 65) {
      verdict = 'High Risk Phishing';
      verdictLevel = 'danger';
      summary = 'Strong phishing or deception signals detected. Do not open this link or submit credentials.';
      recommendation = 'Do NOT click or sign in. Close the message, report the sender, and navigate directly via an official bookmark.';
    } else if (clampedScore >= 28) {
      verdict = 'Suspicious / Caution';
      verdictLevel = 'warn';
      summary = 'This link contains structural anomalies, obfuscation, or unverified elements that warrant caution.';
      recommendation = 'Avoid clicking directly. Expand shortened links or verify the destination independently through an official app.';
    }

    return {
      ok: true,
      url: raw,
      normalizedUrl: normalized,
      score: clampedScore,
      verdict,
      verdictLevel,
      summary,
      recommendation,
      analyzedAt: new Date().toISOString(),
      analysisType: 'heuristic',
      verifiedIntelligence: false,
      analysisMetadata: { ...ANALYSIS_METADATA },
      anatomy: {
        scheme: scheme.toUpperCase(),
        userinfo: parsed.username ? `${parsed.username}${parsed.password ? ':••••' : ''}` : 'None',
        subdomain: subdomain || 'None',
        registeredDomain: registeredDomain || hostname,
        tld: tld ? `.${tld}` : 'None',
        port: parsed.port || (scheme === 'https' ? '443 (default)' : '80 (default)'),
        path: parsed.pathname || '/',
        query: parsed.search || 'None'
      },
      checks
    };
  }

  global.SafeLinkAnalyzer = {
    analyzeUrl
  };
})(window);
