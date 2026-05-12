import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { Browser, chromium, Page } from 'playwright';

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

// Global browser instance
let browser: Browser | null = null;
let page: Page | null = null;
let lastHttpStatus: number | null = null;

type FormInputInfo = {
  name: string;
  type: string;
  id: string;
};

type FormInfo = {
  formIndex: number;
  action: string;
  method: string;
  inputCount: number;
  inputs: FormInputInfo[];
};

type PageSignalData = {
  forms: FormInfo[];
  formCount: number;
  inputCount: number;
  linkCount: number;
  visibleErrors: string[];
};

type RouteDiscoveryEntry = {
  route: string;
  url: string;
  title: string;
  formCount: number;
  inputCount: number;
  visibleErrorCount: number;
  score: number;
};

type NetworkLogEntry = {
  timestamp: string;
  method: string;
  url: string;
  status: number;
  statusText: string;
  resourceType: string;
};

type ScanFinding = {
  parameter: string;
  payload: string;
  reason: string;
};

type RouteAccessResult = {
  route: string;
  finalUrl: string;
  title: string;
  statusHint: string;
  signal: string;
};

type AccessControlScanOptions = {
  routeTargets: string[];
  apiTargets: string[];
  blockedStatuses: number[];
};

type ApiRequestOptions = {
  method: string;
  headers: Record<string, string>;
  jsonBody?: unknown;
  expectedStatus?: number;
};

type ChallengeStatusEntry = {
  id: string | number;
  name: string;
  solved: boolean;
  difficulty: string | number;
};

const networkLog: NetworkLogEntry[] = [];
const maxNetworkLogEntries = 200;

function appendNetworkLogEntry(entry: NetworkLogEntry): void {
  networkLog.push(entry);
  if (networkLog.length > maxNetworkLogEntries) {
    networkLog.splice(0, networkLog.length - maxNetworkLogEntries);
  }
}

function isAllowedLabUrl(targetUrl: string): boolean {
  try {
    const parsed = new URL(targetUrl);
    const allowedHosts = new Set(['localhost', '127.0.0.1']);
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && allowedHosts.has(parsed.hostname);
  } catch {
    return false;
  }
}

function truncatePayload(payload: string, length = 80): string {
  return payload.length > length ? `${payload.slice(0, length)}...` : payload;
}

function formatFindings(title: string, findings: ScanFinding[], extraInfo: string[] = []): string {
  let text = `${title}\n${'='.repeat(50)}\n`;
  extraInfo.forEach((line) => {
    text += `${line}\n`;
  });

  if (findings.length === 0) {
    text += `No obvious signals found.\n`;
    return text;
  }

  findings.forEach((finding, index) => {
    text += `${index + 1}. [SIGNAL] parameter=${finding.parameter}\n`;
    text += `   payload=${truncatePayload(finding.payload)}\n`;
    text += `   reason=${finding.reason}\n`;
  });

  return text;
}

function truncateText(value: string, maxLength = 800): string {
  return value.length > maxLength ? `${value.slice(0, maxLength)}...` : value;
}

function clampInteger(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, Math.trunc(value)));
}

function normalizeStringArray(value: unknown, maxItems = 30): string[] {
  if (!Array.isArray(value)) {
    return [];
  }

  return value
    .filter((entry): entry is string => typeof entry === 'string')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
    .slice(0, maxItems);
}

function normalizeNumberArray(value: unknown, min: number, max: number, maxItems = 20): number[] {
  if (!Array.isArray(value)) {
    return [];
  }

  return value
    .filter((entry): entry is number => typeof entry === 'number' && Number.isFinite(entry))
    .map((entry) => clampInteger(entry, min, max))
    .slice(0, maxItems);
}

function normalizeHeaderMap(value: unknown): Record<string, string> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return {};
  }

  const headers: Record<string, string> = {};
  Object.entries(value as Record<string, unknown>).forEach(([key, rawValue]) => {
    if (typeof rawValue === 'string' || typeof rawValue === 'number' || typeof rawValue === 'boolean') {
      headers[key] = String(rawValue);
    }
  });

  return headers;
}

function toAbsoluteTargetUrl(baseUrl: string, target: string): string {
  if (/^https?:\/\//i.test(target)) {
    return target;
  }

  if (target.startsWith('#')) {
    return `${baseUrl}/${target}`;
  }

  if (target.startsWith('/')) {
    return `${baseUrl}${target}`;
  }

  return `${baseUrl}/${target}`;
}

function getFilteredNetworkEntries(requestedCount: number, containsRaw: string): {
  selected: NetworkLogEntry[];
  matchingCount: number;
  contains: string;
} {
  const count = clampInteger(requestedCount, 1, 50);
  const contains = containsRaw.trim().toLowerCase();

  let entries = networkLog;
  if (contains.length > 0) {
    entries = entries.filter((entry) => entry.url.toLowerCase().includes(contains));
  }

  return {
    selected: entries.slice(-count),
    matchingCount: entries.length,
    contains
  };
}

function sanitizeScreenshotLabel(label: string | undefined): string {
  if (typeof label !== 'string') {
    return 'capture';
  }

  const trimmed = label.trim();
  if (trimmed.length === 0) {
    return 'capture';
  }

  return trimmed.replace(/[^a-zA-Z0-9-_]/g, '_');
}

async function saveScreenshot(currentPage: Page, label: string | undefined): Promise<string> {
  const screenshotDir = join(process.cwd(), 'artifacts');
  await mkdir(screenshotDir, { recursive: true });

  const sanitizedLabel = sanitizeScreenshotLabel(label);
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
  const screenshotPath = join(screenshotDir, `${sanitizedLabel}-${timestamp}.png`);

  await currentPage.screenshot({
    path: screenshotPath,
    fullPage: true
  });

  return screenshotPath;
}

function selectInterestingHeaders(headers: Record<string, string>): string[] {
  const interesting = ['content-type', 'content-length', 'set-cookie', 'server', 'x-powered-by'];
  const lines: string[] = [];

  interesting.forEach((name) => {
    const value = headers[name];
    if (value) {
      lines.push(`${name}: ${value}`);
    }
  });

  return lines;
}

async function runXssScan(targetUrl: string, maxPayloads = 12): Promise<string> {
  const payloads = [
    '<script>alert("XSS")</script>',
    '"><script>alert("XSS")</script>',
    '\'><script>alert(\'XSS\')</script>',
    '<img src=x onerror=alert("XSS")>',
    '<svg onload=alert("XSS")>',
    '<body onload=alert("XSS")>',
    "'-alert('XSS')-'",
    '";alert("XSS");//',
    '<img src=x onerror=alert(String.fromCharCode(88,83,83))>',
    '${alert("XSS")}',
    '{{constructor.constructor("alert(1)")()}}',
    '<iframe src="javascript:alert(1)"></iframe>'
  ].slice(0, Math.max(1, Math.min(maxPayloads, 20)));

  if (!browser) {
    browser = await chromium.launch({ headless: false, slowMo: 100 });
  }

  const context = await browser.newContext();
  const scanPage = await context.newPage();
  const findings: ScanFinding[] = [];
  const info: string[] = [];

  try {
    await scanPage.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 20000 });
    const parsed = new URL(targetUrl);
    const params = Array.from(parsed.searchParams.keys());

    if (params.length === 0) {
      info.push('[INFO] No URL query parameters were found for reflected testing.');
    }

    for (const param of params) {
      for (const payload of payloads) {
        const testUrl = new URL(targetUrl);
        testUrl.searchParams.set(param, payload);

        try {
          await scanPage.goto(testUrl.toString(), { waitUntil: 'domcontentloaded', timeout: 20000 });
          await scanPage.waitForTimeout(300);

          const pageHtml = await scanPage.content();
          if (pageHtml.includes(payload)) {
            findings.push({
              parameter: param,
              payload,
              reason: 'Payload appears reflected in response HTML.'
            });
          }
        } catch {
          continue;
        }
      }
    }

    const forms = await scanPage.$$('form');
    info.push(`[INFO] Forms detected on page: ${forms.length}.`);
  } finally {
    await context.close();
  }

  return formatFindings('XSS Scan Results', findings, info);
}

async function runSqlScan(targetUrl: string, maxPayloads = 10): Promise<string> {
  const payloads = [
    "' OR '1'='1",
    '" OR "1"="1',
    "admin'--",
    "' OR 1=1--",
    "' OR 'a'='a",
    "') OR ('1'='1",
    "' UNION SELECT NULL--",
    "' OR 1=1#",
    "' AND 1=2--",
    "' OR SLEEP(1)--"
  ].slice(0, Math.max(1, Math.min(maxPayloads, 20)));

  const sqlErrorMarkers = [
    'sql',
    'syntax error',
    'database error',
    'sqlite',
    'mysql',
    'postgres',
    'sequelize',
    'query failed',
    'unclosed quotation mark'
  ];

  if (!browser) {
    browser = await chromium.launch({ headless: false, slowMo: 100 });
  }

  const context = await browser.newContext();
  const scanPage = await context.newPage();
  const findings: ScanFinding[] = [];
  const info: string[] = [];

  try {
    const baselineResponse = await scanPage.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 20000 });
    const baselineStatus = baselineResponse?.status() ?? 200;

    const parsed = new URL(targetUrl);
    const params = Array.from(parsed.searchParams.keys());
    info.push(`[INFO] Baseline status: ${baselineStatus}.`);

    if (params.length === 0) {
      info.push('[INFO] No URL query parameters were found for SQL-style testing.');
    }

    for (const param of params) {
      for (const payload of payloads) {
        const testUrl = new URL(targetUrl);
        testUrl.searchParams.set(param, payload);

        try {
          const response = await scanPage.goto(testUrl.toString(), { waitUntil: 'domcontentloaded', timeout: 20000 });
          await scanPage.waitForTimeout(300);

          const status = response?.status() ?? 0;
          const bodyText = (await scanPage.content()).toLowerCase();
          const hasSqlMarker = sqlErrorMarkers.some((marker) => bodyText.includes(marker));
          const statusAnomaly = status !== 0 && status !== baselineStatus;

          if (hasSqlMarker || statusAnomaly) {
            const reasonParts: string[] = [];
            if (statusAnomaly) {
              reasonParts.push(`HTTP status changed from baseline ${baselineStatus} to ${status}`);
            }
            if (hasSqlMarker) {
              reasonParts.push('Potential SQL error marker detected in HTML content');
            }

            findings.push({
              parameter: param,
              payload,
              reason: reasonParts.join(' | ')
            });
          }
        } catch {
          continue;
        }
      }
    }
  } finally {
    await context.close();
  }

  return formatFindings('SQL Scan Results', findings, info);
}

async function runMisconfigScan(targetUrl: string): Promise<string> {
  if (!browser) {
    browser = await chromium.launch({ headless: false, slowMo: 100 });
  }

  const context = await browser.newContext();
  const info: string[] = [];
  const findings: string[] = [];

  try {
    const baseResponse = await context.request.get(targetUrl, { failOnStatusCode: false, timeout: 20000 });
    const headers = baseResponse.headers();

    const expectedHeaders = [
      'content-security-policy',
      'x-frame-options',
      'x-content-type-options',
      'referrer-policy',
      'permissions-policy'
    ];

    const missingHeaders = expectedHeaders.filter((header) => !headers[header]);
    if (missingHeaders.length > 0) {
      findings.push(`[SIGNAL] Missing security headers: ${missingHeaders.join(', ')}`);
    } else {
      info.push('[INFO] Common security headers are present in base response.');
    }

    const parsed = new URL(targetUrl);
    const probes = [
      '/robots.txt',
      '/security.txt',
      '/.well-known/security.txt',
      '/metrics',
      '/ftp',
      '/swagger',
      '/api-docs',
      '/score-board'
    ];

    for (const probe of probes) {
      const probeUrl = `${parsed.origin}${probe}`;
      try {
        const response = await context.request.get(probeUrl, { failOnStatusCode: false, timeout: 12000 });
        const status = response.status();
        if (status >= 200 && status < 300) {
          findings.push(`[SIGNAL] Publicly accessible endpoint: ${probeUrl} (status ${status})`);
        }
      } catch {
        continue;
      }
    }
  } finally {
    await context.close();
  }

  let text = `Misconfiguration Scan Results\n${'='.repeat(50)}\n`;
  info.forEach((line) => { text += `${line}\n`; });

  if (findings.length === 0) {
    text += 'No obvious misconfiguration signals found.\n';
  } else {
    findings.forEach((line, index) => {
      text += `${index + 1}. ${line}\n`;
    });
  }

  return text;
}

async function runAccessControlScan(baseUrl: string, options?: Partial<AccessControlScanOptions>): Promise<string> {
  const currentPage = await ensurePage();
  const results: RouteAccessResult[] = [];
  const info: string[] = [];
  const apiResults: string[] = [];

  const defaultRouteTargets = ['#/administration', '#/accounting', '#/basket'];
  const defaultApiTargets = ['/rest/user/whoami', '/api/Users', '/rest/basket/1'];
  const routeTargets = options?.routeTargets && options.routeTargets.length > 0
    ? options.routeTargets
    : defaultRouteTargets;
  const apiTargets = options?.apiTargets && options.apiTargets.length > 0
    ? options.apiTargets
    : defaultApiTargets;
  const blockedStatuses = options?.blockedStatuses && options.blockedStatuses.length > 0
    ? options.blockedStatuses
    : [401, 403];

  info.push(`[INFO] Blocked statuses considered: ${blockedStatuses.join(', ')}`);
  info.push(`[INFO] Route targets: ${routeTargets.length}, API targets: ${apiTargets.length}`);

  for (const route of routeTargets) {
    const targetUrl = toAbsoluteTargetUrl(baseUrl, route);
    try {
      const response = await currentPage.goto(targetUrl, {
        waitUntil: 'domcontentloaded',
        timeout: 15000
      });

      await currentPage.waitForTimeout(400);
      const title = await currentPage.title();
      const html = (await currentPage.content()).toLowerCase();
      const hasUnauthorizedMarker = html.includes('unauthorized') || html.includes('forbidden') || html.includes('access denied');
      const status = response?.status() ?? null;
      const blockedByStatus = status !== null && blockedStatuses.includes(status);

      results.push({
        route,
        finalUrl: currentPage.url(),
        title,
        statusHint: `${status ?? 'unknown'}`,
        signal: hasUnauthorizedMarker || blockedByStatus ? 'blocked' : 'potentially accessible'
      });
    } catch {
      results.push({
        route,
        finalUrl: targetUrl,
        title: 'navigation-error',
        statusHint: 'error',
        signal: 'error'
      });
    }
  }

  if (!browser) {
    browser = await chromium.launch({ headless: false, slowMo: 100 });
  }
  const context = await browser.newContext();
  const apiSignals: string[] = [];

  try {
    for (const apiPath of apiTargets) {
      const url = toAbsoluteTargetUrl(baseUrl, apiPath);
      if (!isAllowedLabUrl(url)) {
        apiResults.push(`[INFO] Skipped non-local API target: ${url}`);
        continue;
      }

      try {
        const response = await context.request.get(url, { failOnStatusCode: false, timeout: 12000 });
        const status = response.status();
        if (!blockedStatuses.includes(status)) {
          apiSignals.push(`[SIGNAL] API returned ${status} without expected auth block (${blockedStatuses.join(', ')}): ${url}`);
        } else {
          apiResults.push(`[INFO] API returned blocked status ${status}: ${url}`);
        }
      } catch {
        apiResults.push(`[INFO] API request failed: ${url}`);
      }
    }
  } finally {
    await context.close();
  }

  let text = `Access Control Scan Results\n${'='.repeat(50)}\n`;
  info.forEach((line) => {
    text += `${line}\n`;
  });

  results.forEach((result, index) => {
    text += `${index + 1}. Route ${result.route} => ${result.signal}\n`;
    text += `   statusHint=${result.statusHint}, title=${result.title}\n`;
    text += `   finalUrl=${result.finalUrl}\n`;
  });

  if (apiSignals.length > 0) {
    text += `\nAPI Signals:\n`;
    apiSignals.forEach((line) => {
      text += `- ${line}\n`;
    });
  } else {
    text += `\nNo obvious API access-control anomalies detected in quick checks.\n`;
  }

  if (apiResults.length > 0) {
    text += `\nAPI Info:\n`;
    apiResults.forEach((line) => {
      text += `- ${line}\n`;
    });
  }

  return text;
}

async function runApiRequest(targetUrl: string, options: ApiRequestOptions): Promise<string> {
  if (!browser) {
    browser = await chromium.launch({ headless: false, slowMo: 100 });
  }

  const context = await browser.newContext();
  const method = options.method.toUpperCase();
  const allowedMethods = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);

  try {
    if (!allowedMethods.has(method)) {
      return `API Request Result\n${'='.repeat(50)}\nError: Unsupported method "${method}".`;
    }

    const headers = { ...options.headers };
    const requestOptions: {
      method: string;
      headers: Record<string, string>;
      failOnStatusCode: boolean;
      timeout: number;
      data?: unknown;
    } = {
      method,
      headers,
      failOnStatusCode: false,
      timeout: 20000
    };

    if (options.jsonBody !== undefined) {
      requestOptions.data = options.jsonBody;
      if (!requestOptions.headers['content-type'] && !requestOptions.headers['Content-Type']) {
        requestOptions.headers['content-type'] = 'application/json';
      }
    }

    const response = await context.request.fetch(targetUrl, requestOptions);
    const status = response.status();
    const statusText = response.statusText();
    const responseHeaders = response.headers();
    const body = await response.text();
    const headerLines = selectInterestingHeaders(responseHeaders);

    let text = `API Request Result\n${'='.repeat(50)}\n`;
    text += `Method: ${method}\n`;
    text += `URL: ${targetUrl}\n`;
    text += `Status: ${status} ${statusText}\n`;

    if (typeof options.expectedStatus === 'number') {
      const expected = clampInteger(options.expectedStatus, 100, 599);
      const signal = status === expected
        ? `[INFO] Status matched expected value ${expected}.`
        : `[SIGNAL] Status ${status} did not match expected value ${expected}.`;
      text += `${signal}\n`;
    }

    if (headerLines.length > 0) {
      text += `\nResponse Headers:\n`;
      headerLines.forEach((line) => {
        text += `- ${line}\n`;
      });
    }

    text += `\nBody Preview:\n${truncateText(body, 900)}\n`;
    return text;
  } finally {
    await context.close();
  }
}

async function runJuiceChallengeStatus(
  baseUrl: string,
  nameContainsRaw: string,
  solvedOnly: boolean,
  limitRaw: number
): Promise<string> {
  if (!browser) {
    browser = await chromium.launch({ headless: false, slowMo: 100 });
  }

  const context = await browser.newContext();

  try {
    const url = `${baseUrl}/api/Challenges`;
    const response = await context.request.get(url, { failOnStatusCode: false, timeout: 15000 });
    const status = response.status();

    if (status < 200 || status > 299) {
      return `Juice Shop Challenge Status\n${'='.repeat(50)}\n[SIGNAL] Request failed with status ${status} for ${url}`;
    }

    const payload = await response.json() as unknown;
    const data = payload && typeof payload === 'object' ? (payload as { data?: unknown }).data : undefined;
    const list = Array.isArray(data) ? data : [];

    const challenges: ChallengeStatusEntry[] = list.flatMap((entry) => {
      if (!entry || typeof entry !== 'object') {
        return [];
      }

      const row = entry as Record<string, unknown>;
      if (typeof row.name !== 'string' || row.name.trim().length === 0) {
        return [];
      }

      const id = typeof row.id === 'number' || typeof row.id === 'string' ? row.id : 'n/a';
      const solved = typeof row.solved === 'boolean' ? row.solved : false;
      const difficulty = typeof row.difficulty === 'number' || typeof row.difficulty === 'string'
        ? row.difficulty
        : 'unknown';

      return [{
        id,
        name: row.name.trim(),
        solved,
        difficulty
      }];
    });

    const nameContains = nameContainsRaw.trim().toLowerCase();
    let filtered = challenges;
    if (nameContains.length > 0) {
      filtered = filtered.filter((entry) => entry.name.toLowerCase().includes(nameContains));
    }
    if (solvedOnly) {
      filtered = filtered.filter((entry) => entry.solved);
    }

    const limit = clampInteger(limitRaw, 1, 100);
    const selected = filtered.slice(0, limit);

    let text = `Juice Shop Challenge Status\n${'='.repeat(50)}\n`;
    text += `[INFO] Source endpoint: ${url}\n`;
    text += `[INFO] Total challenges returned: ${challenges.length}\n`;
    text += `[INFO] Filtered results: ${filtered.length}\n`;
    text += `[INFO] Showing up to: ${limit}\n`;

    if (selected.length === 0) {
      text += `No matching challenges found for current filter.\n`;
      return text;
    }

    selected.forEach((entry, index) => {
      text += `${index + 1}. id=${entry.id} | solved=${entry.solved ? 'yes' : 'no'} | difficulty=${entry.difficulty}\n`;
      text += `   name=${entry.name}\n`;
    });

    return text;
  } finally {
    await context.close();
  }
}

async function runEvidenceBundle(
  currentPage: Page,
  networkContainsRaw: string,
  networkCountRaw: number,
  screenshotLabel?: string
): Promise<string> {
  const url = currentPage.url();
  const title = await currentPage.title();
  const signals = await collectPageSignals(currentPage);
  const networkSelection = getFilteredNetworkEntries(networkCountRaw, networkContainsRaw);
  const screenshotPath = screenshotLabel ? await saveScreenshot(currentPage, screenshotLabel) : null;

  let text = `Evidence Bundle\n${'='.repeat(50)}\n`;
  text += `URL: ${url}\n`;
  text += `Title: ${title}\n`;
  text += `Last HTTP Status: ${lastHttpStatus ?? 'unknown'}\n`;
  text += `Forms: ${signals.formCount}, Inputs: ${signals.inputCount}, Links: ${signals.linkCount}, Alerts/Errors: ${signals.visibleErrors.length}\n`;

  if (signals.visibleErrors.length > 0) {
    text += `Visible Error/Alert Signals:\n`;
    signals.visibleErrors.forEach((entry) => {
      text += `- ${entry}\n`;
    });
  }

  if (networkSelection.selected.length === 0) {
    text += `\nNetwork Entries: none for current filter.\n`;
  } else {
    text += `\nNetwork Entries (${networkSelection.selected.length} shown of ${networkSelection.matchingCount} matching`;
    text += networkSelection.contains.length > 0 ? `, filter="${networkSelection.contains}"` : '';
    text += `):\n`;
    networkSelection.selected.forEach((entry, index) => {
      text += `${index + 1}. [${entry.timestamp}] ${entry.method} ${entry.status} ${entry.statusText} (${entry.resourceType})\n`;
      text += `   ${entry.url}\n`;
    });
  }

  if (screenshotPath) {
    text += `\nScreenshot: ${screenshotPath}\n`;
  }

  return text;
}

async function runClientStorageScan(currentPage: Page): Promise<string> {
  const scanData = await currentPage.evaluate(() => {
    const localEntries = Object.entries(localStorage);
    const sessionEntries = Object.entries(sessionStorage);
    const cookieEntries = document.cookie
      .split(';')
      .map((c) => c.trim())
      .filter((c) => c.length > 0)
      .map((c) => c.split('=')[0]);

    return {
      localEntries,
      sessionEntries,
      cookieEntries
    };
  });

  const riskyPattern = /(token|jwt|auth|secret|password|apikey|key)/i;
  const jwtPattern = /^[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+$/;

  const findings: string[] = [];
  const inspectEntries = [...scanData.localEntries, ...scanData.sessionEntries];

  inspectEntries.forEach(([key, value]) => {
    if (riskyPattern.test(key)) {
      findings.push(`[SIGNAL] Sensitive-looking key in storage: ${key}`);
    }
    if (jwtPattern.test(value)) {
      findings.push(`[SIGNAL] JWT-like value present in storage key: ${key}`);
    }
  });

  scanData.cookieEntries.forEach((cookieName) => {
    if (riskyPattern.test(cookieName)) {
      findings.push(`[SIGNAL] Sensitive-looking cookie name: ${cookieName}`);
    }
  });

  let text = `Client Storage Scan Results\n${'='.repeat(50)}\n`;
  text += `[INFO] localStorage keys: ${scanData.localEntries.length}\n`;
  text += `[INFO] sessionStorage keys: ${scanData.sessionEntries.length}\n`;
  text += `[INFO] cookies: ${scanData.cookieEntries.length}\n`;

  if (findings.length === 0) {
    text += `No obvious sensitive client-side storage patterns detected.\n`;
  } else {
    findings.forEach((finding, index) => {
      text += `${index + 1}. ${finding}\n`;
    });
  }

  return text;
}

async function ensurePage(): Promise<Page> {
  if (!browser) {
    browser = await chromium.launch({
      headless: false,
      slowMo: 100
    });
  }

  if (!page) {
    page = await browser.newPage();
    await page.setViewportSize({ width: 1280, height: 720 });

    page.on('response', (response) => {
      const request = response.request();
      appendNetworkLogEntry({
        timestamp: new Date().toISOString(),
        method: request.method(),
        url: response.url(),
        status: response.status(),
        statusText: response.statusText(),
        resourceType: request.resourceType()
      });
    });
  }

  return page;
}

async function collectPageSignals(currentPage: Page): Promise<PageSignalData> {
  return currentPage.evaluate(() => {
    const forms = Array.from(document.querySelectorAll('form')).map((form, index) => {
      const inputs = Array.from(form.querySelectorAll('input, textarea, select'));
      const inputDetails = inputs.map((input) => ({
        name: input.getAttribute('name') || 'unnamed',
        type: input.getAttribute('type') || input.tagName.toLowerCase(),
        id: input.getAttribute('id') || 'no-id'
      }));

      return {
        formIndex: index,
        action: form.getAttribute('action') || 'current page',
        method: form.getAttribute('method') || 'GET',
        inputCount: inputs.length,
        inputs: inputDetails
      };
    });

    const inputCount = document.querySelectorAll('input, textarea, select').length;
    const linkCount = document.querySelectorAll('a[href]').length;

    const errorSelectors = [
      '.error',
      '.alert',
      '.warning',
      '.mat-error',
      '.mat-mdc-snack-bar-label',
      '[role="alert"]',
      '[aria-live="assertive"]'
    ];

    const visibleErrors = Array.from(new Set(
      errorSelectors
        .flatMap((selector) => Array.from(document.querySelectorAll(selector)))
        .map((element) => (element.textContent || '').trim())
        .filter((text) => text.length > 0)
        .map((text) => text.length > 220 ? `${text.slice(0, 220)}...` : text)
    )).slice(0, 10);

    return {
      forms,
      formCount: forms.length,
      inputCount,
      linkCount,
      visibleErrors
    };
  });
}

function buildPageReport(url: string, title: string, signals: PageSignalData): string {
  const urlObj = new URL(url);
  const urlParams = Array.from(urlObj.searchParams.entries());

  let report = `Page Analysis: ${title}\nURL: ${url}\n`;
  report += `Last HTTP Status: ${lastHttpStatus ?? 'unknown'}\n\n`;

  report += `Quick Stats:\n`;
  report += `  - Forms: ${signals.formCount}\n`;
  report += `  - Inputs/Textareas/Selects: ${signals.inputCount}\n`;
  report += `  - Links: ${signals.linkCount}\n\n`;

  if (urlParams.length > 0) {
    report += `URL Parameters (${urlParams.length} found):\n`;
    urlParams.forEach(([key, value]) => {
      report += `  - ${key}: ${value}\n`;
    });
    report += `\n`;
  }

  if (signals.visibleErrors.length > 0) {
    report += `Visible Error/Alert Signals (${signals.visibleErrors.length}):\n`;
    signals.visibleErrors.forEach((errorText) => {
      report += `  - ${errorText}\n`;
    });
    report += `\n`;
  }

  report += `Form Analysis (${signals.forms.length} forms found):\n\n`;
  signals.forms.forEach((form) => {
    report += `Form #${form.formIndex + 1}:\n`;
    report += `  Action: ${form.action}\n`;
    report += `  Method: ${form.method.toUpperCase()}\n`;
    report += `  Input Fields (${form.inputCount} fields):\n`;
    form.inputs.forEach((input) => {
      report += `    - ${input.name} (${input.type}) [id=${input.id}]\n`;
    });
    report += `\n`;
  });

  if (signals.forms.length === 0) {
    report += `No forms found on this page.\n`;
  }

  return report;
}

async function discoverRoutes(currentPage: Page, routes: string[]): Promise<RouteDiscoveryEntry[]> {
  const results: RouteDiscoveryEntry[] = [];

  for (const route of routes) {
    const normalizedRoute = route.startsWith('/') || route.startsWith('#/')
      ? route
      : `#/${route}`;

    const targetUrl = normalizedRoute.startsWith('#/')
      ? `http://localhost:3000/${normalizedRoute}`
      : `http://localhost:3000${normalizedRoute}`;

    try {
      const response = await currentPage.goto(targetUrl, {
        waitUntil: 'domcontentloaded',
        timeout: 8000
      });

      lastHttpStatus = response?.status() ?? lastHttpStatus;
      await currentPage.waitForTimeout(400);

      const title = await currentPage.title();
      const signals = await collectPageSignals(currentPage);
      const score = (signals.formCount * 4) + (signals.inputCount * 2) + signals.visibleErrors.length;

      results.push({
        route: normalizedRoute,
        url: currentPage.url(),
        title,
        formCount: signals.formCount,
        inputCount: signals.inputCount,
        visibleErrorCount: signals.visibleErrors.length,
        score
      });
    } catch {
      continue;
    }
  }

  return results.sort((a, b) => b.score - a.score);
}

const server = new Server(
  {
    name: "mcp-security-scanner",
    version: "1.0.0",
  },
  {
    capabilities: {
      tools: {},
    },
  }
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: "browser_navigate",
      description: "Opens the browser and navigates to the specified URL. The browser window will be visible on screen.",
      inputSchema: {
        type: "object",
        properties: {
          url: {
            type: "string",
            description: "The URL to navigate to"
          }
        },
        required: ["url"]
      }
    },
    {
      name: "browser_get_content",
      description: "Returns a concise page analysis including forms, URL params, and visible error/alert signals.",
      inputSchema: {
        type: "object",
        properties: {}
      }
    },
    {
      name: "browser_fill_and_submit",
      description: "Fills one or more fields by selector and submits by selector click or Enter key.",
      inputSchema: {
        type: "object",
        properties: {
          fields: {
            type: "object",
            description: "Map of CSS selector to value to fill, for example {\"input[name=email]\":\"demo@local\"}."
          },
          submitSelector: {
            type: "string",
            description: "Optional CSS selector for submit button to click."
          },
          waitMs: {
            type: "number",
            description: "Optional delay after submit in milliseconds (default 1200)."
          }
        },
        required: ["fields"]
      }
    },
    {
      name: "browser_screenshot",
      description: "Captures a full-page screenshot and returns the saved artifact path.",
      inputSchema: {
        type: "object",
        properties: {
          label: {
            type: "string",
            description: "Optional label prefix for screenshot filename."
          }
        }
      }
    },
    {
      name: "browser_get_network_log",
      description: "Returns recent network responses observed by the browser page.",
      inputSchema: {
        type: "object",
        properties: {
          count: {
            type: "number",
            description: "Optional number of latest entries to return (default 10, max 50)."
          },
          contains: {
            type: "string",
            description: "Optional case-insensitive substring filter for URL matching."
          }
        }
      }
    },
    {
      name: "browser_discover_routes",
      description: "Probes common Juice Shop SPA routes and returns ranked targets for deeper testing.",
      inputSchema: {
        type: "object",
        properties: {
          maxRoutes: {
            type: "number",
            description: "Optional max number of ranked routes to return (default 8, max 20)."
          }
        }
      }
    },
    {
      name: "xss_scan",
      description: "Runs reflected XSS-style URL parameter payload checks for local lab targets.",
      inputSchema: {
        type: "object",
        properties: {
          url: {
            type: "string",
            description: "Target URL for scanning (localhost/127.0.0.1 only)."
          },
          maxPayloads: {
            type: "number",
            description: "Optional max payload count (default 12, max 20)."
          }
        },
        required: ["url"]
      }
    },
    {
      name: "sql_scan",
      description: "Runs SQLi-style URL parameter payload checks for local lab targets.",
      inputSchema: {
        type: "object",
        properties: {
          url: {
            type: "string",
            description: "Target URL for scanning (localhost/127.0.0.1 only)."
          },
          maxPayloads: {
            type: "number",
            description: "Optional max payload count (default 10, max 20)."
          }
        },
        required: ["url"]
      }
    },
    {
      name: "misconfig_scan",
      description: "Checks common security headers and exposed endpoints for local lab targets.",
      inputSchema: {
        type: "object",
        properties: {
          url: {
            type: "string",
            description: "Base URL for scanning (localhost/127.0.0.1 only)."
          }
        },
        required: ["url"]
      }
    },
    {
      name: "access_control_scan",
      description: "Performs quick unauthenticated checks for privileged routes and APIs on local Juice Shop.",
      inputSchema: {
        type: "object",
        properties: {
          baseUrl: {
            type: "string",
            description: "Base URL (default http://localhost:3000)."
          },
          routeTargets: {
            type: "array",
            description: "Optional list of route targets to probe (e.g. [\"#/administration\",\"#/accounting\"]).",
            items: {
              type: "string"
            }
          },
          apiTargets: {
            type: "array",
            description: "Optional list of API paths/URLs to probe (e.g. [\"/api/Users\",\"/rest/user/whoami\"]).",
            items: {
              type: "string"
            }
          },
          blockedStatuses: {
            type: "array",
            description: "Optional list of statuses considered blocked (default [401,403]).",
            items: {
              type: "number"
            }
          }
        }
      }
    },
    {
      name: "api_request",
      description: "Sends a controlled HTTP request to a local target and returns status, key headers, and body preview.",
      inputSchema: {
        type: "object",
        properties: {
          url: {
            type: "string",
            description: "Target URL (localhost/127.0.0.1 only)."
          },
          method: {
            type: "string",
            description: "HTTP method (GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS). Default GET."
          },
          headers: {
            type: "object",
            description: "Optional request headers map."
          },
          jsonBody: {
            type: "object",
            description: "Optional JSON body for non-GET requests."
          },
          expectedStatus: {
            type: "number",
            description: "Optional expected HTTP status for quick mismatch signaling."
          }
        },
        required: ["url"]
      }
    },
    {
      name: "juice_challenge_status",
      description: "Fetches Juice Shop challenge progress and returns compact solved/unsolved status lines.",
      inputSchema: {
        type: "object",
        properties: {
          baseUrl: {
            type: "string",
            description: "Base URL (default http://localhost:3000)."
          },
          nameContains: {
            type: "string",
            description: "Optional case-insensitive filter on challenge name."
          },
          solvedOnly: {
            type: "boolean",
            description: "If true, returns solved challenges only."
          },
          limit: {
            type: "number",
            description: "Optional max number of rows to return (default 20, max 100)."
          }
        }
      }
    },
    {
      name: "evidence_bundle",
      description: "Returns one evidence block: current page signals, filtered network lines, and optional screenshot.",
      inputSchema: {
        type: "object",
        properties: {
          networkContains: {
            type: "string",
            description: "Optional case-insensitive substring filter for network URLs."
          },
          networkCount: {
            type: "number",
            description: "Optional number of network entries to include (default 12, max 50)."
          },
          screenshotLabel: {
            type: "string",
            description: "Optional label. If provided, a screenshot is captured and path included."
          }
        }
      }
    },
    {
      name: "client_storage_scan",
      description: "Inspects localStorage, sessionStorage, and cookie names for sensitive patterns.",
      inputSchema: {
        type: "object",
        properties: {}
      }
    },
    {
      name: "browser_close",
      description: "Closes the browser and releases resources",
      inputSchema: {
        type: "object",
        properties: {}
      }
    }
  ]
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;

  switch (name) {
    case "browser_navigate": {
      try {
        const url = args?.url as string;

        const currentPage = await ensurePage();

        // Navigate to URL
        const response = await currentPage.goto(url, {
          waitUntil: "domcontentloaded",
          timeout: 30000
        });

        const title = await currentPage.title();
        const status = response?.status() || null;
        lastHttpStatus = status;

        return {
          content: [{
            type: "text",
            text: `Browser opened and navigated to page.\\n\\nURL: ${url}\\nTitle: ${title}\\nHTTP Status: ${status ?? 'unknown'}`
          }]
        };
      } catch (error) {
        return {
          content: [{
            type: "text",
            text: `Error: ${error}`
          }]
        };
      }
    }
    case "browser_get_content": {
      try {
        if (!page) {
          return {
            content: [{
              type: "text",
              text: "Browser is not open. Use browser_navigate first."
            }]
          };
        }

        const url = page.url();
        const title = await page.title();
        const signals = await collectPageSignals(page);
        const report = buildPageReport(url, title, signals);

        return {
          content: [{
            type: "text",
            text: report
          }]
        };
      } catch (error) {
        return {
          content: [{
            type: "text",
            text: `Error: ${error}`
          }]
        };
      }
    }
    case "browser_fill_and_submit": {
      try {
        if (!page) {
          return {
            content: [{
              type: "text",
              text: "Browser is not open. Use browser_navigate first."
            }]
          };
        }

        const fields = (args?.fields ?? {}) as Record<string, string>;
        const submitSelector = args?.submitSelector as string | undefined;
        const waitMs = typeof args?.waitMs === 'number' ? args.waitMs : 1200;

        const fieldEntries = Object.entries(fields);
        if (fieldEntries.length === 0) {
          return {
            content: [{
              type: "text",
              text: "No fields provided. Pass at least one selector/value pair in fields."
            }]
          };
        }

        for (const [selector, value] of fieldEntries) {
          await page.waitForSelector(selector, { timeout: 5000 });
          await page.fill(selector, value);
        }

        if (submitSelector) {
          await page.waitForSelector(submitSelector, { timeout: 5000 });
          await page.click(submitSelector);
        } else {
          const firstSelector = fieldEntries[0]?.[0];
          if (firstSelector) {
            await page.focus(firstSelector);
            await page.keyboard.press('Enter');
          }
        }

        await page.waitForTimeout(waitMs);
        await page.waitForLoadState('domcontentloaded', { timeout: 5000 }).catch(() => undefined);

        const url = page.url();
        const title = await page.title();
        const signals = await collectPageSignals(page);
        const report = buildPageReport(url, title, signals);

        return {
          content: [{
            type: "text",
            text: `Filled ${fieldEntries.length} field(s) and submitted.\\n\\n${report}`
          }]
        };
      } catch (error) {
        return {
          content: [{
            type: "text",
            text: `Error: ${error}`
          }]
        };
      }
    }
    case "browser_screenshot": {
      try {
        if (!page) {
          return {
            content: [{
              type: "text",
              text: "Browser is not open. Use browser_navigate first."
            }]
          };
        }

        const label = typeof args?.label === 'string' ? args.label : undefined;
        const screenshotPath = await saveScreenshot(page, label);

        return {
          content: [{
            type: "text",
            text: `Screenshot saved.\\nPath: ${screenshotPath}\\nURL: ${page.url()}`
          }]
        };
      } catch (error) {
        return {
          content: [{
            type: "text",
            text: `Error: ${error}`
          }]
        };
      }
    }
    case "browser_get_network_log": {
      try {
        const requestedCount = typeof args?.count === 'number' ? args.count : 10;
        const contains = typeof args?.contains === 'string' ? args.contains.trim().toLowerCase() : '';
        const { selected, matchingCount } = getFilteredNetworkEntries(requestedCount, contains);

        if (selected.length === 0) {
          return {
            content: [{
              type: "text",
              text: "No network log entries found for the current filter."
            }]
          };
        }

        let text = `Network Log Entries (${selected.length} shown of ${matchingCount} matching):\n`;
        selected.forEach((entry, index) => {
          text += `${index + 1}. [${entry.timestamp}] ${entry.method} ${entry.status} ${entry.statusText} (${entry.resourceType})\n`;
          text += `   ${entry.url}\n`;
        });

        return {
          content: [{
            type: "text",
            text
          }]
        };
      } catch (error) {
        return {
          content: [{
            type: "text",
            text: `Error: ${error}`
          }]
        };
      }
    }
    case "browser_discover_routes": {
      try {
        const currentPage = await ensurePage();
        const maxRoutesArg = typeof args?.maxRoutes === 'number' ? Math.trunc(args.maxRoutes) : 8;
        const maxRoutes = Math.max(1, Math.min(20, maxRoutesArg));

        const defaultRoutes = [
          '#/',
          '#/search?q=apple',
          '#/login',
          '#/register',
          '#/contact',
          '#/score-board',
          '#/complain',
          '#/basket',
          '#/administration',
          '#/accounting',
          '#/profile',
          '#/photo-wall'
        ];

        const discovered = await discoverRoutes(currentPage, defaultRoutes);
        const top = discovered.slice(0, maxRoutes);

        if (top.length === 0) {
          return {
            content: [{
              type: 'text',
              text: 'No routes were discovered. Ensure Juice Shop is running at http://localhost:3000 and try again.'
            }]
          };
        }

        let text = `Route Discovery (${top.length} shown):\n`;
        top.forEach((entry, index) => {
          text += `${index + 1}. ${entry.route} (score=${entry.score})\n`;
          text += `   Title: ${entry.title}\n`;
          text += `   URL: ${entry.url}\n`;
          text += `   Forms: ${entry.formCount}, Inputs: ${entry.inputCount}, Visible alerts/errors: ${entry.visibleErrorCount}\n`;
        });

        text += `\nSuggested next step: navigate to the top 2 routes and run browser_get_content before any payload testing.`;

        return {
          content: [{
            type: 'text',
            text
          }]
        };
      } catch (error) {
        return {
          content: [{
            type: 'text',
            text: `Error: ${error}`
          }]
        };
      }
    }
    case "xss_scan": {
      try {
        const url = args?.url as string | undefined;
        if (!url) {
          return {
            content: [{ type: 'text', text: 'URL parameter is required.' }]
          };
        }

        if (!isAllowedLabUrl(url)) {
          return {
            content: [{
              type: 'text',
              text: 'Only localhost/127.0.0.1 targets are allowed for this demo scanner.'
            }]
          };
        }

        const maxPayloads = typeof args?.maxPayloads === 'number' ? Math.trunc(args.maxPayloads) : 12;
        const text = await runXssScan(url, maxPayloads);

        return {
          content: [{ type: 'text', text }]
        };
      } catch (error) {
        return {
          content: [{ type: 'text', text: `Error: ${error}` }]
        };
      }
    }
    case "sql_scan": {
      try {
        const url = args?.url as string | undefined;
        if (!url) {
          return {
            content: [{ type: 'text', text: 'URL parameter is required.' }]
          };
        }

        if (!isAllowedLabUrl(url)) {
          return {
            content: [{
              type: 'text',
              text: 'Only localhost/127.0.0.1 targets are allowed for this demo scanner.'
            }]
          };
        }

        const maxPayloads = typeof args?.maxPayloads === 'number' ? Math.trunc(args.maxPayloads) : 10;
        const text = await runSqlScan(url, maxPayloads);

        return {
          content: [{ type: 'text', text }]
        };
      } catch (error) {
        return {
          content: [{ type: 'text', text: `Error: ${error}` }]
        };
      }
    }
    case "misconfig_scan": {
      try {
        const url = args?.url as string | undefined;
        if (!url) {
          return {
            content: [{ type: 'text', text: 'URL parameter is required.' }]
          };
        }

        if (!isAllowedLabUrl(url)) {
          return {
            content: [{ type: 'text', text: 'Only localhost/127.0.0.1 targets are allowed for this demo scanner.' }]
          };
        }

        const text = await runMisconfigScan(url);
        return {
          content: [{ type: 'text', text }]
        };
      } catch (error) {
        return {
          content: [{ type: 'text', text: `Error: ${error}` }]
        };
      }
    }
    case "access_control_scan": {
      try {
        const baseUrlRaw = (args?.baseUrl as string | undefined) ?? 'http://localhost:3000';
        if (!isAllowedLabUrl(baseUrlRaw)) {
          return {
            content: [{ type: 'text', text: 'Only localhost/127.0.0.1 targets are allowed for this demo scanner.' }]
          };
        }

        const parsed = new URL(baseUrlRaw);
        const normalizedBaseUrl = `${parsed.protocol}//${parsed.host}`;
        const routeTargets = normalizeStringArray(args?.routeTargets, 30);
        const apiTargets = normalizeStringArray(args?.apiTargets, 30);
        const blockedStatuses = normalizeNumberArray(args?.blockedStatuses, 100, 599, 10);
        const text = await runAccessControlScan(normalizedBaseUrl, {
          routeTargets,
          apiTargets,
          blockedStatuses
        });

        return {
          content: [{ type: 'text', text }]
        };
      } catch (error) {
        return {
          content: [{ type: 'text', text: `Error: ${error}` }]
        };
      }
    }
    case "api_request": {
      try {
        const url = args?.url as string | undefined;
        if (!url) {
          return {
            content: [{ type: 'text', text: 'URL parameter is required.' }]
          };
        }

        if (!isAllowedLabUrl(url)) {
          return {
            content: [{ type: 'text', text: 'Only localhost/127.0.0.1 targets are allowed for this demo scanner.' }]
          };
        }

        const method = typeof args?.method === 'string' && args.method.trim().length > 0
          ? args.method.trim().toUpperCase()
          : 'GET';
        const headers = normalizeHeaderMap(args?.headers);
        const expectedStatus = typeof args?.expectedStatus === 'number' ? args.expectedStatus : undefined;
        const jsonBody = args?.jsonBody;
        const text = await runApiRequest(url, {
          method,
          headers,
          jsonBody,
          expectedStatus
        });

        return {
          content: [{ type: 'text', text }]
        };
      } catch (error) {
        return {
          content: [{ type: 'text', text: `Error: ${error}` }]
        };
      }
    }
    case "juice_challenge_status": {
      try {
        const baseUrlRaw = (args?.baseUrl as string | undefined) ?? 'http://localhost:3000';
        if (!isAllowedLabUrl(baseUrlRaw)) {
          return {
            content: [{ type: 'text', text: 'Only localhost/127.0.0.1 targets are allowed for this demo scanner.' }]
          };
        }

        const parsed = new URL(baseUrlRaw);
        const normalizedBaseUrl = `${parsed.protocol}//${parsed.host}`;
        const nameContains = typeof args?.nameContains === 'string' ? args.nameContains : '';
        const solvedOnly = args?.solvedOnly === true;
        const limit = typeof args?.limit === 'number' ? args.limit : 20;
        const text = await runJuiceChallengeStatus(normalizedBaseUrl, nameContains, solvedOnly, limit);

        return {
          content: [{ type: 'text', text }]
        };
      } catch (error) {
        return {
          content: [{ type: 'text', text: `Error: ${error}` }]
        };
      }
    }
    case "evidence_bundle": {
      try {
        if (!page) {
          return {
            content: [{
              type: 'text',
              text: 'Browser is not open. Use browser_navigate first.'
            }]
          };
        }

        const networkContains = typeof args?.networkContains === 'string' ? args.networkContains : '';
        const networkCount = typeof args?.networkCount === 'number' ? args.networkCount : 12;
        const screenshotLabel = typeof args?.screenshotLabel === 'string' ? args.screenshotLabel : undefined;
        const text = await runEvidenceBundle(page, networkContains, networkCount, screenshotLabel);

        return {
          content: [{ type: 'text', text }]
        };
      } catch (error) {
        return {
          content: [{ type: 'text', text: `Error: ${error}` }]
        };
      }
    }
    case "client_storage_scan": {
      try {
        const currentPage = await ensurePage();
        const text = await runClientStorageScan(currentPage);

        return {
          content: [{ type: 'text', text }]
        };
      } catch (error) {
        return {
          content: [{ type: 'text', text: `Error: ${error}` }]
        };
      }
    }
    case "browser_close": {
      try {
        if (browser) {
          await browser.close();
          browser = null;
          page = null;
          lastHttpStatus = null;
          networkLog.length = 0;
        }
        return {
          content: [{
            type: "text",
            text: "Browser closed."
          }]
        };
      } catch (error) {
        return {
          content: [{
            type: "text",
            text: `Error: ${error}`
          }]
        };
      }
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
});

// Cleanup on exit
process.on("SIGINT", async () => {
  if (browser) {
    await browser.close();
  }
  process.exit(0);
});

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("MCP Security Scanner started (with Playwright)");
}

main().catch(console.error);
