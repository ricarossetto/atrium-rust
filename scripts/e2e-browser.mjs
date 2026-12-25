#!/usr/bin/env node
// Suíte E2E full-stack real em Chromium headless (atrium-server + atrium-ui WASM sob CSP real).
// ZERO HTTP mocks: todas as chamadas batem diretamente no servidor real em 127.0.0.1.
// Todos os dados, certificados e segredos são 100% sintéticos e efêmeros; nenhum segredo é logado.

import crypto from "node:crypto";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const require = createRequire(import.meta.url);

function parseArgs(argv) {
  const args = { baseUrl: "", outPath: "", atriumBin: "", staticDir: "" };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === "--base-url") {
      args.baseUrl = argv[++i] || "";
    } else if (token === "--out") {
      args.outPath = argv[++i] || "";
    } else if (token === "--atrium-bin") {
      args.atriumBin = argv[++i] || "";
    } else if (token === "--static-dir") {
      args.staticDir = argv[++i] || "";
    } else if (token === "-h" || token === "--help") {
      console.log("Uso: node scripts/e2e-browser.mjs --base-url http://127.0.0.1:<porta> --atrium-bin <binário> --static-dir <bundle> [--out <json>]");
      process.exit(0);
    } else {
      throw new Error(`Argumento desconhecido: ${token}`);
    }
  }
  if (!args.baseUrl) {
    throw new Error("--base-url é obrigatório.");
  }
  const parsed = new URL(args.baseUrl);
  if (parsed.protocol !== "http:" || parsed.hostname !== "127.0.0.1") {
    throw new Error(`Apenas loopback http://127.0.0.1:<porta> é permitido (recebido: ${parsed.origin}).`);
  }
  args.baseUrl = parsed.origin;
  return args;
}

function loadPlaywright() {
  const candidates = [];
  if (process.env.PLAYWRIGHT_MODULE) {
    candidates.push(process.env.PLAYWRIGHT_MODULE);
  }
  const scriptDir = path.dirname(new URL(import.meta.url).pathname);
  const repoRoot = path.resolve(scriptDir, "..");
  candidates.push(
    path.join(repoRoot, "node_modules", "playwright"),
    "playwright",
  );
  for (const candidate of candidates) {
    try {
      const mod = require(candidate);
      if (mod && mod.chromium) {
        return { chromium: mod.chromium, source: candidate };
      }
    } catch {
      // tenta o próximo caminho local já instalado
    }
  }
  throw new Error("Playwright não encontrado localmente. Defina PLAYWRIGHT_MODULE (sem downloads).");
}

function assert(cond, message) {
  if (!cond) {
    throw new Error(message);
  }
}

function sanitizeText(text, sensitiveStrings) {
  let out = String(text ?? "");
  for (const secret of sensitiveStrings) {
    if (secret && secret.length >= 6) {
      out = out.split(secret).join("[REDACTED]");
    }
  }
  return out;
}

// RFC 4648 Base32 (sem padding) para TOTP e validação de vazamento.
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

function base32Decode(input) {
  const clean = String(input || "").toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error("Caractere inválido em segredo Base32.");
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

// RFC 6238 TOTP (HMAC-SHA1, 6 dígitos, passo 30s) em JS puro + node:crypto.
function computeTotp(secretBase32, unixMs = Date.now()) {
  const key = base32Decode(secretBase32);
  const step = Math.floor(unixMs / 1000 / 30);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hmac = crypto.createHmac("sha1", key).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, "0");
}

async function computeFreshTotp(secretBase32) {
  const remMs = 30_000 - (Date.now() % 30_000);
  if (remMs < 2500) {
    await new Promise((resolve) => setTimeout(resolve, remMs + 250));
  }
  return computeTotp(secretBase32, Date.now());
}

// Encoder protobuf mínimo para MigrationPayload (otpauth-migration://offline?data=...).
function pushVarint(arr, value) {
  let v = BigInt(value);
  while (true) {
    let byte = Number(v & 0x7fn);
    v >>= 7n;
    if (v !== 0n) {
      byte |= 0x80;
    }
    arr.push(byte);
    if (v === 0n) {
      break;
    }
  }
}

function pushLenDelim(arr, fieldNumber, buf) {
  pushVarint(arr, (fieldNumber << 3) | 2);
  pushVarint(arr, buf.length);
  for (const b of buf) {
    arr.push(b);
  }
}

function pushVarintField(arr, fieldNumber, value) {
  pushVarint(arr, fieldNumber << 3);
  pushVarint(arr, value);
}

function buildOtpEntry({ secret, name, issuer, algorithm, digits, otpType }) {
  const entry = [];
  pushLenDelim(entry, 1, secret);
  pushLenDelim(entry, 2, Buffer.from(name, "utf8"));
  pushLenDelim(entry, 3, Buffer.from(issuer, "utf8"));
  pushVarintField(entry, 4, algorithm);
  pushVarintField(entry, 5, digits);
  pushVarintField(entry, 6, otpType);
  return Buffer.from(entry);
}

function buildMigrationUri(entries) {
  const payload = [];
  for (const entry of entries) {
    pushLenDelim(payload, 1, entry);
  }
  pushVarintField(payload, 2, 1); // version
  pushVarintField(payload, 3, 1); // batch_size
  pushVarintField(payload, 4, 0); // batch_index
  const b64 = Buffer.from(payload).toString("base64");
  return `otpauth-migration://offline?data=${encodeURIComponent(b64)}`;
}

// Gera um certificado A1/PFX sintético efêmero em tmpDir via openssl (sem rede e sem arquivos no repo).
function generateSyntheticPfx(tmpDir, password) {
  const keyPath = path.join(tmpDir, "client.key");
  const certPath = path.join(tmpDir, "client.crt");
  const pfxPath = path.join(tmpDir, "cert-sintetico-e2e.pfx");
  const env = { ...process.env, E2E_PFX_PASS: password };

  execFileSync(
    "openssl",
    ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", keyPath],
    { stdio: "pipe", env },
  );
  execFileSync(
    "openssl",
    [
      "req",
      "-new",
      "-x509",
      "-key",
      keyPath,
      "-sha256",
      "-days",
      "30",
      "-subj",
      "/CN=ADVOGADA SINTETICA E2E:12345678901/O=ATRIUM Testes/C=BR",
      "-addext",
      "basicConstraints=CA:FALSE",
      "-addext",
      "keyUsage=digitalSignature",
      "-addext",
      "extendedKeyUsage=clientAuth",
      "-out",
      certPath,
    ],
    { stdio: "pipe", env },
  );
  execFileSync(
    "openssl",
    [
      "pkcs12",
      "-export",
      "-inkey",
      keyPath,
      "-in",
      certPath,
      "-out",
      pfxPath,
      "-passout",
      "env:E2E_PFX_PASS",
    ],
    { stdio: "pipe", env },
  );

  const pfxBytes = fs.readFileSync(pfxPath);
  const pfxBase64Prefix = pfxBytes.toString("base64").slice(0, 32);
  return { pfxPath, pfxBase64Prefix };
}

async function checkStorageHygiene(page, allowThemeOnly = true) {
  const snapshot = await page.evaluate(() => ({
    localKeys: Object.keys(window.localStorage),
    sessionKeys: Object.keys(window.sessionStorage),
  }));
  const badLocal = snapshot.localKeys.filter((k) => (allowThemeOnly ? k !== "atrium_theme" : true));
  const badSession = snapshot.sessionKeys;
  return {
    ok: badLocal.length === 0 && badSession.length === 0,
    badLocal,
    badSession,
  };
}

async function checkNoSecretInDomAndStorage(page, sensitiveStrings) {
  const checkList = sensitiveStrings.filter((s) => s && s.length >= 8);
  const found = await page.evaluate((needles) => {
    const html = document.documentElement ? document.documentElement.innerHTML : "";
    const localVals = Object.entries(window.localStorage).map(([k, v]) => `${k}=${v}`).join("\n");
    const sessionVals = Object.entries(window.sessionStorage).map(([k, v]) => `${k}=${v}`).join("\n");
    const hits = [];
    for (let i = 0; i < needles.length; i += 1) {
      const n = needles[i];
      if (html.includes(n)) {
        hits.push(`dom:#${i}`);
      }
      if (localVals.includes(n)) {
        hits.push(`localStorage:#${i}`);
      }
      if (sessionVals.includes(n)) {
        hits.push(`sessionStorage:#${i}`);
      }
    }
    return hits;
  }, checkList);
  return found;
}

async function waitForResponseMatching(page, method, pathPrefix, timeoutMs = 15000) {
  return page.waitForResponse(
    (resp) => {
      if (resp.request().method() !== method) {
        return false;
      }
      const u = new URL(resp.url());
      return u.pathname === pathPrefix || u.pathname.startsWith(pathPrefix);
    },
    { timeout: timeoutMs },
  );
}

async function checkXssClean(page) {
  return page.evaluate(() => {
    const badImgs = document.querySelectorAll("img[onerror]").length;
    const inlineScripts = Array.from(document.scripts).filter((s) => {
      if (s.src) {
        return false;
      }
      return true;
    }).length;
    const xssGlobal = typeof window.__e2eXssTriggered !== "undefined";
    return badImgs + inlineScripts + (xssGlobal ? 1 : 0);
  });
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const { chromium } = loadPlaywright();
  const runStartMs = Date.now();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "atrium-e2e-assets-"));
  fs.chmodSync(tmpDir, 0o700);

  // Segredos sintéticos mantidos exclusivamente em memória; nunca gravados no relatório ou logs.
  const sensitiveStrings = [];
  const adminPassword = `Atrium-E2E-${crypto.randomBytes(6).toString("hex")}!9`;
  const pfxPassword = `Pfx-E2E-${crypto.randomBytes(6).toString("hex")}!7`;
  const qrSecret0 = crypto.randomBytes(20);
  const qrSecret1 = crypto.randomBytes(20);
  const qrSecret0B32 = base32Encode(qrSecret0);
  const qrSecret1B32 = base32Encode(qrSecret1);
  sensitiveStrings.push(adminPassword, pfxPassword, qrSecret0B32, qrSecret1B32);

  const report = {
    ok: false,
    mode: "full-stack-real-zero-mocks",
    baseUrl: args.baseUrl,
    startedAt: new Date(runStartMs).toISOString(),
    durationMs: 0,
    csp: {
      present: false,
      hasScriptSelfWasmUnsafeEval: false,
      hasFrameAncestorsNone: false,
      header: "",
    },
    counts: {
      pageErrors: 0,
      cspViolations: 0,
      consoleErrors: 0,
      http5xx: 0,
      externalRequests: 0,
      storageLeaks: 0,
      xssDetected: 0,
      secretLeaks: 0,
    },
    diagnostics: {
      pageErrors: [],
      cspViolations: [],
      consoleErrors: [],
      http5xx: [],
      externalRequests: [],
      storageLeaks: [],
      secretLeaks: [],
    },
    steps: [],
  };

  let browser;
  let currentStep = "init";
  const step = async (name, fn) => {
    currentStep = name;
    const t0 = Date.now();
    const details = (await fn()) || {};
    const elapsedMs = Date.now() - t0;
    report.steps.push({ name, ok: true, durationMs: elapsedMs, details });
    console.log(`[e2e] OK ${name} (${elapsedMs}ms)`);
  };

  try {
    browser = await chromium.launch({
      headless: true,
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });
    const context = await browser.newContext({
      acceptDownloads: true,
      viewport: { width: 1440, height: 900 },
    });

    // Monitoramento contínuo de todas as abas desde o frame 0 (sem mockar nenhuma rota HTTP).
    await context.addInitScript(() => {
      window.__e2eCspViolations = [];
      document.addEventListener("securitypolicyviolation", (ev) => {
        window.__e2eCspViolations.push({
          violatedDirective: ev.violatedDirective || "",
          effectiveDirective: ev.effectiveDirective || "",
          blockedURI: ev.blockedURI || "",
          sourceFile: ev.sourceFile || "",
          lineNumber: ev.lineNumber || 0,
        });
      });
    });

    let expectedMfaChallenges = 0;
    const expectedHttpConsole = [];
    const collectCsp = async (tab) => {
      report.diagnostics.cspViolations.push(...(await tab.evaluate(() => window.__e2eCspViolations || [])));
    };
    const monitor = (tab) => {
      tab.on("pageerror", (err) => {
        report.diagnostics.pageErrors.push({
          step: currentStep,
          message: sanitizeText(err?.message || String(err), sensitiveStrings),
        });
      });

      tab.on("console", (msg) => {
        if (msg.type() === "error") {
          // O Chromium registra todo 401 como erro; só o desafio de 2FA esperado é descontado.
          const from = msg.location()?.url || "";
          if (expectedMfaChallenges > 0 && from.endsWith("/api/auth/login") && msg.text().includes("401")) {
            expectedMfaChallenges -= 1;
            return;
          }
          const expectedIdx = expectedHttpConsole.findIndex(
            (item) => from.endsWith(item.path) && msg.text().includes(String(item.status)),
          );
          if (expectedIdx >= 0) {
            expectedHttpConsole.splice(expectedIdx, 1);
            return;
          }
          report.diagnostics.consoleErrors.push({
            step: currentStep,
            text: sanitizeText(msg.text(), sensitiveStrings),
          });
        }
      });

      tab.on("request", (req) => {
        const url = req.url();
        if (
          !url.startsWith(args.baseUrl) &&
          !url.startsWith("data:") &&
          !url.startsWith("blob:")
        ) {
          report.diagnostics.externalRequests.push(url.slice(0, 200));
        }
      });

      tab.on("response", (resp) => {
        const status = resp.status();
        if (status >= 500) {
          const u = new URL(resp.url());
          report.diagnostics.http5xx.push({
            method: resp.request().method(),
            path: u.pathname,
            status,
          });
        }
        if (resp.request().method() === "GET") {
          const u = new URL(resp.url());
          if (u.origin === args.baseUrl && u.pathname === "/" && !report.csp.present) {
            const csp = resp.headers()["content-security-policy"] || "";
            if (csp) {
              report.csp.present = true;
              report.csp.header = csp;
              report.csp.hasScriptSelfWasmUnsafeEval = csp.includes("script-src 'self' 'wasm-unsafe-eval'");
              report.csp.hasFrameAncestorsNone = csp.includes("frame-ancestors 'none'");
            }
          }
        }
      });
    };
    context.on("page", monitor);
    const page = await context.newPage();

    // 1. Deep-link pré-login (/?screen=calculos) + Setup inicial real em 2 etapas com TOTP RFC 6238
    await step("setup_deeplink_and_mfa_totp", async () => {
      const rootResp = await page.goto(`${args.baseUrl}/?screen=calculos`, {
        waitUntil: "networkidle",
      });
      assert(rootResp && rootResp.ok(), `GET /?screen=calculos falhou: ${rootResp?.status()}`);
      assert(report.csp.present, "Header Content-Security-Policy ausente em GET /.");
      assert(
        report.csp.hasScriptSelfWasmUnsafeEval,
        "CSP sem script-src 'self' 'wasm-unsafe-eval'.",
      );
      assert(report.csp.hasFrameAncestorsNone, "CSP sem frame-ancestors 'none'.");

      await page.waitForSelector("#go-access", { timeout: 15000 });
      assert((await page.locator("#cnis-import-submit").count()) === 0, "Conteúdo de Cálculos exposto antes do setup.");
      assert((await page.locator("#credential-audit-panel").count()) === 0, "Painel de auditoria exposto antes do setup.");
      assert((await page.locator("#backups-title").count()) === 0, "Backups expostos antes do setup.");

      const preStorage = await checkStorageHygiene(page);
      if (!preStorage.ok) {
        report.diagnostics.storageLeaks.push({ phase: "pre-setup", ...preStorage });
      }

      // Em DemoPreview, abrir Acesso não sobrescreve o deep-link pendente ?screen=calculos.
      await page.click("#go-access");
      await page.waitForSelector('form[data-form="auth"][data-mode="setup"]', { timeout: 15000 });
      assert(
        (await page.evaluate(() => window.location.search)) === "?screen=calculos",
        "Deep-link ?screen=calculos foi perdido ao abrir a tela de setup.",
      );

      await page.fill("#auth-display-name", "Advogada Sintetica E2E");
      await page.fill("#auth-username", "admin.e2e");
      await page.fill("#auth-email", "admin.e2e@example.test");
      await page.fill("#auth-oab", "123456");
      await page.fill("#auth-oab-uf", "RS");
      await page.fill("#auth-password", adminPassword);
      await page.fill("#auth-confirm-password", adminPassword);

      const [setupResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/auth/setup"),
        page.click('button[data-action="auth-submit"]'),
      ]);
      assert(setupResp.ok(), `POST /api/auth/setup retornou HTTP ${setupResp.status()}`);

      await page.waitForSelector('form[data-form="auth"][data-mode="setup-verify"]', {
        timeout: 15000,
      });

      // Verifica QR Code SVG pure-Rust inline (CSP estrita) e botão de 1 clique "Continuar sem verificação em duas etapas".
      await page.waitForSelector("#setup-qr-svg-wrap svg.qr-svg", { timeout: 10000 });
      const qrSvgInfo = await page.evaluate(() => {
        const svg = document.querySelector("#setup-qr-svg-wrap svg.qr-svg");
        if (!svg) return null;
        return {
          outer: svg.outerHTML,
          viewBox: svg.getAttribute("viewBox") || "",
          hasPath: Boolean(svg.querySelector("path[d]")),
          hasStyleAttr: /style=/i.test(svg.outerHTML),
          hasScript: /<script|javascript:/i.test(svg.outerHTML),
        };
      });
      assert(qrSvgInfo && qrSvgInfo.hasPath && qrSvgInfo.viewBox.startsWith("0 0 "), "QR SVG inválido no setup 2FA.");
      assert(!qrSvgInfo.hasStyleAttr, "QR SVG não pode conter atributo style inline.");
      assert(!qrSvgInfo.hasScript, "QR SVG não pode conter script ou javascript:.");
      assert((await page.locator("#auth-skip-mfa").count()) === 0, "Checkbox redundante #auth-skip-mfa ainda presente.");
      assert(
        ((await page.locator("#setup-skip-mfa").textContent()) || "").includes("Continuar sem verificação em duas etapas"),
        "Botão de 1 clique 'Continuar sem verificação em duas etapas' ausente no setup 2FA.",
      );

      // Exporta o QR SVG real gerado por qrcodegen para PNG real via data URL (respeitando img-src 'self' data:)
      // para provar decodificação pure-Rust/WASM (rqrr) com window.BarcodeDetector = undefined.
      const setupQrPngBase64 = await page.evaluate(async (svgMarkup) => {
        const bytes = new TextEncoder().encode(svgMarkup);
        let binary = "";
        for (const b of bytes) binary += String.fromCharCode(b);
        const dataUrlSvg = `data:image/svg+xml;base64,${btoa(binary)}`;
        const img = new Image();
        img.src = dataUrlSvg;
        await img.decode();
        const size = 360;
        const canvas = document.createElement("canvas");
        canvas.width = size;
        canvas.height = size;
        const ctx = canvas.getContext("2d");
        ctx.fillStyle = "#ffffff";
        ctx.fillRect(0, 0, size, size);
        ctx.drawImage(img, 0, 0, size, size);
        const dataUrl = canvas.toDataURL("image/png");
        return dataUrl.replace(/^data:image\/png;base64,/, "");
      }, qrSvgInfo.outer);
      const setupQrPngPath = path.join(tmpDir, "setup-qr-real.png");
      fs.writeFileSync(setupQrPngPath, Buffer.from(setupQrPngBase64, "base64"));

      // Abre o <details> manual para ler o segredo RFC 6238 e validar o fallback.
      await page.click("#setup-manual-details > summary");
      await page.waitForSelector("#setup-manual-secret", { state: "visible", timeout: 10000 });
      const manualSecret = (await page.locator("#setup-manual-secret").textContent())?.trim() || "";
      assert(manualSecret.length >= 16, "Segredo TOTP manual ausente ou curto no setup.");
      assert(!qrSvgInfo.outer.includes(manualSecret), "Segredo TOTP vazou no SVG do setup 2FA.");
      sensitiveStrings.push(manualSecret);

      const totpCode = await computeFreshTotp(manualSecret);
      sensitiveStrings.push(totpCode);
      await page.fill("#auth-setup-code", totpCode);

      const [verifyResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/auth/setup/verify"),
        page.click('button[data-action="auth-submit"]'),
      ]);
      assert(verifyResp.ok(), `POST /api/auth/setup/verify retornou HTTP ${verifyResp.status()}`);
      const verifyJson = await verifyResp.json();
      const recoveryCodes = Array.isArray(verifyJson?.recoveryCodes) ? verifyJson.recoveryCodes : [];
      for (const rc of recoveryCodes) {
        sensitiveStrings.push(String(rc));
      }
      globalThis.__e2eAdminTotpSecret = manualSecret;
      globalThis.__e2eAdminRecoveryCodes = recoveryCodes.slice();

      await page.waitForFunction(
        () =>
          window.location.search === "?screen=calculos" &&
          document.querySelector("#page-title")?.textContent?.trim() === "Cálculos",
        { timeout: 15000 },
      );
      await page.waitForSelector("#cnis-import-submit", { timeout: 10000 });
      await page.waitForSelector("#calc-run-submit", { timeout: 10000 });

      const postSetupStorage = await checkStorageHygiene(page);
      if (!postSetupStorage.ok) {
        report.diagnostics.storageLeaks.push({ phase: "post-setup", ...postSetupStorage });
      }
      const leaks = await checkNoSecretInDomAndStorage(page, sensitiveStrings);
      if (leaks.length > 0) {
        report.diagnostics.secretLeaks.push({ phase: "post-setup", hits: leaks });
      }

      // Guarda caminho do PNG QR para o passo 3.
      globalThis.__e2eSetupQrPngPath = setupQrPngPath;

      return {
        mfaMode: "totp-rfc6238",
        qrSvgRendered: true,
        skipMfaOneClickButton: true,
        urlAfterLogin: await page.evaluate(() => window.location.search),
        titleAfterLogin: (await page.locator("#page-title").textContent())?.trim() || "",
      };
    });

    // 2. Cálculos + Importação CNIS + Fator Previdenciário (0.31 / 0.26) + Memorial HTML real (anti-XSS + sha256)
    await step("calculations_cnis_fator_and_memorial_html", async () => {
      await page.fill("#cnis-text", "01/2024 2.500,00\n02/2024 2.700,00\n");
      const [cnisResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/calculations/cnis/import"),
        page.click("#cnis-import-submit"),
      ]);
      assert(cnisResp.ok(), `POST /api/calculations/cnis/import retornou HTTP ${cnisResp.status()}`);
      const cnisJson = await cnisResp.json();
      assert(cnisJson.ok === true && Array.isArray(cnisJson.links) && cnisJson.links.length > 0, "CNIS sem vínculos.");
      await page.waitForSelector("#cnis-import-result", { timeout: 10000 });

      await page.selectOption("#calc-run-kind", "previdenciario");
      await page.click("#calc-advanced > summary");
      await page.waitForSelector("#calc-run-payload", { state: "visible", timeout: 10000 });

      // Masculino: alfa 0.31 sem +5 anos.
      const payloadMasc = {
        sexo: "masculino",
        competencias: [
          { competencia: "2024-01", salario: "3000.00" },
          { competencia: "2024-02", salario: "3200.00" },
        ],
        fatorPrevidenciario: {
          idadeAnos: 60,
          tempoContribuicaoMeses: 420,
          expectativaSobrevidaAnos: "22",
        },
      };
      await page.fill("#calc-run-payload", JSON.stringify(payloadMasc));
      const [runMascResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/calculations/run"),
        page.click("#calc-run-submit"),
      ]);
      assert(runMascResp.ok(), `POST /api/calculations/run (masc) retornou HTTP ${runMascResp.status()}`);
      const runMascJson = await runMascResp.json();
      assert(
        String(runMascJson?.result?.fatorPrevidenciario?.alfa) === "0.31",
        `Esperado alfa 0.31 (masculino), recebido: ${runMascJson?.result?.fatorPrevidenciario?.alfa}`,
      );
      assert(
        Number(runMascJson?.result?.fatorPrevidenciario?.acrescimoMulherAnos) === 0,
        "Esperado acrescimoMulherAnos 0.",
      );
      await page.waitForSelector("#calc-run-result", { timeout: 10000 });

      // Feminino: alfa 0.26 sem +5 anos.
      const payloadFem = {
        sexo: "feminino",
        competencias: [
          { competencia: "2024-01", salario: "3000.00" },
          { competencia: "2024-02", salario: "3200.00" },
        ],
        fatorPrevidenciario: {
          idadeAnos: 60,
          tempoContribuicaoMeses: 360,
          expectativaSobrevidaAnos: "24",
        },
      };
      await page.fill("#calc-run-payload", JSON.stringify(payloadFem));
      const [runFemResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/calculations/run"),
        page.click("#calc-run-submit"),
      ]);
      assert(runFemResp.ok(), `POST /api/calculations/run (fem) retornou HTTP ${runFemResp.status()}`);
      const runFemJson = await runFemResp.json();
      assert(
        String(runFemJson?.result?.fatorPrevidenciario?.alfa) === "0.26",
        `Esperado alfa 0.26 (feminino), recebido: ${runFemJson?.result?.fatorPrevidenciario?.alfa}`,
      );
      assert(
        Number(runFemJson?.result?.fatorPrevidenciario?.acrescimoMulherAnos) === 0,
        "Esperado acrescimoMulherAnos 0 para feminino (sem +5 anos).",
      );

      // Memorial HTML real com metadados hostis (anti-XSS).
      const hostileTitle = "Memorial <img src=x onerror=alert(1)> E2E";
      const hostileParty = "Segurada <img src=x onerror=alert(2)> Teste";
      await page.fill("#memorial-titulo", hostileTitle);
      await page.fill("#memorial-processo", "5000001-79.2026.8.21.0016");
      await page.fill("#memorial-interessado", hostileParty);

      const [memResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/calculations/memorial"),
        page.click("#calc-memorial-generate"),
      ]);
      assert(memResp.ok(), `POST /api/calculations/memorial retornou HTTP ${memResp.status()}`);
      const memJson = await memResp.json();
      assert(memJson.ok === true && typeof memJson.sha256 === "string" && memJson.sha256.length === 64, "Resposta de memorial inválida.");

      await page.waitForSelector("#calc-memorial-result", { timeout: 10000 });
      const kpiRows = await page.locator("#calc-memorial-result table.data-table tbody tr").count();
      assert(kpiRows > 0, "Tabela de resumo/KPIs do memorial não foi renderizada.");

      const domXss = await checkXssClean(page);
      report.counts.xssDetected += domXss;
      assert(domXss === 0, `XSS ou script inline detectado no DOM após memorial (${domXss}).`);

      const [download] = await Promise.all([
        page.waitForEvent("download", { timeout: 10000 }),
        page.click("#calc-memorial-download"),
      ]);
      const suggested = download.suggestedFilename();
      assert(/^[A-Za-z0-9._-]+\.html$/.test(suggested), `Nome de arquivo inseguro no download: ${suggested}`);
      assert(!suggested.includes(".."), `Path traversal no filename do download: ${suggested}`);

      const dlPath = await download.path();
      assert(dlPath, "Download do memorial não produziu arquivo local.");
      const dlBytes = fs.readFileSync(dlPath);
      const dlHtml = dlBytes.toString("utf8");
      const dlSha = crypto.createHash("sha256").update(dlBytes).digest("hex");

      assert(/<!doctype html>/i.test(dlHtml), "Memorial baixado sem <!doctype html>.");
      assert(dlHtml.includes("script-src 'none'"), "Memorial baixado sem CSP script-src 'none'.");
      assert(!dlHtml.includes("<img src=x onerror="), "Payload XSS não foi escapado no memorial baixado.");
      assert(dlHtml.includes("&lt;img"), "Payload hostil esperado escapado como &lt;img não encontrado.");
      assert(dlSha === memJson.sha256, `SHA-256 divergente no download (esperado ${memJson.sha256}, obtido ${dlSha}).`);

      // Cálculo LC 142 (aposentadoria PcD) real via UI -> POST /api/calculations/run.
      await page.selectOption("#calc-run-kind", "lc142");
      const payloadLc142 = {
        sex: "M",
        birthDate: "1965-01-10",
        der: "2025-02-10",
        modality: "tempo",
        periods: [
          { start: "1990-01-01", end: "2024-12-31", degree: "leve" },
        ],
      };
      await page.fill("#calc-run-payload", JSON.stringify(payloadLc142));
      const [runLc142Resp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/calculations/run"),
        page.click("#calc-run-submit"),
      ]);
      assert(runLc142Resp.ok(), `POST /api/calculations/run (lc142) retornou HTTP ${runLc142Resp.status()}`);
      const runLc142Json = await runLc142Resp.json();
      assert(runLc142Json?.ok === true && runLc142Json?.kind === "lc142", "Resposta LC 142 inválida.");
      await page.waitForSelector("#calc-run-result", { timeout: 10000 });

      return {
        cnisLinks: cnisJson.links.length,
        fatorAlfaMasc: runMascJson.result.fatorPrevidenciario.alfa,
        fatorAlfaFem: runFemJson.result.fatorPrevidenciario.alfa,
        memorialKpiRows: kpiRows,
        downloadFilename: suggested,
        downloadBytes: dlBytes.length,
        sha256Verified: true,
      };
    });

    // 3. Cofre Judicial: PFX sintético + otpauth-migration:// multi-conta + Auditoria
    await step("judicial_vault_pfx_migration_qr_and_audit", async () => {
      const { pfxPath, pfxBase64Prefix } = generateSyntheticPfx(tmpDir, pfxPassword);
      sensitiveStrings.push(pfxBase64Prefix);

      // Índice 0: incompatível (TOTP SHA256); índice 1: compatível (TOTP SHA1/6 Eproc TJRS).
      const entry0 = buildOtpEntry({
        secret: qrSecret0,
        name: "incompat.e2e@tjrs.jus.br",
        issuer: "Banco Teste",
        algorithm: 2, // SHA256 -> incompatível
        digits: 1, // 6
        otpType: 2, // TOTP
      });
      const entry1 = buildOtpEntry({
        secret: qrSecret1,
        name: "advogada.e2e@tjrs.jus.br",
        issuer: "Eproc TJRS",
        algorithm: 1, // SHA1 -> compatível
        digits: 1, // 6 -> compatível
        otpType: 2, // TOTP -> compatível
      });
      const migrationUri = buildMigrationUri([entry0, entry1]);
      sensitiveStrings.push(migrationUri);

      await page.click("#nav-credenciais");
      await page.waitForFunction(
        () =>
          window.location.search === "?screen=credenciais" &&
          document.querySelector("#credentials-tab-vault.is-active") !== null &&
          document.querySelector("#credentials-go-create") !== null,
        { timeout: 10000 },
      );

      // Abre a aba Novo Cadastro pelo botão rápido da aba Cofre.
      await page.click("#credentials-go-create");
      await page.waitForFunction(
        () =>
          window.location.search === "?screen=credenciais&tab=create" &&
          document.querySelector("#credential-totp") !== null,
        { timeout: 10000 },
      );

      // Validação visível: enviar sem Rótulo deve destacar campo, exibir alerta perto do submit e focar.
      await page.click('button[data-action="credential-submit"]');
      await page.waitForSelector("#credential-label-error", { timeout: 10000 });
      const invalidCheck = await page.evaluate(() => {
        const input = document.querySelector("#credential-label");
        return {
          ariaInvalid: input?.getAttribute("aria-invalid"),
          hasInvalidClass: Boolean(input?.classList.contains("is-invalid")),
          activeId: document.activeElement?.id || "",
          hasSubmitError: Boolean(document.querySelector("#credential-submit-error")),
        };
      });
      assert(invalidCheck.ariaInvalid === "true", "Esperado aria-invalid='true' em #credential-label.");
      assert(invalidCheck.hasInvalidClass, "Esperado classe is-invalid em #credential-label.");
      assert(invalidCheck.activeId === "credential-label", `Esperado foco em #credential-label, obtido '${invalidCheck.activeId}'.`);
      assert(invalidCheck.hasSubmitError, "Alerta #credential-submit-error ausente próximo ao botão.");

      // Prova real de decodificação de imagem PNG QR via rqrr em WASM com window.BarcodeDetector = undefined.
      const bdUndefined = await page.evaluate(() => {
        Object.defineProperty(window, "BarcodeDetector", {
          value: undefined,
          configurable: true,
          writable: true,
        });
        return typeof window.BarcodeDetector === "undefined";
      });
      assert(bdUndefined === true, "Não foi possível definir window.BarcodeDetector = undefined.");
      assert(globalThis.__e2eSetupQrPngPath, "PNG QR real do setup não foi gerado.");
      await page.setInputFiles("#credential-qr-file", globalThis.__e2eSetupQrPngPath);
      await page.waitForFunction(
        () =>
          (document.querySelector("#credential-qr-status")?.textContent || "").includes("QR Code lido."),
        { timeout: 15000 },
      );
      const leaksAfterWasmQr = await checkNoSecretInDomAndStorage(page, sensitiveStrings);
      if (leaksAfterWasmQr.length > 0) {
        report.diagnostics.secretLeaks.push({ phase: "qr-wasm-png", hits: leaksAfterWasmQr });
      }
      assert(leaksAfterWasmQr.length === 0, "Vazamento de segredo após decodificar PNG QR via rqrr WASM.");

      // I-3: falha de validação em outro campo (Rótulo vazio) preserva o QR já lido em memória.
      await page.click('button[data-action="credential-submit"]');
      await page.waitForSelector("#credential-label-error", { timeout: 10000 });
      const qrPreserved = await page.evaluate(() =>
        (document.querySelector("#credential-qr-status")?.textContent || "").includes("QR Code lido."),
      );
      assert(qrPreserved, "I-3: QR carregado em memória foi descartado após erro em #credential-label.");

      // Limpa o QR lido da imagem antes de testar otpauth-migration:// multi-conta.
      await page.click("#credential-qr-clear-btn");
      await page.waitForFunction(
        () =>
          document.querySelector("#credential-qr-status")?.textContent?.trim() === "",
        { timeout: 10000 },
      );

      await page.fill("#credential-totp", migrationUri);
      const [inspectResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/judicial/credentials/inspect-qr"),
        page.click("#credential-qr-inspect"),
      ]);
      assert(inspectResp.ok(), `POST /api/judicial/credentials/inspect-qr retornou HTTP ${inspectResp.status()}`);
      const inspectJson = await inspectResp.json();
      assert(inspectJson.count === 2, `Esperadas 2 contas no QR inspecionado, obtidas ${inspectJson.count}.`);

      await page.waitForSelector("#qr-account-0", { timeout: 10000 });
      await page.waitForSelector("#qr-account-1", { timeout: 10000 });
      const acct0Disabled = await page.locator("#qr-account-0").isDisabled();
      const acct1Disabled = await page.locator("#qr-account-1").isDisabled();
      assert(acct0Disabled === true, "Radio da conta incompatível (#qr-account-0) deveria estar disabled.");
      assert(acct1Disabled === false, "Radio da conta compatível (#qr-account-1) deveria estar habilitado.");

      const leaksAfterInspect = await checkNoSecretInDomAndStorage(page, sensitiveStrings);
      if (leaksAfterInspect.length > 0) {
        report.diagnostics.secretLeaks.push({ phase: "qr-inspect", hits: leaksAfterInspect });
      }
      assert(leaksAfterInspect.length === 0, "Vazamento de segredo/Base32 após inspect-qr.");

      await page.locator("#qr-account-1").check();
      await page.fill("#credential-label", "Eproc TJRS E2E");
      const labelCleared = await page.evaluate(
        () => document.querySelector("#credential-label")?.getAttribute("aria-invalid") === null,
      );
      assert(labelCleared, "aria-invalid deveria ser limpo ao editar #credential-label.");
      await page.selectOption("#credential-portal", "eproc");
      await page.fill("#credential-holder-name", "Advogada Sintetica E2E");
      await page.fill("#credential-oab", "123456");
      await page.fill("#credential-oab-uf", "RS");

      await page.setInputFiles("#credential-pfx-file", pfxPath);
      await page.waitForFunction(
        () => {
          const text = document.querySelector("#credential-pfx-status")?.textContent || "";
          return (
            text.includes(".pfx") &&
            (text.includes("KiB") || text.includes(" B")) &&
            Boolean(document.querySelector("#credential-pfx-clear"))
          );
        },
        { timeout: 10000 },
      );
      await page.fill("#credential-password", pfxPassword);

      // Clicar em salvar credencial sem step-up prévio abre o modal #step-up-modal no escopo vault:write.
      await page.click('button[data-action="credential-submit"]');
      await page.waitForSelector("#step-up-modal", { state: "visible", timeout: 10000 });
      const credStepUpScope = await page.locator("#step-up-scope").inputValue();
      assert(
        credStepUpScope === "vault:write",
        `Modal step-up deveria abrir em vault:write, abriu em ${credStepUpScope}.`,
      );
      await page.fill("#step-up-password", adminPassword);
      const vaultRecovery = globalThis.__e2eAdminRecoveryCodes?.shift();
      if (vaultRecovery) {
        await page.click("#step-up-recovery-details > summary");
        await page.fill("#step-up-recovery", vaultRecovery);
      } else {
        const freshCode = await computeFreshTotp(globalThis.__e2eAdminTotpSecret);
        sensitiveStrings.push(freshCode);
        await page.fill("#step-up-code", freshCode);
      }

      const stepUpRespPromise = waitForResponseMatching(page, "POST", "/api/auth/step-up");
      const postReqPromise = page.waitForRequest(
        (req) => req.method() === "POST" && new URL(req.url()).pathname === "/api/judicial/credentials",
        { timeout: 15000 },
      );
      const postRespPromise = waitForResponseMatching(page, "POST", "/api/judicial/credentials");
      await page.click("#step-up-submit");
      const [stepUpResp, credReq, credResp] = await Promise.all([
        stepUpRespPromise,
        postReqPromise,
        postRespPromise,
      ]);
      assert(stepUpResp.ok(), `POST /api/auth/step-up (vault:write) retornou HTTP ${stepUpResp.status()}`);

      const sentBody = JSON.parse(credReq.postData() || "{}");
      assert(sentBody.qrAccountIndex === 1, `Esperado qrAccountIndex=1 no POST, enviado ${sentBody.qrAccountIndex}.`);
      assert(credResp.ok(), `POST /api/judicial/credentials retornou HTTP ${credResp.status()}`);

      // Após salvar, a UI retorna automaticamente à aba Cofre e sincroniza a URL deep-link.
      await page.waitForFunction(
        () =>
          window.location.search === "?screen=credenciais" &&
          document.querySelector("#credentials-tab-vault.is-active") !== null &&
          document.body.innerText.includes("Eproc TJRS E2E"),
        { timeout: 10000 },
      );

      const leaksAfterSave = await checkNoSecretInDomAndStorage(page, sensitiveStrings);
      if (leaksAfterSave.length > 0) {
        report.diagnostics.secretLeaks.push({ phase: "credential-save", hits: leaksAfterSave });
      }
      assert(leaksAfterSave.length === 0, "Vazamento de segredo/senha/PFX após salvar credencial.");

      // Verifica toggle inequívoco Simulação local (dryRun) vs Ao vivo na aba Diagnóstico.
      await page.click("#credentials-tab-diagnose");
      await page.waitForSelector("#diagnose-mode-dry-run", { timeout: 10000 });
      assert(await page.locator("#diagnose-mode-dry-run").isChecked(), "dryRun deveria iniciar selecionado.");
      await page.locator("#diagnose-mode-live").check();
      await page.waitForFunction(
        () => (document.querySelector("#diagnose-submit")?.textContent || "").includes("ao vivo"),
        { timeout: 10000 },
      );

      // Abre a aba Auditoria (carrega automaticamente) e confirma refresh.
      const [auditAutoResp] = await Promise.all([
        waitForResponseMatching(page, "GET", "/api/judicial/credentials/audit"),
        page.click("#credentials-tab-audit"),
      ]);
      assert(auditAutoResp.ok(), `GET /api/judicial/credentials/audit (auto) retornou HTTP ${auditAutoResp.status()}`);
      await page.waitForSelector("#credential-audit-refresh", { timeout: 10000 });
      const [auditResp] = await Promise.all([
        waitForResponseMatching(page, "GET", "/api/judicial/credentials/audit"),
        page.click("#credential-audit-refresh"),
      ]);
      assert(auditResp.ok(), `GET /api/judicial/credentials/audit retornou HTTP ${auditResp.status()}`);
      const auditJson = await auditResp.json();
      assert(
        Array.isArray(auditJson.entries) && auditJson.entries.length > 0,
        "Trilha de auditoria vazia após criação da credencial.",
      );
      const hasCreationEntry = auditJson.entries.some(
        (entry) =>
          String(entry?.portal || "").toLowerCase() === "eproc" ||
          /create|upsert|cred/i.test(String(entry?.action || "")),
      );
      assert(hasCreationEntry, "Entrada de criação da credencial eproc não encontrada na auditoria.");

      await page.waitForSelector("#credential-audit-panel table tbody tr", { timeout: 10000 });
      const auditRows = await page.locator("#credential-audit-panel table tbody tr").count();
      assert(auditRows > 0, "Nenhuma linha renderizada na tabela de auditoria.");

      const leaksAfterAudit = await checkNoSecretInDomAndStorage(page, sensitiveStrings);
      if (leaksAfterAudit.length > 0) {
        report.diagnostics.secretLeaks.push({ phase: "credential-audit", hits: leaksAfterAudit });
      }
      assert(leaksAfterAudit.length === 0, "Vazamento de segredo na trilha de auditoria.");

      return {
        validationHighlightAndFocus: true,
        barcodeDetectorUndefined: bdUndefined,
        wasmQrPngDecoded: true,
        pfxLoadedBadgeVerified: true,
        diagnoseModeToggleVerified: true,
        inspectedAccounts: inspectJson.count,
        incompatibleDisabled: acct0Disabled,
        selectedQrAccountIndex: sentBody.qrAccountIndex,
        auditRows,
      };
    });

    // 4. Fila de coleta (dryRun) + Documentos cifrados + Busca global
    await step("judicial_job_dryrun_documents_and_search", async () => {
      // Job dryRun
      await page.click("#nav-integracoes");
      await page.waitForSelector("#integrations-tab-jobs", { timeout: 10000 });
      await page.click("#integrations-tab-jobs");
      await page.waitForSelector("#job-create-submit", { timeout: 10000 });

      await page.selectOption("#job-portal", "djen");
      await page.fill("#job-oab-number", "123456");
      await page.fill("#job-oab-uf", "RS");
      await page.locator("#job-dry-run").check();

      const [enqueueResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/judicial/jobs"),
        page.click("#job-create-submit"),
      ]);
      assert(enqueueResp.ok(), `POST /api/judicial/jobs retornou HTTP ${enqueueResp.status()}`);
      const enqueueJson = await enqueueResp.json();
      const jobId = enqueueJson?.job?.jobId || enqueueJson?.job?.id || enqueueJson?.jobId || enqueueJson?.id || "";
      assert(jobId, "ID do job não retornado por POST /api/judicial/jobs.");

      const runBtn = page.locator(`button[data-action="judicial-job-run"][data-id="${jobId}"]`);
      await runBtn.waitFor({ state: "visible", timeout: 10000 });

      const [runJobResp] = await Promise.all([
        waitForResponseMatching(page, "POST", `/api/judicial/jobs/${jobId}/run`),
        runBtn.click(),
      ]);
      assert(runJobResp.ok(), `POST /api/judicial/jobs/${jobId}/run retornou HTTP ${runJobResp.status()}`);
      const runJobJson = await runJobResp.json();
      assert(runJobJson.ok === true, "Execução dryRun do job não retornou ok: true.");

      // Upload + exclusão de documento sintético
      const docName = "e2e-doc-sintetico.txt";
      const docPath = path.join(tmpDir, docName);
      fs.writeFileSync(docPath, "Documento sintetico E2E ATRIUM\n", "utf8");

      await page.click("#nav-processos");
      await page.waitForSelector("#processes-tab-documents", { timeout: 10000 });
      await page.click("#processes-tab-documents");
      await page.waitForSelector("#document-upload-submit", { timeout: 10000 });

      await page.setInputFiles("#document-file", docPath);
      await page.waitForFunction(
        (name) => (document.querySelector("#document-file-status")?.textContent || "").includes(name),
        docName,
        { timeout: 10000 },
      );

      const [uploadResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/documents"),
        page.click("#document-upload-submit"),
      ]);
      assert(uploadResp.ok(), `POST /api/documents retornou HTTP ${uploadResp.status()}`);
      const uploadJson = await uploadResp.json();
      const docId = uploadJson?.document?.id || uploadJson?.id || "";
      assert(docId, "ID do documento não retornado por POST /api/documents.");

      await page.waitForFunction(
        (name) => (document.querySelector("#documents-panel")?.textContent || "").includes(name),
        docName,
        { timeout: 10000 },
      );

      await page.click(`button[data-action="document-request-delete"][data-id="${docId}"]`);
      const confirmDeleteBtn = page.locator(`button[data-action="document-delete"][data-id="${docId}"]`);
      await confirmDeleteBtn.waitFor({ state: "visible", timeout: 10000 });
      const [deleteResp] = await Promise.all([
        waitForResponseMatching(page, "DELETE", `/api/documents/${docId}`),
        confirmDeleteBtn.click(),
      ]);
      assert(deleteResp.ok(), `DELETE /api/documents/${docId} retornou HTTP ${deleteResp.status()}`);

      await page.waitForFunction(
        (name) => !(document.querySelector("#documents-panel table tbody")?.textContent || "").includes(name),
        docName,
        { timeout: 10000 },
      );

      // Busca global
      await page.fill("#global-search-input", "ATRIUM");
      const [searchResp] = await Promise.all([
        waitForResponseMatching(page, "GET", "/api/search"),
        page.click("#global-search-submit"),
      ]);
      assert(searchResp.ok(), `GET /api/search retornou HTTP ${searchResp.status()}`);
      await page.waitForSelector("#global-search-panel", { timeout: 10000 });
      await page.click("#global-search-close");

      return {
        jobDryRunCompleted: true,
        documentUploadedAndDeleted: true,
        globalSearchOk: true,
      };
    });

    // 5. Backups cifrados (Screen::Acesso -> aba backups)
    await step("encrypted_backup_create_and_list", async () => {
      await page.click("#nav-backups");
      await page.waitForFunction(
        () =>
          window.location.search === "?screen=acesso&tab=backups" &&
          document.querySelector("#backup-create") !== null,
        { timeout: 10000 },
      );

      // Clicar em criar backup abre o modal #step-up-modal no escopo backup:create.
      await page.click("#backup-create");
      await page.waitForSelector("#step-up-modal", { state: "visible", timeout: 10000 });
      const bkpStepUpScope = await page.locator("#step-up-scope").inputValue();
      assert(
        bkpStepUpScope === "backup:create",
        `Modal step-up deveria abrir em backup:create, abriu em ${bkpStepUpScope}.`,
      );
      await page.fill("#step-up-password", adminPassword);
      const bkpRecovery = globalThis.__e2eAdminRecoveryCodes?.shift();
      if (bkpRecovery) {
        await page.click("#step-up-recovery-details > summary");
        await page.fill("#step-up-recovery", bkpRecovery);
      } else {
        const freshCode = await computeFreshTotp(globalThis.__e2eAdminTotpSecret);
        sensitiveStrings.push(freshCode);
        await page.fill("#step-up-code", freshCode);
      }

      const [bkpStepUpResp, backupResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/auth/step-up"),
        waitForResponseMatching(page, "POST", "/api/system/backups"),
        page.click("#step-up-submit"),
      ]);
      assert(
        bkpStepUpResp.ok(),
        `POST /api/auth/step-up (backup:create) retornou HTTP ${bkpStepUpResp.status()}`,
      );
      assert(backupResp.ok(), `POST /api/system/backups retornou HTTP ${backupResp.status()}`);
      const backupJson = await backupResp.json();
      const backupName = backupJson?.backup?.name || backupJson?.backup?.file || backupJson?.name || backupJson?.file || "";
      assert(backupName, "Nome do backup não retornado por POST /api/system/backups.");

      await page.waitForFunction(
        (name) => document.body.innerText.includes(name),
        backupName,
        { timeout: 10000 },
      );

      return {
        backupListed: true,
        backupHasExpectedExtension: backupName.endsWith(".atrium-backup"),
      };
    });

    // 5b. Gerar novos códigos: a confirmação de identidade abre sem erro e a ação continua sozinha.
    await step("identity_confirmation_resumes_action", async () => {
      await page.click("#nav-acesso");
      await page.waitForSelector("#mfa-rotate-codes:not([disabled])", { timeout: 10000 });
      await page.click("#mfa-rotate-codes");
      await page.waitForSelector("#step-up-modal", { state: "visible", timeout: 10000 });
      assert(
        (await page.locator("#step-up-scope").inputValue()) === "account:mfa",
        "Confirmação deveria abrir em account:mfa.",
      );
      assert(
        (await page.locator("#step-up-modal [role=alert]").count()) === 0,
        "A confirmação de identidade não pode abrir com erro.",
      );
      await page.fill("#step-up-password", adminPassword);
      await page.click("#step-up-recovery-details > summary");
      await page.fill("#step-up-recovery", globalThis.__e2eAdminRecoveryCodes.shift());
      const [stepUpResp, rotateResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/auth/step-up"),
        waitForResponseMatching(page, "POST", "/api/auth/mfa/rotate"),
        page.click("#step-up-submit"),
      ]);
      assert(stepUpResp.ok(), `POST /api/auth/step-up (account:mfa) retornou HTTP ${stepUpResp.status()}`);
      assert(rotateResp.ok(), `POST /api/auth/mfa/rotate retornou HTTP ${rotateResp.status()}`);
      const newCodes = (await rotateResp.json())?.recoveryCodes || [];
      assert(newCodes.length > 0, "Novos códigos de recuperação ausentes na resposta.");
      await page.waitForSelector(".recovery-codes", { timeout: 10000 });
      await page.click('[data-action="dismiss-recovery"]');
      await page.waitForSelector(".recovery-codes", { state: "detached", timeout: 10000 });
      sensitiveStrings.push(...newCodes.map(String));
      globalThis.__e2eAdminRecoveryCodes = newCodes.map(String);
      await page.click("#nav-backups");
      await page.waitForFunction(() => window.location.search === "?screen=acesso&tab=backups", null, {
        timeout: 10000,
      });
      return { openedWithoutError: true, resumedAfterConfirmation: true };
    });

    // 6. Deep-link SPA (pushState / popstate)
    await step("spa_deeplink_pushstate_popstate", async () => {
      await page.click("#nav-calculos");
      await page.waitForFunction(
        () =>
          window.location.search === "?screen=calculos" &&
          document.querySelector("#page-title")?.textContent?.trim() === "Cálculos",
        { timeout: 10000 },
      );

      await page.click("#nav-credenciais");
      await page.waitForFunction(
        () =>
          window.location.search === "?screen=credenciais" &&
          document.querySelector("#page-title")?.textContent?.trim() === "Credenciais judiciais",
        { timeout: 10000 },
      );

      await page.goBack();
      await page.waitForFunction(
        () =>
          window.location.search === "?screen=calculos" &&
          document.querySelector("#page-title")?.textContent?.trim() === "Cálculos",
        { timeout: 10000 },
      );

      await page.goBack();
      await page.waitForFunction(
        () => window.location.search === "?screen=acesso&tab=backups",
        { timeout: 10000 },
      );

      // Aba, filtro e modo voltam iguais ao recarregar; o texto da busca nunca vai para a URL.
      await page.click("#nav-publicacoes");
      await page.fill("#publication-query", "Busca Sigilosa E2E");
      await page.click("#pub-filter-unread");
      await page.waitForFunction(
        () => window.location.search === "?screen=publicacoes&filter=unread",
        { timeout: 10000 },
      );
      await page.reload({ waitUntil: "networkidle" });
      await page.waitForFunction(
        () =>
          window.location.search === "?screen=publicacoes&filter=unread" &&
          document
            .querySelector("#pub-filter-unread")
            ?.getAttribute("aria-pressed") === "true",
        { timeout: 15000 },
      );

      return {
        backToCalculos: true,
        backToBackups: true,
        filterSurvivesReload: true,
      };
    });

    const shotDir = process.env.ATRIUM_SHOT_DIR || "";
    const shot = async (tab, name, expectedText, fullPage = true) => {
      if (!shotDir) return;
      fs.mkdirSync(shotDir, { recursive: true });
      for (const [width, height] of [
        [1366, 768],
        [1440, 900],
        [360, 800],
      ]) {
        await tab.setViewportSize({ width, height });
        await tab.waitForFunction(
          (text) => {
            const root = document.querySelector("#app");
            const body = root?.innerText || "";
            const values = Array.from(root?.querySelectorAll("input, textarea, select") || [])
              .map((el) => el.value || "")
              .join(" ");
            if (!`${body} ${values}`.includes(text)) return false;
            if (window.innerWidth > 860) return true;
            const sidebar = document.querySelector("#sidebar");
            return Boolean(sidebar) && getComputedStyle(sidebar).visibility === "hidden";
          },
          expectedText,
          { timeout: 10000 },
        );
        await tab.screenshot({
          path: path.join(shotDir, `${name}-${width}x${height}.png`),
          fullPage,
        });
      }
      await tab.setViewportSize({ width: 1440, height: 900 });
    };
    const readState = (tab) =>
      tab.evaluate(async () => {
        const current = await (await fetch("/api/state", { credentials: "same-origin" })).json();
        return current.state || current;
      });
    // Gravação de "outra pessoa": altera o estado no servidor por fora da tela.
    const changeOutside = async (tab, changes) => {
      const status = await tab.evaluate(async (edits) => {
        const auth = await (await fetch("/api/auth/status", { credentials: "same-origin" })).json();
        const resp = await fetch("/api/state", { credentials: "same-origin" });
        const etag = resp.headers.get("etag");
        const current = await resp.json();
        const state = current.state || current;
        for (const { list, name, set, add } of edits) {
          if (add) {
            state[list] = [...(state[list] || []), add];
          } else {
            Object.assign(state[list].find((item) => (item.name || item.client) === name), set);
          }
        }
        const saved = await fetch("/api/state", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "content-type": "application/json",
            "x-csrf-token": auth.csrfToken,
            ...(etag ? { "if-match": etag } : {}),
          },
          body: JSON.stringify({ state, expectedRevision: current.revision }),
        });
        return saved.status;
      }, changes);
      assert(status === 200, `gravação paralela retornou HTTP ${status}`);
    };
    const saveWith = async (tab, selector, expected = 200) => {
      if (expected !== 200) expectedHttpConsole.push({ path: "/api/state", status: expected });
      const [resp] = await Promise.all([
        waitForResponseMatching(tab, "POST", "/api/state"),
        tab.click(selector),
      ]);
      assert(
        resp.status() === expected,
        `POST /api/state por ${selector}: esperado ${expected}, veio ${resp.status()}`,
      );
      await tab.waitForFunction(
        () => !(document.querySelector("#app")?.innerText || "").includes("Salvando…"),
        { timeout: 10000 },
      );
    };
    const seesText = (tab, text) =>
      tab.waitForFunction(
        (value) => (document.querySelector("#app")?.innerText || "").includes(value),
        text,
        { timeout: 15000 },
      );
    const focusedId = (tab) => tab.evaluate(() => document.activeElement?.id || "");
    const titleTop = (tab) =>
      tab.evaluate(
        () => document.querySelector("#page-title").getBoundingClientRect().top + window.scrollY,
      );

    await step("cadastros_contato_processo_financeiro", async () => {
      const openCreate = async (nav, button, field) => {
        await page.click(nav);
        await page.click(button);
        await page.waitForSelector(field, { timeout: 10000 });
      };
      const contactOf = async (name) =>
        (await readState(page)).contacts.find((item) => item.name === name);

      // Contato: erro no campo certo, sem deslocar a página, e gravação.
      await openCreate("#nav-contatos", "#contact-create", "#contact-name");
      await shot(page, "contatos-formulario", "Novo contato");
      const top = await titleTop(page);
      await page.click("#contact-save");
      await seesText(page, "Informe o nome.");
      assert((await focusedId(page)) === "contact-name", "o foco precisa ir ao campo errado");
      await page.fill("#contact-name", "Cliente Teste");
      await page.fill("#contact-email", "email-invalido");
      await page.click("#contact-save");
      await seesText(page, "Confira o e-mail.");
      const marked = await page.evaluate(() =>
        Array.from(document.querySelectorAll("[aria-invalid='true']")).map((el) => el.id),
      );
      assert(marked.join() === "contact-email", `campo marcado errado: ${marked.join()}`);
      assert((await focusedId(page)) === "contact-email", "o foco precisa ir ao e-mail");
      assert((await titleTop(page)) === top, "a mensagem de erro não pode deslocar a página");
      await shot(page, "contatos-erro-email", "Confira o e-mail.", false);
      await page.fill("#contact-email", "teste@example.test");
      await page.fill("#contact-phone", "51999990000");
      await saveWith(page, "#contact-save");
      await seesText(page, "Cliente Teste");
      await page.click("#cadastro-edit");
      await page.fill("#contact-name", "Cliente Teste Editado");
      await page.fill("#contact-notes", "Primeira linha\nSegunda linha");
      await saveWith(page, "#contact-save");
      assert(
        (await contactOf("Cliente Teste Editado")).notes === "Primeira linha\nSegunda linha",
        "a quebra de linha das anotações precisa ser mantida",
      );
      await shot(page, "contatos", "Cliente Teste Editado");

      // Reenvio após 409: o que a outra pessoa mudou continua, o que eu mudei entra.
      await page.click("#cadastro-edit");
      await page.fill("#contact-phone", "51911112222");
      await changeOutside(page, [
        { list: "contacts", name: "Cliente Teste Editado", set: { email: "outra@example.test" } },
      ]);
      const topBefore = await titleTop(page);
      await saveWith(page, "#contact-save", 409);
      await seesText(page, "Outra pessoa salvou antes de você.");
      assert((await page.inputValue("#contact-phone")) === "51911112222", "texto digitado perdido");
      assert(
        (await page.inputValue("#contact-email")) === "outra@example.test",
        "o formulário precisa mostrar o e-mail salvo pela outra pessoa",
      );
      assert((await titleTop(page)) === topBefore, "o conflito não pode deslocar a página");
      await shot(page, "contatos-conflito", "Outra pessoa salvou antes de você.", false);
      await saveWith(page, "#contact-save");
      const resent = await contactOf("Cliente Teste Editado");
      assert(
        resent.phone === "51911112222" && resent.email === "outra@example.test",
        "o reenvio apagou a alteração da outra pessoa",
      );

      // Mesmo campo mudado pelos dois: mostra os valores e só grava com escolha.
      await page.click("#cadastro-edit");
      await page.fill("#contact-phone", "51933334444");
      await changeOutside(page, [
        { list: "contacts", name: "Cliente Teste Editado", set: { phone: "51955556666" } },
      ]);
      await saveWith(page, "#contact-save", 409);
      await page.waitForSelector("#conflict-contact-phone-mine", { timeout: 10000 });
      assert(
        (await page.locator("[data-conflict]:checked").count()) === 0,
        "nenhum valor pode vir escolhido",
      );
      assert((await focusedId(page)) === "conflict-contact-phone-mine", "o foco precisa ir à escolha");
      await shot(page, "contatos-escolha", "O que a outra pessoa salvou");
      await page.click("#contact-save");
      await seesText(page, "Escolha qual valor fica.");
      assert((await contactOf("Cliente Teste Editado")).phone === "51955556666", "gravou sem escolha");
      await page.locator("#contact-phone").press("End");
      await page.keyboard.type("55");
      assert(
        (await page.isChecked("#conflict-contact-phone-mine")) &&
          (await page.inputValue("#contact-phone")) === "5193333444455",
        "digitar de novo precisa escolher o próprio valor sem mover o cursor",
      );
      await page.click("#conflict-contact-phone-theirs");
      assert((await page.inputValue("#contact-phone")) === "51955556666", "a escolha não foi aplicada");
      await saveWith(page, "#contact-save");
      assert((await contactOf("Cliente Teste Editado")).phone === "51955556666", "escolha não gravada");

      // Processo com área e tipo de ação continua na lista.
      await openCreate("#nav-processos", "#process-create", "#process-client");
      await shot(page, "processos-formulario", "Cadastrar processo");
      await page.selectOption("#process-contact", { label: "Cliente Teste Editado" });
      assert(
        (await page.inputValue("#process-client")) === "Cliente Teste Editado",
        "escolher o contato precisa preencher o cliente",
      );
      await page.fill("#process-no-number-reason", "Ainda nao distribuido");
      await page.fill("#process-court", "Vara Sintetica");
      await page.fill("#process-area", "Cível");
      await page.fill("#process-action-type", "Ação Especial");
      await page.fill("#process-opposing", "Parte Sintetica");
      await page.fill("#process-notes", "Nota um\nNota dois");
      await saveWith(page, "#process-save");
      await page.reload({ waitUntil: "networkidle" });
      await seesText(page, "Vara Sintetica");
      await seesText(page, "Cível");
      await seesText(page, "Ação Especial");
      await seesText(page, "Nota um\nNota dois");
      // Outra pessoa acrescenta uma anotação; editar pela tela não a apaga.
      const createdProcess = (await readState(page)).processes[0];
      await changeOutside(page, [
        {
          list: "processes",
          name: "Cliente Teste Editado",
          set: { notes: [...createdProcess.notes, { id: "n-outra", text: "Nota de outra pessoa" }] },
        },
      ]);
      await page.reload({ waitUntil: "networkidle" });
      await seesText(page, "Nota de outra pessoa");
      await page.click("#cadastro-edit");
      const reopened = {};
      for (const id of [
        "number",
        "no-number-reason",
        "client",
        "opposing",
        "court",
        "area",
        "action-type",
        "notes",
      ]) {
        reopened[id] = await page.inputValue(`#process-${id}`);
      }
      assert(
        JSON.stringify(Object.values(reopened)) ===
          JSON.stringify([
            "",
            "Ainda nao distribuido",
            "Cliente Teste Editado",
            "Parte Sintetica",
            "Vara Sintetica",
            "Cível",
            "Ação Especial",
            "Nota um\nNota dois",
          ]),
        `processo reaberto diferente do salvo: ${JSON.stringify(reopened)}`,
      );
      await page.fill("#process-court", "Vara Sintetica Editada");
      await page.fill("#process-notes", "Nota editada");
      await saveWith(page, "#process-save");
      const editedNotes = (await readState(page)).processes[0].notes.map((note) => note.text);
      assert(
        editedNotes.join("; ") === "Nota editada; Nota de outra pessoa",
        `anotações depois de editar: ${editedNotes.join("; ")}`,
      );
      await shot(page, "processos", "Ação Especial");

      // Lançamento do escritório: criar, editar e aviso antes de excluir.
      await openCreate("#nav-financeiro", "#finance-create", "#finance-amount");
      await shot(page, "financeiro-formulario", "Novo lançamento");
      await page.setViewportSize({ width: 360, height: 800 });
      await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
      const financeSaveCovered = await page.evaluate(() => {
        const button = document.querySelector("#finance-save");
        const nav = document.querySelector(".mobile-nav");
        if (!button || !nav) return true;
        const buttonBox = button.getBoundingClientRect();
        const navBox = nav.getBoundingClientRect();
        return buttonBox.bottom > navBox.top + 1 || buttonBox.top < 0;
      });
      assert(!financeSaveCovered, "a barra inferior não pode cobrir o botão de salvar o lançamento");
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.fill("#finance-amount", "50,00");
      await page.fill("#finance-description", "Custas sinteticas");
      await page.fill("#finance-date", "2026-12-24");
      await saveWith(page, "#finance-save");
      await page.click("td:has-text('Escritório')");
      await page.waitForSelector("#finance-description", { timeout: 10000 });
      await page.fill("#finance-description", "Custas sinteticas editadas");
      await saveWith(page, "#finance-save");
      await shot(page, "financeiro", "Custas sinteticas editadas");
      await page.click("[data-action='finance-edit']");
      await page.click("#finance-delete");
      await seesText(page, "Custas sinteticas editadas, R$ 50,00, vínculo Escritório.");
      assert((await focusedId(page)) === "cadastro-delete-confirm", "foco na confirmação");
      await shot(page, "financeiro-excluir", "será excluído em definitivo");
      await page.click("#cadastro-delete-cancel");
      assert((await focusedId(page)) === "finance-delete", "o foco precisa voltar ao botão");
      await page.click("#finance-cancel");

      // Processo com despesa, parcela e recebimento: tudo vai para o contato.
      for (const [kind, description] of [
        ["despesa", "Custas do processo"],
        ["parcela", "Parcela do processo"],
        ["recebimento", "Recebimento do processo"],
      ]) {
        await openCreate("#nav-financeiro", "#finance-create", "#finance-owner");
        await page.selectOption("#finance-kind", kind);
        const owner = await page.locator("#finance-owner option").nth(1).getAttribute("value");
        await page.selectOption("#finance-owner", owner);
        await page.fill("#finance-amount", "12,00");
        await page.fill("#finance-description", description);
        await page.fill("#finance-date", "2026-12-24");
        await saveWith(page, "#finance-save");
      }
      await page.click("#nav-processos");
      await page.click("#cadastro-delete");
      await seesText(page, "3 lançamentos vão para o contato Cliente Teste Editado.");
      await shot(page, "processos-excluir-vinculo", "3 lançamentos vão para o contato");
      await saveWith(page, "#cadastro-delete-confirm");
      const kept = await contactOf("Cliente Teste Editado");
      const keptKinds = ["expenses", "feeInstallments", "receipts"].map(
        (list) => `${kept[list]?.[0]?.description}: ${kept[list]?.[0]?.status}`,
      );
      assert(
        keptKinds.join("; ") ===
          "Custas do processo: pendente; Parcela do processo: pendente; Recebimento do processo: recebido",
        `lançamentos perderam tipo ou situação: ${keptKinds.join("; ")}`,
      );
      await page.click("#nav-financeiro");
      await seesText(page, "Recebimento do processo");
      await shot(page, "financeiro-depois-de-excluir-processo", "Parcela do processo");

      // Sem contato não há lugar para recebimento: recusa e explica.
      await changeOutside(page, [
        {
          list: "processes",
          add: {
            id: "p-sem-contato-e2e",
            client: "Cliente Sem Cadastro",
            noNumberReason: "Ainda nao distribuido",
            receipts: [{ id: "r-e2e", description: "Honorarios", amount: "3", status: "recebido" }],
          },
        },
      ]);
      await page.click("#nav-processos");
      await page.reload({ waitUntil: "networkidle" });
      await seesText(page, "Cliente Sem Cadastro");
      await page.click("#cadastro-delete");
      await seesText(page, "Vincule um contato ao processo");
      assert(
        (await page.locator("#cadastro-delete-confirm").count()) === 0,
        "exclusão recusada não pode oferecer confirmação",
      );
      await shot(page, "processos-excluir-recusado", "Vincule um contato ao processo");
      await page.click("#cadastro-delete-cancel");
      await page.click("#cadastro-edit");
      await page.selectOption("#process-contact", { label: "Cliente Teste Editado" });
      await saveWith(page, "#process-save");
      await page.click("#cadastro-delete");
      await seesText(page, "1 lançamento vai para o contato Cliente Teste Editado.");
      await saveWith(page, "#cadastro-delete-confirm");

      // Tarefa ligada ao particular excluído, com ou sem id, não impede de editar o comum.
      await changeOutside(page, [
        { list: "processes", add: { id: "p-part-e2e", client: "Cliente Particular", scope: "private" } },
      ]);
      await changeOutside(page, [
        {
          list: "processes",
          add: {
            id: "p-comum-e2e",
            client: "Cliente Comum",
            noNumberReason: "Ainda nao distribuido",
            tasks: [
              { title: "Tarefa sem id", processId: "p-part-e2e" },
              { id: "t-e2e", title: "Tarefa com id", processId: "p-part-e2e" },
            ],
          },
        },
      ]);
      await page.reload({ waitUntil: "networkidle" });
      await page.click("tr:has-text('Cliente Particular') button");
      await page.click("#cadastro-delete");
      await saveWith(page, "#cadastro-delete-confirm");
      await page.click("tr:has-text('Cliente Comum') button");
      for (const court of ["Vara Um", "Vara Dois"]) {
        await page.click("#cadastro-edit");
        await page.fill("#process-court", court);
        await saveWith(page, "#process-save");
        await seesText(page, court);
      }
      const common = (await readState(page)).processes.find((item) => item.id === "p-comum-e2e");
      assert(
        common.tasks.length === 2 && common.tasks.every((task) => task.scope === "private"),
        `tarefa depois de editar o processo: ${JSON.stringify(common.tasks)}`,
      );
      await shot(page, "processos-depois-de-excluir-particular", "Vara Dois");
      await page.click("#cadastro-delete");
      await saveWith(page, "#cadastro-delete-confirm");

      // Contato com lançamentos é arquivado, não excluído.
      await page.click("#nav-contatos");
      await page.click(".contact-open:has-text('Cliente Teste Editado')");
      await page.click("#cadastro-delete");
      await seesText(page, "Ele será arquivado e os vínculos continuam.");
      await shot(page, "contatos-arquivar", "Ele será arquivado");
      await page.click("#cadastro-delete-cancel");

      expectedHttpConsole.push({ path: "/api/state", status: 403 });
      const noCsrf = await page.evaluate(async () => {
        const current = await (await fetch("/api/state", { credentials: "same-origin" })).json();
        const resp = await fetch("/api/state", {
          method: "POST",
          credentials: "same-origin",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ state: current.state || current, expectedRevision: current.revision }),
        });
        return resp.status;
      });
      assert(noCsrf === 403, `POST sem CSRF deveria ser 403, veio ${noCsrf}`);

      await page.reload({ waitUntil: "networkidle" });
      await seesText(page, "Cliente Teste Editado");
      await page.click("#nav-processos");
      await seesText(page, "Nenhum processo encontrado.");
      await page.click("#nav-financeiro");
      await seesText(page, "Custas sinteticas editadas");
      await seesText(page, "Custas do processo");
      return { created: true, edited: true, resentAfterConflict: true, deletedWithFinance: true };
    });

    // 7. Logout + Scrub completo de RAM/DOM + Sincronização cross-tab (Classe 7)
    await step("logout_and_post_session_hygiene", async () => {
      const sensitiveTaskTitle = "Peticao Confidencial Classe7 E2E";
      const sensitiveClientName = "Cliente Sigiloso Classe7 E2E";

      // Cria uma tarefa real persistida via POST /api/state para provar scrub completo do DOM.
      await page.click("#nav-tarefas");
      await page.waitForSelector(".task-add-summary", { timeout: 10000 });
      await page.click(".task-add-summary");
      await page.waitForSelector("#task-new-title", { state: "visible", timeout: 10000 });
      await page.fill("#task-new-title", sensitiveTaskTitle);
      await page.fill("#task-new-client", sensitiveClientName);
      const [saveStateResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/state"),
        page.click("#task-add-submit"),
      ]);
      assert(saveStateResp.ok(), `POST /api/state (tarefa Classe 7) retornou HTTP ${saveStateResp.status()}`);
      await page.waitForFunction(
        (title) => (document.querySelector("#app")?.innerHTML || "").includes(title),
        sensitiveTaskTitle,
        { timeout: 10000 },
      );

      // Conflito numa ação da lista: o aviso continua depois da releitura.
      const conflictText = "Outra pessoa salvou antes de você.";
      const actInConflict = async (act) => {
        const reread = waitForResponseMatching(page, "GET", "/api/state");
        expectedHttpConsole.push({ path: "/api/state", status: 409 });
        const refused = waitForResponseMatching(page, "POST", "/api/state");
        await act();
        assert((await refused).status() === 409, "a ação na lista deveria ter conflito");
        assert((await reread).ok(), "a tela precisa ler os dados de novo");
        await page.waitForTimeout(500);
        await seesText(page, conflictText);
      };
      const reloadClears = async () => {
        await page.click("#reload-state");
        await page.waitForSelector("#reload-state", { state: "detached", timeout: 10000 });
      };
      const summary = "Publicacao sintetica de conflito";
      await changeOutside(page, [
        { list: "intimations", add: { id: "pub-conflito", summary } },
        { list: "tasks", add: { id: "tarefa-paralela", title: "Tarefa paralela" } },
      ]);
      const taskId = (await readState(page)).tasks.find((t) => t.title === sensitiveTaskTitle).id;
      await actInConflict(() => page.selectOption(`[id="task-status-${taskId}"]`, "done"));
      await seesText(page, "Tarefa paralela");
      await shot(page, "tarefas-conflito", conflictText, false);
      await reloadClears();
      await page.click("#nav-publicacoes");
      await seesText(page, summary);
      for (const button of ["pub-read-toggle", "pub-treatment-treated"]) {
        await changeOutside(page, [
          { list: "tasks", add: { id: `paralela-${button}`, title: "Tarefa paralela" } },
        ]);
        await actInConflict(() => page.click(`#${button}`));
        if (button !== "pub-read-toggle") await shot(page, "publicacoes-conflito", conflictText, false);
        await reloadClears();
      }
      await page.click("#nav-tarefas");
      await page.fill("#task-query", "Classe7");

      // Abre segunda aba real no mesmo contexto para validar sincronização cross-tab de logout.
      const secondTab = await context.newPage();
      let lateTab = null;
      try {
        await secondTab.goto(`${args.baseUrl}/?screen=tarefas`, { waitUntil: "domcontentloaded" });
        await secondTab.waitForFunction(
          (title) => (document.querySelector("#app")?.innerHTML || "").includes(title),
          sensitiveTaskTitle,
          { timeout: 15000 },
        );

        // Retém o POST de logout (sem simular resposta: a requisição real segue depois) para
        // provar que RAM/DOM das duas abas são limpos antes de o servidor responder.
        let releaseLogout = () => {};
        const logoutHeld = new Promise((resolve) => {
          releaseLogout = resolve;
        });
        await page.route("**/api/auth/logout", async (route) => {
          await logoutHeld;
          await route.continue();
        });
        const logoutRespPromise = waitForResponseMatching(page, "POST", "/api/auth/logout", 30000);
        logoutRespPromise.catch(() => {});
        try {
          await page.click("#logout");
          for (const [label, tab] of [["1", page], ["2", secondTab]]) {
            await tab.waitForSelector('form[data-form="auth"][data-mode="login"]', { timeout: 10000 });
            const html = await tab.evaluate(() => document.querySelector("#app")?.innerHTML || "");
            assert(
              !html.includes(sensitiveTaskTitle) && !html.includes(sensitiveClientName),
              `Aba ${label} manteve dados no DOM enquanto o logout aguardava o servidor.`,
            );
          }
          // Aba aberta com o logout ainda em curso: a sessão vale no servidor e ela carrega os
          // dados; só o segundo aviso, emitido depois da resposta, pode limpá-la.
          lateTab = await context.newPage();
          await lateTab.goto(`${args.baseUrl}/?screen=tarefas`, { waitUntil: "domcontentloaded" });
          await lateTab.waitForFunction(
            (title) => (document.querySelector("#app")?.innerHTML || "").includes(title),
            sensitiveTaskTitle,
            { timeout: 15000 },
          );
        } finally {
          releaseLogout();
        }
        const logoutResp = await logoutRespPromise;
        await page.unroute("**/api/auth/logout");
        assert(logoutResp.ok(), `POST /api/auth/logout retornou HTTP ${logoutResp.status()}`);

        // Aba 1: volta à tela de login sem nenhum resíduo no DOM #app.
        await page.waitForSelector('form[data-form="auth"][data-mode="login"]', { timeout: 10000 });
        assert((await page.locator("#calc-memorial-result").count()) === 0, "Memorial permaneceu no DOM após logout.");
        assert((await page.locator("#credential-audit-panel").count()) === 0, "Trilha de auditoria permaneceu no DOM após logout.");
        assert((await page.locator("#credential-qr-inspect-result").count()) === 0, "Resultado de inspeção QR permaneceu no DOM após logout.");

        const tab1AppHtml = await page.evaluate(() => document.querySelector("#app")?.innerHTML || "");
        assert(!tab1AppHtml.includes(sensitiveTaskTitle), "Título de tarefa permaneceu no DOM #app da aba 1 após logout.");
        assert(!tab1AppHtml.includes(sensitiveClientName), "Nome de cliente permaneceu no DOM #app da aba 1 após logout.");
        assert(
          tab1AppHtml.includes('data-screen="acesso"'),
          "Aba 1 não exibiu exclusivamente data-screen=\"acesso\" após logout.",
        );

        // Aba 2: evento storage (atrium_auth_event) limpa automaticamente RAM e DOM #app.
        await secondTab.waitForSelector('form[data-form="auth"][data-mode="login"]', { timeout: 10000 });
        const tab2AppHtml = await secondTab.evaluate(() => document.querySelector("#app")?.innerHTML || "");
        assert(!tab2AppHtml.includes(sensitiveTaskTitle), "Título de tarefa permaneceu no DOM #app da aba 2 após logout cross-tab.");
        assert(!tab2AppHtml.includes(sensitiveClientName), "Nome de cliente permaneceu no DOM #app da aba 2 após logout cross-tab.");
        assert(
          tab2AppHtml.includes('data-screen="acesso"'),
          "Aba 2 não exibiu exclusivamente data-screen=\"acesso\" após logout cross-tab.",
        );

        await lateTab.waitForSelector('form[data-form="auth"][data-mode="login"]', { timeout: 10000 });
        const lateHtml = await lateTab.evaluate(() => document.querySelector("#app")?.innerHTML || "");
        assert(
          !lateHtml.includes(sensitiveTaskTitle) && !lateHtml.includes(sensitiveClientName),
          "Aba aberta durante o logout manteve dados após o segundo aviso.",
        );
        await collectCsp(secondTab);
        await collectCsp(lateTab);
      } finally {
        await secondTab.close().catch(() => {});
        await lateTab?.close().catch(() => {});
      }

      const postStorage = await checkStorageHygiene(page);
      if (!postStorage.ok) {
        report.diagnostics.storageLeaks.push({ phase: "post-logout", ...postStorage });
      }
      assert(postStorage.ok, "Chaves indevidas em localStorage/sessionStorage após logout.");

      const postLeaks = await checkNoSecretInDomAndStorage(page, sensitiveStrings);
      if (postLeaks.length > 0) {
        report.diagnostics.secretLeaks.push({ phase: "post-logout", hits: postLeaks });
      }
      assert(postLeaks.length === 0, "Vazamento de segredo no DOM/storage após logout.");

      await page.waitForTimeout(250);
      return {
        returnedToLogin: true,
        memorialCleared: true,
        auditCleared: true,
        qrCleared: true,
        taskDataScrubbedFromDom: true,
        crossTabLogoutScrubbed: true,
        tabOpenedDuringLogoutScrubbed: true,
        scrubbedBeforeLogoutResponse: true,
        localStorageClean: postStorage.ok,
      };
    });

    // 8. Dispositivo confiável: dispensa o 2FA, aparece na lista e deixa de valer ao ser revogado.
    await step("trusted_devices_login_list_and_revoke", async () => {
      const submit = 'button[data-action="auth-submit"]';
      const trustedCookie = async () =>
        (await context.cookies()).find((c) => c.name === "keller_trusted" && c.value) || null;
      const passwordLogin = async (trust) => {
        await page.waitForSelector('form[data-form="auth"][data-mode="login"]', { timeout: 10000 });
        await page.fill("#auth-username", "admin.e2e");
        await page.fill("#auth-password", adminPassword);
        await page.setChecked("#auth-trust-browser", trust);
        const [resp] = await Promise.all([
          waitForResponseMatching(page, "POST", "/api/auth/login"),
          page.click(submit),
        ]);
        return resp.status();
      };
      // Sair de propósito também esquece o navegador; a dispensa vale quando a sessão expira.
      const expireSession = async () => {
        await collectCsp(page);
        await context.clearCookies({ name: "atrium_session" });
        await page.goto(`${args.baseUrl}/?screen=acesso`, { waitUntil: "networkidle" });
      };
      const openDevices = async () => {
        await page.waitForSelector("#logout", { timeout: 15000 });
        await page.click("#nav-acesso");
        await page.waitForSelector("#trusted-devices-refresh:not([disabled])", { timeout: 10000 });
        const [resp] = await Promise.all([
          waitForResponseMatching(page, "GET", "/api/auth/trusted-devices"),
          page.click("#trusted-devices-refresh"),
        ]);
        assert(resp.ok(), `GET /api/auth/trusted-devices retornou HTTP ${resp.status()}`);
      };

      assert((await trustedCookie()) === null, "Cookie de dispositivo confiável antes de confiar.");
      expectedMfaChallenges = 1;
      assert((await passwordLogin(true)) === 401, "Login sem TOTP deveria pedir o segundo fator.");
      await page.waitForSelector("#auth-totp", { timeout: 10000 });
      // Um código já usado no setup não vale de novo: espera o próximo período se preciso.
      let code = await computeFreshTotp(globalThis.__e2eAdminTotpSecret);
      while (sensitiveStrings.includes(code)) {
        await new Promise((resolve) => setTimeout(resolve, 1000));
        code = await computeFreshTotp(globalThis.__e2eAdminTotpSecret);
      }
      sensitiveStrings.push(code);
      await page.fill("#auth-password", adminPassword);
      await page.fill("#auth-totp", code);
      await page.setChecked("#auth-trust-browser", true);
      const [totpResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/auth/login"),
        page.click(submit),
      ]);
      assert(totpResp.ok(), `Login com TOTP retornou HTTP ${totpResp.status()}`);
      const cookie = await trustedCookie();
      assert(cookie?.httpOnly, "Cookie de dispositivo confiável ausente ou sem HttpOnly.");
      sensitiveStrings.push(cookie.value);

      await openDevices();
      await page.waitForFunction(
        () => (document.querySelector("#trusted-devices tbody")?.textContent || "").includes("Este navegador"),
        { timeout: 10000 },
      );
      assert(
        (await page.locator('#trusted-devices [data-action="trusted-devices-revoke"]').count()) === 1,
        "A lista deveria ter exatamente um dispositivo confiável.",
      );
      const leaks = await checkNoSecretInDomAndStorage(page, sensitiveStrings);
      if (leaks.length > 0) {
        report.diagnostics.secretLeaks.push({ phase: "trusted-devices", hits: leaks });
      }

      await expireSession();
      assert((await passwordLogin(false)) === 200, "Dispositivo confiável deveria dispensar o TOTP.");
      await openDevices();
      await page.waitForSelector("#trusted-devices-revoke-all:not([disabled])", { timeout: 10000 });
      const [revokeResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/auth/trusted-devices/revoke-all"),
        page.click("#trusted-devices-revoke-all"),
      ]);
      assert(revokeResp.ok(), `Revogar todos retornou HTTP ${revokeResp.status()}`);
      await page.waitForFunction(
        () => (document.querySelector("#trusted-devices")?.textContent || "").includes("Nenhum dispositivo"),
        { timeout: 10000 },
      );
      assert((await trustedCookie()) === null, "Cookie de dispositivo confiável sobrou após revogar.");

      await expireSession();
      expectedMfaChallenges = 1;
      assert((await passwordLogin(false)) === 401, "Dispositivo revogado ainda dispensou o TOTP.");
      await page.waitForSelector("#auth-totp", { timeout: 10000 });
      const storage = await checkStorageHygiene(page);
      if (!storage.ok) {
        report.diagnostics.storageLeaks.push({ phase: "trusted-devices", ...storage });
      }
      return { mfaRequiredFirst: true, trustedSkipsTotp: true, listed: 1, revokedRequiresTotp: true };
    });

    await step("usuario_sem_permissao_financeira", async () => {
      const submit = 'button[data-action="auth-submit"]';
      await page.waitForSelector('form[data-form="auth"][data-mode="login"], form[data-form="auth"][data-mode="totp"]', {
        timeout: 15000,
      });
      if ((await page.locator("#auth-totp").count()) === 0) {
        await page.fill("#auth-username", "admin.e2e");
        await page.fill("#auth-password", adminPassword);
        expectedMfaChallenges = 1;
        await page.click(submit);
        await page.waitForSelector("#auth-totp", { timeout: 10000 });
      }
      let code = await computeFreshTotp(globalThis.__e2eAdminTotpSecret);
      while (sensitiveStrings.includes(code)) {
        await new Promise((resolve) => setTimeout(resolve, 1000));
        code = await computeFreshTotp(globalThis.__e2eAdminTotpSecret);
      }
      sensitiveStrings.push(code);
      await page.fill("#auth-password", adminPassword);
      await page.fill("#auth-totp", code);
      const [totpResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/auth/login"),
        page.click(submit),
      ]);
      assert(totpResp.ok(), `Login administrativo retornou HTTP ${totpResp.status()}`);
      await page.waitForSelector("#logout", { timeout: 15000 });

      await page.click("#nav-administracao");
      await page.waitForSelector("#invite-email", { timeout: 10000 });
      await page.fill("#invite-email", "assoc.e2e@example.test");
      await page.selectOption("#invite-role", "associate");
      await page.click("#invite-create-submit");
      await page.waitForSelector("#step-up-modal", { state: "visible", timeout: 10000 });
      await page.fill("#step-up-password", adminPassword);
      await page.click("#step-up-recovery-details > summary");
      await page.fill("#step-up-recovery", globalThis.__e2eAdminRecoveryCodes.shift());
      const [inviteResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/admin/invites"),
        page.click("#step-up-submit"),
      ]);
      assert(inviteResp.ok(), `POST /api/admin/invites retornou HTTP ${inviteResp.status()}`);
      await page.waitForSelector("#invite-token-once", { timeout: 10000 });
      const inviteToken = (await page.locator("#invite-token-once").innerText()).trim();
      sensitiveStrings.push(inviteToken);

      await page.click("#logout");
      await page.waitForSelector("#auth-tab-invite-accept", { timeout: 10000 });
      await page.click("#auth-tab-invite-accept");
      await page.waitForSelector("#auth-invite-token", { timeout: 10000 });
      const associatePassword = `Assoc-E2E-${crypto.randomBytes(6).toString("hex")}!9`;
      sensitiveStrings.push(associatePassword);
      await page.fill("#auth-invite-token", inviteToken);
      await page.fill("#auth-display-name", "Associado Sintetico E2E");
      await page.fill("#auth-username", "assoc.e2e");
      await page.fill("#auth-email", "assoc.e2e@example.test");
      await page.fill("#auth-password", associatePassword);
      await page.fill("#auth-confirm-password", associatePassword);
      const [acceptResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/auth/invite/accept"),
        page.click(submit),
      ]);
      assert(acceptResp.ok(), `POST /api/auth/invite/accept retornou HTTP ${acceptResp.status()}`);
      await page.waitForSelector('form[data-form="auth"][data-mode="login"]', { timeout: 15000 });
      await page.fill("#auth-username", "assoc.e2e");
      await page.fill("#auth-password", associatePassword);
      const [assocLogin] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/auth/login"),
        page.click(submit),
      ]);
      assert(assocLogin.ok(), `Login do associado retornou HTTP ${assocLogin.status()}`);
      await page.waitForSelector("#logout", { timeout: 15000 });

      await page.click("#nav-financeiro");
      await page.waitForFunction(
        () =>
          (document.querySelector("#page-title")?.textContent || "").includes("Financeiro") &&
          (document.querySelector("#app")?.innerHTML || "").includes("Você não tem acesso ao financeiro."),
        { timeout: 10000 },
      );
      assert((await page.locator("#finance-create").count()) === 0, "Associado não pode ver Novo lançamento.");
      assert(
        !(await page.locator("#app").innerHTML()).includes("Custas sinteticas"),
        "Associado não pode ver lançamento financeiro.",
      );
      const associateState = await page.evaluate(async () => {
        const resp = await fetch("/api/state", { credentials: "same-origin" });
        return { status: resp.status, body: await resp.text() };
      });
      assert(associateState.status === 200, "associado precisa ler o estado projetado");
      assert(
        !associateState.body.includes("Custas sinteticas") && !associateState.body.includes("Custas do processo"),
        "requisição direta do associado não pode devolver lançamento financeiro",
      );
      expectedHttpConsole.push({ path: "/api/state", status: 403 });
      const associateWrite = await page.evaluate(async () => {
        const status = await (await fetch("/api/auth/status", { credentials: "same-origin" })).json();
        const currentResp = await fetch("/api/state", { credentials: "same-origin" });
        const current = await currentResp.json();
        const state = current.state || current;
        state.officeExpenses = [{
          id: "fin-associado",
          description: "Tentativa associada",
          amount: "10",
          status: "pendente",
        }];
        const resp = await fetch("/api/state", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "content-type": "application/json",
            "x-csrf-token": status.csrfToken || "",
          },
          body: JSON.stringify({ state, expectedRevision: current.revision }),
        });
        return resp.status;
      });
      assert(associateWrite === 403, `associado gravando financeiro deveria ser 403, veio ${associateWrite}`);
      return { denied: true, direct: true };
    });

    await step("privacidade_financeira_dois_usuarios", async () => {
      const submit = 'button[data-action="auth-submit"]';
      await page.click("#logout");
      await page.waitForSelector('form[data-form="auth"][data-mode="login"]', { timeout: 15000 });
      await page.fill("#auth-username", "admin.e2e");
      await page.fill("#auth-password", adminPassword);
      expectedMfaChallenges = 1;
      await page.click(submit);
      await page.waitForSelector("#auth-totp", { timeout: 10000 });
      let code = await computeFreshTotp(globalThis.__e2eAdminTotpSecret);
      while (sensitiveStrings.includes(code)) {
        await new Promise((resolve) => setTimeout(resolve, 1000));
        code = await computeFreshTotp(globalThis.__e2eAdminTotpSecret);
      }
      sensitiveStrings.push(code);
      await page.fill("#auth-password", adminPassword);
      await page.fill("#auth-totp", code);
      const [totpResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/auth/login"),
        page.click(submit),
      ]);
      assert(totpResp.ok(), `Login administrativo retornou HTTP ${totpResp.status()}`);
      await page.waitForSelector("#logout", { timeout: 15000 });

      const planted = await page.evaluate(async () => {
        const status = await (await fetch("/api/auth/status", { credentials: "same-origin" })).json();
        const currentResp = await fetch("/api/state", { credentials: "same-origin" });
        const current = await currentResp.json();
        const etag = currentResp.headers.get("etag");
        const state = current.state || current;
        const owner = status.user && status.user.id;
        state.contacts = state.contacts || [];
        const contact = state.contacts.find((item) => item.name === "Cliente Teste Editado") || state.contacts[0];
        if (!contact) return { ok: false, reason: "contato ausente" };
        contact.expenses = contact.expenses || [];
        contact.expenses.push({
          id: "exp-privada-e2e",
          description: "Despesa privada E2E",
          amount: "77.77",
          status: "pendente",
          scope: "private",
          privateOwnerUserId: owner,
        });
        state.contacts.push({
          id: "c-recusa-e2e",
          name: "Contato Recusa E2E",
          notes: [{ id: "n-1", text: "Anotação um" }, { id: "n-2", text: "Anotação dois" }],
          expenses: [
            {
              id: "exp-recusa-e2e",
              description: "Despesa privada E2E",
              amount: "77.77",
              status: "pendente",
              scope: "private",
              privateOwnerUserId: owner,
            },
          ],
        });
        const saved = await fetch("/api/state", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "content-type": "application/json",
            "x-csrf-token": status.csrfToken,
            ...(etag ? { "if-match": etag } : {}),
          },
          body: JSON.stringify({ state, expectedRevision: current.revision }),
        });
        return { ok: saved.ok, status: saved.status, body: await saved.text() };
      });
      assert(planted.ok, `admin não gravou lançamento privado: HTTP ${planted.status} ${planted.body || ""}`);

      await page.click("#nav-administracao");
      await page.waitForSelector("#invite-email", { timeout: 10000 });
      await page.fill("#invite-email", "leitura.e2e@example.test");
      await page.selectOption("#invite-role", "finance");
      await page.click("#invite-create-submit");
      await page.waitForSelector("#step-up-modal", { state: "visible", timeout: 10000 });
      await page.fill("#step-up-password", adminPassword);
      await page.click("#step-up-recovery-details > summary");
      await page.fill("#step-up-recovery", globalThis.__e2eAdminRecoveryCodes.shift());
      const [inviteResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/admin/invites"),
        page.click("#step-up-submit"),
      ]);
      assert(inviteResp.ok(), `convite financeiro retornou HTTP ${inviteResp.status()}`);
      await page.waitForSelector("#invite-token-once", { timeout: 10000 });
      const inviteToken = (await page.locator("#invite-token-once").innerText()).trim();
      sensitiveStrings.push(inviteToken);

      await page.click("#logout");
      await page.waitForSelector("#auth-tab-invite-accept", { timeout: 10000 });
      await page.click("#auth-tab-invite-accept");
      await page.waitForSelector("#auth-invite-token", { timeout: 10000 });
      const readerPassword = `Leitura-E2E-${crypto.randomBytes(6).toString("hex")}!9`;
      sensitiveStrings.push(readerPassword);
      await page.fill("#auth-invite-token", inviteToken);
      await page.fill("#auth-display-name", "Leitura Sintetica E2E");
      await page.fill("#auth-username", "leitura.e2e");
      await page.fill("#auth-email", "leitura.e2e@example.test");
      await page.fill("#auth-password", readerPassword);
      await page.fill("#auth-confirm-password", readerPassword);
      const [acceptResp] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/auth/invite/accept"),
        page.click(submit),
      ]);
      assert(acceptResp.ok(), `aceite do leitor retornou HTTP ${acceptResp.status()}`);
      await page.waitForSelector('form[data-form="auth"][data-mode="login"]', { timeout: 15000 });
      await page.fill("#auth-username", "leitura.e2e");
      await page.fill("#auth-password", readerPassword);
      const [readerLogin] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/auth/login"),
        page.click(submit),
      ]);
      assert(readerLogin.ok(), `login do leitor retornou HTTP ${readerLogin.status()}`);
      await page.waitForSelector("#logout", { timeout: 15000 });

      const readerView = await page.evaluate(async () => {
        const resp = await fetch("/api/state", { credentials: "same-origin" });
        return { status: resp.status, body: await resp.text() };
      });
      assert(readerView.status === 200, "leitor precisa ler o estado");
      assert(
        !readerView.body.includes("exp-privada-e2e") && !readerView.body.includes("77.77"),
        "leitor financeiro não pode receber lançamento privado de outro usuário",
      );

      // Excluir o pai apagaria um item que a pessoa não vê: recusa simples, sem detalhe.
      await page.click("#nav-contatos");
      await page.locator("#app a, #app button", { hasText: "Contato Recusa E2E" }).first().click();
      const facts = await page.locator(".detail-panel .facts").innerText();
      assert(facts.includes("Anotação um\nAnotação dois") && !facts.includes("n-1"), `anotações: ${facts}`);
      await page.click("#cadastro-delete");
      await page.waitForSelector("#cadastro-delete-confirm", { timeout: 10000 });
      expectedHttpConsole.push({ path: "/api/state", status: 403 });
      const [refused] = await Promise.all([
        waitForResponseMatching(page, "POST", "/api/state"),
        page.click("#cadastro-delete-confirm"),
      ]);
      assert(refused.status() === 403, `exclusão deveria ser recusada, veio ${refused.status()}`);
      await page.waitForSelector("#cadastro-form-error", { timeout: 10000 });
      const refusal = (await page.locator("#cadastro-form-error").innerText()).trim();
      assert(refusal === "Você não tem permissão para excluir este cadastro.", `recusa: ${refusal}`);
      await shot(page, "contatos-exclusao-recusada", "Contato Recusa E2E");
      await page.click("#cadastro-delete-cancel");
      assert(
        (await page.locator("#app").innerText()).includes("Contato Recusa E2E"),
        "o contato precisa continuar na tela",
      );
      return { hidden: true };
    });

    // Escritório gravado pela beta.2, com valores que a regra atual não aceita.
    await step("estado_antigo_beta2_abre_e_pede_correcao", async () => {
      assert(args.atriumBin && args.staticDir, "--atrium-bin e --static-dir são obrigatórios.");
      const dataDir = path.join(tmpDir, "estado-antigo");
      fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
      const key = crypto.randomBytes(32);
      sensitiveStrings.push(key.toString("hex"));
      const oldState = {
        schemaVersion: 12,
        contacts: [],
        processes: [
          {
            id: "p-antigo",
            client: "Cliente Antigo",
            noNumberReason: "Ainda nao distribuido",
            scope: "particular",
            expenses: [{ description: "Sem identificador", amount: 1, status: "pendente" }],
            notes: [{ text: "Nota um" }, { id: "rep", text: "Nota dois" }, { id: "rep", text: "Nota tres" }],
            tasks: [{ title: "Igual" }, { title: "Igual" }],
          },
        ],
        officeExpenses: [
          { id: "e-antiga", description: "Conta antiga", amount: 12.345, status: "pendente", date: "2026-12-01" },
          { id: "e-boa", description: "Conta em ordem", amount: 1234.56, status: "pago", date: "2026-12-02" },
        ],
      };
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
      const ciphertext = Buffer.concat([cipher.update(JSON.stringify(oldState), "utf8"), cipher.final()]);
      fs.writeFileSync(
        path.join(dataDir, "app-state.json"),
        JSON.stringify({
          version: 1,
          schemaVersion: 12,
          appVersion: "0.1.0-beta.2",
          algorithm: "aes-256-gcm",
          revision: crypto.randomBytes(18).toString("base64url"),
          encrypted: {
            iv: iv.toString("base64"),
            tag: cipher.getAuthTag().toString("base64"),
            ciphertext: ciphertext.toString("base64"),
          },
          updatedAt: "2026-12-01T00:00:00.000Z",
        }),
        { mode: 0o600 },
      );
      const port = await new Promise((resolve, reject) => {
        const probe = net.createServer();
        probe.on("error", reject);
        probe.listen(0, "127.0.0.1", () => {
          const { port: free } = probe.address();
          probe.close(() => resolve(free));
        });
      });
      const oldUrl = `http://127.0.0.1:${port}`;
      const startOld = () => spawn(
        args.atriumBin,
        ["serve", "--host", "127.0.0.1", "--port", String(port), "--data-dir", dataDir, "--static-dir", args.staticDir],
        {
          stdio: "ignore",
          env: {
            PATH: process.env.PATH,
            HOME: tmpDir,
            ATRIUM_ENV: "local-e2e",
            ATRIUM_ENCRYPTION_KEY: key.toString("hex"),
            ATRIUM_SESSION_SECRET: crypto.randomBytes(48).toString("base64url"),
          },
        },
      );
      let server = startOld();
      const oldReady = async () => {
        const deadline = Date.now() + 20000;
        for (;;) {
          const ready = await fetch(`${oldUrl}/api/auth/status`).then((resp) => resp.ok, () => false);
          if (ready) break;
          assert(Date.now() < deadline, "o servidor do estado antigo não respondeu");
          await new Promise((resolve) => setTimeout(resolve, 150));
        }
      };
      const stopOld = async () => {
        const closed = new Promise((resolve) => server.once("exit", resolve));
        if (server.exitCode === null) {
          server.kill("SIGTERM");
          await closed;
        }
      };
      const oldContext = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      try {
        await oldReady();
        const tab = await oldContext.newPage();
        tab.on("pageerror", (err) =>
          report.diagnostics.pageErrors.push({
            step: currentStep,
            message: sanitizeText(err?.message || String(err), sensitiveStrings),
          }),
        );
        await tab.goto(`${oldUrl}/?screen=financeiro`, { waitUntil: "networkidle" });
        await tab.fill("#auth-display-name", "Advogada Sintetica");
        await tab.fill("#auth-username", "admin.antigo");
        await tab.fill("#auth-email", "admin.antigo@example.test");
        await tab.fill("#auth-password", adminPassword);
        await tab.fill("#auth-confirm-password", adminPassword);
        await tab.click('button[data-action="auth-submit"]');
        await tab.click("#setup-skip-mfa");
        await tab.waitForSelector("#logout", { timeout: 15000 });
        await tab.click("#nav-financeiro");
        await seesText(tab, "Valor ilegível: 12.345");
        await seesText(tab, "R$ 1.234,56");
        // Item antigo sem id recebe um ao abrir e aparece como os outros.
        await seesText(tab, "Sem identificador");
        assert(
          !(await tab.locator("#app").innerText()).includes("não pôde ser lido"),
          "nenhum lançamento antigo pode ficar ilegível por falta de id",
        );
        const listIds = async (list) => {
          const items = (await readState(tab)).processes[0][list];
          const ids = items.map((item) => item.id);
          assert(ids.every(Boolean) && new Set(ids).size === ids.length, `ids de ${list}: ${ids}`);
          return ids;
        };
        const allIds = async () =>
          Promise.all(["notes", "tasks", "expenses"].map(listIds)).then((ids) => JSON.stringify(ids));
        const firstIds = await allIds();
        assert(firstIds === (await allIds()), "ler de novo mudou os ids");
        await stopOld();
        server = startOld();
        await oldReady();
        assert(firstIds === (await allIds()), "reiniciar mudou os ids");
        await shot(tab, "financeiro-estado-antigo", "Valor ilegível: 12.345");

        await tab.click("tr:has-text('Conta antiga')");
        await tab.waitForSelector("#finance-amount", { timeout: 10000 });
        assert((await tab.inputValue("#finance-amount")) === "", "valor ilegível precisa abrir vazio");
        await seesText(tab, "Valor gravado: 12.345. Digite o valor correto.");
        await shot(tab, "financeiro-corrigir-valor", "Valor gravado: 12.345");
        await tab.fill("#finance-description", "Conta antiga revista");
        await saveWith(tab, "#finance-save");
        const readOld = async () =>
          (await readState(tab)).officeExpenses.find((item) => item.id === "e-antiga");
        let saved = await readOld();
        assert(
          saved.amount === null && saved.legacyAmount === 12.345,
          "editar outro campo não pode mexer no valor original",
        );
        await tab.click("tr:has-text('Conta antiga revista')");
        await tab.fill("#finance-amount", "12,35");
        await saveWith(tab, "#finance-save");
        saved = await readOld();
        assert(saved.amount === "12.35" && saved.legacyAmount === 12.345, "valor corrigido não gravado");
        await seesText(tab, "R$ 12,35");

        // Escopo fora do padrão que a pessoa já vê: edita sem tocar no escopo.
        await tab.click("#nav-processos");
        await tab.click("#cadastro-edit");
        await tab.fill("#process-court", "Vara Nova");
        await saveWith(tab, "#process-save");
        const process0 = (await readState(tab)).processes[0];
        assert(
          process0.court === "Vara Nova" && process0.scope === "particular",
          "editar não pode mudar o escopo antigo",
        );

        // Lançamento e anotação editados duas vezes seguidas, sem recarregar.
        for (const text of ["Primeira nota", "Segunda nota"]) {
          await tab.click("#cadastro-edit");
          await tab.fill("#process-notes", text);
          await saveWith(tab, "#process-save");
        }
        await tab.click("#nav-financeiro");
        await tab.click("tr:has-text('Sem identificador')");
        await tab.fill("#finance-description", "Agora com nome");
        await saveWith(tab, "#finance-save");
        await tab.click("tr:has-text('Agora com nome')");
        await tab.fill("#finance-description", "Agora com outro nome");
        await saveWith(tab, "#finance-save");
        const texts = (await readState(tab)).processes[0].notes.map((note) => note.text);
        assert(texts.length === 4 && texts.includes("Segunda nota"), `anotações: ${texts}`);
        const [notes, tasks, expenses] = JSON.parse(await allIds());
        const [oldNotes, oldTasks, oldExpenses] = JSON.parse(firstIds);
        assert(
          oldNotes.every((id) => notes.includes(id)) &&
            String(tasks) === String(oldTasks) && String(expenses) === String(oldExpenses),
          "editar pela tela não pode trocar os ids antigos",
        );
      } finally {
        await oldContext.close();
        await stopOld();
      }
      return { opened: true, corrected: true };
    });

    await collectCsp(page);
  } catch (err) {
    report.error = sanitizeText(err?.message || String(err), sensitiveStrings);
    console.error(`[e2e] FALHA: ${report.error}`);
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  report.counts.pageErrors = report.diagnostics.pageErrors.length;
  report.counts.cspViolations = report.diagnostics.cspViolations.length;
  report.counts.consoleErrors = report.diagnostics.consoleErrors.length;
  report.counts.http5xx = report.diagnostics.http5xx.length;
  report.counts.externalRequests = report.diagnostics.externalRequests.length;
  report.counts.storageLeaks = report.diagnostics.storageLeaks.length;
  report.counts.secretLeaks = report.diagnostics.secretLeaks.length;
  report.durationMs = Date.now() - runStartMs;

  const allZero =
    !report.error &&
    report.counts.pageErrors === 0 &&
    report.counts.cspViolations === 0 &&
    report.counts.consoleErrors === 0 &&
    report.counts.http5xx === 0 &&
    report.counts.externalRequests === 0 &&
    report.counts.storageLeaks === 0 &&
    report.counts.xssDetected === 0 &&
    report.counts.secretLeaks === 0 &&
    report.csp.hasScriptSelfWasmUnsafeEval &&
    report.csp.hasFrameAncestorsNone;

  report.ok = Boolean(allZero);

  if (args.outPath) {
    fs.mkdirSync(path.dirname(path.resolve(args.outPath)), { recursive: true });
    fs.writeFileSync(args.outPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
    console.log(`[e2e] Relatório JSON sanitizado gravado em ${args.outPath}`);
  }

  if (!report.ok) {
    console.error("[e2e] Resumo de falhas:", JSON.stringify(report.counts));
    if (report.diagnostics.pageErrors.length) {
      console.error("[e2e] pageErrors:", report.diagnostics.pageErrors);
    }
    if (report.diagnostics.cspViolations.length) {
      console.error("[e2e] cspViolations:", report.diagnostics.cspViolations);
    }
    if (report.diagnostics.consoleErrors.length) {
      console.error("[e2e] consoleErrors:", report.diagnostics.consoleErrors);
    }
    if (report.diagnostics.http5xx.length) {
      console.error("[e2e] http5xx:", report.diagnostics.http5xx);
    }
    if (report.diagnostics.externalRequests.length) {
      console.error("[e2e] externalRequests:", report.diagnostics.externalRequests);
    }
    process.exit(1);
  }

  console.log(
    `[e2e] PASS em ${report.durationMs}ms (pageErrors=0, cspViolations=0, consoleErrors=0, http5xx=0, externalRequests=0, storageLeaks=0, xssDetected=0, secretLeaks=0).`,
  );
}

main().catch((err) => {
  console.error(`[e2e] Erro fatal: ${err?.message || String(err)}`);
  process.exit(1);
});
