#!/usr/bin/env node
// Teste E2E da UI alternativa Beta do atrium-ui, em modo demonstração
// (dados sintéticos, sem backend, sem rede externa).
//
// Uso:
//   PLAYWRIGHT_MODULE=/caminho/para/playwright \
//   node scripts/e2e-ui-beta-alt.mjs --dist crates/atrium-ui/dist \
//     [--out relatorio.json] [--screenshots diretorio] [--chromium /caminho/chrome]
//
// O script sobe um servidor estático local para o bundle já compilado
// (crates/atrium-ui/dist), responde 404 em /api/* para a UI cair na
// demonstração sintética e nunca acessa a internet.

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith("--")) {
      throw new Error(`argumento desconhecido: ${arg}`);
    }
    const key = arg.slice(2);
    if (key === "help") {
      args.help = true;
      continue;
    }
    const value = argv[i + 1];
    if (value === undefined || value.startsWith("--")) {
      throw new Error(`--${key} exige um valor`);
    }
    args[key] = value;
    i += 1;
  }
  return args;
}

function loadPlaywright() {
  const moduleName = process.env.PLAYWRIGHT_MODULE || "playwright";
  return require(moduleName);
}

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".wasm": "application/wasm",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".png": "image/png",
};

function startStaticServer(distDir) {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    if (url.pathname.startsWith("/api/")) {
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "not found" }));
      return;
    }
    const relative = url.pathname === "/" ? "/index.html" : url.pathname;
    const file = path.resolve(distDir, `.${relative}`);
    const root = path.resolve(distDir);
    if (!file.startsWith(`${root}${path.sep}`) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
      res.writeHead(404);
      res.end("not found");
      return;
    }
    res.writeHead(200, {
      "content-type": MIME[path.extname(file)] || "application/octet-stream",
    });
    fs.createReadStream(file).pipe(res);
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(server));
  });
}

const checks = [];
function check(ok, name, detail = "") {
  checks.push({ name, ok: Boolean(ok), detail });
  console.log(`${ok ? "ok" : "FALHOU"} ${name}${detail ? ` (${detail})` : ""}`);
}

const pageErrors = [];
function trackPage(page, label) {
  page.on("pageerror", (error) => pageErrors.push(`${label}: ${error.message}`));
}

async function openPage(context, label) {
  const page = await context.newPage();
  trackPage(page, label);
  return page;
}

async function waitReady(page) {
  await page.waitForSelector("#page-title");
  await page.waitForTimeout(250);
  await page.evaluate(() => (document.fonts ? document.fonts.ready : Promise.resolve()));
}

const args = parseArgs(process.argv.slice(2));
if (args.help) {
  console.log(
    "Uso: node scripts/e2e-ui-beta-alt.mjs --dist <dist> [--out <json>] [--screenshots <dir>] [--chromium <bin>]",
  );
  process.exit(0);
}
if (!args.dist) {
  console.error("ERRO: informe --dist crates/atrium-ui/dist (bundle WASM já compilado).");
  process.exit(2);
}
const distDir = path.resolve(args.dist);
if (!fs.existsSync(path.join(distDir, "index.html"))) {
  console.error(`ERRO: bundle ausente em ${distDir} (rode crates/atrium-ui/build-wasm.sh).`);
  process.exit(2);
}
if (args.screenshots) {
  fs.mkdirSync(args.screenshots, { recursive: true });
}

const { chromium } = loadPlaywright();
const server = await startStaticServer(distDir);
const baseUrl = `http://127.0.0.1:${server.address().port}`;
const launchOptions = {
  headless: true,
  args: ["--no-sandbox", "--disable-dev-shm-usage"],
};
if (args.chromium || process.env.CHROMIUM_PATH) {
  launchOptions.executablePath = args.chromium || process.env.CHROMIUM_PATH;
}
const browser = await chromium.launch(launchOptions);

try {
  // 1. UI padrão intacta (default desligado) + captura "antes".
  {
    const context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      deviceScaleFactor: 1,
    });
    const page = await openPage(context, "padrao");
    await page.goto(`${baseUrl}/`, { waitUntil: "networkidle" });
    await waitReady(page);
    const state = await page.evaluate(() => ({
      variant: document.documentElement.getAttribute("data-ui-variant"),
      appVariant: document.querySelector(".atrium-app")?.getAttribute("data-ui-variant"),
      toggle: Boolean(document.getElementById("ui-beta-toggle")),
      odometer: document.querySelectorAll("[data-odometer]").length,
      bg: getComputedStyle(document.body).backgroundColor,
      metrics: Array.from(document.querySelectorAll(".metric-card")).map((card) => ({
        label: card.querySelector(".metric-label")?.textContent?.trim(),
        value: card.querySelector(".metric-value")?.textContent?.trim(),
      })),
      screen: document.querySelector(".app-main")?.getAttribute("data-screen"),
    }));
    check(
      state.variant === null &&
        state.appVariant === null &&
        !state.toggle &&
        state.odometer === 0 &&
        state.bg === "rgb(245, 245, 247)",
      "UI padrão permanece intacta e sem marcadores Beta",
      JSON.stringify({ bg: state.bg, odometer: state.odometer }),
    );
    if (args.screenshots) {
      await page.screenshot({
        path: path.join(args.screenshots, "padrao-1440x900.png"),
      });
    }
    // Também guarda os valores visíveis para comparar com a Beta.
    const metrics = state.metrics;
    await context.close();

    const mobileContext = await browser.newContext({
      viewport: { width: 390, height: 844 },
      deviceScaleFactor: 1,
    });
    const mobilePage = await openPage(mobileContext, "padrao-mobile");
    await mobilePage.goto(`${baseUrl}/`, { waitUntil: "networkidle" });
    await waitReady(mobilePage);
    const mobileState = await mobilePage.evaluate(() => ({
      overflow: document.documentElement.scrollWidth <= window.innerWidth,
      toggle: Boolean(document.getElementById("ui-beta-toggle")),
    }));
    check(
      mobileState.overflow && !mobileState.toggle,
      "UI padrão mobile sem overflow horizontal",
    );
    if (args.screenshots) {
      await mobilePage.screenshot({
        path: path.join(args.screenshots, "padrao-390x844.png"),
      });
    }
    await mobileContext.close();

    // 2. Fluxo desktop completo da UI alternativa Beta.
    const betaContext = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      deviceScaleFactor: 1,
    });
    const beta = await openPage(betaContext, "beta");
    await beta.goto(`${baseUrl}/?ui=beta`, { waitUntil: "networkidle" });
    await waitReady(beta);
    const boot = await beta.evaluate(() => {
      const digit = document.querySelector(".ui-odometer-digit");
      const before = digit ? getComputedStyle(digit, "::before") : null;
      return {
        variant: document.documentElement.getAttribute("data-ui-variant"),
        appVariant: document.querySelector(".atrium-app")?.getAttribute("data-ui-variant"),
        search: location.search,
        stored: localStorage.getItem("atrium_ui_mode"),
        bg: getComputedStyle(document.body).backgroundColor,
        themeMeta: document.querySelector('meta[name="theme-color"]')?.content,
        toggle: Boolean(document.getElementById("ui-beta-toggle")),
        odometerCount: document.querySelectorAll("[data-odometer]").length,
        digitContent: before?.content || "",
        digitWidth: digit ? digit.getBoundingClientRect().width : 0,
        metrics: Array.from(document.querySelectorAll(".metric-card")).map((card) => ({
          label: card.querySelector(".metric-label")?.textContent?.trim(),
          value: card.querySelector(".metric-value")?.textContent?.trim(),
        })),
        shortcuts: document
          .getElementById("global-search-input")
          ?.getAttribute("aria-keyshortcuts"),
        overflow: document.documentElement.scrollWidth <= window.innerWidth,
      };
    });
    check(
      boot.variant === "beta" &&
        boot.appVariant === "beta" &&
        boot.search === "" &&
        boot.stored === "beta" &&
        boot.bg === "rgb(247, 244, 236)" &&
        boot.themeMeta === "#F7F4EC" &&
        boot.toggle &&
        boot.overflow,
      "?ui=beta ativa tokens F, limpa a URL e persiste a preferência",
      JSON.stringify({ bg: boot.bg, stored: boot.stored }),
    );
    check(
      boot.odometerCount === 2 &&
        boot.digitWidth > 0 &&
        boot.digitContent.includes("\\a") &&
        JSON.stringify(boot.metrics) === JSON.stringify(metrics),
      "odômetro estável preserva os números visíveis iguais aos da UI padrão",
      JSON.stringify(boot.metrics),
    );
    check(
      boot.shortcuts === "Control+K Meta+K /",
      "atalho de busca acessível no campo de busca existente",
    );
    if (args.screenshots) {
      await beta.screenshot({
        path: path.join(args.screenshots, "beta-1440x900.png"),
      });
    }

    // Tema com ThemeReveal (View Transitions) e limpeza da classe.
    await beta.evaluate(() => {
      window.__betaVtCalls = 0;
      if (typeof document.startViewTransition === "function") {
        const original = document.startViewTransition.bind(document);
        document.startViewTransition = (callback) => {
          window.__betaVtCalls += 1;
          return original(callback);
        };
      }
    });
    const hasViewTransition = await beta.evaluate(
      () => typeof document.startViewTransition === "function",
    );
    await beta.click("#theme-toggle");
    await beta.waitForFunction(
      () => document.documentElement.getAttribute("data-theme") === "dark",
    );
    await beta.waitForTimeout(700);
    const dark = await beta.evaluate(() => ({
      themeMeta: document.querySelector('meta[name="theme-color"]')?.content,
      bg: getComputedStyle(document.body).backgroundColor,
      revealClass: document.documentElement.classList.contains("is-theme-revealing"),
      revealStyle: document.documentElement.getAttribute("style"),
      vtCalls: window.__betaVtCalls,
    }));
    check(
      dark.themeMeta === "#121417" &&
        dark.bg === "rgb(18, 20, 23)" &&
        !dark.revealClass &&
        !dark.revealStyle &&
        (!hasViewTransition || dark.vtCalls === 1),
      "ThemeReveal troca para o tema escuro F e limpa o estado",
      JSON.stringify({ vtCalls: dark.vtCalls, hasViewTransition }),
    );
    if (args.screenshots) {
      await beta.screenshot({
        path: path.join(args.screenshots, "beta-dark-1440x900.png"),
      });
    }
    await beta.click("#theme-toggle");
    await beta.waitForFunction(
      () => document.documentElement.getAttribute("data-theme") === "light",
    );
    await beta.waitForTimeout(700);
    const light = await beta.evaluate(() => ({
      themeMeta: document.querySelector('meta[name="theme-color"]')?.content,
      revealClass: document.documentElement.classList.contains("is-theme-revealing"),
    }));
    check(
      light.themeMeta === "#F7F4EC" && !light.revealClass,
      "ThemeReveal volta ao tema claro F sem resíduo",
    );

    // Atalhos de busca no campo existente.
    await beta.keyboard.press("Control+K");
    await beta.waitForTimeout(100);
    const activeFocus = await beta.evaluate(() => document.activeElement?.id);
    await beta.keyboard.type("teste");
    const typedValue = await beta.inputValue("#global-search-input");
    await beta.keyboard.press("Escape");
    const blurred = await beta.evaluate(() => document.activeElement?.id);
    await beta.evaluate(() => {
      const input = document.getElementById("global-search-input");
      if (input) input.value = "";
      document.getElementById("page-title")?.focus();
    });
    await beta.keyboard.press("/");
    await beta.waitForTimeout(100);
    const slashFocus = await beta.evaluate(() => document.activeElement?.id);
    await beta.keyboard.press("Escape");
    check(
      activeFocus === "global-search-input" &&
        typedValue === "teste" &&
        blurred !== "global-search-input" &&
        slashFocus === "global-search-input",
      "Ctrl+K e / focam a busca atual; Esc devolve o foco",
    );

    // Fold nos <details> existentes e abas existentes.
    await beta.click("#nav-tarefas");
    await beta.waitForSelector("#task-add-details");
    await beta.click("#task-add-details > summary");
    await beta.waitForTimeout(350);
    const fold = await beta.evaluate(() => {
      const details = document.getElementById("task-add-details");
      const form = details?.querySelector("form");
      return {
        open: details?.open === true,
        animation: form ? getComputedStyle(form).animationName : "",
      };
    });
    check(
      fold.open && fold.animation.includes("atrium-beta-fold-in"),
      "detalhes expansíveis existentes abrem como Fold discreto",
      fold.animation,
    );

    await beta.click("#nav-processos");
    await beta.waitForSelector("#processes-tab-documents");
    await beta.click("#processes-tab-documents");
    await beta.waitForSelector("#documents-panel");
    const tabs = await beta.evaluate(() => ({
      pressed: document
        .getElementById("processes-tab-documents")
        ?.getAttribute("aria-pressed"),
      expanding: document
        .getElementById("processes-tab-documents")
        ?.classList.contains("is-tab-expand"),
      panel: Boolean(document.getElementById("documents-panel")),
    }));
    check(
      tabs.pressed === "true" && tabs.panel && tabs.expanding,
      "abas existentes mantêm estrutura e ganham expansão discreta",
    );
    await beta.click("#processes-tab-processes");
    await beta.waitForSelector("#process-create");

    // Botão ocupado (aria-busy) e estado visual sem deslocamento.
    const busyVisual = await beta.evaluate(() => {
      const button = document.getElementById("process-create");
      if (!button) return null;
      const beforeWidth = button.getBoundingClientRect().width;
      button.setAttribute("aria-busy", "true");
      const after = getComputedStyle(button, "::after");
      const content = after.content;
      const animation = after.animationName;
      const busyWidth = button.getBoundingClientRect().width;
      button.removeAttribute("aria-busy");
      return {
        content,
        animation,
        widthStable: Math.abs(busyWidth - beforeWidth) < 0.01,
      };
    });
    check(
      busyVisual &&
        busyVisual.content !== "none" &&
        busyVisual.animation.includes("atrium-beta-busy-spin") &&
        busyVisual.widthStable,
      "BusyButton marca aria-busy sem alterar a largura do botão",
      JSON.stringify(busyVisual),
    );

    // Odometer: concluir uma tarefa e voltar à Visão geral rola o número.
    await beta.click("#nav-tarefas");
    await beta.waitForSelector("#task-toggle-task-3");
    await beta.click("#task-toggle-task-3");
    await beta.waitForTimeout(250);
    await beta.click("#nav-dashboard");
    await beta.waitForSelector('[data-odometer="metric-tarefas"]');
    const roll = await beta.evaluate(() => {
      const odometer = document.querySelector('[data-odometer="metric-tarefas"]');
      return {
        value: odometer?.getAttribute("data-value"),
        rolling: Boolean(odometer?.querySelector(".ui-odometer-digit.is-rolling")),
      };
    });
    check(
      roll.value === "2" && roll.rolling,
      "odômetro rola ao concluir tarefa e voltar à Visão geral",
      JSON.stringify(roll),
    );

    // Desligar pelo botão explícito.
    await beta.click("#ui-beta-toggle");
    await beta.waitForTimeout(200);
    const off = await beta.evaluate(() => ({
      variant: document.documentElement.getAttribute("data-ui-variant"),
      appVariant: document.querySelector(".atrium-app")?.getAttribute("data-ui-variant"),
      stored: localStorage.getItem("atrium_ui_mode"),
      toggle: Boolean(document.getElementById("ui-beta-toggle")),
      bg: getComputedStyle(document.body).backgroundColor,
      themeMeta: document.querySelector('meta[name="theme-color"]')?.content,
    }));
    check(
      off.variant === null &&
        off.appVariant === null &&
        off.stored === null &&
        !off.toggle &&
        off.bg === "rgb(245, 245, 247)" &&
        off.themeMeta === "#F5F5F7",
      "Voltar ao padrão desliga a Beta e restaura tokens atuais",
    );

    // Ativação manual por localStorage e desativação por parâmetro.
    await beta.evaluate(() => localStorage.setItem("atrium_ui_mode", "beta"));
    await beta.reload({ waitUntil: "networkidle" });
    await waitReady(beta);
    const storedOn = await beta.evaluate(() => ({
      variant: document.documentElement.getAttribute("data-ui-variant"),
      toggle: Boolean(document.getElementById("ui-beta-toggle")),
    }));
    await beta.goto(`${baseUrl}/?ui=padrao`, { waitUntil: "networkidle" });
    await waitReady(beta);
    const paramOff = await beta.evaluate(() => ({
      variant: document.documentElement.getAttribute("data-ui-variant"),
      stored: localStorage.getItem("atrium_ui_mode"),
      search: location.search,
    }));
    check(
      storedOn.variant === "beta" &&
        storedOn.toggle &&
        paramOff.variant === null &&
        paramOff.stored === null &&
        paramOff.search === "",
      "chave atrium_ui_mode e ?ui=padrao ativam/desativam de forma explícita",
    );

    // Parâmetro ui não quebra link direto existente.
    await beta.goto(`${baseUrl}/?screen=tarefas&ui=beta`, {
      waitUntil: "networkidle",
    });
    await waitReady(beta);
    const deepLink = await beta.evaluate(() => ({
      variant: document.documentElement.getAttribute("data-ui-variant"),
      search: location.search,
    }));
    check(
      deepLink.variant === "beta" && deepLink.search === "?screen=tarefas",
      "?ui=beta é removido preservando o link direto existente",
    );
    await betaContext.close();

    // 3. Movimento reduzido: sem animações, sem View Transition e troca direta.
    const reduceContext = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      reducedMotion: "reduce",
    });
    const reduced = await openPage(reduceContext, "reduced");
    await reduced.goto(`${baseUrl}/?ui=beta`, { waitUntil: "networkidle" });
    await waitReady(reduced);
    const reducedBefore = await reduced.evaluate(() => ({
      media: matchMedia("(prefers-reduced-motion: reduce)").matches,
      screenAnimation: getComputedStyle(document.querySelector(".app-main")).animationName,
    }));
    await reduced.evaluate(() => {
      window.__betaVtCalls = 0;
      if (typeof document.startViewTransition === "function") {
        const original = document.startViewTransition.bind(document);
        document.startViewTransition = (callback) => {
          window.__betaVtCalls += 1;
          return original(callback);
        };
      }
    });
    await reduced.click("#theme-toggle");
    await reduced.waitForFunction(
      () => document.documentElement.getAttribute("data-theme") === "dark",
    );
    await reduced.waitForTimeout(120);
    const reducedAfter = await reduced.evaluate(() => ({
      revealClass: document.documentElement.classList.contains("is-theme-revealing"),
      vtCalls: window.__betaVtCalls,
    }));
    await reduced.click("#nav-tarefas");
    await reduced.waitForSelector("#task-add-details");
    await reduced.click("#task-add-details > summary");
    await reduced.waitForTimeout(80);
    const reducedFold = await reduced.evaluate(
      () => getComputedStyle(document.querySelector("#task-add-details form")).animationName,
    );
    check(
      reducedBefore.media &&
        reducedBefore.screenAnimation === "none" &&
        !reducedAfter.revealClass &&
        reducedAfter.vtCalls === 0 &&
        reducedFold === "none",
      "prefers-reduced-motion desliga animações, Fold e ThemeReveal",
    );
    await reduceContext.close();

    // 4. Mobile 390×844: sem overflow, toggle compacto, busca e navegação.
    const mobileBetaContext = await browser.newContext({
      viewport: { width: 390, height: 844 },
      deviceScaleFactor: 1,
    });
    const mobileBeta = await openPage(mobileBetaContext, "beta-mobile");
    await mobileBeta.goto(`${baseUrl}/?ui=beta`, { waitUntil: "networkidle" });
    await waitReady(mobileBeta);
    const mobile = await mobileBeta.evaluate(() => {
      const toggle = document.getElementById("ui-beta-toggle");
      const label = toggle?.querySelector(".ui-beta-toggle-label");
      return {
        overflow: document.documentElement.scrollWidth <= window.innerWidth,
        toggleWidth: toggle ? toggle.getBoundingClientRect().width : 0,
        labelDisplay: label ? getComputedStyle(label).display : "",
        metrics: Array.from(document.querySelectorAll(".metric-card")).map((card) => ({
          label: card.querySelector(".metric-label")?.textContent?.trim(),
          value: card.querySelector(".metric-value")?.textContent?.trim(),
        })),
      };
    });
    check(
      mobile.overflow &&
        mobile.toggleWidth <= 45 &&
        mobile.labelDisplay === "none" &&
        JSON.stringify(mobile.metrics) === JSON.stringify(metrics),
      "mobile mantém números e toggle compacto sem overflow",
      JSON.stringify(mobile),
    );
    if (args.screenshots) {
      await mobileBeta.screenshot({
        path: path.join(args.screenshots, "beta-390x844.png"),
      });
    }
    await mobileBeta.evaluate(() => document.getElementById("page-title")?.focus());
    await mobileBeta.keyboard.press("Control+K");
    await mobileBeta.waitForTimeout(200);
    const mobileSearch = await mobileBeta.evaluate(() => ({
      active: document.activeElement?.id,
      open: document.querySelector(".topbar")?.classList.contains("is-search-open"),
      overflow: document.documentElement.scrollWidth <= window.innerWidth,
    }));
    check(
      mobileSearch.active === "global-search-input" &&
        mobileSearch.open &&
        mobileSearch.overflow,
      "mobile abre a busca existente pelo atalho sem overflow",
    );
    await mobileBeta.keyboard.press("Escape");
    await mobileBeta.click("#menuToggle");
    await mobileBeta.waitForTimeout(300);
    await mobileBeta.click("#nav-tarefas");
    await mobileBeta.waitForSelector("#task-add-details");
    await mobileBeta.waitForTimeout(200);
    const mobileNav = await mobileBeta.evaluate(() => ({
      screen: document.querySelector(".app-main")?.getAttribute("data-screen"),
      sidebarOpen: document.getElementById("sidebar")?.classList.contains("open"),
      overflow: document.documentElement.scrollWidth <= window.innerWidth,
    }));
    check(
      mobileNav.screen === "tarefas" && !mobileNav.sidebarOpen && mobileNav.overflow,
      "mobile navega normalmente na UI Beta",
    );
    if (args.screenshots) {
      await mobileBeta.screenshot({
        path: path.join(args.screenshots, "beta-mobile-tarefas-390x844.png"),
      });
    }
    await mobileBetaContext.close();
  }
} finally {
  await browser.close();
  server.close();
}

const failed = checks.filter((item) => !item.ok).length;
const report = {
  ok: failed === 0 && pageErrors.length === 0,
  mode: "ui-beta-alt-static-demo",
  totalChecks: checks.length,
  failedChecks: failed,
  pageErrors,
  checks,
};
console.log(JSON.stringify(report, null, 2));
if (args.out) {
  fs.mkdirSync(path.dirname(path.resolve(args.out)), { recursive: true });
  fs.writeFileSync(args.out, `${JSON.stringify(report, null, 2)}\n`);
}
process.exit(report.ok ? 0 : 1);
