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

const GEOMETRY_SELECTORS = [
  "#page-title",
  ".card",
  ".metric-grid",
  ".metric-card",
  "#appMain",
  ".topbar",
  ".sidebar",
];

async function captureGeometry(page) {
  return page.evaluate((selectors) => {
    const boxes = {};
    for (const selector of selectors) {
      const element = document.querySelector(selector);
      if (!element) {
        boxes[selector] = null;
        continue;
      }
      const rect = element.getBoundingClientRect();
      boxes[selector] = {
        x: Math.round(rect.x * 100) / 100,
        y: Math.round(rect.y * 100) / 100,
        width: Math.round(rect.width * 100) / 100,
        height: Math.round(rect.height * 100) / 100,
      };
    }
    return {
      boxes,
      scrollWidth: document.documentElement.scrollWidth,
      scrollHeight: document.documentElement.scrollHeight,
      innerWidth: window.innerWidth,
      innerHeight: window.innerHeight,
    };
  }, GEOMETRY_SELECTORS);
}

function geometryClose(a, b, tolerance = 0.5) {
  if (!a || !b || a.innerWidth !== b.innerWidth || a.innerHeight !== b.innerHeight) {
    return false;
  }
  if (Math.abs(a.scrollWidth - b.scrollWidth) > tolerance) return false;
  if (Math.abs(a.scrollHeight - b.scrollHeight) > tolerance) return false;
  for (const selector of GEOMETRY_SELECTORS) {
    const left = a.boxes[selector];
    const right = b.boxes[selector];
    if (left === null || right === null) {
      if (left !== right) return false;
      continue;
    }
    for (const key of ["x", "y", "width", "height"]) {
      if (Math.abs(left[key] - right[key]) > tolerance) return false;
    }
  }
  return true;
}

// Fixture sintética local (sem rede externa): simula uma sessão autenticada
// de administrador apenas para exercitar caminhos protegidos da UI (link
// direto aplicado após login e estado ocupado real de "Ler código").
async function installAuthFixture(context) {
  await context.route("**/api/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const json = (body, status = 200, headers = {}) =>
      route.fulfill({
        status,
        contentType: "application/json; charset=utf-8",
        headers,
        body: JSON.stringify(body),
      });
    if (url.pathname === "/api/health") {
      return json({
        ok: true,
        service: "atrium-api",
        storeStatus: "READY",
        storeIntegrity: "ok",
      });
    }
    if (url.pathname === "/api/auth/status") {
      return json({
        configured: true,
        authenticated: true,
        mfaRequired: false,
        trustedDevice: false,
        csrfToken: "csrf-sintetico",
        user: {
          id: "u-1",
          username: "admin.teste",
          displayName: "Admin Teste",
          email: "admin@example.test",
          role: "master_admin",
          isPrincipal: true,
          mfaEnabled: false,
          status: "active",
        },
      });
    }
    if (url.pathname === "/api/state" && request.method() === "GET") {
      return json(
        {
          stateStatus: "READY",
          revision: "1",
          state: {
            schemaVersion: 12,
            processes: [],
            intimations: [],
            tasks: [],
            agenda: [],
            contacts: [],
            calculations: [],
            sources: [],
          },
        },
        200,
        { etag: '"1"' },
      );
    }
    if (url.pathname === "/api/workspaces" && request.method() === "GET") {
      return json({ ok: true, workspaces: [] });
    }
    if (url.pathname === "/api/judicial/credentials" && request.method() === "GET") {
      return json({ ok: true, credentials: [] });
    }
    if (
      url.pathname === "/api/judicial/credentials/inspect-qr" &&
      request.method() === "POST"
    ) {
      await new Promise((resolve) => setTimeout(resolve, 450));
      return json({ ok: true, format: "otpauth", count: 0, accounts: [] });
    }
    return json({ error: "not found" }, 404);
  });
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
    const state = await page.evaluate(() => {
      const rootStyle = getComputedStyle(document.documentElement);
      const bodyStyle = getComputedStyle(document.body);
      const card = document.querySelector(".card");
      return {
        variant: document.documentElement.getAttribute("data-ui-variant"),
        appVariant: document.querySelector(".atrium-app")?.getAttribute("data-ui-variant"),
        toggle: Boolean(document.getElementById("ui-beta-toggle")),
        odometer: document.querySelectorAll("[data-odometer]").length,
        bg: bodyStyle.backgroundColor,
        color: bodyStyle.color,
        font: bodyStyle.fontFamily,
        cardRadius: card ? getComputedStyle(card).borderTopLeftRadius : "",
        rootBg: rootStyle.getPropertyValue("--v2-color-background").trim(),
        rootRadius: rootStyle.getPropertyValue("--v2-radius-lg").trim(),
        metrics: Array.from(document.querySelectorAll(".metric-card")).map((card) => ({
          label: card.querySelector(".metric-label")?.textContent?.trim(),
          value: card.querySelector(".metric-value")?.textContent?.trim(),
        })),
        screen: document.querySelector(".app-main")?.getAttribute("data-screen"),
      };
    });
    const defaultGeometry = await captureGeometry(page);
    check(
      state.variant === null &&
        state.appVariant === null &&
        !state.toggle &&
        state.odometer === 0 &&
        state.bg === "rgb(245, 245, 247)",
      "UI padrão permanece intacta e sem marcadores Beta",
      JSON.stringify({ bg: state.bg, odometer: state.odometer }),
    );
    check(
      state.color === "rgb(20, 20, 22)" &&
        state.font.includes("Inter") &&
        state.cardRadius === "16px" &&
        state.rootBg === "#F5F5F7" &&
        state.rootRadius === "16px",
      "UI padrão preserva tokens, tipografia e raios atuais",
      JSON.stringify({
        color: state.color,
        cardRadius: state.cardRadius,
        rootBg: state.rootBg,
        rootRadius: state.rootRadius,
      }),
    );
    if (args.screenshots) {
      await page.screenshot({
        path: path.join(args.screenshots, "padrao-1440x900.png"),
      });
    }
    // Também guarda os valores visíveis para comparar com a Beta.
    const metrics = state.metrics;
    await page.click("#nav-tarefas");
    await page.waitForSelector("#task-add-details summary");
    const defaultSummaryDisplay = await page.evaluate(
      () => getComputedStyle(document.querySelector("#task-add-details summary")).display,
    );
    check(
      defaultSummaryDisplay !== "flex",
      "UI padrão mantém o summary nativo fora da Beta",
      defaultSummaryDisplay,
    );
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
    const defaultMobileGeometry = await captureGeometry(mobilePage);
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
    const betaGeometry = await captureGeometry(beta);
    const betaVisual = await beta.evaluate(() => {
      const rootStyle = getComputedStyle(document.documentElement);
      const card = document.querySelector(".card");
      return {
        rootBg: rootStyle.getPropertyValue("--v2-color-background").trim(),
        rootRadius: rootStyle.getPropertyValue("--v2-radius-lg").trim(),
        cardRadius: card ? getComputedStyle(card).borderTopLeftRadius : "",
      };
    });
    check(
      geometryClose(defaultGeometry, betaGeometry) &&
        betaVisual.rootBg === "#F7F4EC" &&
        betaVisual.rootRadius === "12px" &&
        betaVisual.cardRadius === "12px",
      "Beta preserva geometria e layout da UI padrão com tokens F",
      JSON.stringify({ betaVisual, beta: betaGeometry.boxes }),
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

    // Duplo toggle rápido: a limpeza da 1ª transição não pode apagar a 2ª,
    // e apenas as custom properties --beta-reveal-* são removidas.
    await beta.evaluate(() => {
      window.__betaRapidCalls = 0;
      window.__betaRapidReveals = [];
      if (typeof document.startViewTransition === "function") {
        const original = document.startViewTransition.bind(document);
        document.startViewTransition = (callback) => {
          window.__betaRapidCalls += 1;
          return original(() => {
            const style = document.documentElement.style;
            window.__betaRapidReveals.push({
              revealing: document.documentElement.classList.contains("is-theme-revealing"),
              x: style.getPropertyValue("--beta-reveal-x").trim(),
            });
            return callback();
          });
        };
      }
      document.documentElement.style.setProperty("--beta-unrelated-test", "red");
    });
    await beta.click("#theme-toggle");
    await beta.waitForFunction(
      () => document.documentElement.getAttribute("data-theme") === "dark",
    );
    await beta.waitForTimeout(20);
    await beta.click("#theme-toggle");
    await beta.waitForFunction(
      () => document.documentElement.getAttribute("data-theme") === "light",
    );
    await beta.waitForTimeout(700);
    const rapid = await beta.evaluate(() => {
      const style = document.documentElement.style;
      return {
        calls: window.__betaRapidCalls,
        reveals: window.__betaRapidReveals,
        theme: document.documentElement.getAttribute("data-theme"),
        classLeft: document.documentElement.classList.contains("is-theme-revealing"),
        revealX: style.getPropertyValue("--beta-reveal-x").trim(),
        unrelated: style.getPropertyValue("--beta-unrelated-test").trim(),
      };
    });
    await beta.evaluate(() =>
      document.documentElement.style.removeProperty("--beta-unrelated-test"),
    );
    check(
      rapid.calls === 2 &&
        rapid.reveals.length === 2 &&
        rapid.reveals.every((item) => item.revealing && item.x.length > 0) &&
        rapid.theme === "light" &&
        !rapid.classLeft &&
        rapid.revealX === "" &&
        rapid.unrelated === "red",
      "duplo toggle rápido preserva a 2ª revelação e limpa só --beta-reveal-*",
      JSON.stringify(rapid),
    );

    // Atalhos de busca no campo existente: Esc devolve o foco exato anterior.
    await beta.evaluate(() => document.getElementById("theme-toggle")?.focus());
    await beta.keyboard.press("Control+K");
    await beta.waitForTimeout(100);
    const activeFocus = await beta.evaluate(() => document.activeElement?.id);
    await beta.keyboard.type("teste");
    const typedValue = await beta.inputValue("#global-search-input");
    await beta.keyboard.press("Escape");
    await beta.waitForTimeout(80);
    const afterEsc = await beta.evaluate(() => ({
      active: document.activeElement?.id,
      open: document.querySelector(".topbar")?.classList.contains("is-search-open"),
    }));
    await beta.evaluate(() => {
      const input = document.getElementById("global-search-input");
      if (input) input.value = "";
      document.getElementById("page-title")?.focus();
    });
    await beta.keyboard.press("/");
    await beta.waitForTimeout(100);
    const slashFocus = await beta.evaluate(() => document.activeElement?.id);
    await beta.keyboard.type("/");
    const slashTyped = await beta.inputValue("#global-search-input");
    await beta.evaluate(() => {
      const input = document.getElementById("global-search-input");
      if (input) input.value = "";
    });
    await beta.keyboard.press("Escape");
    await beta.waitForTimeout(80);
    const slashEsc = await beta.evaluate(() => document.activeElement?.id);
    check(
      activeFocus === "global-search-input" &&
        typedValue === "teste" &&
        afterEsc.active === "theme-toggle" &&
        !afterEsc.open &&
        slashFocus === "global-search-input" &&
        slashTyped === "/" &&
        slashEsc === "page-title",
      "Ctrl+K e / focam a busca atual; Esc devolve o foco exato (desktop)",
      JSON.stringify({ activeFocus, afterEsc, slashFocus, slashTyped, slashEsc }),
    );

    // Fold nos <details> existentes: anima só na abertura real e não reanima
    // quando um re-render (tema/estado) restaura o <details open>.
    await beta.click("#nav-tarefas");
    await beta.waitForSelector("#task-add-details");
    const betaSummaryDisplay = await beta.evaluate(
      () => getComputedStyle(document.querySelector("#task-add-details summary")).display,
    );
    await beta.click("#task-add-details > summary");
    await beta.waitForTimeout(50);
    const fold = await beta.evaluate(() => {
      const details = document.getElementById("task-add-details");
      const form = details?.querySelector("form");
      const style = form ? getComputedStyle(form) : null;
      return {
        open: details?.open === true,
        animation: style?.animationName || "",
        fill: style?.animationFillMode || "",
        opening: Boolean(details?.classList.contains("is-fold-opening")),
      };
    });
    check(
      fold.open &&
        fold.animation.includes("atrium-beta-fold-in") &&
        fold.fill === "none" &&
        fold.opening &&
        betaSummaryDisplay === "flex",
      "detalhes expansíveis existentes abrem como Fold discreto sem fill permanente",
      JSON.stringify({ fold, betaSummaryDisplay }),
    );
    await beta.waitForTimeout(350);
    await beta.click("#theme-toggle");
    await beta.waitForFunction(
      () => document.documentElement.getAttribute("data-theme") === "dark",
    );
    await beta.waitForTimeout(60);
    const foldReplay = await beta.evaluate(() => {
      const details = document.getElementById("task-add-details");
      const form = details?.querySelector("form");
      const style = form ? getComputedStyle(form) : null;
      return {
        open: details?.open === true,
        animation: style?.animationName || "",
        opacity: style?.opacity || "",
        transform: style?.transform || "",
        opening: Boolean(details?.classList.contains("is-fold-opening")),
      };
    });
    check(
      foldReplay.open &&
        foldReplay.animation === "none" &&
        foldReplay.opacity === "1" &&
        foldReplay.transform === "none" &&
        !foldReplay.opening,
      "Fold aberto não reanima após re-render de tema/estado",
      JSON.stringify(foldReplay),
    );
    await beta.click("#theme-toggle");
    await beta.waitForFunction(
      () => document.documentElement.getAttribute("data-theme") === "light",
    );
    await beta.waitForTimeout(650);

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
    const reducedFold = await reduced.evaluate(() => {
      const details = document.getElementById("task-add-details");
      const form = details?.querySelector("form");
      const style = form ? getComputedStyle(form) : null;
      return {
        animation: style?.animationName || "",
        opacity: style?.opacity || "",
      };
    });
    const reducedBusy = await reduced.evaluate(() => {
      const button = document.getElementById("task-add-submit");
      if (!button) return null;
      const beforeWidth = button.getBoundingClientRect().width;
      button.setAttribute("aria-busy", "true");
      const style = getComputedStyle(button, "::after");
      const result = {
        content: style.content,
        animation: style.animationName,
        widthStable:
          Math.abs(button.getBoundingClientRect().width - beforeWidth) < 0.01,
      };
      button.removeAttribute("aria-busy");
      return result;
    });
    check(
      reducedBefore.media &&
        reducedBefore.screenAnimation === "none" &&
        !reducedAfter.revealClass &&
        reducedAfter.vtCalls === 0 &&
        reducedFold.animation === "none" &&
        reducedFold.opacity === "1",
      "prefers-reduced-motion desliga animações, Fold e ThemeReveal",
      JSON.stringify({ reducedBefore, reducedAfter, reducedFold }),
    );
    check(
      reducedBusy &&
        reducedBusy.content !== "none" &&
        reducedBusy.animation === "none" &&
        reducedBusy.widthStable,
      "prefers-reduced-motion desliga a rotação do BusyButton",
      JSON.stringify(reducedBusy),
    );
    await reduced.click("#nav-processos");
    await reduced.waitForSelector("#processes-tab-documents");
    await reduced.click("#processes-tab-documents");
    await reduced.waitForSelector("#documents-panel");
    const reducedTabs = await reduced.evaluate(() => {
      const tab = document.getElementById("processes-tab-documents");
      return {
        panel: Boolean(document.getElementById("documents-panel")),
        expanding: Boolean(tab?.classList.contains("is-tab-expand")),
        animation: tab ? getComputedStyle(tab).animationName : "",
      };
    });
    check(
      reducedTabs.panel &&
        !reducedTabs.expanding &&
        reducedTabs.animation === "none",
      "prefers-reduced-motion não anima as abas existentes",
      JSON.stringify(reducedTabs),
    );
    await reduced.click("#nav-tarefas");
    await reduced.waitForSelector("#task-toggle-task-3");
    await reduced.click("#task-toggle-task-3");
    await reduced.waitForTimeout(250);
    await reduced.click("#nav-dashboard");
    await reduced.waitForSelector('[data-odometer="metric-tarefas"]');
    const reducedRoll = await reduced.evaluate(() => {
      const odometer = document.querySelector('[data-odometer="metric-tarefas"]');
      const digit = odometer?.querySelector(".ui-odometer-digit");
      return {
        value: odometer?.getAttribute("data-value"),
        rolling: Boolean(odometer?.querySelector(".ui-odometer-digit.is-rolling")),
        animation: digit ? getComputedStyle(digit, "::before").animationName : "",
      };
    });
    check(
      reducedRoll.value === "2" &&
        !reducedRoll.rolling &&
        reducedRoll.animation === "none",
      "prefers-reduced-motion troca o odômetro sem rolar",
      JSON.stringify(reducedRoll),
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
    const betaMobileGeometry = await captureGeometry(mobileBeta);
    check(
      mobile.overflow &&
        mobile.toggleWidth <= 45 &&
        mobile.labelDisplay === "none" &&
        JSON.stringify(mobile.metrics) === JSON.stringify(metrics) &&
        geometryClose(defaultMobileGeometry, betaMobileGeometry),
      "mobile mantém números, geometria e toggle compacto sem overflow",
      JSON.stringify(mobile),
    );
    if (args.screenshots) {
      await mobileBeta.screenshot({
        path: path.join(args.screenshots, "beta-390x844.png"),
      });
    }
    await mobileBeta.evaluate(() => document.getElementById("theme-toggle")?.focus());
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
    await mobileBeta.waitForTimeout(150);
    const mobileEsc = await mobileBeta.evaluate(() => ({
      active: document.activeElement?.id,
      open: document.querySelector(".topbar")?.classList.contains("is-search-open"),
      overflow: document.documentElement.scrollWidth <= window.innerWidth,
    }));
    check(
      mobileEsc.active === "theme-toggle" &&
        !mobileEsc.open &&
        mobileEsc.overflow,
      "mobile: Esc fecha a busca e devolve o foco exato anterior",
      JSON.stringify(mobileEsc),
    );
    await mobileBeta.evaluate(() => document.getElementById("page-title")?.focus());
    await mobileBeta.keyboard.press("Control+K");
    await mobileBeta.waitForTimeout(180);
    await mobileBeta.keyboard.press("Escape");
    await mobileBeta.waitForTimeout(150);
    const mobileFallbackEsc = await mobileBeta.evaluate(() => ({
      active: document.activeElement?.id,
      open: document.querySelector(".topbar")?.classList.contains("is-search-open"),
    }));
    check(
      mobileFallbackEsc.active === "page-title" && !mobileFallbackEsc.open,
      "mobile: Esc usa #page-title como fallback de foco e fecha a busca",
      JSON.stringify(mobileFallbackEsc),
    );
    await mobileBeta.click("#mobile-search-toggle");
    await mobileBeta.waitForTimeout(180);
    const mobileClickOpen = await mobileBeta.evaluate(() => ({
      active: document.activeElement?.id,
      open: document.querySelector(".topbar")?.classList.contains("is-search-open"),
    }));
    await mobileBeta.keyboard.press("Escape");
    await mobileBeta.waitForTimeout(150);
    const mobileClickEsc = await mobileBeta.evaluate(() => ({
      active: document.activeElement?.id,
      open: document.querySelector(".topbar")?.classList.contains("is-search-open"),
    }));
    check(
      mobileClickOpen.active === "global-search-input" &&
        mobileClickOpen.open &&
        mobileClickEsc.active === "mobile-search-toggle" &&
        !mobileClickEsc.open,
      "mobile: abrir busca pelo botão e apertar Esc fecha e devolve foco ao botão",
      JSON.stringify({ mobileClickOpen, mobileClickEsc }),
    );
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

    // 5. Fixture autenticada sintética (rotas locais, sem rede externa):
    // cobre tela carregada em link direto e o estado ocupado real de "Ler código".
    const fixtureContext = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      deviceScaleFactor: 1,
    });
    await installAuthFixture(fixtureContext);
    const fixture = await openPage(fixtureContext, "auth-fixture");
    await fixture.goto(`${baseUrl}/?screen=tarefas&ui=beta`, {
      waitUntil: "domcontentloaded",
    });
    await fixture.waitForFunction(
      () => document.querySelector(".app-main")?.getAttribute("data-screen") === "tarefas",
      null,
      { timeout: 5000 },
    );
    await waitReady(fixture);
    const fixtureDeep = await fixture.evaluate(() => ({
      variant: document.documentElement.getAttribute("data-ui-variant"),
      screen: document.querySelector(".app-main")?.getAttribute("data-screen"),
      h1: document.getElementById("page-title")?.textContent?.trim(),
      search: location.search,
      stored: localStorage.getItem("atrium_ui_mode"),
      demoBanner: document.body.textContent.includes("Modo demonstração"),
    }));
    check(
      fixtureDeep.variant === "beta" &&
        fixtureDeep.screen === "tarefas" &&
        fixtureDeep.h1 === "Tarefas" &&
        fixtureDeep.search === "?screen=tarefas" &&
        fixtureDeep.stored === "beta" &&
        !fixtureDeep.demoBanner,
      "link direto ?screen=tarefas&ui=beta carrega a tela Tarefas autenticada",
      JSON.stringify(fixtureDeep),
    );

    await fixture.click("#nav-credenciais");
    await fixture.waitForFunction(
      () => document.querySelector(".app-main")?.getAttribute("data-screen") === "credenciais",
    );
    await fixture.waitForTimeout(350);
    await fixture.click("#credentials-go-create");
    await fixture.waitForSelector("#credential-qr-inspect");
    await fixture.fill(
      "#credential-totp",
      "otpauth://totp/ATRIUM:teste?secret=JBSWY3DPEHPK3PXP&issuer=ATRIUM",
    );
    await fixture.click("#credential-qr-inspect");
    await fixture.waitForSelector('#credential-qr-inspect[aria-busy="true"]', {
      timeout: 2500,
    });
    const fixtureBusy = await fixture.evaluate(() => {
      const inspect = document.getElementById("credential-qr-inspect");
      const submit = document.getElementById("credential-submit");
      const inspectStyle = inspect ? getComputedStyle(inspect, "::after") : null;
      const submitStyle = submit ? getComputedStyle(submit, "::after") : null;
      return {
        inspectBusy: inspect?.getAttribute("aria-busy"),
        submitBusy: submit?.getAttribute("aria-busy"),
        inspectContent: inspectStyle?.content || "",
        inspectAnimation: inspectStyle?.animationName || "",
        submitContent: submitStyle?.content || "",
        statusText:
          document
            .querySelector('#credential-qr-inspect-result [aria-busy="true"]')
            ?.textContent?.trim() || "",
      };
    });
    check(
      fixtureBusy.inspectBusy === "true" &&
        fixtureBusy.submitBusy === null &&
        fixtureBusy.inspectContent !== "none" &&
        fixtureBusy.inspectAnimation.includes("atrium-beta-busy-spin") &&
        fixtureBusy.submitContent === "none" &&
        fixtureBusy.statusText.includes("Lendo código"),
      "BusyButton real marca Ler código e não Salvar credencial no fluxo de QR",
      JSON.stringify(fixtureBusy),
    );
    await fixture.waitForFunction(
      () => {
        const inspect = document.getElementById("credential-qr-inspect");
        return inspect && !inspect.hasAttribute("aria-busy") && !inspect.hasAttribute("disabled");
      },
      null,
      { timeout: 4000 },
    );
    const fixtureDone = await fixture.evaluate(() => ({
      inspectBusy: document.getElementById("credential-qr-inspect")?.getAttribute("aria-busy"),
      submitBusy: document.getElementById("credential-submit")?.getAttribute("aria-busy"),
      result: document.getElementById("credential-qr-inspect-result")?.textContent?.trim() || "",
    }));
    check(
      fixtureDone.inspectBusy === null &&
        fixtureDone.submitBusy === null &&
        fixtureDone.result.includes("Nenhuma conta encontrada"),
      "estado ocupado de Ler código termina sem resíduo após a resposta",
      JSON.stringify(fixtureDone),
    );

    // ?ui inválido não é removido da URL, mas o screen válido continua aplicado.
    await fixture.evaluate(() => localStorage.removeItem("atrium_ui_mode"));
    await fixture.goto(`${baseUrl}/?ui=invalido&screen=tarefas`, {
      waitUntil: "domcontentloaded",
    });
    await fixture.waitForFunction(
      () => document.querySelector(".app-main")?.getAttribute("data-screen") === "tarefas",
      null,
      { timeout: 5000 },
    );
    const invalidUi = await fixture.evaluate(() => ({
      variant: document.documentElement.getAttribute("data-ui-variant"),
      screen: document.querySelector(".app-main")?.getAttribute("data-screen"),
      h1: document.getElementById("page-title")?.textContent?.trim(),
      search: location.search,
    }));
    check(
      invalidUi.variant === null &&
        invalidUi.screen === "tarefas" &&
        invalidUi.h1 === "Tarefas" &&
        invalidUi.search === "?screen=tarefas",
      "?ui inválido não derruba o link direto e mantém a UI padrão",
      JSON.stringify(invalidUi),
    );
    await fixtureContext.close();

    // replaceState falhando (origem opaca/file://): o link direto continua
    // sendo interpretado em memória, ignorando ui na leitura.
    const replaceFailContext = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      deviceScaleFactor: 1,
    });
    await installAuthFixture(replaceFailContext);
    await replaceFailContext.addInitScript(() => {
      History.prototype.replaceState = function replaceStateBlocked() {
        throw new Error("origem opaca: replaceState indisponível");
      };
    });
    const replaceFail = await openPage(replaceFailContext, "replace-fail");
    await replaceFail.goto(`${baseUrl}/?screen=tarefas&ui=beta`, {
      waitUntil: "domcontentloaded",
    });
    await replaceFail.waitForFunction(
      () => document.querySelector(".app-main")?.getAttribute("data-screen") === "tarefas",
      null,
      { timeout: 5000 },
    );
    const replaceFailState = await replaceFail.evaluate(() => ({
      variant: document.documentElement.getAttribute("data-ui-variant"),
      screen: document.querySelector(".app-main")?.getAttribute("data-screen"),
      h1: document.getElementById("page-title")?.textContent?.trim(),
      search: location.search,
      stored: localStorage.getItem("atrium_ui_mode"),
    }));
    check(
      replaceFailState.variant === "beta" &&
        replaceFailState.screen === "tarefas" &&
        replaceFailState.h1 === "Tarefas" &&
        replaceFailState.search.includes("ui=beta") &&
        replaceFailState.search.includes("screen=tarefas") &&
        replaceFailState.stored === "beta",
      "replaceState falhando não perde ?screen= (ui tolerado em memória)",
      JSON.stringify(replaceFailState),
    );
    await replaceFailContext.close();

    // localStorage indisponível não impede ?ui=beta de funcionar em memória.
    const noStorageContext = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      deviceScaleFactor: 1,
    });
    await noStorageContext.addInitScript(() => {
      const blocked = () => {
        throw new Error("storage indisponível");
      };
      Storage.prototype.getItem = blocked;
      Storage.prototype.setItem = blocked;
      Storage.prototype.removeItem = blocked;
    });
    const noStorage = await openPage(noStorageContext, "no-storage");
    await noStorage.goto(`${baseUrl}/?ui=beta`, { waitUntil: "networkidle" });
    await waitReady(noStorage);
    const noStorageOn = await noStorage.evaluate(() => ({
      variant: document.documentElement.getAttribute("data-ui-variant"),
      appVariant: document.querySelector(".atrium-app")?.getAttribute("data-ui-variant"),
      toggle: Boolean(document.getElementById("ui-beta-toggle")),
    }));
    await noStorage.click("#ui-beta-toggle");
    await noStorage.waitForTimeout(150);
    const noStorageOff = await noStorage.evaluate(() => ({
      variant: document.documentElement.getAttribute("data-ui-variant"),
      appVariant: document.querySelector(".atrium-app")?.getAttribute("data-ui-variant"),
      toggle: Boolean(document.getElementById("ui-beta-toggle")),
    }));
    check(
      noStorageOn.variant === "beta" &&
        noStorageOn.appVariant === "beta" &&
        noStorageOn.toggle &&
        noStorageOff.variant === null &&
        noStorageOff.appVariant === null &&
        !noStorageOff.toggle,
      "?ui=beta funciona e é reversível mesmo com localStorage indisponível",
      JSON.stringify({ noStorageOn, noStorageOff }),
    );
    await noStorageContext.close();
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
