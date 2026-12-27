const { test, expect } = require("@playwright/test");
const { execFileSync, spawnSync } = require("node:child_process");
const { writeFileSync } = require("node:fs");
const http = require("node:http");

const GATE = "http://localhost:28000";
const PHOTOS = "http://localhost:23000";
const LOCKED = "This album is private. Ask the owner to add you.";

test.describe.configure({ mode: "serial" });

const albumgate = (...args) => execFileSync(".bin/albumgate", args, { encoding: "utf8" });

// A photo of a given width and colour. Padding makes a large but valid PNG.
const photo = async (page, name, width, padding = 0) => {
  const data = await page.evaluate((w) => {
    const c = document.createElement("canvas");
    [c.width, c.height] = [w, 900];
    const x = c.getContext("2d");
    x.fillStyle = `hsl(${w % 360} 80% 50%)`;
    x.fillRect(0, 0, w, 900);
    return c.toDataURL().split(",")[1];
  }, width);
  const path = `/tmp/${test.info().project.name}-${name}`;
  writeFileSync(path, Buffer.concat([Buffer.from(data, "base64"), Buffer.alloc(padding, 7)]));
  return path;
};

const choose = async (page, open, path) => {
  const chooser = page.waitForEvent("filechooser");
  await open();
  await (await chooser).setFiles(path);
};

const signIn = async (page, request, email, offer = "Not now") => {
  await page.getByLabel("Email address").fill(email);
  await page.getByRole("button", { name: "Email me a code" }).click();
  await expect(page.getByLabel("Code", { exact: true })).toBeFocused();
  let code;
  await expect(async () => {
    const res = await request.get(`http://localhost:28025/api/v1/search?query=${encodeURIComponent(`to:"${email}"`)}`);
    code = (await res.json()).messages[0].Subject.match(/\d{6}/)[0];
  }).toPass();
  await page.getByLabel("Code", { exact: true }).fill(code);
  const passkeys = await page.evaluate(() => !!window.PublicKeyCredential?.parseRequestOptionsFromJSON);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  if (passkeys) await page.getByRole("button", { name: offer }).click();
};

const openFirstPhoto = async (page, width) => {
  await page.locator('img[src^="blob:"]').first().locator("..").click();
  await page.waitForFunction((w) => [...document.images].some((i) => i.naturalWidth === w), width);
  await page.keyboard.press("Escape");
};

let owner, link, id, ann, bob, visitor;

test.beforeAll(async ({ browser }, info) => {
  test.setTimeout(100_000);
  const run = `${info.project.name}-${Date.now()}`;
  ann = `ann-${run}@example.org`;
  bob = `bob-${run}@example.org`;
  owner = await browser.newPage();
  owner.setDefaultTimeout(10_000);
  const button = (name) => owner.getByRole("button", { name, exact: true });

  await owner.goto(`${PHOTOS}/signup`);
  await owner.getByLabel("Email address", { exact: true }).fill(`owner-${run}@example.org`);
  await owner.getByLabel("Password", { exact: true }).fill("Test-A9!-long-password");
  await owner.getByLabel("Confirm password", { exact: true }).fill("Test-A9!-long-password");
  await owner.getByRole("checkbox").press("Space");
  await button("Create account").click();
  // Ente derives a deliberately expensive key here.
  await owner.waitForURL(/verify$/, { timeout: 60_000 });
  for (let i = 0; i < 6; i++) await owner.getByRole("textbox", { name: `Verification code ${i + 1}`, exact: true }).fill("123456"[i]);
  await button("Do this later").click();
  await owner.getByRole("button", { name: "Continue with 10 GB plan" }).click();

  await button("Albums").click();
  const albums = owner.getByRole("navigation", { name: "Albums", exact: true });
  await albums.getByRole("button", { name: "New album" }).click();
  const dialog = owner.getByRole("dialog", { name: "New album" });
  await dialog.getByRole("textbox", { name: "Album name" }).fill("Trip");
  await dialog.getByRole("button", { name: "Create", exact: true }).click();
  await expect(dialog).toBeHidden();
  const path = await photo(owner, "trip.png", 1600);
  await button("Upload").click();
  await choose(owner, () => button("Files").click(), path);
  await owner.getByRole("dialog").filter({ hasText: "Upload to album" }).getByRole("button", { name: /^Trip\b/ }).click();
  await albums.getByRole("button", { name: "Trip", exact: true }).click();
  await expect(owner.getByText("1 memory", { exact: true })).toBeVisible();
  await owner.getByRole("button", { name: "Share album" }).click();
  await owner.getByRole("button", { name: "Create public link" }).click();
  link = await owner.getByText(/localhost:28000\/\?t=\w+#\w+/).first().innerText();
  link = `http://${link.trim().replace(/^https?:\/\//, "")}`;
  await owner.getByRole("button", { name: "Manage link" }).click();

  const added = albumgate("link", "add", link, "--label", run, "--allow", ann);
  id = added.match(/Link (\d+)/)[1];
  // Bob can sign in, but only for some other album.
  albumgate("link", "add", `${GATE}/?t=${run.replace(/\W/g, "")}`, "--allow", bob);
  visitor = await (await browser.newContext()).newPage();
});

test("a visitor without a session gets the sign-in page and no album data", async ({ page }) => {
  const api = [];
  page.on("request", (r) => r.url().includes("/api/") && api.push(r.url()));
  await page.goto(link);
  await expect(page.getByRole("heading", { name: "Sign in to continue" })).toBeVisible();
  expect(api).toEqual([]);
});

test("someone who is not on the list is refused", async ({ page, request }) => {
  await page.goto(link);
  await signIn(page, request, bob);
  await expect(page.getByText(LOCKED)).toBeVisible();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByLabel("Email address")).toBeVisible();
});

test("an approved visitor signs in and the photo decrypts", async ({ request }) => {
  const key = link.split("#")[1];
  const leaks = [];
  visitor.on("request", (r) => (r.url().split("#")[0] + (r.postData() ?? "") + JSON.stringify(r.headers())).includes(key) && leaks.push(r.url()));
  await visitor.goto(link);
  await signIn(visitor, request, ann);
  await expect(visitor.getByText("1 memory")).toBeVisible();
  expect(visitor.url()).toBe(link);
  await openFirstPhoto(visitor, 1600);
  expect(leaks).toEqual([]);
});

test("signing in with a provider returns to the album with its key", async ({ page }) => {
  const [, token, key] = link.match(/t=(\w+)#(\w+)/);
  const leaks = [];
  page.on("request", (r) => {
    const sent = r.url().split("#")[0] + (r.postData() ?? "") + JSON.stringify(r.headers());
    if (sent.includes(key) || (r.url().includes(":29000") && sent.includes(token))) leaks.push(r.url());
  });
  const provider = page.getByRole("button", { name: "Continue with Dex" });
  await page.goto(link);
  await provider.click();
  await expect(page.getByText(LOCKED)).toBeVisible();
  await expect(page.getByText("kilgore@kilgore.trout")).toBeVisible();

  albumgate("link", "allow", id, "kilgore@kilgore.trout");
  await page.getByRole("button", { name: "Sign out" }).click();
  await provider.click();
  await expect(page.getByText("1 memory")).toBeVisible();
  expect(page.url()).toBe(link);
  await openFirstPhoto(page, 1600);
  expect(leaks).toEqual([]);
  expect(await page.evaluate(() => sessionStorage.getItem("albumgate-return"))).toBeNull();
});

test("a saved passkey replaces the code next time", async ({ page, request, browserName }) => {
  test.skip(browserName !== "chromium", "only Chromium can simulate a passkey");
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true },
  });
  await page.goto(link);
  await signIn(page, request, ann, "Save a passkey");
  await expect(page.getByText("1 memory")).toBeVisible();

  await page.goto(`${GATE}/_gate/`);
  await expect(page.getByRole("button", { name: "Remove my passkeys (1)" })).toBeVisible();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByLabel("Email address")).toBeVisible();
  await page.goto(link);
  await page.getByRole("button", { name: "Use a saved passkey" }).click();
  await expect(page.getByText("1 memory")).toBeVisible();
  expect(page.url()).toBe(link);
});

test("the owner manages links and sees who opened them", async ({ page, request, browserName }) => {
  const label = `Admin ${browserName}`;
  await page.goto(`${GATE}/_gate/admin`);
  await signIn(page, request, `admin-${browserName}@example.org`);
  await expect(page.getByRole("heading", { name: "Protect a link" })).toBeVisible();
  const form = page.locator("#add-form");
  await form.getByLabel("Ente share link").fill(`${GATE}/?t=ADMIN${browserName}#topSecretKey`);
  await form.getByLabel("Name").fill(label);
  await form.getByLabel("Who can open it").fill("cat@example.org, dan@example.org");
  const sent = page.waitForRequest((r) => r.method() === "POST");
  await form.getByRole("button", { name: "Protect link" }).click();
  expect((await sent).postData()).toContain("ADMIN");
  expect((await sent).postData()).not.toContain("topSecretKey");

  const card = page.getByRole("region", { name: label });
  await card.getByRole("button", { name: `Remove cat@example.org from ${label}` }).click();
  await expect(card.getByText("cat@example.org")).toHaveCount(0);
  await expect(card.getByText("dan@example.org")).toBeVisible();
  await card.getByRole("button", { name: "Turn off" }).click();
  await expect(card.getByText("Off", { exact: true })).toBeVisible();

  await page.getByRole("link", { name: "Access log" }).click();
  await expect(page.getByRole("row", { name: new RegExp(`${ann}.*Opened`) }).first()).toBeVisible();
  await expect(page.getByRole("row", { name: new RegExp(`${bob}.*Refused`) }).first()).toBeVisible();
});

test("a guest can add photos, small and multipart", async () => {
  await owner.getByText("Allow adding photos", { exact: true }).click();
  await expect(async () => {
    await visitor.goto("about:blank");
    await visitor.goto(link);
    await expect(visitor.getByRole("button", { name: /^(Upload|Add photos)$/ }).first()).toBeEnabled({ timeout: 3000 });
    const res = await visitor.request.get(`${GATE}/api/public-collection/info`, { headers: { "X-Auth-Access-Token": new URL(link).searchParams.get("t") } });
    expect(JSON.stringify(await res.json())).toContain('"enableCollect":true');
  }).toPass();
  for (const [name, padding, path] of [["small.png", 0, "/upload-url"], ["large.png", 25 << 20, "/multipart-upload-url"]]) {
    const file = await photo(visitor, name, 1000 + padding / (1 << 20), padding);
    const asked = visitor.waitForResponse((r) => r.url().includes(`/api/public-collection${path}`));
    const created = visitor.waitForResponse((r) => r.url().endsWith("/api/public-collection/file"), { timeout: 30_000 });
    await visitor.getByRole("button", { name: /^(Upload|Add photos)$/ }).first().click();
    await choose(visitor, () => visitor.getByRole("button", { name: "Files", exact: true }).click(), file);
    const name_ = visitor.getByRole("textbox").first();
    if (await name_.waitFor({ timeout: 1500 }).then(() => true, () => false)) {
      await name_.fill("Guest");
      await name_.press("Enter");
    }
    expect((await asked).status()).toBe(200);
    expect((await created).status()).toBe(200);
    await visitor.goto("about:blank");
    await visitor.goto(link);
  }
  await expect(visitor.getByText("3 memories")).toBeVisible();
});

test("a password-protected link still asks for its password", async ({ browser }) => {
  await owner.getByText("Password lock", { exact: true }).click();
  await owner.getByLabel("Password", { exact: true }).fill("open sesame");
  await owner.getByLabel("Password", { exact: true }).press("Enter");
  await expect(owner.getByLabel("Password", { exact: true })).toBeHidden();
  const page = await (await browser.newContext({ storageState: { cookies: await visitor.context().cookies(), origins: [] } })).newPage();
  await page.goto(link);
  await expect(page.getByRole("button", { name: "Unlock" })).toBeVisible();
  await page.getByLabel("Password", { exact: true }).fill("open sesame");
  await page.getByLabel("Password", { exact: true }).press("Enter");
  await expect(page.getByText("3 memories")).toBeVisible();
});

// fetch() would tidy these paths up, so they are sent raw.
const raw = (method, path, headers) =>
  new Promise((resolve, reject) => {
    const req = http.request({ host: "localhost", port: 28000, method, path, headers }, (res) => {
      let body = "";
      res.on("data", (d) => (body += d)).on("end", () => resolve({ status: res.statusCode, body }));
    });
    req.on("error", reject).end();
  });

test("no request trick reaches the album without approval", async () => {
  const t = new URL(link).searchParams.get("t");
  const session = (await visitor.context().cookies()).find((c) => c.name === "albumgate").value;
  const H = "X-Auth-Access-Token";
  const good = { [H]: t, Cookie: `albumgate=${session}` };
  // The same request works for an approved visitor, so a refusal below means something.
  const ok = await raw("GET", "/api/public-collection/info", good);
  expect(ok.status).toBe(200);
  expect(ok.body).toContain("encryptedKey");

  const paths = [
    "/api/public-collection/info", `/api/public-collection/info?accessToken=${t}`, `/api/public-collection/info?access%54oken=${t}`,
    "/api/public-collection%2finfo", "/api/public-collection%2Finfo", "/api/%70ublic-collection/info", "/%61pi/public-collection/info",
    "/api//public-collection/info", "//api/public-collection/info", "/api/public-collection//info", "/api/public-collection/info/",
    "/api/ping/../public-collection/info", "/api/ping/%2e%2e/public-collection/info", "/api/ping%2f..%2fpublic-collection/info",
    "/api/Public-Collection/info", "/api/public-collection/info;x", "/api/public-collection/info%00", "/api%2fpublic-collection/info",
    "/api%2fx/public-collection/info", "/public-collection/info", "/_gate/../api/public-collection/info",
    "http://museum:8080/public-collection/info", "/api/public-collection/diff?sinceTime=0", "/api/public-collection/files/download/v3/10000000",
    "/api/file-link/info", "/api/public-memory/info", "/api/photobook/diff",
  ];
  const variants = [
    { [H]: t }, { [H]: [t, "BAD"] }, { [H]: ["BAD", t] }, { [H]: "" }, { [H]: t, Connection: H }, { [H]: t, Cookie: "albumgate=guess" },
    { [H]: t, "X-Original-URL": "/ping", "X-Rewrite-URL": "/ping" }, { [H]: t, Origin: GATE },
  ];
  for (const path of paths) {
    for (const headers of variants) {
      for (const method of ["GET", "HEAD", "POST", "OPTIONS"]) {
        const res = await raw(method, path, headers);
        const what = `${method} ${path} ${JSON.stringify(headers)} -> ${res.status}`;
        expect(res.body, what).not.toMatch(/encryptedKey|"url"|"diff"/);
        if (/collection/i.test(path) && path.startsWith("/api/")) expect(res.status, what).toBeGreaterThanOrEqual(400);
      }
    }
  }
  // Approved, but asked from another site.
  expect((await raw("GET", "/api/public-collection/info", { ...good, Origin: "https://evil.example" })).status).toBe(403);
  expect((await raw("GET", "/api/public-collection/info", { ...good, Origin: "http://localhost:3200" })).status).toBe(403);
});

test("the selftest passes here and finds a museum left open", async () => {
  const museum = `http://${process.env.MUSEUM_IP}:8080`;
  const env = {
    ALBUMGATE_PUBLIC_URL: GATE, ALBUMGATE_MUSEUM_URL: museum, ALBUMGATE_WEB_URL: PHOTOS,
    ALBUMGATE_SMTP_HOST: "unused", ALBUMGATE_SMTP_FROM: "a@example.org",
  };
  const selftest = (...args) => spawnSync(".bin/albumgate", ["selftest", ...args], { env, encoding: "utf8" });
  const good = selftest();
  expect(good.stdout).toContain("no way around albumgate found");
  expect(good.status).toBe(0);
  const bad = selftest("--probe", museum);
  expect(bad.stdout).toContain(`bypass: museum answers at ${museum}`);
  expect(bad.status).toBe(1);
});

test("removing an email cuts access on the next request", async () => {
  const get = async () => (await visitor.request.get(`${GATE}/api/public-collection/info`, { headers: { "X-Auth-Access-Token": new URL(link).searchParams.get("t") } })).status();
  expect(await get()).toBe(200);
  albumgate("link", "deny", id, ann);
  expect(await get()).toBe(403);
  await visitor.goto("about:blank");
  await visitor.goto(link);
  await expect(visitor.getByText(LOCKED)).toBeVisible();
});
