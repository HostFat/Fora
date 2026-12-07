import { expect, test } from "@playwright/test";

// Local-only integration checks. Run with:
//   $env:FORA_REAL_NODE_URL = "http://127.0.0.1:7509/v1/contract/web/<id>/index.html"
//   npx playwright test -c playwright.real-node.config.ts
//
// The suite provisions its own boards: it clears the local delegate store and
// creates a private board plus a second board for archive/order checks. This
// keeps every run independent of the data left by earlier runs.
const BASE = process.env.FORA_REAL_NODE_URL ?? "";
const MAIN_BOARD = "P480Private";
const SECOND_BOARD = "InviteTest";
const OWNER = "OwnerP";
// A valid key that is never stored on the node; the board gate offers "Reset
// local data" for it.
const RESET_KEY = "GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB";
let boardKey = "";

async function gotoRoute(
  page: import("@playwright/test").Page,
  hash: string,
) {
  const url = new URL(BASE);
  url.searchParams.set("nav", Date.now().toString());
  url.hash = hash;
  await page.goto(url.toString());
}

// Universal share links point to https://freenet.org/open/#<web-id>/?route=/join/<token>.
// Rewrite them onto the local Freenet gateway BASE so Playwright stays on localhost.
function toLocalJoinUrl(
  invite: string,
  query?: Record<string, string>,
): string {
  const parsed = new URL(invite);
  let route = parsed.searchParams.get("route") ?? "";
  if (!route) {
    const hashRoute = parsed.hash.match(/[?&]route=([^&]+)/);
    if (hashRoute) {
      route = decodeURIComponent(hashRoute[1]);
    } else if (parsed.hash.startsWith("#/")) {
      route = parsed.hash.slice(1);
    } else {
      const joinIdx = invite.indexOf("/join/");
      if (joinIdx !== -1) {
        route = invite.slice(joinIdx);
      }
    }
  }
  const local = new URL(BASE);
  if (query) {
    for (const [k, v] of Object.entries(query)) {
      local.searchParams.set(k, v);
    }
  }
  if (route) {
    local.hash = route.startsWith("/") ? route : `/${route}`;
    return local.toString();
  }
  return invite;
}

const PIXEL_PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
  "base64",
);

async function appFrame(page: import("@playwright/test").Page) {
  const frame = page.frames().find((candidate) => candidate !== page.mainFrame());
  if (!frame) throw new Error("The app iframe is not available");
  return frame;
}

async function waitForBoardRoute(page: import("@playwright/test").Page) {
  let key = "";
  await expect
    .poll(
      async () => {
        const hash = await (await appFrame(page)).evaluate(() => location.hash);
        const match = hash.match(/#\/forum\/([1-9A-HJ-NP-Za-km-z]+)/);
        if (match) key = match[1];
        return Boolean(match);
      },
      { timeout: 30_000 },
    )
    .toBe(true);
  return key;
}

async function waitForTopicRoute(page: import("@playwright/test").Page) {
  let topicId = "";
  await expect
    .poll(
      async () => {
        const hash = await (await appFrame(page)).evaluate(() => location.hash);
        const match = hash.match(
          /#\/forum\/[^/]+\/topic\/([1-9A-HJ-NP-Za-km-z]+)/,
        );
        if (match) topicId = match[1];
        return Boolean(match);
      },
      { timeout: 60_000 },
    )
    .toBe(true);
  return topicId;
}

async function dismissBackupNudge(
  app: import("@playwright/test").FrameLocator,
) {
  const confirm = app.getByRole("button", {
    name: "I've saved my 24 words",
    exact: true,
  });
  if (await confirm.isVisible({ timeout: 2_000 }).catch(() => false)) {
    await confirm.click();
  }
}

async function createBoard(
  page: import("@playwright/test").Page,
  name: string,
  nickname: string,
  privateBoard: boolean,
  useExistingProfile = false,
) {
  const app = page.frameLocator("iframe");
  const trigger = app
    .locator('div[role="button"]')
    .filter({
      has: app.getByText(/Select or Create Forum|P480Private|InviteTest/, {
        exact: true,
      }),
    })
    .first();
  await trigger.click();
  await app
    .getByRole("button", { name: "Create Forum", exact: true })
    .click();
  await app.getByPlaceholder("Enter forum name").fill(name);
  if (useExistingProfile) {
    await app.locator("select").first().selectOption({ label: nickname });
    // The select fills this from the profile, but writing it keeps the test
    // independent of the event timing.
    await app.getByPlaceholder("Enter your nickname").fill(nickname);
  } else {
    await app.getByPlaceholder("Enter your nickname").fill(nickname);
  }
  if (privateBoard) {
    await app.getByRole("checkbox", { name: /Private forum/ }).check();
  }
  await app
    .getByRole("button", { name: "Create Forum", exact: true })
    .click();
  const key = await waitForBoardRoute(page);
  await dismissBackupNudge(app);
  try {
    await expect(app.getByText(name).first()).toBeVisible({ timeout: 30_000 });
  } catch (error) {
    console.log(
      `board ${name} did not open; body:\n` +
        (await app.locator("body").innerText()).slice(-1200),
    );
    throw error;
  }
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, {
    timeout: 60_000,
  });
  // The board PUT and the delegate save run in the background.
  await page.waitForTimeout(6_000);
  return key;
}

async function ensureOwner(page: import("@playwright/test").Page) {
  const app = page.frameLocator("iframe");
  if (!(await app.locator('span[title="Forum Owner"]').count())) {
    await switchToProfile(page, OWNER);
  }
}

async function waitForSync(page: import("@playwright/test").Page) {
  const app = page.frameLocator("iframe");
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, {
    timeout: 30_000,
  });
}

async function switchToProfile(
  page: import("@playwright/test").Page,
  name: string,
) {
  const app = page.frameLocator("iframe");
  const rows = () =>
    app
      .locator(".device-drawer .profile-row")
      .filter({ has: app.getByText(name, { exact: true }) });

  const openDrawer = async () => {
    if (await app.locator(".device-drawer").count()) return;
    await waitForSync(page);
    const profileButton = app.getByRole("button", { name: "Open identities" });
    if (await profileButton.count()) {
      await profileButton.click();
    } else {
      await app
        .getByRole("button", { name: "About", exact: true })
        .first()
        .click();
      await app
        .getByRole("button", { name: /Identities and backup/ })
        .click();
    }
    await app.locator(".device-drawer").waitFor({ timeout: 10_000 });
  };

  // Several test runs can create profiles with the same nickname. Try each
  // row until the owner profile (crown title "Forum Owner") is active.
  for (let attempt = 0; attempt < 8; attempt++) {
    await openDrawer();
    // Wait briefly for the member shard of sharded profiles to load so
    // "Use on this forum" appears before scanning rows.
    await rows()
      .getByRole("button", { name: "Use on this forum" })
      .first()
      .waitFor({ state: "visible", timeout: 15_000 })
      .catch(() => {});
    const count = await rows().count();
    let tried = false;
    for (let index = 0; index < count; index++) {
      const row = rows().nth(index);
      const button = row.getByRole("button", { name: "Use on this forum" });
      if ((await button.count()) === 0) continue;
      tried = true;
      await button.click();
      try {
        await expect(
          app.getByText(/Identity switched|Could not (save|switch)/),
        ).toBeVisible({ timeout: 60_000 });
      } catch (error) {
        const body = await app.locator("body").innerText();
        console.log("no switch toast; body tail:\n" + body.slice(-1200));
        throw error;
      }
      try {
        await expect(app.getByText("Identity switched.")).toBeVisible({
          timeout: 10_000,
        });
      } catch {
        const body = await app.locator("body").innerText();
        const line =
          body
            .split("\n")
            .find((text) => /Could not (save|switch)/.test(text)) ??
          body.slice(0, 600);
        throw new Error(`Profile switch failed: ${line}`);
      }
      if (name !== OWNER) return;
      if (await app.locator('span[title="Forum Owner"]').count()) return;
      // A duplicate nickname that is not the board owner. Let the toast clear
      // and try the next row.
      await app
        .getByText("Identity switched.")
        .waitFor({ state: "detached", timeout: 15_000 })
        .catch(() => {});
      break;
    }
    if (!tried) break;
  }
  throw new Error(`Could not switch to the owner profile ${name}`);
}

async function createInviteLink(page: import("@playwright/test").Page) {
  const app = page.frameLocator("iframe");
  await page.goto(`${BASE}#/forum/${boardKey}`);
  await expect(app.getByText(MAIN_BOARD).first()).toBeVisible({
    timeout: 30_000,
  });
  if (!(await app.locator('span[title="Forum Owner"]').count())) {
    await switchToProfile(page, OWNER);
  }

  const linksUrl = new URL(BASE);
  linksUrl.searchParams.set("links", Date.now().toString());
  linksUrl.hash = `/forum/${boardKey}/admin/links`;
  await page.goto(linksUrl.toString());
  // The route selects the tab, but a reload can land on the default tab while
  // the board state loads. Clicking it explicitly makes the test independent.
  await app.getByRole("button", { name: "Invite links" }).click();
  const role = app.getByRole("combobox").first();
  await expect(role).toBeVisible({ timeout: 30_000 });
  await role.selectOption({ label: "Members" });
  await app.getByRole("button", { name: "Create link" }).click();
  const link = app.locator("input[readonly]").last();
  await expect(link).toBeVisible();
  const value = await link.inputValue();
  // The token has to reach the board contract before the invited client
  // fetches the state; otherwise the join proof references an inactive token.
  await page.waitForTimeout(3_000);
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, {
    timeout: 30_000,
  });
  return value;
}

async function joinBoardAsGuest(
  page: import("@playwright/test").Page,
  nickname: string,
) {
  const invite = await createInviteLink(page);
  await page.goto(
    toLocalJoinUrl(invite, { guest: Date.now().toString() }),
  );
  const app = page.frameLocator("iframe");
  await expect(
    app.getByRole("heading", { name: "Join this forum" }),
  ).toBeVisible({ timeout: 30_000 });
  await app.getByPlaceholder("Your nickname").fill(nickname);
  await app.getByRole("button", { name: "Join" }).click();
  await expect(app.getByText(MAIN_BOARD).first()).toBeVisible({
    timeout: 30_000,
  });
  await waitForSync(page);
  await page.waitForTimeout(3_000);
}

async function openDmWithMember(
  app: import("@playwright/test").FrameLocator,
  nickname: string,
) {
  await app.getByRole("button", { name: "Messages" }).first().click();
  const search = app.getByPlaceholder("Search members or messages…");
  await expect(search).toBeVisible({ timeout: 30_000 });
  await search.fill(nickname);
  const memberBtn = app
    .getByRole("button", { name: new RegExp(nickname) })
    .first();
  await expect(memberBtn).toBeVisible({ timeout: 30_000 });
  await memberBtn.click();
  await expect(app.locator("#dm-composer-input")).toBeVisible({
    timeout: 60_000,
  });
}

test.beforeAll(async ({ browser }) => {
  if (!BASE) {
    throw new Error(
      "FORA_REAL_NODE_URL must be set (e.g. http://127.0.0.1:7509/v1/contract/web/<id>/index.html)",
    );
  }
  new URL(BASE);
  const page = await browser.newPage();
  const app = page.frameLocator("iframe");

  // Clear the delegate store so the run starts from a known state.
  await gotoRoute(page, `/forum/${RESET_KEY}`);
  const reset = app.getByRole("button", { name: "Reset local data" });
  await expect(reset).toBeVisible({ timeout: 30_000 });
  await reset.click();
  const confirmBtn = app
    .locator(".confirm-modal")
    .getByRole("button", { name: "Reset local data" });
  await expect(confirmBtn).toBeVisible({ timeout: 10_000 });
  await confirmBtn.click();
  await page.waitForTimeout(2_000);
  await page.goto(BASE);
  await expect(app.getByText(/Select or Create Forum/).first()).toBeVisible({
    timeout: 30_000,
  });

  boardKey = await createBoard(page, MAIN_BOARD, OWNER, true);
  await expect(app.getByRole("button", { name: "+ Section" })).toBeVisible({
    timeout: 30_000,
  });
  await app.getByRole("button", { name: "+ Section" }).click();
  await app.getByPlaceholder("Category name").fill("General");
  await app.getByRole("button", { name: "Create", exact: true }).click();
  await expect(app.getByRole("heading", { name: "General" })).toBeVisible({
    timeout: 30_000,
  });
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, {
    timeout: 60_000,
  });
  await page.waitForTimeout(6_000);

  // Invite links target a role. Create the "Members" role that the join
  // tests select on the links page.
  const rolesUrl = new URL(BASE);
  rolesUrl.searchParams.set("roles", Date.now().toString());
  rolesUrl.hash = `/forum/${boardKey}/admin/roles`;
  await page.goto(rolesUrl.toString());
  await app.getByRole("button", { name: "Roles & Admins", exact: true }).click();
  await app.getByPlaceholder("New role name").fill("Members");
  await app.getByRole("button", { name: "Create", exact: true }).click();
  await expect(app.getByText("No roles yet.")).toHaveCount(0, {
    timeout: 30_000,
  });
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, {
    timeout: 60_000,
  });
  await page.waitForTimeout(6_000);

  await createBoard(page, SECOND_BOARD, OWNER, false, true);
  await gotoRoute(page, `/forum/${boardKey}`);
  await expect(app.getByText(MAIN_BOARD).first()).toBeVisible({
    timeout: 30_000,
  });
  await page.close();
});

test("a private board recovers its key after a reload", async ({ page }) => {
  await page.goto(`${BASE}#/forum/${boardKey}`);
  const app = page.frameLocator("iframe");

  await expect(app.getByText(MAIN_BOARD).first()).toBeVisible({
    timeout: 30_000,
  });
  const general = app.getByRole("heading", { name: "General" });
  await expect(general).toBeVisible({ timeout: 20_000 });

  await page.reload();
  await expect(app.getByText(MAIN_BOARD).first()).toBeVisible({
    timeout: 30_000,
  });
  await expect(
    app.getByText("Loading forum…", { exact: true }),
  ).toHaveCount(0);
  await expect(app.getByText("Forum key missing", { exact: true })).toHaveCount(
    0,
  );
  await expect(general).toBeVisible({ timeout: 20_000 });
});

test("the notification mode survives a reload", async ({ page }) => {
  await page.goto(`${BASE}#/forum/${boardKey}/notifications`);
  const app = page.frameLocator("iframe");
  const mode = app.locator("#notification-mode");
  await expect(mode).toBeVisible({ timeout: 30_000 });

  await mode.selectOption("muted");
  await page.waitForTimeout(1_000);
  await page.reload();
  await expect(mode).toHaveValue("muted", { timeout: 30_000 });

  await mode.selectOption("all");
});

test("board archive survives a reload and can be restored", async ({ page }) => {
  await page.goto(`${BASE}#/forum/${boardKey}`);
  const app = page.frameLocator("iframe");
  await expect(app.getByText(MAIN_BOARD).first()).toBeVisible({
    timeout: 30_000,
  });

  const openSwitcher = async () => {
    await app.getByRole("button", { name: /P480Private/ }).first().click();
  };
  const activeRow = () =>
    app
      .locator("[data-board-drag-idx]")
      .filter({ hasText: SECOND_BOARD })
      .first();
  const archivedRow = () =>
    app
      .locator("div.w-full.flex.items-center")
      .filter({ hasText: SECOND_BOARD })
      .first();

  await openSwitcher();
  const existingArchive = app.getByRole("button", { name: /Archive \(\d+\)/ });
  if (await existingArchive.count()) {
    await existingArchive.click();
    if (await archivedRow().count()) {
      await archivedRow().getByTitle("Forum options").click();
      await archivedRow().getByTitle("Restore forum").click();
      await expect(existingArchive).toHaveCount(0);
    }
  }

  await activeRow().getByTitle("Forum options").click();
  await activeRow().getByTitle("Archive forum").click();
  const archiveToggle = app.getByRole("button", { name: /Archive \(1\)/ });
  await expect(archiveToggle).toBeVisible();
  // The archive flag is saved asynchronously; wait for the delegate write.
  await page.waitForTimeout(5_000);

  await page.reload();
  await expect(app.getByText(MAIN_BOARD).first()).toBeVisible({
    timeout: 30_000,
  });
  await openSwitcher();
  await expect(archiveToggle).toBeVisible({ timeout: 30_000 });
  await archiveToggle.click();
  await expect(archivedRow()).toBeVisible({ timeout: 30_000 });
  await archivedRow().getByTitle("Forum options").click();
  await archivedRow().getByTitle("Restore forum").click();
  await expect(archiveToggle).toHaveCount(0);
  // Let the restore reach the delegate before the next test reloads.
  await page.waitForTimeout(5_000);
});

test("board order survives a reload", async ({ page }) => {
  await page.goto(`${BASE}#/forum/${boardKey}`);
  const app = page.frameLocator("iframe");
  await expect(app.getByText(MAIN_BOARD).first()).toBeVisible({
    timeout: 30_000,
  });
  const rows = () => app.locator("[data-board-drag-idx]");
  const names = () =>
    rows().evaluateAll((elements) =>
      elements.map(
        (element) =>
          element.querySelector("button[title]")?.getAttribute("title") ??
          element.innerText.split("\n")[0],
      ),
    );

  await app.getByRole("button", { name: /P480Private/ }).first().click();
  // A previous archive test can leave the second board archived; restore it
  // before looking for the drag handle.
  const archiveToggle = app.getByRole("button", { name: /Archive \(\d+\)/ });
  if (await archiveToggle.count()) {
    await archiveToggle.click();
    const archivedSecond = app
      .locator("div.w-full.flex.items-center")
      .filter({ hasText: SECOND_BOARD })
      .first();
    await expect(archivedSecond).toBeVisible({ timeout: 10_000 });
    await archivedSecond.getByTitle("Forum options").click();
    await archivedSecond.getByTitle("Restore forum").click();
    await expect(archiveToggle).toHaveCount(0, { timeout: 15_000 });
    await page.waitForTimeout(5_000);
  }

  await expect
    .poll(async () => (await names()).length, { timeout: 15_000 })
    .toBeGreaterThan(1);
  const before = await names();
  expect(before.length).toBeGreaterThan(1);
  const moved = before[1];

  const row0 = app.locator('[data-board-drag-idx="0"]');
  const row1 = app.locator('[data-board-drag-idx="1"]');
  const handle = row1.getByTitle("Drag to reorder");
  await expect(handle).toBeVisible();

  const handleBox = await handle.boundingBox();
  const row0Box = await row0.boundingBox();
  expect(handleBox).not.toBeNull();
  expect(row0Box).not.toBeNull();

  await page.mouse.move(
    handleBox!.x + handleBox!.width / 2,
    handleBox!.y + handleBox!.height / 2,
  );
  await page.mouse.down();
  await page.mouse.move(
    row0Box!.x + row0Box!.width / 2,
    row0Box!.y + 4,
    { steps: 6 },
  );
  await page.mouse.up();

  expect((await names())[0]).toBe(moved);
  // The order is saved asynchronously; with many boards the delegate write
  // can take a few seconds.
  await page.waitForTimeout(5_000);

  await page.reload();
  await expect(app.getByText(MAIN_BOARD).first()).toBeVisible({
    timeout: 30_000,
  });
  await app.getByRole("button", { name: /P480Private/ }).first().click();
  expect((await names())[0]).toBe(moved);

  // The board order assertion above is the subject of this test; leaving the
  // local order changed is harmless.
});

test("a valid invite opens the join and a new identity joins", async ({
  page,
}) => {
  const invite = await createInviteLink(page);
  await page.goto(
    toLocalJoinUrl(invite, { guest: Date.now().toString() }),
  );
  const app = page.frameLocator("iframe");

  await expect(
    app.getByRole("heading", { name: "Join this forum" }),
  ).toBeVisible({ timeout: 30_000 });
  await app.getByPlaceholder("Your nickname").fill("RealNodeGuest");
  await app.getByRole("button", { name: "Join" }).click();

  await expect(app.getByText(MAIN_BOARD).first()).toBeVisible({
    timeout: 30_000,
  });
});

test("an image uploads and survives a reload", async ({ page }) => {
  await page.goto(`${BASE}#/forum/${boardKey}`);
  const app = page.frameLocator("iframe");
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await ensureOwner(page);

  await app.getByRole("heading", { name: "General" }).click();
  await app.getByRole("button", { name: /New Topic/ }).first().click();
  const title = `Image test ${Date.now()}`;
  await app.getByPlaceholder("Add a title...").fill(title);
  await app.locator("#compose-topic-body").fill("A pixel image.");
  await app.locator("#compose-topic-image-input").setInputFiles({
    name: "pixel.png",
    mimeType: "image/png",
    buffer: PIXEL_PNG,
  });

  await expect(
    app.getByText("pixel.png", { exact: false }).first(),
  ).toBeVisible({ timeout: 30_000 });
  await expect(app.getByText(/Uploading/)).toHaveCount(0, {
    timeout: 120_000,
  });
  const send = app.getByRole("button", { name: /Send Topic/ });
  await expect(send).toBeEnabled({ timeout: 60_000 });
  await send.click();
  await waitForSync(page);
  await expect(
    app.getByRole("heading", { name: title }),
  ).toBeVisible({ timeout: 120_000 });

  await page.reload();
  await expect(
    app.getByText(title, { exact: false }).first(),
  ).toBeVisible({ timeout: 30_000 });
});

test("the DM delegate registers and keeps a device", async ({ page }) => {
  const logs: string[] = [];
  page.on("console", (message) => logs.push(message.text()));
  await gotoRoute(page, `/forum/${boardKey}`);
  const app = page.frameLocator("iframe");
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });

  await expect
    .poll(() => logs.join("\n").includes("DM delegate registered"), {
      timeout: 30_000,
    })
    .toBe(true);

  // Selecting the board through the UI triggers the profile-bound identity
  // setup. Reset the DM delegate first so the new run's profile can initialize
  // even when a previous run left a different identity on this node.
  await gotoRoute(page, "/");
  await app
    .getByRole("button", { name: "About", exact: true })
    .first()
    .click();
  await app
    .getByRole("button", { name: /Identities and backup/ })
    .click();
  const drawer = app.locator(".device-drawer");
  await drawer.getByText("Developer", { exact: true }).click();
  await drawer
    .getByRole("button", { name: "Reset DM delegate" })
    .click();
  await app
    .locator(".confirm-modal")
    .getByRole("button", { name: "Reset DM delegate", exact: true })
    .click();
  await expect(app.getByText(/DM delegate reset/)).toBeVisible({
    timeout: 30_000,
  });
  await app.getByRole("button", { name: "Close" }).first().click();

  await app
    .getByRole("button", { name: /Select or Create Forum/ })
    .first()
    .click();
  await app.getByRole("button", { name: MAIN_BOARD }).last().click();
  try {
    await expect
      .poll(
        () => /DM identity: \d+ device\(s\) registered/.test(logs.join("\n")),
        {
          timeout: 30_000,
        },
      )
      .toBe(true);
  } catch (error) {
    console.log("DM LOGS:\n" + logs.join("\n"));
    throw error;
  }
  expect(logs.join("\n")).not.toContain("DM delegate did not become ready");
});

test("a DM conversation is created via member search and a message round-trips", async ({
  page,
}) => {
  const peer = `DMPeer-${Date.now().toString(36)}`;
  await joinBoardAsGuest(page, peer);
  await switchToProfile(page, OWNER);

  await gotoRoute(page, `/forum/${boardKey}`);
  const app = page.frameLocator("iframe");
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });

  await openDmWithMember(app, peer);
  await app.locator("#dm-composer-input").fill("hello from the DM test");
  await app.getByRole("button", { name: "Send", exact: true }).click();
  await expect(
    app.locator("#dm-message-scroll").getByText("hello from the DM test"),
  ).toBeVisible({
    timeout: 60_000,
  });

  // The conversation index and the conversation key live in the delegate, so
  // the conversation and its plaintext come back after a reload.
  await page.reload();
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await app.getByRole("button", { name: "Messages" }).first().click();
  const restored = app
    .locator(".dm-conversation-row")
    .filter({ hasText: peer })
    .first();
  await expect(restored).toBeVisible({ timeout: 30_000 });
  await restored.click();
  await expect(
    app.locator("#dm-message-scroll").getByText("hello from the DM test"),
  ).toBeVisible({
    timeout: 30_000,
  });
});

test("a recipient receives a DM via inbox and replies back", async ({ page }) => {
  const peer = `DMGuest-${Date.now().toString(36)}`;
  await joinBoardAsGuest(page, peer);
  await switchToProfile(page, OWNER);

  await gotoRoute(page, `/forum/${boardKey}`);
  const app = page.frameLocator("iframe");
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });

  await openDmWithMember(app, peer);
  await app.locator("#dm-composer-input").fill("hello from the owner DM");
  await app.getByRole("button", { name: "Send", exact: true }).click();
  await expect(
    app.locator("#dm-message-scroll").getByText("hello from the owner DM"),
  ).toBeVisible({
    timeout: 60_000,
  });
  await page.waitForTimeout(3_000);

  await gotoRoute(page, `/forum/${boardKey}`);
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await switchToProfile(page, peer);

  await gotoRoute(page, `/forum/${boardKey}`);
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await app.getByRole("button", { name: "Messages" }).first().click();
  const inboxRow = app
    .locator(".dm-conversation-row")
    .filter({ hasText: OWNER })
    .first();
  await expect(inboxRow).toBeVisible({ timeout: 60_000 });
  await inboxRow.click();
  await expect(
    app.locator("#dm-message-scroll").getByText("hello from the owner DM"),
  ).toBeVisible({
    timeout: 60_000,
  });
  await app.locator("#dm-composer-input").fill("hello from the invited DM");
  await app.getByRole("button", { name: "Send", exact: true }).click();
  await expect(
    app.locator("#dm-message-scroll").getByText("hello from the invited DM"),
  ).toBeVisible({
    timeout: 60_000,
  });

  await gotoRoute(page, `/forum/${boardKey}`);
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await switchToProfile(page, OWNER);
  await page.reload();
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await app.getByRole("button", { name: "Messages" }).first().click();
  const restored = app
    .locator(".dm-conversation-row")
    .filter({ hasText: peer })
    .first();
  await expect(restored).toBeVisible({ timeout: 30_000 });
  await restored.click();
  await expect(
    app.locator("#dm-message-scroll").getByText("hello from the invited DM"),
  ).toBeVisible({
    timeout: 30_000,
  });
});

test("member preview lives in Developer and exits from the banner", async ({
  page,
}) => {
  await gotoRoute(page, `/forum/${boardKey}`);
  const app = page.frameLocator("iframe");
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await ensureOwner(page);
  await expect(app.getByRole("button", { name: /Manage/ })).toBeVisible();

  await app.getByRole("button", { name: "Open identities" }).click();
  const drawer = app.locator(".device-drawer");
  await drawer.getByText("Developer", { exact: true }).click();
  await drawer.getByRole("button", { name: "Preview member view" }).click();

  await expect(
    app.getByText(/Member preview: owner and admin controls are hidden/),
  ).toBeVisible();
  await expect(app.getByRole("button", { name: /Manage/ })).toHaveCount(0);

  await app.getByRole("button", { name: "Exit preview" }).click();
  await expect(app.getByText(/Member preview:/)).toHaveCount(0);
  await expect(app.getByRole("button", { name: /Manage/ })).toBeVisible();
});

test("a DM conversation survives backup and restore", async ({ page }) => {
  const peer = `DMBackup-${Date.now().toString(36)}`;
  await joinBoardAsGuest(page, peer);
  await switchToProfile(page, OWNER);

  await gotoRoute(page, `/forum/${boardKey}`);
  const app = page.frameLocator("iframe");
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await ensureOwner(page);

  await openDmWithMember(app, peer);
  const title = `Backup DM ${Date.now()}`;
  await app.locator("#dm-composer-input").fill(title);
  await app.getByRole("button", { name: "Send", exact: true }).click();
  await expect(app.locator("#dm-message-scroll").getByText(title)).toBeVisible({
    timeout: 30_000,
  });

  await app.getByRole("button", { name: "Open identities" }).click();
  const drawer = app.locator(".device-drawer");
  await drawer.getByRole("tab", { name: "Backup" }).click();
  const backupPassphrase = "fora-e2e-backup-passphrase";
  await drawer.getByLabel("Backup passphrase").fill(backupPassphrase);
  await drawer.getByLabel("Confirm passphrase").fill(backupPassphrase);
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    drawer.getByRole("button", { name: "Download backup" }).click(),
  ]);
  const backupPath = await download.path();
  if (!backupPath) {
    throw new Error("the backup download has no path");
  }

  // Remove the DM delegate state, then restore it from the same file.
  await drawer.getByRole("tab", { name: "Identities" }).click();
  await drawer.getByText("Developer", { exact: true }).click();
  await drawer.getByRole("button", { name: "Reset DM delegate" }).click();
  await app
    .locator(".confirm-modal")
    .getByRole("button", { name: "Reset DM delegate", exact: true })
    .click();
  await expect(app.getByText(/DM delegate reset/)).toBeVisible({
    timeout: 30_000,
  });
  await drawer.getByRole("button", { name: "Close" }).click();

  await app.getByRole("button", { name: "Open identities" }).click();
  await drawer.getByRole("tab", { name: "Backup" }).click();
  await drawer
    .locator("#device-fora-backup-file")
    .setInputFiles(backupPath);
  await drawer.getByLabel("Restore passphrase").fill(backupPassphrase);
  const restore = drawer.getByRole("button", { name: "Restore now" });
  await expect(restore).toBeEnabled({ timeout: 30_000 });
  await restore.click();
  const confirmRestore = app
    .locator(".confirm-modal")
    .getByRole("button", { name: "Restore now", exact: true });
  try {
    await confirmRestore.waitFor({ state: "visible", timeout: 5_000 });
    await confirmRestore.click();
  } catch {
    // If no existing local boards or master seed differed, restore runs directly.
  }
  await page.waitForTimeout(3_000);
  try {
    await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 15_000 });
  } catch {
    // The restore reload can race the node WebSocket handshake.
    await page.reload();
    await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  }
  const closeDrawer = app.getByRole("button", { name: "Close" });
  if (await closeDrawer.count()) {
    await closeDrawer.first().click();
  }

  await app.getByRole("button", { name: "Messages" }).first().click();
  const restored = app
    .locator(".dm-conversation-row")
    .filter({ hasText: peer })
    .first();
  await expect(restored).toBeVisible({ timeout: 30_000 });
  await restored.click();
  await expect(app.locator("#dm-message-scroll").getByText(title)).toBeVisible({
    timeout: 30_000,
  });
});

test("a hidden topic disappears from the index and can be unhidden", async ({
  page,
}) => {
  await page.goto(`${BASE}#/forum/${boardKey}`);
  const app = page.frameLocator("iframe");
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await ensureOwner(page);

  await app.getByRole("heading", { name: "General" }).click();
  await app.getByRole("button", { name: /New Topic/ }).first().click();
  const title = `Hide test ${Date.now()}`;
  await app.getByPlaceholder("Add a title...").fill(title);
  await app
    .locator("#compose-topic-body")
    .fill("This topic is hidden and restored.");
  await app.getByRole("button", { name: /Send Topic/ }).click();
  await expect(app.getByRole("heading", { name: title })).toBeVisible({
    timeout: 120_000,
  });
  const topicId = await waitForTopicRoute(page);
  await waitForSync(page);
  await page.waitForTimeout(2_000);

  await app.getByRole("button", { name: "Mod ▾", exact: true }).click();
  await app.getByRole("button", { name: "Hide", exact: true }).click();
  await expect(app.getByText("Hidden", { exact: true })).toBeVisible({
    timeout: 30_000,
  });
  await waitForSync(page);

  await gotoRoute(page, `/forum/${boardKey}`);
  await app.getByRole("heading", { name: "General" }).click();
  await expect(app.getByText(title, { exact: true })).toHaveCount(0, {
    timeout: 30_000,
  });

  // Open the hidden topic directly and unhide it from the moderation strip.
  await gotoRoute(page, `/forum/${boardKey}/topic/${topicId}`);
  await expect(app.getByRole("heading", { name: title })).toBeVisible({
    timeout: 30_000,
  });
  await app.getByRole("button", { name: "Mod ▾", exact: true }).click();
  await app.getByRole("button", { name: "Unhide", exact: true }).click();
  await expect(app.getByText("Hidden", { exact: true })).toHaveCount(0, {
    timeout: 30_000,
  });
  await waitForSync(page);

  await gotoRoute(page, `/forum/${boardKey}`);
  await page.reload();
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await app.getByRole("heading", { name: "General" }).click();
  await expect(
    app.getByText(title, { exact: true }).first(),
  ).toBeVisible({ timeout: 30_000 });
});

test("a Mail address publishes on the board and survives a reload", async ({
  page,
}) => {
  await gotoRoute(page, `/forum/${boardKey}`);
  const app = page.frameLocator("iframe");
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await ensureOwner(page);

  await app.getByRole("button", { name: "Open identities" }).click();
  const drawer = app.locator(".device-drawer");
  await drawer
    .getByText("Freenet Mail (active profile)", { exact: true })
    .click();
  const address = "3x4g3um9JYXLchv5VE3SD8wW9TnR8oSMLAA7AYfodBFc";
  await drawer.locator("#device-mail-address").fill(address);
  await drawer.getByRole("button", { name: "Save address" }).click();
  await drawer.getByRole("button", { name: "Forum members" }).click();
  await expect(
    drawer.getByText(`Published on this forum: ${address}`),
  ).toBeVisible({ timeout: 30_000 });
  await waitForSync(page);
  await page.waitForTimeout(5_000);
  await drawer.getByRole("button", { name: "Close" }).click();

  await page.reload();
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await app.getByRole("button", { name: "Open identities" }).click();
  await drawer
    .getByText("Freenet Mail (active profile)", { exact: true })
    .click();
  await expect(drawer.locator("#device-mail-address")).toHaveValue(address);
  await expect(
    drawer.getByText(`Published on this forum: ${address}`),
  ).toBeVisible({ timeout: 30_000 });

  // The member profile or member info shows the published address.
  await drawer.getByRole("button", { name: "Close" }).click();
  await app.getByRole("button", { name: /Members/ }).click();
  await app.getByRole("button", { name: /OwnerP/ }).first().click();
  await expect(app.getByText("Freenet Mail").first()).toBeVisible({
    timeout: 30_000,
  });
  const frame = await appFrame(page);
  await expect
    .poll(
      async () => {
        if (await frame.getByText(address, { exact: false }).count()) {
          return true;
        }
        return frame
          .locator("input")
          .evaluateAll(
            (elements, value) =>
              elements.some(
                (element) => (element as HTMLInputElement).value === value,
              ),
            address,
          );
      },
      { timeout: 30_000 },
    )
    .toBe(true);

  // The member list exposes a quick Mail link inside the member options menu.
  await gotoRoute(page, `/forum/${boardKey}/members`);
  const ownerRow = app.locator("li").filter({ hasText: OWNER }).first();
  await expect(ownerRow).toBeVisible({ timeout: 30_000 });
  await ownerRow.getByRole("button", { name: "Member options" }).click();
  await expect(
    ownerRow.getByRole("link", { name: "Freenet Mail" }),
  ).toBeVisible({ timeout: 30_000 });

  await gotoRoute(page, `/forum/${boardKey}`);
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await app.getByRole("button", { name: "Open identities" }).click();
  await drawer
    .getByText("Freenet Mail (active profile)", { exact: true })
    .click();
  await drawer.getByRole("button", { name: "Hidden" }).click();
  await expect(
    drawer.getByText(`Published on this forum: ${address}`),
  ).toHaveCount(0, { timeout: 30_000 });
});

test("the board Mail contact survives a reload", async ({ page }) => {
  await gotoRoute(page, `/forum/${boardKey}`);
  const app = page.frameLocator("iframe");
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await ensureOwner(page);

  await app.getByRole("button", { name: /Manage/ }).click();
  await app.getByRole("button", { name: /Forum Settings/ }).click();
  const contact = "board@3x4g3um9JYXLchv5VE3SD8wW9TnR8oSMLAA7AYfodBFc";
  await app.locator("#board-contact-mail").fill(contact);
  await app.getByRole("button", { name: "Save contact" }).click();
  await waitForSync(page);
  await page.waitForTimeout(5_000);
  await app.getByRole("button", { name: "Forum", exact: true }).first().click();

  await page.reload();
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await app.getByRole("button", { name: /Manage/ }).click();
  await app.getByRole("button", { name: /Forum Settings/ }).click();
  await expect(app.locator("#board-contact-mail")).toHaveValue(contact);
});

test("an invited identity's first post survives a reload", async ({ page }) => {
  const consoleErrors: string[] = [];
  page.on("console", (message) => {
    if (message.type() === "error") consoleErrors.push(message.text());
  });
  const invite = await createInviteLink(page);
  await page.goto(
    toLocalJoinUrl(invite, { guest: Date.now().toString() }),
  );
  const app = page.frameLocator("iframe");
  await expect(
    app.getByRole("heading", { name: "Join this forum" }),
  ).toBeVisible({ timeout: 30_000 });
  await app.getByPlaceholder("Your nickname").fill("RealNodeGuest");
  await app.getByRole("button", { name: "Join" }).click();
  await expect(app.getByText(MAIN_BOARD).first()).toBeVisible({
    timeout: 30_000,
  });

  const title = `Guest membership test ${Date.now()}`;
  await app.getByRole("heading", { name: "General" }).click();
  await app.getByRole("button", { name: /New Topic/ }).first().click();
  await app.getByPlaceholder("Add a title...").fill(title);
  await app
    .locator("#compose-topic-body")
    .fill("Posted by the invited identity after joining.");
  const send = app.getByRole("button", { name: /Send Topic/ });
  await expect(send).toBeEnabled({ timeout: 60_000 });
  await send.click();
  try {
    await expect(
      app.getByRole("heading", { name: title }),
    ).toBeVisible({ timeout: 120_000 });
  } catch (error) {
    const body = await app.locator("body").innerText();
    console.log(
      "console errors before the first post disappeared:\n" +
        consoleErrors.slice(-20).join("\n") +
        "\n--- body ---\n" +
        body.slice(-1500),
    );
    throw error;
  }

  // Capture the exact guest profile row (nickname plus short id); many test
  // runs leave profiles with the same nickname.
  await waitForSync(page);
  await page.waitForTimeout(2_000);
  await app.getByRole("button", { name: "Open identities" }).click();
  const guestLabel = (
    await app
      .locator(".device-drawer .profile-row")
      .filter({ hasText: "RealNodeGuest" })
      .filter({ hasText: "current here" })
      .first()
      .innerText()
  ).trim();
  const guestId = guestLabel
    .split("\n")
    .map((line) => line.trim())
    .find((line) => /^[1-9A-HJ-NP-Za-km-z]{8}$/.test(line)) ?? guestLabel;
  await app.getByRole("button", { name: "Close" }).click();

  // The owner reload seals the board secret to the new member.
  await switchToProfile(page, OWNER);
  await page.reload();
  await page.goto(`${BASE}#/forum/${boardKey}`);
  await app.getByText(MAIN_BOARD).first().waitFor({ timeout: 30_000 });
  await page.waitForTimeout(10_000);

  // Return to the invited identity and reload.
  await switchToProfile(page, guestId);
  await page.reload();
  await page.goto(`${BASE}#/forum/${boardKey}`);
  await expect(
    app.getByText(title, { exact: false }).first(),
  ).toBeVisible({ timeout: 30_000 });
});
