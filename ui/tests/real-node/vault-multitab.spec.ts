import { expect, test } from "@playwright/test";

// Multi-tab signing key vault verification against a live Freenet node.
// Confirms that `store_signing_key_vault()` always verifies the live delegate
// vault before scrubbing `boards_data`, even when another tab creates profiles
// or resets local data while the first tab's RAM cache is still warm.
const BASE = process.env.FORA_REAL_NODE_URL ?? "";
const RESET_KEY = "GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB";
const BOARD_NAME = "VaultMultitabCheck";

async function appFrame(page: import("@playwright/test").Page) {
  const frame = page.frames().find((candidate) => candidate !== page.mainFrame());
  if (!frame) throw new Error("The app iframe is not available");
  return frame;
}

async function gotoRoute(
  page: import("@playwright/test").Page,
  hash: string,
) {
  const url = new URL(BASE);
  url.searchParams.set("nav", Date.now().toString());
  url.hash = hash;
  await page.goto(url.toString());
}

async function resetLocalDelegate(page: import("@playwright/test").Page) {
  const app = page.frameLocator("iframe");
  await gotoRoute(page, `/forum/${RESET_KEY}`);
  const reset = app.getByRole("button", { name: "Reset local data" });
  await expect(reset).toBeVisible({ timeout: 30_000 });
  await reset.click();
  const confirmBtn = app
    .locator(".confirm-modal")
    .getByRole("button", { name: "Reset local data" });
  await expect(confirmBtn).toBeVisible({ timeout: 10_000 });
  await confirmBtn.click();
  await page.waitForTimeout(3_000);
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

function attachVaultLogCollector(page: import("@playwright/test").Page) {
  const errors: string[] = [];
  page.on("console", (msg) => {
    const text = msg.text();
    if (
      /unhydrated scrubbed keys|missing vault keys|missing from the local key vault|Refusing to scrub boards_data/i.test(
        text,
      )
    ) {
      errors.push(text);
    }
  });
  return errors;
}

async function assertNoVaultErrors(
  page: import("@playwright/test").Page,
  consoleVaultErrors: string[],
) {
  const app = page.frameLocator("iframe");
  await expect(
    app.getByText(/Some signing keys were missing from the local key vault/i),
  ).toHaveCount(0);
  expect(consoleVaultErrors).toEqual([]);
}

test.describe("multi-tab signing key vault integrity", () => {
  let boardKey = "";

  test.beforeAll(async ({ browser }) => {
    if (!BASE) {
      throw new Error(
        "FORA_REAL_NODE_URL must be set (e.g. http://127.0.0.1:7509/v1/contract/web/<id>/index.html)",
      );
    }
    new URL(BASE);
    const page = await browser.newPage();
    await resetLocalDelegate(page);
    await page.close();
  });

  test.afterAll(async ({ browser }) => {
    // Leave the local node clean so the user starts with a fresh delegate.
    const page = await browser.newPage();
    await resetLocalDelegate(page);
    await page.close();
  });

  test("single-tab reload and multi-tab concurrent saves preserve all vault keys without red errors", async ({
    browser,
  }) => {
    const context = await browser.newContext();
    const tab1 = await context.newPage();
    const tab1VaultErrors = attachVaultLogCollector(tab1);
    const app1 = tab1.frameLocator("iframe");

    // 1. Create a fresh forum in Tab 1.
    await tab1.goto(BASE);
    await expect(app1.getByText(/Select or Create Forum/).first()).toBeVisible({
      timeout: 30_000,
    });
    await app1.getByRole("button", { name: "Create a Forum" }).click();
    await app1.getByPlaceholder("Enter forum name").fill(BOARD_NAME);
    await app1.getByPlaceholder("Enter your nickname").fill("VaultOwner");
    await app1.getByRole("button", { name: "Create Forum", exact: true }).click();
    await expect
      .poll(
        async () => {
          const hash = await (await appFrame(tab1)).evaluate(() => location.hash);
          const match = hash.match(/#\/forum\/([1-9A-HJ-NP-Za-km-z]+)/);
          if (match) boardKey = match[1];
          return Boolean(match);
        },
        { timeout: 30_000 },
      )
      .toBe(true);
    await dismissBackupNudge(app1);

    await expect(app1.getByText(BOARD_NAME).first()).toBeVisible({
      timeout: 60_000,
    });
    await expect(app1.getByText(/Syncing\./)).toHaveCount(0, {
      timeout: 60_000,
    });
    await tab1.waitForTimeout(3_000);

    // 2. Reload Tab 1 twice (simulates UI version upgrade reload).
    for (let i = 0; i < 2; i++) {
      await tab1.reload();
      await expect(app1.getByText(BOARD_NAME).first()).toBeVisible({
        timeout: 30_000,
      });
      await expect(app1.locator('span[title="Forum Owner"]')).toBeVisible({
        timeout: 30_000,
      });
      await assertNoVaultErrors(tab1, tab1VaultErrors);
    }

    // 3. Multi-tab concurrent edit: open Tab 2 and create a second profile while Tab 1 stays open.
    const tab2 = await context.newPage();
    const tab2VaultErrors = attachVaultLogCollector(tab2);
    const app2 = tab2.frameLocator("iframe");
    await gotoRoute(tab2, `/forum/${boardKey}`);
    await expect(app2.getByText(BOARD_NAME).first()).toBeVisible({
      timeout: 30_000,
    });
    await app2.getByRole("button", { name: "Open identities" }).click();
    const drawer2 = app2.locator(".device-drawer");
    await drawer2.getByPlaceholder("New identity name").fill("VaultPeer2");
    await drawer2.getByRole("button", { name: "Generate", exact: true }).click();
    await expect(drawer2.getByText("VaultPeer2")).toBeVisible({
      timeout: 30_000,
    });
    await tab2.waitForTimeout(4_000);
    await assertNoVaultErrors(tab2, tab2VaultErrors);

    // 4. Tab 1 (still open without reload!) renames VaultOwner -> triggers save_boards_to_delegate().
    await app1.getByRole("button", { name: "Open identities" }).click();
    const drawer1 = app1.locator(".device-drawer");
    const ownerRow1 = drawer1
      .locator(".profile-row")
      .filter({ hasText: "VaultOwner" })
      .first();
    await ownerRow1.getByRole("button", { name: "Rename", exact: true }).click();
    await ownerRow1.locator("input").first().fill("VaultOwnerRenamed");
    await ownerRow1.getByRole("button", { name: "Save", exact: true }).click();
    await expect(drawer1.getByText("VaultOwnerRenamed")).toBeVisible({
      timeout: 15_000,
    });
    await drawer1.getByRole("button", { name: "Close" }).click();
    await tab1.waitForTimeout(4_000);

    // 5. Killer repro: while Tab 1 is STILL open with warm RAM vault cache,
    //    Tab 2 runs `Reset local data`, wiping `signing_keys_vault_v1` on the delegate!
    await resetLocalDelegate(tab2);

    //    Now Tab 1 performs another save (`Rename` again). Before v872, Tab 1's warm
    //    RAM cache skipped writing `signing_keys_vault_v1` and scrubbed `boards_data`,
    //    causing "Some signing keys were missing from the local key vault" on next reload!
    await app1.getByRole("button", { name: "Open identities" }).click();
    const ownerRowAfterReset = drawer1
      .locator(".profile-row")
      .filter({ hasText: "VaultOwnerRenamed" })
      .first();
    await ownerRowAfterReset
      .getByRole("button", { name: "Rename", exact: true })
      .click();
    await ownerRowAfterReset.locator("input").first().fill("VaultOwnerAfterReset");
    await ownerRowAfterReset.getByRole("button", { name: "Save", exact: true }).click();
    await expect(drawer1.getByText("VaultOwnerAfterReset")).toBeVisible({
      timeout: 15_000,
    });
    await tab1.waitForTimeout(5_000);

    // 6. Fresh Tab 3 loads from the delegate: MUST load cleanly with ZERO missing-key
    //    errors, board restored, Forum Owner intact, and both profiles present!
    const tab3 = await context.newPage();
    const tab3VaultErrors = attachVaultLogCollector(tab3);
    const app3 = tab3.frameLocator("iframe");
    await gotoRoute(tab3, `/forum/${boardKey}`);
    await expect(app3.getByText(BOARD_NAME).first()).toBeVisible({
      timeout: 30_000,
    });
    await expect(app3.locator('span[title="Forum Owner"]')).toBeVisible({
      timeout: 30_000,
    });
    await tab3.waitForTimeout(2_000);
    await assertNoVaultErrors(tab3, tab3VaultErrors);

    await app3.getByRole("button", { name: "Open identities" }).click();
    const drawer3 = app3.locator(".device-drawer");
    await expect(drawer3.getByText("VaultOwnerAfterReset")).toBeVisible({
      timeout: 15_000,
    });
    await expect(drawer3.getByText("VaultPeer2")).toBeVisible({
      timeout: 15_000,
    });

    await context.close();
  });
});
