import { expect, test, Page } from "@playwright/test";
import { openApp, openBoard } from "./helpers";

async function boardNames(page: Page): Promise<[string, boolean][]> {
  await page.waitForFunction(() => Boolean(window.__plazaTest), null, {
    timeout: 10_000,
  });
  return page.evaluate(() => window.__plazaTest.boardNames());
}

test.describe("board list preferences", () => {
  test("dragging the handle reorders the visible boards", async ({ page }) => {
    await openApp(page);
    const before = (await boardNames(page)).filter(([, archived]) => !archived);
    expect(before.length).toBeGreaterThan(1);

    await page.getByText("Select or Create Board", { exact: true }).click();
    const row0 = page.locator('[data-board-drag-idx="0"]');
    const row1 = page.locator('[data-board-drag-idx="1"]');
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

    const after = (await boardNames(page)).filter(([, archived]) => !archived);
    expect(after[0][0]).toBe(before[1][0]);
    expect(after[1][0]).toBe(before[0][0]);
  });

  test("a board can be archived and restored", async ({ page }) => {
    await openApp(page);
    const target = (await boardNames(page))[0][0];
    await page.getByText("Select or Create Board", { exact: true }).click();

    let row = page
      .locator("[data-board-drag-idx]")
      .filter({ hasText: target })
      .first();
    await row.getByTitle("Board options").click();
    await row.getByTitle("Archive board").click();
    const archiveToggle = page.getByRole("button", { name: /Archive \(1\)/ });
    await expect(archiveToggle).toBeVisible();

    let state = await boardNames(page);
    expect(state.find(([name]) => name === target)?.[1]).toBe(true);

    await archiveToggle.click();
    row = page
      .locator("div.w-full.flex.items-center")
      .filter({ hasText: target })
      .first();
    await row.getByTitle("Board options").click();
    await row.getByTitle("Restore board").click();
    state = await boardNames(page);
    expect(state.find(([name]) => name === target)?.[1]).toBe(false);
  });

  test("the switcher shows a loading state before the delegate loads", async ({
    page,
  }) => {
    await openApp(page);
    await page.evaluate(() => window.__plazaTest.clearBoards());
    await expect(
      page.getByText("Select or Create Board", { exact: true }),
    ).toBeVisible({ timeout: 5_000 });
    await page.getByText("Select or Create Board", { exact: true }).click();
    await expect(page.getByText("Loading boards…")).toBeVisible();
  });

  test("a private board without a key shows the recovery screen", async ({
    page,
  }) => {
    await openBoard(page, "Missing Key Board");
    await expect(
      page.getByText("Board key missing", { exact: true }),
    ).toBeVisible();
  });
});
