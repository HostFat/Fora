import { expect, test } from "@playwright/test";
import { openBoard } from "./helpers";

test("long-pressing a reaction on touch shows the reactor tooltip without opening a modal", async ({
  page,
}) => {
  await openBoard(page, "Your Private Forum");
  await page.getByText("Reaction topic", { exact: true }).first().click();

  const chip = page
    .locator(".reaction-chip")
    .filter({ hasText: "👍" })
    .first();
  await expect(chip).toBeVisible({ timeout: 10_000 });
  await chip.scrollIntoViewIfNeeded();

  // Simulate a touch long-press (>= 450ms) and verify the reactor tooltip opens.
  await chip.dispatchEvent("pointerdown", {
    pointerType: "touch",
    clientX: 20,
    clientY: 20,
  });
  await page.waitForTimeout(520);
  await chip.dispatchEvent("pointerup", {
    pointerType: "touch",
    clientX: 20,
    clientY: 20,
  });

  const tooltip = chip.locator(".reaction-tooltip");
  await expect(tooltip).toBeVisible();
  await expect(tooltip).toContainText("You");
  await expect(page.locator(".reaction-owners-popover")).toHaveCount(0);
});
