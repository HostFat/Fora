import { expect, test } from "@playwright/test";
import { openBoard } from "./helpers";

test("a long topic opens pinned to the bottom of the scroll view", async ({ page }) => {
  await openBoard(page, "Team Chat Forum");
  await page.getByText("Autoscroll topic", { exact: true }).first().click();

  const scroll = page.locator("#message-scroll");
  await expect(scroll).toBeVisible({ timeout: 10_000 });

  await expect
    .poll(
      async () => {
        const metrics = await scroll.evaluate((element) => ({
          top: element.scrollTop,
          max: element.scrollHeight - element.clientHeight,
        }));
        return metrics.max > 200 && metrics.top > metrics.max - 12;
      },
      { timeout: 10_000 },
    )
    .toBe(true);

  // Fixture seeds 25 replies with REPLIES_PER_PAGE = 20, so page 1 ends at #20
  // and page 2 carries reply #25.
  await expect(page.getByText("Autoscroll reply #20", { exact: false })).toBeVisible();
  const nextPageBtn = page.getByRole("button", { name: "Next page", exact: true }).first();
  await expect(nextPageBtn).toBeVisible();
  await nextPageBtn.click();
  await expect(page.getByText("Autoscroll reply #25", { exact: false })).toBeVisible();
});
