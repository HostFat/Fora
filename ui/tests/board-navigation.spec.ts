import { expect, test } from "@playwright/test";
import { openBoard } from "./helpers";

const BOARDS = [
  "Public Discussion Forum",
  "Team Chat Forum",
  "Your Private Forum",
  "Owner Key, Member Profile",
];

test.describe("board selection", () => {
  for (const name of BOARDS) {
    test(`${name} opens instead of staying on Loading forum`, async ({
      page,
    }) => {
      await openBoard(page, name);

      await expect(page).toHaveURL(/\/#\/forum\//);
      await expect(page.getByText(name, { exact: true }).first()).toBeVisible();
      await expect(page.getByText("Loading forum…", { exact: true })).toHaveCount(0);
    });
  }

  test("the selector lists every fixture board", async ({ page }) => {
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await expect(
      page.getByText("Select or Create Forum", { exact: true }),
    ).toBeVisible({ timeout: 30_000 });
    await page.getByText("Select or Create Forum", { exact: true }).click();
    await expect(
      page.getByRole("button", { name: BOARDS[0], exact: true }),
    ).toBeVisible({ timeout: 10_000 });

    for (const name of BOARDS) {
      await expect(page.getByRole("button", { name, exact: true })).toBeVisible();
    }
  });
});
