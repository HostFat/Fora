import { expect, test } from "@playwright/test";
import { openSectionComposer } from "./helpers";

test.describe("section auto-moderation policy", () => {
  test("a General section inheriting the board shows the checkbox unchecked", async ({
    page,
  }) => {
    await openSectionComposer(page, "Team Chat Board", "General");
    await page
      .getByRole("button", { name: /\+ Additional Options/ })
      .click();

    const checkbox = page.getByRole("checkbox", {
      name: "Self-moderated (moderate replies)",
    });
    await expect(checkbox).toBeVisible();
    await expect(checkbox).not.toBeChecked();
  });

  test("a section with the policy off has no checkbox", async ({ page }) => {
    await openSectionComposer(page, "Team Chat Board", "NoAuto");
    await page
      .getByRole("button", { name: /\+ Additional Options/ })
      .click();

    await expect(
      page.getByRole("checkbox", { name: "Self-moderated (moderate replies)" }),
    ).toHaveCount(0);
  });
});
