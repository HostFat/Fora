import { expect, test } from "@playwright/test";
import { openBoard, openMobileMenu } from "./helpers";

test.describe("owner controls follow the visible profile", () => {
  test("the owner profile shows the crown and Manage", async ({
    page,
    isMobile,
  }) => {
    await openBoard(page, "Your Private Forum");

    if (isMobile) {
      await openMobileMenu(page);
      await expect(
        page.getByTitle("Forum Owner").and(page.locator(":visible")).first(),
      ).toBeVisible();
      await expect(page.getByRole("button", { name: /Manage/ })).toBeVisible();
      return;
    }
    await expect(page.getByTitle("Forum Owner")).toBeVisible();
    await expect(page.getByRole("button", { name: /Manage/ })).toBeVisible();
    await expect(
      page.getByRole("button", { name: "+ Section", exact: true }),
    ).toBeVisible();
  });

  test("a member profile does not inherit owner controls", async ({ page }) => {
    await openBoard(page, "Team Chat Forum");

    await expect(page.getByTitle("Forum Owner")).toHaveCount(0);
    await expect(page.getByRole("button", { name: /Manage/ })).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: "+ Section", exact: true }),
    ).toHaveCount(0);
  });

  test("a retained owner key on a member profile stays hidden", async ({
    page,
  }) => {
    await openBoard(page, "Owner Key, Member Profile");

    await expect(page.getByTitle("Forum Owner")).toHaveCount(0);
    await expect(page.getByRole("button", { name: /Manage/ })).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: "+ Section", exact: true }),
    ).toHaveCount(0);
  });
});
