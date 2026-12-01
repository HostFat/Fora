import { expect, test } from "@playwright/test";
import {
  closeDeviceDrawer,
  openBoard,
  openDeviceDrawer,
  openMobileMenu,
} from "./helpers";

test("the client feature flag shows member IDs", async ({ page, isMobile }) => {
  await openBoard(page, "Team Chat Board");
  if (isMobile) {
    await openMobileMenu(page);
  }
  await page.getByRole("button", { name: /Members/ }).click();

  let drawer = await openDeviceDrawer(page, isMobile);
  await drawer.getByText("Developer", { exact: true }).click();

  const toggle = drawer.getByRole("checkbox", {
    name: "Show full member IDs in the member list",
  });
  await expect(toggle).toBeVisible();
  await toggle.check();
  await closeDeviceDrawer(drawer, isMobile);

  if (isMobile) {
    await openMobileMenu(page);
  }
  await page.getByRole("button", { name: /Members/ }).click();
  await expect(
    page.getByText(/· [1-9A-HJ-NP-Za-km-z]{4,8}/).first(),
  ).toBeVisible();

  drawer = await openDeviceDrawer(page, isMobile);
  await drawer.getByText("Developer", { exact: true }).click();
  await drawer
    .getByRole("checkbox", {
      name: "Show full member IDs in the member list",
    })
    .uncheck();
  await closeDeviceDrawer(drawer, isMobile);
});
