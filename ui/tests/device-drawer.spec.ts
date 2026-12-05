import { expect, test } from "@playwright/test";
import {
  closeDeviceDrawer,
  openBoard,
  openDeviceDrawer,
  openMobileMenu,
} from "./helpers";

test("identities and backup live in the device drawer", async ({
  page,
  isMobile,
}) => {
  await openBoard(page, "Your Private Forum");

  const drawer = await openDeviceDrawer(page, isMobile);
  await expect(drawer.getByRole("tab", { name: "Identities" })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  await expect(drawer.getByText("Your identities")).toBeVisible();
  await expect(
    drawer.getByText("Freenet Mail (active profile)", { exact: true }),
  ).toBeVisible();

  await drawer.getByRole("tab", { name: "Backup" }).click();
  await expect(drawer.getByLabel("Backup passphrase")).toBeVisible();
  await expect(drawer.getByLabel("Confirm passphrase")).toBeVisible();
  await expect(drawer.getByLabel("Restore passphrase")).toBeVisible();
  await expect(
    drawer.getByRole("button", { name: "Download backup" }),
  ).toBeVisible();
  await expect(
    drawer.getByRole("button", { name: "Restore now" }),
  ).toBeDisabled();
  await closeDeviceDrawer(drawer, isMobile);
  await expect(drawer).toHaveCount(0);

  // About links back to the same device drawer.
  if (isMobile) {
    await openMobileMenu(page);
    await page
      .getByRole("button", { name: "About", exact: true })
      .first()
      .click();
  } else {
    await page
      .getByRole("button", { name: "About", exact: true })
      .first()
      .click();
  }
  await expect(page.locator(".about-modal")).toBeVisible();
  await page.getByRole("button", { name: /Identities and backup/ }).click();
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("tab", { name: "Identities" })).toHaveAttribute(
    "aria-selected",
    "true",
  );
});
