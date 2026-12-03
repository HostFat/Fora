import { expect, test } from "@playwright/test";
import { openBoard, openDeviceDrawer } from "./helpers";

test("the device drawer stores a Freenet Mail address and links to the app", async ({
  page,
  isMobile,
}) => {
  await openBoard(page, "Your Private Forum");
  const drawer = await openDeviceDrawer(page, isMobile);
  await drawer
    .getByText("Freenet Mail (active profile)", { exact: true })
    .click();

  await expect(
    drawer.getByRole("heading", { name: "Freenet Mail" }),
  ).toBeVisible();
  const address = "alice@123456789ABCDEFGHJKLMNPQRSTUVWXYZab";
  const mailInput = drawer.getByPlaceholder("name@address");
  await mailInput.fill(address);
  await drawer.getByRole("button", { name: "Save address" }).click();
  await expect(mailInput).toHaveValue(address);

  const open = drawer.getByRole("link", { name: /Open Freenet Mail/ });
  await expect(open).toHaveAttribute(
    "href",
    /122f6AR7PyF8d8mhczuNQM4xrLtBf5t8g2iB7PEVT7KC/,
  );
  await expect(
    drawer.getByRole("button", { name: "Hidden" }),
  ).toBeVisible();
  // The fixture board is public, so the publish option is Public. A private
  // board offers "Forum members" instead.
  await expect(
    drawer.getByRole("button", { name: "Public", exact: true }),
  ).toBeVisible();
});
