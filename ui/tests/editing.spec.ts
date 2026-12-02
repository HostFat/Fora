import { expect, test } from "@playwright/test";
import { openSectionComposer } from "./helpers";

test("a member can edit and delete their own topic", async ({ page }) => {
  await openSectionComposer(page, "Team Chat Board", "General");
  await page
    .getByPlaceholder("Add a title...", { exact: true })
    .fill("Edit delete test");
  await page.locator("#compose-topic-body").fill("Original body");
  await page.getByRole("button", { name: "Send Topic", exact: true }).click();

  await expect(page.getByText("Original body", { exact: true })).toBeVisible({
    timeout: 10_000,
  });
  await page
    .getByRole("button", { name: "Edit", exact: true })
    .and(page.locator(":visible"))
    .first()
    .click();

  const editor = page.getByPlaceholder("Topic body", { exact: true });
  await expect(editor).toBeVisible();
  await editor.fill("Edited body");
  await page.getByRole("button", { name: "Save topic", exact: true }).click();
  await expect(
    page.getByText("Edited body", { exact: true }).first(),
  ).toBeVisible({
    timeout: 10_000,
  });
  await expect(
    page
      .getByText("· edited", { exact: false })
      .and(page.locator(":visible"))
      .first(),
  ).toBeVisible();

  await page
    .getByRole("button", { name: "Delete", exact: true })
    .and(page.locator(":visible"))
    .first()
    .click();
  const confirmModal = page.locator(".confirm-modal");
  await expect(confirmModal).toBeVisible();
  await confirmModal.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(confirmModal).toHaveCount(0);
  await expect(
    page
      .getByText("Edit delete test", { exact: true })
      .and(page.locator(":visible"))
      .first(),
  ).toBeVisible();

  await page
    .getByRole("button", { name: "Delete", exact: true })
    .and(page.locator(":visible"))
    .first()
    .click();
  await expect(confirmModal).toBeVisible();
  await confirmModal
    .getByRole("button", { name: "Delete topic", exact: true })
    .click();
  await expect(page.getByText("Edit delete test", { exact: true })).toHaveCount(
    0,
    { timeout: 10_000 },
  );
});
