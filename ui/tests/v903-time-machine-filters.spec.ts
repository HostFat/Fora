import { expect, test } from "@playwright/test";
import { openBoard } from "./helpers";

test.describe("v903 features: Local Time Machine & Mod Filters clarity", () => {
  test("Time Machine detects sudden 50% section deletion, freezes snapshot, offers Fork from healthy snapshot, and dismisses cleanly", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await openBoard(page, "Your Private Forum");

    // 1. Mod Filters button clearly communicates user-chosen Off status before opening
    await expect(page.getByRole("button", { name: "Mod Filters" }).first()).toContainText("Off");

    // 2. Create a 2nd section so forum has 2 active sections
    await page.getByRole("button", { name: "+ Section", exact: true }).click();
    await page.getByPlaceholder("Category name").fill("Archive Backup Test");
    await page.getByRole("button", { name: "Create", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Archive Backup Test", exact: true })).toBeVisible({
      timeout: 10_000,
    });

    // 3. Verify Time Machine Settings Panel displays saved 2-section baseline
    await page.getByRole("button", { name: /Manage/ }).click();
    await page.getByRole("button", { name: /Forum Settings/ }).click();
    await expect(page.getByText("Local Time Machine Snapshot")).toBeVisible();
    await expect(page.getByText(/Saved healthy baseline: 2 sections/)).toBeVisible();

    // 4. Return to forum home and delete the 2nd section (2 -> 1 = 50% drop -> triggers Time Machine alert)
    await page.getByRole("button", { name: "Forum", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Archive Backup Test", exact: true })).toBeVisible({
      timeout: 10_000,
    });
    await page.getByRole("button", { name: "Section options" }).last().click();
    await page.getByRole("button", { name: "Delete", exact: true }).click();
    await page.getByRole("button", { name: "Delete section", exact: true }).click();

    await expect(
      page.getByText("Possible mass deletion detected — healthy local snapshot protected"),
    ).toBeVisible({ timeout: 10_000 });
    await expect(page.getByRole("button", { name: "Export healthy snapshot" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Fork from healthy snapshot" })).toBeVisible();

    // 5. Open Fork from healthy snapshot and confirm it shows frozen 2-section baseline
    await page.getByRole("button", { name: "Fork from healthy snapshot" }).click();
    await expect(page.getByRole("heading", { name: "Fork public forum" })).toBeVisible();
    await expect(
      page.getByText(/Restoring from frozen local Time Machine snapshot.*2 sections/),
    ).toBeVisible();
    await page.getByRole("button", { name: "Cancel", exact: true }).click();

    // 6. Dismiss intentional cleanup and confirm banner disappears
    await page.getByRole("button", { name: "Dismiss (intentional cleanup)" }).click();
    await expect(
      page.getByText("Possible mass deletion detected — healthy local snapshot protected"),
    ).toHaveCount(0);

    expect(pageErrors).toEqual([]);
  });
});
