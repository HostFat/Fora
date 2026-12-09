import { expect, test } from "@playwright/test";
import { openBoard } from "./helpers";

test.describe("v901 features: Owner Canary, Official Partial Redactions & Moderators/Teams", () => {
  test("Passive owner activity and Owner Canary settings work end-to-end", async ({ page }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await openBoard(page, "Your Private Forum");

    // 1. Passive coarse owner activity badge is visible on the board (privacy-preserving window)
    await expect(page.getByText(/Owner activity:/)).toBeVisible();

    // 2. Open Manage -> Forum Settings, configure Owner Canary, save & renew
    await page.getByRole("button", { name: /Manage/ }).click();
    await page.getByRole("button", { name: /Forum Settings/ }).click();
    await expect(page.getByText("Owner Canary (Dead-Man's Switch)")).toBeVisible();

    await page.getByLabel("Enable signed owner canary").check();
    await page.getByPlaceholder("e.g. Keys intact, forum actively maintained").fill("Keys intact in v901");
    await page.getByRole("button", { name: "Save canary settings" }).click();
    await expect(page.getByText("Owner canary settings saved.")).toBeVisible({ timeout: 10_000 });

    await expect(page.getByText(/Canary active/)).toBeVisible();
    await page.getByRole("button", { name: "Renew canary now" }).first().click();
    await expect(page.getByText("Owner canary renewed.")).toBeVisible({ timeout: 10_000 });

    expect(pageErrors).toEqual([]);
  });

  test("Official partial redaction masks word as [redacted] without reveal for normal users + separate signed mod note", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await openBoard(page, "Your Private Forum");
    await page.getByText("Reaction topic", { exact: true }).first().click();
    await expect(page.getByRole("heading", { name: /Reaction topic/ })).toBeVisible({
      timeout: 10_000,
    });

    // Post a clean reply containing a target word we will partially redact
    await page.locator("#topic-quick-reply").fill("Great project overall, though forbiddenword should be masked.");
    await page.getByRole("button", { name: "Post", exact: true }).click();
    await expect(page.getByText("Great project overall, though forbiddenword should be masked.")).toBeVisible({
      timeout: 10_000,
    });

    // Open Moderate / Redact on the latest reply
    await page.getByRole("button", { name: "Moderate / Redact" }).last().click();
    await expect(page.getByRole("heading", { name: "Moderate or Redact Post" })).toBeVisible();

    await page.getByPlaceholder("e.g. badword, spoiler phrase").fill("forbiddenword");
    await page.getByRole("button", { name: "Apply official redaction" }).click();
    await expect(page.getByText("Official partial redaction applied.")).toBeVisible({ timeout: 10_000 });

    // Body retains surrounding text and masks only the word with [redacted]
    await expect(page.getByText("Great project overall, though [redacted] should be masked.")).toBeVisible();
    await expect(page.getByText(/Partially redacted by/).first()).toBeVisible();

    // Add a separate Official Mod Note
    await page.getByRole("button", { name: "Moderate / Redact" }).last().click();
    await page
      .getByPlaceholder("e.g. Masked offensive term; reminder to keep it respectful.")
      .fill("Keep language polite.");
    await page.getByRole("button", { name: "Publish official note" }).click();
    await expect(page.getByText("Official moderator note published.")).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText("Keep language polite.")).toBeVisible();
    await expect(page.getByText(/Official mod note by/).first()).toBeVisible();

    expect(pageErrors).toEqual([]);
  });

  test("Solo Moderator (1 person) switches cleanly to Moderation Team (2+) and supports endorsements + soft hiding", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await openBoard(page, "Your Private Forum");

    // 1. Open Mod Filters modal (shows Off badge initially) and toggle public directory visibility
    const modFiltersBtn = page.getByRole("button", { name: "Mod Filters" }).first();
    await expect(modFiltersBtn).toContainText("Off");
    await modFiltersBtn.click();
    await expect(page.getByRole("heading", { name: "Mod Filters — Moderators & Teams" })).toBeVisible();
    const dirCheckbox = page.getByLabel("Show public directory");
    if (await dirCheckbox.isChecked()) {
      await dirCheckbox.uncheck();
      await expect(page.getByText("Directory setting saved.")).toBeVisible({ timeout: 10_000 });
    }
    await dirCheckbox.check();
    await expect(dirCheckbox).toBeChecked();

    await page.getByRole("button", { name: "My Moderator Profile" }).click();
    await expect(page.getByText("Your Moderator Profile (1 person)")).toBeVisible();
    await expect(page.getByText("Moderator (1 person)", { exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Save moderator profile" })).toBeVisible();

    // Save as solo 1-person Moderator first
    const dialog = page.getByRole("dialog");
    await dialog.locator("input").first().fill("Elena");
    await page
      .getByPlaceholder("e.g. I only hide obvious scam links and endorse well-sourced technical guides.")
      .fill("Solo curator: highlights technical explanations.");
    await page.getByRole("button", { name: "Save moderator profile" }).click();
    await expect(page.getByText("Moderation overlay saved.")).toBeVisible({ timeout: 10_000 });

    // Browse tab shows "Moderator (1 person)" and NOT "Moderation Team"
    await page.getByRole("button", { name: "Browse & Subscriptions" }).click();
    await expect(page.getByText("Moderator (1 person)", { exact: true })).toBeVisible();
    await expect(page.getByText(/Moderation Team/)).toHaveCount(0);

    // 2. Add a co-moderator -> strictly switches to "Moderation Team (2 moderators)"
    await page.getByRole("button", { name: "My Moderator Profile" }).click();
    const coModSelect = page.locator("select").filter({ hasText: "Select forum member to add…" });
    const firstCoMod = await coModSelect.locator("option").nth(1).getAttribute("value");
    expect(firstCoMod).toBeTruthy();
    await coModSelect.selectOption(firstCoMod!);
    await page.getByRole("button", { name: "Add co-moderator" }).click();

    await expect(page.getByText("Your Moderation Team (2 moderators)")).toBeVisible();
    await expect(page.getByText("Moderation Team (2 moderators)", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Save moderation team" }).click();
    await expect(page.getByText("Moderation overlay saved.").last()).toBeVisible({ timeout: 10_000 });

    await page.getByRole("button", { name: "Browse & Subscriptions" }).click();
    await expect(page.getByText("Moderation Team (2 moderators)", { exact: true })).toBeVisible();
    await dialog.getByRole("button", { name: "Subscribe", exact: true }).last().click();
    await expect(dialog.getByRole("button", { name: "Subscribed", exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Close" }).first().click();
    await expect(page.getByRole("button", { name: "Mod Filters" }).first()).toContainText("1");

    // 3. Open a topic, endorse one reply and soft-hide another reply
    await page.getByText("Reaction topic", { exact: true }).first().click();
    await expect(page.getByRole("heading", { name: /Reaction topic/ })).toBeVisible({
      timeout: 10_000,
    });

    await page.locator("#topic-quick-reply").fill("Detailed architecture walkthrough answer.");
    await page.getByRole("button", { name: "Post", exact: true }).click();
    await expect(page.getByText("Detailed architecture walkthrough answer.")).toBeVisible({
      timeout: 10_000,
    });

    await page.getByRole("button", { name: "Moderate / Redact" }).last().click();
    await page.getByRole("button", { name: "Recommend / Highlight" }).click();
    await expect(page.getByText(/Recommended by team Elena/).first()).toBeVisible({ timeout: 10_000 });
    await expect(page.getByRole("button", { name: /Recommended only/ })).toBeVisible();

    // Post a second reply and soft-hide it -> collapsed stub + Show toggle
    await page.locator("#topic-quick-reply").fill("Off-topic spam message.");
    await page.getByRole("button", { name: "Post", exact: true }).click();
    await expect(page.getByText("Off-topic spam message.")).toBeVisible({ timeout: 10_000 });

    await page.getByRole("button", { name: "Moderate / Redact" }).last().click();
    await page.getByRole("button", { name: "Hide post" }).click();
    await expect(page.getByText(/Message #\d+ hidden by team Elena/)).toBeVisible({ timeout: 10_000 });
    await page.getByRole("button", { name: "Show", exact: true }).last().click();
    await expect(page.getByText("Off-topic spam message.")).toBeVisible();

    expect(pageErrors).toEqual([]);
  });
});
