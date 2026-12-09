import { expect, test } from "@playwright/test";
import { openBoard } from "./helpers";

test.describe("Release 1 & Release 2 features (v896 + v897)", () => {
  test("About changelog modal shows recent versions cleanly", async ({ page }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await openBoard(page, "Your Private Forum");
    await page.getByRole("button", { name: "About", exact: true }).click();
    await expect(page.getByRole("button", { name: "Changelog" })).toBeVisible();
    await page.getByRole("button", { name: "Changelog" }).click();

    await expect(page.getByText("Changelog & release history")).toBeVisible();
    await expect(page.getByText("v903")).toBeVisible();
    await expect(page.getByText("v901")).toBeVisible();
    await expect(page.getByText("v897")).toBeVisible();
    await page.getByRole("button", { name: /Show all .* versions/ }).click();
    await expect(page.getByText("v896")).toBeVisible();
    await expect(page.getByText("v895")).toBeVisible();
    expect(pageErrors).toEqual([]);
  });

  test("Unified Home Feed displays deterministic tabs and balancing toggle", async ({ page }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await openBoard(page, "Your Private Forum");
    await page.getByRole("button", { name: "Feed" }).click();

    await expect(page.getByRole("heading", { name: "Unified Feed" })).toBeVisible();
    await expect(page.getByRole("button", { name: /Unread/ })).toBeVisible();
    await expect(page.getByRole("button", { name: "Recent", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Active (7d)", exact: true })).toBeVisible();

    const balanceCheckbox = page.getByLabel("Balance busy forums (max 3 in a row)");
    await expect(balanceCheckbox).toBeVisible();
    await balanceCheckbox.uncheck();
    await balanceCheckbox.check();

    await page.getByRole("button", { name: /Unread/ }).click();
    await page.getByRole("button", { name: "Active (7d)", exact: true }).click();
    await page.getByRole("button", { name: "Recent", exact: true }).click();
    expect(pageErrors).toEqual([]);
  });

  test("Bookmarks, Topic Tags, Q&A Accepted Solution, and Markdown Spoilers work end-to-end", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await openBoard(page, "Your Private Forum");
    await page.getByText("Reaction topic", { exact: true }).first().click();
    await expect(
      page.getByRole("heading", { name: /Reaction topic/ }),
    ).toBeVisible({ timeout: 10_000 });

    // 1. Bookmark OP and inspect in Bookmarks modal
    await page.getByRole("button", { name: "Bookmark", exact: true }).first().click();
    await page.getByRole("button", { name: "Bookmarks", exact: true }).click();
    await expect(page.getByText("Reaction topic").first()).toBeVisible();
    const noteInput = page.getByPlaceholder("Add a personal note…").first();
    await noteInput.fill("Check this later");
    await page.getByRole("button", { name: "Close" }).first().click();

    // 2. Edit Topic Tags (E2E-encrypted on private forum!)
    await page.getByRole("button", { name: "Edit tags" }).click();
    const tagsInput = page.getByPlaceholder("Tags, comma-separated (max 5)");
    await tagsInput.fill("help, guide");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(page.getByText("#help", { exact: true })).toBeVisible();
    await expect(page.getByText("#guide", { exact: true })).toBeVisible();

    // 3. Post a reply with Markdown spoiler and mark it as Q&A accepted solution
    const quickReply = page.locator("#topic-quick-reply");
    await quickReply.fill("Here is the fix: ||hidden solution text||");
    await page.getByRole("button", { name: "Post", exact: true }).click();

    const spoiler = page.locator(".fora-spoiler").filter({ hasText: "hidden solution text" }).first();
    await expect(spoiler).toBeVisible({ timeout: 10_000 });

    const markBtn = page.getByRole("button", { name: /Mark as solution/ }).last();
    await expect(markBtn).toBeVisible();
    await markBtn.click();

    await expect(page.getByText("Accepted solution").first()).toBeVisible();
    await expect(page.getByRole("button", { name: "Jump to solution" })).toBeVisible();

    // 4. Verify #help and Solved filters back on the board index
    await page.getByRole("button", { name: "Home" }).first().click();
    await expect(page.getByRole("button", { name: "#help" }).first()).toBeVisible();
    await page.getByRole("button", { name: "#help" }).first().click();
    await expect(page.getByText("Reaction topic", { exact: true }).first()).toBeVisible();
    await expect(page.getByText("Solved").first()).toBeVisible();

    expect(pageErrors).toEqual([]);
  });
});
