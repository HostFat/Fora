import { expect, test } from "@playwright/test";
import { openBoard } from "./helpers";

test.describe("Release A (v899) & Release B (v900) features", () => {
  test("About shows v899 & v900 changelog, Proof Verifier, and Attestations (generate + offline verify)", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await openBoard(page, "Your Private Forum");

    // 1. Changelog includes v900 and v899
    await page.getByRole("button", { name: "About", exact: true }).click();
    await page.getByRole("button", { name: /Changelog/ }).click();
    await expect(page.getByText("v900")).toBeVisible();
    await expect(page.getByText("v899")).toBeVisible();
    await page.getByRole("button", { name: "Close" }).first().click();

    // 2. Offline Thread Proof Verifier modal opens cleanly
    await page.getByRole("button", { name: "About", exact: true }).click();
    await page.getByRole("button", { name: /Verify cryptographic thread proof/ }).click();
    await expect(page.getByRole("heading", { name: /Verify cryptographic thread proof/ })).toBeVisible();
    await page.getByRole("button", { name: "Close" }).first().click();

    // 3. Cryptographic Identity Attestations modal: generate a signed Role attestation & verify it offline
    await page.getByRole("button", { name: "About", exact: true }).click();
    await page.getByRole("button", { name: /Cryptographic Identity Attestations/ }).click();
    await expect(page.getByRole("heading", { name: "Cryptographic Identity Attestations" })).toBeVisible();

    await page.getByRole("button", { name: "Role & reputation" }).click();
    const sourceSelect = page.locator("select").first();
    const firstValidValue = await sourceSelect.locator("option").nth(1).getAttribute("value");
    expect(firstValidValue).toBeTruthy();
    await sourceSelect.selectOption(firstValidValue!);

    await page.getByRole("button", { name: "Generate role attestation" }).click();
    await expect(page.getByText(/Verified (forum-owner role|signed reputation) attestation/)).toBeVisible({
      timeout: 10_000,
    });
    await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
    await page.getByRole("button", { name: "Copy portable token (for posts)" }).click();
    const tokenText = await page.evaluate(() => navigator.clipboard.readText());
    expect(tokenText).toContain("[fora-attest:");

    // Switch to Verify token offline tab and verify the freshly generated token
    await page.getByRole("button", { name: "Verify token offline" }).click();
    await page.getByPlaceholder("Paste a [fora-attest:...] token to verify offline…").fill(tokenText.trim());
    await page.getByRole("button", { name: "Verify offline" }).click();
    await expect(page.getByText(/Verified (forum-owner role|signed reputation) attestation/)).toBeVisible();

    await page.getByRole("button", { name: "Close" }).first().click();
    expect(pageErrors).toEqual([]);
  });

  test("Fork button is removed from board home, and Markdown syntax highlighting + Copy code work", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await openBoard(page, "Your Private Forum");

    // Fork button should NOT appear on the board home header
    await expect(page.getByRole("button", { name: "Fork", exact: true })).toHaveCount(0);

    // Open a topic and post a fenced Rust code block
    await page.getByText("Reaction topic", { exact: true }).first().click();
    await expect(page.getByRole("heading", { name: /Reaction topic/ })).toBeVisible({
      timeout: 10_000,
    });

    const quickReply = page.locator("#topic-quick-reply");
    await quickReply.fill("```rust\nfn hello_fora() -> u32 {\n    /* block comment */\n    42\n}\n```");
    await page.getByRole("button", { name: "Post", exact: true }).click();

    const codeWrap = page.locator(".fora-code-wrap").last();
    await expect(codeWrap).toBeVisible({ timeout: 10_000 });
    await expect(codeWrap.locator(".fora-code-lang")).toHaveText("rust");
    await expect(codeWrap.locator(".tok-keyword").first()).toBeVisible();
    await expect(codeWrap.locator(".tok-comment").first()).toBeVisible();
    await expect(codeWrap.locator(".fora-code-copy")).toBeVisible();

    expect(pageErrors).toEqual([]);
  });

  test("Create a contract-enforced Ephemeral topic with PerMessage TTL and Keep OP permanently", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await openBoard(page, "Your Private Forum");

    // Open New Topic modal
    await page.getByRole("button", { name: "New Topic" }).click();
    await page.locator("#compose-topic-title").fill("Ephemeral E2E Test Topic");
    await page.locator("#compose-topic-body").fill("This OP stays permanently while replies expire.");

    // Select 24 hours TTL, PerMessage mode, and check Keep OP permanently
    await page.locator("#compose-topic-ephemeral").selectOption("86400000");
    const modeSelect = page.locator("select").filter({ hasText: "Whole topic expires after creation" });
    await modeSelect.selectOption("per_message");

    const keepOpCheckbox = page.getByLabel("Keep original post (OP) permanently — only replies expire");
    await expect(keepOpCheckbox).not.toBeChecked();
    await keepOpCheckbox.check();

    // Submit topic
    await page.getByRole("button", { name: "Send Topic" }).click();

    // Should navigate to EphemeralTopicView with OP permanently badge
    await expect(page.getByRole("heading", { name: "Ephemeral E2E Test Topic" })).toBeVisible({
      timeout: 15_000,
    });
    await expect(page.getByText("Each reply expires after TTL · OP stays permanently")).toBeVisible();
    await expect(page.getByText("This OP stays permanently while replies expire.")).toBeVisible();

    // Post an ephemeral reply
    await page.getByPlaceholder("Write an ephemeral reply…").fill("This ephemeral reply will expire in 24h.");
    await page.getByRole("button", { name: "Post reply", exact: true }).click();
    await expect(page.getByText("This ephemeral reply will expire in 24h.")).toBeVisible({
      timeout: 10_000,
    });

    expect(pageErrors).toEqual([]);
  });
});
