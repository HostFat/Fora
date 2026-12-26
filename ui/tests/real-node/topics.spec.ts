import { expect, test } from "@playwright/test";

// Topic-contract vertical slice against the local node. Run with:
//   $env:FORA_REAL_NODE_URL = "http://127.0.0.1:7509/v1/contract/web/<id>/index.html"
//   npx playwright test -c playwright.real-node.config.ts topics.spec.ts
const BASE = process.env.FORA_REAL_NODE_URL ?? "";
const BOARD_NAME = "TopicBoard";
// A valid key that is never stored on the node; the board gate offers "Reset
// local data" for it even in release builds where #/test-reset is disabled.
const RESET_KEY = "GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB";

function toLocalJoinUrl(
  invite: string,
  query?: Record<string, string>,
): string {
  const parsed = new URL(invite);
  let route = parsed.searchParams.get("route") ?? "";
  if (!route) {
    const hashRoute = parsed.hash.match(/[?&]route=([^&]+)/);
    if (hashRoute) {
      route = decodeURIComponent(hashRoute[1]);
    } else if (parsed.hash.startsWith("#/")) {
      route = parsed.hash.slice(1);
    } else {
      const joinIdx = invite.indexOf("/join/");
      if (joinIdx !== -1) {
        route = invite.slice(joinIdx);
      }
    }
  }
  const local = new URL(BASE);
  if (query) {
    for (const [k, v] of Object.entries(query)) {
      local.searchParams.set(k, v);
    }
  }
  if (route) {
    local.hash = route.startsWith("/") ? route : `/${route}`;
    return local.toString();
  }
  return invite;
}

function withTopics(url: string): string {
  const next = new URL(url);
  next.searchParams.set("topics", "1");
  next.searchParams.set("nav", Date.now().toString());
  next.searchParams.set("skipLegacy", "1");
  return next.toString();
}

function withSections(url: string): string {
  const next = new URL(url);
  next.searchParams.set("topics", "1");
  next.searchParams.set("sections", "1");
  next.searchParams.set("nav", Date.now().toString());
  next.searchParams.set("skipLegacy", "1");
  return next.toString();
}

function withPagedSections(url: string, pageSize: number): string {
  const next = new URL(withSections(url));
  next.searchParams.set("pageSize", pageSize.toString());
  return next.toString();
}

async function appFrame(page: import("@playwright/test").Page) {
  const frame = page.frames().find((candidate) => candidate !== page.mainFrame());
  if (!frame) throw new Error("The app iframe is not available");
  return frame;
}

async function waitForTopicRoute(
  page: import("@playwright/test").Page,
): Promise<string> {
  let topicId = "";
  await expect
    .poll(
      async () => {
        const hash = await (await appFrame(page)).evaluate(() => location.hash);
        const match = hash.match(
          /#\/forum\/[^/]+\/topic\/([1-9A-HJ-NP-Za-km-z]+)/,
        );
        if (match) topicId = match[1];
        return Boolean(match);
      },
      { timeout: 60_000 },
    )
    .toBe(true);
  return topicId;
}

async function dismissBackupNudge(
  app: import("@playwright/test").FrameLocator,
) {
  const confirm = app.getByRole("button", {
    name: "I've saved my 24 words",
    exact: true,
  });
  if (await confirm.isVisible({ timeout: 2_000 }).catch(() => false)) {
    await confirm.click();
  }
}

async function gotoRoot(page: import("@playwright/test").Page) {
  await page.goto(`${BASE}#/enable-topics`);
  await expect(
    page.frameLocator("iframe").getByText(/Select or Create Forum/).first(),
  ).toBeVisible({ timeout: 30_000 });
}

async function createBoard(
  page: import("@playwright/test").Page,
  name = BOARD_NAME,
  nickname = "TopicOwner",
  privateBoard = false,
) {
  const app = page.frameLocator("iframe");
  const trigger = app
    .locator('div[role="button"]')
    .filter({
      has: app.getByText(
        /Select or Create Forum|TopicBoard|PrivateTopics|MemberTopics|ApprovalBoard|BanBoard|PollBoard|StructureBoard|ContinueBoard|ReportBoard|SearchBoard|MemberSectionBoard|GeneralMemberBoard|RoleFirstBoard|SectionBoard|SectionReportBoard|PagedBoard/,
      ),
    })
    .first();
  await trigger.click();
  await app.getByRole("button", { name: "Create Forum", exact: true }).click();
  await app.getByPlaceholder("Enter forum name").fill(name);
  await app.getByPlaceholder("Enter your nickname").fill(nickname);
  if (privateBoard) {
    await app.getByRole("checkbox", { name: /Private forum/ }).check();
  }
  await app.getByRole("button", { name: "Create Forum", exact: true }).click();

  let key = "";
  await expect
    .poll(
      async () => {
        const hash = await (await appFrame(page)).evaluate(() => location.hash);
        const match = hash.match(/#\/forum\/([1-9A-HJ-NP-Za-km-z]+)/);
        if (match) key = match[1];
        return Boolean(match);
      },
      { timeout: 30_000 },
    )
    .toBe(true);
  await dismissBackupNudge(app);
  await expect(
    app.getByRole("button", { name: "New Topic", exact: true }),
  ).toBeVisible({ timeout: 60_000 });
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, { timeout: 60_000 });
  await page.waitForTimeout(4_000);
  return key;
}

async function createSection(
  app: import("@playwright/test").FrameLocator,
  name: string,
) {
  await app.getByRole("button", { name: "+ Section", exact: true }).click();
  await app.getByPlaceholder("Category name").fill(name);
  await app.getByRole("button", { name: "Create", exact: true }).click();
  await expect(
    app.getByRole("heading", { name, exact: true }).first(),
  ).toBeVisible({ timeout: 60_000 });
}

async function createTopic(
  app: import("@playwright/test").FrameLocator,
  title: string,
  body: string,
  sectionName?: string,
) {
  const newTopic = app
    .getByRole("button", { name: "New Topic", exact: true })
    .first();
  await expect(newTopic).toBeVisible({ timeout: 60_000 });
  await newTopic.click();
  await expect(app.locator("#compose-topic-body")).toBeVisible({
    timeout: 30_000,
  });
  if (sectionName) {
    await app.locator("select").first().selectOption({ label: sectionName });
  }
  await app.getByPlaceholder("Add a title...", { exact: true }).fill(title);
  await app.locator("#compose-topic-body").fill(body);
  await app.getByRole("button", { name: "Send Topic", exact: true }).click();
  await expect(app.getByRole("heading", { name: title })).toBeVisible({
    timeout: 120_000,
  });
}

async function postQuickReply(
  app: import("@playwright/test").FrameLocator,
  text: string,
) {
  const input = app.getByPlaceholder("Write a quick reply…");
  await expect(input).toBeVisible({ timeout: 60_000 });
  await input.fill(text);
  await app.getByRole("button", { name: "Post", exact: true }).click();
  await expect(app.getByText(text)).toBeVisible({ timeout: 60_000 });
}

async function openModPanel(app: import("@playwright/test").FrameLocator) {
  const toggle = app.getByRole("button", { name: "Mod ▾", exact: true });
  if (await toggle.count()) {
    await toggle.click();
  }
}

async function createRoleAndInvite(
  page: import("@playwright/test").Page,
  urlBuilder: (base: string) => string,
  boardKey: string,
  roleName = "Members",
) {
  const app = page.frameLocator("iframe");
  await page.goto(`${urlBuilder(BASE)}#/forum/${boardKey}/admin/roles`);
  await app.getByRole("button", { name: "Roles & Admins", exact: true }).click();
  await app.getByPlaceholder("New role name").fill(roleName);
  await app.getByRole("button", { name: "Create", exact: true }).click();
  await expect(app.getByPlaceholder("New role name")).toHaveValue("", {
    timeout: 30_000,
  });
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, { timeout: 30_000 });
  await page.waitForTimeout(3_000);

  await page.goto(`${urlBuilder(BASE)}#/forum/${boardKey}/admin/links`);
  await app.getByRole("button", { name: "Invite links" }).click();
  const role = app.getByRole("combobox").first();
  await expect(role).toBeVisible({ timeout: 30_000 });
  await expect(role.locator("option", { hasText: roleName })).toHaveCount(1, {
    timeout: 30_000,
  });
  await role.selectOption({ label: roleName });
  await app.getByRole("button", { name: "Create link" }).click();
  const link = app.locator("input[readonly]").last();
  await expect(link).toBeVisible({ timeout: 30_000 });
  const inviteLink = await link.inputValue();
  await page.waitForTimeout(3_000);
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, { timeout: 30_000 });
  return inviteLink;
}

async function joinWithInvite(
  page: import("@playwright/test").Page,
  inviteLink: string,
  memberName: string,
  boardName: string,
) {
  const app = page.frameLocator("iframe");
  await page.goto(
    toLocalJoinUrl(inviteLink, { guest: Date.now().toString() }),
  );
  await expect(
    app.getByRole("heading", { name: "Join this forum" }),
  ).toBeVisible({ timeout: 30_000 });
  await app.getByPlaceholder("Your nickname").fill(memberName);
  await app.getByRole("button", { name: "Join" }).click();
  await expect(app.getByText(boardName).first()).toBeVisible({
    timeout: 60_000,
  });
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, { timeout: 60_000 });
  await page.waitForTimeout(6_000);
}

test.beforeAll(async ({ browser }) => {
  if (!BASE) {
    throw new Error(
      "FORA_REAL_NODE_URL must be set (e.g. http://127.0.0.1:7509/v1/contract/web/<id>/index.html)",
    );
  }
  new URL(BASE);
  const page = await browser.newPage();
  const resetUrl = new URL(BASE);
  resetUrl.searchParams.set("nav", Date.now().toString());
  resetUrl.hash = `/forum/${RESET_KEY}`;
  await page.goto(resetUrl.toString());
  const app = page.frameLocator("iframe");
  const reset = app.getByRole("button", { name: "Reset local data" });
  await expect(reset).toBeVisible({ timeout: 30_000 });
  await reset.click();
  const confirmBtn = app
    .locator(".confirm-modal")
    .getByRole("button", { name: "Reset local data" });
  await expect(confirmBtn).toBeVisible({ timeout: 10_000 });
  await confirmBtn.click();
  // The reset also stores a delegate marker that keeps the legacy delegates
  // out of the next load; without it they repopulate the old boards and their
  // invalid-signature updates slow every later test.
  await page.waitForTimeout(8_000);
  await page.close();
});

test("a member joins a sectioned board and replies", async ({ page }) => {
  test.setTimeout(300_000);
  await page.goto(`${withSections(BASE)}#/enable-sections`);
  const app = page.frameLocator("iframe");
  await expect(app.getByText(/Select or Create Forum/).first()).toBeVisible({
    timeout: 30_000,
  });
  const suffix = Date.now().toString(36);
  const boardName = `MemberSectionBoard-${suffix}`;
  const ownerName = `MemberSectionOwner-${suffix}`;
  const memberName = `MemberSectionUser-${suffix}`;
  const boardKey = await createBoard(page, boardName, ownerName);

  await createSection(app, "Member section");
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, { timeout: 30_000 });
  await page.waitForTimeout(3_000);
  await createTopic(
    app,
    "Member section topic",
    "Member section body",
    "Member section",
  );
  const topicId = await waitForTopicRoute(page);

  const inviteLink = await createRoleAndInvite(page, withSections, boardKey);
  await joinWithInvite(page, inviteLink, memberName, boardName);

  await page.goto(
    `${withSections(BASE)}#/forum/${boardKey}/topic/${topicId}`,
  );
  await expect(
    app.getByRole("heading", { name: "Member section topic" }),
  ).toBeVisible({ timeout: 60_000 });
  await postQuickReply(app, "Member section reply");
});

test("a member joins a General section topic", async ({ page }) => {
  test.setTimeout(300_000);
  await page.goto(`${withSections(BASE)}#/enable-sections`);
  const app = page.frameLocator("iframe");
  await expect(app.getByText(/Select or Create Forum/).first()).toBeVisible({
    timeout: 30_000,
  });
  const suffix = Date.now().toString(36);
  const boardName = `GeneralMemberBoard-${suffix}`;
  const ownerName = `GeneralMemberOwner-${suffix}`;
  const memberName = `GeneralMemberUser-${suffix}`;
  const boardKey = await createBoard(page, boardName, ownerName);

  await expect(
    app.getByRole("heading", { name: "General", exact: true }).first(),
  ).toBeVisible({ timeout: 30_000 });

  await createTopic(app, "General member topic", "General body", "General");
  const topicId = await waitForTopicRoute(page);

  const inviteLink = await createRoleAndInvite(page, withSections, boardKey);
  await joinWithInvite(page, inviteLink, memberName, boardName);

  await page.goto(
    `${withSections(BASE)}#/forum/${boardKey}/topic/${topicId}`,
  );
  await expect(
    app.getByRole("heading", { name: "General member topic" }),
  ).toBeVisible({ timeout: 60_000 });
});

// A role created before the topic must not break the member's topic load.
test("a member joins a topic created after a role", async ({ page }) => {
  test.setTimeout(300_000);
  await page.goto(`${withSections(BASE)}#/enable-sections`);
  const app = page.frameLocator("iframe");
  await expect(app.getByText(/Select or Create Forum/).first()).toBeVisible({
    timeout: 30_000,
  });
  const suffix = Date.now().toString(36);
  const boardName = `RoleFirstBoard-${suffix}`;
  const ownerName = `RoleFirstOwner-${suffix}`;
  const memberName = `RoleFirstUser-${suffix}`;
  const boardKey = await createBoard(page, boardName, ownerName);

  await page.goto(`${withSections(BASE)}#/forum/${boardKey}/admin/roles`);
  await app.getByRole("button", { name: "Roles & Admins", exact: true }).click();
  await app.getByPlaceholder("New role name").fill("Members");
  await app.getByRole("button", { name: "Create", exact: true }).click();
  await expect(app.getByPlaceholder("New role name")).toHaveValue("", {
    timeout: 30_000,
  });
  await page.waitForTimeout(3_000);

  await page.goto(`${withSections(BASE)}#/forum/${boardKey}`);
  await createTopic(app, "Role first topic", "Role first body");
  const topicId = await waitForTopicRoute(page);
  // Reload the topic's own URL. The shell mirrors the app route into the
  // address bar asynchronously, so an immediate `page.reload()` can race it
  // and reopen the board page instead.
  await page.goto(`${withSections(BASE)}#/forum/${boardKey}/topic/${topicId}`);
  await expect(
    app.getByRole("heading", { name: "Role first topic" }),
  ).toBeVisible({ timeout: 30_000 });

  await page.goto(`${withSections(BASE)}#/forum/${boardKey}/admin/links`);
  await app.getByRole("button", { name: "Invite links" }).click();
  const role = app.getByRole("combobox").first();
  await expect(role.locator("option", { hasText: "Members" })).toHaveCount(1, {
    timeout: 30_000,
  });
  await role.selectOption({ label: "Members" });
  await app.getByRole("button", { name: "Create link" }).click();
  const link = app.locator("input[readonly]").last();
  await expect(link).toBeVisible({ timeout: 30_000 });
  const inviteLink = await link.inputValue();
  await page.waitForTimeout(3_000);

  await joinWithInvite(page, inviteLink, memberName, boardName);

  await page.goto(
    `${withSections(BASE)}#/forum/${boardKey}/topic/${topicId}`,
  );
  await page.waitForTimeout(6_000);
  await expect(
    app.getByRole("heading", { name: "Role first topic" }),
  ).toBeVisible({ timeout: 60_000 });
});

test("a sectioned board creates a child index contract", async ({ page }) => {
  test.setTimeout(240_000);
  await page.goto(`${withSections(BASE)}#/enable-sections`);
  const app = page.frameLocator("iframe");
  await expect(app.getByText(/Select or Create Forum/).first()).toBeVisible({
    timeout: 30_000,
  });
  const suffix = Date.now().toString(36);
  const boardKey = await createBoard(
    page,
    `SectionBoard-${suffix}`,
    `SectionOwner-${suffix}`,
  );

  await createSection(app, "Shard section");

  // The topic and its activity live in the section child, not the parent.
  await createTopic(app, "Section topic", "Section body", "Shard section");
  const topicId = await waitForTopicRoute(page);
  await postQuickReply(app, "Section reply");

  await page.goto(`${withSections(BASE)}#/forum/${boardKey}`);
  await expect(app.getByText("Section topic")).toBeVisible({ timeout: 60_000 });
  await page.goto(
    `${withSections(BASE)}#/forum/${boardKey}/topic/${topicId}`,
  );
  await expect(app.getByText("Section reply")).toBeVisible({ timeout: 60_000 });

  await page.goto(`${withSections(BASE)}#/forum/${boardKey}/search`);
  await app.getByPlaceholder("Search titles and previews").fill("Section topic");
  await expect(app.getByText("Section topic")).toBeVisible({ timeout: 30_000 });

  // Move the topic from Shard section to another section.
  await page.goto(`${withSections(BASE)}#/forum/${boardKey}`);
  await createSection(app, "Target section");
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, { timeout: 30_000 });
  await page.waitForTimeout(3_000);
  await page.goto(
    `${withSections(BASE)}#/forum/${boardKey}/topic/${topicId}`,
  );
  await openModPanel(app);
  const moveSelect = app
    .locator("select")
    .filter({ has: app.locator("option", { hasText: "Target section" }) })
    .first();
  await moveSelect.selectOption({ label: "Target section" });
  await app.getByRole("button", { name: "Move", exact: true }).click();
  await page.waitForTimeout(4_000);
  await expect(
    app.locator("span", { hasText: "Target section" }).first(),
  ).toBeVisible({ timeout: 60_000 });
  await page.goto(
    `${withSections(BASE)}#/forum/${boardKey}/topic/${topicId}`,
  );
  await expect(
    app.locator("span", { hasText: "Target section" }).first(),
  ).toBeVisible({ timeout: 60_000 });

  // A second topic in Shard can merge into the moved topic in Target.
  await page.goto(`${withSections(BASE)}#/forum/${boardKey}`);
  await createTopic(
    app,
    "Merge source",
    "Cross-section merge",
    "Shard section",
  );
  const mergeSourceId = await waitForTopicRoute(page);
  await openModPanel(app);
  const mergeSelect = app
    .locator("select")
    .filter({ has: app.locator(`option[value="${topicId}"]`) })
    .first();
  await mergeSelect.selectOption(topicId);
  await app.getByRole("button", { name: "Merge", exact: true }).click();
  await page.waitForTimeout(4_000);
  await expect(app.getByText(/Merged into/)).toBeVisible({ timeout: 60_000 });
  await page.goto(
    `${withSections(BASE)}#/forum/${boardKey}/topic/${mergeSourceId}`,
  );
  await expect(app.getByText(/Merged into/)).toBeVisible({ timeout: 60_000 });
});

test("a topic and its replies live in a separate contract", async ({ page }) => {
  test.setTimeout(240_000);
  await gotoRoot(page);
  const app = page.frameLocator("iframe");
  const boardKey = await createBoard(page);

  await createSection(app, "Announcements");
  await createTopic(
    app,
    "Hello topics",
    "The forum keeps only the title and the index.",
    "Announcements",
  );

  await expect(
    app.locator("span").filter({ hasText: "Announcements" }).first(),
  ).toBeVisible({ timeout: 30_000 });
  await expect(
    app.getByText("The forum keeps only the title and the index."),
  ).toBeVisible({ timeout: 30_000 });

  const topicId = await waitForTopicRoute(page);

  await postQuickReply(app, "First reply");
  // Let the board activity hint reach the delegate and the network before the
  // page is reloaded.
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, { timeout: 30_000 });
  await page.waitForTimeout(3_000);

  // Reload the topic by id: the reply must come back from the topic contract.
  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/topic/${topicId}`);
  await expect(app.getByText("Hello topics")).toBeVisible({ timeout: 60_000 });
  await expect(app.getByText("First reply")).toBeVisible({ timeout: 60_000 });

  // A reply draft is stored with the board and comes back after a reload.
  await app
    .getByPlaceholder("Write a quick reply…")
    .fill("A draft that survives");
  await page.waitForTimeout(4_000);
  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/topic/${topicId}`);
  await expect(app.getByPlaceholder("Write a quick reply…")).toHaveValue(
    "A draft that survives",
    { timeout: 60_000 },
  );

  // The board index shows the activity hint.
  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}`);
  await expect(app.getByText("Hello topics")).toBeVisible({ timeout: 60_000 });
  await expect(app.getByText(/1 repl(y|ies)/)).toBeVisible({ timeout: 60_000 });

  // Author edits the topic and the reply; both survive a reload.
  await page.goto(
    `${withTopics(BASE)}#/forum/${boardKey}/topic/${topicId}`,
  );
  await expect(app.getByText("Hello topics")).toBeVisible({ timeout: 60_000 });
  await app
    .locator("article")
    .first()
    .getByRole("button", { name: "Edit", exact: true })
    .and(app.locator(":visible"))
    .first()
    .click();
  await app.getByPlaceholder("Topic title").fill("Hello topics edited");
  await app.getByPlaceholder("Topic body").fill("Edited topic body");
  await app.getByRole("button", { name: "Save topic", exact: true }).click();
  await expect(app.getByText("Hello topics edited")).toBeVisible({
    timeout: 30_000,
  });
  await expect(app.getByText("Edited topic body")).toBeVisible({
    timeout: 30_000,
  });

  await app
    .locator("article")
    .nth(1)
    .getByRole("button", { name: "Edit", exact: true })
    .and(app.locator(":visible"))
    .first()
    .click();
  await app.getByPlaceholder("Edit reply").fill("First reply edited");
  await app.getByRole("button", { name: "Save reply", exact: true }).click();
  await expect(app.getByText("First reply edited")).toBeVisible({
    timeout: 30_000,
  });
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, { timeout: 30_000 });
  await page.waitForTimeout(3_000);

  await page.goto(
    `${withTopics(BASE)}#/forum/${boardKey}/topic/${topicId}`,
  );
  await expect(app.getByText("Hello topics edited")).toBeVisible({
    timeout: 60_000,
  });
  await expect(app.getByText("Edited topic body")).toBeVisible({
    timeout: 60_000,
  });
  await expect(app.getByText("First reply edited")).toBeVisible({
    timeout: 60_000,
  });

  // Owner moderation: pin and close are reflected in both contracts.
  await page.goto(
    `${withTopics(BASE)}#/forum/${boardKey}/topic/${topicId}`,
  );
  await expect(app.getByText("Hello topics edited")).toBeVisible({
    timeout: 60_000,
  });
  await openModPanel(app);
  await app.getByRole("button", { name: "Pin", exact: true }).click();
  await expect(app.getByText("Pinned", { exact: true })).toBeVisible({
    timeout: 30_000,
  });
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, { timeout: 30_000 });
  await page.waitForTimeout(2_000);
  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}`);
  await expect(app.locator('span[title="Pinned"]').first()).toBeVisible({
    timeout: 60_000,
  });

  await page.goto(
    `${withTopics(BASE)}#/forum/${boardKey}/topic/${topicId}`,
  );
  await expect(app.getByText("Hello topics edited")).toBeVisible({
    timeout: 60_000,
  });
  await openModPanel(app);
  await app.getByRole("button", { name: "Close", exact: true }).click();
  await expect(app.getByText("Closed", { exact: true })).toBeVisible({
    timeout: 30_000,
  });
  await expect(app.getByPlaceholder("Write a quick reply…")).toHaveCount(0, {
    timeout: 30_000,
  });

  // Hide removes the topic from the index.
  await app.getByRole("button", { name: "Hide", exact: true }).click();
  await expect(app.getByText("Hidden", { exact: true })).toBeVisible({
    timeout: 30_000,
  });
  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}`);
  await expect(app.getByText("Hello topics")).toHaveCount(0, {
    timeout: 60_000,
  });
});

test("a private topic keeps its text sealed", async ({ page }) => {
  test.setTimeout(240_000);
  await gotoRoot(page);
  const app = page.frameLocator("iframe");
  const boardKey = await createBoard(page, "PrivateTopics", "PrivateOwner", true);

  await createTopic(
    app,
    "Sealed topic",
    "This text must stay encrypted in the contract.",
  );

  const topicId = await waitForTopicRoute(page);

  await postQuickReply(app, "Sealed reply");

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/topic/${topicId}`);
  await expect(app.getByText("Sealed topic")).toBeVisible({ timeout: 60_000 });
  await expect(
    app.getByText("This text must stay encrypted in the contract."),
  ).toBeVisible({ timeout: 60_000 });
  await expect(app.getByText("Sealed reply")).toBeVisible({ timeout: 60_000 });
});

test("a board member can create a topic", async ({ page }) => {
  test.setTimeout(300_000);
  await gotoRoot(page);
  const app = page.frameLocator("iframe");
  const boardKey = await createBoard(page, "MemberTopics", "MemberOwner");

  // A role is needed so the invite link has something to grant.
  const inviteLink = await createRoleAndInvite(page, withTopics, boardKey);
  await joinWithInvite(page, inviteLink, "TopicMember", "MemberTopics");

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}`);
  await expect(
    app.getByRole("button", { name: "New Topic", exact: true }),
  ).toBeVisible({ timeout: 60_000 });
  // New topic boards are section-sharded by default: the member starts with
  // the default General section.
  await expect(
    app.getByRole("heading", { name: "General", exact: true }).first(),
  ).toBeVisible({ timeout: 30_000 });
  await createTopic(
    app,
    "Member topic",
    "Written by an invited member, not the owner.",
    "General",
  );
  await expect(
    app.getByText("Written by an invited member, not the owner."),
  ).toBeVisible({ timeout: 60_000 });
  await expect(
    app.locator("span", { hasText: "General" }).first(),
  ).toBeVisible({ timeout: 30_000 });
});

test("the owner approves a pending reply", async ({ page }) => {
  test.setTimeout(300_000);
  await gotoRoot(page);
  const app = page.frameLocator("iframe");
  const suffix = Date.now().toString(36);
  const boardName = `ApprovalBoard-${suffix}`;
  const ownerName = `ApprovalOwner-${suffix}`;
  const memberName = `ApprovalMember-${suffix}`;
  const boardKey = await createBoard(page, boardName, ownerName);

  // Turn the approval queue on before creating the topic, so the topic policy
  // carries approval_required.
  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/admin/moderation`);
  await app.getByRole("button", { name: "Moderation" }).click();
  await app.getByRole("button", { name: "Approval queue is off" }).click();
  await expect(
    app.getByRole("button", { name: "Approval queue is on" }),
  ).toBeVisible({ timeout: 30_000 });
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, { timeout: 30_000 });
  await page.waitForTimeout(2_000);

  // Create the role before the topic so the topic's authority snapshot knows
  // the role that the invite link will grant.
  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/admin/roles`);
  await app.getByRole("button", { name: "Roles & Admins", exact: true }).click();
  await app.getByPlaceholder("New role name").fill("Members");
  await app.getByRole("button", { name: "Create", exact: true }).click();
  await expect(app.getByPlaceholder("New role name")).toHaveValue("", {
    timeout: 30_000,
  });
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, { timeout: 30_000 });
  await page.waitForTimeout(3_000);

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}`);
  await createTopic(app, "Approval topic", "Only approved replies are visible.");
  const topicId = await waitForTopicRoute(page);

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/admin/links`);
  await app.getByRole("button", { name: "Invite links" }).click();
  const role = app.getByRole("combobox").first();
  await expect(role).toBeVisible({ timeout: 30_000 });
  await expect(role.locator("option", { hasText: "Members" })).toHaveCount(1, {
    timeout: 30_000,
  });
  await role.selectOption({ label: "Members" });
  await app.getByRole("button", { name: "Create link" }).click();
  const link = app.locator("input[readonly]").last();
  await expect(link).toBeVisible({ timeout: 30_000 });
  const inviteLink = await link.inputValue();
  await page.waitForTimeout(3_000);

  // The invited member posts a reply, which waits for approval. The same
  // client still holds the owner key, so it can approve from the same page.
  await joinWithInvite(page, inviteLink, memberName, boardName);

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/topic/${topicId}`);
  await expect(app.getByText("Approval topic")).toBeVisible({ timeout: 60_000 });
  await postQuickReply(app, "Pending reply");
  await expect(app.getByText("Pending approval")).toBeVisible({
    timeout: 30_000,
  });

  // Switch back to the owner identity so moderation controls are visible.
  await switchProfile(page, ownerName);
  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/topic/${topicId}`);
  await expect(app.getByText("Pending reply")).toBeVisible({ timeout: 30_000 });

  await app
    .getByRole("button", { name: "Approve", exact: true })
    .and(app.locator(":visible"))
    .last()
    .click();
  await expect(app.getByText("Pending approval")).toHaveCount(0, {
    timeout: 30_000,
  });
  await expect(app.getByText("Pending reply")).toBeVisible({ timeout: 30_000 });
});

test("a ban propagates to an existing topic", async ({ page }) => {
  test.setTimeout(300_000);
  await gotoRoot(page);
  const app = page.frameLocator("iframe");
  const suffix = Date.now().toString(36);
  const boardName = `BanBoard-${suffix}`;
  const ownerName = `BanOwner-${suffix}`;
  const memberName = `BanMember-${suffix}`;
  const boardKey = await createBoard(page, boardName, ownerName);

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/admin/roles`);
  await app.getByRole("button", { name: "Roles & Admins", exact: true }).click();
  await app.getByPlaceholder("New role name").fill("Members");
  await app.getByRole("button", { name: "Create", exact: true }).click();
  await expect(app.getByPlaceholder("New role name")).toHaveValue("", {
    timeout: 30_000,
  });
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, { timeout: 30_000 });
  await page.waitForTimeout(3_000);

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}`);
  await createTopic(
    app,
    "Ban topic",
    "A topic that outlives its author's access.",
  );
  const topicId = await waitForTopicRoute(page);

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/admin/links`);
  await app.getByRole("button", { name: "Invite links" }).click();
  const role = app.getByRole("combobox").first();
  await expect(role).toBeVisible({ timeout: 30_000 });
  await expect(role.locator("option", { hasText: "Members" })).toHaveCount(1, {
    timeout: 30_000,
  });
  await role.selectOption({ label: "Members" });
  await app.getByRole("button", { name: "Create link" }).click();
  const link = app.locator("input[readonly]").last();
  await expect(link).toBeVisible({ timeout: 30_000 });
  const inviteLink = await link.inputValue();
  await page.waitForTimeout(3_000);

  await joinWithInvite(page, inviteLink, memberName, boardName);

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/topic/${topicId}`);
  await expect(app.getByText("Ban topic")).toBeVisible({ timeout: 60_000 });
  await postQuickReply(app, "Before the ban");

  // Ban from the owner profile via Members -> Member options -> Ban user,
  // then verify the propagated authority on the topic.
  await switchProfile(page, ownerName);
  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/members`);
  const memberRow = app.locator("li").filter({ hasText: memberName }).first();
  await expect(memberRow).toBeVisible({ timeout: 30_000 });
  await memberRow.getByRole("button", { name: "Member options" }).click();
  await memberRow.getByRole("button", { name: "Ban user" }).click();
  const banDialog = app.getByRole("dialog");
  await expect(
    banDialog.getByRole("heading", { name: "Confirm Ban" }),
  ).toBeVisible({ timeout: 10_000 });
  await banDialog.getByRole("button", { name: "OK", exact: true }).click();
  await expect(app.getByText("Member banned.")).toBeVisible({ timeout: 30_000 });
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, { timeout: 30_000 });
  // The ban reaches the board first and the topic contracts through the
  // authority propagation pass; give that pass time before reopening.
  await page.waitForTimeout(10_000);

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/topic/${topicId}`);
  await expect(
    app
      .locator("article")
      .nth(1)
      .getByText("Banned", { exact: true })
      .and(app.locator(":visible"))
      .first(),
  ).toBeVisible({ timeout: 60_000 });
});

async function switchProfile(
  page: import("@playwright/test").Page,
  name: string,
) {
  const app = page.frameLocator("iframe");
  if (!(await app.locator(".device-drawer").count())) {
    await app.getByRole("button", { name: "Open identities" }).click();
  }
  const drawer = app.locator(".device-drawer");
  await drawer.waitFor({ timeout: 15_000 });
  const row = drawer
    .locator(".profile-row")
    .filter({ has: app.getByText(name, { exact: true }) })
    .first();
  await expect(row).toBeVisible({ timeout: 30_000 });
  const use = row.getByRole("button", { name: "Use on this forum" });
  if (await use.count()) {
    await use.click();
    await expect(app.getByText("Identity switched.")).toBeVisible({
      timeout: 60_000,
    });
  }
  if (await drawer.count()) {
    await drawer.getByRole("button", { name: "Close" }).first().click().catch(() => {});
  }
}

test("reactions and polls survive a reload", async ({ page }) => {
  test.setTimeout(300_000);
  await gotoRoot(page);
  const app = page.frameLocator("iframe");
  const suffix = Date.now().toString(36);
  const boardName = `PollBoard-${suffix}`;
  const boardKey = await createBoard(page, boardName, `PollOwner-${suffix}`);

  const inviteLink = await createRoleAndInvite(page, withTopics, boardKey);

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}`);
  await createTopic(
    app,
    "Poll and reactions",
    "A topic with a reaction and a poll.",
  );
  const topicId = await waitForTopicRoute(page);

  // Create a poll reply via the full reply composer and vote on it.
  await app.getByRole("button", { name: "Reply", exact: true }).first().click();
  await expect(app.locator("#topic-reply-input")).toBeVisible({
    timeout: 30_000,
  });
  await app.getByRole("button", { name: /\+ Additional Options/ }).click();
  await app
    .getByRole("checkbox", { name: "Create a poll instead of a text reply" })
    .check();
  await app.getByPlaceholder("Poll question", { exact: true }).fill("Best option?");
  await app.getByPlaceholder("Option 1", { exact: true }).fill("Alpha");
  await app.getByPlaceholder("Option 2", { exact: true }).fill("Beta");
  await app.getByRole("button", { name: "Create poll", exact: true }).click();
  await expect(app.getByText("Best option?")).toBeVisible({ timeout: 60_000 });
  await app.getByRole("button", { name: /Alpha/ }).click();
  await expect(app.getByRole("button", { name: /Alpha.*1/ })).toBeVisible({
    timeout: 30_000,
  });

  // Reaction buttons are hidden on your own posts; join as a second member
  // to react to the owner's topic.
  await joinWithInvite(page, inviteLink, `PollVoter-${suffix}`, boardName);
  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/topic/${topicId}`);
  await expect(app.getByText("Best option?")).toBeVisible({ timeout: 60_000 });
  await app.getByRole("button", { name: "Add reaction", exact: true }).first().click();
  await app.getByRole("button", { name: /👍/ }).first().click();
  await expect(app.getByRole("button", { name: /👍.*1/ })).toBeVisible({
    timeout: 30_000,
  });

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/topic/${topicId}`);
  await expect(app.getByRole("button", { name: /👍.*1/ })).toBeVisible({
    timeout: 60_000,
  });
  await expect(app.getByText("Best option?")).toBeVisible({ timeout: 60_000 });
  await expect(app.getByRole("button", { name: /Alpha.*1/ })).toBeVisible({
    timeout: 60_000,
  });
});

test("move, merge and split keep the index consistent", async ({ page }) => {
  test.setTimeout(300_000);
  await gotoRoot(page);
  const app = page.frameLocator("iframe");
  const boardKey = await createBoard(page, "StructureBoard", "StructureOwner");

  await createSection(app, "News");

  await createTopic(app, "Move me", "Source topic");
  const moveTopicId = await waitForTopicRoute(page);

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}`);
  await createTopic(app, "Destination", "Destination topic");
  const destinationTopicId = await waitForTopicRoute(page);

  // Move the first topic to News from its owner controls.
  await page.goto(
    `${withTopics(BASE)}#/forum/${boardKey}/topic/${moveTopicId}`,
  );
  await expect(app.getByRole("heading", { name: "Move me" })).toBeVisible({
    timeout: 60_000,
  });
  await openModPanel(app);
  const moveSelect = app
    .locator("select")
    .filter({ has: app.locator("option", { hasText: "News" }) })
    .first();
  const newsValue = await moveSelect
    .locator("option", { hasText: "News" })
    .first()
    .getAttribute("value");
  await moveSelect.selectOption(newsValue!);
  await app.getByRole("button", { name: "Move", exact: true }).click();
  await expect(
    app.locator("span").filter({ hasText: "News" }).first(),
  ).toBeVisible({ timeout: 30_000 });
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, { timeout: 30_000 });
  await page.waitForTimeout(6_000);

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}`);
  const moveRow = app
    .locator("div.bg-panel")
    .filter({ has: app.getByText("Move me", { exact: true }) })
    .first();
  await expect(moveRow).toContainText("News", { timeout: 60_000 });

  // Merge the moved topic into Destination.
  await page.goto(
    `${withTopics(BASE)}#/forum/${boardKey}/topic/${moveTopicId}`,
  );
  await openModPanel(app);
  const mergeSelect = app
    .locator("select")
    .filter({ has: app.locator(`option[value="${destinationTopicId}"]`) })
    .first();
  await mergeSelect.selectOption(destinationTopicId);
  await app.getByRole("button", { name: "Merge", exact: true }).click();
  await expect(app.getByText(/Merged into/)).toBeVisible({ timeout: 30_000 });

  // Split a reply in Destination into a new topic.
  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}`);
  await app.getByText("Destination", { exact: true }).first().click();
  await expect(app.getByText("Destination topic")).toBeVisible({
    timeout: 60_000,
  });
  await postQuickReply(app, "Reply to split");
  await app
    .getByRole("button", { name: "Split", exact: true })
    .and(app.locator(":visible"))
    .first()
    .click();
  const splitModal = app.locator(".confirm-modal");
  await expect(splitModal).toBeVisible({ timeout: 10_000 });
  await splitModal.locator("#confirm-modal-input").fill("Split topic");
  await splitModal.getByRole("button", { name: "Split", exact: true }).click();
  await expect(app.getByRole("heading", { name: "Split topic" })).toBeVisible({
    timeout: 60_000,
  });
  await expect(app.getByText("Reply to split")).toBeVisible({
    timeout: 60_000,
  });
});

test("a long topic continues in a new part", async ({ page }) => {
  test.setTimeout(300_000);
  await gotoRoot(page);
  const app = page.frameLocator("iframe");
  const boardKey = await createBoard(page, "ContinueBoard", "ContinueOwner");

  await createTopic(app, "Long topic", "First part");
  const topicId = await waitForTopicRoute(page);

  await openModPanel(app);
  await app.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(app.getByText(/Part 2\./)).toBeVisible({ timeout: 60_000 });
  await postQuickReply(app, "Second part reply");
  await expect(app.getByText(/Syncing\./)).toHaveCount(0, { timeout: 30_000 });
  await page.waitForTimeout(3_000);

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/topic/${topicId}`);
  await expect(app.getByText(/Part 2\./)).toBeVisible({ timeout: 60_000 });
  await expect(app.getByText("Second part reply")).toBeVisible({
    timeout: 60_000,
  });

  // The earlier part can be loaded read-only from the same topic page.
  await app.getByRole("button", { name: "Load earlier posts" }).click();
  await expect(
    app.getByRole("heading", { name: "Part 1", exact: true }),
  ).toBeVisible({
    timeout: 60_000,
  });
});

test("a topic report reaches the moderation queue", async ({ page }) => {
  test.setTimeout(300_000);
  await gotoRoot(page);
  const app = page.frameLocator("iframe");
  const boardKey = await createBoard(page, "ReportBoard", "ReportOwner");

  await createTopic(app, "Report me", "Reportable topic");

  await app
    .getByRole("button", { name: "Report topic", exact: true })
    .first()
    .click();
  const reportModal = app.locator(".confirm-modal");
  await expect(reportModal).toBeVisible({ timeout: 10_000 });
  await reportModal.locator("#confirm-modal-input").fill("Spam report");
  await reportModal
    .getByRole("button", { name: "Report", exact: true })
    .click();
  await page.waitForTimeout(3_000);

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/admin/moderation`);
  await app.getByRole("button", { name: "Moderation" }).click();
  await expect(app.getByText("Topic reports (1)")).toBeVisible({
    timeout: 30_000,
  });
  await expect(app.getByText("Spam report")).toBeVisible({ timeout: 30_000 });
  await app.getByRole("button", { name: "Resolve", exact: true }).click();
  await expect(app.getByText("Topic reports (0)")).toBeVisible({
    timeout: 30_000,
  });
});

test("a sectioned report reaches the moderation queue", async ({ page }) => {
  test.setTimeout(300_000);
  await page.goto(`${withSections(BASE)}#/enable-sections`);
  const app = page.frameLocator("iframe");
  await expect(app.getByText(/Select or Create Forum/).first()).toBeVisible({
    timeout: 30_000,
  });
  const suffix = Date.now().toString(36);
  const boardName = `SectionReportBoard-${suffix}`;
  const boardKey = await createBoard(
    page,
    boardName,
    `SectionReportOwner-${suffix}`,
  );

  await createSection(app, "Report section");
  await page.waitForTimeout(3_000);
  await createTopic(
    app,
    "Section report me",
    "Section reportable",
    "Report section",
  );

  await app
    .getByRole("button", { name: "Report topic", exact: true })
    .first()
    .click();
  const reportModal = app.locator(".confirm-modal");
  await expect(reportModal).toBeVisible({ timeout: 10_000 });
  await reportModal.locator("#confirm-modal-input").fill("Spam report");
  await reportModal
    .getByRole("button", { name: "Report", exact: true })
    .click();
  await page.waitForTimeout(4_000);

  await page.goto(`${withSections(BASE)}#/forum/${boardKey}/admin/moderation`);
  await app.getByRole("button", { name: "Moderation" }).click();
  await expect(app.getByText("Topic reports (1)")).toBeVisible({
    timeout: 30_000,
  });
  await expect(app.getByText("Spam report")).toBeVisible({ timeout: 30_000 });
});

test("a full section index spills into a second page", async ({ page }) => {
  test.setTimeout(360_000);
  const pageSize = 3;
  // Keep one document URL for the whole test: the shell does not forward the
  // outer query to the app iframe, so the page size comes from the route and
  // must survive the hash-only navigations between topics. Run the route
  // inside the loaded app instead of relying on the initial hash delivery.
  const url = withPagedSections(BASE, pageSize);
  await page.goto(`${url}#/`);
  const app = page.frameLocator("iframe");
  await expect(app.getByText(/Select or Create Forum/).first()).toBeVisible({
    timeout: 30_000,
  });
  const frame = await appFrame(page);
  await frame.evaluate((route) => {
    location.hash = route;
  }, `#/enable-sections/${pageSize}`);
  await expect
    .poll(
      () => frame.evaluate(() => document.documentElement.dataset.topicPageSize),
      { timeout: 30_000 },
    )
    .toBe(pageSize.toString());
  await expect(app.getByText(/Select or Create Forum/).first()).toBeVisible({
    timeout: 30_000,
  });
  const suffix = Date.now().toString(36);
  const boardKey = await createBoard(
    page,
    `PagedBoard-${suffix}`,
    `PagedOwner-${suffix}`,
  );

  await createSection(app, "Paged section");

  // The shell only mirrors the app hash outward, so navigate inside the app to
  // keep the page-size setting and the loaded section pages alive.
  const gotoBoard = async () => {
    // Resolve the frame each time: a reload replaces the iframe.
    const current = await appFrame(page);
    await current.evaluate((hash) => {
      location.hash = hash;
    }, `#/forum/${boardKey}`);
  };

  // The first page holds `pageSize` topics. The next one creates page 1.
  const titles: string[] = [];
  for (let index = 1; index <= pageSize + 2; index += 1) {
    const title = `Paged topic ${index}`;
    titles.push(title);
    await gotoBoard();
    // The board also has its default General section; always target the
    // section under test so the page split happens where the test looks.
    await createTopic(
      app,
      title,
      `Body of paged topic ${index}`,
      "Paged section",
    );
    await waitForTopicRoute(page);
  }

  await gotoBoard();
  for (const title of titles) {
    await expect(app.getByText(title, { exact: true })).toBeVisible({
      timeout: 90_000,
    });
  }

  // Drop the cached page states so the reload uses the network path.
  const clearing = await appFrame(page);
  await clearing.evaluate(() => {
    location.hash = "#/test-clear-section-pages";
  });
  await expect
    .poll(
      () =>
        clearing.evaluate(
          () => document.documentElement.dataset.sectionPagesCleared,
        ),
      { timeout: 30_000 },
    )
    .toBe("1");

  // A reload loads only page 0; older pages wait for "Load older topics".
  await page.goto(`${url}#/forum/${boardKey}`);
  await page.reload();
  for (const title of titles.slice(0, pageSize)) {
    await expect(app.getByText(title, { exact: true })).toBeVisible({
      timeout: 90_000,
    });
  }
  await expect(
    app.getByText(titles[pageSize], { exact: true }),
  ).toHaveCount(0);
  const loadOlder = app.getByRole("button", { name: "Load older topics" });
  await expect(loadOlder).toBeVisible({ timeout: 60_000 });
  await loadOlder.click();
  for (const title of titles.slice(pageSize)) {
    await expect(app.getByText(title, { exact: true })).toBeVisible({
      timeout: 90_000,
    });
  }

  // The reloaded client defaults to 200, but the manifest signs 3: the next
  // two topics fill page 1 and then create page 2.
  const createPaged = async (title: string) => {
    await gotoBoard();
    await createTopic(app, title, `Body of ${title}`, "Paged section");
  };
  await createPaged("Paged topic six");
  await createPaged("Paged topic seven");
  await gotoBoard();
  await expect(
    app.getByText("Paged topic seven", { exact: true }),
  ).toBeVisible({ timeout: 90_000 });
});

test("the index search finds a topic by title and preview", async ({ page }) => {
  test.setTimeout(300_000);
  await gotoRoot(page);
  const app = page.frameLocator("iframe");
  const boardKey = await createBoard(page, "SearchBoard", "SearchOwner");

  await createTopic(
    app,
    "Searchable title",
    "Preview needles are indexed too.",
  );

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/search`);
  await app.getByPlaceholder("Search titles and previews").fill("Searchable");
  await expect(app.getByText("Searchable title")).toBeVisible({ timeout: 30_000 });
  await app.getByText("Searchable title").click();
  await expect(
    app.getByRole("heading", { name: "Searchable title" }),
  ).toBeVisible({
    timeout: 60_000,
  });

  await page.goto(`${withTopics(BASE)}#/forum/${boardKey}/search`);
  await app.getByPlaceholder("Search titles and previews").fill("needles");
  await expect(app.getByText("Searchable title")).toBeVisible({ timeout: 30_000 });
});
