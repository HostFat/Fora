import { expect, Page } from "@playwright/test";

export async function openApp(page: Page) {
  await page.goto("/", { waitUntil: "domcontentloaded" });
  await expect(
    page.getByText("Select or Create Board", { exact: true }),
  ).toBeVisible({ timeout: 30_000 });
}

/** Open a board from the selector. The fixture board names are stable. */
export async function openBoard(page: Page, name: string) {
  await openApp(page);
  await page.getByText("Select or Create Board", { exact: true }).click();
  const item = page.getByRole("button", { name, exact: true });
  await expect(item).toBeVisible({ timeout: 10_000 });
  await item.click();
  await expect(page.getByText(name, { exact: true }).first()).toBeVisible({
    timeout: 20_000,
  });
  await expect(page.getByText("Loading board…", { exact: true })).toHaveCount(0);
}

/** Open a board, select a section card, and open the New Topic composer modal. */
export async function openSectionComposer(
  page: Page,
  board: string,
  section: string,
) {
  await openBoard(page, board);
  const sectionCard = page
    .getByRole("button", { name: new RegExp(`^${section}\\b`) })
    .first();
  await expect(sectionCard).toBeVisible({ timeout: 10_000 });
  await sectionCard.click();
  const newTopicBtn = page.getByRole("button", {
    name: "New Topic",
    exact: true,
  });
  await expect(newTopicBtn).toBeVisible({ timeout: 10_000 });
  await newTopicBtn.click();
  await expect(page.locator("#compose-topic-body")).toBeVisible({
    timeout: 10_000,
  });
}

/** Open the mobile top-right account and board navigation menu. */
export async function openMobileMenu(page: Page) {
  await page.getByRole("button", { name: "Account and board menu" }).click();
}

/** Open the "This device" drawer (desktop slide-over or mobile inline view). */
export async function openDeviceDrawer(page: Page, isMobile: boolean) {
  if (isMobile) {
    await openMobileMenu(page);
    await page.getByRole("button", { name: /Identities/ }).click();
    const drawer = page
      .locator("div.md\\:hidden")
      .filter({
        has: page.getByRole("heading", { name: "This device", exact: true }),
      })
      .first();
    await expect(drawer).toBeVisible({ timeout: 10_000 });
    return drawer;
  }
  await page.getByRole("button", { name: "Open identities" }).click();
  const drawer = page.locator(".device-drawer");
  await expect(drawer).toBeVisible({ timeout: 10_000 });
  return drawer;
}

/** Close the "This device" drawer on desktop or mobile. */
export async function closeDeviceDrawer(
  drawer: ReturnType<Page["locator"]>,
  isMobile: boolean,
) {
  if (isMobile) {
    await drawer.getByTitle("Back to board").click();
  } else {
    await drawer.getByRole("button", { name: "Close" }).click();
  }
}
