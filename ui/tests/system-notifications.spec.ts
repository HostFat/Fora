import { expect, test } from "@playwright/test";
import { openBoard } from "./helpers";

test("an OS notification is created when permission is granted", async ({
  page,
}) => {
  await page.addInitScript(() => {
    window.__notifications = [];
    class FakeNotification {
      static permission = "granted";
      static requestPermission = async () => "granted";
      onclick: (() => void) | null = null;
      constructor(title: string, options?: { body?: string; tag?: string }) {
        window.__notifications.push({
          title,
          body: options?.body,
          tag: options?.tag,
          instance: this,
        });
      }
      close() {}
    }
    (window as unknown as { Notification: typeof FakeNotification }).Notification =
      FakeNotification;
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      get: () => "hidden",
    });
  });

  await openBoard(page, "Team Chat Forum");
  await page.waitForFunction(() => Boolean(window.__foraTest));
  await page.evaluate(() =>
    window.__foraTest.notify("Fora test", "A new reply arrived"),
  );

  await expect
    .poll(() => page.evaluate(() => window.__notifications.length))
    .toBeGreaterThan(0);
  const notification = await page.evaluate(() => window.__notifications[0]);
  expect(notification.title).toBe("Fora test");
  expect(notification.body).toBe("A new reply arrived");
});

test("clicking the notification opens the target post", async ({ page }) => {
  await page.addInitScript(() => {
    window.__notifications = [];
    class FakeNotification {
      static permission = "granted";
      static requestPermission = async () => "granted";
      onclick: (() => void) | null = null;
      constructor(title: string, options?: { body?: string; tag?: string }) {
        window.__notifications.push({
          title,
          body: options?.body,
          tag: options?.tag,
          instance: this,
        });
      }
      close() {}
    }
    (window as unknown as { Notification: typeof FakeNotification }).Notification =
      FakeNotification;
  });

  await openBoard(page, "Team Chat Forum");
  await page.waitForFunction(() => Boolean(window.__foraTest));
  await page.evaluate(() =>
    window.__foraTest.notify("Open this", "The target post"),
  );

  await page
    .evaluate(() => window.__notifications[0].instance.onclick?.())
    .catch(() => {
      // The callback reloads the frame, which destroys the JS context.
    });

  await page.waitForURL(/forum\/test-forum\/post\/test-post/, {
    timeout: 10_000,
  });
});
