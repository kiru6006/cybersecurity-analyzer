import { expect, test, type Page } from "@playwright/test";
import axe from "axe-core";


async function assertWcagAa(page: Page, context: string) {
  await page.addScriptTag({ content: axe.source });
  const violations = await page.evaluate(async () => {
    const result = await (globalThis as typeof globalThis & { axe: typeof axe }).axe.run(document, {
      runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"] },
    });
    return result.violations.map((violation) => ({
      id: violation.id,
      impact: violation.impact,
      description: violation.description,
      targets: violation.nodes.map((node) => node.target.join(" ")),
    }));
  });
  expect(violations, `${context}: ${JSON.stringify(violations, null, 2)}`).toEqual([]);
}


async function openSocWorkspace(page: Page) {
  await page.goto("/");
  const persona = page.getByRole("combobox", { name: "Switch active role persona and tenant" });
  await expect(persona).toHaveValue("usr-apex-admin");
  await persona.selectOption("usr-apex-soc");
  await expect(persona).toHaveValue("usr-apex-soc");
  await expect(page.getByRole("button", { name: /Open Finding 360/ }).first()).toBeVisible();
}


test("desktop command centre and Finding 360 pass WCAG AA rules", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1000 });
  await openSocWorkspace(page);
  await expect(page.getByRole("heading", { name: "CyberSentinel AI" })).toBeVisible();
  await assertWcagAa(page, "desktop command centre");

  await page.getByRole("button", { name: /Open Finding 360/ }).first().click();
  await expect(page.getByRole("dialog", { name: /.+/ })).toBeVisible();
  await assertWcagAa(page, "desktop Finding 360");
});


test("390px Finding 360 keeps acknowledge, escalate and approve actions operable", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await openSocWorkspace(page);
  await page.getByRole("button", { name: /Open Finding 360 for Publicly accessible/ }).click();

  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  for (const label of ["Escalate", "Approve", "Verify"]) {
    const action = dialog.getByRole("button", { name: label, exact: true });
    await expect(action).toBeVisible();
    const box = await action.boundingBox();
    expect(box?.height ?? 0, `${label} touch target height`).toBeGreaterThanOrEqual(44);
  }
  await page.screenshot({ path: "test-results/finding-360-mobile.png", fullPage: true });
  await assertWcagAa(page, "390px Finding 360");
});
