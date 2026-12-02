import { expect, test } from '@playwright/test';

const report = {
  url: 'https://example.com',
  finalUrl: 'https://example.com',
  redirects: [],
  score: 100,
  grade: 'A+',
  findings: [
    {
      header: 'content-security-policy',
      present: true,
      value: "default-src 'self'",
      severity: 'info',
      score: 30,
      max: 30,
      issues: [],
      recommendation: "default-src 'self'",
    },
  ],
  remediation: {
    cloudflare: 'add_header Content-Security-Policy "default-src \'self\'" always;',
    htaccess: 'Header always set Content-Security-Policy "default-src \'self\'"',
  },
};

test('renderiza el informe con grado, puntuacion y remediacion', async ({ page }) => {
  await page.route('**/api/inspect', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(report),
    }),
  );

  await page.goto('/');
  await page.locator('#url').fill('https://example.com');
  await page.getByRole('button', { name: 'Analizar' }).click();

  await expect(page.getByTestId('grade')).toHaveText('A+');
  await expect(page.getByTestId('score')).toHaveText('100');
  await expect(page.locator('th[scope="row"]', { hasText: 'content-security-policy' })).toBeVisible();
  await expect(page.getByRole('tabpanel')).toBeVisible();
  await expect(page.getByRole('tabpanel')).toContainText("default-src 'self'");
});

test('muestra el error cuando el destino esta bloqueado', async ({ page }) => {
  await page.route('**/api/inspect', (route) =>
    route.fulfill({
      status: 422,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'blocked_target' }),
    }),
  );

  await page.goto('/');
  await page.locator('#url').fill('http://10.0.0.5');
  await page.getByRole('button', { name: 'Analizar' }).click();

  await expect(page.getByRole('alert')).toContainText('red interna o local');
});
