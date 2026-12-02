import { flushPromises, mount } from '@vue/test-utils';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import App from './App.vue';
import { InspectError } from './api/inspect';
import type { Finding, Report } from './types/report';

const inspectMock = vi.fn();

vi.mock('./api/inspect', async () => {
  const actual = await vi.importActual<typeof import('./api/inspect')>('./api/inspect');

  return {
    ...actual,
    inspect: (...args: unknown[]) => inspectMock(...args),
  };
});

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    header: 'content-security-policy',
    present: true,
    value: "default-src 'self'",
    severity: 'info',
    score: 30,
    max: 30,
    issues: [],
    recommendation: "default-src 'self'",
    ...overrides,
  };
}

function report(overrides: Partial<Report> = {}): Report {
  return {
    url: 'https://example.com',
    finalUrl: 'https://example.com',
    redirects: [],
    score: 100,
    grade: 'A+',
    findings: [finding()],
    remediation: { cloudflare: '', htaccess: '' },
    ...overrides,
  };
}

async function submitUrl(wrapper: ReturnType<typeof mount>, url: string): Promise<void> {
  await wrapper.get('#url').setValue(url);
  await wrapper.get('form').trigger('submit');
  await flushPromises();
}

describe('App', () => {
  beforeEach(() => {
    inspectMock.mockReset();
  });

  it('muestra el informe cuando la API responde', async () => {
    inspectMock.mockResolvedValue(report());
    const wrapper = mount(App);

    await submitUrl(wrapper, 'https://example.com');

    expect(inspectMock).toHaveBeenCalledWith('https://example.com', expect.anything());
    expect(wrapper.text()).toContain('A+');
    expect(wrapper.text()).toContain('100');
    expect(wrapper.text()).toContain('content-security-policy');
  });

  it('muestra la alerta cuando la API rechaza el destino', async () => {
    inspectMock.mockRejectedValue(new InspectError('blocked_target', 422));
    const wrapper = mount(App);

    await submitUrl(wrapper, 'https://example.com');

    expect(wrapper.find('[role="alert"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('red interna o local');
  });

  it('no interpreta como HTML el valor de una cabecera auditada', async () => {
    const payload = '<script>alert("xss")</script><img src=x onerror=alert(1)>';
    inspectMock.mockResolvedValue(
      report({
        findings: [finding({ value: payload, present: true, score: 0, severity: 'high' })],
      }),
    );

    const wrapper = mount(App, { attachTo: document.body });

    await submitUrl(wrapper, 'https://example.com');

    expect(wrapper.text()).toContain(payload);
    expect(wrapper.element.querySelector('script')).toBeNull();
    expect(wrapper.element.querySelector('img')).toBeNull();
    expect(document.querySelector('script')).toBeNull();
    expect(document.querySelector('img')).toBeNull();

    wrapper.unmount();
  });

  it('no interpreta como HTML el snippet de remediacion', async () => {
    inspectMock.mockResolvedValue(
      report({
        remediation: {
          cloudflare: '<script>alert(1)</script>',
          htaccess: '<IfModule mod_headers.c>',
        },
      }),
    );

    const wrapper = mount(App);

    await submitUrl(wrapper, 'https://example.com');

    expect(wrapper.find('pre').exists()).toBe(true);
    expect(wrapper.find('pre script').exists()).toBe(false);
  });

  it('vuelve al estado inicial del formulario tras un error y un exito', async () => {
    inspectMock.mockRejectedValueOnce(new InspectError('timeout', 504));
    const wrapper = mount(App);

    await submitUrl(wrapper, 'https://example.com');
    expect(wrapper.text()).toContain('5 segundos');

    inspectMock.mockResolvedValueOnce(report());
    await submitUrl(wrapper, 'https://example.com');

    expect(wrapper.find('[role="alert"]').exists()).toBe(false);
    expect(wrapper.text()).toContain('A+');
  });
});
