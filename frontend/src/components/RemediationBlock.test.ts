import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, describe, expect, it, vi } from 'vitest';
import RemediationBlock from './RemediationBlock.vue';
import type { Remediation } from '../types/report';

const emptyRemediation: Remediation = { cloudflare: '', htaccess: '' };

const filledRemediation: Remediation = {
  cloudflare: 'add_header Strict-Transport-Security "max-age=31536000" always;',
  htaccess: 'Header always set Strict-Transport-Security "max-age=31536000"',
};

describe('RemediationBlock', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('muestra el mensaje y ningun bloque cuando ambos campos estan vacios', () => {
    const wrapper = mount(RemediationBlock, { props: { remediation: emptyRemediation } });

    expect(wrapper.text()).toContain('No hay nada que corregir');
    expect(wrapper.findAll('pre')).toHaveLength(0);
    expect(wrapper.findAll('code')).toHaveLength(0);
  });

  it('muestra el snippet por defecto y alterna entre pestanas', async () => {
    const wrapper = mount(RemediationBlock, { props: { remediation: filledRemediation } });

    const pre = wrapper.get('pre');
    expect(pre.text()).toContain(filledRemediation.cloudflare);
    expect(wrapper.get('[data-test="tab-cloudflare"]').attributes('aria-selected')).toBe('true');
    expect(wrapper.get('[data-test="tab-htaccess"]').attributes('aria-selected')).toBe('false');

    await wrapper.get('[data-test="tab-htaccess"]').trigger('click');

    expect(wrapper.get('pre').text()).toContain(filledRemediation.htaccess);
    expect(wrapper.get('[data-test="tab-htaccess"]').attributes('aria-selected')).toBe('true');
    expect(wrapper.get('[role="tabpanel"]').attributes('aria-labelledby')).toBe('remediation-tab-htaccess');
  });

  it('copia el snippet y cambia la etiqueta a Copiado', async () => {
    const writeText = vi.fn<(text: string) => Promise<void>>().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText } });

    const wrapper = mount(RemediationBlock, { props: { remediation: filledRemediation } });
    const copyButton = wrapper.get('[data-test="copy"]');
    expect(copyButton.text()).toBe('Copiar');

    await copyButton.trigger('click');
    await flushPromises();

    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText).toHaveBeenCalledWith(filledRemediation.cloudflare);
    expect(wrapper.get('[data-test="copy"]').text()).toBe('Copiado');
    expect(wrapper.get('[aria-live="polite"]').text()).toContain('copiado');
  });

  it('no lanza excepcion cuando navigator.clipboard no existe', async () => {
    vi.stubGlobal('navigator', {});

    const wrapper = mount(RemediationBlock, { props: { remediation: filledRemediation } });

    await expect(wrapper.get('[data-test="copy"]').trigger('click')).resolves.toBeUndefined();
    await flushPromises();

    expect(wrapper.get('[data-test="copy"]').text()).toBe('No se pudo copiar');
    expect(wrapper.get('[aria-live="polite"]').text()).toContain('No se pudo copiar');
  });

  it('no lanza excepcion cuando writeText rechaza', async () => {
    const writeText = vi.fn<(text: string) => Promise<void>>().mockRejectedValue(new Error('denied'));
    vi.stubGlobal('navigator', { clipboard: { writeText } });

    const wrapper = mount(RemediationBlock, { props: { remediation: filledRemediation } });

    await wrapper.get('[data-test="copy"]').trigger('click');
    await flushPromises();

    expect(wrapper.get('[data-test="copy"]').text()).toBe('No se pudo copiar');
  });
});
