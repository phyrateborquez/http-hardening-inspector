import { mount } from '@vue/test-utils';
import { describe, expect, it } from 'vitest';
import FindingsTable from './FindingsTable.vue';
import type { Finding } from '../types/report';

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    header: 'Strict-Transport-Security',
    present: true,
    value: 'max-age=31536000; includeSubDomains',
    severity: 'high',
    score: 10,
    max: 10,
    issues: [],
    recommendation: 'Manten la cabecera con un max-age alto.',
    ...overrides,
  };
}

describe('FindingsTable', () => {
  it('renderiza una fila por hallazgo', () => {
    const wrapper = mount(FindingsTable, {
      props: {
        findings: [
          makeFinding(),
          makeFinding({ header: 'Content-Security-Policy', severity: 'medium', score: 5, max: 10 }),
          makeFinding({ header: 'X-Frame-Options', severity: 'low', score: 2, max: 5 }),
        ],
      },
    });

    expect(wrapper.findAll('tbody tr')).toHaveLength(3);
    expect(wrapper.findAll('thead th')).toHaveLength(5);
    expect(wrapper.get('caption').text()).toBe('Hallazgos de cabeceras de seguridad');
  });

  it('muestra Presente y Ausente como texto', () => {
    const wrapper = mount(FindingsTable, {
      props: {
        findings: [
          makeFinding({ header: 'X-Content-Type-Options', present: true }),
          makeFinding({ header: 'Content-Security-Policy', present: false, value: '', score: 0, max: 20 }),
        ],
      },
    });

    const rows = wrapper.findAll('tbody tr');
    expect(rows[0]?.text()).toContain('Presente');
    expect(rows[1]?.text()).toContain('Ausente');
    expect(rows[1]?.text()).toContain('--');
  });

  it('escapa el valor no confiable en lugar de interpretarlo como HTML', () => {
    const payload = '<img src=x onerror=alert(1)>';
    const wrapper = mount(FindingsTable, {
      props: { findings: [makeFinding({ header: 'X-Test', value: payload })] },
    });

    expect(wrapper.text()).toContain(payload);
    expect(wrapper.html()).toContain('&lt;img');
    expect(wrapper.html()).not.toContain('<img');
    expect(document.querySelector('img')).toBeNull();
    expect(wrapper.element.ownerDocument.querySelector('img')).toBeNull();
  });

  it('lista los problemas de cada hallazgo', () => {
    const wrapper = mount(FindingsTable, {
      props: {
        findings: [
          makeFinding({
            header: 'Content-Security-Policy',
            present: false,
            value: '',
            score: 0,
            max: 20,
            issues: ['Cabecera ausente', 'Sin directiva default-src'],
          }),
        ],
      },
    });

    const text = wrapper.get('tbody tr').text();
    expect(text).toContain('Cabecera ausente');
    expect(text).toContain('Sin directiva default-src');
    expect(text).toContain('0 / 20');
  });
});
