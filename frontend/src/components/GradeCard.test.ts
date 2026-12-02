import { describe, expect, it } from 'vitest';
import { mount } from '@vue/test-utils';
import GradeCard from './GradeCard.vue';
import type { Report } from '../types/report';

function buildReport(overrides: Partial<Report> = {}): Report {
  return {
    url: 'https://ejemplo.com',
    finalUrl: 'https://ejemplo.com',
    redirects: [],
    score: 72,
    grade: 'C',
    findings: [],
    remediation: { cloudflare: '', htaccess: '' },
    ...overrides,
  };
}

describe('GradeCard', () => {
  it('muestra el grado y la puntuacion "72 / 100"', () => {
    const wrapper = mount(GradeCard, { props: { report: buildReport() } });

    expect(wrapper.get('[data-testid="grade"]').text()).toBe('C');
    expect(wrapper.text()).toContain('72 / 100');
    expect(wrapper.get('[data-testid="url"]').text()).toBe('https://ejemplo.com');
  });

  it('muestra la URL final cuando difiere de la URL auditada', () => {
    const wrapper = mount(GradeCard, {
      props: { report: buildReport({ finalUrl: 'https://www.ejemplo.com/inicio' }) },
    });

    const finalUrl = wrapper.get('[data-testid="final-url"]');
    expect(finalUrl.text()).toBe('https://www.ejemplo.com/inicio');
  });

  it('no muestra la URL final cuando es igual a la URL auditada', () => {
    const wrapper = mount(GradeCard, { props: { report: buildReport() } });

    expect(wrapper.find('[data-testid="final-url"]').exists()).toBe(false);
  });

  it('muestra el aviso cuando finalUrl empieza por http://', () => {
    const wrapper = mount(GradeCard, {
      props: { report: buildReport({ finalUrl: 'http://ejemplo.com' }) },
    });

    const note = wrapper.get('[role="note"]');
    expect(note.text()).toContain('HTTPS');
    expect(note.text()).toContain('enganosa');
  });

  it('no muestra el aviso cuando finalUrl empieza por https://', () => {
    const wrapper = mount(GradeCard, {
      props: { report: buildReport({ finalUrl: 'https://ejemplo.com' }) },
    });

    expect(wrapper.find('[role="note"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="insecure-warning"]').exists()).toBe(false);
  });

  it('muestra el numero de redirecciones', () => {
    const wrapper = mount(GradeCard, {
      props: {
        report: buildReport({
          redirects: ['http://ejemplo.com', 'https://ejemplo.com', 'https://www.ejemplo.com'],
        }),
      },
    });

    expect(wrapper.get('[data-testid="redirects"]').text()).toBe('3 redireccion(es)');
  });

  it('no muestra nada de redirecciones cuando no hay', () => {
    const wrapper = mount(GradeCard, { props: { report: buildReport() } });

    expect(wrapper.find('[data-testid="redirects"]').exists()).toBe(false);
  });

  it('aplica una clase de color distinta por grado', () => {
    const grades = ['A+', 'A', 'B', 'C', 'D', 'F'] as const;
    const classes = grades.map((grade) => {
      const wrapper = mount(GradeCard, { props: { report: buildReport({ grade }) } });
      return wrapper.get('[data-testid="grade"]').classes().join(' ');
    });

    expect(new Set(classes).size).toBe(grades.length);
  });
});
