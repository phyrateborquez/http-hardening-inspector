import { describe, expect, it } from 'vitest';
import { mount } from '@vue/test-utils';
import InspectForm from './InspectForm.vue';

describe('InspectForm', () => {
  it('emite submit con la URL recortada', async () => {
    const wrapper = mount(InspectForm);

    await wrapper.get('#url').setValue('  https://ejemplo.com/ruta  ');
    await wrapper.get('form').trigger('submit');

    expect(wrapper.emitted('submit')).toEqual([['https://ejemplo.com/ruta']]);
  });

  it('no emite submit con entrada vacia', async () => {
    const wrapper = mount(InspectForm);

    await wrapper.get('#url').setValue('');
    await wrapper.get('form').trigger('submit');

    expect(wrapper.emitted('submit')).toBeUndefined();
  });

  it('no emite submit con "ejemplo.com" sin esquema', async () => {
    const wrapper = mount(InspectForm);

    await wrapper.get('#url').setValue('ejemplo.com');
    await wrapper.get('form').trigger('submit');

    expect(wrapper.emitted('submit')).toBeUndefined();
  });

  it('muestra un mensaje con role="alert" cuando la validacion falla', async () => {
    const wrapper = mount(InspectForm);

    expect(wrapper.find('[role="alert"]').exists()).toBe(false);

    await wrapper.get('#url').setValue('ejemplo.com');
    await wrapper.get('form').trigger('submit');

    const alert = wrapper.get('[role="alert"]');
    expect(alert.text()).toContain('http://');

    const input = wrapper.get('#url');
    expect(input.attributes('aria-invalid')).toBe('true');
    expect(input.attributes('aria-describedby')).toContain('url-error');
  });

  it('limpia el error local tras un envio valido', async () => {
    const wrapper = mount(InspectForm);

    await wrapper.get('#url').setValue('ejemplo.com');
    await wrapper.get('form').trigger('submit');
    expect(wrapper.find('[role="alert"]').exists()).toBe(true);

    await wrapper.get('#url').setValue('https://ejemplo.com');
    await wrapper.get('form').trigger('submit');

    expect(wrapper.find('[role="alert"]').exists()).toBe(false);
    expect(wrapper.emitted('submit')).toEqual([['https://ejemplo.com']]);
  });

  it('deshabilita el boton y el input y cambia el texto cuando loading es true', () => {
    const wrapper = mount(InspectForm, { props: { loading: true } });

    const button = wrapper.get('button[type="submit"]');
    expect(button.text()).toBe('Analizando...');
    expect(button.attributes('disabled')).toBeDefined();
    expect(wrapper.get('#url').attributes('disabled')).toBeDefined();
  });

  it('muestra el texto y el estado normal del boton cuando loading es false', () => {
    const wrapper = mount(InspectForm, { props: { loading: false } });

    const button = wrapper.get('button[type="submit"]');
    expect(button.text()).toBe('Analizar');
    expect(button.attributes('disabled')).toBeUndefined();
    expect(wrapper.get('#url').attributes('disabled')).toBeUndefined();
  });

  it('asocia la etiqueta visible con el campo de URL', () => {
    const wrapper = mount(InspectForm);

    const label = wrapper.get('label[for="url"]');
    expect(label.text()).toBe('URL del sitio');
    expect(wrapper.get('#url').attributes('placeholder')).toBe('https://ejemplo.com');
  });
});
