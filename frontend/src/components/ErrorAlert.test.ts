import { mount } from '@vue/test-utils';
import { describe, expect, it } from 'vitest';
import ErrorAlert from './ErrorAlert.vue';
import { messageFor } from '../api/inspect';

describe('ErrorAlert', () => {
  it('muestra el mensaje del codigo y tiene role alert', () => {
    const wrapper = mount(ErrorAlert, { props: { code: 'blocked_target' } });

    expect(wrapper.find('[role="alert"]').exists()).toBe(true);
    expect(wrapper.text()).toContain('No se pudo completar la auditoria');
    expect(wrapper.text()).toContain(messageFor('blocked_target'));
  });

  it('reacciona al cambio de codigo', async () => {
    const wrapper = mount(ErrorAlert, { props: { code: 'timeout' } });
    expect(wrapper.text()).toContain(messageFor('timeout'));

    await wrapper.setProps({ code: 'rate_limited' });

    expect(wrapper.text()).toContain(messageFor('rate_limited'));
    expect(wrapper.text()).not.toContain(messageFor('timeout'));
  });
});
