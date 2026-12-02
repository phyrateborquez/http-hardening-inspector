<script setup lang="ts">
import { ref } from 'vue';

const props = withDefaults(defineProps<{ loading?: boolean }>(), {
  loading: false,
});

const emit = defineEmits<{ (e: 'submit', url: string): void }>();

const url = ref<string>('');
const error = ref<string>('');

function onSubmit(): void {
  const value = url.value.trim();

  if (value.length === 0) {
    error.value = 'Escribe una URL para analizar.';
    return;
  }

  if (!value.startsWith('http://') && !value.startsWith('https://')) {
    error.value = 'La URL debe empezar por http:// o https://.';
    return;
  }

  error.value = '';
  emit('submit', value);
}
</script>

<template>
  <form
    class="w-full rounded-lg border border-slate-300 bg-white p-4 text-slate-800 shadow-sm sm:p-6"
    novalidate
    @submit.prevent="onSubmit"
  >
    <div class="flex flex-col gap-2">
      <label for="url" class="text-sm font-semibold text-slate-800">URL del sitio</label>
      <p id="url-help" class="text-sm text-slate-600">
        Introduce la direccion completa, por ejemplo https://ejemplo.com
      </p>
      <input
        id="url"
        v-model="url"
        type="url"
        inputmode="url"
        autocomplete="url"
        placeholder="https://ejemplo.com"
        spellcheck="false"
        :disabled="props.loading"
        :aria-invalid="error.length > 0"
        :aria-describedby="error.length > 0 ? 'url-help url-error' : 'url-help'"
        class="h-11 w-full rounded-lg border border-slate-300 bg-white px-3 text-slate-900 placeholder:text-slate-400 focus:border-slate-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-slate-600 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:bg-slate-100 disabled:text-slate-500"
      />
    </div>

    <p
      v-if="error.length > 0"
      id="url-error"
      role="alert"
      class="mt-2 text-sm font-medium text-red-700"
    >
      {{ error }}
    </p>

    <button
      type="submit"
      :disabled="props.loading"
      class="mt-4 inline-flex h-11 items-center justify-center rounded-lg bg-slate-900 px-6 text-sm font-semibold text-white transition hover:bg-slate-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-slate-700 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:bg-slate-400"
    >
      {{ props.loading ? 'Analizando...' : 'Analizar' }}
    </button>
  </form>
</template>
