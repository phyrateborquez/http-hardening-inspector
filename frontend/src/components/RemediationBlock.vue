<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue';
import type { Remediation } from '../types/report';

const props = defineProps<{ remediation: Remediation }>();

type TabKey = 'cloudflare' | 'htaccess';
type CopyState = 'idle' | 'copied' | 'error';

const tabs: { key: TabKey; label: string }[] = [
  { key: 'cloudflare', label: 'Cloudflare' },
  { key: 'htaccess', label: '.htaccess' },
];

const hasCloudflare = computed(() => props.remediation.cloudflare.trim().length > 0);
const hasHtaccess = computed(() => props.remediation.htaccess.trim().length > 0);
const hasAny = computed(() => hasCloudflare.value || hasHtaccess.value);

const selected = ref<TabKey>('cloudflare');

const activeTab = computed<TabKey>(() => {
  if (selected.value === 'cloudflare' && hasCloudflare.value) {
    return 'cloudflare';
  }
  if (selected.value === 'htaccess' && hasHtaccess.value) {
    return 'htaccess';
  }
  return hasCloudflare.value ? 'cloudflare' : 'htaccess';
});

const snippet = computed(() =>
  activeTab.value === 'cloudflare' ? props.remediation.cloudflare : props.remediation.htaccess,
);

const copyState = ref<CopyState>('idle');

const copyLabel = computed(() => {
  if (copyState.value === 'copied') {
    return 'Copiado';
  }
  if (copyState.value === 'error') {
    return 'No se pudo copiar';
  }
  return 'Copiar';
});

const statusMessage = computed(() => {
  if (copyState.value === 'copied') {
    return 'Snippet copiado al portapapeles.';
  }
  if (copyState.value === 'error') {
    return 'No se pudo copiar el snippet.';
  }
  return '';
});

let resetTimer: ReturnType<typeof setTimeout> | undefined;

function isAvailable(key: TabKey): boolean {
  return key === 'cloudflare' ? hasCloudflare.value : hasHtaccess.value;
}

function selectTab(key: TabKey): void {
  if (isAvailable(key)) {
    selected.value = key;
  }
}

async function copySnippet(): Promise<void> {
  const clipboard = typeof navigator === 'undefined' ? undefined : navigator.clipboard;
  if (!clipboard || typeof clipboard.writeText !== 'function') {
    copyState.value = 'error';
    return;
  }
  try {
    await clipboard.writeText(snippet.value);
    copyState.value = 'copied';
    if (resetTimer) {
      clearTimeout(resetTimer);
    }
    resetTimer = setTimeout(() => {
      copyState.value = 'idle';
      resetTimer = undefined;
    }, 2000);
  } catch {
    copyState.value = 'error';
  }
}

onBeforeUnmount(() => {
  if (resetTimer) {
    clearTimeout(resetTimer);
    resetTimer = undefined;
  }
});
</script>

<template>
  <section class="rounded-lg border border-slate-200 bg-white p-4">
    <h3 class="text-base font-semibold text-slate-900">Como corregirlo</h3>
    <p v-if="!hasAny" class="mt-2 text-sm text-slate-600">
      No hay nada que corregir: todas las cabeceras auditadas estan correctamente configuradas.
    </p>
    <div v-else class="mt-3">
      <div role="tablist" aria-label="Origen de la configuracion" class="flex flex-wrap gap-2">
        <button
          v-for="tab in tabs"
          :key="tab.key"
          type="button"
          role="tab"
          :id="`remediation-tab-${tab.key}`"
          :data-test="`tab-${tab.key}`"
          :aria-selected="activeTab === tab.key ? 'true' : 'false'"
          :disabled="!isAvailable(tab.key)"
          class="rounded-md border px-3 py-1.5 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-50"
          :class="
            activeTab === tab.key
              ? 'border-slate-900 bg-slate-900 text-white'
              : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-100'
          "
          @click="selectTab(tab.key)"
        >
          {{ tab.label }}
        </button>
      </div>
      <div
        role="tabpanel"
        :aria-labelledby="`remediation-tab-${activeTab}`"
        class="mt-3 rounded-md border border-slate-200 bg-slate-50 p-3"
      >
        <pre class="max-w-full overflow-x-auto whitespace-pre"><code class="font-mono text-xs text-slate-800">{{ snippet }}</code></pre>
      </div>
      <div class="mt-3 flex flex-wrap items-center gap-3">
        <button
          type="button"
          data-test="copy"
          class="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-100"
          @click="copySnippet"
        >
          {{ copyLabel }}
        </button>
        <p aria-live="polite" class="text-sm text-slate-600">{{ statusMessage }}</p>
      </div>
    </div>
  </section>
</template>
