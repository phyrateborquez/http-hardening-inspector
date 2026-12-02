<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue';
import InspectForm from './components/InspectForm.vue';
import GradeCard from './components/GradeCard.vue';
import FindingsTable from './components/FindingsTable.vue';
import RemediationBlock from './components/RemediationBlock.vue';
import ErrorAlert from './components/ErrorAlert.vue';
import { InspectError, inspect } from './api/inspect';
import type { ErrorCode, Report } from './types/report';

const loading = ref<boolean>(false);
const report = ref<Report | null>(null);
const errorCode = ref<ErrorCode | null>(null);

let controller: AbortController | null = null;

async function onSubmit(url: string): Promise<void> {
  if (controller) {
    controller.abort();
  }

  controller = new AbortController();
  loading.value = true;
  errorCode.value = null;

  try {
    report.value = await inspect(url, controller.signal);
  } catch (error) {
    report.value = null;
    errorCode.value = error instanceof InspectError ? error.code : 'internal_error';
  } finally {
    loading.value = false;
    controller = null;
  }
}

onBeforeUnmount(() => {
  if (controller) {
    controller.abort();
  }
});
</script>

<template>
  <div class="mx-auto flex min-h-screen w-full max-w-4xl flex-col gap-6 px-4 py-10 sm:px-6">
    <header class="flex flex-col gap-2">
      <h1 class="text-3xl font-bold tracking-tight text-slate-900">HTTP Hardening Inspector</h1>
      <p class="text-sm text-slate-600">
        Analiza las cabeceras de seguridad HTTP de cualquier sitio y obtiene una nota de A+ a F
        junto con los cambios exactos para corregir lo que falte.
      </p>
    </header>

    <main class="flex flex-col gap-6">
      <InspectForm :loading="loading" @submit="onSubmit" />

      <div aria-live="polite" class="flex flex-col gap-6">
        <ErrorAlert v-if="errorCode !== null" :code="errorCode" />

        <template v-if="report !== null">
          <GradeCard :report="report" />
          <FindingsTable :findings="report.findings" />
          <RemediationBlock :remediation="report.remediation" />
        </template>
      </div>
    </main>

    <footer class="mt-auto pt-6 text-xs text-slate-500">
      <p>Las cabeceras auditadas se muestran siempre como texto: nunca se interpretan como HTML.</p>
    </footer>
  </div>
</template>
