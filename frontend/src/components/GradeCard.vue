<script setup lang="ts">
import { computed } from 'vue';
import type { Grade, Report } from '../types/report';

const props = defineProps<{ report: Report }>();

const GRADE_CLASSES: Record<Grade, string> = {
  'A+': 'text-green-800',
  A: 'text-green-600',
  B: 'text-yellow-700',
  C: 'text-orange-600',
  D: 'text-red-600',
  F: 'text-red-800',
};

const GRADE_LABELS: Record<Grade, string> = {
  'A+': 'Excelente',
  A: 'Muy bueno',
  B: 'Aceptable',
  C: 'Mejorable',
  D: 'Deficiente',
  F: 'Critico',
};

const gradeClass = computed<string>(() => GRADE_CLASSES[props.report.grade]);
const gradeLabel = computed<string>(() => GRADE_LABELS[props.report.grade]);
const showsFinalUrl = computed<boolean>(() => props.report.finalUrl !== props.report.url);
const isInsecure = computed<boolean>(() => props.report.finalUrl.startsWith('http://'));
</script>

<template>
  <section
    class="w-full rounded-lg border border-slate-300 bg-white p-6 text-slate-800 shadow-sm"
    aria-labelledby="grade-title"
  >
    <h2 id="grade-title" class="text-lg font-semibold text-slate-900">Resultado del analisis</h2>

    <div class="mt-4 flex flex-wrap items-end gap-6">
      <div class="flex items-end gap-3">
        <span
          data-testid="grade"
          class="text-6xl font-bold leading-none"
          :class="gradeClass"
        >{{ props.report.grade }}</span>
        <span class="pb-1 text-sm font-medium text-slate-700">{{ gradeLabel }}</span>
      </div>
      <p class="pb-1 text-2xl font-semibold text-slate-900">
        <span data-testid="score">{{ props.report.score }}</span> / 100
      </p>
    </div>

    <dl class="mt-6 space-y-2 text-sm">
      <div class="flex flex-col gap-1 sm:flex-row sm:items-baseline sm:gap-2">
        <dt class="font-medium text-slate-600">URL auditada:</dt>
        <dd data-testid="url" class="break-all font-mono text-slate-900">{{ props.report.url }}</dd>
      </div>
      <div
        v-if="showsFinalUrl"
        class="flex flex-col gap-1 sm:flex-row sm:items-baseline sm:gap-2"
      >
        <dt class="font-medium text-slate-600">URL final:</dt>
        <dd data-testid="final-url" class="break-all font-mono text-slate-900">
          {{ props.report.finalUrl }}
        </dd>
      </div>
      <div v-if="props.report.redirects.length > 0" class="flex flex-col gap-1 sm:flex-row sm:items-baseline sm:gap-2">
        <dt class="font-medium text-slate-600">Redirecciones:</dt>
        <dd data-testid="redirects" class="text-slate-900">
          {{ props.report.redirects.length }} redireccion(es)
        </dd>
      </div>
    </dl>

    <div
      v-if="isInsecure"
      role="note"
      data-testid="insecure-warning"
      class="mt-6 rounded-lg border border-amber-400 bg-amber-50 p-4 text-sm text-amber-900"
    >
      <p class="font-semibold">Aviso: el sitio no usa HTTPS</p>
      <p class="mt-1">
        La URL final se sirve por HTTP sin cifrar. La puntuacion puede ser enganosa porque el
        analisis no refleja el estado real de una conexion segura.
      </p>
    </div>
  </section>
</template>
