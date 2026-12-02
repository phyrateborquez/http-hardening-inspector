<script setup lang="ts">
import type { Finding, Severity } from '../types/report';

defineProps<{ findings: Finding[] }>();

const severityClasses: Record<Severity, string> = {
  high: 'bg-red-100 text-red-800 ring-red-300',
  medium: 'bg-amber-100 text-amber-800 ring-amber-300',
  low: 'bg-yellow-100 text-yellow-800 ring-yellow-300',
  info: 'bg-slate-100 text-slate-700 ring-slate-300',
};

const severityLabels: Record<Severity, string> = {
  high: 'Severidad alta',
  medium: 'Severidad media',
  low: 'Severidad baja',
  info: 'Informativo',
};

const severityIcons: Record<Severity, string> = {
  high: '!!',
  medium: '!',
  low: '~',
  info: 'i',
};

function displayValue(value: string): string {
  const trimmed = value.trim();
  return trimmed.length > 0 ? value : '--';
}

function displayIssues(issues: string[]): string {
  return issues.length > 0 ? issues.join('; ') : '--';
}
</script>

<template>
  <div>
    <p v-if="findings.length === 0" class="rounded-md border border-slate-200 bg-white p-4 text-sm text-slate-600">
      No hay hallazgos registrados para esta auditoria.
    </p>
    <div v-else class="w-full max-w-full overflow-x-auto rounded-lg border border-slate-200 bg-white">
      <table class="min-w-full divide-y divide-slate-200 text-left text-sm">
        <caption class="sr-only">Hallazgos de cabeceras de seguridad</caption>
        <thead class="bg-slate-100 text-xs uppercase tracking-wide text-slate-600">
          <tr>
            <th scope="col" class="whitespace-nowrap px-3 py-2 font-semibold">Cabecera</th>
            <th scope="col" class="whitespace-nowrap px-3 py-2 font-semibold">Estado</th>
            <th scope="col" class="whitespace-nowrap px-3 py-2 font-semibold">Valor</th>
            <th scope="col" class="whitespace-nowrap px-3 py-2 font-semibold">Puntuacion</th>
            <th scope="col" class="px-3 py-2 font-semibold">Problemas</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-slate-100">
          <tr v-for="finding in findings" :key="finding.header" class="align-top">
            <th scope="row" class="whitespace-nowrap px-3 py-2 font-mono text-xs font-semibold text-slate-900">
              {{ finding.header }}
            </th>
            <td class="px-3 py-2">
              <span class="font-medium text-slate-900">{{ finding.present ? 'Presente' : 'Ausente' }}</span>
              <span
                class="ml-2 inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-semibold ring-1 ring-inset"
                :class="severityClasses[finding.severity]"
              >
                <span aria-hidden="true">{{ severityIcons[finding.severity] }}</span>
                {{ severityLabels[finding.severity] }}
              </span>
            </td>
            <td class="break-all px-3 py-2 font-mono text-xs text-slate-700">{{ displayValue(finding.value) }}</td>
            <td class="whitespace-nowrap px-3 py-2 font-medium text-slate-900">
              {{ finding.score }} / {{ finding.max }}
            </td>
            <td class="px-3 py-2 text-slate-700">{{ displayIssues(finding.issues) }}</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
