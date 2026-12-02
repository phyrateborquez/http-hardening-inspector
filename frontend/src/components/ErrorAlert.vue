<script setup lang="ts">
import { computed } from 'vue';
import { messageFor } from '../api/inspect';
import type { ErrorCode } from '../types/report';

const props = defineProps<{ code: ErrorCode }>();

const message = computed(() => messageFor(props.code));
</script>

<template>
  <div role="alert" class="rounded-lg border border-red-300 bg-red-50 p-4 text-red-900">
    <p class="text-sm font-semibold">No se pudo completar la auditoria</p>
    <p class="mt-1 text-sm">{{ message }}</p>
  </div>
</template>
