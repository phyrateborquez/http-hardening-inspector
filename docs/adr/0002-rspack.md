# ADR 0002 — Rspack vía Rsbuild como empaquetador

## Estado

Aceptado. Aprobado por el jefe el 2026-12-01.

## Contexto

El Golden Stack pide un empaquetador ultrarrápido basado en Rust: Farm o Rspack. Necesitamos
Vue 3, TypeScript y Tailwind con una configuración que no consuma tiempo del MVP.

## Decisión

Rspack a través de Rsbuild, con versiones exactas fijadas en `package.json`.

## Motivo

- Rspack tiene mayor adopción y su integración con Vue está más rodada que la de Farm.
- Rsbuild evita escribir la configuración de Rspack a mano y mantiene el resultado
  reproducible; si se necesita control fino, se baja a `rspack.config` sin cambiar de motor.
- Ambos son proyectos mantenidos activamente y dentro del Golden Stack.

## Consecuencias

- Un solo toolchain para desarrollo y build.
- Las versiones se fijan y se revisan ante CVEs antes de instalar.

## Alternativas descartadas

- **Farm:** compatible con la API de Vite y estable en 1.0, pero con menos adopción y menos
  material de integración con Vue.
- **Vite:** buena opción, pero el estándar del estudio pide un empaquetador Rust.
