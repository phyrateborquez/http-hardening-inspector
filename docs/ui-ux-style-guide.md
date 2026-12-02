# Guía de estilo UI/UX

## Principio

La interfaz es una herramienta de diagnóstico: densa en información, sin adornos, legible
en un teléfono y accesible con teclado. El resultado debe entenderse en menos de 10 segundos.

## Composición

1. Encabezado con nombre del producto y una línea de qué hace.
2. Campo de URL con botón "Analizar", foco visible y validación inmediata.
3. Tarjeta de resultado: grado grande, puntuación, URL final y número de redirecciones.
4. Lista de hallazgos: una fila por cabecera con estado, valor auditado, problemas y peso.
5. Bloque de remediación con pestañas Cloudflare y `.htaccess`, siempre como texto en `pre`.

## Color

El color comunica estado y nada más. Un solo color de acento para acciones.

| Estado | Uso | Nota de contraste |
|---|---|---|
| Éxito | cabecera correcta | texto oscuro sobre fondo tenue, mínimo 4.5:1 |
| Precaución | presente pero débil | el mismo criterio |
| Peligro | ausente o insegura | el mismo criterio |
| Neutro | metadatos y ayudas | mínimo 4.5:1 |

Nunca codificar el estado solo con color: cada fila lleva también icono y texto.

## Tipografía

Una sola familia sans para interfaz y una monoespaciada para valores de cabecera y snippets.
Tamaños con escala fija; el grado se muestra en tamaño display.

## Estados

- Vacío: explicación breve y un ejemplo de URL clicable.
- Cargando: esqueleto con la forma del resultado, no un spinner centrado.
- Error: mensaje en lenguaje natural por código (URL inválida, destino bloqueado, límite
  de peticiones, el sitio no respondió, tiempo agotado) y qué hacer a continuación.

## Accesibilidad

- Todos los controles alcanzables con teclado; el orden del foco sigue el orden visual.
- `aria-live="polite"` en la región de resultados.
- Etiquetas asociadas a cada campo; ningún placeholder usado como etiqueta.
- Objetivos táctiles de al menos 44 px.
