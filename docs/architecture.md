# HTTP Hardening Inspector — Arquitectura

## Resumen

Auditor de cabeceras de seguridad HTTP. Un usuario introduce una URL y recibe una
puntuación de 0 a 100, un grado de A+ a F, el detalle de cada cabecera evaluada y los
snippets de remediación para Cloudflare y `.htaccess`.

## Componentes

```mermaid
flowchart LR
  UI["Frontend Vue 3 + TS + Tailwind"] -->|POST /api/inspect| API["httpapi (adaptador de entrada)"]
  API --> LIM["Limiter (token bucket por IP)"]
  API --> APP["app.Inspector"]
  APP --> SAFE["safefetch (adaptador de salida)"]
  SAFE -->|cabeceras| NET["Destino externo"]
  APP --> DOM["domain: headers, scoring, remediation"]
  STATIC["httpapi.StaticHandler"] -->|GET| UI
```

El binario puede servir el frontend compilado y la API en el mismo origen, lo que elimina
la necesidad de CORS.

## Estructura

```
backend/
  cmd/inspector/main.go          composition root: flags, mux raiz, cierre ordenado
  internal/domain/               nucleo puro (headers, scoring, remediation, model)
  internal/app/                  caso de uso Inspect + puertos
  internal/adapters/in/httpapi/  handler API, limiter, servidor estatico
  internal/adapters/out/safefetch/ cliente HTTP blindado contra SSRF
  internal/integration/          pruebas de extremo a extremo
frontend/
  src/components/                formulario, tarjeta de nota, tabla, remediacion, alerta
  src/api/                       cliente de la API y mensajes de error
  src/types/                     contrato duplicado en TypeScript
```

## Hexagonal

| Capa | Carpeta | Regla |
|---|---|---|
| Dominio | `backend/internal/domain` | Sin I/O, sin `net/http`, solo stdlib. Funciones puras. |
| Aplicación | `backend/internal/app` | Orquesta el caso de uso. Depende solo del dominio. Define los puertos. |
| Adaptadores | `backend/internal/adapters` | Entrada: `httpapi`. Salida: `safefetch`. Implementan los puertos. |

La dirección de dependencias es siempre `adapters -> app -> domain`. El dominio no sabe
que existe la red, y por eso se prueba sin red.

## Puertos

```go
type HeaderFetcher interface {
    Fetch(ctx context.Context, rawURL string) (FetchResult, error)
}

type FetchResult struct {
    FinalURL  string
    Redirects []string
    Headers   map[string][]string
}
```

## Flujo de una auditoría

1. `httpapi` valida el JSON, el tamaño del cuerpo y el límite por IP.
2. `app.Inspector` valida esquema, host y longitud, y llama a `HeaderFetcher`.
3. `safefetch` valida el destino, resuelve DNS, conecta por IP validada y devuelve cabeceras.
4. El dominio evalúa cada cabecera, suma la puntuación, calcula el grado y redacta remediación.
5. `httpapi` serializa el `domain.Report` y añade sus propias cabeceras de seguridad.

## Contexto de auditoría

`headers.EvaluateAll` recibe `headers.Context{Scheme}`. El esquema se obtiene de
`FinalURL` (con fallback a la URL introducida), de modo que una redirección
`http://` → `https://` se evalúa como HTTPS. La política vive en una tabla
(`schemePolicies`), no en un `if` disperso: sobre `http`, HSTS conserva `Max = 25`
pero su `Score` pasa a 0 y se añade el issue correspondiente. El denominador sigue
siendo 100, por lo que un sitio HTTP no puede superar 75/B.

## Confianza TLS en pruebas

`safefetch.Options.RootCAs` permite añadir autoridades de confianza para servidores
`httptest.NewTLSServer`. Solo **añade** confianza: no existe opción para desactivar la
verificación ni para habilitar destinos internos. Producción no la configura. Los
autoaudits de integración la usan para servirse por HTTPS y seguir cumpliendo el
criterio A/A+ de TD-007.

## Cabeceras de seguridad por respuesta

Hay dos políticas distintas, deliberadamente:

| Respuesta | CSP |
|---|---|
| API (`/api/*`) | `default-src 'none'; frame-ancestors 'none'; base-uri 'none'` |
| Frontend estático | `default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; …` |

Las dos comparten HSTS, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`
y `Permissions-Policy`. La del API es la más restrictiva posible porque solo devuelve JSON.
La del frontend permite únicamente recursos propios: sin `unsafe-inline`, sin `unsafe-eval`.

## Contrato compartido

`backend/internal/domain/model.go` es la única fuente de verdad de `Finding`, `Report`,
`Severity` y `Grade`. El frontend duplica esos tipos en `frontend/src/types/report.ts`.
Cualquier cambio de contrato se anuncia como cambio de contrato y requiere aprobación.

## Decisiones

- [ADR 0001](adr/0001-go-backend.md) — Backend en Go sin dependencias.
- [ADR 0002](adr/0002-rspack.md) — Rspack vía Rsbuild para el frontend.
- [ADR 0003](adr/0003-ssrf-dial-control.md) — Validación SSRF en el momento de conectar.
