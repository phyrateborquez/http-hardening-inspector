# Auditoría técnica previa a revisión por modelo frontera

**Fecha:** 2026-12-02
**Autor:** Arquitecto Jefe (agente), a partir de código y evidencia ejecutada
**Estado:** informe listo para validación por un modelo frontera. No sustituye esa revisión.
**Commit base:** `ci: actualiza las actions a sus ultimas versiones mayores`
**Repositorio:** https://github.com/phyrateborquez/http-hardening-inspector (privado)

## 1. Alcance y método

Se auditaron el backend Go (`backend/`), el frontend Vue (`frontend/`), la
infraestructura (`Dockerfile`, `.github/workflows/ci.yml`) y la documentación.

Método: lectura completa del código de seguridad y de borde, ejecución local de la
suite, y contraste con la primera ejecución real de CI en GitHub Actions. Cada
hallazgo cita archivo y línea. No se ejecutó ninguna herramienta externa de análisis
estático más allá de `go vet` y `govulncheck` en CI.

## 2. Evidencia ejecutada

| Verificación | Comando | Resultado |
|---|---|---|
| Formato | `gofmt -l .` | sin archivos listados |
| Análisis | `go vet ./...` | exit 0 |
| Tests backend | `go test ./... -count=1` | 98 tests top-level y 150 subtests, 0 fallos |
| Cobertura | `go test ./... -coverprofile` | httpapi 89.0%, safefetch 84.8%, app 96.7%, headers 95.8%, remediation 96.6%, scoring 97.4% |
| Vulnerabilidades | `govulncheck v1.10.0` (CI) | sin vulnerabilidades reportadas |
| Tests frontend | `npm test` | 32 tests en 6 archivos, 0 fallos |
| Tipos frontend | `npm run typecheck` | exit 0 |
| Dependencias | `npm audit --audit-level=high` | 0 vulnerabilidades |
| E2E navegador | `npm run test:e2e` | 2/2 en Chromium local y en CI |
| Humo internet | `HH_SMOKE=1 go test -run TestSmoke` | `https://github.com`: 200, score 72, grado B |
| CI | runs `46790261198`, `46790758244`, `46792541522` | 4 jobs en verde en los tres |

## 3. Arquitectura

Hexagonal real: `adapters -> app -> domain`, sin importaciones inversas. El dominio no
usa `net/http` y se prueba sin red. El orden de los seis evaluadores es contrato de API
y está fijado por un slice literal, no por un mapa (`headers/registry.go`). Los pesos
suman 100 y hay un test que lo garantiza.

Punto fuerte de seguridad: la validación SSRF ocurre en `net.Dialer.Control`, es decir,
sobre la IP real de conexión, no sobre el nombre resuelto antes. Eso cierra la ventana
de DNS rebinding entre resolución y conexión, y se revalida en cada salto de
redirección (`safefetch.go`, `checkResolution` + `CheckRedirect`).

El servidor estático usa `os.OpenRoot` (Go 1.24+), que impide salir del directorio: no
hay path traversal posible aunque el `path.Clean` fallara.

## 4. Hallazgos

Severidad según impacto real en el estado actual del proyecto (MVP sin despliegue).

### F-01 — Rate limit inoperante detrás de un proxy — Media-Alta (bloquea el despliegue)

`backend/internal/adapters/in/httpapi/ratelimit.go:112-122` usa `r.RemoteAddr` como
clave. En Fly.io, Render, Railway o cualquier balanceador, todas las peticiones llegan
desde la IP del proxy: el límite se convierte en un presupuesto **global** de 20
peticiones por minuto para todos los usuarios, y un solo cliente puede agotarlo.

No leer `X-Forwarded-For` es correcto contra falsificación de cabeceras, pero deja el
límite inservible en el escenario de despliegue previsto. Es una decisión que hay que
tomar explícitamente antes de publicar la demo, no un bug de código.

### F-02 — Sin observabilidad ni endpoint de salud — Media

`cmd/inspector/main.go` solo registra el arranque y el cierre. No hay log por petición,
identificador de correlación ni métricas. Tampoco existe `GET /healthz`, lo que impide
un `HEALTHCHECK` en la imagen y hace que la única sonda posible sea pedir `/`.

Coste bajo, valor alto en cuanto el servicio esté público.

### F-03 — HSTS depende de terminación TLS externa — Media (riesgo de despliegue)

El proceso sirve HTTP plano (`main.go`), por diseño, y anuncia HSTS
(`handler.go:53`, `static.go:107`). Si el borde no termina TLS, los navegadores ignoran
la cabecera y el propio servicio se auto-puntuaría con HSTS a 0 tras TD-001, es decir,
grado B como máximo. La comprobación posterior al despliegue debe incluir auditar la
propia URL pública y exigir `https://` en `finalUrl`.

### F-04 — Constante duplicada — Baja

`retryAfterSeconds = 60` (`ratelimit.go:13`) no se usa; el valor se escribe como literal
en `ratelimit.go:117-118`. Divergencia silenciosa esperando a ocurrir.

### F-05 — Sin recuperación de pánico explícita — Baja

No hay middleware de `recover`. `net/http` ya recupera el pánico y cierra la conexión,
pero el cliente recibe una conexión cortada en lugar de un `500` con el contrato JSON de
errores. El dominio no usa pánicos, así que la probabilidad es baja.

### F-06 — Crecimiento acotado pero no limitado del limitador — Baja

El barrido corre cada 5 minutos con TTL de 10 (`ratelimit.go:8-11`). El mapa puede
crecer con el número de IPs únicas vistas en esa ventana. Con `RemoteAddr` detrás de un
proxy el problema desaparece (una sola clave), lo que refuerza F-01 como decisión de
diseño, no como accidente.

### F-07 — Puertos permitidos limitados a 80 y 443 — Baja (documentado)

`validate.go:20-23`. Auditar un sitio en `:8443` devuelve `invalid_url`. Es una
restricción deliberada y defendible, pero debe estar en el README para no parecer un
fallo. Hoy no está.

### F-08 — Servicio sin autenticación — Aceptada

Cualquiera puede usar la instancia pública para comprobar cabeceras de hosts públicos.
El escudo SSRF impide alcanzar redes internas y el rate limit acota el volumen. Se acepta
para un MVP de portafolio; si se publica con tráfico real, conviene un límite en el borde
o una cuota por IP real.

### F-09 — PDF de 190 KB con fuentes incrustadas — Informativa

`docs/reports/2026-12-01-reporte-errores.pdf` no tiene capa de texto útil: solo fuentes
embebidas. Ocupa espacio y no es indexable. Este informe en Markdown lo sustituye como
documento de trabajo.

## 5. Lo que está bien y conviene no tocar

- Aislamiento del dominio: cero E/S, cero dependencias externas en todo el backend.
- SSRF: lista de bloqueo por prefijos, extracción de IPv4 embebida en NAT64 con
  revalidación recursiva, bloqueo de Teredo y 6to4.
- Validación de entrada: tipo de contenido, `DisallowUnknownFields`, cuerpo máximo de
  4 KB, longitud de URL y host, credenciales embebidas rechazadas.
- Frontend sin `v-html`, `innerHTML` ni `eval`; los valores auditados se escapan y hay
  tests que lo comprueban con carga maliciosa.
- CI completo y rápido: 4 jobs, menos de 3,5 minutos en total, con `-race` y
  `govulncheck` en cada push.

## 6. Preguntas abiertas para el modelo frontera

Responder con evidencia del código, no con opinión general.

1. ¿`Dialer.Control` cubre todos los vectores de rebinding, incluido un redirect a un
   host que resuelve a una IP distinta entre `checkResolution` y el dial?
2. ¿Queda algún bypass con IPv6 con zona (`fe80::1%eth0`), IPv4 mapeada en IPv6, o
   literales en octal/hex que `parseLegacyIPv4` no normalice igual que el sistema?
3. ¿La política «HTTP plano no supera B» debe vivir en `scoring.Grade` en vez de
   depender del peso de HSTS? Hoy el tope de 75 la hace efectiva por construcción.
4. ¿El rate limit debe confiar en `X-Forwarded-For` solo si viene del proxy conocido, o
   es preferible limitar en el borde y dejar el proceso sin límite?
5. ¿Falta algún rango peligroso en `blockedPrefixes` (6rd por ISP, ORCHIDv2,
   `64:ff9b:1::/48` ya cubierto, `100.64.0.0/10` cubierto)?
6. ¿Los snippets de remediación son sintácticamente correctos para Cloudflare
   (`add_header` frente a Transform Rules) y para `.htaccess` con `mod_headers`?

## 7. Pendiente fuera del código

| Tema | Estado |
|---|---|
| Licencia | decisión del jefe: sin licencia por ahora |
| Visibilidad del repo | privado; se decide tras la revisión frontera |
| Despliegue con demo pública | no iniciado; depende de F-01 y F-03 |
| Tag `v1.0.0` | no creado; se hará al cerrar el despliegue |
