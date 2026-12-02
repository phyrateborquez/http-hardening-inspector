# Deuda técnica conocida

Registro de límites conscientes del MVP. Cada entrada dice qué no se cubre, por qué
y qué costaría cerrarlo.

## TD-001 — HSTS no se penaliza cuando el sitio se sirve por HTTP plano

**Estado: RESUELTA** el 2026-12-02.

El dominio recibe ahora `headers.Context{Scheme}` y la firma es
`EvaluateAll(headers, ctx)`. El esquema se toma de `FinalURL`, con fallback a la URL
introducida cuando el fetcher no la devuelve; así una redirección `http://` → `https://`
no pierde puntos indebidamente.

Sobre `http`, el finding de HSTS conserva `Present = true` y `Max = 25`, pero queda
con `Score = 0`, severidad `high` y el issue `HSTS se ignora en HTTP sin TLS`.
El máximo alcanzable por un sitio HTTP es 75/100 → grado B.

No se modificó `scoring`: con el peso actual de HSTS (25) el tope estructural ya impide
A+. Si en el futuro cambia el peso o los umbrales, habrá que añadir el guard explícito
de esquema en `scoring.Grade`.

Los tests de integración que auditan el propio servicio pasan a `httptest.NewTLSServer`
y usan `safefetch.Options.RootCAs`, una opción que solo añade autoridades de confianza
y no puede desactivar la verificación de certificados.

Verificado con `go test ./... -count=1`: la suite completa queda en verde, incluido el
caso HTTP que baja a 75/B y los autoaudits sobre TLS que mantienen A. El frontend ya
mostraba el aviso de `finalUrl` no HTTPS (`GradeCard.vue`), por lo que no hubo cambio
de contrato.

## TD-002 — Sin detector de carreras (`-race`) en este entorno

**Estado:** limitación de la máquina, no del código.

`CGO_ENABLED=0` y no hay compilador C (`gcc`, `clang`, `zig`) en el PATH, por lo que
`go test -race` no se puede ejecutar. Se compensa con un test de concurrencia en
`safefetch` que valida el aislamiento del registro de redirecciones entre llamadas
simultáneas. Para ejecutarlo de verdad: instalar MinGW-w64 y activar `CGO_ENABLED=1`.

## TD-003 — `safefetch` frente a internet real

**Estado: automatizada como humo opcional** el 2026-12-02, fuera de CI.

`backend/internal/integration/smoke_test.go` contiene `TestSmokeRealInternet`, que se
salta salvo que se active explícitamente. No usa build tags: el archivo se compila,
se vetea y se formatea en cada PR, y CI lo ve como *skipped*.

```bash
# Bash
HH_SMOKE=1 go test ./internal/integration -run TestSmoke -v -count=1
HH_SMOKE=1 HH_SMOKE_URL=https://example.com go test ./internal/integration -run TestSmoke -v
```

```powershell
# PowerShell
$env:HH_SMOKE="1"; go test ./internal/integration -run TestSmoke -v -count=1
```

El test valida estructura, no valores que caducan: `200`, `FinalURL` parseable, seis
findings y un `422` para un destino interno con la misma configuración que salió a
internet. Además registra score, grado y el estado de cada cabecera para comparar a ojo.

Prueba ejecutada el 2026-12-02 contra `https://github.com`: **200, score 72, grade B**,
HSTS 25/25, CSP 17/30, Permissions-Policy ausente. Coincide con la evidencia manual
anterior. Riesgo residual: un proxy corporativo o un firewall del entorno pueden alterar
el resultado; un fallo `x509` apunta a TD-006 (CA de la imagen) y un 504 al
`inspectTimeout` del handler.

## TD-004 — Rangos SSRF no cubiertos

**Estado: RESUELTA** el 2026-12-02 para Teredo y NAT64. Queda una entrada residual
al final de esta sección.

### Cerrado en este cambio

| Rango | Tratamiento | Motivo |
|---|---|---|
| `2001::/32` (Teredo, `2001:0000::/32`) | **Bloqueo del prefijo completo** | El tráfico no viaja al destino que aparenta; la IPv4 del cliente va codificada con XOR y se alcanza un túnel, no un host. Un auditor no tiene razón legítima para alcanzarlo. |
| `64:ff9b::/96` (NAT64 *well-known*) | **Extracción de la IPv4 embebida** y evaluación recursiva | Bloquear el prefijo entero impediría auditar sitios públicos IPv4 desde una red con NAT64. Lo peligroso es el mapeo de una IPv4 interna, y eso es exactamente lo que se detecta. |
| `64:ff9b:1::/48` (NAT64 *local-use*, RFC 8215) | Misma extracción | Añadido por ser la misma clase de riesgo y compartir formato de últimos 32 bits. |

Así, `64:ff9b::808:808` (8.8.8.8) se permite, mientras `64:ff9b::7f00:1` (127.0.0.1)
y `64:ff9b::a9fe:a9fe` (169.254.169.254) se bloquean. `PermitLoopback` no exime
ninguno de los dos casos: la comprobación es sobre el prefijo NAT64, no sobre la
IPv4 resultante como loopback literal.

Verificado con pruebas unitarias (extracción, bloqueo, no-bloqueo de vecinos
públicos, resolución DNS y redirección a destino NAT64) y contra el servidor en
ejecución: siete destinos internos devolvieron **422** y `https://github.com`
siguió devolviendo **200 con score 72**.

### Residual (no cubierto, aceptado)

- **`2001::/32` fuera del espacio Teredo:** el prefijo `2001::/32` es exactamente
  Teredo; otros bloques `2001:xxxx::/32` son asignaciones independientes y no se
  ven afectados (hay test que lo comprueba con `2001:db8::/32` y `2001:4860::/32`).
- **Túnel 6rd (`2001::/32` variantes por proveedor) y `2001:20::/28` (ORCHIDv2):**
  no bloqueados; ORCHIDv2 no es enrutable y 6rd usa prefijos propios del ISP.
- **DNS rebinding con TTL alto:** cubierto por `Dialer.Control`, no por la lista.

Bloqueados en total: loopback, RFC 1918, link-local, CGNAT, ULA, multicast,
broadcast, `0.0.0.0/8`, `192.0.0.0/24`, `192.88.99.0/24`, `198.18.0.0/15`,
`240.0.0.0/4`, `fe80::/10`, `2001::/32`, `2002::/16`, `::/128`, más la IPv4
embebida en los dos prefijos NAT64.

## TD-005 — Frontend no renderizado en un navegador real

**Estado: RESUELTA y verificada en CI** el 2026-12-02.

Se añadió Playwright 1.65.2 (`@playwright/test`, versión exacta) con un humo de dos
casos en `frontend/e2e/smoke.spec.ts`:

1. Éxito: intercepta `POST /api/inspect` con un informe A+ y comprueba en Chromium real
   el grado, la puntuación, la fila de CSP y el panel de remediación.
2. Error: intercepta un `422 blocked_target` y comprueba el `role="alert"` con el
   mensaje de destino interno.

El e2e arranca `npm run build && npm run preview` en `127.0.0.1:4173` y no depende de
la API real ni de red externa. Ejecutado en esta máquina: **2/2 tests en verde**.

CI incorpora un job `e2e` separado con `npx playwright install --with-deps chromium` y
subida del informe si falla. Primera ejecución real en GitHub Actions: job
**Frontend (Playwright) en verde en 38 s**, con la instalación de Chromium y sus
dependencias de sistema incluidas. Repositorio:
`https://github.com/phyrateborquez/http-hardening-inspector`.

Limitación consciente: el humo valida el render de la interfaz con respuestas
controladas, no la integración completa navegador → binario Go sirviendo `dist`.

## TD-006 — Imagen de contenedor no construida localmente

**Estado: RESUELTA y verificada en CI** el 2026-12-02.

No hay Docker instalado en esta máquina. El `Dockerfile` es multietapa (Node para el
frontend, Go para el binario estático, `distroless/static:nonroot` como imagen final) y
el job `docker` de CI ahora no solo construye: carga la imagen en el daemon
(`load: true`), la inspecciona (`USER nonroot:nonroot`, puerto 8080, tamaño), la arranca
y comprueba con `curl`:

- `GET /` responde 200, `text/html` y CSP con `default-src 'self'`;
- el asset `/static/js/*.js` referenciado responde 200 (valida `-static-dir /static`);
- un destino interno devuelve **422** (escudo SSRF activo dentro del contenedor);
- un body no JSON devuelve 400/415;
- el archivo `/etc/ssl/certs/ca-certificates.crt` existe y no está vacío;
- `docker stop` termina sin error (apagado ordenado).

Sustituto local aplicado: el mismo binario con `-static-dir ../frontend/dist` se probó
a mano (200, CSP y 422) y la suite de integración ya cubre ese comportamiento.

Primera ejecución real en GitHub Actions: job **Container image en verde en 1 m 59 s**.
Se construyeron `node:24-alpine` y `golang:1.26-alpine`, arrancó
`distroless/static-debian12:nonroot` y pasaron todas las comprobaciones, incluido el
archivo de CA y el 422 del escudo SSRF dentro del contenedor.

**Riesgo concreto:** `distroless/static` incluye certificados CA, necesarios para las
peticiones HTTPS salientes; si se cambiara la imagen base por `scratch`, el escudo SSRF
seguiría funcionando pero las auditorías fallarían por TLS. La comprobación de CA del
job cubre esa regresión.

## TD-007 — Criterio de autoevaluación cubierto por pruebas, no en producción

**Estado:** cerrado como prueba automatizada.

El criterio «el propio servicio audita como A o A+» no se puede satisfacer llamando a la
API en producción: `PermitLoopback` está apagado y el escudo rechaza loopback, que es
justamente lo que debe hacer. Se cumple con dos pruebas de integración
(`TestSelfAuditScoresAOrBetter` y `TestSelfAuditAPIEndpointScoresAOrBetter`) que
construyen el servicio con la exención de pruebas y lo auditan de extremo a extremo.

Resultado observado: frontend estático **98/100, grado A**; endpoint de API **91/100,
grado A**. Ninguno llega a A+ porque HSTS no declara `preload`, y declararlo sin estar en
la lista de precarga sería engañoso.

## Nota — `overrides` de npm

`frontend/package.json` fija `glob@15.0.0` y `minimatch@11.0.10` como `overrides` para
cerrar cinco vulnerabilidades moderadas que entraban por `@vue/test-utils` →
`js-beautify`. Las dependencias afectadas eran de desarrollo, pero se cierran igualmente:
`npm audit` da ahora **0 vulnerabilidades** y las 32 pruebas siguen pasando.
