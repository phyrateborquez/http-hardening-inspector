# HTTP Hardening Inspector

[![CI](https://github.com/phyrateborquez/http-hardening-inspector/actions/workflows/ci.yml/badge.svg)](https://github.com/phyrateborquez/http-hardening-inspector/actions/workflows/ci.yml)

Auditor de cabeceras de seguridad HTTP. Introduce una URL y obtiene una nota de **A+ a F**,
el detalle de cada cabecera y los cambios exactos para corregirla en **Cloudflare** o
**Apache (`.htaccess`)**.

## Como funciona

```
Navegador  ->  POST /api/inspect  ->  Go (app.Inspector)  ->  safefetch  ->  sitio auditado
                                          |
                                          +-> dominio puro: evaluadores, puntuacion, remediacion
```

- **Backend:** Go 1.26, solo biblioteca estandar, arquitectura hexagonal.
- **Frontend:** Vue 3 + TypeScript estricto + Tailwind CSS 4, empaquetado con Rsbuild.
- **Cabeceras evaluadas:** CSP, HSTS, Permissions-Policy, X-Frame-Options,
  X-Content-Type-Options y Referrer-Policy.

## Desarrollo

Backend:

```bash
cd backend
go test ./...
go run ./cmd/inspector -addr :8080
```

Frontend (proxy `/api` hacia el backend en el puerto 8080):

```bash
cd frontend
npm install
npm run dev
```

Prueba de humo contra internet (opcional, fuera de CI):

```bash
cd backend
HH_SMOKE=1 go test ./internal/integration -run TestSmoke -v -count=1
# PowerShell: $env:HH_SMOKE="1"; go test ./internal/integration -run TestSmoke -v -count=1
```

End-to-end en navegador real (Playwright):

```bash
cd frontend
npx playwright install chromium
npm run test:e2e
```

## Produccion

El binario puede servir el frontend compilado:

```bash
cd frontend && npm run build
cd ../backend && go build -o inspector ./cmd/inspector
./inspector -addr :8080 -static-dir ../frontend/dist
```

Imagen de contenedor:

```bash
docker build -t http-hardening-inspector .
docker run --rm -p 8080:8080 http-hardening-inspector
```

## Seguridad

- Escudo SSRF: validacion en `net.Dialer.Control` sobre la IP real de conexion, bloqueo de
  loopback, RFC 1918, link-local, CGNAT, ULA, Teredo, 6to4 y la IPv4 embebida en NAT64.
- Timeout de 5 segundos, sin reenvio de cabeceras del cliente, sin proxy del entorno.
- Rate limiting por IP (token bucket) y errores que nunca revelan detalles internos.
- El servicio aplica a si mismo las cabeceras que audita.

## Documentacion

- `docs/design.md` — diseno general y criterios de aceptacion.
- `docs/architecture.md` — arquitectura hexagonal y flujo.
- `docs/patterns.md` — patrones de diseno.
- `docs/ui-ux-style-guide.md` — guia visual y de accesibilidad.
- `docs/tech-debt.md` — deuda tecnica conocida.
- `docs/adr/` — decisiones de arquitectura.

NOTA: esto fue construido por agentes de IA, en la marcha blanca de un workflow agéntico recién creado.
