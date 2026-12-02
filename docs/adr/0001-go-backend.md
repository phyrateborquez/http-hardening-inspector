# ADR 0001 — Backend en Go con la biblioteca estándar

## Estado

Aceptado. Aprobado por el jefe el 2026-12-01.

## Contexto

El servicio hace peticiones salientes a URLs que el visitante controla. Es el escenario
clásico de SSRF, donde un error de validación expone la red interna o los metadatos del
proveedor cloud. Tenemos que validar la IP efectiva de conexión, no el nombre del host.

## Decisión

Go 1.26 con la biblioteca estándar, sin dependencias externas.

`net.Dialer.Control` se ejecuta después de resolver el DNS y antes de conectar, y recibe la
dirección que realmente se usará. Validar ahí cubre redirecciones, rebinding y literales IP
ofuscados con una sola comprobación.

## Consecuencias

- Cero dependencias: la superficie de cadena de suministro es el compilador y la stdlib.
- Binario estático apto para una imagen `scratch` o `distroless`.
- Los tipos del contrato se duplican en TypeScript; se acepta a cambio de no compartir runtime.

## Alternativas descartadas

- **Node.js:** válido y con tipos compartidos, pero la validación equivalente exige más
  piezas y más superficie de dependencias.
