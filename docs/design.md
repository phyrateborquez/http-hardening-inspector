# Diseño general

## Objetivo

Que cualquier persona pueda comprobar en segundos si un sitio aplica las cabeceras de
seguridad HTTP básicas, entender qué riesgo implica cada ausencia y copiar la línea exacta
que la corrige en su proveedor de CDN o en su servidor Apache.

## Alcance del MVP

Dentro:
- Auditoría de CSP, HSTS, Permissions-Policy, X-Frame-Options, X-Content-Type-Options y Referrer-Policy.
- Grado A+ a F con puntuación 0-100.
- Remediación para Cloudflare y `.htaccess`.
- Rate limit por IP y endurecimiento del propio servicio.

Fuera del MVP:
- Histórico de auditorías, cuentas de usuario, crawl de sitios completos.
- Análisis de la respuesta HTTP más allá de cabeceras y cadena de redirecciones.

## Usuarios

- Desarrollador que quiere verificar su propio despliegue.
- Revisor que audita el sitio de un tercero.
- Estudiante que quiere aprender qué hace cada cabecera.

## Historias

1. Como visitante quiero pegar una URL y ver mi grado sin registrarme.
2. Como desarrollador quiero ver qué falta y por qué importa.
3. Como administrador quiero copiar un snippet listo para pegar.
4. Como operador no quiero que mi servicio se use para escanear redes internas.

## Criterios de aceptación

- Una URL publicada sin cabeceras relevantes obtiene F.
- Una URL servida por HTTPS con las seis cabeceras bien configuradas obtiene A o A+.
- Un sitio servido por HTTP plano no puede superar B: HSTS se ignora sin TLS y su
  puntuación baja a 0 (máximo 75/100).
- Cualquier destino interno se rechaza con 422 sin revelar la IP interna.
- El propio servicio audita como A o A+.
- Ningún valor procedente del destino auditado se interpreta como HTML en la interfaz.
