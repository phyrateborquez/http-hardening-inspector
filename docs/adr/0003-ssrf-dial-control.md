# ADR 0003 — Validación SSRF en el momento de conectar

## Estado

Aceptado. Aprobado por el jefe el 2026-12-01.

## Contexto

Validar la URL antes de pedirla no basta. Un atacante puede:

- Devolver una IP pública en la primera consulta DNS y una privada al conectar (DNS rebinding).
- Responder con un 302 hacia `169.254.169.254`.
- Escribir la IP de formas alternativas (octal, hexadecimal, decimal, IPv4 mapeada en IPv6).

En los tres casos, una comprobación basada en el nombre del host o en una resolución previa
dice "adelante" y la conexión termina en un destino interno.

## Decisión

La autorización se decide sobre la dirección que el socket está a punto de usar, en
`net.Dialer.Control`, y se repite en cada salto de redirección.

Concretamente:
- Esquema en lista blanca `http`/`https`, puertos por defecto, longitud máxima de URL.
- Rechazo de credenciales embebidas y de literales IP ofuscados.
- Resolución DNS previa y rechazo si cualquier dirección resuelta es interna.
- Bloqueo de loopback, RFC 1918, link-local (incluido `169.254.169.254`), CGNAT, ULA,
  multicast y broadcast; `::ffff:a.b.c.d` se des-mapea antes de validar.
- Máximo 5 redirecciones, cada una revalidada.
- Timeout total de 5 segundos, cuerpo nunca leído, `Transport.Proxy = nil`.

## Consecuencias

- La defensa no depende del orden de las comprobaciones ni de la caché DNS.
- Las pruebas usan un resolutor falso para modelar el rebinding, sin red real.
- Un destino legítimo detrás de una IP compartida con rango bloqueado se rechaza; es el
  precio de fallar cerrado.
