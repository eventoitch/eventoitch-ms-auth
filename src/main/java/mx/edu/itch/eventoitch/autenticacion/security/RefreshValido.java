package mx.edu.itch.eventoitch.autenticacion.security;

import java.time.Instant;

/**
 * Datos de un refresh token con firma y vigencia válidas.
 *
 * @param emitidoEn claim {@code iat}, con precisión de segundos
 */
public record RefreshValido(Long usuarioId, Instant emitidoEn) {
}
