package mx.edu.itch.eventoitch.autenticacion.client;

import java.time.Instant;

/**
 * Datos de ms-usuarios que necesita este servicio; el resto de campos de la respuesta se ignoran.
 * {@code tipoUsuario} es texto para aceptar tipos que ms-usuarios agregue sin cambiar este servicio.
 *
 * @param fechaBaja última vez que el administrador lo dio de baja; {@code null} si nunca
 */
public record UsuarioRemoto(Long id, String email, String tipoUsuario, Instant fechaBaja) {
}
