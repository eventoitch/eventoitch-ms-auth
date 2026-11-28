package mx.edu.itch.eventoitch.autenticacion.security;

/**
 * Identidad extraída de un access token válido.
 */
public record UsuarioAutenticado(Long usuarioId, String username, String rol) {
}
