package mx.edu.itch.eventoitch.autenticacion.client;

import mx.edu.itch.eventoitch.autenticacion.entity.TipoUsuario;

/**
 * Cuerpo para crear un usuario en ms-usuarios.
 */
public record NuevoUsuarioRemoto(
        String nombre,
        String apellidos,
        String numeroControl,
        String email,
        String telefono,
        TipoUsuario tipoUsuario
) {
}
