package mx.edu.itch.eventoitch.autenticacion.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

/**
 * Asignación de contraseña por un administrador a un usuario ya existente en ms-usuarios.
 */
public record CredencialRequest(@NotNull Long usuarioId, @NotBlank @Size(min = 8, max = 72) String password) {
}
