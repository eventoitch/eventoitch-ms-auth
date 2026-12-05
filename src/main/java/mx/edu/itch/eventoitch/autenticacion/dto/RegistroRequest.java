package mx.edu.itch.eventoitch.autenticacion.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import mx.edu.itch.eventoitch.autenticacion.entity.TipoUsuario;

/**
 * Autorregistro: datos del usuario para ms-usuarios más la contraseña. {@code tipoUsuario} es opcional: el
 * autorregistro solo crea estudiantes; si llega otro tipo se rechaza. El máximo de 72 caracteres es el
 * límite de BCrypt.
 */
public record RegistroRequest(
        @NotBlank @Size(max = 100) String nombre,
        @NotBlank @Size(max = 150) String apellidos,
        @NotBlank @Size(max = 20) String numeroControl,
        @NotBlank @Email @Size(max = 150) String email,
        @Pattern(regexp = "\\d{10}", message = "debe tener 10 dígitos") String telefono,
        TipoUsuario tipoUsuario,
        @NotBlank @Size(min = 8, max = 72) String password
) {
}
