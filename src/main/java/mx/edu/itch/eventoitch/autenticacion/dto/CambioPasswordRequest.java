package mx.edu.itch.eventoitch.autenticacion.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Cambio de contraseña del propio usuario. Pide la actual para que una sesión abierta en un equipo
 * ajeno no baste para quedarse con la cuenta. El máximo de 72 caracteres es el límite de BCrypt.
 */
public record CambioPasswordRequest(
        @NotBlank(message = "Escribe tu contraseña actual") String passwordActual,
        @NotBlank(message = "Escribe la contraseña nueva")
        @Size(min = 8, max = 72, message = "La contraseña nueva debe tener entre 8 y 72 caracteres")
        String passwordNueva
) {
}
