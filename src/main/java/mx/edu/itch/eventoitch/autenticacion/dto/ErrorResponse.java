package mx.edu.itch.eventoitch.autenticacion.dto;

import java.time.Instant;
import java.util.List;

/**
 * Formato de error común definido en ESTANDARES.md.
 */
public record ErrorResponse(
        Instant timestamp,
        int status,
        String error,
        String mensaje,
        String ruta,
        List<DetalleError> detalles
) {

    public record DetalleError(String campo, String mensaje) {
    }
}
