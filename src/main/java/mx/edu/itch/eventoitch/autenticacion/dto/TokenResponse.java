package mx.edu.itch.eventoitch.autenticacion.dto;

/**
 * Par de tokens de una sesión.
 *
 * @param expiraEn segundos de vida del access token
 */
public record TokenResponse(
        Long usuarioId,
        String accessToken,
        String refreshToken,
        String tipoToken,
        long expiraEn) {
}
