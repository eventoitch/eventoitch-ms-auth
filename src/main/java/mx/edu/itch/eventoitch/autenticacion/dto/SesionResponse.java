package mx.edu.itch.eventoitch.autenticacion.dto;

/**
 * Sesión que ve el cliente. El refresh token no viaja en el cuerpo: va en una cookie HttpOnly (ADR-0002).
 *
 * @param expiraEn segundos de vida del access token
 */
public record SesionResponse(Long usuarioId, String accessToken, String tipoToken, long expiraEn) {

    public static SesionResponse de(TokenResponse tokens) {
        return new SesionResponse(tokens.usuarioId(), tokens.accessToken(), tokens.tipoToken(), tokens.expiraEn());
    }
}
