package mx.edu.itch.eventoitch.autenticacion.security;

import lombok.RequiredArgsConstructor;
import mx.edu.itch.eventoitch.autenticacion.config.CookieProperties;
import mx.edu.itch.eventoitch.autenticacion.config.JwtProperties;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * Construye la cookie que transporta el refresh token. Es {@code HttpOnly} para que el JavaScript del
 * frontend nunca pueda leerla, {@code SameSite=Strict} para que el navegador no la mande desde otros
 * sitios y su {@code Path} se limita a {@code /api/v1/auth} para que no viaje a los demás servicios.
 * Ver ADR-0002.
 */
@Component
@RequiredArgsConstructor
public class RefreshCookie {

    public static final String NOMBRE = "eventoitch_refresh";
    private static final String RUTA = "/api/v1/auth";

    private final JwtProperties jwtProperties;
    private final CookieProperties cookieProperties;

    /**
     * Cookie con el refresh token y la misma vida que el token.
     */
    public ResponseCookie crear(String refreshToken) {
        return construir(refreshToken, jwtProperties.refreshExpiracion());
    }

    /**
     * Cookie vacía con vida cero; el navegador borra la que tenga guardada.
     */
    public ResponseCookie eliminar() {
        return construir("", Duration.ZERO);
    }

    private ResponseCookie construir(String valor, Duration vida) {
        return ResponseCookie.from(NOMBRE, valor)
                .httpOnly(true)
                .secure(cookieProperties.segura())
                .sameSite("Strict")
                .path(RUTA)
                .maxAge(vida)
                .build();
    }
}
