package mx.edu.itch.eventoitch.autenticacion.config;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

/**
 * @param secreto           secreto HS256 compartido por todos los servicios; viene de JWT_SECRET
 * @param accessExpiracion  vida del access token; corta porque no se puede revocar
 * @param refreshExpiracion vida del refresh token; se revoca con logout o rotación
 */
@Validated
@ConfigurationProperties(prefix = "seguridad.jwt")
public record JwtProperties(@NotBlank String secreto, @NotNull Duration accessExpiracion,
                            @NotNull Duration refreshExpiracion) {
}
