package mx.edu.itch.eventoitch.autenticacion.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * @param segura si la cookie del refresh lleva el atributo {@code Secure}; solo se apaga en desarrollo
 *               cuando el navegador no trata a localhost como contexto seguro
 */
@ConfigurationProperties(prefix = "seguridad.cookie")
public record CookieProperties(boolean segura) {
}
