package mx.edu.itch.eventoitch.autenticacion.client;

import feign.RequestInterceptor;
import feign.Response;
import feign.codec.ErrorDecoder;
import lombok.extern.slf4j.Slf4j;
import mx.edu.itch.eventoitch.autenticacion.exception.ConflictoException;
import mx.edu.itch.eventoitch.autenticacion.exception.ServicioNoDisponibleException;
import mx.edu.itch.eventoitch.autenticacion.exception.SolicitudInvalidaException;
import mx.edu.itch.eventoitch.autenticacion.security.JwtService;
import org.springframework.context.annotation.Bean;
import org.springframework.http.HttpHeaders;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.io.InputStream;

/**
 * Configuración exclusiva de {@link UsuariosClient}. No lleva {@code @Configuration} a propósito: así estos
 * beans solo aplican a este cliente y no a otros clientes Feign que se agreguen después.
 */
@Slf4j
public class UsuariosClientConfig {

    private static final String MENSAJE_GENERICO = "Error en el servicio de usuarios";

    /**
     * Cada llamada lleva un token de servicio recién emitido (vida de 1 minuto).
     */
    @Bean
    RequestInterceptor tokenDeServicio(JwtService jwtService) {
        return plantilla -> plantilla.header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtService.emitirTokenServicio());
    }

    /**
     * Traduce los errores de ms-usuarios a excepciones propias. El 404 no llega aquí: con {@code dismiss404}
     * Feign lo convierte en {@code Optional.empty()}.
     */
    @Bean
    ErrorDecoder errorDecoderUsuarios(JsonMapper jsonMapper) {
        return (metodo, respuesta) -> {
            String mensaje = leerMensaje(jsonMapper, respuesta);
            return switch (respuesta.status()) {
                case 409 -> new ConflictoException(mensaje);
                case 400 -> new SolicitudInvalidaException(mensaje);
                default -> {
                    log.error("ms-usuarios respondió {} en {}: {}", respuesta.status(), metodo, mensaje);
                    yield new ServicioNoDisponibleException("El servicio de usuarios no está disponible");
                }
            };
        };
    }

    private static String leerMensaje(JsonMapper jsonMapper, Response respuesta) {
        if (respuesta.body() == null) {
            return MENSAJE_GENERICO;
        }
        try (InputStream cuerpo = respuesta.body().asInputStream()) {
            ErrorRemoto error = jsonMapper.readValue(cuerpo, ErrorRemoto.class);
            return error.mensaje() != null ? error.mensaje() : MENSAJE_GENERICO;
        } catch (IOException | JacksonException e) {
            return MENSAJE_GENERICO;
        }
    }

    private record ErrorRemoto(String mensaje) {
    }
}
