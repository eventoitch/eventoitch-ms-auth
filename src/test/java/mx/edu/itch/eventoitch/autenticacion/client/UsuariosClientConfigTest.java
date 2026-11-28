package mx.edu.itch.eventoitch.autenticacion.client;

import feign.Request;
import feign.RequestTemplate;
import feign.Response;
import feign.codec.ErrorDecoder;
import mx.edu.itch.eventoitch.autenticacion.config.JwtProperties;
import mx.edu.itch.eventoitch.autenticacion.exception.ConflictoException;
import mx.edu.itch.eventoitch.autenticacion.exception.ServicioNoDisponibleException;
import mx.edu.itch.eventoitch.autenticacion.exception.SolicitudInvalidaException;
import mx.edu.itch.eventoitch.autenticacion.security.JwtService;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class UsuariosClientConfigTest {

    private final UsuariosClientConfig config = new UsuariosClientConfig();
    private final ErrorDecoder decoder = config.errorDecoderUsuarios(JsonMapper.builder().build());

    @Test
    void agregaTokenDeServicio() {
        JwtService jwtService = new JwtService(new JwtProperties(
                "secreto-de-pruebas-con-al-menos-treinta-y-dos-caracteres", Duration.ofMinutes(15), Duration.ofDays(7)));
        RequestTemplate plantilla = new RequestTemplate();

        config.tokenDeServicio(jwtService).apply(plantilla);

        assertThat(plantilla.headers().get("Authorization")).singleElement().asString().startsWith("Bearer ");
    }

    @Test
    void conflictoConservaElMensajeDeUsuarios() {
        Exception e = decoder.decode("crear", respuesta(409, "{\"status\":409,\"mensaje\":\"Ya existe un usuario activo\"}"));

        assertThat(e).isInstanceOf(ConflictoException.class).hasMessage("Ya existe un usuario activo");
    }

    @Test
    void datosRechazadosSonSolicitudInvalida() {
        assertThat(decoder.decode("crear", respuesta(400, "{\"mensaje\":\"Datos inválidos\"}")))
                .isInstanceOf(SolicitudInvalidaException.class);
    }

    @Test
    void cualquierOtroErrorEsServicioNoDisponible() {
        assertThat(decoder.decode("buscarActivo", respuesta(500, "no es json")))
                .isInstanceOf(ServicioNoDisponibleException.class)
                .hasMessage("El servicio de usuarios no está disponible");
    }

    private static Response respuesta(int status, String cuerpo) {
        Request request = Request.create(Request.HttpMethod.POST, "http://ms-usuarios", Map.of(), null,
                StandardCharsets.UTF_8, new RequestTemplate());
        return Response.builder().status(status).request(request).headers(Map.of())
                .body(cuerpo, StandardCharsets.UTF_8).build();
    }
}
