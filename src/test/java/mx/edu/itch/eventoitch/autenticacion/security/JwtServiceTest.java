package mx.edu.itch.eventoitch.autenticacion.security;

import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import mx.edu.itch.eventoitch.autenticacion.config.JwtProperties;
import mx.edu.itch.eventoitch.autenticacion.entity.Credencial;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtServiceTest {

    static final String SECRETO = "secreto-de-pruebas-con-al-menos-treinta-y-dos-caracteres";

    private final JwtService jwtService = new JwtService(
            new JwtProperties(SECRETO, Duration.ofMinutes(15), Duration.ofDays(7)));

    static Credencial credencial() {
        Credencial credencial = new Credencial();
        credencial.setUsuarioId(7L);
        credencial.setUsername("ana@itch.edu.mx");
        return credencial;
    }

    @Test
    void firmaSiempreConHs256AunqueElSecretoSeaLargo() {
        String secretoLargo = "x".repeat(64);
        JwtService servicio = new JwtService(new JwtProperties(secretoLargo, Duration.ofMinutes(15), Duration.ofDays(7)));

        String access = servicio.emitirAccess(credencial(), "DOCENTE");

        var header = Jwts.parser().verifyWith(Keys.hmacShaKeyFor(secretoLargo.getBytes(StandardCharsets.UTF_8)))
                .build().parseSignedClaims(access).getHeader();
        assertThat(header.getAlgorithm()).isEqualTo("HS256");
    }

    @Test
    void accessContieneLosClaimsDelEstandar() {
        String access = jwtService.emitirAccess(credencial(), "DOCENTE");

        var claims = Jwts.parser().verifyWith(Keys.hmacShaKeyFor(SECRETO.getBytes(StandardCharsets.UTF_8)))
                .build().parseSignedClaims(access).getPayload();
        assertThat(claims.getSubject()).isEqualTo("ana@itch.edu.mx");
        assertThat(claims.get("usuarioId", Number.class).longValue()).isEqualTo(7L);
        assertThat(claims.get("rol")).isEqualTo("DOCENTE");
        assertThat(claims.get("tipo")).isEqualTo("ACCESS");
        assertThat(claims.getExpiration().getTime() - claims.getIssuedAt().getTime()).isEqualTo(15 * 60 * 1000L);
    }

    @Test
    void validaAccessYRefreshPorSeparado() {
        String access = jwtService.emitirAccess(credencial(), "DOCENTE");
        String refresh = jwtService.emitirRefresh(credencial());

        assertThat(jwtService.validarAccess(access).usuarioId()).isEqualTo(7L);
        assertThat(jwtService.validarRefresh(refresh).usuarioId()).isEqualTo(7L);
        assertThatThrownBy(() -> jwtService.validarAccess(refresh)).isInstanceOf(JwtException.class);
        assertThatThrownBy(() -> jwtService.validarRefresh(access)).isInstanceOf(JwtException.class);
    }

    @Test
    void dosRefreshSeguidosSonDistintos() {
        assertThat(jwtService.emitirRefresh(credencial())).isNotEqualTo(jwtService.emitirRefresh(credencial()));
    }

    @Test
    void validarAccessDevuelveElRol() {
        String access = jwtService.emitirAccess(credencial(), "DOCENTE");

        assertThat(jwtService.validarAccess(access).rol()).isEqualTo("DOCENTE");
    }

    @Test
    void tokenDeServicioNoSirveComoAccess() {
        assertThatThrownBy(() -> jwtService.validarAccess(jwtService.emitirTokenServicio()))
                .isInstanceOf(JwtException.class);
    }
}
