package mx.edu.itch.eventoitch.autenticacion.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import mx.edu.itch.eventoitch.autenticacion.config.JwtProperties;
import mx.edu.itch.eventoitch.autenticacion.entity.Credencial;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

/**
 * Emite y valida los JWT de EventoITCH. ms-autenticacion es el único servicio que emite tokens.
 *
 * <p>Tres tipos, distinguidos por el claim {@code tipo}:</p>
 * <ul>
 *   <li>{@code ACCESS}: acceso a los recursos; vida corta.</li>
 *   <li>{@code REFRESH}: solo sirve para pedir un par nuevo a este servicio.</li>
 *   <li>{@code SERVICIO}: llamadas de este servicio a los endpoints internos de otros.</li>
 * </ul>
 * <p>Cada token lleva un {@code jti} aleatorio para que dos tokens emitidos en el mismo segundo sean
 * distintos; sin él la rotación de refresh tokens podría repetir el mismo valor.</p>
 */
@Service
public class JwtService {

    static final String CLAIM_TIPO = "tipo";
    static final String CLAIM_USUARIO_ID = "usuarioId";
    static final String CLAIM_ROL = "rol";
    static final String TIPO_ACCESS = "ACCESS";
    static final String TIPO_REFRESH = "REFRESH";
    static final String TIPO_SERVICIO = "SERVICIO";
    static final String NOMBRE_SERVICIO = "ms-autenticacion";
    static final Duration VIGENCIA_TOKEN_SERVICIO = Duration.ofMinutes(1);

    private final SecretKey clave;
    private final JwtProperties properties;

    /**
     * @throws io.jsonwebtoken.security.WeakKeyException si el secreto tiene menos de 256 bits
     */
    public JwtService(JwtProperties properties) {
        this.properties = properties;
        this.clave = Keys.hmacShaKeyFor(properties.secreto().getBytes(StandardCharsets.UTF_8));
    }

    /**
     * @param rol {@code tipoUsuario} vigente en ms-usuarios; se emite como claim {@code rol}
     */
    public String emitirAccess(Credencial credencial, String rol) {
        return construir(credencial.getUsername(), TIPO_ACCESS, properties.accessExpiracion())
                .claim(CLAIM_USUARIO_ID, credencial.getUsuarioId())
                .claim(CLAIM_ROL, rol)
                .compact();
    }

    public String emitirRefresh(Credencial credencial) {
        return construir(credencial.getUsername(), TIPO_REFRESH, properties.refreshExpiracion())
                .claim(CLAIM_USUARIO_ID, credencial.getUsuarioId())
                .compact();
    }

    public String emitirTokenServicio() {
        return construir(NOMBRE_SERVICIO, TIPO_SERVICIO, VIGENCIA_TOKEN_SERVICIO).compact();
    }

    public long segundosVidaAccess() {
        return properties.accessExpiracion().toSeconds();
    }

    /**
     * @throws JwtException si el token no es un access token válido y vigente
     */
    public UsuarioAutenticado validarAccess(String token) {
        Claims claims = validar(token, TIPO_ACCESS);
        return new UsuarioAutenticado(extraerUsuarioId(claims), claims.getSubject(), extraerRol(claims));
    }

    /**
     * @return el {@code usuarioId} y el momento de emisión del refresh token
     * @throws JwtException si el token no es un refresh token válido y vigente
     */
    public RefreshValido validarRefresh(String token) {
        Claims claims = validar(token, TIPO_REFRESH);
        return new RefreshValido(extraerUsuarioId(claims), claims.getIssuedAt().toInstant());
    }

    private JwtBuilder construir(String subject, String tipo, Duration vigencia) {
        Instant ahora = Instant.now();
        return Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject(subject)
                .claim(CLAIM_TIPO, tipo)
                .issuedAt(Date.from(ahora))
                .expiration(Date.from(ahora.plus(vigencia)))
                // Algoritmo explícito: sin él, jjwt usa HS384/HS512 si el secreto mide 48 bytes o más.
                .signWith(clave, Jwts.SIG.HS256);
    }

    private Claims validar(String token, String tipoEsperado) {
        Claims claims = Jwts.parser().verifyWith(clave).build().parseSignedClaims(token).getPayload();
        if (!tipoEsperado.equals(claims.get(CLAIM_TIPO, String.class))) {
            throw new JwtException("Se esperaba un token de tipo " + tipoEsperado);
        }
        return claims;
    }

    private Long extraerUsuarioId(Claims claims) {
        Number usuarioId = claims.get(CLAIM_USUARIO_ID, Number.class);
        if (usuarioId == null) {
            throw new JwtException("El token no contiene usuarioId");
        }
        return usuarioId.longValue();
    }

    private String extraerRol(Claims claims) {
        String rol = claims.get(CLAIM_ROL, String.class);
        if (rol == null || rol.isBlank()) {
            throw new JwtException("El token no contiene rol");
        }
        return rol;
    }
}
