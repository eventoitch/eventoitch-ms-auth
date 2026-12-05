package mx.edu.itch.eventoitch.autenticacion.service.impl;

import io.jsonwebtoken.JwtException;
import mx.edu.itch.eventoitch.autenticacion.client.NuevoUsuarioRemoto;
import mx.edu.itch.eventoitch.autenticacion.client.UsuarioRemoto;
import mx.edu.itch.eventoitch.autenticacion.client.UsuariosClient;
import mx.edu.itch.eventoitch.autenticacion.dto.CambioPasswordRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.CredencialRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.LoginRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.RefreshRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.RegistroRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.TokenResponse;
import mx.edu.itch.eventoitch.autenticacion.entity.Credencial;
import mx.edu.itch.eventoitch.autenticacion.entity.TipoUsuario;
import mx.edu.itch.eventoitch.autenticacion.exception.CredencialesInvalidasException;
import mx.edu.itch.eventoitch.autenticacion.exception.RecursoNoEncontradoException;
import mx.edu.itch.eventoitch.autenticacion.exception.SolicitudInvalidaException;
import mx.edu.itch.eventoitch.autenticacion.repository.CredencialRepository;
import mx.edu.itch.eventoitch.autenticacion.security.HashTokens;
import mx.edu.itch.eventoitch.autenticacion.security.JwtService;
import mx.edu.itch.eventoitch.autenticacion.security.RefreshValido;
import mx.edu.itch.eventoitch.autenticacion.service.AutenticacionService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

@Service
public class AutenticacionServiceImpl implements AutenticacionService {

    private static final TipoUsuario TIPO_AUTORREGISTRO = TipoUsuario.ESTUDIANTE;
    private static final String TIPO_TOKEN = "Bearer";
    private static final String CREDENCIALES_INVALIDAS = "Usuario o contraseña incorrectos";
    private static final String SESION_INVALIDA = "La sesión no es válida; inicie sesión de nuevo";

    private final CredencialRepository repository;
    private final UsuariosClient usuariosClient;
    private final JwtService jwtService;
    private final PasswordEncoder passwordEncoder;
    private final String hashFicticio;

    public AutenticacionServiceImpl(CredencialRepository repository, UsuariosClient usuariosClient,
                                    JwtService jwtService, PasswordEncoder passwordEncoder) {
        this.repository = repository;
        this.usuariosClient = usuariosClient;
        this.jwtService = jwtService;
        this.passwordEncoder = passwordEncoder;
        this.hashFicticio = passwordEncoder.encode("hash-ficticio-para-igualar-tiempos");
    }

    @Override
    @Transactional
    public TokenResponse registrar(RegistroRequest request) {
        if (request.tipoUsuario() != null && request.tipoUsuario() != TIPO_AUTORREGISTRO) {
            throw new SolicitudInvalidaException("Solo se permite el autorregistro como ESTUDIANTE");
        }
        UsuarioRemoto usuario = usuariosClient.crear(aNuevoUsuario(request));

        Credencial credencial = repository.findByUsuarioId(usuario.id()).orElseGet(Credencial::new);
        asignarDatos(credencial, usuario, request.password());
        return abrirSesion(credencial, usuario.tipoUsuario());
    }

    @Override
    @Transactional
    public void asignarCredencial(CredencialRequest request) {
        UsuarioRemoto usuario = usuariosClient.buscarActivo(request.usuarioId())
                .orElseThrow(() -> new RecursoNoEncontradoException("No existe el usuario con id " + request.usuarioId()));
        Credencial credencial = repository.findByUsuarioId(usuario.id()).orElseGet(Credencial::new);
        asignarDatos(credencial, usuario, request.password());
        credencial.setTokenActivo(null);
        repository.save(credencial);
    }

    @Override
    @Transactional(noRollbackFor = CredencialesInvalidasException.class)
    public TokenResponse login(LoginRequest request) {
        UsuarioRemoto usuario = usuariosClient.buscarActivoPorEmail(normalizar(request.username())).orElse(null);
        Credencial credencial = buscarPorPassword(usuario, request.password())
                .orElseThrow(() -> new CredencialesInvalidasException(CREDENCIALES_INVALIDAS));
        sincronizarUsername(credencial, usuario);
        return abrirSesion(credencial, usuario.tipoUsuario());
    }

    @Override
    @Transactional(noRollbackFor = CredencialesInvalidasException.class)
    public TokenResponse refrescar(RefreshRequest request) {
        RefreshValido refresh = validarRefresh(request.refreshToken());
        Credencial credencial = repository.findByUsuarioId(refresh.usuarioId())
                .orElseThrow(() -> new CredencialesInvalidasException(SESION_INVALIDA));
        if (!HashTokens.sha256(request.refreshToken()).equals(credencial.getTokenActivo())) {
            credencial.setTokenActivo(null);
            throw new CredencialesInvalidasException(SESION_INVALIDA);
        }
        UsuarioRemoto usuario = usuarioVigente(credencial, SESION_INVALIDA);
        if (emitidoAntesDeLaBaja(refresh, usuario)) {
            credencial.setTokenActivo(null);
            throw new CredencialesInvalidasException(SESION_INVALIDA);
        }
        sincronizarUsername(credencial, usuario);
        return abrirSesion(credencial, usuario.tipoUsuario());
    }

    @Override
    @Transactional
    public void cerrarSesion(Long usuarioId) {
        repository.findByUsuarioId(usuarioId).ifPresent(credencial -> credencial.setTokenActivo(null));
    }

    @Override
    @Transactional
    public TokenResponse cambiarPassword(Long usuarioId, CambioPasswordRequest request) {
        Credencial credencial = repository.findByUsuarioId(usuarioId)
                .orElseThrow(() -> new CredencialesInvalidasException(SESION_INVALIDA));
        if (!passwordEncoder.matches(request.passwordActual(), credencial.getPasswordHash())) {
            throw new SolicitudInvalidaException("La contraseña actual no es correcta");
        }
        if (request.passwordActual().equals(request.passwordNueva())) {
            throw new SolicitudInvalidaException("La contraseña nueva debe ser distinta de la actual");
        }
        UsuarioRemoto usuario = usuarioVigente(credencial, SESION_INVALIDA);
        credencial.setPasswordHash(passwordEncoder.encode(request.passwordNueva()));
        return abrirSesion(credencial, usuario.tipoUsuario());
    }

    /**
     * Busca la credencial del usuario de ms-usuarios y compara la contraseña. Si no hay usuario o credencial
     * se compara igual contra un hash ficticio, para que el tiempo de respuesta no revele qué emails existen.
     */
    private Optional<Credencial> buscarPorPassword(UsuarioRemoto usuario, String password) {
        Optional<Credencial> credencial = Optional.ofNullable(usuario).flatMap(u -> repository.findByUsuarioId(u.id()));
        String hash = credencial.map(Credencial::getPasswordHash).orElse(hashFicticio);
        boolean coincide = passwordEncoder.matches(password, hash);
        return credencial.filter(c -> coincide);
    }

    /**
     * Email, rol y estado viven en ms-usuarios: si el usuario fue dado de baja, se cierra su sesión.
     */
    private UsuarioRemoto usuarioVigente(Credencial credencial, String mensajeSiInactivo) {
        UsuarioRemoto usuario = usuariosClient.buscarActivo(credencial.getUsuarioId()).orElse(null);
        if (usuario == null) {
            credencial.setTokenActivo(null);
            throw new CredencialesInvalidasException(mensajeSiInactivo);
        }
        return usuario;
    }

    /**
     * Actualiza la copia del email, que es también el {@code sub} de los tokens, si el administrador lo cambió
     * en ms-usuarios.
     */
    private void sincronizarUsername(Credencial credencial, UsuarioRemoto usuario) {
        credencial.setUsername(normalizar(usuario.email()));
    }

    /**
     * Una sesión abierta antes de una baja no debe revivir cuando el administrador da de alta al usuario: debe
     * volver a iniciar sesión. El {@code iat} solo tiene segundos, así que ante la duda (mismo segundo) se
     * rechaza.
     */
    private static boolean emitidoAntesDeLaBaja(RefreshValido refresh, UsuarioRemoto usuario) {
        return usuario.fechaBaja() != null
                && !refresh.emitidoEn().isAfter(usuario.fechaBaja().truncatedTo(ChronoUnit.SECONDS));
    }

    private RefreshValido validarRefresh(String refreshToken) {
        try {
            return jwtService.validarRefresh(refreshToken);
        } catch (JwtException | IllegalArgumentException e) {
            throw new CredencialesInvalidasException(SESION_INVALIDA);
        }
    }

    private void asignarDatos(Credencial credencial, UsuarioRemoto usuario, String password) {
        credencial.setUsuarioId(usuario.id());
        credencial.setUsername(normalizar(usuario.email()));
        credencial.setPasswordHash(passwordEncoder.encode(password));
    }

    private TokenResponse abrirSesion(Credencial credencial, String rol) {
        String access = jwtService.emitirAccess(credencial, rol);
        String refresh = jwtService.emitirRefresh(credencial);
        credencial.setTokenActivo(HashTokens.sha256(refresh));
        credencial.setUltimoAcceso(Instant.now());
        repository.save(credencial);
        return new TokenResponse(credencial.getUsuarioId(), access, refresh, TIPO_TOKEN, jwtService.segundosVidaAccess());
    }

    private NuevoUsuarioRemoto aNuevoUsuario(RegistroRequest request) {
        return new NuevoUsuarioRemoto(request.nombre(), request.apellidos(), request.numeroControl(),
                request.email(), request.telefono(), TIPO_AUTORREGISTRO);
    }

    private static String normalizar(String email) {
        return email.trim().toLowerCase();
    }
}
