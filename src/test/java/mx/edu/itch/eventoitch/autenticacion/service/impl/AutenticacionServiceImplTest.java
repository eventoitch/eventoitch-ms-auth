package mx.edu.itch.eventoitch.autenticacion.service.impl;

import mx.edu.itch.eventoitch.autenticacion.client.UsuarioRemoto;
import mx.edu.itch.eventoitch.autenticacion.client.UsuariosClient;
import mx.edu.itch.eventoitch.autenticacion.config.JwtProperties;
import mx.edu.itch.eventoitch.autenticacion.dto.CredencialRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.LoginRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.RefreshRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.RegistroRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.TokenResponse;
import mx.edu.itch.eventoitch.autenticacion.entity.Credencial;
import mx.edu.itch.eventoitch.autenticacion.entity.TipoUsuario;
import mx.edu.itch.eventoitch.autenticacion.exception.CredencialesInvalidasException;
import mx.edu.itch.eventoitch.autenticacion.exception.SolicitudInvalidaException;
import mx.edu.itch.eventoitch.autenticacion.repository.CredencialRepository;
import mx.edu.itch.eventoitch.autenticacion.security.HashTokens;
import mx.edu.itch.eventoitch.autenticacion.security.JwtService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

import mx.edu.itch.eventoitch.autenticacion.client.NuevoUsuarioRemoto;
import mx.edu.itch.eventoitch.autenticacion.dto.CambioPasswordRequest;
import org.mockito.ArgumentCaptor;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AutenticacionServiceImplTest {

    private static final String PASSWORD = "contrasena-segura";

    @Mock
    private CredencialRepository repository;
    @Mock
    private UsuariosClient usuariosClient;

    private final PasswordEncoder encoder = new BCryptPasswordEncoder(4);
    private final JwtService jwtService = new JwtService(new JwtProperties(
            "secreto-de-pruebas-con-al-menos-treinta-y-dos-caracteres", Duration.ofMinutes(15), Duration.ofDays(7)));
    private AutenticacionServiceImpl service;
    private Credencial credencial;

    @BeforeEach
    void setUp() {
        service = new AutenticacionServiceImpl(repository, usuariosClient, jwtService, encoder);
        credencial = new Credencial();
        credencial.setUsuarioId(7L);
        credencial.setUsername("ana@itch.edu.mx");
        credencial.setPasswordHash(encoder.encode(PASSWORD));
        lenient().when(repository.save(any(Credencial.class))).thenAnswer(inv -> inv.getArgument(0));
    }

    @Test
    void registroCreaUsuarioYAbreSesion() {
        when(usuariosClient.crear(any())).thenReturn(new UsuarioRemoto(7L, "ana@itch.edu.mx", "ESTUDIANTE", null));
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.empty());

        TokenResponse sesion = service.registrar(registro(TipoUsuario.ESTUDIANTE));

        assertThat(sesion.usuarioId()).isEqualTo(7L);
        assertThat(jwtService.validarAccess(sesion.accessToken()).rol()).isEqualTo("ESTUDIANTE");
    }

    @Test
    void registroNoPermiteTiposPrivilegiados() {
        assertThatThrownBy(() -> service.registrar(registro(TipoUsuario.ADMINISTRADOR)))
                .isInstanceOf(SolicitudInvalidaException.class);
        verify(usuariosClient, never()).crear(any());
    }

    @Test
    void registroSinTipoCreaUnEstudiante() {
        when(usuariosClient.crear(any())).thenReturn(new UsuarioRemoto(7L, "ana@itch.edu.mx", "ESTUDIANTE", null));
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.empty());

        service.registrar(registro(null));

        ArgumentCaptor<NuevoUsuarioRemoto> enviado = ArgumentCaptor.forClass(NuevoUsuarioRemoto.class);
        verify(usuariosClient).crear(enviado.capture());
        assertThat(enviado.getValue().tipoUsuario()).isEqualTo(TipoUsuario.ESTUDIANTE);
    }

    @Test
    void registroComoInvitadoYaNoSePermite() {
        assertThatThrownBy(() -> service.registrar(registro(TipoUsuario.INVITADO)))
                .isInstanceOf(SolicitudInvalidaException.class)
                .hasMessage("Solo se permite el autorregistro como ESTUDIANTE");
        verify(usuariosClient, never()).crear(any());
    }

    @Test
    void cambiarPasswordGuardaLaNuevaYAbreUnaSesionNueva() {
        String refreshAnterior = abrirSesionInicial();
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.of(credencial));
        when(usuariosClient.buscarActivo(7L)).thenReturn(Optional.of(new UsuarioRemoto(7L, "ana@itch.edu.mx", "ESTUDIANTE", null)));

        TokenResponse sesion = service.cambiarPassword(7L, new CambioPasswordRequest(PASSWORD, "nueva-contrasena"));

        assertThat(encoder.matches("nueva-contrasena", credencial.getPasswordHash())).isTrue();
        assertThat(credencial.getTokenActivo())
                .isEqualTo(HashTokens.sha256(sesion.refreshToken()))
                .isNotEqualTo(HashTokens.sha256(refreshAnterior));
        assertThat(jwtService.validarAccess(sesion.accessToken()).rol()).isEqualTo("ESTUDIANTE");
    }

    @Test
    void cambiarPasswordConLaActualIncorrectaNoCambiaNada() {
        String hashAnterior = credencial.getPasswordHash();
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.of(credencial));

        assertThatThrownBy(() -> service.cambiarPassword(7L, new CambioPasswordRequest("equivocada", "nueva-contrasena")))
                .isInstanceOf(SolicitudInvalidaException.class)
                .hasMessage("La contraseña actual no es correcta");
        assertThat(credencial.getPasswordHash()).isEqualTo(hashAnterior);
    }

    @Test
    void cambiarPasswordPorLaMismaNoSePermite() {
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.of(credencial));

        assertThatThrownBy(() -> service.cambiarPassword(7L, new CambioPasswordRequest(PASSWORD, PASSWORD)))
                .isInstanceOf(SolicitudInvalidaException.class)
                .hasMessage("La contraseña nueva debe ser distinta de la actual");
    }

    @Test
    void loginTomaElRolActualDeUsuariosYGuardaHashDelRefresh() {
        when(usuariosClient.buscarActivoPorEmail("ana@itch.edu.mx"))
                .thenReturn(Optional.of(new UsuarioRemoto(7L, "ana@itch.edu.mx", "ORGANIZADOR", null)));
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.of(credencial));

        TokenResponse sesion = service.login(new LoginRequest(" ANA@itch.edu.mx ", PASSWORD));

        assertThat(jwtService.validarAccess(sesion.accessToken()).rol()).isEqualTo("ORGANIZADOR");
        assertThat(credencial.getTokenActivo()).isEqualTo(HashTokens.sha256(sesion.refreshToken()));
        assertThat(credencial.getUltimoAcceso()).isNotNull();
    }

    @Test
    void loginAceptaTiposQueEsteServicioNoConoce() {
        when(usuariosClient.buscarActivoPorEmail("ana@itch.edu.mx"))
                .thenReturn(Optional.of(new UsuarioRemoto(7L, "ana@itch.edu.mx", "EGRESADO", null)));
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.of(credencial));

        TokenResponse sesion = service.login(new LoginRequest("ana@itch.edu.mx", PASSWORD));

        assertThat(jwtService.validarAccess(sesion.accessToken()).rol()).isEqualTo("EGRESADO");
    }

    @Test
    void loginConPasswordIncorrectoFalla() {
        when(usuariosClient.buscarActivoPorEmail("ana@itch.edu.mx"))
                .thenReturn(Optional.of(new UsuarioRemoto(7L, "ana@itch.edu.mx", "ESTUDIANTE", null)));
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.of(credencial));

        assertThatThrownBy(() -> service.login(new LoginRequest("ana@itch.edu.mx", "otra-contrasena")))
                .isInstanceOf(CredencialesInvalidasException.class);
    }

    @Test
    void loginDeEmailInexistenteFallaIgual() {
        when(usuariosClient.buscarActivoPorEmail("nadie@itch.edu.mx")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.login(new LoginRequest("nadie@itch.edu.mx", PASSWORD)))
                .isInstanceOf(CredencialesInvalidasException.class)
                .hasMessage("Usuario o contraseña incorrectos");
    }

    @Test
    void loginDeUsuarioDadoDeBajaFalla() {
        // ms-usuarios no devuelve usuarios inactivos al buscar por email.
        when(usuariosClient.buscarActivoPorEmail("ana@itch.edu.mx")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.login(new LoginRequest("ana@itch.edu.mx", PASSWORD)))
                .isInstanceOf(CredencialesInvalidasException.class);
    }

    @Test
    void loginConEmailNuevoFuncionaYActualizaElUsername() {
        when(usuariosClient.buscarActivoPorEmail("ana.nueva@itch.edu.mx"))
                .thenReturn(Optional.of(new UsuarioRemoto(7L, "ana.nueva@itch.edu.mx", "ESTUDIANTE", null)));
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.of(credencial));

        TokenResponse sesion = service.login(new LoginRequest("ana.nueva@itch.edu.mx", PASSWORD));

        assertThat(credencial.getUsername()).isEqualTo("ana.nueva@itch.edu.mx");
        assertThat(jwtService.validarAccess(sesion.accessToken()).username()).isEqualTo("ana.nueva@itch.edu.mx");
    }

    @Test
    void loginConEmailAnteriorYaNoFunciona() {
        // El administrador cambió el email: ms-usuarios ya no tiene ningún usuario con el anterior.
        when(usuariosClient.buscarActivoPorEmail("ana@itch.edu.mx")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.login(new LoginRequest("ana@itch.edu.mx", PASSWORD)))
                .isInstanceOf(CredencialesInvalidasException.class)
                .hasMessage("Usuario o contraseña incorrectos");
        verify(repository, never()).findByUsuarioId(any());
    }

    @Test
    void emailReasignadoAOtroUsuarioEntraConLaCredencialDelNuevoDueno() {
        Credencial otra = new Credencial();
        otra.setUsuarioId(9L);
        otra.setUsername("ana@itch.edu.mx"); // copia vieja: el email antes era del usuario 9
        otra.setPasswordHash(encoder.encode("contrasena-del-9"));
        when(usuariosClient.buscarActivoPorEmail("ana@itch.edu.mx"))
                .thenReturn(Optional.of(new UsuarioRemoto(7L, "ana@itch.edu.mx", "ESTUDIANTE", null)));
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.of(credencial));

        assertThat(service.login(new LoginRequest("ana@itch.edu.mx", PASSWORD)).usuarioId()).isEqualTo(7L);
        assertThatThrownBy(() -> service.login(new LoginRequest("ana@itch.edu.mx", "contrasena-del-9")))
                .isInstanceOf(CredencialesInvalidasException.class);
    }

    @Test
    void refreshActualizaElUsernameConElEmailVigente() {
        String refresh = abrirSesionInicial();
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.of(credencial));
        when(usuariosClient.buscarActivo(7L))
                .thenReturn(Optional.of(new UsuarioRemoto(7L, "ana.nueva@itch.edu.mx", "ESTUDIANTE", null)));

        TokenResponse nueva = service.refrescar(new RefreshRequest(refresh));

        assertThat(credencial.getUsername()).isEqualTo("ana.nueva@itch.edu.mx");
        assertThat(jwtService.validarAccess(nueva.accessToken()).username()).isEqualTo("ana.nueva@itch.edu.mx");
    }

    @Test
    void refreshRotaElTokenYElAnteriorDejaDeServir() {
        String refreshAnterior = abrirSesionInicial();
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.of(credencial));
        when(usuariosClient.buscarActivo(7L)).thenReturn(Optional.of(new UsuarioRemoto(7L, "ana@itch.edu.mx", "ESTUDIANTE", null)));

        TokenResponse nueva = service.refrescar(new RefreshRequest(refreshAnterior));

        assertThat(nueva.refreshToken()).isNotEqualTo(refreshAnterior);
        assertThat(credencial.getTokenActivo()).isEqualTo(HashTokens.sha256(nueva.refreshToken()));
    }

    @Test
    void reusoDeRefreshRotadoCierraLaSesion() {
        String robado = jwtService.emitirRefresh(credencial);
        credencial.setTokenActivo(HashTokens.sha256(jwtService.emitirRefresh(credencial)));
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.of(credencial));

        assertThatThrownBy(() -> service.refrescar(new RefreshRequest(robado)))
                .isInstanceOf(CredencialesInvalidasException.class);
        assertThat(credencial.getTokenActivo()).isNull();
    }

    @Test
    void accessTokenNoSirveComoRefresh() {
        String access = jwtService.emitirAccess(credencial, "ESTUDIANTE");

        assertThatThrownBy(() -> service.refrescar(new RefreshRequest(access)))
                .isInstanceOf(CredencialesInvalidasException.class);
    }

    @Test
    void logoutInvalidaElRefresh() {
        abrirSesionInicial();
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.of(credencial));

        service.cerrarSesion(7L);

        assertThat(credencial.getTokenActivo()).isNull();
    }

    @Test
    void adminAsignaCredencialYCierraSesionPrevia() {
        abrirSesionInicial();
        when(usuariosClient.buscarActivo(7L)).thenReturn(Optional.of(new UsuarioRemoto(7L, "ana@itch.edu.mx", "DOCENTE", null)));
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.of(credencial));

        service.asignarCredencial(new CredencialRequest(7L, "nueva-contrasena"));

        assertThat(encoder.matches("nueva-contrasena", credencial.getPasswordHash())).isTrue();
        assertThat(credencial.getTokenActivo()).isNull();
    }

    @Test
    void refreshEmitidoAntesDeUnaBajaNoReviveAlDarDeAlta() {
        String refresh = abrirSesionInicial();
        // El administrador dio de baja al usuario después de emitir el refresh y luego lo dio de alta.
        Instant baja = Instant.now().plusSeconds(5);
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.of(credencial));
        when(usuariosClient.buscarActivo(7L))
                .thenReturn(Optional.of(new UsuarioRemoto(7L, "ana@itch.edu.mx", "ESTUDIANTE", baja)));

        assertThatThrownBy(() -> service.refrescar(new RefreshRequest(refresh)))
                .isInstanceOf(CredencialesInvalidasException.class);
        assertThat(credencial.getTokenActivo()).isNull();
    }

    @Test
    void refreshEmitidoDespuesDeLaUltimaBajaSigueFuncionando() {
        String refresh = abrirSesionInicial();
        Instant baja = Instant.now().minus(1, ChronoUnit.HOURS);
        when(repository.findByUsuarioId(7L)).thenReturn(Optional.of(credencial));
        when(usuariosClient.buscarActivo(7L))
                .thenReturn(Optional.of(new UsuarioRemoto(7L, "ana@itch.edu.mx", "ESTUDIANTE", baja)));

        assertThat(service.refrescar(new RefreshRequest(refresh)).usuarioId()).isEqualTo(7L);
    }

    private String abrirSesionInicial() {
        String refresh = jwtService.emitirRefresh(credencial);
        credencial.setTokenActivo(HashTokens.sha256(refresh));
        return refresh;
    }

    private static RegistroRequest registro(TipoUsuario tipo) {
        return new RegistroRequest("Ana", "López", "21520001", "ana@itch.edu.mx", "7471234567", tipo, PASSWORD);
    }
}
