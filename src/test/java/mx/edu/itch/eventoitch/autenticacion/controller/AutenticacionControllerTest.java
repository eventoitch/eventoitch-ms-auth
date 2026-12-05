package mx.edu.itch.eventoitch.autenticacion.controller;

import mx.edu.itch.eventoitch.autenticacion.client.UsuarioRemoto;
import mx.edu.itch.eventoitch.autenticacion.client.UsuariosClient;
import mx.edu.itch.eventoitch.autenticacion.repository.CredencialRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import jakarta.servlet.http.Cookie;
import mx.edu.itch.eventoitch.autenticacion.security.RefreshCookie;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.Optional;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Flujo completo con la cadena de seguridad real y H2; ms-usuarios se simula.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AutenticacionControllerTest {

    private static final String REGISTRO = """
            {"nombre":"Ana","apellidos":"López","numeroControl":"21520001","email":"ana@itch.edu.mx",
             "tipoUsuario":"ESTUDIANTE","password":"contrasena-segura"}
            """;
    private static final String LOGIN = """
            {"username":"ana@itch.edu.mx","password":"contrasena-segura"}
            """;
    private static final UsuarioRemoto ANA = new UsuarioRemoto(7L, "ana@itch.edu.mx", "ESTUDIANTE", null);

    @Autowired
    private MockMvc mvc;
    @Autowired
    private CredencialRepository repository;
    @MockitoBean
    private UsuariosClient usuariosClient;

    @AfterEach
    void limpiar() {
        repository.deleteAll();
    }

    @Test
    void registroLoginRefreshYLogout() throws Exception {
        when(usuariosClient.crear(any())).thenReturn(ANA);
        when(usuariosClient.buscarActivo(7L)).thenReturn(Optional.of(ANA));
        when(usuariosClient.buscarActivoPorEmail("ana@itch.edu.mx")).thenReturn(Optional.of(ANA));

        mvc.perform(post("/api/v1/auth/registro").contentType(MediaType.APPLICATION_JSON).content(REGISTRO))
                .andExpect(status().isCreated())
                .andExpect(header().string(HttpHeaders.LOCATION, containsString("/api/v1/usuarios/7")))
                .andExpect(jsonPath("$.tipoToken").value("Bearer"))
                .andExpect(jsonPath("$.expiraEn").value(900))
                .andExpect(jsonPath("$.refreshToken").doesNotExist())
                .andExpect(cookie().exists(RefreshCookie.NOMBRE));

        MvcResult login = mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON).content(LOGIN))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.refreshToken").doesNotExist())
                .andExpect(cookie().httpOnly(RefreshCookie.NOMBRE, true))
                .andExpect(cookie().secure(RefreshCookie.NOMBRE, true))
                .andExpect(cookie().sameSite(RefreshCookie.NOMBRE, "Strict"))
                .andExpect(cookie().path(RefreshCookie.NOMBRE, "/api/v1/auth"))
                .andReturn();
        String access = campo(login.getResponse().getContentAsString(), "accessToken");
        Cookie refresh = login.getResponse().getCookie(RefreshCookie.NOMBRE);

        MvcResult renovada = mvc.perform(post("/api/v1/auth/refresh").cookie(refresh))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").exists())
                .andExpect(cookie().value(RefreshCookie.NOMBRE, not(refresh.getValue())))
                .andReturn();
        mvc.perform(post("/api/v1/auth/refresh").cookie(refresh))
                .andExpect(status().isUnauthorized());

        mvc.perform(post("/api/v1/auth/logout").header(HttpHeaders.AUTHORIZATION, "Bearer " + access))
                .andExpect(status().isNoContent())
                .andExpect(cookie().maxAge(RefreshCookie.NOMBRE, 0));
        mvc.perform(post("/api/v1/auth/refresh").cookie(renovada.getResponse().getCookie(RefreshCookie.NOMBRE)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void cambiarPasswordRenuevaLaSesionYLaNuevaSirveParaEntrar() throws Exception {
        when(usuariosClient.crear(any())).thenReturn(ANA);
        when(usuariosClient.buscarActivo(7L)).thenReturn(Optional.of(ANA));
        when(usuariosClient.buscarActivoPorEmail("ana@itch.edu.mx")).thenReturn(Optional.of(ANA));
        MvcResult registro = mvc.perform(post("/api/v1/auth/registro").contentType(MediaType.APPLICATION_JSON).content(REGISTRO))
                .andExpect(status().isCreated()).andReturn();
        String access = campo(registro.getResponse().getContentAsString(), "accessToken");
        Cookie refreshAnterior = registro.getResponse().getCookie(RefreshCookie.NOMBRE);

        mvc.perform(put("/api/v1/auth/password").header(HttpHeaders.AUTHORIZATION, "Bearer " + access)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"passwordActual":"contrasena-segura","passwordNueva":"otra-contrasena"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").exists())
                .andExpect(cookie().value(RefreshCookie.NOMBRE, not(refreshAnterior.getValue())));

        mvc.perform(post("/api/v1/auth/refresh").cookie(refreshAnterior)).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON).content(LOGIN))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"ana@itch.edu.mx","password":"otra-contrasena"}
                                """))
                .andExpect(status().isOk());
    }

    @Test
    void cambiarPasswordPideSesionYValidaLaNueva() throws Exception {
        String cuerpo = """
                {"passwordActual":"contrasena-segura","passwordNueva":"corta"}
                """;
        mvc.perform(put("/api/v1/auth/password").contentType(MediaType.APPLICATION_JSON).content(cuerpo))
                .andExpect(status().isUnauthorized());

        when(usuariosClient.crear(any())).thenReturn(ANA);
        MvcResult registro = mvc.perform(post("/api/v1/auth/registro").contentType(MediaType.APPLICATION_JSON).content(REGISTRO))
                .andReturn();
        String access = campo(registro.getResponse().getContentAsString(), "accessToken");
        mvc.perform(put("/api/v1/auth/password").header(HttpHeaders.AUTHORIZATION, "Bearer " + access)
                        .contentType(MediaType.APPLICATION_JSON).content(cuerpo))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detalles[0].campo").value("passwordNueva"));
    }

    @Test
    void refreshSinCookieResponde401() throws Exception {
        mvc.perform(post("/api/v1/auth/refresh"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.mensaje").value("No hay una sesión activa"));
    }

    @Test
    void loginIncorrectoResponde401ConFormatoComun() throws Exception {
        mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON).content(LOGIN))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.mensaje").value("Usuario o contraseña incorrectos"))
                .andExpect(jsonPath("$.ruta").value("/api/v1/auth/login"));
    }

    @Test
    void registroValidaCampos() throws Exception {
        mvc.perform(post("/api/v1/auth/registro").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"ana@itch.edu.mx\",\"password\":\"corta\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detalles").isNotEmpty());
    }

    @Test
    void logoutSinTokenResponde401() throws Exception {
        mvc.perform(post("/api/v1/auth/logout")).andExpect(status().isUnauthorized());
    }

    @Test
    void soloAdminAsignaCredenciales() throws Exception {
        when(usuariosClient.crear(any())).thenReturn(ANA);
        when(usuariosClient.buscarActivo(7L)).thenReturn(Optional.of(ANA));
        String sesion = mvc.perform(post("/api/v1/auth/registro").contentType(MediaType.APPLICATION_JSON).content(REGISTRO))
                .andReturn().getResponse().getContentAsString();

        mvc.perform(put("/api/v1/auth/credenciales").contentType(MediaType.APPLICATION_JSON)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + campo(sesion, "accessToken"))
                        .content("{\"usuarioId\":7,\"password\":\"otra-contrasena\"}"))
                .andExpect(status().isForbidden());
    }

    private static String campo(String json, String nombre) {
        return json.replaceAll(".*\"" + nombre + "\":\"([^\"]+)\".*", "$1");
    }
}
