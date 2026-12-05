package mx.edu.itch.eventoitch.autenticacion.controller;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import mx.edu.itch.eventoitch.autenticacion.dto.CambioPasswordRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.CredencialRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.LoginRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.RefreshRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.RegistroRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.SesionResponse;
import mx.edu.itch.eventoitch.autenticacion.dto.TokenResponse;
import mx.edu.itch.eventoitch.autenticacion.exception.CredencialesInvalidasException;
import mx.edu.itch.eventoitch.autenticacion.security.RefreshCookie;
import mx.edu.itch.eventoitch.autenticacion.security.UsuarioAutenticado;
import mx.edu.itch.eventoitch.autenticacion.service.AutenticacionService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import java.net.URI;

/**
 * API de sesión. Registro, login y refresh son públicos; logout requiere el access token y la
 * asignación de credenciales es solo para el ADMINISTRADOR. El access token va en el cuerpo y el refresh
 * token solo en la cookie HttpOnly {@link RefreshCookie#NOMBRE} (ADR-0002).
 */
@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AutenticacionController {

    private final AutenticacionService autenticacionService;
    private final RefreshCookie refreshCookie;

    /**
     * Autorregistro como ESTUDIANTE; los demás tipos los crea un administrador. Crea el usuario
     * en ms-usuarios y devuelve la sesión ya abierta, para no obligar a hacer login después. Público.
     *
     * @param request datos del usuario y contraseña
     * @return 201 con el access token, la cookie del refresh y el header {@code Location} apuntando al usuario en ms-usuarios
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.SolicitudInvalidaException si el tipo no admite autorregistro
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ConflictoException si ya existe un usuario activo con ese email o
     *         número de control
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ServicioNoDisponibleException si ms-usuarios no responde
     */
    @PostMapping("/registro")
    public ResponseEntity<SesionResponse> registrar(@Valid @RequestBody RegistroRequest request) {
        TokenResponse tokens = autenticacionService.registrar(request);
        URI ubicacion = ServletUriComponentsBuilder.fromCurrentContextPath()
                .path("/api/v1/usuarios/{id}").buildAndExpand(tokens.usuarioId()).toUri();
        return ResponseEntity.created(ubicacion)
                .header(HttpHeaders.SET_COOKIE, refreshCookie.crear(tokens.refreshToken()).toString())
                .body(SesionResponse.de(tokens));
    }

    /**
     * Inicia sesión con email y contraseña. Toma el rol vigente de ms-usuarios y abre una sesión nueva, que
     * invalida el refresh de la anterior. Público.
     *
     * @param request email y contraseña
     * @return 200 con el access token (15 min) y la cookie del refresh token (7 días)
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.CredencialesInvalidasException si el email o la contraseña no
     *         coinciden o el usuario está dado de baja; el mensaje no distingue el caso
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ServicioNoDisponibleException si ms-usuarios no responde
     */
    @PostMapping("/login")
    public ResponseEntity<SesionResponse> login(@Valid @RequestBody LoginRequest request) {
        return conSesion(autenticacionService.login(request));
    }

    /**
     * Cambia un refresh token por un par nuevo (rotación); el refresh enviado deja de servir. Si llega uno ya
     * rotado se asume robado y se cierra la sesión. Público: el refresh token es la credencial. El frontend
     * lo llama también al recargar la página para recuperar el access token, que solo vive en memoria.
     *
     * @param refreshToken valor de la cookie del refresh; puede faltar
     * @return 200 con el access token nuevo y la cookie del refresh rotado
     * @throws CredencialesInvalidasException si no llega la cookie, o el refresh es inválido, expiró, ya se usó
     *         o el usuario fue dado de baja
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ServicioNoDisponibleException si ms-usuarios no responde
     */
    @PostMapping("/refresh")
    public ResponseEntity<SesionResponse> refrescar(
            @CookieValue(name = RefreshCookie.NOMBRE, required = false) String refreshToken) {
        if (refreshToken == null || refreshToken.isBlank()) {
            throw new CredencialesInvalidasException("No hay una sesión activa");
        }
        return conSesion(autenticacionService.refrescar(new RefreshRequest(refreshToken)));
    }

    /**
     * Cierra la sesión invalidando el refresh token. El access token sigue siendo válido hasta que expire,
     * porque los demás servicios lo validan sin consultar a este. Requiere access token.
     *
     * @param usuario identidad extraída del access token
     * @return 204 sin cuerpo y la cookie del refresh borrada
     */
    @PostMapping("/logout")
    public ResponseEntity<Void> cerrarSesion(@AuthenticationPrincipal UsuarioAutenticado usuario) {
        autenticacionService.cerrarSesion(usuario.usuarioId());
        return ResponseEntity.noContent()
                .header(HttpHeaders.SET_COOKIE, refreshCookie.eliminar().toString())
                .build();
    }

    /**
     * Asigna o restablece la contraseña de un usuario existente y cierra su sesión abierta. Es la forma de
     * dar acceso a los usuarios que crea el administrador (DOCENTE, ORGANIZADOR, etc.). Solo ADMINISTRADOR.
     *
     * @param request id del usuario en ms-usuarios y contraseña nueva
     * @return 204 sin cuerpo
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.RecursoNoEncontradoException si el usuario no existe o está
     *         dado de baja
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ServicioNoDisponibleException si ms-usuarios no responde
     */
    /**
     * Cambia la contraseña del usuario de la sesión, verificando la actual. Devuelve una sesión nueva (access
     * token y cookie del refresh) y cierra la de cualquier otro dispositivo. Requiere access token.
     *
     * @param usuario identidad extraída del access token
     * @param request contraseña actual y nueva
     * @return 200 con el access token nuevo y la cookie del refresh rotado
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.SolicitudInvalidaException si la contraseña actual no
     *         coincide o la nueva es igual a la actual
     * @throws CredencialesInvalidasException si el usuario fue dado de baja
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ServicioNoDisponibleException si ms-usuarios no responde
     */
    @PutMapping("/password")
    public ResponseEntity<SesionResponse> cambiarPassword(@AuthenticationPrincipal UsuarioAutenticado usuario,
                                                          @Valid @RequestBody CambioPasswordRequest request) {
        return conSesion(autenticacionService.cambiarPassword(usuario.usuarioId(), request));
    }

    @PutMapping("/credenciales")
    @PreAuthorize("hasRole('ADMINISTRADOR')")
    public ResponseEntity<Void> asignarCredencial(@Valid @RequestBody CredencialRequest request) {
        autenticacionService.asignarCredencial(request);
        return ResponseEntity.noContent().build();
    }

    private ResponseEntity<SesionResponse> conSesion(TokenResponse tokens) {
        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, refreshCookie.crear(tokens.refreshToken()).toString())
                .body(SesionResponse.de(tokens));
    }
}
